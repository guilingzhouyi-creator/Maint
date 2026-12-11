# Agent 遥测、CLI、MCP 与治理契约文档

[English](agent-telemetry-contract.md) · [简体中文](agent-telemetry-contract.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [Agent 导读](agent-guide.zh-CN.md)

本契约定义 **`Maint`**（`v2.4.0`，仓库 `Maint` *前身 `pc-maintenance-rs`*）的命令行、MCP 接口、错误口径、治理规则与落盘格式。

> 最后验证：2026-12-12（`v2.4.0`）

---

## 1. 语义退出码、错误信封与全局标志

### 语义退出码
- `0`：系统健康或操作成功（`M1` 达标且 `cleanableBytes <= 500 MB`）。
- `10`：治理约束失败（`verdict != HEALTHY`）、`cleanableBytes > 500 MB` 或契约检查未通过（`net-verify` / `docs-verify` / `verify-prod`）。
- `20`：缺少管理员权限（`E_REQUIRES_ADMIN`）或命中 `protected_prefixes` 安全拦截（`E_PROTECTED_PATH`）。
- `30`：参数或配置无效（`E_INVALID_ARGS` / `E_INVALID_CONFIG`）、未显式确认 `--confirm-major` 升级，或执行计划过期/摘要被篡改。
- `1`：未捕获运行时、Win32、SQLite 或外部命令异常（`E_RUNTIME` / `E_*`）。

### `MaintErrorEnvelope`
当开启 `--format json|jsonl` 或 `--agent-summary` 且失败时输出标准 JSON 错误信封：
```json
{
  "ok": false,
  "exitCode": 20,
  "errorCode": "E_PROTECTED_PATH",
  "message": "...",
  "retryable": false,
  "hint": "..."
}
```

### 全局标志（`maint.exe` 与 `maint-dev.exe`）
- **基础标志**：`--home <DIR>`、`--out-dir <DIR>`、`--format <json|jsonl|md|human>`、`--agent-summary`、`--dry-run`、`--approve`、`--quiet`。
- **流式输出**：`--stream` 为 `audit`、`plan`、`autogc`、`report logs` 逐帧输出 `maint.stream.v1` NDJSON（`meta`/`item`/`progress`/`summary`/`error`）。

---

## 2. 二进制分域与子命令总表

### 生产域 CLI（`maint.exe`）

| 能力域 | 核心命令与关键参数 | 职责说明 |
| :--- | :--- | :--- |
| **自发现与自省** | `init [--discover] [--force] [--network-mode ask\|managed\|skip\|preset] [--network-preset <NAME>]`、`capabilities`、`schema [cmd]` | 中立默认初始化、首次安装端口/网络栈公示、实时硬件/工具链/商店能力感知 |
| **巡检与报告** | `audit [--scope Quick\|Full\|Security\|Network\|Context] [--no-wsl] [--include-context] [--all-zones]`、`report <memcache\|gc\|logs>`、`digest [--export-spec <json\|openmetrics\|otlp-json>]`、`context` | 亚秒级窄域与区域化体检、无头结构化 Markdown 表报与多卷开放趋势摘要（`byVolumeGb`）；高权限 `Full` 覆盖 `A16`/`A17`；`defenderExclusionPathsCount` 遵循 `Option<usize>` 可空约定 |
| **计划与隔离回滚** | `plan [--target clean\|autogc\|dedup\|all] [--categories ...] [--out <FILE>] [--max-temp-days N]`、`apply --plan <FILE> [--approve]`、`rollback --plan <FILE>` | 30 分钟 TTL SHA-256 指纹可逆隔离（`<out_dir>\quarantine\<planId>\rollback.json`） |
| **清理、压缩与去重** | `clean`、`autogc [--include-git] [--include-dormant-scan] [--interleaved] [--all-zones] [--auto-compact-cold] [--ignore-hw-guard] [--watermark-mode gb\|pct]`、`dedup [--path <DIR>] [--min-kb 64] [--scan-backend auto\|mft\|worksteal] [--refs-clone]`、`governor` | 4-Zone 护盘清理（含可选 `.git` 仓与嵌套/子缓存精准探针）、原生 Cargo 指纹图精剪、多卷 NTFS USN 与桶级缓存失效、WOF 香农熵/冷龄/实测回缩压缩、ReFS 共享区段校验与 NTFS 硬链接去重（`MftArenaIndex` + `stat_mft_parent_dirs_batch`、`MDED05` 64B 有序边缓存索引 + 稀疏区间 BLAKE3 流式哈希）、Docker/WSL2 `VhdxCompact` 观测 |
| **配置、扩展与守护** | `config <domains\|inventory\|get\|schema\|doctor\|set\|patch\|reset-overlay\|split-local>`、`zones <list\|probe\|discover-autogc\|register-autogc\|unregister-autogc>`、`daemon <status\|reload>`、`tasks <status\|install\|uninstall\|register\|unregister\|run\|stop\|enable\|disable>`（`--user-scope --optional --owner --log-component`）、`companion <status\|register\|remove\|pause\|resume\|logs\|sync\|stop>`（`--user-scope --cluster-errors --prune-app-logs`） | `4+1` 统一 `.local.json` 控制面（8 逻辑配置域）+ Medium-IL `third-party-extensions.json`、动态 Zone/规则、热更新、单任务 COM 全生命周期（支持 `Interval`/`Boot`/`Idle`/`RestartOnFailure`）与语义化伴生服务监管（`liveness_checks`、`watch_reload`、TTL 暂停、日志聚类与保留） |
| **网络、运维与 MCP** | `net-verify`、`net-stacks <status\|register\|remove\|sync\|diff\|rollback\|env>`、`tz-probe [--deep]`、`docs-verify`、`doh <check\|ensure\|apply\|restore\|nudge\|status>`、`harden`、`uac-batch <--plan <FILE> \| flags>`、`deploy [--with-statistics \| --without-statistics]`、`verify-prod`、`releases <list\|show>`、`distill`、`token-ledger`、`manual`、`sync-devmem`、`mcp-serve [--profile core\|standard\|full]` | 泛化代理/时区冲突探针、声明式网络栈与 `.pbprofile` / `LkgCompileRing` / SHA-256 进程别名同步、可选 DoH 守卫、白名单提权批处理、现网原子部署台账、并发读写分离 stdio MCP 2.0 |

### 开发与发版域 CLI（`maint-dev.exe`，独立 Crate `crates/maint-dev`）
- `compat <inventory | audit | diff | gate>`（在工作区、目录清单与根目录配置中强制执行 `COMPAT_REGISTRY` 到期与 `v1.2.0-strict-governance` 全零清理门禁）
- `bench [--record] [--ratchet] [--check-baseline] [--exe-path <BIN>] [--sandbox-only | --include-live-host-readonly] [--skip-micro] [--iterations N]`
- `review [--base <REF>] [--staged] [--with-mutants] [--with-coverage] [--sarif <FILE>] [--md <FILE>]`（自动 Diff 风险分级、`unsafe`/`#[allow]`/`.unwrap()` 审查、`ast-grep`、`compat diff`、可选变异/覆盖率门禁与 SARIF 2.1.0 / Markdown 输出）
- `stats [--limit <N>] [--since-ver <X.Y.Z>] [--out-md <FILE>]`（聚合全量发版档案与 `audit-ledger.jsonl` 累计统计、`sccache` 命中率与待收紧指标追踪）
- `docs-verify [--setup-dir <DIR>]`（校验全库 Markdown 无 BOM UTF-8、相对链接、零 `file:///` URI、双语一致性及表格/散文比例）
- `release [--bump-patch | --bump-minor | --bump-major --confirm-major | --set-version X.Y.Z | --keep-version] [--reuse-prebuilt-bins] [--follow-commits] [--run-bench] [--git-commit] [--git-tag]`（默认保守递进 **`PATCH`** `0.x.Y -> 0.x.Y+1`；基于 Diff 文件集输出 `bumpClassification` 区分 `small` / `medium` / `large` 改动层级）
- `changelog <preview | sync | lint | lint-commit | notes | report>`（自动识别 `Added`/`Security`/`Fixed`/`Performance`/`Changed`/`Documentation`/`CI & Build` 分类、生成 `Scope & Changed Modules` Diff 摘要、合并去重小节，并校验 `CHANGELOG.md` 与 `CHANGELOG.zh-CN.md` 双语一致性）
- `git <install-hooks | preflight [--full] [--verify-stamp] | push [--full] [--tag vX.Y.Z] [--approve]>`（校验 Annotated Tag 与 `Cargo.toml` 版本一致性、读写 `.git/maint-preflight-stamp.json` 并确保 Webhook 安全的单标签推送）

### 保守 SemVer 大小改分级判定矩阵（`release` 与 `changelog preview`）

| 改动级别 | 触发条件（基于改动文件范围 + Conventional Commit） | `maint-dev release` 默认递增 | 显式升级参数 |
| :--- | :--- | :--- | :--- |
| **`small`（小改 `PATCH`）** | 文档、CI、基准、单模块修复/性能优化/重构，或局限性 `feat` | `0.x.Y -> 0.x.(Y+1)` | `--bump-patch`（默认） |
| **`medium`（中大改 `MINOR`）** | `feat` 跨越 `>= 3` 个运行时 Crate，或改及 `cli_args`/`mcp_server`/`policy`/`rules` 公共契约且 `>= 250` 行 | `0.x.Y -> 0.x.(Y+1)`（仅输出建议） | `--follow-commits` 或 `--bump-minor` |
| **`large`（重大破坏 `MAJOR`）** | 含 `!` / `BREAKING CHANGE` 或不兼容契约移除 | 默认拒绝自动跳升 | `--bump-major --confirm-major` |

---

## 3. 动态裁剪 MCP 服务端（`maint mcp-serve`，协议 `2025-11-25`）

- **动态裁剪门控**：`maint mcp-serve` 根据 `--profile core|standard|full`（默认 `standard`）、`policy.mcp.expose_mutation_tools` 与宿主能力动态注册工具面。
- **6 个物理正交聚类工具（`maint_core::mcp_contract`）**：全部 MCP 工具收敛为 `observe`（`maint_observe`）、`telemetry`（`maint_telemetry`）、`remediate`（`maint_remediate`）、`storage_policy`（`maint_storage_policy`）、`control_plane`（`maint_control_plane`）、`extensions`（`maint_extensions`）。

- **协议与能力声明**：
  - 支持 `2025-11-25`（默认）、`2025-06-18`、`2025-03-26`、`2024-11-05` 协商；
  - 声明 `logging`（`logging/setLevel`）、`resources/templates/list`、`title` + `_meta` 聚类元数据、Draft 2020-12 `outputSchema`、`notifications/progress` 令牌推送、`1 MiB` stdio 行长边界、`1.5 MiB` 体积封顶及全链路脱敏 `MaintErrorEnvelope`。

### 各 Profile 暴露工具列表（6 大正交聚类）
- **核心只读集（`Core`，始终暴露）**：
  - `maint_observe`（`Core` 暴露 `action='audit'`，`Standard`/`Full` 解锁 `action='inspect'`）：执行指定 scope 体检并随宿主能力动态开放 `inspect` 目标（`capabilities`、`daemons`、`tasks`、`context`、`dedup`、`path_collisions`、`eventlog`、`extensions`、`tz_probe`、`docs_verify`、`token_ledger` 与 `probe_candidate` / `autogc_paths`；启用网络时附加 `net` / `doh_status`；已部署时附加 `verify_prod` / `releases`）。
  - `maint_telemetry`：面向 Agent 的高精简（`compact=true` 默认）日志、缓存、清理、会话与无渲染纯数据遥测摘要查询（支持 `logs|memcache|gc|sessions|digest` 及全量 `sections` 含 `subagents`/`health`，严格遵守 `telemetryDigest.enabled = false` 关闭门禁与零 SVG/UI 原则）。
  - `maint_remediate`：统一执行闭环。`action='plan'` 在任意模式下始终可用（生成 30m TTL SHA-256 计划，支持 `clean|autogc|dedup|sessions|all`）；开启 `expose_mutation_tools = true` 后（默认 `dryRun=true`，需显式 `dryRun=false, approve=true`）解锁 `apply_plan`、`rollback_plan`、`autogc`、`clean`、`dedup`、`governor` 与 `distill`。
- **政策与控制面聚类**：
  - `maint_storage_policy`（受 `expose_mutation_tools = true` 门控；默认 `dryRun=true`，写入须显式 `approve=true`）：管理自定义 Zone、审计规则、AutoGC 路径、`wsl_clean`、磁盘预设与水位政策（只读探针独占收敛至 `maint_observe`）。
  - `maint_control_plane`（`Standard`/`Full`；只读 `config.*`/`net.*`/`daemon.status`/`tasks.status` 常驻可用；变更操作 `config.{set,patch,reset_overlay}`、`net.*`、`daemon.reload`、`tasks.*` 受 `expose_mutation_tools = true` + `dryRun=false, approve=true` 门控）：统一收敛 5 文件 / 8 域配置控制平面、网络栈 / 预设 / DoH / LKG（移除冗余 `net.tz_probe` -> 统一走 `maint_observe`）、Dual-IL 守护热重载与 COM 计划任务生命周期。
  - `maint_extensions`（在 `Standard` 下按需暴露，或 `Full` 常驻暴露；只读模式下自动收敛 `action` 并声明 `readOnlyHint: true`）：探测与管理可选组件、`companion_supervisors`、`agent_adapters`、会话生命周期/SubAgent GC 规则与 `custom_measures`。
  - stdio 与 Open Bus `/mcp` 的 `tools/list` 均支持按 `cluster` 过滤与 `compact` 精简模式的渐进式发现。

### MCP Resources、模板、订阅推送与标准开放传输总线（无头纯数据平面）
- **Resources（支持 `subscribe=true` 与 `listChanged=true`）与模板（`resources/templates/list`）**：`maint://protocol/catalog`、`maint://runtime/daemons`、`maint://extensions/topology`、`maint://config/{capabilities,domains,catalog,target/<id>,zones,rules,extensions,schema,gateway-interop}`、`maint://reports/{audit-latest,audit-history,autogc-latest,memcache,gc-trend}`、`maint://logs/health`、`maint://analytics/{sessions,sessions-ir,session-lifecycle}`、`maint://telemetry/{snapshot,series,openmetrics,otlp-metrics,endpoints,push-stream,schema,asyncapi}`（`telemetryDigest.enabled = false` 时整体隐藏并拒绝读取；`schema`/`asyncapi` 受 `schema_discovery_enabled` 门控），支持模板 `maint://config/target/{target}`、`maint://telemetry/snapshot{?window,bucket}`、`maint://telemetry/series{?window,bucket,domain}`、`maint://reports/logs{?hours,domain,level,opId,traceId}`、`maint://reports/memcache{?hours}`，部署主目录或配置可用时附加 `maint://releases/deployments` 与手册锚点；配置变更、体检、守护进程重载、计划执行/回滚或推送流推进时自动发射 `notifications/resources/updated`。
- **标准化开放推送与抓取总线（`maintd-user`、`maint_analytics::telemetry_digest::push_bus`）**：有界 `analytics/push-stream.jsonl`（CNCF **CloudEvents v1.0** `specversion="1.0"`、`dataschema="/v1/telemetry/schema#/$defs/TelemetryCloudEventDataV1"`，统一发射 `dev.maint.telemetry.{connected,digest.ready,audit.completed,gc.completed,config.reloaded,log.alert,overrun}.v1` 生命周期事件）、可选回环 `127.0.0.1` HTTP/1.1（含 `GET`/`OPTIONS` 与 T0 只读 **Streamable HTTP `/mcp`** `POST`/`DELETE` 支持 `Accept: text/event-stream`、`prompts/*`、`resources/templates/list`、`logging/setLevel`、`maint://protocol/catalog` 及 `maint_telemetry`/`maint_observe`/`maint_control_plane`（`config.domains`/`config.get`）；含 `/metrics` **OpenMetrics 1.0** 含 `maint_log_*` 与 `maint_openbus_*` 计数、`/v1/otlp/{metrics,logs}` **OTLP/HTTP JSON**、`/v1/telemetry/{discovery,health,snapshot,series,openmetrics,otlp-metrics,schema,openapi.json,asyncapi,stream}` 支持 2s 单飞合并缓存、`?domain=` 域过滤、SSE `?types=` 过滤与 `?includeSnapshot=true` 握手事件 + `Last-Event-ID` / `?lastEventId=` 全量追赶 + 序列断裂 `overrun` 告警 + 每启动轮换 Bearer Token 存 `state/telemetry-push-token` + 回环 `Origin` 与 `Host` DNS 重绑定 `403` 防护，新增分块 NDJSON 与游标分页 `/v1/streams/{logs,audit-history}`，并暴露 `/v1/config/domains`、`/v1/runtime/{daemons,capabilities}`、`/v1/extensions/topology`、`/v1/network/compiled`、`/v1/logs/health` 与含 `configGenerations` 关联的 `/v1/reports/{audit-latest,memcache,gc-trend,audit-history,logs}`）、可选当前用户 SDDL ACL 双工命名管道 `\\.\pipe\MaintTelemetryV1`（支持 `maint.pipe.ctrl.v1` `ping`/`subscribe` 控制帧）、CloudEvents Webhook 与 OTLP/HTTP JSON Collector 主动推送；日志遵循 `LoggingPolicy` v4（`minLevel`/`componentLevels`、`stormDedupSecs` 突刺折叠、锁外 `.pending -> .gz` 压缩、`traceId`/`parentOpId`/`sigId`/`hintCmd` 与可选 Win32 Event Log）；`maint capabilities`、`maint schema` 的 `openBus` 字段与 `maint://telemetry/endpoints` 对等披露端点元信息（严禁泄露原始 Bearer Token），所有 UI 与图表渲染完全由外部上层消费端承担。
- **Prompts**：`maint_routine_checkup`、`maint_disk_triage`（含强类型参数校验与只读模式感知）。

---

## 4. `22` 条 `CON-*` 治理规则与状态存储清单

强类型枚举 `ActionTier`（`CONSTRAINT_SPECS`，位于 `audit/rules.rs`）与内建 `GovernanceMatrix::default_baseline()`（支持在 `catalog-overrides.local.json` 做稀疏本机覆写）通过 `ssot_drift` 强制双向同步。
所有阈值统一收敛于 `ThresholdsCfg::resolved_*` 与 `LoggingPolicy::resolved_uncompressed_log_warn_days`：

| 域分类 | 规则编号与默认行动层级 |
| :--- | :--- |
| **磁盘与存储（`3`）** | `CON-DISK-01` (`T2_USER_APPROVAL_GATED`)、`CON-DISK-02` (`T2_USER_APPROVAL_GATED`)、`CON-DISK-03` (`T3_ELEVATED_BATCH`) |
| **计算与显卡（`2`）** | `CON-CPU-01` (`T0_READONLY`)、`CON-GPU-01` (`T0_READONLY`) |
| **内存与内核池（`4`）** | `CON-MEM-01` (`T3_ELEVATED_BATCH`)、`CON-MEM-02` (`T1_USER_AUTO_SAFE`)、`CON-MEM-03` (`T0_READONLY`)、`CON-MEM-04` (`T1_USER_AUTO_SAFE`) |
| **网络与端口（`4`；`CON-PORT-04` 在 `Quick`/中立态亦巡检 `proxyHygiene`）** | `CON-PORT-01` (`T0_READONLY`)、`CON-PORT-02` (`T3_ELEVATED_BATCH`)、`CON-PORT-03` (`T3_ELEVATED_BATCH`)、`CON-PORT-04` (`T3_ELEVATED_BATCH`) |
| **安全与提权卫生（`2`）** | `CON-ELEV-01` (`T3_ELEVATED_BATCH`)、`CON-ELEV-02` (`T1_USER_AUTO_SAFE`) |
| **日志、助手、推理、WSL 与上下文（`7`）** | `CON-LOG-01` (`T1_USER_AUTO_SAFE`)、`CON-AGENT-01` (`T1_USER_AUTO_SAFE`)、`CON-AGENT-02` (`T0_READONLY`)、`CON-INF-01` (`T1_USER_AUTO_SAFE`)、`CON-WSL-01` (`T1_USER_AUTO_SAFE`)、`CON-CTX-01` (`T0_READONLY`)、`CON-CTX-02` (`T0_READONLY`) |

- **运行态唯一根目录（`%LOCALAPPDATA%\Maint\`）**：原子有界 JSONL `RollingStore<T>`（`reports\history-metrics.jsonl`、`reports\runtime-trend.jsonl`、`analytics\telemetry-digest-history.jsonl`、`analytics\push-stream.jsonl` CloudEvents v1.0、`logs\boot-snapshots.jsonl`、`logs\gc-ledger.jsonl`、`logs\companions\<stem>.log` EXT 隔离日志、`analytics\sessions\sessions-index.jsonl`、`analytics\sessions\sessions-ir.jsonl`）、轻量审计摘要（`reports\audit-latest.json` 仅保留 `agentSessions` 分类汇总与指向明细的 `detailReportPath`）、`reports\{telemetry-digest-latest.json,telemetry-digest-latest.md,telemetry.prom,otlp-metrics-latest.json}`、`config\third-party-extensions.json`（管理员侧 4 个收口核心文件 `policy(.local).json`、`network(.local).json`、`logging-policy(.local).json`、`catalog-overrides.local.json` 驻留于 `<MAINT_HOME>\config\`）、有界淘汰 `state\dedup-edge-cache*.{bin,json}`、`logs\incidents`、`state\scan-zones-cache.json`、`state\reload-trace.json`、`state\session-lifecycle-state.json`、`state\companion-pause-<id>.json`、`state\telemetry-push-token`、`state\daemon-{sys,user}-state.json`、`quarantine\<planId>\rollback.json`、`analytics\sessions\archives\*.maintpack`（L4 FastCDC + `flate2`/`zlib-rs` 冷存档，兼容 `ruzstd` 读取 v1 Zstd 包）、`analytics\sessions\sessions-catalog.sqlite`（增量差分 LRU 解析缓存 + FTS5 `unicode61` 检索 + `v_normalized_sessions` 视图 + `cold_archives`）与 `analytics\sessions\usage-ledger.sqlite`（WAL 模式 + `session_governance.ledger_retain_days` 驱动的无损 `api_calls_rollups` 压缩 + 无锁 `wal_checkpoint(TRUNCATE)` / `VACUUM`）；部署审计日志同步经 `RollingStore` 写入 `<MAINT_HOME>\logs\deploy-audit.jsonl` 与 `<MAINT_HOME>\releases\deployments.jsonl`。
