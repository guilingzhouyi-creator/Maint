# Agent 遥测、CLI、MCP 与治理契约文档

> [English](agent-telemetry-contract.md) · [简体中文](agent-telemetry-contract.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [Agent 导读](agent-guide.zh-CN.md) · [v4→v5 迁移指南](migrations/v4-to-v5.zh-CN.md)
>
> 最后验证：2026-12-27（`v5.3.1`）

本契约定义 **`Maint`**（`v5.3.1`）的命令行、无状态 MCP 接口、错误口径、OCap 治理规则与落盘格式。

---

## 1. 语义退出码、错误信封与全局标志

### 语义退出码
- `0`：系统健康或操作成功（`storage.system_volume_free` 达标且 `cleanableBytes <= 500 MB`）。
- `10`：治理约束失败（`verdict != HEALTHY`）、`cleanableBytes > 500 MB` 或契约检查未通过（`net-verify` / `docs-verify` / `verify-prod`）。
- `20`：缺少管理员权限（`E_REQUIRES_ADMIN`）、命中 `protected_prefixes` 安全拦截（`E_PROTECTED_PATH`）、工具未暴露（`E_NOT_EXPOSED`）、未附带 `--approve`（`E_APPROVAL_REQUIRED`）或鉴权/策略类 `GovernanceDenied`（`E_GOV_*`）。
- `30`：参数或配置无效（`E_INVALID_ARGS` / `E_INVALID_CONFIG`）、未显式确认 `--confirm-major` 升级、计划过期/篡改，或预算/CAS/输入类 `GovernanceDenied`。
- `130`：协作式取消令牌已触发（`E_CANCELLED`，`retryable: true`）。
- `1`：未捕获运行时、Win32、SQLite、互斥锁超时（`E_LOCK_TIMEOUT`，`retryable: true`）或外部命令异常（`E_RUNTIME` / `E_*`）。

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
- **Markdown 格式化**：`maint-cli/src/formatters/` 独占承担中立英文 Markdown 表格渲染（不支持 Markdown 的命令在传入 `--format md|human` 时显式报错，不再静默回退 JSON）。

---

## 2. 二进制分域与子命令总表

### 生产域 CLI（`maint.exe`）

| 能力域 | 核心命令与关键参数 | 职责说明 |
| :--- | :--- | :--- |
| **自发现与自省** | `init [--discover] [--force] [--network-mode ask\|managed\|skip\|preset] [--network-preset <NAME>] [--with-statistics \| --without-statistics]`、`capabilities`、`schema [cmd]` | 中立默认初始化、首次安装端口/网络栈公示、实时硬件/工具链能力感知 |
| **巡检与报告** | `audit [--scope quick\|full\|security\|network\|context] [--no-wsl] [--include-context] [--all-zones]`、`report <memory-file-cache\|storage-reclaim\|logs\|digest>`、`digest [--window ...] [--export-spec json\|openmetrics\|otlp]`、`context` | 亚秒级窄域与区域化体检、结构化英文 Markdown 表格与多卷趋势摘要（`byVolumeGib`）；高权限 `full` 覆盖 DriverStore/MSI 孤立包；`defenderExclusionPathsCount` 遵循 `Option<usize>` |
| **计划与隔离回滚** | `plan [--target clean\|autogc\|dedup\|sessions\|all] [--categories ...] [--reclaim-categories ...] [--dedup-root <PATH>] [--dedup-min-kib N] [--dedup-mode dry_run\|auto_by_volume\|refs_clone\|ntfs_immutable_hardlink] [--include-cold-seal] [--summary-only] [--max-steps N] [--out <FILE>] [--max-temp-days N]`、`plan purge [--older-than-days N]`、`apply --plan <FILE> [--approve]`、`rollback --plan <FILE>` | 30 分钟 TTL SHA-256 指纹可逆隔离（`<out_dir>/quarantine/<planId>/rollback.json`） |
| **清理、压缩与去重** | `clean [--categories ...] [--paths ...] [--max-temp-days N] [--wsl]`、`autogc [--include-git] [--include-dormant-scan] [--interleaved] [--all-zones] [--auto-compact-cold] [--ignore-hw-guard] [--watermark-mode gb\|pct]`、`dedup [--path <DIR>] [--min-kb 64] [--scan-backend auto\|mft\|worksteal] [--refs-clone]`、`governor [--once] [--wsl-only] [--inference-only]` | 4-Zone 护盘存储回收（含可选 `.git` 仓）、原生 Cargo 指纹图精剪、多卷 NTFS USN 与桶级缓存失效、WOF 香农熵/冷龄/实测回缩压缩、ReFS 共享区段校验与 NTFS 硬链接去重（`MftArenaIndex` + 64B 有序 BLAKE3 边索引）、Docker/WSL2 `VhdxCompact` |
| **配置、扩展与守护** | `config <domains\|inventory\|get\|schema\|validate\|diff\|doctor\|set\|patch [--merge-objects]\|reset-overlay\|split-local>`、`gov <presets\|inspect\|plan-apply\|apply\|rollback>`、`zones <list\|probe\|discover-autogc\|register-autogc\|unregister-autogc>`、`daemon <status\|reload>`、`tasks <status\|install\|uninstall\|register\|unregister\|run\|stop\|enable\|disable>`、`companion <status\|register\|remove\|pause\|resume\|logs\|sync\|stop\|topology\|circuit-reset>` | 统一 **8 目标** Draft 2020-12 `.local.json` 控制面（8 逻辑配置域）、声明式安全治理预设管理（`--preset <strict_noninteractive\|agent_sandbox\|headless_server\|microkernel_minimal>`、`--precondition-etag`）、动态 Zone/规则、热更新、单任务 COM 全生命周期与伴生服务监管 |
| **网络、运维与 MCP** | `net-verify`、`net-stacks <status\|register\|remove\|sync\|diff\|rollback\|env>`、`tz-probe [--deep]`、`docs-verify`、`doh <check\|ensure\|apply\|restore\|nudge\|status>`、`harden`、`uac-batch <--plan <FILE> \| flags>`、`deploy`、`verify-prod`、`releases <list\|show>`、`distill`、`token-ledger`、`manual <log\|snapshot\|archive>`、`sync-memory-bridge`、`mcp-serve [--profile core\|standard\|full] [--transport stdio\|http] [--role full\|prod_src_only\|tests_verify_only]` | 泛化代理/时区冲突探针、声明式网络栈与 `SnapshotRingStore` / SHA-256 进程别名同步、可选 DoH 守卫、白名单提权批处理、现网原子部署台账、4 线程并发无状态 stdio MCP `2026-07-28` |

### 开发与发版域 CLI（`maint-dev.exe`，独立 Crate `crates/dev/maint-dev`）
- `compat <inventory | audit | diff | gate>`（跨 `655+` 扫描文件强制执行 `COMPAT_REGISTRY` 到期、`ModuleSizeGate` 单文件 `<= 450` 行、形式化证明上界/分片登记与 `v5.0.0-strict-governance` 全零清理门禁）
- `bench [--record] [--ratchet] [--check-baseline] [--exe-path <BIN>] [--sandbox-only | --include-live-host-readonly] [--skip-micro] [--iterations N]`
- `review [--base <REF>] [--staged] [--with-mutants] [--with-coverage] [--sarif <FILE>] [--md <FILE>]`（自动 Diff 风险分级、`unsafe`/`#[allow]`/`.unwrap()` 审查、`ast-grep`、`compat diff`、可选变异/覆盖率门禁与 SARIF 2.1.0 / Markdown 输出）
- `stats [--limit <N>] [--since-ver <X.Y.Z>] [--out-md <FILE>]`（聚合全量发版档案与 `audit-ledger.jsonl` 累计统计、`sccache` 命中率与待收紧指标追踪）
- `docs-verify [--setup-dir <DIR>]`（校验全库 Markdown 无 BOM UTF-8、相对链接、零 `file:///` URI、双语一致性及表格/散文比例）
- `release [--bump-patch | --bump-minor | --bump-major --confirm-major | --set-version X.Y.Z | --keep-version] [--reuse-prebuilt-bins] [--follow-commits] [--run-bench] [--git-commit] [--git-tag]`（默认保守递进 **`PATCH`**；输出 `bumpClassification` 区分 `small` / `medium` / `large` 改动层级）
- `changelog <preview | sync | lint | lint-commit | notes | report>`（自动识别 `Added`/`Security`/`Fixed`/`Performance`/`Changed`/`Documentation`/`CI & Build` 分类、合并去重小节，并校验 `CHANGELOG.md` 与 `CHANGELOG.zh-CN.md` 双语一致性）
- `hotspot <size | deps | alloc | cpu | timings>`（零生产侵入的体积、依赖、DHAT 堆分配、CPU 追踪与编译耗时诊断，对齐 `112` 项 Schema v4 基准）
- `git <install-hooks | preflight [--full] [--verify-stamp] | push [--full] [--tag vX.Y.Z] [--approve]>`（校验 Annotated Tag 与 `Cargo.toml` 版本一致性、读写 `.git/maint-preflight-stamp.json` 并确保 Webhook 安全的单标签推送）

---

## 3. 严格无状态 MCP 服务端（`maint mcp-serve`，协议 `2026-07-28`）

- **动态裁剪门控**：`maint mcp-serve` 根据 `--profile core|standard|full`（默认 `standard`）、`policy.mcp.expose_mutation_tools` 与宿主能力动态注册工具面。
- **6 个物理正交聚类工具（`maint_protocol::mcp_contract`）**：`maint_observe`、`maint_telemetry`、`maint_remediate`、`maint_storage_policy`、`maint_control_plane`、`maint_extensions`。

- **严格无状态 `2026-07-28` 线协议规则**：
  - **免握手服务发现**：仅支持 `SUPPORTED_MCP_VERSIONS = ["2026-07-28"]`。彻底移除有状态初始化握手、服务端会话 ID 表与 `DELETE /mcp`（已退役的握手与日志级别方法返回 `-32601`；`DELETE /mcp` 返回 `405`）。客户端调用 `server/discover`（返回 `supportedVersions`、`resultType: "complete"`、`ttlMs`、`cacheScope` 与 `_meta["io.modelcontextprotocol/serverInfo"]`），可按需发起 `subscriptions/listen`（回发 `notifications/subscriptions/acknowledged`），并在每次请求的 `params._meta` 中携带官方命名空间字段 `io.modelcontextprotocol/{protocolVersion,clientCapabilities,clientInfo,extensions}`。
  - **HTTP 路由请求头与错误码**：`POST /mcp` 强校验 `MCP-Protocol-Version`、`Mcp-Method` 与可选 `Mcp-Name`，返回 `-32020`（`E_MCP_HEADER_MISMATCH`）、`-32021`（`E_MCP_MISSING_CAPABILITY`）、`-32022`（`E_MCP_UNSUPPORTED_VERSION`，附带 `supported`，如请求提供非空版本，还会返回去除首尾空白、脱敏并按 UTF-8 字符边界截断至最多 64 字节加 `...` 的 `requested`）或 `-32004`（`E_NOT_FOUND`）。`cacheScope` 严格为 `"public"` 或 `"private"`（绝不输出 `"session"`）。
  - **零重复载荷与多轮确认**：`tools/call` 的 `content[0].text` 仅放单行摘要（`<= 120 B`），完整强类型 JSON 仅放 `structuredContent`。响应标注 `resultType: "complete" | "task" | "input_required"`（`input_required` 在顶层返回 `inputRequests.confirm` 与 `requestState`，续传通过 `params.requestState` 与 `params.inputResponses.confirm`），支持 `tasks/update` 与 HMAC-SHA256 `requestState`（`mrtr_confirm.rs`）。
  - **按策略裁剪强类型 `$defs` Schema**：零裸 `{"type":"object"}` 参数（`expose_mutations=false` 时 `maint_remediate` 仅暴露 `plan` 参数；`OpenBusReadOnly` 时 `maint_control_plane` 仅暴露 `config.domains`/`config.get`）。`LimitedStringWriter` 仅校验一次 UTF-8（`1 MiB` stdio 行上限、`1.5 MiB` 载荷上限）。

### 各 Profile 暴露工具列表（6 大正交聚类）
- **核心只读集（`Core`，始终暴露）**：
  - `maint_observe`（`Core` 暴露 `action='audit'`，`Standard`/`Full` 解锁 `action='inspect'`）：执行指定 scope 体检（`quick|full|security|network|context`）并开放 `inspect` 目标（`capabilities`、`daemons`、`tasks`、`context`、`dedup`、`path_collisions`、`eventlog`、`extensions`、`tz_probe`、`docs_verify`、`token_ledger`、`probe_candidate`、`autogc_paths`、`net`/`doh_status`、`verify_prod`/`releases`）。
  - `maint_telemetry`：面向 Agent 的高精简（`compact=true` 默认）`logs|memory_file_cache|storage_reclaim|sessions|digest` 遥测摘要查询（规范时间窗 `24h|7d|14d|30d|calendar_week|custom`），严格遵守零 SVG/HTML/UI 渲染原则。
  - `maint_remediate`：统一 OCap 持证执行闭环。`action='plan'` 始终可用（30m TTL SHA-256 计划）；开启 `expose_mutation_tools = true` 后（默认 `dryRun=true`，需 `dryRun=false, approve=true`）解锁受线性 `GovernancePermit` 门控的 `apply_plan`、`rollback_plan`、`storage_reclaim`、`clean`、`dedup`、`governor` 与 `distill`，并守卫 `QUARANTINE_ROLLBACK_PROTECT_SECS = 1800` 回滚窗与 `<= 80%` 预算 FIFO 淘汰。
- **政策与控制面聚类**：
  - `maint_storage_policy`（受 `expose_mutation_tools = true` 门控；默认 `dryRun=true`，写入须显式 `approve=true`）：管理自定义 Zone、审计规则、存储回收路径、`wsl_clean`、磁盘预设与水位政策。
  - `maint_control_plane`（`Standard`/`Full`）：统一收敛 **8 目标** / 8 域配置平面（`config.{domains,inventory,get,schema,validate,diff,doctor,set,patch,reset_overlay}`；遗留 `config.migrate` / `0x042C` 已于 `v5.3.0` 移除）、声明式治理预设管理（`govPreset`、`govProfile`、`preconditionEtag`、`lastKnownGoodGeneration`）、网络栈 / DoH 管理、守护状态/热重载与 COM 计划任务生命周期。
  - `maint_extensions`（在 `Standard` 下按需暴露，或 `Full` 常驻暴露；只读模式下声明 `readOnlyHint: true`）：探测与管理可选组件、`companion_supervisors`、`agent_adapters`、会话生命周期规则与 `custom_measures`。
  - stdio 与 Open Bus `/mcp` 的 `tools/list` 均支持按 `cluster` 过滤与 `compact` 精简模式的渐进式发现。

### MCP Resources、模板与标准开放传输总线（无头纯数据平面）
- **Resources 与模板（`resources/templates/list`）**：开放总线注册 `16` 个规范 URI（`maint://protocol/catalog`、`maint://runtime/daemons`、`maint://config/{capabilities,domains}`、`maint://logs/health`、`maint://reports/audit-latest`、`maint://telemetry/{discovery,endpoints,snapshot,series,openmetrics,otlp-metrics,otlp-logs,push-stream,schema,asyncapi}`），stdio 另附配置与报告 URI（`maint://config/target/{policy,network,logging_policy,catalog_overrides,third_party_extensions,governance_profile,docs_contract,integrations}`、`maint://reports/{audit-history,autogc-latest,memory-file-cache,storage-reclaim}`、`maint://analytics/{sessions,sessions-ir,session-lifecycle}`）；`GET /mcp` SSE 推送通知（Open Bus HTTP 固定 `resources.subscribe = false`）。
- **标准化开放推送与抓取总线（`maintd-user`、`crates/engine/maint-bus` + `maint-observe::telemetry_digest`）**：有界 `analytics/push-stream.jsonl`（CNCF **CloudEvents v1.0.2** `specversion="1.0"`、严格 RFC 3986 绝对 URI `dataschema`，发射 `dev.maint.telemetry.{connected,digest.ready,audit.completed,gc.completed,config.reloaded,log.alert,overrun}.v1`）、可选回环 `127.0.0.1` HTTP/1.1（免鉴权 `/.well-known/{mcp,mcp.json,agent-card.json}`、无状态 `POST /mcp`）、`/metrics` **OpenMetrics 1.0**（规范 SI 单位 `bytes`/`seconds`/`ratio`/`usd`、`# EOF\n`、拆分 `maint_ai_cost_usd` 与 `maint_ai_cache_hit_ratio`、`maint_telemetry_push_last_latency_seconds`）、`/v1/otlp/{metrics,logs,traces}` **OTLP 1.x JSON**（动态 `os.type`、统一 `service.name: "maint"`、UCUM `By`/`s`/`1`、`system.filesystem.mountpoint`、无真实追踪数据时返回空 `resourceSpans`）、`/v1/telemetry/{discovery,health,snapshot,series,openmetrics,otlp-metrics,schema,openapi.json,asyncapi,stream}`（**AsyncAPI 3.1.0** 仅含异步流、缓存 OpenAPI 3.1）、`/v1/reports/{audit-latest,memory-file-cache,storage-reclaim,digest,audit-history,logs}`、`/v1/streams/{logs,audit-history}`、Windows 命名管道（`\\.\pipe\MaintTelemetryV1`）与 Fail-Closed `outbound_push.rs` Webhook/OTLP 推送。

---

## 4. `22` 项规范治理约束与状态存储清单

- **SSOT 双向同步**：`CONSTRAINT_SPECS`（`crates/engine/maint-observe/src/audit/rules.rs`）与 `GovernanceMatrix::default_baseline()`（支持 `catalog-overrides.local.json` 稀疏覆写）通过 `ssot_drift` 强制 1:1 同步，统一采用 `AccessTier`（`read_only`、`reversible_local`、`elevated_system`、`elevated_batch`）与 `Severity`（`info`、`low`、`medium`、`high`、`critical`）。
- **阈值解析**：所有阈值统一通过中立 SI/IEC `ThresholdsCfg::resolved_*` 与 `LoggingPolicy::resolved_uncompressed_log_warn_days` 解析：

| 域分类 | 规范规则 ID 与默认 `AccessTier` |
| :--- | :--- |
| **存储（`3`）** | `storage.system_volume_free` (`reversible_local`)、`storage.wsl_footprint` (`reversible_local`)、`storage.physical_disk_health` (`elevated_batch`) |
| **计算与显卡（`2`）** | `compute.cpu_pressure` (`read_only`)、`compute.gpu_health` (`read_only`) |
| **内存与内核池（`4`）** | `memory.pool_and_commit` (`elevated_batch`)、`memory.boot_baseline` (`reversible_local`)、`memory.process_anomalies` (`read_only`)、`memory.file_cache_efficiency` (`reversible_local`) |
| **网络与端口（`4`）** | `network.port_bands_disjoint` (`read_only`)、`network.port_exclusions_clear` (`elevated_batch`)、`network.loopback_binding` (`elevated_batch`)、`network.proxy_supervision` (`elevated_batch`) |
| **安全与提权卫生（`2`）** | `elevation.tasks_registered` (`elevated_batch`)、`elevation.scripts_guarded` (`reversible_local`) |
| **日志、助手、推理、WSL 与上下文（`7`）** | `logging.retention_and_compression` (`reversible_local`)、`agents.storage_bounded` (`reversible_local`)、`agents.distillation_ready` (`read_only`)、`inference.runtime_idle_clean` (`reversible_local`)、`wsl.idle_shutdown_active` (`reversible_local`)、`context.rules_bounded` (`read_only`)、`context.cache_hit_trend` (`read_only`) |

- **运行态唯一根目录（`%LOCALAPPDATA%/Maint/`，由 `DATASET_CATALOG` 统一纳管 `25` 项数据集）**：原子有界 JSONL `RollingStore<T>`（`reports/history-metrics.jsonl`、`reports/runtime-trend.jsonl`、`analytics/telemetry-digest-history.jsonl`、`analytics/push-stream.jsonl`、`logs/boot-snapshots.jsonl`（可选 `lastSampleAt` 幂等字段避免同一样本重复触发 `fsync`）、`reports/gc-ledger.jsonl`、Fail-Closed `DOM_TAG_GOV_RECEIPT_V5` SHA-256 哈希链 `logs/governance-decisions.jsonl` + RFC 6962 `FlatMerkleTree`、`logs/incidents/*.json`、`logs/companions/<stem>.log` EXT 隔离日志、`analytics/sessions/sessions-index.jsonl`、`analytics/sessions/sessions-ir.jsonl`）、`reports/audit-latest.json`、`reports/{telemetry-digest-latest.json,telemetry.prom,otlp-metrics-latest.json}`、`<MAINT_HOME>/config/`（含 `docs-contract.json`、`governance-profile(.local).json`、`integrations(.local).json`）与 `<out_dir>/config/third-party-extensions.json`、`state/{config-lkg,governance-profile-lkg,dedup-edge-cache-blake3.bin,scan-zones-cache.json,reload-trace.json,session-lifecycle-state.json,telemetry-push-token,daemon-*-state.json}`、`quarantine/plan-*` 与 `plans/*.json`、`backups/`、`.deploy-backup/`、`analytics/sessions/archives/*.maintpack`（仅支持流式 `MAINTPK3` `flate2`/`zlib-rs`）、`analytics/sessions/sessions-catalog.sqlite*` 与 `analytics/sessions/usage-ledger.sqlite*`（WAL + `STRICT, WITHOUT ROWID` 聚合表）。
