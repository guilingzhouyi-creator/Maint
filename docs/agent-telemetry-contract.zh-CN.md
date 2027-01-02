# Agent 遥测、CLI、MCP 与治理契约文档

> [English](agent-telemetry-contract.md) · [简体中文](agent-telemetry-contract.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [Agent 导读](agent-guide.zh-CN.md) · [v4→v5 迁移指南](migrations/v4-to-v5.zh-CN.md)
>
> 最后验证：2026-12-30（`v5.5.0`）

本契约定义 **`Maint`**（`v5.5.0`）的命令行、无状态 MCP 接口、错误口径、OCap 治理规则与落盘格式。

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
- **Resources 与模板（`resources/templates/list`）**：开放总线注册 `16` 个规范 URI（`maint://protocol/catalog`、`maint://runtime/daemons`、`maint://config/{capabilities,domains}`、`maint://logs/health`、`maint://reports/audit-latest`、`maint://telemetry/{discovery,endpoints,snapshot,series,openmetrics,otlp-metrics,otlp-logs,push-stream,schema,asyncapi}`），stdio 另附配置与报告 URI（`maint://config/target/{policy,network,logging_policy,catalog_overrides,third_party_extensions,governance_profile,docs_contract,integrations}`、`maint://reports/{audit-history,autogc-latest,memory-file-cache,storage-reclaim}`、`maint://analytics/{sessions,sessions-ir,session-lifecycle}`）。Open Bus HTTP 使用 `POST /mcp`，保留 `resources.subscribe = false`。
- **标准化开放推送与抓取总线（`maintd-user`、`crates/engine/maint-bus` + `maint-observe::telemetry_digest`）**：有界 `analytics/push-stream.jsonl`（CNCF **CloudEvents v1.0.2** `specversion="1.0"`、严格 RFC 3986 绝对 URI `dataschema`，发射 `dev.maint.telemetry.{connected,digest.ready,audit.completed,gc.completed,config.reloaded,log.alert,overrun}.v1` / `dev.maint.peer.wake.v1`）、可选回环 `127.0.0.1` HTTP/1.1（免鉴权 `/.well-known/{mcp,mcp.json,agent-card.json}`、无状态 `POST /mcp`）、`/metrics` **OpenMetrics 1.0**（规范 SI 单位 `bytes`/`seconds`/`ratio`/`usd`、`# EOF\n`、拆分 `maint_ai_cost_usd` 与 `maint_ai_cache_hit_ratio`、`maint_telemetry_push_last_latency_seconds`）、`/v1/otlp/{metrics,logs,traces}` **OTLP 1.x JSON**（动态 `os.type`、统一 `service.name: "maint"`、UCUM `By`/`s`/`1`、`system.filesystem.mountpoint`、无真实追踪数据时返回空 `resourceSpans`）、`/v1/telemetry/{discovery,health,snapshot,series,openmetrics,otlp-metrics,schema,openapi.json,asyncapi,stream}`（**AsyncAPI 3.1.0** 仅含异步流、缓存 OpenAPI 3.2.1）、`/v1/reports/{audit-latest,memory-file-cache,storage-reclaim,digest,audit-history,logs}`、`/v1/streams/{logs,audit-history}`、Windows 命名管道（`\\.\pipe\MaintTelemetryV1`）与 Fail-Closed `outbound_push.rs` Webhook/OTLP 推送。

---

### 遥测回放与迁移

| 调用方 | 约定 |
| --- | --- |
| MCP stdio 与 HTTP | 使用 `resources/read` 读取 `maint://telemetry/push-stream?afterSeq=41&limit=16`。仅返回 `maintseq > 41` 的完整 NDJSON 行。省略游标时从 0 开始，默认 64 条，允许 1 至 500 条，每页最多 2 MiB。 |
| 分页与错误 | 以上一页最后一行的 `maintseq` 续读。短页也可能触及字节上限，空页表示当前已读完。未知、重复、溢出或非十进制参数返回 `-32602`。单条超限或读取失败返回 `-32603`。 |
| stdio 实时通知 | 从连接建立时的末尾开始，每批最多 16 条。写出并刷新成功后确认游标。遇到非零游标后的缺口，先发含 `expectedSeq` 和 `observedSeq` 的警告。跨连接恢复请持久化已处理序号并主动回放。 |
| SSE 与 IPC | SSE 用 `Last-Event-ID` 或 `lastEventId`，`types` 为逗号分隔列表。IPC 的 `subscribe` 用数组。两端最多 32 个不重复的名字，每个最多 255 字节，大小写敏感。省略过滤条件可接收全部类型。 |
| 本地 IPC | `maint.pipe.ctrl.v1` 的 `replay` 请求传 `since` 和可选的 `limit`（1 至 256），按回复的 `lastSeq` 续读。过滤掉的记录也计入扫描位置。误用 `afterSeq` 会被拒绝。 |
| 事件与发现 | 发布时传完整名称，如 `dev.maint.telemetry.digest.ready.v1`。Webhook 可用单独的 `*`。默认数据模式 URI 对齐 `https://maint.local/schemas/telemetry-v1.schema.json`。从 `maint://telemetry/discovery` 获取完整目录和 `streamContracts`，从 `maint://telemetry/endpoints` 获取连接、认证与路由信息。 |
| 操作编号 | `control.config.sampling` 使用 `0x042D`。已退役的 `0x042C` 保留为空，不进行旧编号转换。 |

### Agent 工作流、探针发现和受控配置

以下为独立的 `tools/call` 参数。完整请求需加上会话使用的 MCP 版本元数据。先用 `tools/list` 的 `cluster=observe` 或 `cluster=control_plane` 和对应的 `action` 发现输入，使用 `compact=true` 省略输出规范。以上过滤与下述游标均为 Maint 扩展。

```json
{"name":"maint_observe","arguments":{"action":"capabilities"}}
{"name":"maint_observe","arguments":{"action":"workflow","steps":[{"op":"collect","probes":["memory","uptime"],"samples":3,"intervalMs":250},{"op":"config.generations"},{"op":"capabilities","after":"collect"}]},"task":{"ttl":30000}}
{"name":"maint_control_plane","arguments":{"action":"config.sampling"}}
```

| 契约 | 客户端行为 |
| --- | --- |
| `maint.capabilities.v1` | 标准或完整配置下读取当前角色、平台、传输和可用功能。只读 Open Bus 仅提供发现与单批采集，不开放工作流和采样配置。按主目录、输出目录、角色、权限和传输隔离缓存。 |
| `maint.probe.v1` | 读取 `probeSchema` 与 `probes`，只列出适配器支持且策略允许的项。名称、单位和来源稳定。发现不触发实际采样，也不保证文件存在。宿主字节数按十进制字符串处理，运行时间取整秒。 |
| `maint.workflow.v1` | stdio 的 `steps` 含 1 至 3 项。每种 `op` 最多一次，操作名即步骤 ID。`after` 可引用一个已排在前面的步骤，只有其状态为 `ok` 才执行。整组预检通过后才入队。 |
| 并发与预算 | `config.generations` 读取配置清单的四个代际计数，十进制字符串仅用于同一实例内比较。它可与独立的 `collect` 并行，各最多使用一个辅助线程。每个进程最多 4 个任务工作线程。多次采样要求异步任务，`samples` 为 2 至 8 时必须提供 50 至 1000 的 `intervalMs`。单次采集省略间隔。间隔按相邻开始时间计算，不保证实时调度。 |
| 结果与恢复 | 按请求顺序读取 `results`。采集 `data` 是按时间排列的批次数组。部分探针失败返回 `partial`，配置不可用返回 `unavailable`，依赖未满足返回 `skipped`。仅重提失败项及必要依赖，成功数据可保留。禁止嵌套、任意命令和写操作。 |
| `maint.stream.v1` | 在同一进程调用 `tasks/get` 时传入 `taskId`、`afterSeq=0` 和可选 `limit`（默认 1，最大 6）。响应的 `_meta["maint.stream.v1"]` 含 `frames`、`nextSeq`、`hasMore`、`gap`。以任务 ID 和序号去重。每个任务保留最近 6 帧，慢消费者不会阻塞生产者。游标超前返回 -32602。 |
| GUI 增量消费 | `item` 为一批读数，`progress` 含 `op` 和 `status`，`summary` 含 `ok`。用 `nextSeq` 继续。有缺口时以完成后的 `tasks/result` 补齐。没有更多帧仍须检查任务状态。取消用 `tasks/cancel`，取消和失败可无结束帧。进程退出或任务失效后需重新提交。 |
| `maint.config.v1` | `config.sampling` 仅同步开放给允许变更且角色为 full 的有效配置。仅修改日志本地覆盖中 `/telemetryDigest/refresh_interval_sec`，不会改变工作流采样间隔。先只传动作读 `revision`。再传 `expectedRevision` 和 `refreshSeconds`（60 至 86400，或 null 继承）预演。提交须显式传 `dryRun=false` 和 `approve=true`。 |
| 冲突与回滚 | 冲突 -32009 时重新读取并预演。回滚时用提交返回的 `revision` 和 `previous` 作为新的 `expectedRevision` 与 `refreshSeconds`，再次预演和审批。版本涵盖基础配置和覆盖内容，同一进程的此接口串行比较与写入。外部编辑器和其他写入路径没有共享事务锁，提交后应复读。 |

### 组合采集与按动作发现

`maint.observe.collect.v1` 是 Maint 自研只读契约。沿用 MCP 的 `tools/list`、`tools/call` 和 JSON-RPC 2.0。下面是两条独立的 stdio 消息。标准或完整配置可用，核心配置不开放。只读 Open Bus 支持同步采集。

```json
{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"cluster":"observe","action":"collect","compact":true}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"name":"maint_observe","arguments":{"action":"collect","probes":["memory","uptime","logs_health","digest"]}}}
```

| 阶段 | 消费规则 |
| --- | --- |
| 发现 | `cluster=observe` 配合 `action=collect` 是 Maint 的发现扩展。精简模式保留完整输入约束。去掉 `compact` 可取得输出 JSON Schema。按权限和传输分别缓存。 |
| 调用 | 参数仅含 `action` 和 `probes`。选择 1 至 4 个不同枚举，顺序即返回顺序。名称区分大小写。重复、嵌套调用、路径和审批参数在采集前以 -32602 拒绝。 |
| 异步 | 支持任务的 stdio 会话可在 `params` 下与 `arguments` 同级添加 `"task":{"ttl":30000}`。保存 `result.task.taskId`，同一服务进程内使用 `tasks/get`、`tasks/result`，必要时用 `tasks/cancel`。并发任务用独立请求 ID。 |
| 局部失败 | 读取 `structuredContent.results`。每项含 `probe` 和 `status`，仅 `ok` 有 `data`。其余状态为 `missing`、`invalid`、`unsupported`、`disabled`、`unavailable`。整体 `ok=false` 时可使用已成功项。 |
| 时序 | `sampledAtUtc` 为本批开始时间，`elapsedUs` 为单调耗时。最多一个辅助线程，创建失败则顺序执行。在探针之间检查取消。独立观测没有事务快照保证。 |
| memory | 物理内存总量与可用量为十进制整数字符串 `totalBytes`、`availableBytes`。Linux 校验 /proc/meminfo 单位、缺项和溢出。Windows 直接读取 GlobalMemoryStatusEx 字节值。 |
| uptime | `seconds` 为已完成的整秒。Linux 先校验小数部分再取整数。 |
| logs_health | `centralJsonlBytes` 是当前中央日志文件大小的十进制字符串。只读元数据，跳过目录遍历。 |
| digest | 只读有界缓存，返回 `generatedAtUtc`、`aiRequests` 和可空的 `auditHealthyPct`。检查生成时间后再使用。关闭遥测时，日志和摘要均返回 `disabled`。 |

组合采集不接受任意工具名或写入操作。配置修改仍由 `maint_control_plane` 独立预演和审批。持续更新使用遥测 SSE，GUI 按现有游标与缺口契约消费。

### Agent 与 GUI 的流式消费契约

从 `GET /v1/telemetry/discovery` 读取 `streamContracts` 与 `routes`。路由描述的是能力。调用前检查 `enabled`、`sseEnabled` 和 `auth`。客户端不得把令牌放进 URL。

| 用途 | 传输与版本 | 消费规则 |
| --- | --- | --- |
| 多个 Agent 并发读取日志或历史 | `streamsLogs` 和 `streamsAuditHistory`，Maint 自研 `maint.stream.v1` | 按换行切分 NDJSON。不要按 HTTP 分块切分。每页使用独立的 `X-Op-Id` 并校验 `X-Stream-Schema: maint.stream.v1`，各帧 `opId` 必须一致。 |
| GUI 增量刷新 | `streamSse`，遥测 SSE | 保存最近处理完成的事件 ID。重连首选 `Last-Event-ID`，其次为 `lastEventId`。遇到 `dev.maint.telemetry.overrun.v1` 时重新获取快照。 |
| 工具调用与进度 | `POST /mcp`，MCP `2026-07-28` | 客户端声明接受 JSON 与 SSE。进度与结果仅属于当前响应。HTTP 不接受 stdio 的取消通知。 |

HTTP 分页的每一帧含 `schema`、`frame`、`seq`、`ts`、`opId`、`payload`。以 `meta` 开始，随后是零个或多个 `item`，最后是 `summary`。序号从 1 连续递增。CLI 另可使用 `progress` 与 `error`，且 `stream_ndjson_batch` 摘要同样输出 `emitted`。

- **规范化体检摘要**：`schemaVersion: "maint.audit.summary.v1"`（嵌套 `triage.{constraintsPass,constraintsTot,anomalyCounts,anomalies,nextActions}` 与 `drives.{systemFreeGib,devFreeGib}`）。
- **零旧别名**：`autogc`、`runtime-trend` 与 `history-metrics` 统一为 `systemFreeGib` / `devFreeGib` 及 `constraintsPass` / `constraintsTot`。历史 `autogc` `*Gb` 摘要键（`totalReclaimableGb`、`reclaimableGb`、`dormantTotalGb`）按二进制 GiB（`1024^3`）计算并将 `-0.0` 归零为 `0.0`。
- **`autogc` 执行精度与卷对账（`v5.5.x`）**：`executed[].status` 区分 `EXECUTED`（`reclaimedMb > 0`）与 `NO_OP`（零字节回收且保留 `reclaimable*` 元数据）；`reconcile` 对比 `claimedReclaimedMib` 与 `devFreeDeltaMib` / `systemFreeDeltaMib`（大偏差时给出 `hint: "refs_deferred_or_concurrent_write"`）；`timingsMs` 补齐 `contextAuditMs` 与 `unattributedMs`；可选 `policy.autogc.cargo_build_total_cap_gb` 启用全局 `cargo-build` LRU 总预算裁枝。

仅在响应完整、`summary.payload.ok` 为真且 `emitted` 与条数相符时提交该页。若 `hasMore` 为真，将 `nextCursor` 作为日志的 `cursor` 或历史的 `afterSeq`。每页默认 100 条，最多 500 条。无效游标返回 400。

游标是当前视图内的偏移量，数据滚动时可能变化。中断时丢弃未完成页并重试。需要跨重连追踪变化时使用遥测 SSE。JSON 整页与 NDJSON 逐条响应共用脱敏规则。

`GET /mcp` 返回 405。原通知消费者应订阅 `/v1/telemetry/stream`，根据事件类型刷新对应资源。旧的 MCP 事件编号不能用于遥测续传。首次接入时先读取快照。

协议依据包括 [MCP 当前版本](https://modelcontextprotocol.io/specification/versioning)、[HTTP 传输](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)。

另见 [OpenAPI 3.2.1](https://spec.openapis.org/oas/v3.2.1.html#complete-vs-streaming-content) 与 [AsyncAPI 3.1.0](https://github.com/asyncapi/spec/releases/tag/v3.1.0)。

### 订阅、回放与恢复

| 通道 | 客户端约定 |
| --- | --- |
| 遥测 SSE | `Last-Event-ID` 优先，缺省才读 `lastEventId`。按十进制无符号 64 位整数原文处理。所选来源为空、重复、带符号或越界时，鉴权后返回 400 和 `E_INVALID_CURSOR`。游标 0 从保留的首条开始。 |
| 本地 IPC | 从 `streamContracts.ipc` 读取 `maint.pipe.ctrl.v1` 限制，另行检查端点是否可用。每条 UTF-8 控制命令以 LF 结束，LF 前最多 32768 字节。无效编码、超长或写入不完整将断开连接。 |
| `subscribe` | 传 `since` 从指定序号之后补读，每轮最多 64 条，无需等待下一次写入。服务端把超前游标限制到当前最新序号。`types` 为最多 32 个非空字符串，精确匹配，省略或空数组接收全部。无效命令保留原订阅。 |
| `replay` | 每次读取一页，`limit` 默认 64，限制在 1 至 256。提供独立 `traceId`。确认收到同一 `traceId` 的 `replayed` 后，用其 `lastSeq` 作为下一页 `since`。它包含被过滤的记录，即使实时订阅更靠前也不跳页。空页保持原游标。 |
| 缺口和重连 | 按未过滤的序列检查缺口。非零游标后发现缺口会先发 `overrun`，应更新快照。只保存已处理的游标，断线后重订并按 `maintseq` 去重。 |
| 控制限流 | 每个 IPC 会话单独使用 `push.rate_limit_rps`，发现字段为 `ipcControlRps`，突发上限为两秒额度。超额返回 `E_RATE_LIMITED`，按退避策略重试。实时事件不消耗控制额度。计数器为 `maint_openbus_ipc_rate_limited_total`。 |
| 监控 | `/metrics` 提供 `maint_openbus_ipc_write_failures_total` 和 `maint_openbus_sse_invalid_cursors_total`。计数按进程内总线实例累计，无客户端身份标签。 |

Linux 使用受信任的私有目录。已有套接字、符号链接或普通文件会阻止绑定。异常退出后，先确认旧监听器已停止，再由运维人员处理遗留套接字。

### 网络流量计数器

只读接口 `GET /v1/network/traffic` 在服务发现和 OpenAPI 中名为 `networkTraffic`。它沿用主机、来源、Bearer 和受众校验配置。

轮询使用独立的令牌桶，速率取推送配置。采样或限流响应带有 `Cache-Control: no-store`。

```json
{"ok":true,"schemaVersion":"maint.network.traffic.v1","rxBytes":1200,"txBytes":3400}
```

两个字节计数器均为无符号 64 位整数。请用无损 JSON 解码器读取。累计值包含虚拟接口、排除回环，溢出时返回 503。

设备变更可能使计数重置，同一流量可能在多层计入。此数据不能直接表示速率或去重后的有效载荷。接口不返回网卡标识和地址。

| HTTP | 含义 |
| --- | --- |
| 200 | 采样有效，包括真实零流量 |
| 401 / 403 / 405 | 认证、策略或请求方法未通过 |
| 429 | 超出采样限额，按 `Retry-After` 重试 |
| 501 | 平台不支持时返回 `E_NETWORK_TRAFFIC_UNSUPPORTED` |
| 503 | 采样失败返回 `E_NETWORK_TRAFFIC_UNAVAILABLE`，遥测停用返回 `E_SERVICE_DISABLED` |

- Linux 从当前网络命名空间读取[内核计数器](https://docs.kernel.org/networking/statistics.html)，样本超过 1 MiB、任一行的 16 列计数不完整或格式错误、回环行缺失或重复时拒绝返回总数。
- Windows 使用 [GetIfTable2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getiftable2) 并调用 `FreeMibTable` 释放表。
- 原有硬件摘要保留尽力采集的行为。

### 定时信息与受控配置

在服务发现中查找 `networkTrafficSample`，调用 `GET /v1/network/traffic/sample`。它与原始计数接口共用采样限额和授权校验。每个运行实例只保留最近一次带时间的样本，供所有调用方共享。读取原始计数不会推进该序列，也不会启动后台定时采集。

```json
{"ok":true,"schemaVersion":"maint.network.traffic.sample.v1","capturedAtUtc":"2026-12-29T08:00:01.000000001Z","probeDurationNs":40000,"ageNs":0,"reused":false,"rxBytes":"1200","txBytes":"3400","state":"delta","intervalNs":1000000000,"rxDeltaBytes":"200","txDeltaBytes":"400"}
```

| 状态 | 消费方式 |
| --- | --- |
| `baseline` | 启动、重新配置或原生采样失败后的首个样本，用作新基线。 |
| `delta` | 按十进制整数读取字节数字符串。字节增量除以 `intervalNs / 1e9`，得到单调时钟两次采样完成之间的每秒速率。 |
| `gap` | 间隔为零或超过上限。从当前样本重新计算。 |
| `counterDecrease` | 至少一个累计值下降，两个方向的增量均无效。其他接口的增长可能掩盖单个接口的重置。 |

仅 `delta` 包含间隔与增量。`reused=true` 时不重复计入序列。`ageNs` 是选取时的样本年龄，`probeDurationNs` 是原生调用耗时。已有采样在进行时可能收到 503 和 `E_NETWORK_TRAFFIC_BUSY`，应退避后重试。

在授权且已开放变更工具的 stdio MCP 会话内用 `maint_control_plane` 预演配置变更。只读 HTTP 配置不提供此写入权限。

```json
{"action":"config.patch","domain":"observability_logs","pointer":"/telemetryDigest/push/traffic","value":{"enabled":true,"max_age_ms":50,"max_interval_ms":30000},"dryRun":true,"approve":false}
```

默认启用，复用时间为 0，间隔上限为 30,000 毫秒。复用时间范围为 0–1,000 毫秒，必须小于间隔上限，间隔上限最大为 300,000 毫秒。停用时两个接口均返回 403。先核对生效配置和变更差异，授权写入还需显式传递 `dryRun=false` 和 `approve=true`。恢复原值也走同一流程。运行时重新加载时，单独修改这组参数会清空历史基线并保留监听端口。

OpenMetrics 提供 `maint_network_traffic_{reads,failures,reused,decreases}_total`。读取与失败次数覆盖两个接口的原生采集，复用和计数下降次数仅统计带时间的接口。

### 日志事件排序

中央 JSONL 与文本日志共用保留 9 位小数的 UTC 时间戳，读取端仍兼容旧的毫秒时间戳。有效分辨率取决于宿主时钟。

| 视图 | 排序与保留规则 |
| --- | --- |
| `recentWarnErrors` 与 `/v1/streams/logs` | 在扫描到的文件中按事件时间保留最新 25 条告警与错误。时间相同时优先展示后读到的记录。 |
| `lastByComponent` | 按事件时间选取每个组件的最新记录，兼容晚到记录和轮转文件。 |
| `warnErrorClusters` | 先按严重程度，其次按最新事件时间和签名排序，最多展示 15 个聚类。计数包含最近 25 条之外的匹配事件。 |
| `opTrace` | 按扫描顺序保留最多 40 条匹配记录。 |
| OTLP 日志 | `timeUnixNano` 以十进制字符串表示事件时刻。 |

JSON 与 NDJSON 消费者读取数据项的 `ts` 作为事件时间。外层帧的时间表示传递时刻。读取端先解码转义消息再脱敏。

### 通过原生 MCP 管理伴生服务

先用 `tools/list` 确认当前连接可用的工具。下面的 `tools/call` 参数用于预演 Linux 服务注册。请替换为真实的绝对路径，并先配置和启用引用的网络栈。

```json
{
  "name": "maint_extensions",
  "arguments": {
    "action": "upsert_companion",
    "dryRun": true,
    "companion": {
      "id": "worker",
      "start_command": "/opt/worker/bin/start",
      "stop_command": "/opt/worker/bin/stop",
      "network_stack_id": "internal",
      "readiness_checks": [
        {"kind":"heartbeat_file","path":"/run/worker/heartbeat","max_age_sec":30}
      ],
      "isolation": {"use_job_object":false}
    }
  }
}
```

- MCP 参数使用小驼峰命名，内嵌策略使用下划线命名。旧字段 `exe` 改用 `start_command`。提供 `network_stack_id` 或至少一条 `depends_on`。`tools/list` 输出紧凑 `CompanionSpec` 摘要（守住 36 KiB Schema 预算），调用期仍按完整闭对象校验字段与范围（`waitSec` 0–60、`lines` 1–500、`heartbeat_file.max_age_sec` 5–3600）。顶层 `id` 仅对消费 `id` 的动作校验。
- 本机 TCP 依赖可写为 `{"target":{"kind":"tcp_port_open","host":"127.0.0.1","port":8080},"required":true,"startup_only":false}`。进程依赖使用 `process_running` 和 `image`。
- `list_companions` 可传 `id` 和 `noLiveness:true` 跳过 HTTP 检查。结合 `platform`、`observedAtUtc`、`items[].outcome` 与 `probe` 判断状态。服务已禁用、已暂停或已配置的就绪信号全部离线时也会跳过 HTTP 检查；Windows `listen_socket` 模式不回退到主动 TCP 连接。跳过 HTTP 时无法证明业务健康。
- 用 `id` 和 0 至 60 秒的依赖等待时间 `waitSec` 预演 `sync_companion`。检查结果后，在现有策略和角色允许的范围内显式传入 `dryRun:false` 与 `approve:true` 才能执行。
- `pause_companion` 支持 `ttlSec`，可用 `resume_companion` 提前恢复。暂停文件使用 Unix 秒字段 `expiresAt`。仅有旧字段 `expires_at` 时保持暂停，需重新设置或显式恢复。
- 手动同步需要就绪端口、PID 文件、心跳或进程检查。部分就绪会阻止重复启动。配置了守护进程专用探针或平台不支持的必选依赖时，手动同步会拒绝执行。已禁用服务返回 `disabled`，空 `stop_command` 返回 `no_stop_command`，且不因缺失网络栈阻断或加载配置快照。
- `stop_companion` 运行已配置的停止命令。命令成功退出后仍需复查服务状态。提权运行时仅使用管理员定义的服务与网络栈。
- Linux 直接执行绝对路径。带空格的参数用 JSON 字符串数组编码后写入 `start_arguments` 或 `stop_arguments`。非 `detached` 命令失败时返回有界 `4 KiB` 脱敏 `stderr` 尾部。Windows 作业对象、随守护进程退出、CPU 或内存限制、进程别名会阻止 Linux 执行。
- Linux 探测兼容双栈与 IPv4 映射的 IPv6 监听，剥离 `/proc/<pid>/exe` 末尾的 ` (deleted)` 后缀，支持无斜杠 query 的回环 HTTP URL 并限制响应大小，不跟随重定向，暂不支持 TLS 与传输编码。编译诊断隐藏解析后的环境变量值。
- `companion_logs` 每文件可选 1 至 500 行，支持 `clusterErrors`。单次最多扫描 32 条规范化去重后的路径，每文件最多取末尾 256 KiB，编码前尾读文本总量上限为 2 MiB。聚类每文件最多使用最近 500 行。遇超长无换行单行（`> 256 KiB`）或并发读取截断时输出扫描受限告警。

### 只读探测项目缓存

使用 Standard 或 Full 配置。把[可选示例](../examples/presets/project-caches.json)中的 `targets.policy.project_cache_probe` 合入策略覆盖文件。
选择 `code_roots` 中已有的本机绝对路径。增加根目录可能改变其他维护功能的作用范围。探测器默认关闭，工具名和目录布局由配置提供。

以下是 `tools/call` 的参数。`rootIndex` 从 0 开始，每次只选一个已配置的根目录。`limit` 默认 100，范围 1 至 500。接口拒绝传入路径、临时规则或审批标志。

```json
{
  "name": "maint_observe",
  "arguments": {
    "action": "inspect",
    "target": "project_caches",
    "rootIndex": 0,
    "limit": 10
  }
}
```

1. 项目目录中须存在 `markers` 列出的至少一个普通文件，以及同级的 `artifact_dir` 目录。产物根下必须有 `evidence_files` 列出的全部普通文件。按名称精确匹配，不读取文件内容。
2. 省略 `partition_dir` 时评估整个产物目录。指定相对路径后，分别评估该路径下的每个直接子目录。示例覆盖 Cargo 调试构建的增量编译单元与 CMake 生成目录。
3. 按单元内文件和目录（含单元自身）的最新修改时间计算 `idle_days`。未来时间视为近期写入。空单元或逻辑字节数低于 `min_bytes` 的单元跳过。
4. `protect_if_present` 指定的名称可阻止项目、分区父目录或单一单元进入候选。保护标志和 `exclude_dirs` 忽略 ASCII 大小写。发现阶段不会继续进入配置的产物目录或排除目录搜索项目。
5. 排除保护前缀、GC 保护根和链接，候选不能包含受保护的后代路径。规则标识和产物目录名分别唯一。最多 64 条规则，每个规则名称列表最多 16 项。

判断空结果前先看 `complete`。目录项预算默认 50,000，协作式超时默认 2,000 毫秒，项目搜索深度 `max_depth` 默认 8 层。单次文件系统调用可能超过截止时间。
预算中断会设置 `stoppedBy` 为 `maxEntries` 或 `deadline`。读取失败计入 `skipped.incomplete`。未完成的单元不计入总量。`truncated` 表示行数上限截去了部分合格结果。
每条结果含根目录相对路径、命中的项目标记、证据文件、规则 ID、文件数、未写入天数与逻辑字节数，按字节数和未写入天数降序排列。硬链接可重复计数。
修改时间不能证明文件已无人使用。清理前仍需核实当前构建活动和所有权。此接口不提交删除计划，也不授予 AutoGC 清理权限。

项目产物识别参考 [Kondo](https://github.com/tbillington/kondo)，按龄筛选参考 [cargo-sweep](https://github.com/holmgr/cargo-sweep)。探测时不执行这两种工具。

#### 增量探测与占用证据

保留原有规则和根目录。下面是合入 `project_cache_probe` 的可选字段。默认关闭事件复用和两种精度检查。

```json
{
  "watch_ttl_ms": 5000,
  "max_watch_dirs": 2048,
  "snapshot_rows": 2048,
  "memory_budget_kib": 4096,
  "check_links": true,
  "watch_alias_policy": "reset_on_change",
  "check_active": false
}
```

- 规则可声明 `dependency_files`。这些项目同级输入文件必须全部存在，且都达到 `idle_days`。缺失或近期修改的输入计入 `skipped.dependency`。不解析构建脚本或推断完整依赖图。
- `check_links` 使用卷与文件标识。单元内多个硬链接只计一次 `uniqueBytes`，并以此检查 `min_bytes`。有链接指向该单元以外时整单元记入 `skipped.shared`。逻辑大小仍包含全部文件名，不代表可回收空间。
- `check_active` 同时启用链接检查并禁用监视复用。Linux 采样同用户可访问的文件描述符，Windows 检查拒绝共享读取的句柄。命中计入 `skipped.active`。无法据此排除其他用户、内存映射或采样之后的访问。
- `watch_ttl_ms` 取 0–30000，0 表示关闭；`max_watch_dirs` 取 1–4096。Linux 用 inotify 按单元索引目录；Windows 使用单句柄零线程 `ReadDirectoryChangesExW` 监视器（64 KiB 缓冲，自动回退 `ReadDirectoryChangesW`），最长在 `watch_ttl_ms` 内持有根目录通知句柄（期间根目录不可重命名或删除）。监视器通过 `LastChangeTime < armed_at_ft`（排除重解析点与云端脱水文件）过滤 NTFS 预监视目录时间惰性刷盘，并排空有界突发队列（最多 16 批 / 1,024 条事件）以按单元合并高频写入。
- `watch_alias_policy` 控制 Windows 在 `check_links=false` 时的增量行为：`"reset_on_change"`（默认，保守）保留静默命中但在写入时回退全扫；`"verify_dirty_unit"` 允许单单元增量刷新并在脏单元内对每个文件调用 `file_links` 校验，发现新建外部硬链接即作废增量复用。POSIX 因具备 O(1) `cheap_file_links` 始终启用增量刷新。
- Windows 未开启 `check_links` 时不会逐文件打开句柄（仅 `verify_dirty_unit` 局部刷新脏单元时按需核验），且 WOF/Dedup 压缩的普通文件不会被误判为链接。
- 目录结构改变、监视失效、事件积压、超出监视上限、局部复查不完整或观察到多链接文件时回退到全扫。事件可能延迟，局部复查不延长原始监视时限；需要最新证据时指定 `fresh`。
- `memory_budget_kib` 取 64–16384。它限制目录名、候选、链接表、监视索引与活动采样的累计估算分配量。`budgetBytes` 为本次计费值，与进程 RSS、内核监视器和序列化缓冲区分开。
- 盘点最多保留请求数量的候选。当窗口大于一行且排名键递增时使用队列，首次遇到乱序键时将原存储区转为堆。单行窗口直接使用堆。只为返回的候选复制规则证据。替换时复用路径缓冲区。分区中间目录仍检查所有保护标记。
- 启用扫描线程池的 POSIX 制品在单元根目录连续遇到 1,024 个普通文件后，每批可预读最多 256 项元数据。预读不跟随链接。调用线程负责其中一段，并按发现顺序处理结果。
- 分区数达到 256 时，初始批次包含 64 个分区，小分区可逐步扩至 96 个。每个并行分片复用一个遍历器，每个单元结束时重置计数。调用方复用计入预算的 1,024 字节相对路径缓冲区来排名。每次测量先检查整棵子树的保护范围，再按原路径读取元数据。采样记录只保存成功统计或该分区内可能出现的跳过计数。遇到未预期的跳过原因时，顺序重测对应分区。分区超过局部条目配额时，单独顺序重测该分区。采纳后续结果前仍会核对剩余全局预算，每批最多预读 4,096 个条目。频繁超出配额时减少同批分区数，提高每个分区的配额。遇到小分区可重新扩大批次。缩至每个线程一个分区且全部需要重试时，剩余分区改为顺序测量。只有按序采纳的结果参与计数和排名。
- 并发度取 `hardware_guard.max_scan_threads`、活动线程池上限和可用 CPU 数一半向上取整的最小值。策略上限设为 1 可关闭并行读取。配置 `resource_gc` 后，首次获取线程池前若检测到物理内存紧张，本次请求改用顺序读取。监视、局部刷新、链接或活动核算、保护标记、临时空间不足时同样保持顺序读取。两类临时缓冲区均计入 `budgetBytes`。
- Linux 按监视单元合并写事件，支持多个单元交替写入。单次读取达到 1,024 个事件、涉及超过 256 个不同单元、遇到未知监视标识或目录结构改变时触发全扫。即使 `check_links=false`，局部刷新也会检查可直接取得的链接数。过时的刷新不能覆盖新快照，只有未到期的监视才能直接命中。仅在刷新后的条目与相邻条目发生顺序变化时重新排序。
- 快照淘汰和监视撤销后，在注册表锁外释放资源。仅当同一工作目录存在更新的观测结果，且旧快照已配置预算时，回收线程才采样内存压力。
- `memoryBudget`、`activityUnavailable` 和 `changedDuringScan` 也会使 `complete=false`。不完整扫描不发布快照。结果只供观察，不能直接授权删除。

#### 分页、差量与异步事件

在上述 inspect 参数中加入 `cacheMode`。首次使用 `reuse` 建立监视，`fresh` 强制重扫。未指定任何扩展参数时仍执行一次性扫描。
`source` 为 `scan`（全扫）、`watch`（命中）、`refresh`（局部重算）或 `page`（已保存的页）。`scanMicros` 记录生成快照的扫描耗时，`elapsedMicros` 记录当前根的处理耗时。复用和翻页时访问计数为零。

1. 用 `snapshotId` 标识一次完整观察。进程最多保留 8 个快照，每个 60 秒，按工作目录、输出目录、配置、权限和根索引隔离。进程重启、配置变化或过期后收到 `-32602`，应从首页重建。
2. 有 `nextCursor` 时将它原样作为 `pageCursor`，保留 `rootIndex`，可调整 `limit` 和 `columnar`。续页不带 `cacheMode` 和 `afterSnapshot`。每页还受约 192 KiB 的行预算限制。
3. `snapshot_rows` 取 1–4096，默认 2048。`windowTruncated=true` 表示超出快照保留上限。不要据此推断未出现的路径已经消失。差量要求两次完整、未超上限的快照。
4. 用 `afterSnapshot` 指定旧快照。按相对路径应用 `upsert` 或 `remove`，完成所有分页后再推进本地快照 ID。移除事件仅表示不再符合探测条件。`columnar=true` 用 `columns` 描述数组行，按规则共享 `evidenceByRule`。
5. 批量使用 `rootIndices`，接受 1–4 个不重复的索引。结果按请求顺序逐根返回，预算和行数上限按根生效。不能同时指定单根索引、游标或旧快照。续页时改用单根请求。

以下为异步 `tools/call` 的 params。索引 0 和 1 均须已获配置。

```json
{
  "name": "maint_observe",
  "arguments": {
    "action": "inspect",
    "target": "project_caches",
    "rootIndices": [0, 1],
    "cacheMode": "reuse",
    "columnar": true,
    "limit": 10
  },
  "task": {"ttl": 30000}
}
```

用 `tasks/get` 传入 `taskId`、`afterSeq` 和 `limit` 读取 `_meta["maint.stream.v1"]`。每根计算完成后依次发布 meta、item 和 summary 帧。
按 `nextSeq` 续读。只保留最近 6 帧，`gap=true` 时使用 `tasks/result` 恢复当前页，避免应用残缺事件。取消使用 `tasks/cancel`。

原生 Windows 或 Linux 上用 `python benches/support/project_cache.py <maint 可执行文件> --rounds 500` 验证复用。加 `--mode fresh` 测全扫。
脚本生成临时目录并检查写入失效、排序和进程内存。首调包含进程初始化开销，未清空系统文件缓存。

### Git 仓库与回收证据

Standard 和 Full 可调用只读的 `maint_observe`。先将可信本地目录加入 `policy.code_roots`，在 `git_probe.root_indices` 中授权索引。
`git_probe.executable` 必须是可信 Git 可执行文件的绝对路径，放在探测目录之外。只授权可信仓库。请求不能指定路径、Git 参数或批准清理。

```json
{
  "jsonrpc": "2.0", "id": 1, "method": "tools/call",
  "params": {
    "name": "maint_observe",
    "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "progressToken": "inventory"},
    "arguments": {
      "action": "inspect", "target": "git_repositories", "rootIndex": 0,
      "columnar": true, "includeCaches": true, "chunkSize": 32, "limit": 100
    }
  }
}
```

- 每个根目录向下查找带 `.git` 目录的首层普通仓库，关联其登记的工作树。跳过裸库、独立的链接工作树入口、目录链接和保护路径。可用 `exclude_dirs` 排除目录名。
- `base_ref` 可指定完整的本地或远端跟踪分支，例如 `refs/heads/trunk`。省略时要求唯一的远端符号 HEAD。只读取本地证据，远端跟踪引用可能过期。
- `repo` 是 `repositories` 数组下标。`primary` 表示主工作树。`kind` 可为 `trunk`、`branch`、`orphanHistory`、`unborn` 或 `detached`。
- `relation` 为 `equal`、`merged`、`ahead`、`diverged`、`unrelated`、`unborn` 或 `unknown`。孤立历史表示与基准无共同祖先，无法推断创建命令。浅克隆证据不足时保持未知。
- `review` 的 `branch`、`worktree` 只是复核建议。要求已合并或等同、具备远端证据，且提交和分支活动均已超过 `stale_days`（默认 30 天）。活动年龄依据引用日志和干净工作树目录、指针的修改时间。
- `protected_branches` 传入本地分支短名。主工作树、锁定、有改动、有忽略文件或证据不足时为 `hold`。仓库级 `reviewRepack` 使用现有 Git GC 阈值。接口不会移除分支或工作树。
- `includeCaches` 默认关闭。启用时须配置 `project_cache_probe`，并遵循其 `snapshot_rows` 上限（不低于 500）。按路径归入最近的工作树，优先使用去重字节。不能直接将 `cacheBytes` 计作可释放空间。
- Git 默认限深 2、20,000 项、16 个仓库、1,024 个分支或工作树行、128 条命令、1,024 KiB 累计标准输出、5 秒。缓存探测另计预算。遇到不支持的配置或预算不足时检查 `complete`、`stoppedBy` 和 `cacheComplete`。
- 每页 1 到 500 行，另有行字节预算。列式结果按 `columns` 解码。将 `nextCursor` 原样作为下页 `pageCursor`，保持根目录与缓存选项一致。每页重新探测，摘要变化时从首页重试。动态内存样本不参与摘要。
- 带进度令牌的 stdio 调用在页面校验后通过 `notifications/progress` 的 `params._meta["maint.stream.v1"]` 发送 `meta`、`rows`、`summary`。块内 `offset` 从本页 0 开始。
- 每块 1 到 64 行，Git 默认 32 行。`project_caches` 显式传入 `chunkSize` 也可分块。异步调用使用上文的六帧回放窗口。最终结果包含整页，只需整页的客户端可省略进度令牌。

- 可选 `resource_gc` 默认在可用物理内存不高于 10% 时回收旧快照（每主目录保留最新项，默认预算 16,384 KiB）；压力下 `maintd-user` 最短每 90 秒收缩自身空闲池与工作集。
- Windows Governor 基于受监控数据卷移动平均预测增长（默认日增 `>= 12 GiB`、12 小时窗口）且仅调度安全缓存区回收；工作树移除须明确批准，并在 Git 状态检查前验证基准（`autogc.git_gc.base_ref`、`git_probe.base_ref` 或唯一远端符号 `HEAD`）、双向指针绑定、分支与提交。
- 可运行 `python benches/support/git_inventory.py <maint-binary>` 复测共享提交场景。

### 规则筛选与短生命周期 Agent

使用 Standard 或 Full 权限档。将下列片段合入已设置 `code_roots` 的策略。替换规则数组前，先按 ID 合并已有规则。
可用 `maint config patch --dry-run` 或已授权的 `maint_control_plane` 调用 `config.patch` 并设置 `dryRun=true`，检查差异后再审批。
探测只读，命中规则不会授予目录或分支删除权限。

```json
{
  "project_cache_probe": {
    "rules": [{
      "id": "objects", "markers": ["project.info"], "artifact_dir": "build",
      "evidence_files": ["cache.tag"], "protect_if_present": ["keep.lock"],
      "idle_days": 14, "min_files": 100, "max_file_bytes": 8388608
    }]
  },
  "resource_gc": {"snapshot_slots": 2, "snapshot_ttl_secs": 15, "snapshot_budget_kib": 4096}
}
```

```sh
maint config validate
maint inventory caches --describe
maint inventory caches --rules objects --columnar --limit 50 --chunk-size 16 --stream
maint inventory git --root-index 0 --include-caches
```

```json
{"name":"maint_observe","arguments":{"action":"inspect","target":"project_caches","cacheMode":"rules"}}
```

```json
{"name":"maint_observe","arguments":{"action":"inspect","target":"project_caches","cacheMode":"stateless","ruleIds":["objects"],"columnar":true,"limit":50,"chunkSize":16}}
```

- `--describe` 仅读取策略。用 `ruleIds` 或逗号分隔的 `--rules` 指定不重复的精确 ID。未选中规则的输出目录仍然是遍历边界。
- `min_files` 统计单元内普通文件，含该单元内的证据文件。任一文件超过 `max_file_bytes` 就排除整个单元。两个阈值均可省略，设置时须为正整数。
- CLI 缓存分页使用 `stateless`。保留筛选参数与模式，将 `nextCursor` 传给 `--cursor` 或 `pageCursor`。每次续页重新扫描并校验排序结果窗口的摘要。
  游标过期后从第一页重试。检查 `complete` 和 `windowTruncated` 确认覆盖范围。摘要不验证文件内容，也不授予写权限。
- 同一 MCP 进程重复读取可用 `fresh` 或 `reuse`。已保留快照续页时沿用相同规则选择，省略模式。
  每个工作目录可将快照保留量设为 1–8 份，时限为 1–60 秒。字节预算和进程共用的 8 个槽位都可能触发提前回收。无状态模式不支持快照差量。
- 按序消费 `maint.stream.v1` 的 NDJSON 载荷或 MCP 进度元数据。先读 `meta`，再读零或多块 `rows`，最后读 `summary` 的 `emitted` 和可选续页游标。
  上述调用默认每块 32 行。异步任务可以回放近期帧。遇到回放缺口就使用完整结构化结果，避免重复累计。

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
