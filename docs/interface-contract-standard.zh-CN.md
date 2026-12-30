# Maint 标准化接口与组件边界契约规范

> [English](interface-contract-standard.md) · [简体中文](interface-contract-standard.zh-CN.md) · [文档中心](README.zh-CN.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md) · [v4→v5 迁移指南](migrations/v4-to-v5.zh-CN.md)
>
> 最后验证：2026-12-30（`v5.5.0` / Rust Edition 2024）

本规范定义 `Maint` 工作区（共 `21` 个 Crate：`17` 个非开发 Crate + `4` 个开发 Crate）的严格分层依赖 DAG、原生 PAL 启动契约、OCap 线性持证门禁、强类型服务门面、`Operation IR` 单一事实源与跨协议错误信封标准。

---

## 1. 严格分层 DAG 与隔离矩阵

| 层级 | Crate 集合 | 核心职责 | 禁止依赖红线 |
| :--- | :--- | :--- | :--- |
| **L0 · 裸机核心与可移植领域层** | `maint-primitives`、`maint-data-core`、`maint-governance-core`、`maint-core`、`maint-data`、`maint-governance`、`maint-protocol` | 裸机 `#![no_std]` 原语（`AccessTier`、`Severity`、`ApprovalMode`、`SpscRingCursor`、`BinaryFuse8`、`EytzingerIndex`、`GermanString16`、`DdSketch`）、`binary_frame_v1`/CRC32C/`MAINT_COL1` 与 `KernelGovernancePdp`/`authorize_numeric`/`FlatMerkleTree`；中立 SSOT 覆盖层与 PAL Trait；25 项 `DATASET_CATALOG`（`SnapshotRingStore`）；协议契约（无状态 MCP `2026-07-28`、Draft 2020-12 `config_schema`、`open_bus_contract`、`operation_ir`、`LimitedStringWriter`） | 禁止 Win32/FFI Crate（`windows`、`windows-sys`、`winreg`）、`rusqlite`、`maint-dev`、`maint-testkit` |
| **L1 · 平台与存储层** | `maint-win32`、`maint-posix`、`maint-sessions` | 原生 Win32/NT/MFT/USN/PDH/WOF/VHDX/NVML/ICU/SOCKS5/SSE4.2 与 IPC 字面量适配（`maint-win32`）；`#![forbid(unsafe_code)]` POSIX 参考 PAL（`maint-posix`，使用工作区 `rustix`）；全仓唯一 SQLite（`rusqlite`）与 `MAINTPK3` 流式 Zlib 金库持有者（`maint-sessions`，仅依赖 `maint-core` + `maint-data-core`） | 禁止反向依赖 `maint-observe`、`maint-remediate`、`maint-ops`、`maint-cli`；`maint-sessions` 与 `maint-posix` 严禁依赖 `maint-win32` |
| **L2 · 读写分离引擎与开放总线层** | `maint-observe`（纯只读）、`maint-bus`（IPC/HTTP）、`maint-remediate`（持证变更） | **100% 纯只读**审计（`22` 项层级化约束）、能力探测、流式分析（`TrendPt <= 144 B`）与无头 DTO（零写盘/零 HTTP/零 MD/SVG）；零 Win32 回环 HTTP/1.1 + SSE + 无状态 `/mcp` + `outbound_push.rs`（`maint-bus`）；持证可逆处置（`reclaim_ledger.rs`、`clean`、`autogc`、`dedup`、`governor`、`plan_engine`） | 禁止直接引入 `rusqlite`（经由 `maint-sessions`）；`maint-observe` 与 `maint-bus` 严禁依赖 `maint-remediate`；`maint-bus` 严禁依赖 `maint-win32` |
| **L3 · 服务与控制面层** | `maint-ops` | 强类型 `services::{ObserveService, RemediateService, ControlPlaneService}`、`HostOpsRuntime`、无状态 MCP 后端（`mrtr_confirm`）、8 目标 Draft 2020-12 `config`（遗留 `migrate` / `0x042C` 已于 `v5.3.0` 移除）、显式报告写盘、`uac_worker`、`deploy`、`verify-prod` | 禁止反向依赖 `maint-cli`、`maint-dev` |
| **L4 · 瘦前端与守护层** | `maint-cli`、`maintd-user`、`maintd-sys` | 瘦 CLI（`parser/` + `args/` + `formatters/` Markdown）+ 4 线程并发 stdio MCP（`maint.exe`）；普通权限（`maintd-user`，`--skip-resource-guard`）与高权限（`maintd-sys`，`--apply-dns-over-https-check`）守护进程 | `maint-cli` 仅依赖 `maint-core` + `maint-protocol` + `maint-ops`；`maintd-user` 剥离 `maint-sessions`/`rusqlite`/`dedup`/`md-reports`；`maintd-sys` 排除 `maint-protocol`、`maint-observe`、`maint-remediate`、`maint-sessions`、`rayon` |
| **Dev 与形式化验证隔离域（非生产）** | `maint-dev`、`maint-testkit`、`maint-prof`、`maint-formal-proofs` | `maint-dev.exe`（`compat`、`bench`、`review`、`stats`、`hotspot`、`changelog`、`docs-verify`、`git`、`release`）、DST 仿真（`FaultInjectFs`/`VirtualClock`）、DHAT/Chrome 剖析与 `27` 项有界 Kani 证明（`3` 个 CI 分片） | 严禁链接进入生产 `src/` 或发布产物（`ProdSourcePurity`：生产 `src/` 零 `#[cfg(test)]`/`#[cfg(kani)]`） |

```text
maint-primitives ──▶ maint-core ──┬──▶ maint-protocol（无状态 MCP 2026-07-28, config_schema）
    │                     │       ├──▶ maint-data ◀── maint-data-core（25 项数据集）
    ▼                     │       ├──▶ maint-sessions ◀── maint-data-core（唯一 rusqlite，零 Win32）
maint-governance-core ────┼──────▶ maint-governance
                          │       ├──▶ maint-posix（#![forbid(unsafe_code)]）
                          │       └──▶ maint-win32 ◀── maintd-sys（高权限守护）
                          │                 │
                          ├─────────────────┴──▶ maint-observe（100% 纯只读；零写盘/HTTP/MD）
                          │                          ├──▶ maint-bus（HTTP/SSE/outbound_push；零 Win32）
                          │                          └──▶ maint-remediate（持证读写 + reclaim_ledger）
                          │                                    │
                          └──────────────────▶ maint-ops ◀─────┴── maint-bus / maint-sessions / maint-governance
                                                   │
                                                   ▼
                                           maint-cli（`maint.exe`：parser/ + args/ + formatters/）
```

---

## 2. 原生 PAL 启动初始化契约

- 所有 Windows 二进制入口（`maint.exe`、`maintd-user.exe`、`maintd-sys.exe`、`maint-dev.exe`）在执行探测、互斥锁或文件系统遍历前，必须完成原生 Win32 PAL 注册。
- `maint-cli` 在启动阶段统一调用 `maint_ops::services::init_host_runtime()`，一次性注册 `maint_win32::init_win32_pal_ports()` 与 `maint_remediate::init_remediate_hooks()`。
- 验证不变量：在 Windows 生产运行态中，`maint_core::is_native_pal_initialized()` 必须返回 `true`，且 `maint_core::platform_ports().backend == PalBackendKind::Win32Native`（离线确定性测试替身隔离存放于 `maint-testkit` 与外部 `crates/*/*/tests/`）。

| PAL Trait（`maint-core::pal`） | 原生实现（`maint-win32`） | 典型消费方 |
| :--- | :--- | :--- |
| `FileSystemPort` | `Win32KernelFsPort` | `maint-remediate::clean`、目录与物理体积遍历 |
| `LockPort` | `Win32LockPort` | 跨进程命名互斥锁守卫 |
| `KernelPathProbePort` | `Win32KernelProbePort` | 文件占用检测、物理大小 stat、受限命令采集 |
| `ClockPort` | `SystemClockPort` | 单调时钟与 UTC 时间戳 |

---

## 3. 强类型服务门面与 `ServiceEnvelope<T>`

`maint-ops::services` 在 `crates/engine/maint-ops/src/services/mod.rs` 定义三类域服务 Trait，并由 `HostOpsRuntime` 统一承载，确保 `maint-cli` 永不绕过业务边界直连底层 Crate：

| 服务 Trait | 权限边界 | 精确 Trait 方法列表 |
| :--- | :--- | :--- |
| `ObserveService` | `read_only` | `capabilities`、`net_verify`、`tz_probe`、`docs_verify`、`daemon_status`、`sample_live_memory_file_cache` |
| `RemediateService` | `reversible_local` | `apply_plan`、`rollback_plan`、`run_dedup` |
| `ControlPlaneService` | 控制 / 配置 / 治理 | `daemon_reload`、`config_domains`、`config_inventory`、`gov_presets`、`gov_inspect`、`gov_plan_apply`、`gov_apply`、`gov_rollback` |

所有结构化服务响应统一遵循 `maint_protocol::ServiceEnvelope<T>`（涵盖由 `SecurityGovernanceProfile` `schemaVersion = 5` 驱动的 `maint.control.governance.{presets,inspect,plan_apply,apply,rollback}.v5`）：

```json
{
  "schema": "maint.observe.audit.v1",
  "ok": true,
  "opId": "op-...",
  "traceId": "tr-...",
  "generatedAtUtc": "2026-12-19T00:00:00Z",
  "data": {}
}
```

---

## 4. 统一 Operation IR 与跨协议错误对齐

- **Operation IR 单一事实源**：`maint_protocol::operation_ir::OPERATION_REGISTRY` 将逻辑操作 `id` 绑定到 CLI 命令/子命令、无状态 MCP（`2026-07-28`）工具/动作、开放总线 HTTP 路由（强制校验与 `OPEN_BUS_ROUTES` 对齐）、`AccessTier`（`read_only`、`reversible_local`、`elevated_system`、`elevated_batch`）、审批标记、流式能力与 Schema 标识。
- **OCap 线性授权与哈希链账本**：所有写入变更统一路由经 `GovernanceKernel::authorize_with_runtime` / `authorize_and_consume_with_runtime`（`maint-governance`），强制校验 `PrincipalContext`、`BlastRadiusBudget`、Kleene 三值格 `PolicyEffect::combine_forbid_overrides`、CAS 先决校验、`IdempotencyLedger`、直接封装 `KernelPermit` 的线性 `GovernancePermit`（`consume_for_execution_checked` 拒绝 `dry_run`）、`Policy::cached_fingerprint`、单趟 `verify_chain_only` / `verify_chain_with_merkle` 及可配置落盘模式 `GovernanceLedgerFlushMode`（`SyncStrict` / `HybridTiered`），写入 `governance-decisions.jsonl`（`DOM_TAG_GOV_RECEIPT_V5`）并由 RFC 6962 `FlatMerkleTree` 校验。
- **因果链路透传**：每次 CLI、MCP 与 Open Bus 请求均绑定 `ExecutionContext` / `TraceContext`（`trace_id`、`parent_op_id`），并将 `traceId` 与 `opId` 自动透传至 `MaintErrorEnvelope` 与结构化日志。
- **标准错误分类矩阵**：`MaintError`（`maint-core::error`）确定性映射至语义退出码（`0|1|10|20|30|130`）、`MaintErrorEnvelope` 与 MCP JSON-RPC 错误：

| `MaintError` 变体 | 退出码 | `errorCode` | 可重试 | 触发条件 |
| :--- | :--- | :--- | :--- | :--- |
| `Io` / `IoPath` / `Json` / `Win32` / `Database` / `ExternalCommand` | `1` | `E_IO` / `E_JSON` / `E_WIN32` / `E_DATABASE` / `E_EXTERNAL_CMD` | 否 | 未捕获 I/O、JSON、Win32、SQLite 或子进程异常 |
| `LockTimeout` | `1` | `E_LOCK_TIMEOUT` | 是 | 跨进程命名互斥锁竞争超时 |
| `VerdictFailed` | `10` | `E_VERDICT_FAILED` | 否 | 合规约束裁决未达标（`verdict != HEALTHY`）或契约审计失败 |
| `RequiresAdmin` / `ProtectedPath` / `MethodNotExposed` / `ApprovalRequired` | `20` | `E_REQUIRES_ADMIN` / `E_PROTECTED_PATH` / `E_NOT_EXPOSED` / `E_APPROVAL_REQUIRED` | 否 | 缺少提权、命中保护路径、档位未暴露或未带 `--approve` |
| `GovernanceDenied`（鉴权/策略拒绝类） | `20` | `E_GOV_*`（`GovernanceErrorCode`） | 否 | 权限层越权、保护前缀、子进程拦截、句柄吊销或防降级拒绝 |
| `InvalidConfig` / `GovernanceDenied`（输入/预算/CAS 类） | `30` | `E_INVALID_CONFIG` / `E_GOV_*` | 否 | 配置/参数/JSON 非法、爆炸半径超限、ETag 冲突或令牌过期 |
| `Cancelled` | `130` | `E_CANCELLED` | 是 | 协同取消令牌已触发 |

---

## 5. 自动化架构与发布门禁

| 门禁项 | 执行命令 | 强制守护的不变量 |
| :--- | :--- | :--- |
| **AST 边界扫描** | `ast-grep scan --error` | 禁止 `maint-cli` 跨层导入、禁止 `maint-sessions` 外直用 `rusqlite`、禁止可移植 Crate 混入 Win32 FFI、禁止无头路径输出 HTML/SVG、禁止简写/个人路径绑定、禁止手工别名匹配与冗余 UTF-8 预检、禁止壳进程调用 |
| **兼容、模块体积与隔离门禁** | `just isolation-audit` | 跨 `655+` 文件 Crate 依赖树隔离、`ModuleSizeGate`（单文件 `<= 450` 行、零无条件 `#[allow(dead_code)]`）、`cargo machete`、零未登记别名、生产 `src/` 零测试/Kani、`maint-cli` 零残留 `maint_dev` |
| **跨协议对齐与形式化验证** | `just contracts` · `just kani-check` | `OPERATION_REGISTRY` 路由/工具对齐、`22` 项约束一致（`ssot_drift`）、`docs-verify`、`changelog lint`、Miri Tree Borrows 与 `27` 项有界 Kani 证明（`3` 个 CI 分片、100% 显式 `#[kani::unwind]`） |
| **体积与六维 SLA 门禁** | `just size-gate` | 分包隔离构建（`maint`、`maintd-user`、`maintd-sys`）、PE32+ 校验与 112 项 Schema v4 `benches/baseline.json` SLA |
