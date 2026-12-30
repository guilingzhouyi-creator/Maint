# AI Coding Agent 仓库导读手册

> [English](agent-guide.md) · [简体中文](agent-guide.zh-CN.md) · [文档中心](README.zh-CN.md) · [根目录 `AGENTS.md`](../AGENTS.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md) · [v4→v5 迁移指南](migrations/v4-to-v5.zh-CN.md)
>
> 最后验证：2026-12-30（`v5.5.0`）
>
> 帮助首次接入 **`Maint`** 的 AI Coding Agent 与无状态 MCP（`2026-07-28`）客户端快速摸清：**产品定位、21 Crate 依赖 DAG、安全只读探测路径，以及必须遵循的工程红线**。

---

## 1. Maint 为 Agent 解决了什么？

- **低开销确定性宿主观测**：用纯 Rust Win32/NT 探测替代冷启动缓慢的 PowerShell/WMI 脚本，亚秒级掌握内存池、GPU 显存、Dev Drive、4-Zone 磁盘水位、孤立驱动/MSI、伴生服务与网络栈状态。
- **OCap 持证与可回滚自动化边界**：全线 CLI 与无状态 MCP（`2026-07-28`）接口输出标准 JSON/JSONL 与语义退出码（`0|1|10|20|30|130`），默认干跑，任何写入都必须显式 `--approve`、消耗线性 `GovernancePermit`（`consume_for_execution_checked`）、通过 3 值 Kleene 策略校验，支持通过 `maint gov <presets|inspect|plan-apply|apply|rollback>` 切换声明式治理预设，并受 30 分钟回滚保护隔离箱与 25 项 `DATASET_CATALOG` 预算约束。

---

## 2. 快速看清代码地图

### 四个二进制职责

| 二进制产物 | 适用场景 | 核心命令与边界 |
| :--- | :--- | :--- |
| **`maint.exe`** | 生产主 CLI、8 目标配置与治理预设、可逆清理、伴生服务、网络栈与无状态 MCP | `init`、`capabilities`、`schema`、`audit`、`config`、`gov`、`digest`、`plan`、`apply`、`rollback`、`autogc`、`clean`、`dedup`、`distill`、`zones`、`daemon`、`tasks`、`companion`、`net-stacks`、`tz-probe`、`report`、`mcp-serve`、`deploy`、`verify-prod`、`docs-verify`、`releases` |
| **`maint-dev.exe`** | 独立非生产开发工具与验证 Crate（`maint-dev`、`maint-testkit`、`maint-prof`、`maint-formal-proofs`） | `compat`、`bench`、`review`、`stats`、`hotspot`、`docs-verify`、`release [--reuse-prebuilt-bins]`、`changelog`、`git`、DST 仿真与 `27` 项有界 Kani 证明（`3` 个 CI 分片） |
| **`maintd-user.exe`** | 无窗口普通权限守护进程（`default-features = false`，不含 `md-reports`） | 常驻巡检（`--skip-resource-guard`）、`RuntimeGovernor`（`EcoQoS`、原生 LFH 调优）、ReFS `RefsDirWatcher`、`companion_loop`、`EXT` 日志、开放总线（`maint-bus` + `outbound_push`）、`--bg-exec` |
| **`maintd-sys.exe`** | 无窗口高权限守护进程（拆分自 `cli`/`state`/`rescue`/`main`） | 可选代理/DoH 守卫、已验证编译网络配置 SHA-256 热感知、低优 Standby 清理、`--apply-dns-over-https-check` |

### Crate 依赖拓扑（`17` 个非开发 Crate + `4` 个开发 Crate = `21` 个 Crate）

```text
maint-primitives <── maint-core <──┬── maint-protocol（无状态 MCP 2026-07-28 + Draft 2020-12 config_schema）
    │                     │        ├── maint-data <── maint-data-core（25 项数据集、SnapshotRingStore）
    ▼                     │        ├── maint-governance <── maint-governance-core（OCap PDP + Merkle）
maint-governance-core     │        ├── maint-sessions <── maint-data-core（唯一 rusqlite、MAINTPK3）
                          │        ├── maint-posix（#![forbid(unsafe_code)] POSIX PAL）
                          │        └── maint-win32（Win32/NT/IPC 字面量）<── maintd-sys
                          │                 │
                          ├─────────────────┴──▶ maint-observe（100% 纯只读 DTO，零写盘/零 HTTP/零 MD）
                          │                          ├──▶ maint-bus（HTTP/1.1、SSE、/mcp、outbound_push；零 Win32）
                          │                          └──▶ maint-remediate（持证读写、reclaim_ledger）
                          │                                    ▲
                          └────────────────── maint-ops ◀──────┴── maint-bus / maint-sessions / maint-governance
                                                 ▲
                                                 └── maint-cli（`maint.exe`：parser/ + args/ + formatters/）
```

- **有界池、流式统计（`DdSketch`/`CUSUM`）、`AccessTier`/`Severity`/`ApprovalMode`、`PathPrefixTrie`、中立 `Policy`、PAL**：`crates/core/maint-primitives/src/`、`crates/domain/maint-core/src/`。
- **裸机帧与 25 项数据集（`DATASET_CATALOG`、`SnapshotRingStore`、`binary_frame_v1`、`MAINT_COL1`）**：`crates/core/maint-data-core/src/`、`crates/domain/maint-data/src/`。
- **线性 `KernelPermit`/`GovernancePermit`、Kleene PDP、CAS/预算/幂等账本与 SHA-256 `governance-decisions.jsonl`**：`crates/core/maint-governance-core/src/`、`crates/domain/maint-governance/src/`。
- **协议契约（`mcp_contract`、`config_schema`、`open_bus_contract`、`operation_ir`、`ServiceEnvelope`、`LimitedStringWriter`）**：`crates/domain/maint-protocol/src/`。
- **Win32/NT/IPC 原生实现与 POSIX 参考 PAL**：`crates/platform/maint-win32/src/`、`crates/platform/maint-posix/src/`。
- **AI 会话脱敏/蒸馏、`usage-ledger` SQLite FTS5、配置驱动适配器、`MAINTPK3` 流式 Zlib 金库**：`crates/domain/maint-sessions/src/`。
- **100% 纯只读审计（`22` 项层级化约束）、`storage_reclaim`、`memory_file_cache` 与无头 DTO（零写盘/零 HTTP/零 Markdown）**：`crates/engine/maint-observe/src/`。
- **解耦开放总线 HTTP/1.1、WHATWG SSE、`outbound_push.rs`、`/.well-known/*`、OpenAPI 3.2.1 与无状态 `/mcp`**：`crates/engine/maint-bus/src/`。
- **持证可逆变更执行器（`reclaim_ledger.rs`、`autogc`、`clean`、`dedup`、`governor`、`plan_engine`、`wsl_clean`）**：`crates/engine/maint-remediate/src/`。
- **强类型服务门面（`services/`）、8 目标 `config`（`migrate` 已于 `v5.3.0` 移除）、`net_stacks`、`uac_worker`、`deploy`/`verify-prod`、`mcp/`**：`crates/engine/maint-ops/src/`。
- **瘦 CLI 前端（`maint.exe`，`parser/`、`args/`、`formatters/` 英文 Markdown 格式化器，仅依赖 `maint-core`/`maint-protocol`/`maint-ops`）**：`crates/apps/maint-cli/src/`。
- **守护进程与非生产验证工具**：`crates/apps/{maintd-user,maintd-sys}/src/`、`crates/dev/{maint-dev,maint-testkit,maint-prof,maint-formal-proofs}/`。

---

## 3. Agent 推荐操作流

### Step A — 首轮永远先走只读探测（`read_only`）

1. 先调 `maint --home <MAINT_HOME> capabilities --format json`（或读 MCP `maint://config/capabilities`）摸清磁盘、Dev Drive、GPU、当前网络预设与 AI 存储。
2. 跑一次轻量体检：`maint --home <MAINT_HOME> audit --scope quick --no-wsl --agent-summary`（或按需查 `network` / `security` / `context`）。
3. 查历史趋势与日志用 `maint report <memory-file-cache|storage-reclaim|logs|digest>`、`maint digest` 或 MCP `maint_telemetry`，避免无谓重扫硬盘。
4. 查改全部 **8 个 Draft 2020-12 配置目标**（`policy`、`network`、`logging_policy`、`catalog_overrides`、`third_party_extensions`、`governance_profile`、`docs_contract`、`integrations`，映射 8 个逻辑域）走 `maint config <domains|inventory|get|schema|validate|diff|doctor|set|patch|reset-overlay|split-local>` 或 MCP `maint_control_plane`（受保护前缀始终锁定，配置备份统一落入 `<out_dir>/backups/config`）。

### Step B — 严守网络中立与分权边界

- 新主目录默认在 `config/network(.local).json` 保持 `network.profile.enabled = false`（`neutral`），并通过 `capabilities.networkDisclosure` 公示现有监听端口。未经用户明确确认不要强开预设，可选外部配置见 [`examples/presets/`](../examples/presets/neutral.json)，或走 `init --network-mode`、`maint_control_plane(action='net.*')`、`maint net-stacks`、`maint tz-probe [--deep]`。
- 写入 `<out_dir>/config/third-party-extensions.json` 的用户态伴生服务和网络栈仅在普通权限下生效，且拦截 Shell 跳板与核心 `\Maint-*` 覆盖；高权限 `maintd-sys.exe` **绝不读取用户可写文件**，只消费管理员授权编译的网络配置制品。

### Step C — 变更一律走可逆计划流（`reversible_local` -> `elevated_batch`）

1. **生成计划（`read_only`）**：`maint --home <MAINT_HOME> plan --target clean|autogc|dedup --out <plan.json>`。
2. **确认后执行（`reversible_local`）**：加 `--approve` 执行（`maint apply --plan <plan.json> --approve`），目标迁入 `<out_dir>/quarantine/<planId>/` 并留存 `rollback.json`。
3. **随时回滚**：`maint --home <MAINT_HOME> rollback --plan <plan.json>`。
4. **管理员动作（`elevated_batch`）**：严格经由白名单化的 `maint uac-batch` / `UacPlan`，严禁临时拼接提权 PowerShell。

---

## 4. 修改源码常见踩坑

- **把开发/测试代码写进生产 `src/` 或在 `maint.exe` 找开发命令**：开发工具独占于 `maint-dev.exe`，测试替身/DST/剖析与 `27` 项有界 Kani 证明（`3` 个 CI 分片）严格隔离于 `crates/*/*/tests/`、`maint-testkit`、`maint-prof` 与 `maint-formal-proofs`（生产 `src/` 零 `#[cfg(test)]`/`#[cfg(kani)]`；新增 `#[kani::proof]` 须配显式 `#[kani::unwind(...)]` 并登记至 CI 分片）。
- **向 `maint-observe` 写入落盘、HTTP 或 Markdown/SVG 代码**：`maint-observe` 严格纯只读无头化；Markdown 格式化收口在 `maint-cli/src/formatters/`，出站推送收口在 `maint-bus/src/outbound_push.rs`，台账写入收口在 `maint-remediate/src/reclaim_ledger.rs`。
- **突破 `ModuleSizeGate` 或无理由抑制 Lint**：受管模块化目录严守单文件 `<= 450` 行与零无条件 `#[allow(dead_code)]`，所有受控抑制必须紧邻 `// ALLOW_REASON:` 注释。
- **拉起脚本解释器跳板或绕过 `GovernancePermit`**：`DISALLOWED_SHELL_EXECUTABLES` 静态拦截脚本解释器（`cmd`/`powershell`/`pwsh`/`python*`/`node*` 等），全部写路径须经线性 `GovernancePermit` 验权并落盘 `governance-decisions.jsonl`。
- **新增兼容别名、双读回退或遗留缩略名称**：`v5.0.0-strict-governance` 已把 `max_serde_aliases`、`max_cli_aliases` 与 `max_dual_read_fallbacks` 全锁为 `0`，并强制执行 `PROTOCOL_SUNSET_SCHEDULE`（`maint config migrate` 已于 `v5.3.0` 移除，详见 [v4 到 v5 迁移指南](migrations/v4-to-v5.zh-CN.md)）。请跑 `maint-dev compat gate` 核验。
- **使用 `.unwrap()` / `.expect()` / `panic!()`**：全工作区编译红线直接 `deny`，且 `16` 个非开发 Crate 强制启用 `#![forbid(unsafe_code)]`。
- **硬编码个人路径或放宽基线 SLA**：本机特定配置写进 `*.local.json` 或 [`examples/presets/`](../examples/presets/neutral.json)；遇到慢路径必须优化代码而不是调大 `benches/baseline.json` 阈值；修改规则时务必同步 `CONSTRAINT_SPECS` 与 `GovernanceMatrix::default_baseline()`（由 `ssot_drift` 把关）。

---

## 5. 专题技术文档导航

| 想了解的问题 | 推荐阅读 |
| :--- | :--- |
| 如何将 `v4.x` 配置、脚本与 MCP 客户端迁移至 `v5.0.0`？ | [`migrations/v4-to-v5.zh-CN.md`](migrations/v4-to-v5.zh-CN.md) |
| 中立默认、8 配置目标、网络栈与泛型内核池如何工作？ | [`config-driven-architecture.zh-CN.md`](config-driven-architecture.zh-CN.md) |
| 分权守护进程、MFT FRN、USN、WOF、VHDX 与 SIMD 实现细节？ | [`win32-kernel-internals.zh-CN.md`](win32-kernel-internals.zh-CN.md) |
| CLI 全参数、退出码、开放总线、无状态 MCP `2026-07-28` 与 `22` 项约束清单？ | [`agent-telemetry-contract.zh-CN.md`](agent-telemetry-contract.zh-CN.md) |
| `v5.0.0-strict-governance` 兼容与隔离门禁规则？ | [`compat-policy.zh-CN.md`](compat-policy.zh-CN.md) |
| 112 项六维 Schema v4 基准门禁与 `v0.1.0 -> v5.5.0` 架构演进历程？ | [`benchmarking.zh-CN.md`](benchmarking.zh-CN.md) · [`evolution-and-architecture.zh-CN.md`](evolution-and-architecture.zh-CN.md) |
