# AI Coding Agent 仓库导读手册

> [English](agent-guide.md) · [简体中文](agent-guide.zh-CN.md) · [文档中心](README.zh-CN.md) · [根目录 `AGENTS.md`](../AGENTS.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)
>
> 最后验证：2026-12-12（`v2.4.0`）
>
> 帮助首次接入 **`Maint`** *(前身标识 `pc-maintenance-rs`)* 的 AI Coding Agent 与 MCP 客户端快速摸清：**产品定位、二进制与 Crate 边界、安全只读探测路径，以及必须遵循的工程红线**。

---

## 1. Maint 为 Agent 解决了什么？

- **低开销确定性宿主观测**：用纯 Rust Win32/NT 探测替代冷启动缓慢的 PowerShell/WMI 脚本，亚秒级掌握内存池、GPU 显存、Dev Drive、4-Zone 磁盘水位、孤立驱动/MSI、伴生服务与网络栈状态。
- **可控可回滚的自动化边界**：全线接口输出标准 JSON/JSONL 与语义退出码（`0|1|10|20|30`），默认只读 Dry-Run，任何破坏性写入都必须走 30 分钟 SHA-256 隔离箱与显式授权。

---

## 2. 快速看清代码地图

### 四个二进制职责

| 二进制产物 | 适用场景 | 核心命令与边界 |
| :--- | :--- | :--- |
| **`maint.exe`** | 生产主 CLI、配置覆盖、可逆清理、伴生服务、网络栈与 MCP | `init`、`capabilities`、`schema`、`audit`、`config`、`digest`、`plan`、`apply`、`rollback`、`autogc`、`clean`、`dedup`、`distill`、`zones`、`daemon`、`tasks`、`companion`、`net-stacks`、`tz-probe`、`report`、`mcp-serve`、`deploy`、`verify-prod`、`docs-verify`、`releases` |
| **`maint-dev.exe`** | 独立非生产开发工具 Crate（`crates/maint-dev`，`maint-dev.exe`） | `compat`、`bench`、`review`、`stats`、`docs-verify`、`release [--reuse-prebuilt-bins]`、`changelog <preview\|sync\|lint\|lint-commit\|notes\|report>`、`git <install-hooks\|preflight [--verify-stamp]\|push>` |
| **`maintd-user.exe`** | 无窗口 Medium-IL 守护进程（`default-features = false`） | 常驻巡检、`RuntimeGovernor`（`EcoQoS`）、ReFS `RefsDirWatcher`、`companion_loop`、`EXT` 日志、开放遥测总线、`--bg-exec` |
| **`maintd-sys.exe`** | 无窗口 High-IL 守护进程（拆分自 `cli`/`state`/`rescue`/`main`） | 可选代理/DoH 守卫、已验证 `.pbprofile` SHA-256 热感知、低优 Standby 救援、`--bg-doh-nudge` |

### Crate 依赖拓扑

```text
maint-core  <──  maint-win32  <──  maint-sessions  <──┬──  maint-ops  <──  maint-cli (maint.exe)
    ▲                 ▲                               │
    │                 └──────────  maint-analytics  ──┴──  maint-dev (maint-dev.exe，非生产)
    └────  maintd-sys                  ▲
                                       └───  maintd-user (default-features = false)
```

- **改 OS 无关策略、缓存池、`ProbeIR`、`network_stacks`、`third_party`、`mcp_contract`**：看 `crates/maint-core/src/`。
- **改 Win32/NT FFI、MFT/USN、WOF、VHDX、Restart Manager、PDH、DXGI、`companion`、`daemon_rt`**：看 `crates/maint-win32/src/`。
- **改 AI 会话脱敏/蒸馏、`usage-ledger` SQLite FTS5、适配器或 `.maintpack` 金库**：看 `crates/maint-sessions/src/`。
- **改审计规则、`22` 条 `CON-*`、4-Zone AutoGC、Governor、`dedup`、`logs` 或开放总线**：看 `crates/maint-analytics/src/`。
- **改变更门面、`net_stacks`、`uac_worker`、`deploy`/`verify-prod` 或 `mcp/` 后端引擎**：看 `crates/maint-ops/src/`。
- **改零依赖 CLI 前端（`cli_parser`）、NDJSON 流式输出与并发 stdio MCP 2.0**：看 `crates/maint-cli/src/`。
- **改独立开发工具（`compat/`、`bench`、`review`、`audit_ledger`/`stats`、`changelog`、`git`、`release`）**：看 `crates/maint-dev/src/`。

---

## 3. Agent 推荐操作流

### Step A — 首轮永远先走只读探测（`T0`）

1. 先调 `maint --home <MAINT_HOME> capabilities --format json`（或读 MCP `maint://config/capabilities`）摸清磁盘、Dev Drive、GPU、当前网络预设与 AI 存储。
2. 跑一次轻量体检：`maint --home <MAINT_HOME> audit --scope Quick --no-wsl --agent-summary`（或按需查 `Network` / `Security` / `Context`）。
3. 查历史趋势与日志用 `maint report <memcache|gc|logs [--scope core|third_party]>`、`maint digest` 或 MCP `maint_telemetry`，避免无谓重扫硬盘。
4. 查改全部 `4+1` 物理配置目标（`policy`、`network`、`logging_policy`、`catalog_overrides` 及用户态 `third_party_extensions`，映射 8 个逻辑配置域）走 `maint config <domains|inventory|get|schema|doctor|patch|reset-overlay|split-local>` 或 MCP `maint_control_plane`（受保护前缀与安全下限始终锁定，配置备份统一落入 `<out_dir>\backups\config`）。

### Step B — 严守网络中立与 Dual-IL 权限墙

- 新主目录默认在 `config\network(.local).json` 保持 `network.profile.enabled = false`（`neutral`），并通过 `capabilities.networkDisclosure` 公示现有监听端口。未经用户明确确认不要强开预设，配置切换走 `init --network-mode`、`maint_control_plane(action='net.*')`、`maint net-stacks` 或 `maint tz-probe [--deep]`。
- 写入 `<out_dir>\config\third-party-extensions.json` 的用户态伴生服务和网络栈仅在 Medium IL 下生效，且拦截 Shell 跳板与核心 `\Maint-*` 覆盖；High-IL `maintd-sys.exe` **绝不读取用户可写文件**，只消费管理员授权编译的 `.pbprofile`。

### Step C — 变更一律走可逆计划流（`T1 -> T3`）

1. **生成计划（`T0`）**：`maint --home <MAINT_HOME> plan --target clean|autogc|dedup --out <plan.json>`。
2. **确认后执行（`T1/T2`）**：加 `--approve` 执行（`maint apply --plan <plan.json> --approve`），目标迁入 `<out_dir>\quarantine\<planId>\` 并留存 `rollback.json`。
3. **随时回滚**：`maint --home <MAINT_HOME> rollback --plan <plan.json>`。
4. **管理员动作（`T3`）**：严格经由白名单化的 `maint uac-batch` / `UacPlan`，严禁临时拼接提权 PowerShell。

---

## 4. 修改源码常见踩坑

- **把开发命令跑到 `maint.exe` 上**：`bench` / `release` / `changelog` / `compat` / `review` / `stats` 属于独立非生产二进制 `maint-dev.exe`（`crates/maint-dev`）。
- **继续通过 `maint_analytics` 间接重导出引用 `maint_sessions`**：禁止通配重导出，消费方请直接在 `Cargo.toml` 显式依赖 `maint-sessions`。
- **新增兼容别名、双读回退或遗留品牌/代理词**：`v1.2.0-strict-governance` 已把 `max_serde_aliases`、`max_cli_aliases` 与 `max_dual_read_fallbacks` 全锁为 `0`，请跑 `maint-dev compat gate` 核验。
- **使用 `.unwrap()` / `.expect()` / `panic!()`**：全工作区编译红线直接 `deny`，必须返回 `MaintError` 或显式安全回退。
- **硬编码个人路径或放宽基线 SLA**：本机特定配置写进 `*.local.json`；遇到慢路径必须优化代码而不是调大 `benches/baseline.json` 阈值；修改 `CON-*` 规则时务必同步内建 `GovernanceMatrix::default_baseline()`（由 `ssot_drift` 把关）。

---

## 5. 专题技术文档导航

| 想了解的问题 | 推荐阅读 |
| :--- | :--- |
| 中立默认、`*.local.json`、网络栈与泛型内核池如何工作？ | [`config-driven-architecture.zh-CN.md`](config-driven-architecture.zh-CN.md) |
| Dual-IL 守护、MFT FRN、USN、WOF、VHDX 与 SIMD 实现细节？ | [`win32-kernel-internals.zh-CN.md`](win32-kernel-internals.zh-CN.md) |
| CLI 全参数、退出码、开放总线、MCP 2.0 与 `22` 条 `CON-*` 清单？ | [`agent-telemetry-contract.zh-CN.md`](agent-telemetry-contract.zh-CN.md) |
| `v1.2.0-strict-governance` 兼容与隔离门禁规则？ | [`compat-policy.zh-CN.md`](compat-policy.zh-CN.md) |
| 三层基准门禁与 `v0.1.0 -> v2.4.0` 架构演进历程？ | [`benchmarking.zh-CN.md`](benchmarking.zh-CN.md) · [`evolution-and-architecture.zh-CN.md`](evolution-and-architecture.zh-CN.md) |
