# AI Coding Agent 仓库导读手册

[English](agent-guide.md) · [简体中文](agent-guide.zh-CN.md) · [文档中心](README.zh-CN.md) · [根目录 `AGENTS.md`](../AGENTS.md) · [遥测与 MCP 契约](agent-telemetry-contract.zh-CN.md)

> 最后验证：2026-12-08（`v0.28.0`）

本手册旨在让任意 AI Coding Agent 与 MCP 客户端在首次接触 **`Maint`**（仓库历史标识 `pc-maintenance-rs`）时，能够在几秒内准确理解：**这个仓库解决什么问题、各个二进制和 Crate 的职责边界、通用中立架构如何运作、以及哪些操作安全只读 vs 必须走审批可逆流**。

---

## 1. 仓库核心定位与用途

`Maint` 为 Windows 10/11 x64 工作站与个人 AI 基础设施解决两类核心痛点：

1. **零脚本冗余的原生 Windows 运维与磁盘治理内核**：
   彻底替代冷启动缓慢的 PowerShell/WMI 维护脚本，通过纯 Rust 直接调用 Win32/NT 内核与 IOCTL 接口，完成冷启动内存突发监测、系统内存/句柄归因、GPU 显存监测、ReFS Dev Drive 水位调控、4-Zone 防伤盘缓存清理、WOF 无损压缩、块级去重、废弃驱动/Installer 隔离以及可选本机网络/DoH 守卫。
2. **面向 Agent 自动化协作的结构化可逆安全面**：
   所有命令输出确定性退出码（`0|1|10|20|30`）、统一错误信封 `MaintErrorEnvelope`、JSON/JSONL、无头标准开放遥测流以及支持 `Core|Standard|Full` 动态裁剪与 `outputSchema`/`resources/subscribe` 的 stdio MCP 2.0 服务；默认严守只读 Dry-Run 与 30 分钟 TTL SHA-256 隔离箱回滚。

---

## 2. 二进制矩阵与代码地图

### 四个可执行产物与定位

| 二进制产物 | 适用场景 | 核心命令与边界 |
| :--- | :--- | :--- |
| **`maint.exe`** | 生产主 CLI、计划任务/伴生服务生命周期与 MCP 入口 | `init`、`capabilities`、`schema`、`audit`、`config`、`digest`、`plan`、`apply`、`rollback`、`autogc`、`clean`、`dedup`、`distill`、`zones`、`daemon`、`tasks`、`companion`、`report`、`mcp-serve`、`deploy`、`verify-prod`、`releases` |
| **`maint-dev.exe`** | 仓库开发、兼容性门禁、基准回归与 SemVer 打包（需 `--features dev-ops`） | `compat`、`bench`、`release [--reuse-prebuilt-bins]`、`changelog <preview\|sync\|lint\|lint-commit\|notes\|report>`、`git <install-hooks\|preflight\|push\|status\|sync-labels\|triage>` |
| **`maintd-user.exe`** | Windows 计划任务托管（`windows` 无窗口子系统） | Medium-IL 守护巡检、`RuntimeGovernor`（`EcoQoS`）、ReFS `RefsDirWatcher`、开放遥测总线（`CloudEvents`/`OpenMetrics`/`OTLP`/`SSE`）、`--bg-exec` 跳板 |
| **`maintd-sys.exe`** | High-IL 系统级服务/任务托管（`windows` 无窗口子系统） | 可选代理监管、`NotifyIpInterfaceChange` 事件驱动 DoH 守卫、`--bg-doh-nudge` |

### Crate 依赖拓扑

```text
maint-core  <───  maint-win32  <───  maint-sessions  <───  maint-analytics  <───  maint-cli (maint + maint-dev)
    ▲                                                               ▲
    └──────── maintd-sys ───────────────────────────────────────────┴──── maintd-user
```

- **修改 OS 无关策略结构、配置缓存泛型、对象池或 `ProbeIR`**：检查 `crates/maint-core/src/`。
- **修改 Windows API、IOCTL、MFT/USN、WOF、VHDX、Restart Manager、PDH、WMI 或 SIMD UTF-16**：检查 `crates/maint-win32/src/`。
- **修改 AI 会话脱敏/蒸馏、`usage-ledger`、多助手适配器或 `.maintpack` 压缩金库**：检查 `crates/maint-sessions/src/`。
- **修改巡检规则、`22` 条 `CON-*`、4-Zone AutoGC、Governor 或 `dedup`**：检查 `crates/maint-analytics/src/`。
- **修改 CLI 参数、MCP 路由（`mcp_server.rs`）、`uac-batch`、`deploy`/`verify-prod` 或发版/基准工具**：检查 `crates/maint-cli/src/`。

---

## 3. Agent 安全操作准则（必读工作流）

### Step A — 首轮全只读探测（T0）

1. 执行 `maint --home <MAINT_HOME> capabilities --format json`（或读取 MCP 资源 `maint://config/capabilities`），感知本机磁盘、Dev Drive、GPU、当前网络预设及本地 Agent 目录。
2. 执行 `maint --home <MAINT_HOME> audit --scope Quick --no-wsl --agent-summary`（或按需调用轻量窄域 `Network` / `Security` / `Context`）。
3. 查看 `memcache` / `gc` / `logs` 历史趋势与统一开放统计汇总时，使用 `maint report <kind>`、`maint digest [--export-spec <json|openmetrics|otlp-json>]` 或 MCP `maint_reports`（`kind="digest"`），避免不必要的文件系统重扫描。
4. 检视或经 RFC 6901 JSON Pointer 安全修补全部 7 类本机配置，使用 `maint config <list|get|schema|set|patch|reset-overlay>` 或 MCP `maint_config`（核心防误删前缀与安全阈值受不可削弱防线锁定）。

### Step B — 网络策略中立性与首次安装公示

- 新初始化的主目录默认保持 `network_profile.enabled = false`（`neutral` 预设），绝不擅自劫持系统 DNS 或修改代理规则；`capabilities.networkDisclosure` 会列出探测到的监听端口及可选预设（`neutral`、`auto_proxy`、`local_ports`、`proxypair_doh`）供决策。
- 仅在用户明确选择时，通过 `init --network-mode managed|preset` 或 MCP `maint_net_config` 应用 `auto_proxy`、`local_ports`、`proxypair_doh` 或自定义配置；可用 `maint tz-probe [--deep]` 只读诊断出口、OS、WSL 与工具链时区一致性。

### Step C — 变更统一经由可逆计划流（T1 → T3）

1. **生成指纹计划（T0）**：`maint --home <MAINT_HOME> plan --target clean|autogc|dedup --out <plan.json>`。
2. **显式授权执行（T1/T2）**：经用户确认后执行 `maint apply --plan <plan.json> --approve`；清理对象优先移入 `<out_dir>\quarantine\<planId>\` 并记录 `rollback.json`。
3. **一键回滚**：`maint rollback --plan <plan.json>`。
4. **管理员动作（T3）**：严格走白名单化的 `maint uac-batch` / `UacPlan`（如 DISM `/StartComponentCleanup`、经活跃设备二次核验的废旧 `oem*.inf`、`quarantine_orphan_msi` 归档），禁止拼接临时提权 PowerShell 脚本。

---

## 4. 修改源码时的常见红线（踩坑必查）

- **误用 `maint.exe bench|release|changelog`**：这三个开发域名已在开发域隔离重构中完全剥离至 `maint-dev.exe`（`--features dev-ops`）。
- **引入 `.unwrap()` / `.expect()` / `panic!()`**：工作区编译门禁强制 `deny`，请使用 `maint_core::MaintError` 传播错误或明确降级默认值。
- **硬编码特定主机路径或站点进程名**：将任何盘符、个人用户目录或站点头文件参数硬编码进核心默认值会破坏可移植性与 `verify-prod` 纯净校验；一律改走 `init --discover`、`*.local.json` 覆盖层或 `NetworkPreset`。
- **修改 `CON-*` 却漏改矩阵配置**：`audit/rules.rs` 中 `CONSTRAINT_SPECS` 与 `GovernanceMatrix::default_baseline()` 必须 1:1 双向一致（由 `ssot_drift` 测试把关）。
- **放宽 `benches/baseline.json` SLA 上限掩盖慢路径**：遇到慢路径退化必须定位优化代码逻辑，严禁直接调大 `maxUs`/`maxMs`/`maxBytes`。

---

## 5. 专题技术文档导航

| 您想了解的内容 | 推荐阅读 |
| :--- | :--- |
| 项目是如何从早期脚本演进至 `v0.28.0` 现代架构的？ | [`evolution-and-architecture.zh-CN.md`](evolution-and-architecture.zh-CN.md) |
| 如何实现跨机器通用化、中立默认、`*.local.json` 与泛型配置池？ | [`config-driven-architecture.zh-CN.md`](config-driven-architecture.zh-CN.md) |
| MFT FRN、USN 游标、WOF 香农熵、Restart Manager、VHDX 与 SIMD 实现细节？ | [`win32-kernel-internals.zh-CN.md`](win32-kernel-internals.zh-CN.md) |
| CLI 全参数、退出码、MCP 动态档案与 `22` 条 `CON-*` 规则清单？ | [`agent-telemetry-contract.zh-CN.md`](agent-telemetry-contract.zh-CN.md) |
| 三层基准测试与防抖动 SLA 门禁规范？ | [`benchmarking.zh-CN.md`](benchmarking.zh-CN.md) |
