# `pc-maintenance-rs`

> **配置驱动、零 Panic 的纯 Rust Windows 系统维护内核、双权限遥测守护进程、区域化防伤盘垃圾回收器与 Agent 原生 MCP + SQLite 记忆后端。**

[English](README.md) · [简体中文](README.zh-CN.md) · [架构演化历程](docs/evolution-and-architecture.md) · [遥测与协议契约](docs/agent-telemetry-contract.md) · [基准测评指南](docs/benchmarking.md)

![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?style=flat-square)
![Language](https://img.shields.io/badge/rust-1.80%2B%20Pure%20Rust-DEA584?style=flat-square)
![Safety](https://img.shields.io/badge/clippy-zero--panic%20enforced-2EA043?style=flat-square)
![Protocol](https://img.shields.io/badge/agent-JSONL%20%2B%20MCP%202.0-6E40C9?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

---

## 为什么构建 `pc-maintenance-rs`？

传统 Windows 维护脚本（如各类 `PowerShell` / WMI 封装工具）普遍存在三大痛点：CLR 冷启动耗时高（仅拉起即需 `1–2s`）、高/低权限变更混杂缺少可逆隔离机制、频繁全盘扫描加剧 SSD 写入/读放大磨损，且输出缺少机器可读的结构化契约，难以接入本地 Coding Agent 闭环。

`pc-maintenance-rs` 采用 **6-Crate 纯 Rust 工作区**（`maint.exe` + `maintd-user.exe` + `maintd-sys.exe`），直接调用 Win32、NT 内核、COM、PDH、WinHTTP、Task Scheduler 2.0、WOF LZX 压缩与 NVML 原生接口——实现 **无 GUI 零冗余开销**、**工作区零 `panic` 静态门禁** 与 **SHA-256 指纹可逆隔离执行**。

### 核心工程特性

- **双完整性级别（Dual-IL）守护分权**：
  - `maintd-user.exe`（Medium IL 普通用户态）：双速自适应轮询退避（活跃 `3s` / 闲置 `9s`）看护 Clash/GeoIP/时区与代理级联，配合固定时间锚点 `RuntimeGovernor`（开机窗口 `60s`–`180s`、高压 `120s`、常态 `300s`、电池或全屏闲置 `600s`）与 `0..15 分钟`开机尖峰包络录制。
  - `maintd-sys.exe`（High IL 高权限系统态）：无窗口看护 `ProxyBridge_CLI` + `WinDivert`，基于 `NotifyIpInterfaceChange` 事件驱动 DoH DNS 加固，并通过单次 UAC `maint uac-batch` 执行白名单管理员维护与原子热更新。
- **区域化交叉定频扫描（防伤盘减负）**：
  - 将磁盘空间与 AutoGC 探针划分为 4 个正交区域（`os_temp`、`dev_drive`、`ai_agents`、`caches_blindspot`），状态持久化于 `%LOCALAPPDATA%\PC-Maintenance\state\scan-zones-cache.json`。
  - 默认 `Quick` 与 `autogc --interleaved` 每轮最多扫描 **1 个到期 Zone**，其余直接复用结构化缓存（仅在 `--scope Full`、`--all-zones` 或卷空间突变/紧急阈值时全量穿透），使常规 AutoGC 干跑从 `~20.1s` 降至 **`~3.6s`**。
- **全流程 Medium-IL 用户态感知**：
  - 无需提权即可连续采样 `NtQuerySystemInformation`、`PdhAddEnglishCounterW`、`GetGuiResources`、`GetSystemPowerStatus` 与 `GetLastInputInfo`：涵盖系统句柄/进程/线程数、峰值提交、非分页/分页池、写时复制速率、GPU Dedicated/Shared 显存占用，以及按进程聚合的 `cpu%`、`page_faults/s`、`GDI+USER` 句柄与电源/全屏状态。
- **默认只读与可逆安全契约**：
  - `clean`、`apply`、`autogc` 与 `dedup` 默认仅执行干跑扫描（`--dry-run` 永远覆盖 `--approve`），且任何写入前强制校验 `protected_prefixes` 非空闭环防呆（`Policy::require_mutation_safelist`，缺失则退出码 `30` 阻断）。
  - `plan` -> `apply` -> `rollback` 生成带 30 分钟 TTL 与 SHA-256 指纹的执行计划，清理目标统一迁入 `<out_dir>\quarantine\<planId>\rollback.json` 支持一键回滚。
  - 集成多语言项目修剪识别（基于 `WalkDir::filter_entry` 的 Cargo/Node/Python/Gradle/Go/Swift 依赖探测器）、3 级内容去重 `maint dedup`（精确体积 -> 首尾 4 KiB -> 全量 SHA-256 + ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` 块级零拷贝去重）以及无锁安全 SQLite `VACUUM`（碎片率 `>= 20%` 自动触发）。
- **Agent 原生协议与冷启动 MCP 2.0**：
  - 提供 `init --discover`（自动探测卷、Dev Drive、WSL、GPU 与 Agent 存储）、`capabilities --format jsonl`、`schema`、`dedup --path <dir>`、语义退出码（`0`/`1`/`10`/`20`/`30`）、`MaintErrorEnvelope`、冷启动 `maint mcp-serve`（实测 `~12.3 ms`，含 `maint_dedup` 工具），并内置多 Agent 会话无损蒸馏与 `usage-ledger.sqlite` Token 台账。

---

## 系统架构

```mermaid
flowchart LR
    Agent["CLI / Coding Agent / IDE"] -->|"JSONL / 语义退出码 / stdio MCP 2.0"| CLI["maint.exe (maint-cli)"]
    subgraph Kernel["纯 Rust 核心工作区"]
        CLI --> Analytics["maint-analytics<br/>窄域巡检 / 交叉 AutoGC / Governor / 会话蒸馏 / SQLite"]
        Analytics --> Win32["maint-win32<br/>NT / PDH / COM / WOF LZX / NVML / DNS"]
        Analytics --> Core["maint-core<br/>SSOT 策略 / RollingStore / 凭证脱敏 / PAL Mock"]
        Win32 --> Core
    end
    subgraph Daemons["双权限常驻守护进程"]
        UserD["maintd-user.exe (Medium IL)<br/>3s/9s 时区与代理 + 自适应 Governor"] --> Analytics
        SysD["maintd-sys.exe (High IL)<br/>WinDivert 监管 + DoH 守卫"] --> Win32
    end
    Analytics -->|"原子 JSONL + WAL SQLite"| State["%LOCALAPPDATA%\\PC-Maintenance"]
```

---

## 与 GitHub 同类生态横向对比

`pc-maintenance-rs` 并非一次性系统去臃肿脚本或单一传感器导出器，而是面向 **端侧本地运维闭环 + AI Agent 基础设施** 的轻量生产内核：

| 开源项目 | 技术栈与冷启动 | 运行模式 | 变更安全与回滚 | 磁盘磨损控制 | 遥测深度与 Agent / MCP 生态 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ChrisTitusTech/winutil`** | PowerShell + WPF（CLR 启动开销） | 交互界面 / 一次性系统调优 | 依赖系统还原点或人工回退 | 无 | 面向人类 UI；无常驻调速、无 MCP/JSONL 协议 |
| **`Raphire/Win11Debloat`** | PowerShell 脚本集 | 一次性去预装与隐私策略清理 | 通过重装或参数反向开关 | 无 | 仅批处理脚本；无 PDH 持续观测与会话蒸馏 |
| **`prometheus-community/windows_exporter`** | Go 导出服务 | 只读 HTTP `/metrics` 抓取端点 | 只读（不执行清理与修复） | 不适用 | 依赖 Prometheus/Grafana 后端栈；无本地计划与清理 |
| **`ClementTsang/bottom`** | Rust 终端监控 (`btm`) | 交互式 TUI 实时监视器 | 只读（仅查看界面） | 不适用 | 面向人类终端；无无人值守调速、AutoGC 与 MCP |
| **`pc-maintenance-rs`（本项目）** | **纯 Rust（CLI 冷启动 `12–13 ms`）** | **统一 CLI + 双权限常驻守护** | **默认 Dry-Run + SHA-256 `plan`/`apply`/`rollback`** | **4-Zone 交叉缓存 + LZX 冷压缩** | **标准化 JSONL、stdio MCP 2.0、开机尖峰包络、SQLite AI 会话与 Token 台账** |

---

## 实测基准与防退化门禁

以下数据均在 Windows 11 x64（`stable-x86_64-pc-windows-gnu`、`LTO=thin`、零 Debug 剥离 Release 产物）下通过 `cargo bench --workspace` 与 `maint.exe bench` 对照 [`benches/baseline.json`](benches/baseline.json) 实测取得：

### 第一层 — 纯 Rust 热路径与原生 Win32 微基准

| 基准项 | 实测 p50 | 硬性 SLA 上限 | 守护的核心路径 |
| :--- | ---: | ---: | :--- |
| `scan_zone_select_interleaved` | **0.32 us** | 25 us | 4 区域 TTL 与电池/全屏退避调度 |
| `query_power_and_idle_status` | **0.68 us** | 250 us | AC/电池、`GetLastInputInfo`、全屏状态探测 |
| `redact_text_mixed_4_lines` | **3.71 us** | 80 us | Bearer / API Key / URL 凭证正则脱敏 |
| `sessions_extract_artifacts` | **19.42 us** | 250 us | 模板剥离与工程产物提纯 |
| `query_os_memory_quick` | **22.35 us** | 500 us | 系统句柄、线程、峰值提交、系统缓存读取 |
| `policy_overlay_deep_merge` | **87.29 us** | 1,500 us | SSOT `policy.json` + `.local.json` 叠加加载 |
| `usage_ledger_query_analytics_1k` | **1.53 ms** | 15 ms | SQLite 千行多窗口 Token 聚合查询 |
| `pdh_sampler_collect_once` | **4.80 ms** | 25 ms | 实时 PDH CPU/内核池/磁盘/GPU 采样 |
| `snapshot_processes_nt` | **14.20 ms** | 50 ms | NT 进程全表 + `GetGuiResources` + 硬/软缺页统计 |
| `memcache_3072_report_build` | **20.41 ms** | 90 ms | 3,072 行 OLS 斜率/分位/ASCII 曲线报告构建 |

### 第二、三层 — Release CLI SLA 与二进制体量预算

| 产物 / 命令场景 | 实测 p50 / 体积 | 硬性 SLA 上限 | 说明 |
| :--- | ---: | ---: | :--- |
| `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | **9.09 / 7.06 / 2.75 MiB** | 11 / 9 / 4 MB | PE `DebugDirectory == 0`、零 `.pdb`、零 `self-test` 路由 |
| `maint.exe mcp-serve`（`initialize` + `tools/list`） | **25.02 ms** | 300 ms | stdio JSON-RPC 2.0 冷启动握手 |
| `maint.exe audit --scope Network --no-wsl` | **178.93 ms** | 600 ms | 窄域网络端口与 DoH 治理巡检 |
| `maint.exe audit --scope Context --no-wsl` | **47.31 ms** | 700 ms | 缓存命中上下文/MCP 审计 |
| `maint.exe audit --scope Security --no-wsl` | **397.72 ms** | 1,200 ms | 计划任务与提权脚本卫生巡检 |
| `maint.exe audit --scope Quick --no-wsl` | **1.01 s** | 2.5 s | 区域化交叉定频健康巡检 + 并行 WMI/PDH 重叠采样 |
| `maint.exe governor --once --dry-run` | **1.13 s** | 2.6 s | 环回端口前置嗅探 + 完整 PDH/ETW 单轮决策 |
| `maint.exe autogc --dry-run --interleaved` | **3.47 s** | 6.0 s | 交叉区域 AutoGC 干跑（较 `20.1s` 旧基线提速 ~5.8x） |

---

## 快速上手

### 1. 构建、测试与防退化基准门禁

```powershell
# 代码格式与 Clippy 零 Panic 门禁
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 工作区全量单测与集成测试（含 PAL Mock、SSOT 一致性与独立沙箱 E2E）
cargo test --workspace --features maint-core/testing

# 无测试 Release 二进制与三层基准回归验证
cargo build --workspace --release --bins
cargo bench --workspace
.\target\release\maint.exe bench --sandbox-only --skip-micro
```

### 2. 在任意目录初始化运行环境 (`MAINT_HOME`)

```powershell
# 自动发现磁盘卷、Dev Drive、WSL 发行版、GPU 与 AI 工具存储并初始化独立主目录
.\target\release\maint.exe --home C:\MaintHome init --discover --format json

# 读取能力注册表、子命令 Schema 契约与守护进程运行态
.\target\release\maint.exe --home C:\MaintHome capabilities --format jsonl
.\target\release\maint.exe schema audit
.\target\release\maint.exe --home C:\MaintHome daemon status

# 亚秒窄域巡检与可逆隔离 plan -> apply -> rollback 闭环
.\target\release\maint.exe --home C:\MaintHome audit --scope Quick --no-wsl --agent-summary
.\target\release\maint.exe --home C:\MaintHome plan --target clean --out .\clean-plan.json
.\target\release\maint.exe --home C:\MaintHome apply --plan .\clean-plan.json --approve
.\target\release\maint.exe --home C:\MaintHome rollback --plan .\clean-plan.json
```

### 3. 自动化 SemVer 封装打包 (`maint release`)、原生部署与 MCP 接入

- **严格三段式自动化发版、客观报告与更新日志联动**：`maint.exe release` 以根 `Cargo.toml` `[workspace.package].version`（无上限 `u64` 三段式 `X.Y.Z`）为唯一版本真源——默认打包自动递增 `PATCH`（`--bump-patch`，同步输出 Conventional Commits `recommendedBump` 建议，可选 `--follow-commits` 跟随提交语义晋升），`MINOR` 须显性传入 `--bump-minor` / `--set-minor <N>`，`MAJOR` 变更须显性传入 `--bump-major` / `--set-major` / `--set-version` 且强制校验 `--confirm-major`（未确认直接退出码 `30` 阻断）。`maint changelog <preview|sync|lint|lint-commit|notes|report>`（配合 `.githooks/commit-msg` 提交门禁，支持提取 commit 正文要点）自动生成 `CHANGELOG.md` 与面向人类可读的客观变更/优化报告 `docs/releases/vX.Y.Z.md`（+ `release-manifest-vX.Y.Z.json`，未执行的检查明确标 `NOT_RUN`），同步产出 Win32 PE `VS_VERSION_INFO`、便携归档 `dist/pc-maintenance-vX.Y.Z-win64.zip`、`SHA256SUMS-vX.Y.Z.txt`、`RELEASE-NOTES-vX.Y.Z.md`、`RELEASE-REPORT-vX.Y.Z.md` 与 `maint-build-manifest.json`（schema v3）。
- **单指令原生生产部署与溯源台账**：`.\target\release\maint.exe deploy --source-bin-dir .\target\release --target C:\MaintHome --cleanup-legacy-shims --install-tasks --run-bench` 自动校验 PE32+ 零 Debug 头与三进制版本一致、运行基准门禁、通过单次 UAC `uac-batch` 原子同步二进制、`releases\vX.Y.Z.md`、追加式 `releases\deployments.jsonl` 与可读总表 `releases\README.md`，调用 `maint.exe verify-prod` 断言全量生产约束与台账 SHA-256/提交一致性，并将校验记录落盘 `%LOCALAPPDATA%\PC-Maintenance\logs\deploy-audit.jsonl`（支持通过 `maint releases <list|show>` 随时溯源查阅）。
- **接入 MCP 客户端**：参考 [`.mcp.json.example`](.mcp.json.example) 复制生成本地 `.mcp.json`（已在 `.gitignore` 中默认忽略，避免本机路径泄漏），配置 `maint.exe mcp-serve`。

---

## 工作区目录与工程文档索引

| 路径 | 职责说明 |
| :--- | :--- |
| `crates/maint-core` | 跨平台 SSOT 配置模型、`RollingStore<T>`、`MaintErrorEnvelope`、凭证脱敏、`pal::testing` 测试替身 |
| `crates/maint-win32` | 原生 Win32/NT/COM/WMI/PDH/WOF LZX/NVML/TaskScheduler/DNS-DoH 适配层 |
| `crates/maint-analytics` | 窄域巡检、4-Zone 交叉 AutoGC、自适应 `RuntimeGovernor`、`memcache` OLS 分析、多助手会话蒸馏、SQLite 台账 |
| `crates/maint-cli` | 统一 CLI 入口、`init --discover`、`plan`/`apply`/`rollback`、`uac-batch`、同步 stdio `mcp-serve` |
| `crates/maintd-user` | Medium-IL 双速守护进程（`3s`/`9s` 级联看护 + 固定锚点自适应调速） |
| `crates/maintd-sys` | High-IL 守护进程（ProxyBridge/WinDivert 监管 + 事件驱动 DoH 加固） |
| [`docs/evolution-and-architecture.md`](docs/evolution-and-architecture.md) | Phase 0 → Phase 7 架构演进历程与核心不变式 |
| [`docs/agent-telemetry-contract.md`](docs/agent-telemetry-contract.md) | 退出码、JSON/JSONL 输出口径、MCP 工具表与 22 条 `CON-*` 治理规则 |
| [`docs/benchmarking.md`](docs/benchmarking.md) | 三层基准测试设计、抗抖动 SLA 门禁规则与基线更新方法 |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) | 开发红线、双权限安全边界与漏洞反馈流程 |
| [`CHANGELOG.md`](CHANGELOG.md) · [`docs/releases/`](docs/releases/) · [`LICENSE`](LICENSE) | 版本演进记录、各版变更与优化报告及 MIT 开源协议 |
