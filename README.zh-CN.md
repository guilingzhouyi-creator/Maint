# `pc-maintenance-rs`

> **配置驱动、零 Panic 的纯 Rust Windows 系统维护内核、双完整性级别守护进程、区域化防伤盘垃圾回收器与 Agent 原生 MCP + SQLite 记忆后端。**
>
> 最后验证：2026-12-04（`v0.14.4+`）

[English](README.md) · [简体中文](README.zh-CN.md) · [Agent 导读](docs/agent-guide.zh-CN.md) · [演进历程与架构](docs/evolution-and-architecture.zh-CN.md) · [配置驱动与泛化架构](docs/config-driven-architecture.zh-CN.md) · [Win32 内核原语详解](docs/win32-kernel-internals.zh-CN.md) · [遥测与 MCP 协议契约](docs/agent-telemetry-contract.zh-CN.md) · [基准测评指南](docs/benchmarking.zh-CN.md)

[![CI](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml)
[![Security](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guilingzhouyi-creator/Maint/badge)](https://scorecard.dev/viewer/?uri=github.com/guilingzhouyi-creator/Maint)
[![Release](https://img.shields.io/github/v/release/guilingzhouyi-creator/Maint?style=flat-square)](https://github.com/guilingzhouyi-creator/Maint/releases)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?style=flat-square)
![Language](https://img.shields.io/badge/rust-1.89%2B%20Pure%20Rust-DEA584?style=flat-square)
![Safety](https://img.shields.io/badge/clippy-zero--panic%20enforced-2EA043?style=flat-square)
![Protocol](https://img.shields.io/badge/agent-JSONL%20%2B%20MCP%202.0-6E40C9?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

---

## 为什么构建 `pc-maintenance-rs`？

传统的 Windows 系统维护往往依赖散落的 `PowerShell` / WMI 脚本，存在四大顽疾：`1–2 秒` 的 CLR 运行时冷启动开销、高/低权限变更混杂且缺少可逆隔离机制、高频全盘遍历加剧 SSD 写入/读放大磨损，以及非结构化输出无法与本地 AI Coding Agent 形成稳定闭环。

`pc-maintenance-rs` 以 **6-Crate 纯 Rust 工作区**重构整套底座，产出一组严格职责隔离的无调试剥离产物，直接调用 Win32、NT Native API、PDH、COM、WinHTTP、Task Scheduler 2.0、WOF 压缩、`rstrtmgr.dll`、`virtdisk.dll` 与 NVML 原生接口：

- **生产运行域**（`maint.exe`、`maintd-user.exe`、`maintd-sys.exe`）：零调试符号 PE32+ 二进制（`DebugDirectory == 0`、零 `.pdb`、零 `self-test` 路由、零开发发布代码）。
- **开发与发版域**（`maint-dev.exe`，需 `--features dev-ops` 启用）：将 `release`、`bench` 与 `changelog` 逻辑彻底移出生产运行面。

---

## 核心设计原则：泛化中立默认 vs. 可选预设与站点覆盖层

本项目在架构上明确区分 **跨机器通用的中立内核** 与 **宿主特定集成 / 个人配置**：

1. **开箱中立默认（Neutral Default）**：
   - 默认 `network_profile.enabled = false`（`neutral` 预设），不强接管任何代理端口或系统 DNS；核心策略中的站点路径（如 `dev_drive_root`、`manual_path`）均保持为空。
   - 执行 `maint init --discover` 时通过环境探针自动识别卷、ReFS Dev Drive、WSL 发行版、GPU、`PATH` 工具链、监听端口及主流 AI 编程助手存储路径。
2. **首次安装端口与网络栈治理公示（First-Install Disclosure）**：
   - 初始化阶段由 `NetworkManagementDisclosure` 盘点本机监听套接字，显式向用户或 Agent 公示并由其选择 `ask`（默认公示）、`skip`、`managed` / `--network-preset local_ports` 或 `--network-preset proxypair_doh`，亦支持后续通过 MCP `maint_net_config` 随时调整。
3. **局部覆盖层隔离（`*.local.json`）**：
   - 本机特定盘符、附加受保护前缀、自定义 `RecognitionZoneSpec` / `RegisteredRuleSpec` / `AutoGcPathRuleSpec`、端口契约 `ports.json` 以及可选外部组件（隧道代理代理栈、WSL、本地推理服务或外部记忆桥接）统一落在 `<MAINT_HOME>\config\policy.local.json` 中，缺失时一律优雅降级为 `SKIPPED`。

---

## 核心工程能力（`v0.14.4+` / Stages 27–32）

- **双完整性级别（Dual-IL）守护分权**：
  - `maintd-user.exe`（Medium IL 普通用户态）：`windows` 子系统无窗口托管，双速自适应退避（活跃 `3s` / 闲置 `9s`）守护加固定时间锚点 `RuntimeGovernor`（开机窗口 `60s–180s`、高压 `120s`、常态 `300s`、电池/全屏闲置 `600s`），完整捕捉 `0..15m` 开机峰值包络、`WM_QUERYENDSESSION`/`PBT_APMSUSPEND` 关机与休眠状态落盘，以及 `ProcessEcoQosGuard` 低功耗节流。
  - `maintd-sys.exe`（High IL 系统高权限态）：无窗口看护可选网络端口/驱动栈，基于 `NotifyIpInterfaceChange` 事件驱动 DoH DNS 守卫、`LockFreeRing` 内核事件环采集，以及白名单化单次 UAC 批量管理员操作（`maint uac-batch`）。
- **区域化防伤盘磁盘治理与 MFT FRN 全卷加速**：
  - 内置 4 个正交扫描区（`os_temp`、`dev_drive`、`ai_agents`、`caches_blindspot`）并支持动态注册自定义 Zone，状态持久化于 `scan-zones-cache.json`。
  - 通过 `< 0.1 ms` 的 NTFS USN 变更日志头指针探测（`FSCTL_QUERY_USN_JOURNAL`）与脏区域位掩码跳过未变化分区；支持单遍 `FSCTL_ENUM_USN_DATA` MFT FRN 索引（`maint dedup --scan-backend auto|mft|worksteal`），ReFS 或非管理员环境自动回落多线程 work-stealing 遍历。
  - 基于原生 `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` + `FindFirstFileExW(LARGE_FETCH)` 实现硬件级 `FileId` 硬链接去重、`FILE_ATTR_CLOUD_PLACEHOLDER_MASK` 云盘离线存根防误水合（统计剔除云端虚拟占空、`dedup` 显式跳过）与 $O(\text{depth})$ `PathPrefixTrie` 安全防误删拦截。
- **权威 Win32 内核清理与无损压缩原语**：
  - 泛化 `WofAlgorithm`（`Xpress4k`/`Xpress8k`/`Xpress16k`/`Lzx`），配备零堆 4 KiB 采样香农熵预跳（熵率 `> 7.6 bits/byte` 的已压缩包/媒体文件直接跳过，零无效压缩消耗）。
  - 原生 `virtdisk.dll` 离线 VHDX 紧凑压缩（彻底摆脱 `diskpart` 外部脚本）、`rstrtmgr.dll` 文件锁持有者进程级归因、静默 `SHEmptyRecycleBinW`、`FSCTL_SET_ZERO_DATA` 稀疏文件打孔、扩展版 `kondo` 工程产物识别（含 `Maven`、`Zig`、`Godot` 等 12 个生态）、Winapp2 对齐缓存规则（`Bun`、`NuGet`、`WinGet`、`JetBrains`、`Unreal DDC`）、`SHGetKnownFolderPath` 原生路径解析，以及受控 `ScopedServicePauseGuard`。
  - 只读 `DriverStore` 冗余驱动包与 `msi.dll` 孤立安装包审计（`A16`/`A17`），配合严格白名单校验与可回滚 `quarantine_orphan_msi` 隔离机制。
  - 三阶段 `maint dedup`（精确体积 -> 首尾 4 KiB -> 全量 `blake3|sha256`）支持 ReFS 块级零拷贝去重（`FSCTL_DUPLICATE_EXTENTS_TO_FILE`）。
- **机械亲和热路径（Mechanical Sympathy）**：
  - 256-bit 运行时分发 `AVX2`/`SSE2` + 64-bit SWAR UTF-16 原语（栈快速路径 `with_wide_nul` + `utf16_ascii_lower_to_stack`）、`Aho-Corasick` USN 与 LZX 路径匹配（`AcPatternMatcher` + `PathPrefixTrie`）、`memchr` 预过滤与 `RollingStore<T>` 高水位惰性压缩、零系统调用 `KUSER_SHARED_DATA` 时钟、`NtQuerySystemInformation(80)` Standby `0..=7` 遥测、全链路 `ProcessTableSoA`、`BoundedRing<T, N>` / `BoundedTopK<T>` / `BoundedLruCache<K, V>` / `RunningStats`、热路径强类型 `#[derive(Serialize)]` 序列化与 `ComputeGuard`。
- **Agent 原生接口与冷启动 MCP 2.0**：
  - 确定性退出码（`0`/`1`/`10`/`20`/`30`）、统一 `MaintErrorEnvelope`、自省指令（`capabilities` / `schema`）、30 分钟 TTL + SHA-256 指纹可逆 `plan -> apply --approve -> rollback` 隔离箱、支持 `Core | Standard | Full` Schema 缓存的冷启动 stdio `maint mcp-serve`，以及多助手会话蒸馏 + `analytics\sessions\usage-ledger.sqlite`（自动 `VACUUM` 维护）。

---

## 系统架构图

```mermaid
flowchart LR
    Agent["人工 / Coding Agent / IDE"] -->|"JSON / JSONL / 语义退出码 / stdio MCP 2.0"| CLI["maint.exe (maint-cli)"]
    Dev["维护者 / CI 流水线"] -->|"release / bench / changelog / git (dev-ops)"| DevCLI["maint-dev.exe"]
    subgraph Kernel["纯 Rust 核心工作区"]
        CLI --> Analytics["maint-analytics<br/>窄域审计 / Zone AutoGC / Governor / 去重 / SQLite"]
        DevCLI --> CLI
        Analytics --> Win32["maint-win32<br/>NT / MFT / USN / PDH / COM / WOF / RM / VHDX / NVML"]
        Analytics --> Core["maint-core<br/>SSOT 覆盖层 / ProbeIR / PrefixTrie / 对象池 / PAL"]
        Win32 --> Core
    end
    subgraph Daemons["双权限无窗口守护进程"]
        UserD["maintd-user.exe (Medium IL)<br/>3s/9s 守护 + EcoQoS Governor"] --> Analytics
        SysD["maintd-sys.exe (High IL, 可选)<br/>网络监管 + DoH 守卫 + LockFreeRing"] --> Win32
    end
    Analytics -->|"原子 RollingStore JSONL + WAL SQLite"| State["%LOCALAPPDATA%\\PC-Maintenance"]
```

---

## 与 GitHub 同类工具对比与生态融合

`pc-maintenance-rs` 并非简单重复单一清理脚本或仪表盘，而是把多类开源优秀算法融入统一的**配置驱动、可回滚、Agent 原生系统治理内核**：

| 生态分类与代表项目 | 核心定位 | 权限与安全模型 | 核心算法 / 磁盘策略 | 自动化与 Agent 能力 |
| :--- | :--- | :--- | :--- | :--- |
| **`winutil`** / **`Win11Debloat`** | 交互式 PowerShell 系统调优/去预装 | 全局提权脚本；依赖还原点恢复 | 一次性注册表与包操作 | 面向人类界面；无常驻调速、无 MCP |
| **`BleachBit`** / **`CompactGUI`** / **`Czkawka`** / **`kondo`** | 缓存清理、WOF 压缩、重复文件、工程构建产物清理 | 独立桌面工具或前台 CLI | CleanerML 规则、香农熵跳扫、边缘哈希、前缀剪枝 | 单一工具各自孤立；无统一 PDH/USN 编排与策略覆盖层 |
| **`windows_exporter`** / **`bottom`** | Windows 指标导出 / 终端监视器 | 纯只读监控 | 指标抓取 / TUI 刷新 | 面向后端监控栈或人工终端；不提供自愈与清理 |
| **`pc-maintenance-rs`** | **端侧系统维护、网络治理与 AI 遥测统一内核** | **Dual-IL 分权 + 默认 Dry-Run + `PathPrefixTrie` 闭环 + 30m SHA-256 隔离与一键 `rollback`** | **融合 CleanerML + `kondo` + `Czkawka`（`blake3`/ReFS CoW）+ `CompactGUI` 熵预跳 + 4-Zone USN/MFT FRN** | **冷启动 stdio MCP 2.0（`Core|Standard|Full`）、JSONL 契约、开机尖峰分析、SQLite AI 会话与 Token 台账** |

---

## 实测性能与三层回归门禁（`benches/baseline.json`）

以下为 Windows 11 x64（`stable-x86_64-pc-windows-gnu`、`LTO=fat`、`opt-level="s"` 与核心热路径 `opt-level=3` 混合编译、零调试头 PE32+）下通过 `maint-dev.exe bench --include-live-host-readonly --iterations 5` 对照 [`benches/baseline.json`](benches/baseline.json) 记录的回归基线中位数：

### 二进制体积与 Layer 1 微基准

| 制品 / 基准指标 | 基线记录值（`benches/baseline.json`） | 硬性 SLA 上限 | 保护路径说明 |
| :--- | ---: | ---: | :--- |
| `maint.exe`（剥离生产态，不含 `dev-ops`） | **8.38 MiB (`8,788,480 B`)** | 11,000,000 B | 生产 CLI + 分析引擎 + stdio MCP |
| `maintd-user.exe`（无窗口 Medium IL） | **3.69 MiB (`3,865,600 B`)** | 9,000,000 B | 特性隔离减重 + `RuntimeGovernor` |
| `maintd-sys.exe`（无窗口 High IL） | **2.23 MiB (`2,343,424 B`)** | 4,000,000 B | 网络端口/DoH 守卫进程 |
| `query_power_and_idle_status` | **1.00 us** | 250 us | 电源/空闲/全屏状态与 `KUSER_SHARED_DATA` 时钟 |
| `scan_zone_select_interleaved` | **1.69 us** | 25 us | 4-Zone TTL 与缓存 `Aho-Corasick` USN 脏区掩码 |
| `query_os_memory_quick` | **36.99 us** | 500 us | 系统句柄、提交峰值与系统缓存 |
| `snapshot_processes_nt` | **5.62 ms** | 50 ms | 池化单遍 `NtQuerySystemInformation` `ProcessTableSoA` |
| `memcache_3072_report_build` | **9.81 ms** | 90 ms | `memchr` 预过滤 SoA OLS + `RunningStats` |
| `usage_ledger_query_analytics_1k` | **1.61 ms (`1,613.5 us`)** | 15 ms | WAL SQLite 索引多窗口分析查询 |

### Layer 2 & 3 — CLI 冷启动、窄域巡检与常驻负载延迟

| 命令场景 | 基线中位数 (`p50`) | 硬性 SLA 上限 | 说明 |
| :--- | ---: | ---: | :--- |
| `maint.exe --help` / `schema audit` / `mcp-serve` | **37.85 / 37.01 / 40.04 ms** | 200 / 200 / 300 ms | 同步冷启动 CLI 与 JSON-RPC 2.0 握手 |
| `maint.exe audit --scope Context --no-wsl` | **72.77 ms** | 700 ms | AI 上下文与 MCP 膨胀窄域审计 |
| `maint.exe audit --scope Network --no-wsl` | **216.02 ms** | 600 ms | 端口暴露面、WinNAT 与 DoH 健康检查 |
| `maint.exe audit --scope Security --no-wsl` | **571.55 ms** | 1,200 ms | 并发 Defender WMI / COM 计划任务 / `%TEMP%` 安全审计 |
| `maint.exe governor --once --dry-run` | **915.29 ms** | 2,600 ms | 并发重叠进 500 ms PDH 采样窗口与轻量临时目录清理 |
| `maint.exe plan --target clean`（沙箱） | **858.53 ms** | 2,000 ms | `NtQueryDirectoryFileEx` 遍历 + SSOT 清理规则集 |
| `maint.exe audit --scope Quick --no-wsl`（沙箱） | **1,101.85 ms**（真机：`1,270.32 ms`） | 2,500 ms | Standby `0..=7`、全量 `ProcessTableSoA` 与 Zone 遥测 |

> 完整 32 项基准矩阵与抗抖动说明请参阅 [`docs/benchmarking.zh-CN.md`](docs/benchmarking.zh-CN.md)。

---

## 快速上手

### 1. 构建、测试与基准验证

```powershell
# 代码格式与 Clippy 零 Panic 门禁（覆盖测试与 dev-ops 特性）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features "maint-core/testing,dev-ops" -- -D warnings

# 全量单元测试与隔离集成测试
cargo test --workspace --features "maint-core/testing,dev-ops"

# 按包分别编译剥离生产产物与开发端 maint-dev（防止特性合并污染 maintd-user 体积）
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# 激活仓库 Git Hooks、运行全量左移推前校验与 Webhook 安全单标签推送
.\target\release\maint-dev.exe git install-hooks --approve
.\target\release\maint-dev.exe git preflight --full
.\target\release\maint-dev.exe git push --dry-run

# 下游校验 GitHub Release 产物与 CycloneDX SBOM 的 SLSA 构建溯源签名
gh attestation verify pc-maintenance-vX.Y.Z-win64.zip -R guilingzhouyi-creator/Maint

# 执行三层回归基准验证（本机存在已初始化主目录时可追加 --include-live-host-readonly）
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe
```

### 2. 初始化可迁移主目录 (`<MAINT_HOME>`)

```powershell
# 生成中立默认配置并探测本机卷、Dev Drive、GPU、AI 存储与监听端口（触发首次公示）
.\target\release\maint.exe --home C:\MaintHome init --discover --format json

# 如需托管本机端口/DoH，可显式选择预设而非修改源码
.\target\release\maint.exe --home C:\MaintHome init --discover --network-mode preset --network-preset local_ports

# 读取能力矩阵、命令 Schema 与双守护进程实时状态
.\target\release\maint.exe --home C:\MaintHome capabilities --format jsonl
.\target\release\maint.exe schema audit
.\target\release\maint.exe --home C:\MaintHome daemon status

# 亚秒级/秒级巡检与可逆 SHA-256 计划-执行-回滚闭环
.\target\release\maint.exe --home C:\MaintHome audit --scope Quick --no-wsl --agent-summary
.\target\release\maint.exe --home C:\MaintHome plan --target clean --out .\clean-plan.json
.\target\release\maint.exe --home C:\MaintHome apply --plan .\clean-plan.json --approve
.\target\release\maint.exe --home C:\MaintHome rollback --plan .\clean-plan.json
```

### 3. 自动化发版 (`maint-dev release`)、零脚本原子部署与 MCP

- **严格 SemVer 发版流水线**：`.\target\release\maint-dev.exe release --run-bench --git-commit --git-tag` 以根 `Cargo.toml` 版本为真源，自动同步 `CHANGELOG.md`、生成可追溯变更与基准报告 `docs/releases/vX.Y.Z.md` + `release-manifest-vX.Y.Z.json`，完成零 Debug PE32+ 校验与 Zip + `SHA256SUMS` 归档。
- **单指令原子生产部署**：`.\target\release\maint.exe deploy --source-bin-dir dist\pc-maintenance-vX.Y.Z-win64\bin --home <MAINT_HOME> --force-restart-daemons --approve` 先创建 `last-good` 备份并保留既有 `*.local.json` 本地配置，通过单次 UAC（按需）完成覆盖与双守护重启，最后执行 `maint.exe verify-prod`。
- **接入 MCP 客户端**：复制 [`.mcp.json.example`](.mcp.json.example) 为 `.mcp.json`（已默认 `.gitignore`），将 `command` 指向您的 `maint.exe`（`mcp-serve --profile standard|full|core`）。

---

## 工作区目录与中英技术文档全索引

| 路径 | 职责说明 |
| :--- | :--- |
| `crates/maint-core` | OS 无关 SSOT 配置层、`ConfigSnapshotCache<T>`、`RollingStore<T>`、`BoundedRing`/`BoundedTopK`/`BoundedLruCache`、`PathPrefixTrie`、`ProbeIR`、`pal::testing` |
| `crates/maint-win32` | 原生 Win32/NT/MFT/USN/PDH/COM/WMI/WOF/Restart Manager/`virtdisk`/SIMD/NVML/Task Scheduler/DNS-DoH 实现与共享 `daemon_rt` |
| `crates/maint-analytics` | 窄域审计、4-Zone AutoGC、`RuntimeGovernor`、`memcache` OLS、`blake3`/ReFS 去重、多助手会话蒸馏、SQLite 台账 |
| `crates/maint-cli` | 生产二进制 `maint.exe`（维护、`uac-batch`、`deploy`、`verify-prod`、`mcp-serve`）+ 开发二进制 `maint-dev.exe`（`release`/`bench`/`changelog`/`git`） |
| `crates/maintd-user` | 无窗口 Medium-IL 守护进程（`3s`/`9s` 自适应看护、`EcoQoS` Governor、生命周期状态机） |
| `crates/maintd-sys` | 无窗口 High-IL 守护进程（可选代理监管、`NotifyIpInterfaceChange` DoH 守卫、`LockFreeRing` 遥测） |
| [`AGENTS.md`](AGENTS.md) · [`docs/agent-guide.zh-CN.md`](docs/agent-guide.zh-CN.md) | **AI Agent 专读指南**：用途速览、命令选择、只读/写边界与架构地图（[English](docs/agent-guide.md)） |
| [`docs/evolution-and-architecture.zh-CN.md`](docs/evolution-and-architecture.zh-CN.md) | **Phase 0 → Stage 32 完整演进编年史**与架构设计动机（[English](docs/evolution-and-architecture.md)） |
| [`docs/config-driven-architecture.zh-CN.md`](docs/config-driven-architecture.zh-CN.md) | **配置驱动、泛化中立默认、预设模板与泛型内核原语**（[English](docs/config-driven-architecture.md)） |
| [`docs/win32-kernel-internals.zh-CN.md`](docs/win32-kernel-internals.zh-CN.md) | **Win32/NT 内核原语深度详解**：MFT/USN、WOF 熵、Restart Manager、VHDX、SIMD 与并发（[English](docs/win32-kernel-internals.md)） |
| [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md) | **协议与遥测契约**：CLI、MCP 动态 Profile、退出码与 22 条 `CON-*` 规则（[English](docs/agent-telemetry-contract.md)） |
| [`docs/benchmarking.zh-CN.md`](docs/benchmarking.zh-CN.md) | **三层防退化基准门禁指南**（[English](docs/benchmarking.md)） |
| [`CONTRIBUTING.zh-CN.md`](CONTRIBUTING.zh-CN.md) · [`SECURITY.zh-CN.md`](SECURITY.zh-CN.md) · [`SUPPORT.zh-CN.md`](SUPPORT.zh-CN.md) · [`CODE_OF_CONDUCT.zh-CN.md`](CODE_OF_CONDUCT.zh-CN.md) | 贡献规范、双完整性安全边界、社区支持与行为准则（[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Support](SUPPORT.md)） |
