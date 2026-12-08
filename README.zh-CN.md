# `Maint`

> **极速、可回滚、零 Panic 的纯 Rust Windows 10/11 系统维护内核、静默双权限调速守护进程、跨代理时区联动引擎与 Agent 原生 MCP 2.0 + 开放遥测总线控制面。**
>
> **`Maint` 含义：** 既是系统维护（**Maintenance**）的工程简写，也代表 **M**achine-agnostic、**A**I-native **I**nfrastructure & **N**etwork **T**elemetry *(前身仓库标识 `pc-maintenance-rs`)*。
>
> 最后验证：2026-12-09（`v0.29.0`）· **最新发布：** [`v0.29.0`](https://github.com/guilingzhouyi-creator/Maint/releases/tag/v0.29.0) · **[下载 `maint-v0.29.0-win64.zip`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v0.29.0/maint-v0.29.0-win64.zip)** · **[SHA256 校验文件](https://github.com/guilingzhouyi-creator/Maint/releases/download/v0.29.0/SHA256SUMS-v0.29.0.txt)** · **[CycloneDX SBOM](https://github.com/guilingzhouyi-creator/Maint/releases/download/v0.29.0/maint-v0.29.0-sbom.cdx.json)**

[English](README.md) · [简体中文](README.zh-CN.md) · [文档中心](docs/README.zh-CN.md) · [Changelog (EN)](CHANGELOG.md) · [更新日志 (中文)](CHANGELOG.zh-CN.md) · [Agent 导读](docs/agent-guide.zh-CN.md) · [演进历程与架构](docs/evolution-and-architecture.zh-CN.md) · [配置驱动与泛化架构](docs/config-driven-architecture.zh-CN.md) · [Win32 内核原语详解](docs/win32-kernel-internals.zh-CN.md) · [遥测与 MCP 协议契约](docs/agent-telemetry-contract.zh-CN.md) · [基准测评指南](docs/benchmarking.zh-CN.md)

[![CI](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml)
[![CodeQL](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml)
[![Security](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guilingzhouyi-creator/Maint/badge)](https://scorecard.dev/viewer/?uri=github.com/guilingzhouyi-creator/Maint)
[![Release](https://img.shields.io/github/v/release/guilingzhouyi-creator/Maint?style=flat-square)](https://github.com/guilingzhouyi-creator/Maint/releases)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6?style=flat-square)
![Language](https://img.shields.io/badge/rust-1.89%2B%20Pure%20Rust-DEA584?style=flat-square)
![Safety](https://img.shields.io/badge/clippy-zero--panic%20enforced-2EA043?style=flat-square)
![Protocol](https://img.shields.io/badge/agent-JSONL%20%2B%20MCP%202.0-6E40C9?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

---

## `Maint` 为了解决什么问题？

Windows 开发机与 AI 工作站的日常维护往往依赖散落的 PowerShell / WMI 脚本、单点清理小工具与硬编码代理补丁，长期存在五大痛点：`1–2 秒` 的 CLR 运行时冷启动开销、高/低权限变更混杂且缺少可逆隔离机制、高频全盘扫描加剧 SSD 读写磨损、跨代理切换时系统与工具链时区/区域冲突漂移，以及非结构化高冗余日志难以低 Token 接入本地 Coding Agent。

`Maint` 使用 **6-Crate 纯 Rust 工作区**彻底替代这套碎片化链路，提供五项核心工程保障：

| 核心价值 | 开箱即用体验 |
| :--- | :--- |
| **安全、可后悔的磁盘清理** | 默认只读 Dry-Run（`plan -> apply --approve -> rollback`）。删除目标自动迁入 30 分钟 TTL SHA-256 隔离箱，严守 `PathPrefixTrie` 白名单护栏，绝不误伤云盘离线存根与活硬链接。 |
| **SSD 防磨损与热功耗保护** | 4-Zone 轮巡 AutoGC + `< 0.1 ms` NTFS USN 日志游标自动跳过无变更卷；`ComputeGuard` 在电池供电、全屏前台应用或 NVMe 高温时自动降载并发哈希与压缩。 |
| **无控制台窗口双权限静默守护** | Medium-IL 无窗口 `maintd-user.exe`（`EcoQoS`、`3s/9s` 自适应退避、`0..15m` 冷启动内存峰值捕获）与可选 High-IL `maintd-sys.exe` 协同分工，彻底告别计划任务弹控制台窗口与频繁 UAC 弹窗。 |
| **Agent 原生 MCP 2.0 与开放遥测总线** | 冷启动 stdio `maint mcp-serve`（`Core`/`Standard`/`Full`）支持 `outputSchema` 与 `resources/subscribe`、覆盖 7 大配置的 `maint_config` 控制面、可选 `telemetry_digest` 统计与零 UI 渲染 **CloudEvents v1.0 / OpenMetrics 1.0 / OTLP JSON / SSE / SDDL 命名管道** 数据流。 |
| **跨代理时区联动与退出还原** | 可选 `auto_proxy` 与 `O(1) NormalizedPortMap` 自动识别 HTTP/SOCKS5/Mixed/WinINET/TUN 代理，结合 `icu.dll` 与防抖断路器同步 OS/`HKCU TZ`/WSL 时区与工具链探针，代理退出严格按 `env-tz-baseline.json` 无损复原。 |

- **生产运行域**（`maint.exe`、`maintd-user.exe`、`maintd-sys.exe`）：零调试符号 PE32+ 二进制（`DebugDirectory == 0`、零 `.pdb`、零 `self-test` 路由、零开发发布代码）。
- **开发与发版域**（`maint-dev.exe`，需 `--features dev-ops` 启用）：将 `release`、`bench`、`changelog` 与 `git` 工程流水线彻底移出生产主目录。

---

## 核心设计原则：泛化中立默认 vs. 可选预设与站点覆盖层

本项目在架构上严格区分 **跨机器通用的中立内核** 与 **宿主特定集成 / 个人配置**：

1. **开箱中立默认（Neutral Default）**：
   - 默认 `network_profile.enabled = false`（`neutral` 预设），不强接管任何代理端口或系统 DNS；核心策略中的站点路径（`dev_drive_root`、`manual_path`）均保持为空。
   - 执行 `maint init --discover` 时自动识别本地卷、ReFS Dev Drive、WSL 发行版、GPU、`PATH` 工具链（含 `cargo`/`go`/`node`/`bun`/`dotnet`/`uv` 等）、活跃监听端口与 AI 编程助手存储路径。
2. **首次安装端口与网络栈治理公示（First-Install Disclosure）**：
   - 初始化阶段由 `NetworkManagementDisclosure` 盘点本机监听套接字并归入 65,536 槽位 `O(1) NormalizedPortMap`，向用户或 Agent 公示并由其显式选择 `ask`（默认公示）、`skip`、`--network-preset auto_proxy`、`managed` / `--network-preset local_ports` 或 `--network-preset proxypair_doh`，亦支持后续通过 MCP `maint_net_config` 随时切换。
3. **局部覆盖层隔离（`*.local.json`）**：
   - 本机特定盘符、附加受保护前缀、自定义 `RecognitionZoneSpec` / `RegisteredRuleSpec` / `AutoGcPathRuleSpec`、端口契约 `ports.json` 与可选扩展组件统一落在 `<MAINT_HOME>\config\policy.local.json`，缺失可选工具时一律优雅降级为 `SKIPPED`。

---

## 核心工程能力（`v0.28.0`）

- **双完整性级别（Dual-IL）守护与共享运行时（`daemon_rt`）**：
  - `maintd-user.exe`（Medium IL）：`windows` 无窗口子系统、双速退避（活跃 `3s` / 闲置 `9s`）守护、固定锚点 `RuntimeGovernor`（开机窗口 `60s–180s`、高压 `120s`、常态 `300s`、电池/全屏闲置 `600s`）、`0..15m` 开机峰值包络、`WM_QUERYENDSESSION`/`PBT_APMSUSPEND` 关机落盘与 `ProcessEcoQosGuard`。
  - `maintd-sys.exe`（High IL，可选）：无窗口代理监管、`NotifyIpInterfaceChange` 事件驱动 DoH 守卫、`LockFreeRing` 内核事件环采集与白名单单次 UAC 管理员批处理（`maint uac-batch`）。
- **区域化防伤盘存储、MFT FRN 与权威 Win32 清理原语**：
  - 内置 4 个正交扫描区（`os_temp`、`dev_drive`、`ai_agents`、`caches_blindspot`）并支持动态注册自定义 Zone（`scan-zones-cache.json`），依靠 `< 0.1 ms` `FSCTL_QUERY_USN_JOURNAL` 脏区位掩码零读跳过干净分区。
  - 原生 `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` + `FindFirstFileExW(LARGE_FETCH)` 遍历结合单遍 `FSCTL_ENUM_USN_DATA` MFT FRN 全卷索引（`maint dedup --scan-backend auto|mft|worksteal`），配合目录 FRN 记忆化缓存、云盘离线存根保护（`FILE_ATTR_CLOUD_PLACEHOLDER_MASK`）、硬件 `FileId` 硬链接去重与 `<= 4 KiB` 小文件全量哈希跳检。
  - 泛化 `WofAlgorithm`（`Xpress4k`/`Xpress8k`/`Xpress16k`/`Lzx`）搭配 4 KiB 零堆香农熵预跳（`> 7.6 bits/byte`）、原生 `virtdisk.dll` 离线 VHDX 压缩、`rstrtmgr.dll` 文件锁进程归因、`FSCTL_SET_ZERO_DATA` 稀疏打孔、12 生态 `kondo` 工程产物清理、Winapp2 缓存规则（`Bun`、`NuGet`、`WinGet`、`JetBrains`、`Unreal DDC`）、无点号 Dev Drive 工具链根目录保护、ReFS 块级 CoW 去重及 `DriverStore`/`MSI` 只读审计（`A16`/`A17`）。
- **机械亲和内核、有界容器与高性能 SQLite 分析**：
  - 直接从 `ProcessTableSoA` 的 `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]` 提取进程累计 I/O 读写字节（`spi_io_transfer_bytes`），消除每拍 `GetProcessIoCounters` 句柄打开与 4 个临时线程开销，辅以 $O(1)$ `OpenProcess` + `GetExitCodeProcess` 存活判定。
  - 集成运行时 `AVX2`/`SSE2` + 64-bit SWAR UTF-16 原语、流式 `Aho-Corasick` 路径与模板剥离过滤（`AcPatternMatcher` + `PathPrefixTrie`）、`memchr` 惰性压缩 `RollingStore<T>`、零系统调用 `KUSER_SHARED_DATA` 时钟、`NtQuerySystemInformation(80)` Standby `0..=7` 剖析、平摊 $O(1)$ `BoundedLruCache<K, V>`、`BoundedRing<T, N>`、`BoundedTopK<T>`、`RunningStats`、强类型 `#[derive(Serialize)]` 热路径以及带覆盖索引 + 零拷贝 BLOB 扫描的 SQLite WAL 台账（`usage-ledger.sqlite`，支持 WAL-only 无锁 `wal_checkpoint(TRUNCATE)` / `VACUUM`）。
- **内核并发安全、>64 核拓扑感知与全无界阻塞消除**：
  - 将 `LockFreeRing` 拆分为 `!Sync` `(RingProducer, RingConsumer)`，补全 `< 4 GiB` 分块 ReFS 克隆、无 TOCTOU 的 `punch_zero_ranges_sparse`、基于 `GetVolumePathNameW` 的挂载 Dev Drive 探测、`FSCTL_GET_REPARSE_POINT` 区分本地 OneDrive 与 Junction、多卷粘性 USN 游标、多 WSL 发行版清理，以及 `LocalAppDataLow` / AI 模型 / 多配置浏览器 / 系统转储全盘覆盖。
  - 以纯 Win32 卷句柄重写 Dev Drive 探测摆脱 WMI 开销，统一为 WMI / `reg.exe` / `netsh.exe` / `wsl.exe` 设定硬超时，校验 UDP DNS 事务 ID/来源 IP 与 PDH `CStatus`，合并审计冗余遍历并持久化 `RuntimeGovernor` PDH 采样器，同时基于 `OnceLock` 缓存 `GetLogicalProcessorInformationEx`（>64 核）/ NVML / 旋转盘 / 簇大小与单飞刷新。
- **跨代理泛化发现、`icu.dll` 时区联动与高精简 Agent 日志**：
  - 彻底摆脱 Clash / ProxyBridge 硬绑定：`discover_active_proxy_runtime` 动态识别 HTTP、SOCKS5（纯 Rust RFC 1928 + Chunked 解码）、Mixed、WinINET/PAC 与 TUN 虚拟网卡，配合 `IpInterfaceWatcher` 瞬时重探及 65,536 槽位 `NormalizedPortMap`。
  - 全球时区协同与冲突自愈：通过 Windows 原生 `icu.dll` 解析全球出口 IANA 时区，中权限守护借道 `Global\MaintSysTzSync` 委派系统写时区，内置 `TzSwitchStabilizer` 防抖滞回与断路器、两层工具链时区冲突探针（`maint tz-probe [--deep]`），退出自动按 `state\env-tz-baseline.json` 还原原状。
  - AI 会话金库与低 Token 遥测：四级无损 AI 会话存储生命周期（SQLite FTS5 + `.maintpack`）与关键跃迁单发 `MaintEvent`，结合 `NET` 域动态出口 IP/冷却聚类将高频告警高密度压缩直供 MCP `maint_reports`。
- **静默生态感知 AutoGC、双文件系统去重与寿命预测（`v0.20.0`）**：
  - 低干扰常驻 AutoGC 结合 ReFS `RefsDirWatcher`（`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`）、NTFS USN 脏父目录采样、多生态 `GcRootsIndex` 根锚定、`FileId` CAS 硬链接物理体积精准记账、实测有效回缩率 WOF（`compress_file_wof_measured`）、`immutable_dedup_roots` NTFS 硬链接去重与 ReFS CoW 克隆，以及多卷指数移动平均 `RunwayForecast`。
- **无头开放遥测总线、`LoggingPolicy` v4 与纯净化零兼容基线（`v0.28.0`）**：
  - 严守内核零 SVG/UI 渲染原则，为外部独立 UI 与采集器暴露标准只读开放总线（`/v1/telemetry/{discovery,health,snapshot,series,openmetrics,otlp-metrics,schema,asyncapi,stream}`、`/v1/runtime/{daemons,capabilities}`、`/v1/logs/health`、`/v1/reports/*`、`/metrics` OpenMetrics 1.0、`/v1/otlp/{metrics,logs}` OTLP/HTTP JSON），支持 CloudEvents v1.0 WHATWG SSE（`?types=`、`?includeSnapshot=true`、`Last-Event-ID` 与每启动轮换 Bearer Token）、SDDL ACL 命名管道 `\\.\pipe\MaintTelemetryV1` 与 Webhook/OTLP Collector。
  - `LoggingPolicy` v4 面向 Agent 提供按组件路由（`minLevel`/`componentLevels`）、`stormDedupSecs` 突刺折叠、锁外 `.pending -> .gz` 轮转、`traceId`/`parentOpId`/`sigId`/`hintCmd` 诊断字段及 `schema = 2` `live_offsets` 日志游标；配合 64B 缓存行对齐有序 `MDED05` 纯 BLAKE3 去重索引（$O(\log N)$ 二分查找）与纯列式 `ProcessTableSoA`（`CompactName`）。
  - 统一 `maint config` 与动态聚合 `maint_inspect`、`maint_config`（搭配 `outputSchema`、`structuredContent` 与 `resources/subscribe`），在零历史兼容壳下通过 `CompatGate`（`v0.28.0-architecture-pure`，`T1–T4 = 0`）守护全部 7 大核心配置与双权限安全边界。

---

## 系统架构图

```mermaid
flowchart LR
    Agent["人工 / Coding Agent / IDE"] -->|"JSON / JSONL / 语义退出码 / stdio MCP 2.0"| CLI["maint.exe (maint-cli)"]
    Dev["维护者 / CI 流水线"] -->|"release / bench / changelog / git (dev-ops)"| DevCLI["maint-dev.exe"]
    subgraph Kernel["纯 Rust 核心工作区"]
        CLI --> Analytics["maint-analytics<br/>窄域审计 / Zone AutoGC / Governor / 去重 / SSE 总线"]
        DevCLI --> CLI
        Analytics --> Sessions["maint-sessions<br/>会话脱敏 / 蒸馏 / SQLite 台账 / .maintpack 金库"]
        Analytics --> Win32["maint-win32<br/>NT / MFT / USN / DXGI / PDH / COM / WOF / RM / VHDX / NVML"]
        Sessions --> Win32
        Sessions --> Core
        Analytics --> Core["maint-core<br/>SSOT 覆盖层 / ProbeIR / PrefixTrie / 对象池 / PAL"]
        Win32 --> Core
    end
    subgraph Daemons["双权限无窗口守护进程"]
        UserD["maintd-user.exe (Medium IL)<br/>3s/9s 守护 + EcoQoS Governor"] --> Analytics
        SysD["maintd-sys.exe (High IL, 可选)<br/>网络监管 + DoH 守卫 + LockFreeRing"] --> Win32
    end
    Analytics -->|"原子 RollingStore JSONL + WAL SQLite"| State["%LOCALAPPDATA%\\Maint"]
    UserD -->|"CloudEvents v1.0 / OpenMetrics 1.0 / OTLP JSON / SSE"| Consumers["外部消费端 / 仪表盘 / 采集器"]
```

---

## 与 GitHub 同类工具对比与生态融合

`Maint` 并非简单重复单一清理脚本或监控面板，而是把多类开源优秀算法融入统一的**配置驱动、可回滚、跨网络连续、Agent 原生系统治理内核**：

| 生态分类与代表项目 | 核心定位 | 权限与安全模型 | 核心算法 / 磁盘策略 | 自动化与 Agent 能力 |
| :--- | :--- | :--- | :--- | :--- |
| **`winutil`** / **`Win11Debloat`** | 交互式 PowerShell 系统调优/去预装 | 全局提权脚本；依赖还原点恢复 | 一次性注册表与包操作 | 面向人类界面；无常驻调速、无 MCP |
| **`BleachBit`** / **`CompactGUI`** / **`Czkawka`** / **`kondo`** | 缓存清理、WOF 压缩、重复文件、工程构建产物清理 | 独立桌面工具或前台 CLI | CleanerML 规则、香农熵跳扫、边缘哈希、前缀剪枝 | 单一工具各自孤立；无统一 PDH/USN 编排与策略覆盖层 |
| **`windows_exporter`** / **`bottom`** | Windows 指标导出 / 终端监视器 | 纯只读监控 | 指标抓取 / TUI 刷新 | 面向后端监控栈或人工终端；不提供自愈与清理 |
| **`Maint`** | **端侧系统维护、跨代理时区联动与开放遥测统一内核** | **Dual-IL 分权 + 默认 Dry-Run + `PathPrefixTrie` 防误删 + 30m SHA-256 隔离与一键 `rollback`** | **融合 CleanerML + `kondo` + `Czkawka`（`blake3`/ReFS CoW/NTFS 硬链接）+ `CompactGUI` 熵预跳 + 4-Zone USN/MFT FRN** | **冷启动 stdio MCP 2.0（`outputSchema`/`subscribe`）、7 配置控制面、CloudEvents/OpenMetrics/OTLP 总线与 `.maintpack` 会话金库** |

---

## 快速上手

### 方式一：终端用户 5 分钟极速体验（下载预编译 Release 包）

1. 前往 [GitHub Releases](https://github.com/guilingzhouyi-creator/Maint/releases) 下载最新 `maint-vX.Y.Z-win64.zip` 与 `SHA256SUMS-vX.Y.Z.txt`（可选用 GitHub CLI 校验构建溯源）：
   ```powershell
   gh attestation verify maint-vX.Y.Z-win64.zip -R guilingzhouyi-creator/Maint
   ```
2. 解压至独立目录（如 `C:\Maintenance`），以只读方式自动探测本机硬件、Dev Drive、工具链与 AI 助手存储：
   ```powershell
   # 初始化主目录（保持网络设置中立默认，不修改既有代理或 DNS）
   .\bin\maint.exe --home C:\Maintenance init --discover --format json

   # 可选：查看本机能力画像与监听端口公示
   .\bin\maint.exe --home C:\Maintenance capabilities --format jsonl
   ```
3. 执行首次亚秒级巡检，并体验「先生成计划、审批执行、一键回滚」零风险清理流程：
   ```powershell
   .\bin\maint.exe --home C:\Maintenance audit --scope Quick --no-wsl --agent-summary
   .\bin\maint.exe --home C:\Maintenance plan --target clean --out .\clean-plan.json
   .\bin\maint.exe --home C:\Maintenance apply --plan .\clean-plan.json --approve
   .\bin\maint.exe --home C:\Maintenance rollback --plan .\clean-plan.json
   ```
4. **接入 AI 编程助手（MCP 2.0）**：将 [`.mcp.json.example`](.mcp.json.example) 复制为 `.mcp.json`（默认已忽略提交），把 `command` 指向 `C:\Maintenance\bin\maint.exe`（`mcp-serve --profile standard`）。

### 方式二：源码构建、基准验证与原子部署（开发者与维护者）

```powershell
# 代码格式、零 Panic Clippy 门禁与全量测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features "maint-core/testing,dev-ops" -- -D warnings
cargo test --workspace --features "maint-core/testing,dev-ops"

# 按包分别编译剥离生产产物与开发端 maint-dev（防止特性合并污染 maintd-user 体积）
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# 启用 Git Hooks、左移校验、基准回归、自动发版与现网零脚本部署
.\target\release\maint-dev.exe git install-hooks --approve
.\target\release\maint-dev.exe git preflight --full
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe
.\target\release\maint-dev.exe release --follow-commits --run-bench --git-commit --git-tag
.\target\release\maint.exe deploy --source-bin-dir dist\maint-vX.Y.Z-win64\bin --home C:\Maintenance --force-restart-daemons --approve
```

---

## 实测性能与三层回归门禁（`benches/baseline.json`）

以下为 Windows 11 x64（`stable-x86_64-pc-windows-gnu`、`LTO=fat`、`DebugDirectory == 0`）下通过 `maint-dev.exe bench --include-live-host-readonly` 对照 [`benches/baseline.json`](benches/baseline.json) 验证的核心指标：

| 层级 | 制品 / 基准指标 | 基线记录值 | 硬性 SLA 上限 | 保护路径说明 |
| :--- | :--- | ---: | ---: | :--- |
| Binary | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | **8.94 / 4.55 / 2.54 MiB** | 11 / 9 / 4 MB | 单 CGU + `opt-level="s"` 隔离剥离产物体积 |
| Micro | `query_power_and_idle_status` | **0.68 us** | 250 us | 电源/全屏与 `KUSER_SHARED_DATA` 时钟 |
| Micro | `scan_zone_select_interleaved` | **1.82 us** | 25 us | 4-Zone TTL 与缓存 `Aho-Corasick` USN 掩码 |
| Micro | `query_os_memory_quick` | **25.50 us** | 500 us | 系统句柄、线程、提交峰值与缓存统计 |
| Micro | `mded05_edge_cache_lookup` | **1.01 ms** | 8 ms | 64B 缓存行对齐有序 BLAKE3 边缓存 $O(\log N)$ 二分查找 |
| Micro | `snapshot_processes_soa` | **2.47 ms** | 50 ms | 池化单遍 `NtQuerySystemInformation` 纯列式 `ProcessTableSoA` |
| Micro | `memcache_3072_report_build` | **8.46 ms** | 90 ms | `memchr` 预过滤 SoA OLS + `RunningStats` |
| Micro | `usage_ledger_query_analytics_1k` | **1.34 ms** | 15 ms | WAL SQLite 索引多窗口分析查询 |
| CLI / MCP | `--help` / `schema audit` / `mcp-serve` | **29.18 / 29.63 / 30.36 ms** | 200 / 200 / 300 ms | 同步冷启动 CLI 与 JSON-RPC 2.0 握手 |
| Sandbox / Live | `audit --scope Context` / `Network` / `Security` | **41.01 / 175.09 / 427.12 ms** | 700 / 600 / 1,200 ms | 并行 WMI / COM / Win32 窄域健康巡检 |
| Sandbox / Live | `plan --target clean` / `governor --once --dry-run` / `audit --scope Quick` | **415.12 / 873.89 / 924.14 ms** | 2,000 / 2,600 / 2,500 ms | 原生 UTF-16 `NtQueryDirectoryFileEx` 与 500 ms PDH 并发 |

> 完整 33 项基准矩阵与统计抗抖动阈值请参阅 [`docs/benchmarking.zh-CN.md`](docs/benchmarking.zh-CN.md)。

---

## 工作区目录与中英技术文档全索引

| 路径 | 职责说明 |
| :--- | :--- |
| `crates/maint-core` | OS 无关 SSOT 配置层、`ConfigSnapshotCache<T>`、`RollingStore<T>`、`BoundedRing`/`BoundedTopK`/`BoundedLruCache`、`PathPrefixTrie`、`ProbeIR`、`pal::testing` |
| `crates/maint-win32` | 原生 Win32/NT/MFT/USN/DXGI/PDH/COM/WMI/WOF/Restart Manager/`virtdisk`/SIMD/NVML/Task Scheduler/DNS-DoH 与共享 `daemon_rt` |
| `crates/maint-sessions` | AI 会话脱敏/蒸馏、`usage-ledger` SQLite WAL + FTS5、多助手适配器、`.maintpack` 压缩金库与 SQLite 维护 |
| `crates/maint-analytics` | 窄域审计、4-Zone AutoGC、`RuntimeGovernor`、`memcache` OLS、`blake3`/ReFS 去重与 SSE 开放总线（重导出 `maint-sessions`） |
| `crates/maint-cli` | 生产二进制 `maint.exe`（维护、`uac-batch`、`deploy`、`verify-prod`、`mcp-serve`）+ 开发二进制 `maint-dev.exe`（`release`/`bench`/`changelog`/`git`） |
| `crates/maintd-user` | 无窗口 Medium-IL 守护进程（`3s`/`9s` 自适应看护、`EcoQoS` Governor、生命周期状态机） |
| `crates/maintd-sys` | 无窗口 High-IL 守护进程（可选代理监管、`NotifyIpInterfaceChange` DoH 守卫、`LockFreeRing` 遥测） |
| [`docs/README.zh-CN.md`](docs/README.zh-CN.md) · [`docs/README.md`](docs/README.md) | **中英双语文档中心总索引与阅读地图** |
| [`CHANGELOG.md`](CHANGELOG.md) · [`CHANGELOG.zh-CN.md`](CHANGELOG.zh-CN.md) | **面向用户可读的中英双语更新日志与版本亮点** |
| [`AGENTS.md`](AGENTS.md) · [`docs/agent-guide.zh-CN.md`](docs/agent-guide.zh-CN.md) | **AI Agent 专读指南**：用途速览、命令选择、只读/写边界与架构地图（[English](docs/agent-guide.md)） |
| [`docs/evolution-and-architecture.zh-CN.md`](docs/evolution-and-architecture.zh-CN.md) | **完整演进编年史（`v0.1.0 – v0.28.0`）**与架构设计动机（[English](docs/evolution-and-architecture.md)） |
| [`docs/config-driven-architecture.zh-CN.md`](docs/config-driven-architecture.zh-CN.md) | **配置驱动、7 大覆盖层、泛化中立默认与泛型内核原语**（[English](docs/config-driven-architecture.md)） |
| [`docs/win32-kernel-internals.zh-CN.md`](docs/win32-kernel-internals.zh-CN.md) | **Win32/NT 内核原语深度详解**：MFT/USN、ReFS 监听、WOF 熵、命名管道与 SIMD（[English](docs/win32-kernel-internals.md)） |
| [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md) | **协议与遥测契约**：CLI、无头开放总线、MCP 2.0、退出码与 22 条 `CON-*` 规则（[English](docs/agent-telemetry-contract.md)） |
| [`docs/compat-policy.zh-CN.md`](docs/compat-policy.zh-CN.md) | **纯净化 `CompatGate`（`T1–T4 = 0` 棘轮门禁）**（[English](docs/compat-policy.md)） |
| [`docs/benchmarking.zh-CN.md`](docs/benchmarking.zh-CN.md) | **三层防退化基准门禁指南**（[English](docs/benchmarking.md)） |
| [`CONTRIBUTING.zh-CN.md`](CONTRIBUTING.zh-CN.md) · [`SECURITY.zh-CN.md`](SECURITY.zh-CN.md) · [`SUPPORT.zh-CN.md`](SUPPORT.zh-CN.md) · [`CODE_OF_CONDUCT.zh-CN.md`](CODE_OF_CONDUCT.zh-CN.md) | 贡献规范、双完整性安全边界、社区支持与行为准则（[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Support](SUPPORT.md)） |
