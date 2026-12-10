<div align="center">

# Maint

### 一套纯 Rust 系统内核，管住你的 Windows 开发机与 AI 工作流。

**可回滚清理、无窗口双权限守护、第三方伴生托管与声明式网络栈。**<br>
用单个零 Panic 二进制家族替代散落的 PowerShell 脚本、黑箱清理器和硬编码代理补丁。<br>
默认只读干跑，操作留底可还原，原生适配任意 MCP 2.0 编程助手。

[![CI](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml) [![CodeQL](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml) [![Security](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guilingzhouyi-creator/Maint/badge)](https://scorecard.dev/viewer/?uri=github.com/guilingzhouyi-creator/Maint) [![Release](https://img.shields.io/github/v/release/guilingzhouyi-creator/Maint?style=flat-square&color=111111)](https://github.com/guilingzhouyi-creator/Maint/releases) ![License](https://img.shields.io/badge/license-MIT-111111?style=flat-square)<br>
![Platform](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?style=flat-square) ![Rust](https://img.shields.io/badge/Pure%20Rust-1.89%2B-DEA584?style=flat-square) ![Safety](https://img.shields.io/badge/clippy-zero--panic-2EA043?style=flat-square) ![Protocol](https://img.shields.io/badge/MCP%202.0-Open%20Bus-6E40C9?style=flat-square)

**[文档中心](docs/README.zh-CN.md)** &nbsp;·&nbsp; **[快速开始](#快速开始)** &nbsp;·&nbsp; **[更新日志](CHANGELOG.zh-CN.md)** &nbsp;·&nbsp; **[Agent 导读](docs/agent-guide.zh-CN.md)** &nbsp;·&nbsp; **[安全策略](SECURITY.zh-CN.md)** &nbsp;·&nbsp; [English](README.md) · **简体中文**

<sub>最后验证：2026-12-10（`v1.4.0`）· 最新发布：[`v1.4.0`](https://github.com/guilingzhouyi-creator/Maint/releases/tag/v1.4.0) · [下载 `maint-v1.4.0-win64.zip`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v1.4.0/maint-v1.4.0-win64.zip) · [SHA256 校验](https://github.com/guilingzhouyi-creator/Maint/releases/download/v1.4.0/SHA256SUMS-v1.4.0.txt) · [CycloneDX SBOM](https://github.com/guilingzhouyi-creator/Maint/releases/download/v1.4.0/maint-v1.4.0-sbom.cdx.json)</sub>

</div>

<br>

## Maint 适合你吗？

在 Windows 上同时跑多套开发工具链、本地代理、常驻后台服务和一堆 AI Coding Agent，很快就会碰上老毛病：PowerShell 每次冷启动卡 `1–2 秒`、管理员脚本和用户态清理混在一起无法回滚、高频扫盘加速 SSD 磨损、代理切换时时区漂移、日志杂乱到 AI 根本没法消费。

**Maint** 用一个 **7-Crate 纯 Rust 内核**把整套维护流收归同一套确定性控制面：

- **默认只读，动手必可回滚**：所有清理先出带 SHA-256 校验的 30 分钟计划（`plan -> apply --approve -> rollback`），目标先迁入隔离箱而非直接物理抹除，配合 `PathPrefixTrie` 严防误删。
- **不伤盘、不抢算力的自动回收**：4-Zone 轮巡 AutoGC + `< 0.1 ms` NTFS USN 脏游标直接跳过干净分区；电池供电、全屏前台运行或 NVMe 偏热时由 `ComputeGuard` 自动让路。
- **静默双权限后台守护**：无控制台窗口的 Medium-IL `maintd-user.exe` 与可选 High-IL `maintd-sys.exe` 严守权限边界，彻底告别定时任务弹窗与频繁 UAC 打断。
- **第三方伴生托管与声明式网络栈**：在 `third-party-extensions.json` 安全托管用户态伴生服务，自带 HTTP/JSON 语义探针、防抖热重载、TTL 暂停标记与独立 `EXT` 日志；支持按进程别名隔离并编排 `.pbprofile` 网络策略。
- **Agent 原生 MCP 2.0 与无头遥测总线**：内置冷启动 stdio `maint mcp-serve`（`Core` / `Standard` / `Full`）、5 目标 / 8 域 JSON-Pointer 覆盖面与 `config doctor`、SQLite FTS5 + `.maintpack` 无损会话金库，以及标准 CloudEvents / OpenMetrics / OTLP / SSE 数据流。

如果你只用一台轻度办公、不跑构建缓存也不开 AI Agent 的原生 Windows 虚拟机，系统自带的存储感知就已经够用。如果你把 Windows 当作主力开发机与本地 AI 工作站，Maint 会让这台机器长期保持干净、可控、可被 Agent 安全协同。

---

## 快速开始

**1 · 下载**：前往 [GitHub Releases](https://github.com/guilingzhouyi-creator/Maint/releases) 下载 [`maint-v1.4.0-win64.zip`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v1.4.0/maint-v1.4.0-win64.zip) 与 [`SHA256SUMS-v1.4.0.txt`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v1.4.0/SHA256SUMS-v1.4.0.txt)，解压到独立主目录（如 `C:\Maintenance`）。

<sub>可用 `gh attestation verify maint-v1.4.0-win64.zip -R guilingzhouyi-creator/Maint` 核验 SLSA 构建溯源。Maint 出厂保持网络中立（`enabled = false`）且零私有路径硬编码；本机差异统一落在 `<MAINT_HOME>\config\*.local.json`，升级永不覆盖。</sub>

**2 · 探测本机画像**（纯只读，不会改动 `<MAINT_HOME>` 之外的任何系统设置）：

```powershell
.\bin\maint.exe --home C:\Maintenance init --discover --format json
.\bin\maint.exe --home C:\Maintenance capabilities --format jsonl
```

**3 · 在终端里完成巡检、可逆清理、伴生托管、网络栈同步与 MCP 接入**：

```powershell
# 亚秒级体检并输出适合 Agent 消费的高精简摘要
maint --home C:\Maintenance audit --scope Quick --no-wsl --agent-summary

# 生成 30 分钟 TTL 隔离计划、审批执行并随时回滚
maint --home C:\Maintenance plan --target clean --out .\clean-plan.json
maint --home C:\Maintenance apply --plan .\clean-plan.json --approve
maint --home C:\Maintenance rollback --plan .\clean-plan.json

# 托管第三方伴生服务：TTL 临时暂停、错误聚类排查 EXT 日志
maint --home C:\Maintenance companion pause --id my-worker --ttl-min 30 --approve
maint --home C:\Maintenance companion logs --id my-worker --cluster-errors

# 检查并编译声明式网络栈、同步进程别名与 .pbprofile
maint --home C:\Maintenance net-stacks status
maint --home C:\Maintenance net-stacks sync --approve

# 向 Claude Code、Codex、Antigravity 等客户端提供 stdio MCP 2.0 服务
maint --home C:\Maintenance mcp-serve --profile standard
```

将 [`.mcp.json.example`](.mcp.json.example) 复制为 `.mcp.json`（默认 gitignore）并把 `command` 指向 `C:\Maintenance\bin\maint.exe`，即可把 `"maint"` 接入任意 MCP 客户端。

<details>
<summary><b>从源码编译、检验并原子部署</b>（分包隔离构建）</summary>

<br>

```powershell
# 代码格式、零 Panic Clippy 门禁与全工作区测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features "maint-core/testing,dev-ops" -- -D warnings
cargo test --workspace --features "maint-core/testing,dev-ops"

# 按包分别编译剥离态生产二进制与 dev-ops 开发工具
# 务必分包构建，避免 sqlite-sessions / dedup 特性合并污染 maintd-user 体积
cargo build --release --locked -p maint-cli --bin maint --features mimalloc-alloc
cargo build --release --locked -p maintd-user --bin maintd-user -p maintd-sys --bin maintd-sys --features mimalloc-alloc
cargo build --release --locked -p maint-cli --bin maint-dev --features dev-ops,mimalloc-alloc

# 执行推前预检、纯净契约兼容门禁、沙箱基准与现网热部署
.\target\release\maint-dev.exe git install-hooks --approve
.\target\release\maint-dev.exe git preflight --full
.\target\release\maint-dev.exe compat gate --format json
.\target\release\maint-dev.exe bench --sandbox-only --exe-path .\target\release\maint.exe
.\target\release\maint.exe deploy --source-bin-dir dist\maint-v1.4.0-win64\bin --home C:\Maintenance --force-restart-daemons --approve
```

</details>

---

## 整体结构

Maint 在代码边界上强制实施 **Dual-IL 权限隔离**，并将全部 Windows 原生 FFI 收口于 `maint-win32`，使 `maint-core` 保持纯 OS 无关。生产制品完全剥离开发与测试代码（`DebugDirectory == 0`、零 `.pdb`）。

```mermaid
flowchart LR
    Agent["人工 / Coding Agent / IDE"] -->|"JSON / JSONL / 语义退出码 / stdio MCP 2.0"| CLI["maint.exe (maint-cli)"]
    Dev["维护者 / CI"] -->|"release / bench / changelog / compat / git"| DevCLI["maint-dev.exe (dev-ops)"]
    subgraph Kernel["7-Crate 纯 Rust 工作区"]
        CLI --> Analytics["maint-analytics<br/>窄域审计 · 4-Zone AutoGC · Governor · 去重 · 开放总线"]
        CLI --> Sessions["maint-sessions<br/>会话脱敏 · 蒸馏 · Usage 台账 · .maintpack 金库"]
        Analytics --> Sessions
        Analytics --> Win32["maint-win32<br/>NT · MFT · USN · DXGI · PDH · COM · WOF · RM · VHDX · NVML"]
        Sessions --> Win32
        Sessions --> Core
        Analytics --> Core["maint-core<br/>SSOT 覆盖层 · ProbeIR · PrefixTrie · NetworkStacks · PAL"]
        Win32 --> Core
    end
    subgraph Daemons["双权限无窗口守护进程"]
        UserD["maintd-user.exe (Medium IL)<br/>3s/9s 守护 · EcoQoS · 伴生环路 · 开放总线"] --> Analytics
        SysD["maintd-sys.exe (High IL, 可选)<br/>cli / state / rescue / main · DoH 与 .pbprofile 守卫"] --> Win32
    end
    Analytics -->|"原子 RollingStore JSONL + WAL SQLite"| State["%LOCALAPPDATA%\\Maint"]
    UserD -->|"CloudEvents v1.0 / OpenMetrics / OTLP / SSE"| Consumers["外部 UI 与遥测采集端"]
```

| 产物 | 特性配置 | 完整性级别 | 核心职责 |
| :--- | :--- | :--- | :--- |
| **`maint.exe`** | 默认（`sqlite-sessions`） | Medium（或受控提权 `uac-batch`） | 日常命令行、`mcp-serve`、`deploy`、`verify-prod`、`tasks`、`companion`、`net-stacks` |
| **`maintd-user.exe`** | 最小集（`default-features = false`） | **Medium IL**（无窗口） | 常驻看护、`RuntimeGovernor`、用户态伴生托管、`EXT` 日志、开放总线 |
| **`maintd-sys.exe`** | 最小 Win32 + Core | **High IL**（无窗口） | 可选代理/DoH 守卫、`.pbprofile` SHA-256 热感知、低优 Standby 救援 |
| **`maint-dev.exe`** | `--features dev-ops` | 仅开发环境与 CI | `compat`、`bench`、`release`、`changelog`、`git`（严禁进驻生产主目录） |

---

## 核心能力

### 安全可回滚的清理与零磨损存储治理

用工程级、可撤销、懂磁盘磨损的原生引擎，取代直接硬删的清理脚本：

| 能力维度 | 工作方式与保护机制 |
| :--- | :--- |
| **隔离箱计划流** | `plan -> apply --approve -> rollback` 产出 30 分钟 TTL SHA-256 计划，清理对象移入 `<out_dir>\quarantine\<planId>\`，全路径必经 `PathPrefixTrie` 白名单校检。 |
| **4-Zone AutoGC 与 USN 游标** | 将扫盘切分为 `os_temp`、`dev_drive`、`ai_agents`、`caches_blindspot` 四区，依靠 `< 0.1 ms` NTFS USN 脏掩码与 ReFS `RefsDirWatcher` 跳过干净分区。 |
| **原生 NT 遍历与 MFT 索引** | 采用 `NtQueryDirectoryFileEx`、无锁工作窃取、原子 `VOLUME_SERIAL_CACHE`、云盘离线存根保护以及高权限 `FSCTL_ENUM_USN_DATA` MFT FRN 全卷索引。 |
| **WOF 压缩、CoW 去重与 VHDX** | 统一支持 `Xpress4k`/`8k`/`16k`/`Lzx` 压缩与 4 KiB 香农熵跳扫（`> 7.6 bits/byte`）、`MDED05` BLAKE3 边缘去重（ReFS 块克隆 / NTFS 硬链接）以及 `virtdisk.dll` 离线 VHDX 紧缩。 |

<details>
<summary><b><code>maint-win32</code> 中的系统级运维与硬件感知细节</b></summary>

- **文件锁归因（`rstrtmgr.dll`）**：遇占用文件直接返回精准锁源 PID 与应用名，告别盲目重试。
- **系统商店审计（`A16` / `A17`）**：原生对比 `%WINDIR%\Installer\*.{msi,msp}` 与 `%WINDIR%\INF\oem*.inf` 活跃设备引用（主路径零 `pnputil.exe` 子进程），配合白名单化 `maint uac-batch` 安全归档或 DISM `/StartComponentCleanup`。
- **低干扰调度（`ComputeGuard`）**：感知电池、全屏应用、活跃构建进程（`cargo`/`rustc`/`msbuild` 等）与 NVMe SMART 温度，动态下调 Rayon 并发度并启用 `EcoQoS`、`MEMORY_PRIORITY_VERY_LOW` 与 `IoPriorityHintVeryLow`。

</details>

### 静默双权限后台守护

所有后台巡检与提权维护都在无控制台窗口下完成，既不抢前景焦点，也不乱弹 UAC：

- **Medium-IL 用户守护（`maintd-user.exe`）**：`3s/9s` 自适应轮询、固定锚点 `RuntimeGovernor`、`0..15m` 开机内存峰值捕获（`boot-snapshots.jsonl`），并在关机/休眠事件（`WM_QUERYENDSESSION`/`PBT_APMSUSPEND`）触发原子落盘。
- **High-IL 系统守护（`maintd-sys.exe`）**：模块化拆分为 `cli`、`state`、`rescue` 与 `main`，空闲配置检测节流至 `30s`、无活跃代理时休眠延长至 `>= 60s`（显式重载事件仍瞬时唤醒），负责事件驱动 DoH 守卫与独立验权的低优 Standby 救援。
- **白名单 UAC 批处理（`maint uac-batch`）**：全部提权变更经静态规则校验（禁用不可逆 `/ResetBase`、校验未绑定 OEM 驱动、MSI 仅做可回滚隔离）。

### 第三方伴生托管与 `EXT` 日志独立分流

用同一套内核托管你本机的用户级伴生服务与 MCP 后台进程，既能自动自愈，又不会弄脏系统域权限与核心日志：

| 机制 | 安全与工程保障 |
| :--- | :--- |
| **Medium-IL 扩展存储** | `<out_dir>\config\third-party-extensions.json`（`--user-scope` / `userScope: true`）限定仅允许 `Limited` 权限，拦截 `cmd`/`powershell`/`wscript` 等 Shell 跳板与元字符注入，禁止覆盖核心 `\Maint-*` 任务；`maintd-sys.exe` **绝不读取该文件**。 |
| **HTTP/JSON 语义保活探针** | `CompanionLivenessProbeSpec` 支持环境变量/`.env` Bearer 鉴权、JSON Pointer 响应断言（`expected_json_eq`）、带冷却退避的精准恢复，并通过 `CompanionProbeContext` 单趟缓存复用端口/进程表。 |
| **防抖热重载与 TTL 暂停** | `watch_reload` 先校验改动后的 JSON 合法性再触发平滑重载；`maint companion pause --ttl-min N` 写入带到期时间的暂停旗标（`state\companion-pause-<id>.json`），到期自动恢复托管。 |
| **`EXT` 隔离日志与 `optional` 任务** | 伴生服务日志经互斥保护（`append_rotating_component_lines_locked`）独立落盘 `logs\companions\<stem>.log`（`domain = "EXT"`、`sourceScope = "third_party"`），支持 `maint report logs --scope core|third_party` 彻底分流；缺失 `optional` 任务不再产生健康误报。 |

### 声明式网络栈、进程别名隔离与 ICU 时区联动

Maint 默认严守中立（`network_profile.enabled = false`），绝不擅自劫持你的代理或 DNS：

- **首次安装端口公示与 `auto_proxy`**：`init --discover` 将活跃监听端口归入 65,536 槽位 O(1) `NormalizedPortMap`。按需开启 `auto_proxy` 后自动识别 HTTP、SOCKS5（RFC 1928）、Mixed、WinINET/PAC 与 TUN 适配器，并借助 Windows 原生 `icu.dll` 与 `TzSwitchStabilizer` 防抖联动 OS、`HKCU\Environment\TZ` 及 WSL 时区，退出按 `state\env-tz-baseline.json` 无损还原。
- **声明式 `network_stacks` 与进程别名**：在 `network-stacks(.local).json` 或 `third-party-extensions.json` 中声明每个伴生服务的路由策略（`DirectFirst`、`ProxyFirst`、`DirectOnly`、`Custom`）、`no_proxy` 规则与进程别名。`maint net-stacks sync` 自动分析规则冲突、编译 `.pbprofile`、通过 NTFS 硬链接或原子跨卷复制同步 SHA-256 校重后的可执行别名（`ensure_process_aliases`）、为伴生子进程注入 `CompanionSpawnEnv`，并在已批准的 `.pbprofile` SHA-256 变更时通知 `maintd-sys` 平滑重载。

### Agent 原生 MCP 2.0、开放遥测总线与无损会话金库

面向自动化与多客户端协作设计，内核严格保持零 UI / 零 SVG 渲染：

- **动态裁剪 stdio MCP 2.0（`maint mcp-serve`）**：支持 `2025-11-25` 协议与 `core`/`standard`/`full` 档案，声明强类型 `outputSchema`、`structuredContent` 与 `resources/subscribe`；所有变更默认 `dryRun: true` 且须同时开启 `expose_mutation_tools = true` 与 `approve: true`。
- **9 配置覆盖控制面（`maint config` / `maint_config`）**：通过 RFC 6901 JSON Pointer 统一管理 `policy`、`logging_policy`、`ports`、`dns_doh`、`network_stacks`、`agent_catalog`、`governance_matrix`、`elevation_registry` 与用户态 `third_party_extensions`，回滚备份隔离存于 `<out_dir>\backups\config\`，配套 `config doctor` 自检与 17 项嵌套 `split-local` 抽离，保护前缀与安全下限始终锁定不可削弱。
- **无头开放数据总线**：按需提供回环 HTTP/1.1（`/v1/telemetry/*`、`/metrics`、`/v1/otlp/*`、`/v1/logs/health`、`/v1/reports/*`）、WHATWG SSE（支持 `?types=`、`Last-Event-ID` 与每启动轮换 Bearer Token）及 SDDL 命名管道 `\\.\pipe\MaintTelemetryV1`。
- **四级无损 AI 会话金库（`maint-sessions`）**：自动脱敏凭证、写入 SQLite WAL + FTS5 台账（`usage-ledger.sqlite` + 无损 `api_calls_rollups`），并将冷会话归档为 FastCDC + 训练 Zstd 字典的 `.maintpack` 金库（支持 SHA-256 一键还原）。

---

## `v1.0.0` 纯净契约与三层回归基准

`v1.0.0` 正式清空全部历史兼容债务（`CURRENT_COMPAT_BUDGET.milestone = "v1.0.0-clean-contract"` 通过 `maint-dev compat gate` 强制锁定 **`0`** Serde 别名、**`0`** CLI 别名、**`0`** JSON 双读回退与 **`0`** 品牌/盘符/厂商耦合），并在 [`benches/baseline.json`](benches/baseline.json)（`2026-12-09T06:02:00Z`，`LTO = fat`、`opt-level = "z"`、剥离态 PE32+）中刷新全量回归基准：

| 层级 | 制品 / 指标 | `v1.0.0` 基线 | 硬性 SLA 上限 | 保护关键路径 |
| :--- | :--- | ---: | ---: | :--- |
| Binary | `maint.exe` / `maintd-user.exe` / `maintd-sys.exe` | **9.21 / 4.48 / 2.44 MiB** | 10.5 / 6.5 / 3.5 MB | 独立分包剥离 PE32+（`9,654,272` / `4,697,088` / `2,555,904` B） |
| Micro | `query_power_and_idle_status` | **0.63 us** | 250 us | 电源/全屏判定与 `KUSER_SHARED_DATA` 时钟 |
| Micro | `scan_zone_select_interleaved` | **1.82 us** | 25 us | 4-Zone TTL 与缓存 `Aho-Corasick` USN 脏掩码 |
| Micro | `query_os_memory_quick` | **24.18 us** | 500 us | 系统句柄、线程、提交峰值与内存缓存 |
| Micro | `mded05_edge_cache_lookup` | **797.84 us** | 6,000 us | 64B 缓存行对齐有序 BLAKE3 `EdgeCacheIndex` $O(\log N)$ 二分 |
| Micro | `snapshot_processes_soa` | **2.47 ms** | 50 ms | 池化单遍 `NtQuerySystemInformation` 纯列式 `ProcessTableSoA` |
| Micro | `memcache_3072_report_build` | **3.59 ms** | 45 ms | 零分配 `FlexOptF64Visitor` + `memchr` SoA OLS |
| Micro | `usage_ledger_idempotent_reingest_1k` | **188.55 us** | 10,000 us | SQLite WAL `prepare_cached` 幂等会话入库 |
| CLI / MCP | `--help` / `schema audit` / `mcp-serve` | **27.05 / 28.86 / 29.26 ms** | 200 / 200 / 300 ms | 冷启动 CLI 与 JSON-RPC 2.0 `initialize` + `tools/list` |
| Sandbox / Live | `plan --target clean` / `governor --once --dry-run` / `audit --scope Quick` | **382.37 / 873.89 / 924.14 ms** | 2,000 / 2,600 / 2,500 ms | 原生 UTF-16 `NtQueryDirectoryFileEx` + 500 ms PDH 并发 |

完整 33 项基准与统计抗抖动规则见 [`docs/benchmarking.zh-CN.md`](docs/benchmarking.zh-CN.md)。

---

## 与常见工具的定位对比

| 生态分类 | 核心定位 | 权限与安全模型 | 自动化与 Agent 支持 |
| :--- | :--- | :--- | :--- |
| **`winutil`** / **`Win11Debloat`** | 交互式 PowerShell 系统调优/精简 | 全局提权脚本；依赖系统还原点 | 面向人类界面；无常驻守护、无 MCP |
| **`BleachBit`** / **`CompactGUI`** / **`Czkawka`** / **`kondo`** | 缓存清理、WOF 压缩、重复文件、构建产物清理 | 独立桌面端或前台 CLI | 单一工具各自孤立；缺少 PDH 遥测、任务监管与统一策略层 |
| **`windows_exporter`** / **`bottom`** | 主机指标导出 / 终端资源查看 | 纯只读监控 | 面向监控后端或人工终端；不提供清理、自愈与会话账本 |
| **`Maint`** | **端侧系统治理、伴生托管、网络栈编排与 AI 遥测统一内核** | **Dual-IL 分权 + 默认 Dry-Run + `PathPrefixTrie` + 30m 隔离区回滚** | **冷启动 stdio MCP 2.0、开放遥测总线、`v1.0.0-clean-contract`、SQLite FTS5 与 `.maintpack` 金库** |

---

## 文档导航

| 文档 | 内容重点 |
| :--- | :--- |
| [`docs/README.zh-CN.md`](docs/README.zh-CN.md) · [`docs/README.md`](docs/README.md) | **中英双语文档中心总索引与分角色阅读路线** |
| [`AGENTS.md`](AGENTS.md) · [`docs/agent-guide.zh-CN.md`](docs/agent-guide.zh-CN.md) | **AI Coding Agent 导读与操作指南**（[English](docs/agent-guide.md)） |
| [`docs/config-driven-architecture.zh-CN.md`](docs/config-driven-architecture.zh-CN.md) | **中立默认、`.local.json` 覆盖层、网络栈与泛型内核池**（[English](docs/config-driven-architecture.md)） |
| [`docs/win32-kernel-internals.zh-CN.md`](docs/win32-kernel-internals.zh-CN.md) | **Dual-IL、NT/MFT/USN、WOF、VHDX、`icu.dll` 与 SIMD 内核细节**（[English](docs/win32-kernel-internals.md)） |
| [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md) | **CLI 全表、开放总线、MCP 2.0 与 22 条 `CON-*` 治理规则**（[English](docs/agent-telemetry-contract.md)） |
| [`docs/compat-policy.zh-CN.md`](docs/compat-policy.zh-CN.md) · [`docs/benchmarking.zh-CN.md`](docs/benchmarking.zh-CN.md) | **`v1.0.0` 兼容性棘轮门禁与三层 SLA 基准体系**（[Compat](docs/compat-policy.md) · [Benchmark](docs/benchmarking.md)） |
| [`docs/evolution-and-architecture.zh-CN.md`](docs/evolution-and-architecture.zh-CN.md) | **完整架构演进编年史（`v0.1.0 – v1.1.0`）**（[English](docs/evolution-and-architecture.md)） |
| [`CHANGELOG.zh-CN.md`](CHANGELOG.zh-CN.md) · [`CHANGELOG.md`](CHANGELOG.md) | **中英双语发版日志与变更记录** |
| [`CONTRIBUTING.zh-CN.md`](CONTRIBUTING.zh-CN.md) · [`SECURITY.zh-CN.md`](SECURITY.zh-CN.md) · [`SUPPORT.zh-CN.md`](SUPPORT.zh-CN.md) · [`CODE_OF_CONDUCT.zh-CN.md`](CODE_OF_CONDUCT.zh-CN.md) | **贡献红线、安全边界、社区支持与行为准则**（[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Support](SUPPORT.md)） |
