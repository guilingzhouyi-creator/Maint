<div align="center">

# Maint

### 让你的 Windows 开发机与本地 AI 工作环境长期干净、稳定、可控。

**先预览后清理、无打扰后台看护、安全托管本地服务、按需生效的网络分流。**<br>
告别脆弱的清理脚本、突然弹出的控制台窗口，以及让 AI 靠猜日志凑合干活的维护方式。<br>
默认纯只读检查，操作留底可撤回，原生适配无状态 MCP（`2026-07-28`）编程助手。

[![CI](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/ci.yml) [![CodeQL](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/codeql.yml) [![Security](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml/badge.svg?branch=main)](https://github.com/guilingzhouyi-creator/Maint/actions/workflows/security-audit.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guilingzhouyi-creator/Maint/badge)](https://scorecard.dev/viewer/?uri=github.com/guilingzhouyi-creator/Maint) [![Release](https://img.shields.io/github/v/release/guilingzhouyi-creator/Maint?style=flat-square&color=111111)](https://github.com/guilingzhouyi-creator/Maint/releases) [![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-red?style=flat-square)](LICENSE)<br>
![Platform](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D6?style=flat-square) ![Rust](https://img.shields.io/badge/Pure%20Rust-1.89%2B-DEA584?style=flat-square) ![Safety](https://img.shields.io/badge/Safety-Zero%20Panic-2EA043?style=flat-square) ![Protocol](https://img.shields.io/badge/MCP%202026--07--28-Stateless-6E40C9?style=flat-square)

**[文档中心](docs/README.zh-CN.md)** &nbsp;·&nbsp; **[快速开始](#快速开始)** &nbsp;·&nbsp; **[v4→v5 迁移指南](docs/migrations/v4-to-v5.zh-CN.md)** &nbsp;·&nbsp; **[更新日志](CHANGELOG.zh-CN.md)** &nbsp;·&nbsp; **[Agent 导读](docs/agent-guide.zh-CN.md)** &nbsp;·&nbsp; **[安全策略](SECURITY.zh-CN.md)** &nbsp;·&nbsp; [English](README.md) · **简体中文**

<sub>最后验证：2026-12-30（`v5.5.0`）· 最新发布：[`v5.5.0`](https://github.com/guilingzhouyi-creator/Maint/releases/tag/v5.5.0) · [下载 `maint-v5.5.0-win64.zip`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v5.5.0/maint-v5.5.0-win64.zip) · [SHA256 校验](https://github.com/guilingzhouyi-creator/Maint/releases/download/v5.5.0/SHA256SUMS-v5.5.0.txt) · [CycloneDX SBOM](https://github.com/guilingzhouyi-creator/Maint/releases/download/v5.5.0/maint-v5.5.0-sbom.cdx.json)</sub>

</div>

<br>

## 为什么需要 Maint？

如果你在 Windows 上日常写代码、跑 WSL、折腾本地模型或同时开着多个 AI 编程助手，电脑很快就会遇到四个绕不开的问题：

- **硬盘空间不知不觉见底**：编译缓存、包仓库、旧日志和卸载残留越堆越多；可自己写脚本强删，一不小心又怕把源码或重要工程删坏。
- **后台维护既吵又抢资源**：定时任务动不动弹控制台窗口、乱弹管理员授权框，或者在你编译/玩游戏时偷偷占满硬盘和内存。
- **代理、网络和时区互相打架**：多个工具和本地代理一起跑时，环境配置、进程分流和 WSL 时区经常漂移。
- **AI 助手缺少安全可靠的本机入口**：每次想让 AI 帮忙查下电脑状态，它都只能拼脆弱的 PowerShell 脚本，再从一大堆杂乱文本里硬猜结果。

**Maint** 用一套轻量的纯 Rust 工具把这些麻烦收口成一个原则：**先看清、再预览、确认才动手、出了问题随时能退回原样。**

> 如果你平时只用一台轻度办公的 Windows 电脑，系统自带的存储感知已经完全够用。但如果你把 Windows 当作主力开发机与本地 AI 工作站，Maint 能帮这台机器长期维持清爽、不打扰、且可被 AI 安全协作的状态。

---

## Maint 能帮你做什么？

### 1. 看得见、能反悔的安全清理

- **动手前必出清单**：所有清理与磁盘整理都先生成预览计划（`plan -> apply --approve -> rollback`），写明动哪些文件、能腾出多少空间。
- **30 分钟隔离悔棋箱**：清理掉的缓存与过期文件默认先移入受保护的隔离区而不是直接抹除，代码仓与核心个人目录默认锁进白名单保护区，随时可一键还原。
- **少磨损、高收益瘦盘**：支持无损透明压缩、零重写重复文件合并、WSL/开发盘虚拟磁盘（`VHDX`）空闲空间回收，只扫真正有变动的区域，不无端折腾固态硬盘。

### 2. 安静懂分寸的后台看护

- **全程静默运行**：后台守护无任何弹窗，不抢当前窗口焦点，也不会莫名弹出管理员确认框打断你。
- **忙时自动让路**：监测到正在使用电池、全屏娱乐、正在跑代码编译或硬盘温度偏高时，自动降速或暂停重型巡检。
- **管好内存与系统垃圾**：空闲时安全回收沉睡的 WSL 与推理显存占用；确实需要管理员权限的清理项统一收进单次白名单批处理（`maint uac-batch`），避免频繁授权。

### 3. 给本地小工具与伴生脚本上“保险丝”

- **隔离托管第三方伴生程序**：把常用的用户态守护脚本或工具登记到本地配置中统一拉起看护，既享受自动保活和崩溃恢复，又绝不交给它们系统管理员权限。
- **临时暂停与日志隔离**：支持一行命令让某个工具暂停看护 N 分钟（`companion pause --ttl-min 30`）；第三方工具产生的杂乱日志独立存放（`EXT`），不污染系统核心记录。

### 4. 默认中立、按需开启的网络与时区协调

- **出厂绝不私改网络**：网络接管功能默认完全关闭（`enabled = false`），编译内建默认零第三方 IDE/代理/Agent 厂商名；用户可通过 [`examples/presets/`](examples/presets/neutral.json) 与 `<MAINT_HOME>\config\*.local.json` 按需启用。
- **开启后清晰可预期**：按需自动识别常用本地代理端口、联动修正 Windows 与 WSL 时区不一致，并支持在一份本地规则里声明不同工具走直连还是走代理，升级软件也不丢本机配置。

### 5. 原生对接 AI 编程助手

- **严格无状态 MCP `2026-07-28`，不走脆弱终端**：自带精简 JSON 输出、8 目标 Draft 2020-12 配置 Schema 与严格无状态 **MCP `2026-07-28`** 服务接口（`maint mcp-serve`），`content[0].text` 仅放单行摘要，完整 JSON 统一置于 `structuredContent`。
- **只读优先 + 审批兜底 + 审计留痕**：所有涉及修改磁盘或配置的 AI 工具默认只运行干跑预览，必须明确授权才可执行，并留下防篡改的操作台账。
- **本地会话记忆与检索**：自动对历史编程会话脱敏、建立本地全文检索台账，并将冷会话压缩归档为流式 `MAINTPK3` Zlib 保险库。

---

## 快速开始

**1 · 下载与解压**

前往 [GitHub Releases](https://github.com/guilingzhouyi-creator/Maint/releases) 下载 [`maint-v5.5.0-win64.zip`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v5.5.0/maint-v5.5.0-win64.zip) 与 [`SHA256SUMS-v5.5.0.txt`](https://github.com/guilingzhouyi-creator/Maint/releases/download/v5.5.0/SHA256SUMS-v5.5.0.txt)，解压到独立目录（例如 `C:\Maintenance`）。

<sub>可选校验：`gh attestation verify maint-v5.5.0-win64.zip -R guilingzhouyi-creator/Maint`。所有本机个性化配置统一保存在 `<MAINT_HOME>\config\*.local.json`，后续升级不会覆盖你的本地设置。从 `v4.x` 升级请参阅 [`docs/migrations/v4-to-v5.zh-CN.md`](docs/migrations/v4-to-v5.zh-CN.md)（`maint config migrate` 已于 `v5.3.0` 移除）。</sub>

**2 · 体检本机状态（纯只读，不会修改任何文件）**

```powershell
.\bin\maint.exe --home C:\Maintenance init --discover --format json
.\bin\maint.exe --home C:\Maintenance audit --scope quick --no-wsl --agent-summary
```

**3 · 生成清理计划、确认执行或随时撤销**

```powershell
# 先生成预览计划（不改动磁盘）
maint --home C:\Maintenance plan --target clean --out .\clean-plan.json

# 看清清单后再明确授权执行
maint --home C:\Maintenance apply --plan .\clean-plan.json --approve

# 如发现误清，30 分钟内可直接从隔离区还原
maint --home C:\Maintenance rollback --plan .\clean-plan.json
```

**4 · 常用配置、伴生服务、网络规则与 AI 助手接入**

```powershell
# 查看 8 目标 Draft 2020-12 配置 Schema 并校验本机覆盖层
maint --home C:\Maintenance config schema --target policy --format json
maint --home C:\Maintenance config validate --format json

# 临时暂停某个被托管的后台小工具，或聚类查看它的错误日志
maint --home C:\Maintenance companion pause --id my-worker --ttl-min 30 --approve
maint --home C:\Maintenance companion logs --id my-worker --cluster-errors

# 查看或应用按需配置的代理分流规则
maint --home C:\Maintenance net-stacks status
maint --home C:\Maintenance net-stacks sync --approve

# 查看、预演校验、原子切换或回滚声明式安全治理预设
maint --home C:\Maintenance gov presets --format json
maint --home C:\Maintenance gov inspect --format json
maint --home C:\Maintenance gov plan-apply --preset agent_sandbox
maint --home C:\Maintenance gov apply --preset agent_sandbox --precondition-etag <ETAG> --approve
maint --home C:\Maintenance gov rollback --approve

# 开启无状态 stdio MCP 2026-07-28 服务
maint --home C:\Maintenance mcp-serve --profile standard --transport stdio
```

| 治理预设 | 适用场景 | 安全与可回滚保障 |
| :--- | :--- | :--- |
| **`agent_sandbox`** *（默认）* | 日常开发机与 AI 编程助手协作 | 默认只读、`reversible_local` 可逆变更、`90s` 令牌有效期、禁止代理派生子进程 |
| **`strict_noninteractive`** | 无人值守高约束自动化工作站 | `60s` 令牌有效期、更紧的影响范围上限、严格防篡改 SHA-256 账本 |
| **`headless_server`** | 无桌面后台服务与常驻宿主 | `120s` 令牌有效期、严格收敛于守护用户与缓存/隔离区路径 |
| **`microkernel_minimal`** | 最小可信计算基与微内核隔离场景 | `30s` 令牌有效期、委托深度 `2`、最严格目标数与字节数上限 |

将 [`.mcp.json.example`](.mcp.json.example) 复制为 `.mcp.json` 并把 `command` 与 `MAINT_HOME` 指向你的安装目录（例如 `C:\Maintenance\bin\maint.exe`），即可把本机体检与受控维护能力接入 AI 编程助手；可选外部配置模板见 [`examples/presets/`](examples/presets/neutral.json)。

<details>
<summary><b>从源码编译、检验与部署</b></summary>

<br>

```powershell
# 代码格式、严格 Lint 与测试套件
just fmt
just clippy
just test

# 分包编译生产版本可执行文件与独立开发工具
just build-prod
cargo build --profile release-dev --locked -p maint-dev --bin maint-dev --features mimalloc-alloc

# 校验治理契约、回归基准并热部署到主目录
.\target\release-dev\maint-dev.exe git install-hooks --approve
.\target\release-dev\maint-dev.exe compat gate --format json
.\target\release\maint.exe deploy --source-bin-dir dist\maint-v5.5.0-win64\bin --target C:\Maintenance --approve
```

</details>

---

## 整体是如何运转的？

为了让“看护安全”和“日常便利”互不牵扯，Maint 在交付层拆成了**三个职责清晰的无窗口小工具**（代码内部也严格隔开了“纯只读巡检”、“HTTP 开放总线”、“授权变更执行”和“Windows 系统调用”）：

```mermaid
flowchart LR
    User["你 / AI 编程助手"] -->|"命令行 JSON 或 MCP 2026-07-28"| CLI["maint.exe<br/>交互命令 · 生成计划 · MCP 接入 · Markdown 格式化"]
    CLI -->|"纯只读体检与 DTO"| Observe["只读观测（无写入）<br/>健康巡检 · 遥测 DTO · 会话检索"]
    CLI -->|"明确授权后变更"| Act["安全清理与优化<br/>隔离清理 · 透明压缩 · 去重 · 回收台账"]
    UserD["maintd-user.exe（普通权限）<br/>静默常驻看护 · 伴生托管 · 总线推送"] --> Observe
    UserD --> Act
    SysD["maintd-sys.exe（管理员权限，可选）<br/>网络/DoH 守卫 · 低内存保护"] -->|"仅限受控白名单动作"| Host["你的 Windows 开发机"]
    Observe --> Host
    Act --> Host
```

| 程序文件 | 运行权限 | 给用户解决什么问题 |
| :--- | :--- | :--- |
| **`maint.exe`** | 普通用户（仅在明确授权的批处理时申请提权） | 平时命令行巡检、清理计划生成/回滚、`mcp-serve`、Markdown 报告格式化、伴生控制与版本升级 |
| **`maintd-user.exe`** | 普通用户（静默无窗口） | 常驻盯住磁盘/内存水位、托管你登记的小工具，并按需提供本地遥测与事件推送 |
| **`maintd-sys.exe`** | 管理员权限（静默、可选开启） | 仅负责已开启的网络/DNS 守护及紧急低内存保护，绝不跑用户态三方脚本 |
| **开发与验证工具** | 仅开发者本机与 CI（不随安装包发布） | 回归性能基准、兼容性守门、文档校验与形式化验证套件（`27` 项 Kani 证明 / `3` 分片） |

---

## 与常见工具的区别

| 工具类别 | 代表工具 | 权限与撤销机制 | 对 AI 助手的友好度 |
| :--- | :--- | :--- | :--- |
| **系统精简/调优脚本** | `winutil`、`Win11Debloat` | 直接用高权限跑整套脚本；依赖系统还原点 | 主要面向人类点击菜单；无常驻守护与 MCP 接口 |
| **单项磁盘清理工具** | `BleachBit`、`CompactGUI`、`Czkawka`、`kondo` | 各自独立的前台工具，需要人手工逐个点 | 工具互不打通；缺乏统一策略、审计台账和只读预演 |
| **纯监控面板工具** | `windows_exporter`、`bottom` | 只能看实时指标 | 只报警不治理；无法安全回收缓存或看护挂掉的服务 |
| **`Maint`** | **面向开发与 AI 工作站的统一治理内核** | **默认纯只读、普通/高权限严格拆分、30 分钟隔离悔棋箱** | **无状态 MCP `2026-07-28`、极简 JSON 摘要、全程可回溯审计** |

---

## 工程可靠性与深入文档

Maint 采用**纯 Rust** 从头构建，生产路径严格禁止内部崩溃（零 Panic）、不搞静默后台联网，并通过了自动化性能基准守卫（`v5.3.1` 参考实测剥离体积 `9.30 / 3.73 / 1.89 MB`；`baseline.json` 基线 `9.22 / 4.14 / 2.29 MB`；参考宿主机实测 CLI 冷启动约 `23 ms`、MCP 冷启动约 `29 ms`）与形式化验证测试。

> **本机性能参考声明**：文档与 [`docs/benchmarking.zh-CN.md`](docs/benchmarking.zh-CN.md) 中列出的延迟与吞吐数字均采自维护者单台参考开发机，仅作量级参考与本仓库防退化基准对比；不同用户机器因 CPU 架构、NVMe/Dev Drive 存储、系统负载、温控及电源计划差异，实测结果存在合理波动属正常现象。

如果你想进一步深入了解内部架构、Win32 底层细节、通信契约或全量 112 项性能基准，请直接查阅对应专业文档：

| 文档 | 适合读者 | 内容重点 |
| :--- | :--- | :--- |
| [`docs/README.zh-CN.md`](docs/README.zh-CN.md) · [`docs/README.md`](docs/README.md) | 所有人 | **中英双语文档中心总索引与按角色阅读路线** |
| [`AGENTS.md`](AGENTS.md) · [`docs/agent-guide.zh-CN.md`](docs/agent-guide.zh-CN.md) | AI 编程助手 | **Agent 接入与操作规范**（[English](docs/agent-guide.md)） |
| [`docs/migrations/v4-to-v5.zh-CN.md`](docs/migrations/v4-to-v5.zh-CN.md) | 升级用户 | **`v4.x -> v5.0.0` 完整迁移对照与配置转换指南**（[English](docs/migrations/v4-to-v5.md)） |
| [`docs/config-driven-architecture.zh-CN.md`](docs/config-driven-architecture.zh-CN.md) | 进阶用户 | **8 目标 Draft 2020-12 配置、预设包与 25 项数据集**（[English](docs/config-driven-architecture.md)） |
| [`docs/win32-kernel-internals.zh-CN.md`](docs/win32-kernel-internals.zh-CN.md) | 系统工程师 | **Windows 权限分权、扫盘、压缩与虚拟盘底层细节**（[English](docs/win32-kernel-internals.md)） |
| [`docs/interface-contract-standard.zh-CN.md`](docs/interface-contract-standard.zh-CN.md) | 贡献者 | **模块分层边界、平台抽象与通信契约**（[English](docs/interface-contract-standard.md)） |
| [`docs/agent-telemetry-contract.zh-CN.md`](docs/agent-telemetry-contract.zh-CN.md) | 集成开发者 | **CLI 参数全表、无状态 MCP `2026-07-28` 与 22 项合规约束**（[English](docs/agent-telemetry-contract.md)） |
| [`docs/compat-policy.zh-CN.md`](docs/compat-policy.zh-CN.md) · [`docs/benchmarking.zh-CN.md`](docs/benchmarking.zh-CN.md) | 维护者 | **兼容性守卫与 112 项六维性能基准**（[Compat](docs/compat-policy.md) · [Benchmark](docs/benchmarking.md)） |
| [`docs/evolution-and-architecture.zh-CN.md`](docs/evolution-and-architecture.zh-CN.md) | 维护者 | **架构演进编年史（`v0.1.0 – v5.5.0`）**（[English](docs/evolution-and-architecture.md)） |
| [`CHANGELOG.zh-CN.md`](CHANGELOG.zh-CN.md) · [`CHANGELOG.md`](CHANGELOG.md) | 所有人 | **中英双语发版日志与变更记录** |
| [`CONTRIBUTING.zh-CN.md`](CONTRIBUTING.zh-CN.md) · [`SECURITY.zh-CN.md`](SECURITY.zh-CN.md) · [`SUPPORT.zh-CN.md`](SUPPORT.zh-CN.md) · [`CODE_OF_CONDUCT.zh-CN.md`](CODE_OF_CONDUCT.zh-CN.md) | 社区 | **贡献规范、安全边界、支持渠道与行为准则**（[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Support](SUPPORT.md)） |
