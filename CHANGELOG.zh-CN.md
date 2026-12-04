# 更新日志（Changelog）

> [English Changelog](CHANGELOG.md) · [简体中文更新日志](CHANGELOG.zh-CN.md) · [项目主页 (中文)](README.zh-CN.md) · [README (EN)](README.md)

本文件以面向终端用户与开发者的可读方式记录 `pc-maintenance-rs` 的重要版本演进与体验改进（完整历史归档自 `v0.1.0` 起亦同步收录于 [`CHANGELOG.md`](CHANGELOG.md)）。

## [Unreleased]

- 后续开发中的变更将在此累计并在发版时归档。

## [0.15.1] - 2026-12-04

### 问题修复（Fixed）
- **修复 GitHub Release CycloneDX SBOM 生成引号解析问题**：改用 PowerShell 字面量 Here-String 执行 Python SBOM 脚本，消除 `\"` 转义截断导致的 CI 发版失败，确保完整产出 Windows 发行包、SBOM 与 SLSA 溯源证明（完整变更含 `v0.15.0` 全部特性）。

## [0.15.0] - 2026-12-04

> **版本亮点速览（Stages 33–35）**
> - **AI 助手（MCP 2.0）安全闭环更严密**：严格按当前 Profile 与开关裁剪可调用工具及巡检目标；当关闭变更权限时，彻底禁止通过 MCP 触发网络或配置修改；规范参数错误（`-32602`）与通知协议。
> - **后台监控更轻更快、护盘更精细**：直接从内核进程表 `Reserved7` 读取累计 I/O 字节（每次 `RuntimeGovernor` 采样免去 4 个额外线程与逐进程句柄打开）；加速 MFT 全卷索引、<= 4 KiB 去重跳检与 `Aho-Corasick` 会话清洗。
> - **通用环境感知与开源协作完善**：完整覆盖 A–Z 全盘符与无点号 Dev Drive 工具链缓存保护；修复普通用户权限下 Defender 排除项探测失真；完善自动化标签、PR/Issue 分流与不可变安全发版流水线。

### 新增能力（Added）
- **泛化全盘符与开发工具链探测（`#10`）**：统一收敛 `TOOLCHAIN_CACHE_ENV_KEYS`、`TOOLCHAIN_PROBES`（新增 `bun`、`dotnet`、`npm`、`pip` 探测）与 `%APPDATA%\go\env` 回退解析，并将 `gc_drive_key` 扩展至任意 `A–Z` 盘符。
- **低磨损有界容器与双守护公共底座**：上线基于 `memchr` 高水位惰性压缩的 `RollingStore<T>`（覆盖 `deploy-audit.jsonl` 与 `sessions-index.jsonl`）、平摊 $O(1)$ 的 `BoundedLruCache<K, V>`、`BoundedRing<T, N>`、`BoundedTopK<T>`、`RunningStats`、栈上 UTF-16 零堆路径 `with_wide_nul`、统一 `DIR_CONTEXT` / `logs\incidents` 路径真源与共用 `maint_win32::daemon_rt`。
- **左移发布与 GitHub 协作自动化（`#11`）**：为 `maint-dev release` 增加 `--reuse-prebuilt-bins` 避免重复 LTO 编译；在本地 `git push` 与 Pre-Push Hook 中强制校验 Annotated Tag 与 `Cargo.toml` 版本一致性；引入声明式标签体系（`labels.yml` + `labels-sync.yml`）、PR 标题与变更规模门禁（`pr-review.yml`）、结构化 Issue 表单自动分流以及 `Draft -> SLSA 溯源 -> Publish` 不可变发行流程。

### 安全与 MCP 协议加固（Security & Agent Protocol）
- **严格工具面与权限边界**：在 MCP 请求派发路径补全 `is_tool_exposed` 与 `maint_inspect` target 能力核验；将 `maint_net_config` 与含写操作语义的 `maint_extensions` 严格纳入 `expose_mutation_tools = true` 门控；当写权限关闭时将 `maint_maintain` 安全降级为只读 `audit`；全 Profile 默认保持 `dryRun = true`。
- **JSON-RPC 2.0 与 CLI 契约对齐**：为非法枚举与未知参数补充 `-32602` 明确报错；正确区分无回复 JSON-RPC Notification 与 `"id": null` 请求；对 MCP 资源读取设置大小/条数上限（`2 MiB` / `20` 条）；统一参数解析退出码 `30` 与 DoH 退出码 `0`/`1`，并补全 CLI 命令帮助与 `schema` 元数据。

### 性能与算法优化（Performance）
- **免额外线程的内核 SoA I/O 采集**：直接在 `ProcessTableSoA` 中读取 `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]`（`spi_io_transfer_bytes`），配合 $O(1)$ `OpenProcess` + `GetExitCodeProcess` 进程存活判定，取消后台调速器每拍的额外线程与反复 `GetProcessIoCounters` 调用。
- **MFT、去重、清理与 SQLite 全面提速**：为 NTFS MFT FRN 构建增加目录路径记忆化缓存；在 WOF 压缩与统计前检查 `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` 云盘离线存根保护；对 `<= 4 KiB` 小文件跳过冗余的去重 Stage-3 全量哈希；增加无锁 ReFS 盘符缓存、流式 `Aho-Corasick` 会话模板剥离、`usage-ledger.sqlite` 覆盖索引与无锁 WAL 检查点整理，以及零拷贝 `ToolArgsPreview<'a>` 预览提取。

### 架构收敛与移除（Changed）
- **淘汰旧版兼容层与补齐文档**：正式退役 `CLEAN_CATALOG` 中间包装、`scan_audit_findings_zoned`、`ElevationRegistry` 旧版 v1 数组、`PortsConfig` 遗留 `clash_mixed`/`proxy_bridge_socks` 字段与旧版 `wsl_audit` 键名；将 `LzxPolicyMatcher` 升级为 `AcPatternMatcher` + `PathPrefixTrie`，热路径全面采用强类型 `#[derive(Serialize)]` 与缓存 MCP Schema，并新增本中文更新日志 `CHANGELOG.zh-CN.md`。

### 问题修复（Fixed）
- **修复普通权限 Defender 排除路径数失真（`#8`）**：Medium-IL 遇到注册表 `ERROR_ACCESS_DENIED` 不再错误归零，改为 `Option<usize>` 并通过只读 WMI（`MSFT_MpPreference`）回退探测。
- **修复无点号 Dev Drive 缓存误清理/压缩（`#9`）**：完善 `LzxPolicyMatcher`、`kondo`、`B1`（`NUGET_PACKAGES`）与 `A13`（`RUSTUP_HOME`）的环境变量根目录防护，并在记录清理释放量前先规范化真实路径。
- **修复 CI 安全扫描与发版流水线问题**：升级 `ossf/scorecard-action` 至 `v2.6.0`、为发版缓存添加 `lookup-only: true` 并改用原生 `gh release create --verify-tag` 零告警发布。

---

## [0.14.4] - 2026-12-04

- 优化微内核高频热路径、泛化主机环境探针并收口配置/RAII 抽象，核心清理与报表路径显著加速。

## [0.14.3] - 2026-12-04

- 新增内存低优先级 Standby List 救援、闲置工作集受控修剪与 WSL 三态遥测；收紧 `verify-prod` 对可选网络守护互斥锁的条件检查。

## [0.14.2] - 2026-12-04

- 基于 SIMD `memmem` 修复本地 `file:///` 路径误报；采用 16-CGU + FatLTO 平行优化编译，并对沙箱规划测速隔离宿主 `%TEMP%` 干扰。

## [0.14.1] - 2026-12-03

- 全面治理 PE32+ 零 `.pdb` 剥离校验、MSVC 2 MiB 栈对齐、截断 MFT 枚举防护、跨系统语言（en-US / zh-CN）输出解码及 `rusqlite` 安全升级（修复 RUSTSEC-2026-0459）。

## [0.14.0] - 2026-12-03

- 内核目录枚举全面升级至原生 `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)`、上线 Standby Priority `0..=7` 内存剖析、零系统调用 `KUSER_SHARED_DATA` 时钟、64-bit SWAR 栈小写化、USN `Aho-Corasick` 脏区分类，并全面升级安全/CI 门禁与双语仓库门面。

---

> 更早版本（`v0.1.0` – `v0.13.2`）的详细逐条提交记录请参阅英文主日志 [`CHANGELOG.md`](CHANGELOG.md) 及不可变发版档案目录 [`docs/releases/`](docs/releases/)。
