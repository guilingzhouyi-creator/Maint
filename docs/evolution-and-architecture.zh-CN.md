# 架构与工程演进编年史（`v0.1.0 → v2.4.0`）

> [English](evolution-and-architecture.md) · [简体中文](evolution-and-architecture.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [配置驱动与泛化架构](config-driven-architecture.zh-CN.md) · [Win32 内核原语详解](win32-kernel-internals.zh-CN.md)
>
> 最后验证：2026-12-12（`v2.4.0`）
>
> 记录 `Maint`（前身历史标识 `pc-maintenance-rs`）如何从早期散落的 PowerShell 维护脚本，演进为零兼容壳、Dual-IL 双权限隔离、第三方伴生托管与声明式网络栈、`v1.0.0-clean-contract` 纯净契约系统内核。

---

## 全局演进时间线

```mermaid
flowchart TB
    P0["1 · 纯 Rust 内核拆分 (v0.1.0)<br/>碎片化 PowerShell/WMI 脚本 ➔ 6-Crate 纯 Rust 内核<br/>Dual-IL 权限隔离 + SQLite WAL + 30 分钟 SHA-256 隔离箱"]
    P3["2 · 零 Shim 无窗守护 (v0.2.0 – v0.2.7)<br/>固定锚点 3s/9s 退避 + 4-Zone 防伤盘<br/>原生 COM 任务、3 倍延迟压降与可溯源 SemVer 发版台账"]
    P14["3 · 纯泛型与机械亲和 (v0.3.0 – v0.8.0)<br/>纯 ProbeIR 泛型/PrefixTrie + FileId 去重 + Shadow UAC<br/>运行时 AVX2/SSE2、Aho-Corasick、Typed SoA 与 ComputeGuard"]
    P20["4 · 中立网络与内核瘦身 (v0.9.0 – v0.12.0)<br/>开源清理算法融汇 + USN 游标 + Monorepo Cargo 归因<br/>maint-dev 隔离（-48% 瘦身）+ 中立网络栈公示 + LockFreeRing"]
    P26["5 · 原生 NT 原语与加固 MCP (v0.13.0 – v0.15.0)<br/>WOF 香农熵预跳 + Restart Manager + 原生 VHDX + MFT FRN + EcoQoS<br/>NtQueryDirectoryFileEx + Standby 0..7 + 惰性 RollingStore + Reserved7 I/O"]
    P36["6 · 并发安全与 SSOT 收口 (v0.16.0)<br/>SPSC 无锁环 + <4GiB ReFS + Fail-Closed 计划与桥接<br/>多卷粘性 USN + 纯 Win32 DevDrive + >64 核拓扑 + ActionTier 收口"]
    P40["7 · 会话金库与跨代理时区 (v0.17.0 – v0.19.0)<br/>四级无损 AI 会话 Vault + FTS5 + FastCDC .maintpack<br/>O(1) 端口规范化表 + 无厂商代理/ICU 时区联动 + Agent 紧凑 NET 日志"]
    P43["8 · 开放遥测内核与静默 AutoGC (v0.20.0)<br/>CompatGate 清理门禁 + ReFS/NTFS 静默 AutoGC 与寿命预测<br/>无头 CloudEvents/OpenMetrics/OTLP/SSE/命名管道 + 7 配置统一控制面"]
    P48["9 · 纯净化架构与开放总线 (v0.21.0 – v0.28.0)<br/>COM 任务生命周期 + 伴生防抖 + LoggingPolicy v4 + Open Bus SSE<br/>ProcessTableSoA (-50% 延迟) + MDED05 + 零兼容壳 (T1–T4 = 0)"]
    P49["10 · 伴生托管、网络栈与 1.0.0 纯净契约 (v0.29.0 – v1.0.0)<br/>独立 maint-sessions + Medium-IL 伴生与 EXT 日志隔离<br/>声明式网络栈与进程别名 + maintd-sys 拆分 + v1.0.0-clean-contract"]
    P50["11 · 九配置统一控制面与自愈配置治理 (v1.1.0)<br/>9 目标 maint_config + DoH/Ports 单一真源 + ports.local 热重载<br/>config doctor 自检修复 + 17 项深度 split-local + 独立配置备份区"]

    P51["12 · 严苛门禁、DAG 生命周期、DOD 与流式总线 (v1.2.0 – v1.4.0)<br/>14 维 CompatGate + 自适应 MFT 下钻 + 4+1 控制面与 8 域<br/>Job 隔离 + LKG 环 + DOD 列存 + maint.stream.v1 + 6 聚类 MCP"]
    P52["13 · 9-Crate 解耦、泛化自洽与自动化审查 (v2.0.0 – v2.4.0)<br/>maint-ops + 独立 maint-dev + ExecutionContext 并发取消<br/>零分配 DOD 缓存 + 强类型 RollingStore + 加速预检与累计量化台账"]

    P0 --> P3 --> P14 --> P20 --> P26 --> P36 --> P40 --> P43 --> P48 --> P49 --> P50 --> P51 --> P52
```

### Workspace 9-Crate 边界分层

| Crate | 职责分层 | 依赖方向 |
| :--- | :--- | :--- |
| `maint-core` | 跨平台 SSOT 模型、`Policy`、`PathPrefixTrie`、`ObjectPool`、`ExecutionContext`、`mcp_contract` | 纯 Rust std |
| `maint-win32` | 原生 Win32/NT/DXGI/IOCTL/WOF/USN/MFT/PDH/SIMD FFI、`companion`、`daemon_rt` | `maint-core` |
| `maint-sessions` | AI 会话脱敏/蒸馏、`usage-ledger`、多助手适配器与 `.maintpack` 金库 | `maint-core`、`maint-win32` |
| `maint-analytics` | 规则引擎、`22` 条 `CON-*`、AutoGC、`dedup`、`discovery`、`docs-verify`、开放总线 | `maint-core`、`maint-win32`、`maint-sessions` |
| `maint-ops` | 变更门面、`net_stacks`、`uac_worker`、`deploy`、`verify-prod`、`mcp/` 后端引擎 | `maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics` |
| `maint-cli` | 瘦 CLI 前端（`cli_parser`）、NDJSON 流式输出与并发读写分离 stdio MCP 2.0 | `maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics`、`maint-ops` |
| `maint-dev` | 非生产开发工具（`maint-dev.exe`：`compat`、`bench`、`review`、`stats`、`changelog`、`git`、`release`） | `maint-core`、`maint-win32`、`maint-sessions`、`maint-analytics` |
| `maintd-user` / `maintd-sys` | 无窗口 Medium-IL / High-IL 常驻守护（`cli`/`state`/`rescue`/`main`） | `maint-core` / `maint-win32` / `maint-analytics`（`default-features = false`） |

---

## 分阶段演进历程与设计动机

### 1 · 纯 Rust 内核拆分（`v0.1.0`）：终结脚本碎片化与混合提权风险

- **起点与问题**：系统早期通过多组独立 `PowerShell` 脚本驱动 WMI 查询、计划任务、临时目录清理、DoH 加固与文本日志。
- **核心结构性痛点**：
  1. **CLR 冷启动过高**：每次调度或巡检仅启动 PowerShell + WMI 管道就要耗去 `1–2s`。
  2. **高/低权限混杂**：管理员修改与用户级清理复用同一脚本逻辑，缺少隔离区与事务回滚。
  3. **无界扫描伤盘**：频繁全盘遍历开发目录与用户缓存，造成 SSD 写入/读放大磨损。
  4. **Agent 难以稳定协作**：自然语言日志迫使本地 Coding Agent 用脆弱文本匹配推断状态。
- **架构回应**：
  - 按稳定依赖边界拆分为 6 个纯 Rust Workspace Crate（`maint-core` ➔ `maint-win32` ➔ `maint-analytics` ➔ `maint-cli` + `maintd-user` + `maintd-sys`）。
  - 全工作区启用零 Panic Lint（`unwrap_used`/`expect_used`/`panic` 皆设为 `deny`），将测试辅助桩锁定在 `#[cfg(feature = "testing")]`，建立有界原子 `RollingStore<T>` + 幂等 SQLite WAL 双存储架构与 30 分钟 TTL `plan -> apply --approve -> rollback` 机制。

---

### 2 · 零 Shim 融合、无窗口托管与发版溯源（`v0.2.0 – v0.2.7`）

1. **自适应定频与 4-Zone 防伤盘**：
   - 将漂移休眠改为固定时间锚点调度（守护进程 `3s` 活跃 / `9s` 稳态轮询退避；`RuntimeGovernor` 按 `60s–180s` 开机窗口 / `120s` 高压 / `300s` 常态 / `600s` 电池或全屏闲置自适应调频），引入 `0..15 分钟` 开机峰值包络归并（`boot-snapshots.jsonl`）。
   - 将审计与 AutoGC 划分至 `os_temp`、`dev_drive`、`ai_agents`、`caches_blindspot` 四个正交区域，常规 `Quick` 每轮仅扫 1 个到期 Zone（AutoGC 干跑从 `~20.1s` 降至 `~3.4s`）。
2. **三层防退化基准门禁（`v0.2.0`）**：
   - 在无第三方框架依赖下建立 `[[bench]] harness = false` 微基准、Release 二进制体量门禁与沙箱 CLI SLA，并引入 `minDeltaUs` / `minDeltaMs` 统计抗抖动下限（[`benches/baseline.json`](../benches/baseline.json)）。
3. **全原生 Rust 收敛与消除登录控制台闪烁**：
   - 把 `deploy`、`verify-prod`（内置 PE32+ 解析器）、`bench`、原生 COM 计划任务管理（`maint tasks`）全部收入 Rust 单一产物，清理外围 `.ps1` 封装脚本。
   - 通过 `#![windows_subsystem = "windows"]` 守护跳板（`maintd-user --bg-exec`、`maintd-sys --bg-doh-nudge`）配合 `CREATE_NO_WINDOW`，根治登录和开机时控制台窗口闪烁。
4. **回环停顿定位与并发重叠**：
   - 发现 Windows 对未监听本地端口发起 WinHTTP 探测会触发约 `2,000ms` TCP SYN 重试阻塞，遂加入 `<0.5ms` 非阻塞端口预检，并将 WMI/NVML/进程快照重叠进 `500ms` PDH 采样窗口（`~3.1s` ➔ `~1.0s`）。
5. **自动化 SemVer 档案与电源生命周期硬化**：
   - 统一版本真源 `[workspace.package].version`、原生 Win32 `VS_VERSION_INFO` 资源嵌入、确定性 Deflate ZIP、`docs/releases/vX.Y.Z.md` 与现网 `deployments.jsonl` 溯源。
   - 在常驻守护进程内嵌隐藏顶层窗口消息泵拦截 `WM_QUERYENDSESSION`、`WM_ENDSESSION` 与 `PBT_APMSUSPEND`/`PBT_APMRESUMEAUTOMATIC`，优雅落盘并支持开机静默期（`boot_quiet_minutes`）与异常重启孤儿锁自愈。

---

### 3 · 纯泛型内核与机械亲和性能优化（`v0.3.0 – v0.8.0`）

1. **OS 无关规则引擎与路径防御树**：
   - 在 `maint-core` 中抽出纯粹的 `RecognitionZoneSpec`、`RegisteredRuleSpec`、`AutoGcPathRuleSpec` 与泛型 `ProbeIR` / `ProbeProjection<Ctx>`（配合 `pal::testing` 离线替身测试）。
   - 用组件级大小写无关前缀树 `PathPrefixTrie`（$O(\text{depth})$）替代线性后缀/前缀扫描（$O(N)$），上线 NTFS/ReFS `FileId` 硬链接去重与 Shadow UAC 影子热备自动回滚。
2. **机械亲和热点全面加速（`v0.8.0`）**：
   - **UTF-16 解码**：基于运行时 ISA 探测在 `simd_utf16.rs` 分发 `AVX2`（锁定 256-bit 上限防止 AVX-512 降频）/ `SSE2` / 标量路径。
   - **流式日志处理**：使用 `Aho-Corasick` 与 `memchr` 替代逐行正则是扫描。
   - **Typed SoA 与 `ComputeGuard`**：将 `memcache` 趋势数据改为紧凑结构体数组（SoA，使 3,072 行 OLS 构建从 `20.41 ms` 降至 `~6–9 ms`），并引入热/电/全屏与有界线程池防抖守卫 `ComputeGuard`。

---

### 4 · 开源生态融汇、二进制瘦身与通用化网络栈（`v0.9.0 – v0.12.0`）

1. **借鉴并融合 Windows 权威清理工具核心算法（`v0.9.0`）**：
   - 结合 `< 0.1 ms` 的 `FSCTL_QUERY_USN_JOURNAL` 卷变动探测、`kondo` 工程过期特征剪枝、Monorepo Cargo 构建桶精准归因、`BleachBit` 级精细子缓存路径（护航配置文件/Cookie）、`CompactGUI` WOF 预筛选与 `Czkawka` 分级去重思想。
2. **二进制大瘦身与 `dev-ops` 域隔离（`v0.10.0`）**：
   - 将 `release` / `bench` / `changelog` 剥离至独立二进制 **`maint-dev.exe`**（`--features dev-ops`），从 `maintd-user.exe`/`maintd-sys.exe` 卸载 `sqlite-sessions` 与正则冗余特性，抽出非内联通用浮点排序器 `sort_f64_by_total` 消除 DriftSort 泛型膨胀——使 **`maintd-user.exe` 体积直降 47.8%**（`7.06 MiB` ➔ `3.69 MiB`），**`maintd-sys.exe` 下降 18.8%**。
3. **配置驱动中立网络栈与首次安装公示（`v0.11.0`）**：
   - 彻底清零 `Policy::default()` 中的特定主机代理与进程名默认值，建立 `neutral` 默认态 + 可选预设（`local_ports` / `proxypair_doh`），并在首次安装时通过 `NetworkManagementDisclosure` 向用户/Agent **公示本机监听端口治理选项**，同时提供 MCP `maint_net_config` 动态配置与 LKG 回滚。
   - 实现泛型配置快照池 `ConfigSnapshotCache<T>`、共享内核缓冲区池（`AlignedU64Pool` / `U16ScratchPool`）与零拷贝 `NtQuerySystemInformation`（`snapshot_processes_nt` 提速 **66%**）。
4. **无锁事件环与 SoA 原地复用（`v0.12.0`）**：
   - 引入 `InlineText<N>`、零 SipHash 的 `U64PassBuild` 驻留表、`ProcessTableSoA::refresh_from_kernel` 原地复用、由 `maintd-sys` 排空的 `LockFreeRing` 无锁内核事件环、USN 脏区域掩码以及 `blake3` SIMD 块去重与硬链接跳过。

---

### 5 · Win32 内核强化、抗磨损容器与加固控制面（`v0.13.0 – v0.15.0`）

1. **权威原生原语与 T3 系统存储审计**：
   - 全量引入多算法 `WofAlgorithm` + 零堆 4 KiB 采样香农熵预跳（`> 7.6 bits/byte`）、`rstrtmgr.dll` 锁源进程归因、原生 `virtdisk.dll` 离线 VHDX 压缩（告别 `diskpart`）、单遍 `FSCTL_ENUM_USN_DATA` MFT FRN 全卷索引（`dedup --scan-backend auto|mft|worksteal`）、`ProcessEcoQosGuard` 节能节流、策略门控备用内存释放、`ScopedServicePauseGuard` 以及 `DriverStore` / `msi.dll` 只读审计（`A16`/`A17`）与可回滚 `quarantine_orphan_msi`。
2. **多区扫描与 LiveHost 热点消除（`0ba6579` 与发布后并发调优）**：
   - 在大规模真机实测中捕获到 `%TEMP%`（2.1 万文件逐项 4 次 `stat`）耗时 `2005 ms` 与 `.vscode\extensions`（4.7 万文件）冗余全树 `total_bytes` 遍历耗时 `3343 ms`。通过单次 `FindFirstFileExW(LARGE_FETCH)` + 并行子目录统计和 `RuleEvalOpts`，实现 **`os_temp` 提速 18.9 倍（`106 ms`）**、**`caches_blindspot` 提速 10.1 倍（`330 ms`）**。
   - 对 `build_security_section` 实施多线程并发探测、`run_runtime_governor` 并入 `500 ms` PDH 采样窗口并发与 Win32 `%TEMP%` 零 `stat` 微清理，使 **`live_audit_security` 降至 `~548 ms`**、**`live_governor_dry` 降至 `~916 ms`**，32 项三层基准全绿零警告通关。
3. **中立默认泛化、按需 MCP 扩展与原生内核演进（`v0.13.5`）**：
   - 将默认策略（`policy.json`）彻底保持跨主机中立，仅在用户运行 `maint init --discover` 时按需发现本机助手/目录写入局部 `policy.local.json`，并上线按需暴露的 `maint_extensions` MCP 控制面板（支持安全 `custom_measures`、适配器与可选组件启停，默认 `dryRun=true` 且禁用 Shell 包装器）。
   - 使用 DXGI 1.1 替代 WMI `Win32_VideoController`、新增 `IOCTL_STORAGE_QUERY_PROPERTY` NVMe 温度优先探测、以原生 INF + `SetupGetInfDriverStoreLocationW` 替代 `pnputil.exe` 子进程、扩展 `.NET`/`CMake`/`Unreal` 工程特征与 T0 失效符号链接探测，并在底层引入零分配 UTF-16 前缀探测、`FILE_FLAG_SEQUENTIAL_SCAN` 顺序去重流及跨调用共享 `$MFT` 快照缓存。

4. **原生 NT 遍历、左移自动化流水线与存储/守护内核重构（`v0.14.0 – v0.14.4`）**：
   - 内核目录引擎从 Win32 封装下探至原生 `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` 配合 80 字节精准帧头 `FileIdFullDirHeader`，内置 `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` 防云盘回源水合与 `SHGetKnownFolderPath` 无环境变量依赖定位。
   - 补齐 `NtQuerySystemInformation(80)` Standby 0..7 剖析、零系统调用 `KUSER_SHARED_DATA` 中断时钟、`AcPatternMatcher` + `PathPrefixTrie` 联合路径过滤、`defenderExclusionPathsCount: Option<usize>` 可空合约（`#8`）、无点号 Dev Drive 与通用 `TOOLCHAIN_CACHE_ENV_KEYS`/`TOOLCHAIN_PROBES`/`go env` 探测（`#9`/`#10`）、`--reuse-prebuilt-bins` 与全自动 PR/Issue/Immutable Release 流水线（`#11`），推进 `RollingStore<T>` 高水位惰性压缩、`BoundedRing`/`BoundedTopK`/`BoundedLruCache`/`RunningStats`、热路径强类型 `#[derive(Serialize)]`、MCP Schema 缓存、双守护 `daemon_rt` 收口，并安全退役旧版兼容性适配器。
5. **MCP 安全加固、内核 SoA I/O 直采与零拷贝分析引擎（`v0.15.0`）**：
   - 补齐 MCP 派发侧 `is_tool_exposed` 与 `maint_inspect` target 能力门控、`expose_mutation_tools` 对 `maint_net_config`/`maint_extensions`/`maint_maintain` 的拦截保护、`-32602` 非法枚举检查与 JSON-RPC 2.0 通知语义，规范 CLI 错误码与 `DIR_CONTEXT`/`logs\incidents` 唯一真源路径。
   - 在 `ProcessTableSoA` 中直接从 `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]` 提取累计读写 I/O 字节（`spi_io_transfer_bytes`）并将进程存活校验降为 $O(1)$ `OpenProcess` + `GetExitCodeProcess`，新增 FRN 目录记忆化、WOF 云盘存根防误水合、`<= 4 KiB` 去重跳检、无锁 ReFS 缓存、流式 `Aho-Corasick` 模板剥离、SQLite 覆盖索引与零拷贝 BLOB 读取、平摊 $O(1)$ `BoundedLruCache`、`RollingStore` 审计落盘与共享 `wide_ptr_to_string`。

---

### 6 · 内核并发安全、整机感知与 SSOT 彻底收口（`v0.16.0`）

1. **内核并发隔离、原子落盘与 Fail-Closed 门禁**：
   - 将 `LockFreeRing` 拆分为 `!Sync` SPSC `(RingProducer, RingConsumer)`，为 `NamedMutex` 与 `BackgroundThreadPriorityGuard` 绑定 `!Send + !Sync` 线程亲和约束，确保 `LocalFree` 前捕获 `GetLastError()`；根除 `punch_zero_ranges_sparse` TOCTOU 与密实文件误标，实现 `< 4 GiB` 分块 `FSCTL_DUPLICATE_EXTENTS_TO_FILE` ReFS 克隆；统一二进制 `write_atomic_bytes`，并补齐全量计划字段 SHA-256 指纹、Junction/桥接 Fail-Closed 验证及 `doh_wake_ev` / `power_resumed_wake` 信号隔离。
2. **全盘存储感知、多发行版 WSL 与多卷粘性 USN**：
   - 基于 `FSCTL_GET_REPARSE_POINT` 准确区分 OneDrive 本地固定目录与危险 Junction，引入 `GetVolumePathNameW` 探测目录级挂载 Dev Drive，补充 `LocalAppDataLow` GPU/WebView2/`HF_HOME`/`OLLAMA_MODELS`/包缓存/全盘 A7 回收站与 `Minidump`/`LiveKernelReports` 覆盖；扩展多 WSL 发行版清理、DISM 字节解析、8 KiB `dedup` 特征短路径以及追踪 `lowestValidUsn`/`wrapped`/`usn_watch_prefixes` 的多卷粘性 USN 游标。
3. **纯 Win32 Dev Drive 探测、有界 I/O 与热路径缓存**：
   - 以纯 Win32 句柄接口重写 `query_volumes_devdrive_info` 摆脱 WMI 开销；统一为 WMI（`5_000 ms`）及 `reg.exe`/`netsh.exe`/`wsl.exe` 设硬上限；严格传递 WinHTTP 读取错与 UDP DNS 事务 ID/来源 IP 验证、SQLite `VACUUM` 前置 WAL 检查点、`QueryServiceStatusEx` 就地轮询、`s-1-1-0` 多账户 MSI 扩容枚举及 PDH `CStatus` 核验；合并 `audit` 与 `governor` 冗余遍历并持久化 `GOV_PDH_SAMPLER`，升级 `GetLogicalProcessorInformationEx`（>64 核）与单飞硬件/MFT 缓存。
4. **工作区 SSOT 常量统一、强类型与语义错误体系**：
   - 确立强类型 `ActionTier`（统一 `CON-DISK-01` 至 `T2_USER_APPROVAL_GATED`），收口 `REG_*`/`EXE_*`/`TASK_*` 与阈值/超时配置，消除配置默认值漂移，提供 `maint_core::static_regex!` 宏、强类型 `#[derive(Serialize)]` 报告与构建清单、语义 `MaintError` 部署异常映射（`20`/`30`），并扩充 `ssot_drift` 校验套件。

---

### 7 · 四级无损 AI 会话 Vault、O(1) 端口规范化与通用代理/时区连续性（`v0.17.0 – v0.19.0`）

1. **配置驱动四级无损 AI 会话存储与目录索引（`v0.17.0`）**：
   - 以声明式 `agent_catalog.default.json` 与 `SessionGovernanceCfg` 消除助手目录与私人噪点硬编码；落地 WAL 避让 `XPRESS4K`/`LZX` WOF 压缩、可回滚隔离、`sessions-catalog.sqlite`（LRU + FTS5 `unicode61`）、开放 `sessions-ir.jsonl` 网关导出以及 FastCDC + 训练 Zstd 字典 `.maintpack` 超冷封存与 SHA-256 一键无损还原。
2. **O(1) 端口规范化表与网络治理统一修复（`v0.17.1 – v0.18.0`）**：
   - 关闭 `#12–#15` 缺陷（多行 `.curlrc` 保护、安全 IPv6/环回 `maint doh restore`、High-IL WSL `PortProxy` + 防火墙回收、`Quick` 巡检 `CON-PORT-04` 卫生覆盖）；引入 `KNOWN_PROXY_STACK_SPECS` 与 O(1) 65,536 槽位 `NormalizedPortMap`，将零散用户端口与自定义协议段规范化呈现且不锁定厂商。
3. **无厂商绑定代理/TUN、`icu.dll` 时区联动与 Agent 紧凑日志（`v0.19.0`）**：
   - 新增 `ProxyTransportKind`（`Http`/`Socks5`/`Mixed`/`Pac`/`TunnelOrDirect`）运行时发现、纯 Rust RFC 1928 SOCKS5 GeoIP 探测、`IpInterfaceWatcher` 路由变更即时唤醒、Windows `icu.dll` IANA↔Windows 时区解析与 High-IL `maintd-sys` 协同（`Global\MaintSysTzSync`）、`TzSwitchStabilizer` 防抖断路器、双层工具链时区探针覆写（`maint tz-probe [--deep]`）、`env-tz-baseline.json` 无损恢复及 `NET` 签名聚类紧凑日志。

---

### 8 · 干净基线兼容性门禁、静默生态感知 AutoGC 与无头开放遥测内核（`v0.20.0`）

1. **干净基线 `CompatGate` 与现网无损迁移（`maint migrate`）**：
   - 上线 `COMPAT_REGISTRY` 与 `T1–T4` 单调收紧清理门禁（`crates/maint-core/src/compat.rs`、`maint-dev compat`、`ssot_drift` 与 CI），提供 WAL 安全无损迁移命令 `maint migrate`（`%LOCALAPPDATA%\PC-Maintenance` ➔ `%LOCALAPPDATA%\Maint` 与 `\Maint-*` 任务），并将所有旧版盘符/代理键升级为通用 `systemDrive` / `devDrive` / `volumes` / `perVolumeUsn` / `proxyOnline`。
2. **静默生态感知 AutoGC、双文件系统去重与卷寿命预测**：
   - 整合 ReFS `RefsDirWatcher`（`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`）、NTFS USN 脏父目录采样、多生态 `GcRootsIndex`、`FileId` CAS 物理体积记账、实测有效压缩校验、ReFS CoW 与 `immutable_dedup_roots` NTFS 硬链接去重以及多卷 EMA `RunwayForecast`。
3. **无头开放遥测总线与 7 配置统一控制面**：
   - 严守内核零 SVG/UI 渲染原则；新增可选 `telemetry_digest`（`maint digest --export-spec`、`byVolumeGb`）与 `maintd-user` 开放推送/抓取总线（**CNCF CloudEvents v1.0** JSONL/Webhook/当前用户 SDDL 命名管道 `\\.\pipe\MaintTelemetryV1`、回环 HTTP/1.1 **OpenMetrics 1.0**、**OTLP/HTTP JSON**、**WHATWG SSE** + Bearer Token、**JSON Schema 2020-12**、**AsyncAPI 3.0**）。
   - 新增 `maint config` 与 MCP `maint_config`（配合 `outputSchema`/`structuredContent` 与 `resources/subscribe`），以 RFC 6901 JSON Pointer 安全覆写全部 7 类核心配置并锁定不可削弱安全防线。

---

### 9 · 通用运维、开放遥测总线与纯净化基线（`v0.21.0 – v0.28.0`）

1. **通用 COM 任务、伴生防抖与开放总线（`v0.21.0–v0.28.0`）**：
   - 收敛 `agent-catalog` SSOT、`api_calls_rollups` 无损压缩、`Interval`/`Boot`/`Idle` 任务生命周期、`query_listening_port_set()` 防抖及 98% `audit-latest` 瘦身，并落地 `/v1/telemetry/{snapshot,series,stream}`、`/v1/logs/health`、`/v1/reports/*`、OpenMetrics/OTLP 开放总线与 `LoggingPolicy` v4（`stormDedupSecs`、锁外 `.pending -> .gz`、`live_offsets`）。
2. **兼容壳彻底退役与 Win32 Provenance 加固（`v0.28.0`）**：
   - 退役 `ops_migrate.rs`、`--algo sha256`、`WinProcessInfo`、`MDED04`、11 组正则刮擦器、`telemetry/{digest,curves}` 与 14 个重复 MCP 工具，切换至 `ProcessTableSoA`（`CompactName`）、64B `MDED05` BLAKE3 有序索引、`maint_inspect`、`CURRENT_COMPAT_BUDGET` 清零、`MaybeUninit`+`NonNull`+`offset_of!` 路由守卫与 `osv-scanner.toml`。

---

### 10 · 伴生托管、声明式网络栈与 `1.0.0` 纯净契约（`v0.29.0 – v1.0.0`）

1. **会话内核独立与原生 NT/ReFS 升级（`v0.29.0`）**：
   - 将 AI 会话脱敏/蒸馏、`usage-ledger` 与 `.maintpack` 正式拆为独立 Crate `crates/maint-sessions`（`sqlite-sessions` 按需启用），把 `winreg` 彻底收口至 `crates/maint-win32`，并新增原生 NT CPU 采集、`IOCTL_DISK_PERFORMANCE`、`ReadDirectoryChangesExW` 与 `runningBinaryDrift` 运行态漂移检查。
2. **Medium-IL 伴生生命周期与 `EXT` 日志彻底隔离（`v0.30.0`）**：
   - 落地 `<out_dir>\config\third-party-extensions.json`（`--user-scope` / `userScope: true`，与 High-IL `maintd-sys` 彻底隔离）、HTTP/JSON 语义化保活探针（`CompanionLivenessProbeSpec`）、带 JSON 校验的防抖 `watch_reload`、TTL 暂停旗标、`optional` 任务标记以及独立分流日志 `logs\companions\<stem>.log`（`domain = "EXT"`、`sourceScope = "third_party"`）。
3. **声明式网络栈、流式零分配热点与 `v1.0.0-clean-contract`（`v1.0.0`）**：
   - 新增声明式 `network_stacks`（`maint net-stacks` / `maint_net_config`）、带 `.base`/`.lkg` 回滚快照的 `.pbprofile` 编译、SHA-256 NTFS 硬链接进程别名（`ensure_process_aliases`）、`CompanionSpawnEnv` 注入以及 High-IL `.pbprofile` SHA-256 热重载感知。
   - 完成 `maintd-sys` 模块化拆分（`cli`/`state`/`rescue`/`main`），补齐互斥日志轮转（`append_rotating_component_lines_locked`），移除 `maint_analytics::maint_sessions` 通配重导出并清零全部 CLI/Serde 别名与 JSON 双读回退（`v1.0.0-clean-contract`），同步推进 `for_each_any_log_line` 流式读取、`FlexOptF64Visitor`、`VOLUME_SERIAL_CACHE` 与 SQLite `prepare_cached` 复用。

### 11 · 九配置统一控制面与配置自愈治理（`v1.1.0`）

1. **9 目标控制面补盲与网络配置单一真源**：
   - 将 `ConfigTargetKind`（`maint config` / MCP `maint_config`）从 7 项扩展至 **9 项**，完整纳入 `network_stacks` 与 Medium-IL 用户态 `third_party_extensions`（延续 `maintd-sys` 绝不读取用户态目录的安全隔离边界）。
   - 剥离运行态代理目录 `resolved_proxy_setup_dir[_in]`（`proxy_root\setup`）与声明式配置路径 `Policy::resolved_ports_config_path_in`、`Policy::resolved_doh_config_path_in` 的历史耦合，消除 `maint-core`、`maint-win32::doh`、`maint-analytics`、`maintd-user`、`maintd-sys` 与 `maint-cli` 中 DoH 三路探测分叉；同步将 `ports.local.json` 与 `network-stacks(.local).json` 纳入 `ports_file_sig` / `aux_configs_sig` 热重载签名。
2. **Schema 去重、备份隔离与 `config doctor`**：
   - 清理 `LoggingPolicy` 中失效/影子字段 `log_dir`、`report_dir`、`incident_dir` 与 `runtime_trend_max_rows`，保留真实生效的 `rollback_backup_keep_days`，默认目录改由 `OutPaths` / `resolve_out_dir_from_home` 统一推导。
   - 所有配置备份统一落入 `<out_dir>\backups\config\`（`OutPaths::config_backups_dir`），将 `split-local` 升级为 17 项嵌套主机 Pointer 规则，提取共享的高权限 `uac-batch` 回退器 `commit_high_il_file_ops`，并新增 `maint config doctor [--fix --approve]` 与 MCP `maint_config(action: "doctor")`。

---

## 演进节点总览表

| 演进节点 | 版本区间 | 核心架构跨越 | 实测收益与变化 |
| :--- | :--- | :--- | :--- |
| 1 · 纯 Rust 内核拆分 | `v0.1.0` | 6-Crate 纯 Rust 拆分、Dual-IL 隔离、SHA-256 隔离箱 | 消除 `1–2s` CLR 冷启动 |
| 2 · 零 Shim 无窗守护 | `v0.2.0–0.2.7` | 4-Zone 调度、三层 `bench` 门禁、COM 任务、无窗口跳板 | 根治登录控制台窗口闪烁，守护延迟降 `3x` |
| 3 · 纯泛型与机械亲和 | `v0.3.0–0.8.0` | `PathPrefixTrie`、`ProbeIR`、`AVX2`、`Aho-Corasick`、Typed SoA | `memcache` `20.41ms -> 6.5ms` |
| 4 · 中立网络与瘦身 | `v0.9.0–0.12.0` | `maint-dev` 剥离、中立网络栈公示、USN 游标、`LockFreeRing` | `maintd-user` `-47.8%`；进程快照 `-66%` |
| 5 · 原生 NT 与 MCP 加固 | `v0.13.0–0.15.0` | WOF 熵跳、VHDX、DXGI/IOCTL、`NtQueryDirectoryFileEx`、`Reserved7` I/O、MCP 加固、O(1) LRU 与 SQLite 索引 | `os_temp` `18.9x`；零额外 I/O 采集线程；`sandbox_plan_clean` 降 `56.6%` |
| 6 · 并发安全与 SSOT 收口 | `v0.16.0` | SPSC 无锁环、分块 ReFS、粘性多卷 USN、纯 Win32 DevDrive、>64 核拓扑、`ActionTier` 与 SSOT 收口 | 全 WMI/子进程零无限阻塞；单遍审计去重；190 项工作区测试通过 |
| 7 · 会话金库与跨代理时区 | `v0.17.0–v0.19.0` | 四级 FTS5 + FastCDC 会话归档、O(1) `NormalizedPortMap`、`auto_proxy` + `icu.dll` 时区联动 + `TzSwitchStabilizer`、`NET` 日志聚类 | 无厂商锁定；亚毫秒端口分类；216+ 项测试与 `Maint` 统一命名 |
| 8 · 开放遥测与静默 AutoGC | `v0.20.0` | `CompatGate`（`T1–T4`）、`maint migrate` 过渡、`RefsDirWatcher` + `GcRootsIndex`、`telemetry_digest`、CloudEvents/OpenMetrics/OTLP/SSE/命名管道、7 配置 `maint_config` | 基线洁净迁移；无 UI 锁定；233+ 项工作区 nextest 全绿 |
| 9 · 纯净化与开放总线 | `v0.21.0–v0.28.0` | COM 任务生命周期、伴生防抖、`api_calls_rollups`、Open Bus HTTP/SSE、`LoggingPolicy` v4、`ProcessTableSoA`、`MDED05`、聚合 `maint_inspect`、零兼容壳（`T1–T4=0`）、Win32 `offset_of!` 守卫 | `snapshot_processes_soa` `-50.4%`（`2.47 ms`）；`maint.exe` `-6.5%`；323+ 工作区测试 + SLSA 发版 |
| 10 · 纯净 `1.0.0` 契约 | `v0.29.0–v1.0.0` | `maint-sessions` 独立、Medium-IL 伴生 + `EXT` 日志、`network_stacks` + SHA-256 别名、`maintd-sys` 拆分、流式日志与 `v1.0.0-clean-contract`（全零别名/双读） | `memcache_3072_report_build` `3.59 ms`；`usage_ledger_idempotent_reingest_1k` `188.55 us`；`maintd-sys` `2.44 MiB`；337 项工作区测试 |
| 11 · 九配置统一治理 | `v1.1.0` | `9` 目标 `maint_config`、`ports`/`dns-doh` 单路径 SSOT 与 `ports.local` 热重载、影子字段清理、独立配置备份区、17 项嵌套 `split-local` 与 `config doctor` 自检 | 消除配置多目录分叉与孤立 `.bak`；`config doctor` 支持 High-IL UAC 自愈；340+ 项工作区校验全绿 |
| 12 · 生命周期 DAG、DOD 与流式 MCP | `v1.2.0–v1.4.0` | 14 维 `CompatGate`（`AST`/`machete`/`deny`）、自适应 MFT 热点下钻、4+1 配置与 8 域控制面、`CircuitBreaker`/`DependencyDag`/Win32 Job + `NativeDirWatcher`、`LkgCompileRing`、DOD UTF-16/`StringInterner`/`DenseBucketIndex`、`maint.stream.v1` NDJSON/OpenAPI 3.1 与 6 聚类 `mcp_contract` SSOT | `maint.exe` 严守 `10.30 MB` 基线；Kondo 零分配遍历；Open Bus 与 stdio MCP 全对齐并加固 DNS 重绑定与 `1 MiB` 行长封顶 |
| 13 · 9-Crate 解耦、全量泛化与自动化审查 | `v2.0.0–v2.4.0` | 拆分 `maint-ops` 与独立 `crates/maint-dev`，落地 `ExecutionContext` 并发取消、配置链路彻底闭合、`DriverDatabase`+`Lxss` 原生探测、强类型 `RollingStore<T>`、`OnceLock` Schema 缓存、`MFT_ENUM_SLAB` 复用、Rust 1.100.1 对齐、`maint-dev review` SARIF + `maint-dev stats` 累计台账与并发预检戳 | `maint.exe` `9.53 MB` / `maintd-sys` `2.43 MB`；6 矩阵 Clippy 与 `sccache` 提速；预检无重复戳记 + 59 版本累计量化台账 |

## 不可退化的五大核心架构不变式

| 核心不变式 | 工程强制约束 | 自动化门禁 |
| :--- | :--- | :--- |
| 零 Panic 红线 | 全工作区 `#![deny(clippy::unwrap_used, expect_used, panic)]` | `cargo clippy --all-targets -- -D warnings` |
| 内核中立、覆盖在边 | `Policy::default()` 零私有路径，本机配置沉淀于 `policy.local.json` | 沙箱 `init --discover` 隔离验证 |
| 双权限与无窗口原则 | Medium-IL `maintd-user` + High-IL `maintd-sys` / `uac-batch` | `verify-prod` 与守护状态审计 |
| 先干跑后可逆 | 默认 Dry-Run，写入强制 `--approve`、`PathPrefixTrie` 与 30m 隔离区 | `plan -> apply --approve -> rollback` 回归 |
| 生产制品绝对纯净 | 剥离态产物（`DebugDirectory == 0`），无 `.pdb` / `.ps1` / `maint-dev` | `verify-prod --strict-bins` |

1. **零 Panic 红线**：全工作区 `unwrap_used`、`expect_used`、`panic`、`panic_in_result_fn`、`todo`、`unimplemented`、`unsafe_op_in_unsafe_fn` 持续处于 `deny`。
2. **内核中立、覆盖在边**：个人盘符、专属路径、自定义区域与受管代理栈永不硬编码进核心源码默认值。
3. **双权限与无窗口原则**：用户态守护始终维持 Medium IL；管理员动作唯一流经 `maintd-sys` 或白名单化单次 UAC `uac-batch`，全链路禁绝命令行弹窗。
4. **先干跑后可逆**：一切有副作用操作默认只读且需显式 `--approve` 与 `PathPrefixTrie` 放行，文件清理优先迁入隔离箱保留回滚收据。
5. **生产制品绝对纯净**：现网运行目录零 `dev-ops` 工具、零测试/调试符号（`DebugDirectory == 0`）、零 `.pdb`、零遗留 `.ps1` 封装脚本。
