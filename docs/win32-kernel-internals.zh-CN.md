# Win32 / NT 内核原语与高性能实现详解

> [English](win32-kernel-internals.md) · [简体中文](win32-kernel-internals.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [演进编年史](evolution-and-architecture.zh-CN.md)
>
> 最后验证：2026-12-08（`v0.28.0`）
>
> **`Maint`**（仓库历史标识 `pc-maintenance-rs`）全部平台相关系统调用均严格隔离于 `crates/maint-win32`。相较于频繁拉起 `powershell.exe` 或 `wmic` 外部进程，`maint-win32` 通过零脚本 FFI 直接对接 Windows 内核、NT Native API、PDH、DXGI、COM、NVML、WOF、Restart Manager、VirtDisk、`icu.dll`、IP Helper 与 x86_64 SIMD 指令集。

---

## 1. Dual-IL 安全分权与无窗口托管模型

| 组件 | 完整性级别 | 子系统与入口 | 核心职责与信任边界 |
| :--- | :--- | :--- | :--- |
| `maintd-user.exe` | **Medium IL** | `#![windows_subsystem = "windows"]` | 常驻用户态守护（`3s/9s` 退避、`RuntimeGovernor`、静默 AutoGC 与 `RefsDirWatcher`、开机峰值包络、HTTP/SSE/命名管道无头遥测总线、`--bg-exec` 计划任务跳板） |
| `maintd-sys.exe` | **High IL** | `#![windows_subsystem = "windows"]` | 可选网络监管、事件驱动 DoH 守卫（`NotifyIpInterfaceChange`）、零参数 `Global\MaintSysMemRescue` 独立验权低优 Standby 清理、`LockFreeRing` 排空、`--bg-doh-nudge` |
| `maint.exe uac-batch` | **High IL**（单次 UAC） | 提权白名单批处理 | 仅运行静态白名单验证的 `UacPlan` 动作（`sys_ops.rs` / `fs_ops.rs`），伴随影子同步与备份 |

- **彻底消除控制台窗口闪烁**：任何守护进程子命令统一通过 `maint_win32::os_env::hidden_command()` 创建（注入 `CREATE_NO_WINDOW = 0x0800_0000`），且 COM 计划任务统一设置 `<Hidden>true</Hidden>`。
- **电源与注销生命周期**：`maintd-user` / `maintd-sys` 挂载隐藏 Win32 消息窗口响应 `WM_QUERYENDSESSION`、`WM_ENDSESSION` 及 `PBT_APMSUSPEND`/`PBT_APMRESUMEAUTOMATIC`，结合 `NamedEvent::wait_any` 在休眠/重启前原子写入 `daemon-{user,sys}-state.json` 并清理异常中断遗留的锁状态。

---

## 2. NT 内存/进程 SoA 与硬件并发采样（`memory_pdh`、`nvml`、`wmi_storage`）

- **单遍无分配进程快照（`ProcessTableSoA`）**：
  - `snapshot_processes_soa` 调用 `NtQuerySystemInformation(SystemProcessInformation)` 复用 `global_aligned_u64_pool()` 对齐缓冲区，结合 64-bit SWAR `utf16_ascii_lower_to_stack` 零堆折算文件名、直接解析 `Reserved7[3..=4]` 累计 I/O（`spi_io_transfer_bytes`）、$O(1)$ `build_pid_index()` 与 $O(1)$ `OpenProcess` + `GetExitCodeProcess` 存活判定，以及惰性 `query_pid_exe_path` / `query_process_command_line`。
  - 通过 `query_system_memory_lists`（`NtQuerySystemInformation(80)`）按运行时真实 `system_page_size_bytes()`（`GetSystemInfo`）提取 Standby Priority `0..=7` 与 Modified/Zero 页分布，并通过 `KUSER_SHARED_DATA + 0x08` 实现零系统调用 `read_kuser_interrupt_time_ms()`。
  - 跨 IL 双分型 Standby 救援门控（`evaluate_low_priority_standby_rescue`）：Medium-IL `maintd-user` 在排除 Type-A `Free+Zero` 暴涨后发出零载荷 `NamedEvent` 信号，High-IL `maintd-sys`（`ML;;NW;;;ME` SACL）独立复核 `NtQuerySystemInformation(80)` 才执行 `NtSetSystemInformation(MemoryPurgeLowPriorityStandbyList)`；受保护 `trim_process_working_set_measured`（`EmptyWorkingSet`）跳过前台窗口 PID、`vmmem*`、高 CPU/IO 活跃进程及核心守护名单。
- **用户态系统级指标（`PdhAddEnglishCounterW` & `query_os_memory_quick`）**：
  - 读取系统句柄/进程/线程数、提交峰值、非分页/分页池、写时复制速率、CPU 中断/DPC 占比以及磁盘队列与延时，并根据宿主实际总物理内存按比例缩放可用内存状态阈值；局部计数器缺失自动安全降级。
  - 多屏全屏前台判定采用 `MonitorFromWindow` + `GetMonitorInfoW`，`query_cpu_hardware_info()` 通过 `GetLogicalProcessorInformationEx` 缓存 >64 逻辑核跨组拓扑，`query_nvidia_nvml()` 在 `OnceLock` 中永久缓存 NVML 函数指针，`RuntimeGovernor` 持久化复用 `GOV_PDH_SAMPLER` 并核验 `PDH_CSTATUS_{VALID,NEW}_DATA` 有效性。
- **`0..15m` 开机峰值包络**：
  - 连续捕获并按 `bootTimeUtc ±60s` 归并开机多帧峰值写入 `boot-snapshots.jsonl`，保证系统进入稳态后仍能回溯开机期瞬间内存/池高压。
- **DXGI / IOCTL / 纯 Win32 Dev Drive 与有界 WMI**：
  - `query_video_adapters_fast()` 通过 DXGI 1.1 (`IDXGIFactory1`) 与注册表显示驱动类在 `< 2 ms` 内获取精确 64-bit 显存与驱动版本号，仅在 DXGI 无硬件适配器时降级回 WMI `Win32_VideoController`。
  - `query_volumes_devdrive_info()` 已重写为纯 Win32 句柄与卷标志探针彻底免除 `MSFT_Volume` WMI；Defender WMI 严格在注册表 `ERROR_ACCESS_DENIED` 时触发；其余 WMI 查询全部加装 `5_000 ms` `WMI_NEXT_TIMEOUT_MS` 与单飞锁 `NVME_REFRESH_LOCK`。

---

## 3. 高吞吐 NTFS 与 ReFS 存储底层引擎（`filesystem_ntfs`、`usn_journal`、`wof`、`refs_clone`、`vhd_compact`）

### 目录遍历与硬件级硬链接去重
1. **单遍顶层快速枚举（`list_top_level_entries_win32`）**：仅用一次 `FindFirstFileExW(FindExInfoBasic | FIND_FIRST_EX_LARGE_FETCH)` 即一次拿到文件名、目录标记、逻辑体积与 `FILETIME`，零额外逐文件 `stat()` 调用，使包含 2.1 万+ 项的 `%TEMP%` 巡检提速 **18.9 倍（`2005 ms` ➔ `106 ms`）**。
2. **统一原生 `NtQueryDirectoryFileEx` 遍历与无锁工作窃取（`walk_kernel_tree_with`、`get_dir_stats_kernel`）**：直连 `ntdll!NtQueryDirectoryFileEx`（优先 `FileIdExtdDirectoryInformation` 128-bit ID，自动回退 `FileIdFullDirectoryInformation`），在 `crossbeam_deque` 工作窃取队列中全程采用纯 UTF-16 `\\?\` 扩展路径（`append_child_extended_wide`，子目录入队零 UTF-16↔UTF-8 往返转码），原生支持 `max_depth`、基于 `AllocationSize < EndOfFile` 的零额外 syscall WOF 判定、`FILE_ATTR_CLOUD_PLACEHOLDER_MASK` 云盘防误水合守卫与 `FileId`（上限 `250,000`）去重；`get_dir_stats_kernel` 直接以 `workers = 1` 复用同一内核，受 `win32_scan_hints()` 与 `BackgroundThreadPriorityGuard` 守护。

### `< 0.1 ms` USN 游标与 MFT Arena 全卷索引
- **`< 0.1 ms` 多卷粘性 USN 游标与脏父目录采样（`usn_journal.rs`）**：持续追踪每卷 `(journal_id, next_usn, lowest_valid_usn, wrapped, incomplete, drive_free_gb)` 与 `usn_watch_prefixes`，并采样脏父目录锚点（`GcRootsIndex` + `sample_dir_hardlink_sharing`）精确跳过无变更干净 Zone。
- **事件驱动 ReFS 目录监听器（`RefsDirWatcher` · `ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`）**：针对不使用经典 NTFS USN 日志的 ReFS Dev Drive，采用轻量异步重叠 I/O 监听目录变更，退出时经 `CancelIoEx` 安全回收句柄，静默触发低干扰增量 AutoGC。
- **单遍 MFT FRN Arena 索引与按父目录批量元数据补齐（`enum_ntfs_mft_arena_with_opts`、`stat_mft_parent_dirs_batch`）**：在高权限 NTFS 卷枚举 `MFT_ENUM_DATA_V0` 记录后直接写入前缀压缩的 `MftArenaIndex`（`PathTrieArena` + `CompactName`），去除了百万级 `PathBuf` 分配，并按唯一父目录批量调用 `NtQueryDirectoryFileEx` 一次补齐文件大小与时间戳，遇 ReFS 或 Medium IL 自动回落工作窃取遍历。
- **挂载 Dev Drive、云盘钉选识别与簇缓存**：基于 `GetVolumePathNameW` 识别目录挂载点 Dev Drive，`FSCTL_GET_REPARSE_POINT` 放行本地固定的 OneDrive 目录而拦截联接点；同时采用 `OnceLock` A–Z 定长数组 O(1) 缓存 `is_rotational_disk` 与 `query_volume_cluster_bytes`。

### 无损压缩、稀疏打孔、CoW 去重与原生 VHDX
- **泛化实测 WOF 压缩、ReFS 短路与香农熵预跳（`wof.rs`）**：通过统一的 `compress_file_wof` / `compress_tree_wof(&WofCompressOpts)` 调用 `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)` 统管 `Xpress4k` / `Xpress8k` / `Xpress16k` / `Lzx` 与只读 `CompactOS` 探测，支持 O(1) ReFS 短路、4 KiB 香农熵采样（`> 7.6 bits/byte` 跳扫）与实测物理回缩校验。
- **无 TOCTOU 稀疏零区打孔（`punch_zero_ranges_sparse`）**：单独占句柄贯穿 `FSCTL_QUERY_ALLOCATED_RANGES`（含 `ERROR_MORE_DATA` 分页）与 `FSCTL_SET_ZERO_DATA`，仅存在有效零洞时才设置 `FSCTL_SET_SPARSE`。
- **分块 ReFS CoW 与 NTFS 硬链接去重（`refs_clone.rs`）**：`maint dedup` 经「精确体积 -> 4 KiB 首尾边缘 -> 8 KiB `known_full` -> 全量 `blake3|sha256`」（配合 `250_000` 边缘缓存）精确筛重；ReFS 卷按 `< 4 GiB` 分块调用 `FSCTL_DUPLICATE_EXTENTS_TO_FILE` 共享簇，已配置的不可变路径 `immutable_dedup_roots` 则可在 NTFS 安全执行硬链接归并。
- **原生 `virtdisk.dll` 离线 VHDX 压缩（`vhd_compact.rs`）**：直接绑定 `OpenVirtualDisk` + `CompactVirtualDisk`，在不生成任何 `diskpart` 脚本的情况下安全压紧 WSL2 / Docker 虚拟磁盘空洞。

---

## 4. 锁源归因、系统服务协同与底层商店审计

- **Restart Manager 文件锁溯源（`lock_probe.rs`）**：通过 `rstrtmgr.dll`（`RmStartSession` / `RmRegisterResources` / `RmGetList` / `RmEndSession`）在清理遇阻时精确汇报占用进程的 `PID`、名称与 `RM_APP_TYPE`，告别盲目重试。
- **原地服务暂停轮询与多账户 MSI 扩容（`services.rs`、`sys_store_audit.rs`）**：`ScopedServicePauseGuard` 在已持有的句柄上直接轮询 `QueryServiceStatusEx`，`collect_registered_msi_packages` 使用 `"s-1-1-0"`（Everyone）与 `ERROR_MORE_DATA` 动态缓冲并复用 `scan_task_script_orphans` 免除重复 COM 遍历与 UNC 卡死。
- **EcoQoS 与备用内存救援（`hw_guard.rs`、`os_cpu.rs`）**：`ProcessEcoQosGuard` 通过 `SetProcessInformation(ProcessPowerThrottling)` 将后台守护巡检置入高能效调度；当内存提交率触及可配置紧急阈值（默认 `90%`）且显式开启开关时，可执行低优先级 Standby List 救援（`NtSetSystemInformation`）。
- **DriverStore & MSI 孤立包审计（`sys_store_audit.rs`）**：联合比对 `msi.dll`（`MsiEnumProductsExW`/`MsiEnumPatchesExW`）与 `%WINDIR%\Installer`，并原生解析 `%WINDIR%\INF\oem*.inf` + `SetupGetInfDriverStoreLocationW` 交叉比对注册表活跃硬件 `InfPath`（免去 `pnputil.exe` 子进程，仅空结果时降级回退），提供只读 `A16`/`A17` 审计及可回滚 T3 隔离归档。
- **多源残留核验与失效重解析点审计**：`list_installed_app_footprints()` 综合比对 `Uninstall`（`DisplayName`/`Publisher`/`InstallLocation`）、`App Paths` 与服务注册表项以消除误报；`find_dangling_reparse_points()` 在 T0 `Full` 巡检中检测损坏的 NTFS 符号链接与联接点。

---

## 5. 运行时 SIMD 分发、`LockFreeRing` 与硬件防过热守卫

- **稳健 AVX2 / SSE2 调度（`simd_utf16.rs`）**：依据运行时 CPU 特性在 256-bit `AVX2`（刻意封顶不碰 `AVX-512` 以防全核降频）与 `SSE2` / 标量实现间切换，加速 Win32 UTF-16 解码与大小写折算。
- **SPSC 无锁事件环（`event_ring.rs`）与线程亲和守卫**：`LockFreeRing::split()` 提供 `!Sync` `(RingProducer, RingConsumer)` 双端并搭配 QPC 时间戳与 `!Send + !Sync` `NamedMutex` / `BackgroundThreadPriorityGuard`。
- **硬件与活跃负载感知礼让调度（`compute_guard.rs`、`hw_guard.rs`）**：`ComputeGuard` 综合 AC/电池供电、全屏前台应用、键鼠空闲时间（`user_idle_sec`）、活跃构建进程（`cargo`/`rustc`/`msbuild` 等）与 NVMe SMART 温度实时调整有界线程池及 `win32_scan_hints()`；`ProcessEcoQosGuard`、`ProcessMemoryPriorityGuard`（`MEMORY_PRIORITY_VERY_LOW`）及 `apply_file_very_low_io_priority`（`IoPriorityHintVeryLow`）确保扫描/哈希/熵读绝不抢占活跃进程 RAM 工作集或 NVMe I/O 队列。

---

## 6. 核心 Win32 / NT / IOCTL 原语速查矩阵

| 模块 | 核心 Win32 / NT / IOCTL 接口 | 核心用途 | 安全与性能保障 |
| :--- | :--- | :--- | :--- |
| `memory_pdh.rs` | `NtQuerySystemInformation`、`PdhAddEnglishCounterW` | 纯列式 `ProcessTableSoA`（`CompactName` 栈内联）与内核内存遥测 | 单遍对齐缓冲（`~2.47–4.46 ms`） |
| `dxgi_gpu.rs` | `CreateDXGIFactory1`、`EnumAdapters1`、`DriverVersion` | 无 WMI 快速 GPU 显存与驱动探测 | `< 2 ms`，精确 64-bit 独立显存 |
| `hw_guard.rs` | `IOCTL_STORAGE_QUERY_PROPERTY` (`id = 49`)、`ProcessPowerThrottling` | NVMe 温度直读与 EcoQoS 节能 | 亚毫秒 IOCTL 优先于 WMI 回退 |
| `filesystem_ntfs.rs` | `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)`、`SHGetKnownFolderPath` | 零分配遍历、云盘离线存根防线、KnownFolder 解析 | `FILE_FLAG_SEQUENTIAL_SCAN` + 硬链接去重 |
| `usn_journal.rs` | `FSCTL_QUERY_USN_JOURNAL`、`FSCTL_ENUM_USN_DATA` | `< 0.1 ms` 脏区判断与 `$MFT` 索引 | 按卷 TTL 共享 FRN 快照缓存 |
| `wof.rs` | `FSCTL_SET_EXTERNAL_BACKING`、`WofIsExternalFile` | 无损 NTFS 压缩（`Xpress`/`Lzx`） | 4 KiB 香农熵预跳（`> 7.6 bits/byte`） |
| `refs_clone.rs` | `FSCTL_DUPLICATE_EXTENTS_TO_FILE` | 零拷贝 ReFS 块级 CoW 去重 | 三级哈希校重 + `PathPrefixTrie` 强防线 |
| `vhd_compact.rs` | `OpenVirtualDisk`、`CompactVirtualDisk` (`virtdisk.dll`) | WSL2 / Docker VHDX 离线压缩 | 零 `diskpart.exe` 子进程脚本 |
| `lock_probe.rs` | `RmStartSession`、`RmRegisterResources`、`RmGetList` | 文件锁源进程归因 | 返回精准占用 PID 与进程类型 |
| `sys_store_audit.rs` | `MsiEnumProductsExW`、`SetupGetInfDriverStoreLocationW` | T3 MSI 与 `oem*.inf` 孤立包审计 | 主路径零 `pnputil.exe` 外部进程 |
| `reg_helpers.rs` | `RegOpenKeyExW`（`Uninstall`、`App Paths`、`Services`） | 多源已安装应用足迹核验 | 避免误杀有效桌面应用的本地缓存 |
| `simd_utf16.rs` | `AVX2` (`ymm`) / `SSE2` (`xmm`) 内联指令 | 高速 ASCII 校验与 UTF-16 大小写折算 | 封顶 `AVX2`，规避 AVX-512 全核降频 |
| `tz_lookup.rs` | `icu.dll`（`ucal_getWindowsTimeZoneID`）、`SetDynamicTimeZoneInformation` | 动态 IANA↔Windows 时区映射与 OS 同步 | 原生覆盖 400+ 时区；经 `Global\MaintSysTzSync` 触发 High-IL 同步 |
| `network_win/` | `GetExtendedTcpTable`、`GetIpForwardTable2`、`NotifyIpInterfaceChange` | 无厂商绑定代理/TUN 发现、默认路由提取与唤醒 | `MaybeUninit` + `NonNull` `FreeMibTable` RAII + `offset_of!`（零 Strict Provenance UB）；即时路由唤醒 + RFC 1928 SOCKS5 |
| `win_event_log.rs` | `RegisterEventSourceW`、`ReportEventW`、`DeregisterEventSource` | `LoggingPolicy` v4 可选 High/Medium 错误日志同步至 Win32 Event Log | 默认关闭；异常退避零阻塞 |
| `telemetry_bus.rs` | `CreateNamedPipeW`、当前用户 SDDL ACL、`ReadDirectoryChangesW` | `\\.\pipe\MaintTelemetryV1` 推送与 `RefsDirWatcher` | SDDL 进程隔离与 `CancelIoEx` 安全取消重叠 I/O |
