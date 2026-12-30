# Win32 / NT 内核原语与高性能实现详解

> [English](win32-kernel-internals.md) · [简体中文](win32-kernel-internals.zh-CN.md) · [文档中心](README.zh-CN.md) · [README](../README.zh-CN.md) · [演进编年史](evolution-and-architecture.zh-CN.md)
>
> 最后验证：2026-12-30（`v5.5.0`）
>
> **`Maint`** 的全部平台相关系统调用与完整性级别边界严格收敛于 `crates/platform/maint-win32`，保持核心业务、数据与治理模块纯净解耦，并直连 NT Native API、PDH、DXGI、COM、NVML、WOF、Restart Manager、VirtDisk、`icu.dll`、IP Helper 与 AVX2/SSE4.2/SSE2 内联指令。

---

## 1. 分权安全隔离与无窗口托管模型

| 组件 | 权限等级 | 模块拆解 / 入口 | 核心职责与信任边界 |
| :--- | :--- | :--- | :--- |
| **`maintd-user.exe`** | **常规用户权限** | `cli` / `state` / `governor_tick` / `tz_proxy_tick` / `task_watch` / `companion_loop`（`#![windows_subsystem = "windows"]`） | 常驻用户态守护（`3s/9s` 退避、`RuntimeGovernor`、自动存储回收与 `RefsDirWatcher`、开机峰值包络、注入 `CompanionSpawnEnv` 的 `companion_loop`、HTTP/SSE/命名管道开放总线、`--bg-exec`、`--skip-resource-guard`） |
| **`maintd-sys.exe`** | **提权管理态** | `cli` / `state` / `rescue` / `main` | 可选代理与 DoH 守卫（`NotifyIpInterfaceChange`）、已编译网络档案 SHA-256 热重载（`last_profile_sha256`）、独立验权低优 Standby 清理（`Global\MaintSysMemRescue`）、`LockFreeRing` 排空、`--apply-dns-over-https-check` |
| **`maint.exe uac-batch`** | **提权管理态**（单次 UAC） | 白名单提权批处理 | 仅执行静态校验通过的 `UacPlan`（`sys_ops.rs`、`fs_ops.rs`），伴随影子暂存与回滚回执 |

- **彻底消除控制台弹窗**：所有后台子进程一律通过 `maint_win32::os_env::hidden_command()`（`CREATE_NO_WINDOW = 0x0800_0000`）启动，计划任务统一设置 `<Hidden>true</Hidden>`。
- **低空转退避与即时唤醒**：`maintd-user` 与 `maintd-sys` 正式接通 `ReadDirectoryChangesW` 的 `has_dir_watch` / `has_ext_dir_watch` 标志（`180s` 兜底轮询，`DEFAULT_DIR_WATCH_FALLBACK_POLL_SEC`），对暂停/停止且熔断闭合的伴生槽位按 `60s` 节流 `consume_circuit_reset_flag`，以单一懒启动 `256 KiB` `"https-probe"` 工作线程替代每 `60s` 线程重建（仅状态跃迁置脏），并在 `tick_proxy_and_tz` 增加稳态 `(host, port)` TCP 快路径（网络热重载时失效）。显式配置修改经 `daemon_rt::signal_daemons_reload` 通过 `NamedEvent` 瞬时唤醒双守护。
- **原生 LFH 内存调优与零拷贝持久化**：`maintd-user` 与 `maintd-sys` 启用 Windows 原生 LFH 并搭配周期性 `HeapCompact`/`SetProcessWorkingSetSizeEx` 收缩与常驻工作线程复用；`RollingStore` 与 `boot-snapshots.jsonl` 通过 `compact_tail_slice` + 向量化 `write_atomic_slices` 原地紧缩（消除 350 KB 拷贝缓冲），隐藏 Win32 消息泵同步拦截 `WM_QUERYENDSESSION`、`WM_ENDSESSION` 与 `PBT_APMSUSPEND`/`PBT_APMRESUMEAUTOMATIC` 原子落盘。

---

## 2. NT 内存、进程 SoA 与硬件采样（`memory_pdh`、`nvml`、`wmi_storage`）

- **零分配单遍进程快照（`ProcessTableSoA`）**：
  - `snapshot_processes_soa` 调用 `NtQuerySystemInformation(SystemProcessInformation)` 复用自适应水位缓冲 `NT_PROC_HIGH_WATER_U64S`（`global_aligned_u64_pool()`），通过栈折算 `utf16_ascii_lower_to_stack` 零堆解析进程名，直取 `Reserved7[3..=4]` 累计 I/O（`spi_io_transfer_bytes`），并提供 $O(1)$ `build_pid_index()` 与 `OpenProcess` + `GetExitCodeProcess` 存活判定。
  - `query_system_memory_lists`（`NtQuerySystemInformation(80)`）提取 Standby `0..=7` 与 Modified/Zero 页分布，配合零系统调用 `read_kuser_interrupt_time_ms`（`KUSER_SHARED_DATA + 0x08`）。
  - 跨权限分型 Standby 救援（`evaluate_low_priority_standby_rescue`）：常规用户权限 `maintd-user` 发出零载荷 `NamedEvent`，提权态 `maintd-sys`（SACL 由 `maint-win32` 隔离管理）独立复核 `NtQuerySystemInformation(80)` 后才清理低优先级 Standby 列表；工作集修剪跳过前台窗口、`vmmem*`、高 CPU/IO 活跃进程与核心守护。
- **PDH 计数器、`0..15m` 开机峰值包络与快速硬件探测**：
  - `PdhAddEnglishCounterW` 按物理内存比例动态标定可用内存阈值，`GetLogicalProcessorInformationEx` 在 `OnceLock` 中枚举 >64 逻辑核拓扑。
  - `boot-snapshots.jsonl` 按 `bootTimeUtc ±60s` 归并开机多帧峰值，确保系统平稳后仍可回溯开机瞬间高峰。
  - `query_video_adapters_fast()` 优先走 DXGI 1.1（`< 2 ms`）再回退 WMI；`query_volumes_devdrive_info()` 纯走 Win32 卷句柄（免除 `MSFT_Volume` WMI）；其余 WMI 统一加装 `5_000 ms` `WMI_NEXT_TIMEOUT_MS` 超时上限。

---

## 3. 高吞吐 NTFS 与 ReFS 存储底层引擎（`filesystem_ntfs`、`usn_journal`、`wof`、`refs_clone`、`vhd_compact`）

### 目录扫描与 MFT 全卷索引

- **顶层快速枚举（`list_top_level_entries_win32`）**：单遍 `FindFirstFileExW(LARGE_FETCH)` 一次获取文件名、属性、体积与 `FILETIME`（`%TEMP%` 提速 **18.9 倍**：`2005 ms -> 106 ms`）。
- **统一原生 `NtQueryDirectoryFileEx` 工作窃取（`walk_kernel_tree_with`、`get_dir_stats_kernel`、`probe_dir_hotspot_tree`）**：直连 `ntdll!NtQueryDirectoryFileEx` 与纯 UTF-16 `\\?\` `crossbeam_deque` 队列，零分配透传 `KernelEntryRef::depth`，并在 `ops.rs`、`find_dangling_reparse_points` 与 `ProbeIR` 中用 `symlink_metadata_long_safe` + 显式迭代栈（512 层防环上限）安全覆盖 `>260` 字符超长路径；不看父路径时通过 `NEEDS_PARENT_DIR = false` 跳过 `PathBuf` 解码，内置云盘存根守卫、`VOLUME_SERIAL_CACHE` 以及 64 分片硬链接去重的单遍多层级热点钻取引擎（`probe_dir_hotspot_tree` / `select_adaptive_hotspot_nodes`）。
- **MFT FRN Arena 与粘性 USN 游标**：高权限 NTFS 卷通过 `MFT_ENUM_DATA_V0` 配合线程局部 `MFT_ENUM_SLAB` 复用构建前缀压缩 `MftArenaIndex`（`stat_mft_parent_dirs_batch` 及跨任意深度 $O(N)$ `find_paths_by_leaf_names` 叶名定位）；`< 0.1 ms` `FSCTL_QUERY_USN_JOURNAL` 游标追踪脏分区，ReFS 卷使用异步 `RefsDirWatcher`（`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`）。

### 无损压缩、稀疏打孔、CoW 去重与离线 VHDX

- **WOF 压缩与香农熵预跳（`wof.rs`）**：`compress_file_wof` / `compress_tree_wof` 统管 `Xpress4k`/`8k`/`16k`/`Lzx` 与 `FSCTL_SET_EXTERNAL_BACKING`，先经零堆 4 KiB 香农熵采样（`> 7.6 bits/byte` 直接跳过）并对 ReFS 秒级短路。
- **无 TOCTOU 稀疏打孔（`punch_zero_ranges_sparse`）**：单独占句柄贯穿 `FSCTL_QUERY_ALLOCATED_RANGES` 与 `FSCTL_SET_ZERO_DATA`。
- **ReFS CoW 与 NTFS 硬链接去重（`refs_clone.rs`）**：`maint dedup` 经“体积 -> 4 KiB 边缘 BLAKE3 哈希 -> 8 KiB `known_full` -> 全量哈希”并受 `PathPrefixTrie` 与 `FileId` 守护；`--refs-clone --approve` 按 `< 4 GiB` 分块克隆，已配置 `immutable_dedup_roots` 支持 NTFS 硬链接去重。
- **原生 `virtdisk.dll` VHDX 紧缩（`vhd_compact.rs`）**：直连 `OpenVirtualDisk` + `CompactVirtualDisk`，彻底零 `diskpart.exe` 脚本。

---

## 4. 锁源归因、任务剪枝、进程别名与商店审计

- **Restart Manager 锁源定位（`lock_probe.rs`）**：调用 `rstrtmgr.dll`（`RmStartSession` / `RmGetList`）精确返回占用文件的 `PID` 与应用类型。
- **服务暂停轮询与计划任务 COM 剪枝（`services.rs`、`win_tasks.rs`）**：`ScopedServicePauseGuard` 轮询 `QueryServiceStatusEx`；`query_user_and_custom_tasks` 遍历计划任务时直接裁剪 `\Microsoft\*` 系统目录，显著压低非系统任务巡检耗时。
- **DriverStore 与 MSI 孤立包审计（`sys_store_audit.rs`）**：联合核对 `msi.dll`（`MsiEnumProductsExW`）、`%WINDIR%\Installer` 与原生 `DriverDatabase\DeviceIds` 注册表 + `%WINDIR%\INF\oem*.inf` 解析（零 `pnputil.exe` 子进程、免受系统语言本地化文本影响），支撑驱动仓库/MSI 孤立包只读发现（`audit.driver_store.orphans` / `audit.msi_installer.orphans`）与白名单 `maint uac-batch` 隔离。
- **伴生环境注入与 SHA-256 进程别名（`companion.rs`）**：`exec_companion_command_with_env` 以 `CREATE_NO_WINDOW` 注入 `CompanionSpawnEnv`，`ensure_process_aliases` 优先用 NTFS 硬链接、跨卷回退原子复制同步 `source_exe -> alias_exe` 并校验内容 SHA-256。

---

## 5. SIMD 分发、`LockFreeRing` 与 `ComputeGuard`

- **稳健 AVX2 / SSE2 调度与 SSE4.2 硬件 CRC32C（`simd_utf16.rs`、`simd_crc32c.rs`）**：运行时探测 CPU 特性后在 256-bit `AVX2`（封顶避免 `AVX-512` 降频）与 `SSE2` 间选择以加速 ASCII 校验与 UTF-16 折算，并通过 `register_hw_crc32c_backend` 向 `maint-data-core` 注册 `SSE4.2` 硬件 CRC32C（`_mm_crc32_u64`，`92.41 us/MiB`、`> 10 GB/s`，用于 `binary_frame_v1` 帧校验）。
- **SPSC 无锁环（`event_ring.rs`）与线程亲和**：`LockFreeRing::split()` 提供 `!Sync` `(RingProducer, RingConsumer)`，底层由防原子下溢的 `maint_primitives::ring_cursor::SpscRingCursor`（支持 Rigtorp 影子头尾缓存与批量提交，长度钳制于 `CAP`）与 QPC 时间戳支撑；`NamedMutex` 与 `BackgroundThreadPriorityGuard` 强制 `!Send + !Sync`。
- **硬件感知礼让（`compute_guard.rs`、`hw_guard.rs`）**：`ComputeGuard` 综合供电、全屏前台、`user_idle_sec`、活跃构建进程（`cargo`/`rustc`/`msbuild`）与 NVMe 温度实时收缩 Rayon 线程池，并叠加 `EcoQoS`、`MEMORY_PRIORITY_VERY_LOW` 与 `IoPriorityHintVeryLow`。

---

## 6. 核心 Win32 / NT / IOCTL 原语速查表

| 模块 | 核心 Win32 / NT / IOCTL 接口 | 用途 | 安全与性能保障 |
| :--- | :--- | :--- | :--- |
| `memory_pdh.rs` | `NtQuerySystemInformation`、`PdhAddEnglishCounterW` | 列式 `ProcessTableSoA` + 自适应 `NT_PROC_HIGH_WATER_U64S` | 单遍对齐扫描（`~1.29 ms`） |
| `dxgi_gpu.rs` | `CreateDXGIFactory1`、`EnumAdapters1`、`DriverVersion` | 免 WMI 枚举显卡与显存 | `< 2 ms`，精确 64-bit 独立显存 |
| `hw_guard.rs` | `IOCTL_STORAGE_QUERY_PROPERTY` (`id = 49`)、`ProcessPowerThrottling` | NVMe 温度读取与 EcoQoS | 亚毫秒 IOCTL 优先于 WMI 回退 |
| `filesystem_ntfs/` | `NtQueryDirectoryFileEx`、`GetVolumeInformationW` | 零分配遍历、`VOLUME_SERIAL_CACHE`、`NEEDS_PARENT_DIR` 跳过 | `FILE_FLAG_SEQUENTIAL_SCAN` + 云盘防回源 |
| `usn_journal.rs` | `FSCTL_QUERY_USN_JOURNAL`、`FSCTL_ENUM_USN_DATA` | `< 0.1 ms` 脏掩码与 `$MFT` 索引 | 按卷 TTL 粘性 USN 游标 |
| `wof.rs` | `FSCTL_SET_EXTERNAL_BACKING`、`WofIsExternalFile` | 无损 NTFS 压缩（`Xpress`/`Lzx`） | 4 KiB 香农熵跳扫（`> 7.6`） |
| `refs_clone.rs` | `FSCTL_DUPLICATE_EXTENTS_TO_FILE` | 零拷贝 ReFS CoW 去重 | 边缘 + 全量哈希 + `PathPrefixTrie` 防线 |
| `vhd_compact.rs` | `OpenVirtualDisk`、`CompactVirtualDisk` (`virtdisk.dll`) | 离线 VHDX 紧缩 | 零 `diskpart.exe` 脚本 |
| `lock_probe.rs` | `RmStartSession`、`RmRegisterResources`、`RmGetList` | 文件锁源进程归因 | 精确回报占用 PID 与应用名 |
| `sys_store_audit.rs` | `MsiEnumProductsExW`、注册表 `DriverDatabase` + `oem*.inf` | 语言无关的提权态 MSI 与驱动仓库审计 | 主路径零 `pnputil.exe` 子进程 |
| `companion.rs` | `CreateProcessW`（`CREATE_NO_WINDOW`）、`CreateHardLinkW` | `CompanionSpawnEnv` + SHA-256 `ensure_process_aliases` | 硬链接优先 + 跨卷原子复制 |
| `win_tasks.rs` | Task Scheduler COM（`ITaskService`、`ITaskFolder`） | `query_user_and_custom_tasks`、生命周期与健康 | 早期裁剪 `\Microsoft\*` 系统子树 |
| `simd_utf16.rs` | `AVX2`（`ymm`）/ `SSE2`（`xmm`）内联指令 | 高速 ASCII 校验与 UTF-16 折算 | 封顶 `AVX2` |
| `simd_crc32c.rs` | `SSE4.2`（`_mm_crc32_u64` / `_mm_crc32_u8`） | 运行时分发 `binary_frame_v1` 硬件 CRC32C 加速后端 | `92.41 us/MiB`（`>= 4 GB/s` SLA） |
| `tz_lookup.rs` | `icu.dll`（`ucal_getWindowsTimeZoneID`）、`SetDynamicTimeZoneInformation` | IANA↔Windows 时区解析与提权态同步 | 覆盖 `400+` 时区 + `Global\MaintSysTzSync` |
| `network_win/` | `GetExtendedTcpTable`、`GetIpForwardTable2`、`NotifyIpInterfaceChange` | 单趟 `TCP_TABLE_OWNER_PID_LISTENER`、代理/TUN、路由 | `MaybeUninit` + `NonNull` + `offset_of!` RAII |
| `telemetry_bus.rs` | `CreateNamedPipeW`、SDDL ACL、`ReadDirectoryChangesW` | `\\.\pipe\MaintTelemetryV1` 与 `RefsDirWatcher` | 当前用户 SDDL 隔离 + `CancelIoEx` |
