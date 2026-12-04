# Win32 / NT 内核原语与高性能实现详解

> [English](win32-kernel-internals.md) · [简体中文](win32-kernel-internals.zh-CN.md) · [README](../README.zh-CN.md) · [演进编年史](evolution-and-architecture.zh-CN.md)
>
> 最后验证：2026-12-04（`v0.14.4+`）
>
> 项目中全部平台相关系统调用均严格隔离于 `crates/maint-win32`。相较于频繁拉起 `powershell.exe` 或 `wmic` 外部进程，`maint-win32` 通过零脚本 FFI 直接对接 Windows 内核、NT Native API、PDH、DXGI、COM、NVML、WOF、Restart Manager、VirtDisk 与 x86_64 SIMD 指令集。

---

## 1. Dual-IL 安全分权与无窗口托管模型

| 组件 | 完整性级别 | 子系统与入口 | 核心职责与信任边界 |
| :--- | :--- | :--- | :--- |
| `maintd-user.exe` | **Medium IL** | `#![windows_subsystem = "windows"]` | 常驻用户态守护（`3s/9s` 退避、`RuntimeGovernor`、开机峰值包络、WSL 三态探针与闲置工作集修剪、`--bg-exec` 计划任务跳板） |
| `maintd-sys.exe` | **High IL** | `#![windows_subsystem = "windows"]` | 可选网络监管、事件驱动 DoH 守卫（`NotifyIpInterfaceChange`）、零参数 `Global\MaintSysMemRescue` 独立验权低优 Standby 清理、`LockFreeRing` 排空、`--bg-doh-nudge` |
| `maint.exe uac-batch` | **High IL**（单次 UAC） | 提权白名单批处理 | 仅运行静态白名单验证的 `UacPlan` 动作（`sys_ops.rs` / `fs_ops.rs`），伴随影子同步与备份 |

- **彻底消除闪窗**：任何守护进程子命令统一通过 `maint_win32::os_env::hidden_command()` 创建（注入 `CREATE_NO_WINDOW = 0x0800_0000`），且 COM 计划任务统一设置 `<Hidden>true</Hidden>`。
- **电源与注销生命周期**：`maintd-user` / `maintd-sys` 挂载隐藏 Win32 消息窗口响应 `WM_QUERYENDSESSION`、`WM_ENDSESSION` 及 `PBT_APMSUSPEND`/`PBT_APMRESUMEAUTOMATIC`，结合 `NamedEvent::wait_any` 在休眠/重启前原子写入 `daemon-{user,sys}-state.json` 并清理异常中断遗留的锁状态。

---

## 2. NT 内存/进程 SoA 与硬件并发采样（`memory_pdh`、`nvml`、`wmi_storage`）

- **单遍无分配进程快照（`ProcessTableSoA`）**：
  - `snapshot_processes_soa` 调用 `NtQuerySystemInformation(SystemProcessInformation)` 复用 `global_aligned_u64_pool()` 8 字节对齐缓冲区，配合 64-bit SWAR `utf16_ascii_lower_to_stack` 零堆折算文件名，提供 $O(1)$ `build_pid_index()`、`BootSnapshotInput`/`GovernorSpikeInput` 端到端零 AoS 回转直消、无堆分配 ToolHelp 进程探测（`any_process_matches_ci` / `find_matching_process_pids_ci` / `match_process_names_dual_ci`）以及按需惰性 `query_pid_exe_path` / `query_process_command_line`。
  - 通过 `query_system_memory_lists`（`NtQuerySystemInformation(80)`）按运行时真实 `system_page_size_bytes()`（`GetSystemInfo`）提取 Standby Priority `0..=7` 与 Modified/Zero 页分布，并通过 `KUSER_SHARED_DATA + 0x08` 实现零系统调用 `read_kuser_interrupt_time_ms()`。
  - 跨 IL 双分型 Standby 救援门控（`evaluate_low_priority_standby_rescue`）：Medium-IL `maintd-user` 在排除 Type-A `Free+Zero` 暴涨后发出零载荷 `NamedEvent` 信号，High-IL `maintd-sys`（`ML;;NW;;;ME` SACL）独立复核 `NtQuerySystemInformation(80)` 才执行 `NtSetSystemInformation(MemoryPurgeLowPriorityStandbyList)`；受保护 `trim_process_working_set_measured`（`EmptyWorkingSet`）跳过前台窗口 PID、`vmmem*`、高 CPU/IO 活跃进程及核心守护名单。
- **用户态系统级指标（`PdhAddEnglishCounterW` & `query_os_memory_quick`）**：
  - 读取系统句柄/进程/线程数、提交峰值、非分页/分页池、写时复制速率、CPU 中断/DPC 占比以及磁盘队列与延时，并根据宿主实际总物理内存按比例缩放可用内存状态阈值；局部计数器缺失自动安全降级。
  - 多屏全屏前台判定采用 `MonitorFromWindow` + `GetMonitorInfoW`，`query_nvidia_nvml()` 动态遍历物理 GPU 并选取活跃独显。
- **`0..15m` 开机峰值包络**：
  - 连续捕获并按 `bootTimeUtc ±60s` 归并开机多帧峰值写入 `boot-snapshots.jsonl`，保证系统进入稳态后仍能回溯开机期瞬间内存/池高压。
- **DXGI / IOCTL / NVML 与 PDH 窗口并发重叠**：
  - `query_video_adapters_fast()` 通过 DXGI 1.1 (`IDXGIFactory1`) 与注册表显示驱动类在 `< 2 ms` 内获取精确 64-bit 显存与驱动版本号，仅在 DXGI 无硬件适配器时降级回 WMI `Win32_VideoController`。
  - `query_max_nvme_temp_c_cached()` 优先使用 `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceTemperatureProperty = 49`) 亚毫秒探针，失败时降级至 WMI。
  - `query_nvidia_nvml()` 通过 `libloading` 动态加载 `nvml.dll`（非 NVIDIA 环境自动跳过）。
  - 在 `audit/hw_probe.rs`、`audit/net_sec.rs` 与 `governor/runner.rs` 中，利用 `std::thread::scope` 将 WMI（`MSFT_PhysicalDisk`、`MSFT_Volume`）、COM 计划任务、EventLog 与进程枚举完美重叠进 `500 ms` PDH 采样窗口。

---

## 3. 高吞吐 NTFS 与 ReFS 存储底层引擎（`filesystem_ntfs`、`usn_journal`、`wof`、`refs_clone`、`vhd_compact`）

### 目录遍历与硬件级硬链接去重
1. **单遍顶层快速枚举（`list_top_level_entries_win32`）**：仅用一次 `FindFirstFileExW(FindExInfoBasic | FIND_FIRST_EX_LARGE_FETCH)` 即一次拿到文件名、目录标记、逻辑体积与 `FILETIME`，零额外逐文件 `stat()` 调用，使包含 2.1 万+ 项的 `%TEMP%` 巡检提速 **18.9 倍（`2005 ms` ➔ `106 ms`）**。
2. **原生 `NtQueryDirectoryFileEx` 遍历（`get_dir_stats_kernel`）**：直连 `ntdll!NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` 与 80 字节精确前缀结构 `FileIdFullDirHeader`，叠加 `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` 云盘防误水合守卫与 `FileId`（上限 `250,000`）去重。
3. **无锁工作窃取树遍历（`walk_kernel_worksteal_inner`）**：基于 `crossbeam_deque::{Injector, Worker}` LIFO 队列与 `spin_loop -> yield_now -> 50 us` 三段退避驱动 `2–8` 工作线程扫描超大目录树。

### `< 0.1 ms` USN 游标与单遍 MFT FRN 全卷索引
- **零读 USN 增量判断（`query_ntfs_usn_head` + `FSCTL_QUERY_USN_JOURNAL`）**：秒内读取 `(volume_serial, journal_id, next_usn)` 并结合 `cUsnDirtyPrefixes` 生成脏区位掩码，未发生文件变动的 Zone 直接复用缓存。
- **单遍 MFT FRN 全卷索引与共享快照缓存（`enum_ntfs_mft_frn_index_cached` + `FSCTL_ENUM_USN_DATA`）**：在高权限 NTFS 卷上直接流式枚举 `MFT_ENUM_DATA_V0` 记录并按驱动器缓存快照跨阶段复用，供 `maint dedup --scan-backend auto|mft` 使用；遇 ReFS 或 Medium IL 自动无感回落至 `walk_files_worksteal`。
- **顺序预读与簇大小计算（`open_file_sequential_read`、`query_volume_cluster_bytes`）**：`maint dedup` 通过 `FILE_FLAG_SEQUENTIAL_SCAN` 触发 Windows 缓存管理器顺序预读，在旋转机械盘上限制并发并按 LCN 排序；同时提供 `GetDiskFreeSpaceW` 簇对齐函数。

### 无损压缩、稀疏打孔、CoW 去重与原生 VHDX
- **泛化 WOF 与香农熵预跳（`wof.rs`）**：通过 `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)` 统管 `Xpress4k` / `Xpress8k` / `Xpress16k` / `Lzx` 与只读 `CompactOS` 状态探测。压缩前执行零堆 4 KiB 首段香农熵采样（$H = -\sum p_i \log_2 p_i$），高于阈值（默认 `7.6 bits/byte`，如 `.zip`/`.zst`/`.pack`/音视频）直接预跳，避免无意义的压缩 CPU/磁盘开销。
- **稀疏零区打孔（`punch_zero_ranges_sparse`）**：基于 `FSCTL_SET_SPARSE`、`FSCTL_QUERY_ALLOCATED_RANGES` 与 `FSCTL_SET_ZERO_DATA` 原地回收大文件中的零页块。
- **ReFS 块级 CoW 克隆去重（`refs_clone.rs`）**：`maint dedup` 经「精确体积 -> 首尾 4 KiB 边缘校验 -> 全量 `blake3|sha256`」三级漏斗精确筛重（自动豁免 `.git/`、受保护前缀、重解析点及同 `FileId` 硬链接）；在 ReFS Dev Drive 上启用 `--refs-clone --approve` 后调用 `FSCTL_DUPLICATE_EXTENTS_TO_FILE` 零拷贝共享物理簇。
- **原生 `virtdisk.dll` 离线 VHDX 压缩（`vhd_compact.rs`）**：直接绑定 `OpenVirtualDisk` + `CompactVirtualDisk`，在不生成任何 `diskpart` 脚本的情况下安全压紧 WSL2 / Docker 虚拟磁盘空洞。

---

## 4. 锁源归因、系统服务协同与底层商店审计

- **Restart Manager 文件锁溯源（`lock_probe.rs`）**：通过 `rstrtmgr.dll`（`RmStartSession` / `RmRegisterResources` / `RmGetList` / `RmEndSession`）在清理遇阻时精确汇报占用进程的 `PID`、名称与 `RM_APP_TYPE`，告别盲目重试。
- **白名单服务 RAII 暂停守卫（`ScopedServicePauseGuard`）**：在执行受控系统级清理（如传递优化/更新缓存）时仅安全暂停白名单服务（`wuauserv` / `DoSvc` / `bits`），`Drop` 时自动恢复。
- **EcoQoS 与备用内存救援（`hw_guard.rs`、`os_cpu.rs`）**：`ProcessEcoQosGuard` 通过 `SetProcessInformation(ProcessPowerThrottling)` 将后台守护巡检置入高能效调度；当内存提交率触及可配置紧急阈值（默认 `90%`）且显式开启开关时，可执行低优先级 Standby List 救援（`NtSetSystemInformation`）。
- **DriverStore & MSI 孤立包审计（`sys_store_audit.rs`）**：联合比对 `msi.dll`（`MsiEnumProductsExW`/`MsiEnumPatchesExW`）与 `%WINDIR%\Installer`，并原生解析 `%WINDIR%\INF\oem*.inf` + `SetupGetInfDriverStoreLocationW` 交叉比对注册表活跃硬件 `InfPath`（免去 `pnputil.exe` 子进程，仅空结果时降级回退），提供只读 `A16`/`A17` 审计及可回滚 T3 隔离归档。
- **多源残留核验与失效重解析点审计**：`list_installed_app_footprints()` 综合比对 `Uninstall`（`DisplayName`/`Publisher`/`InstallLocation`）、`App Paths` 与服务注册表项以消除误报；`find_dangling_reparse_points()` 在 T0 `Full` 巡检中检测损坏的 NTFS 符号链接与联接点。

---

## 5. 运行时 SIMD 分发、`LockFreeRing` 与硬件防过热守卫

- **稳健 AVX2 / SSE2 调度（`simd_utf16.rs`）**：依据运行时 CPU 特性在 256-bit `AVX2`（刻意封顶不碰 `AVX-512` 以防全核降频）与 `SSE2` / 标量实现间切换，加速 Win32 UTF-16 解码与大小写折算。
- **无锁内核事件环（`event_ring.rs`）**：`LockFreeRing` 配合高精度 `QPC` 时间戳（`query_qpc_ticks`）记录高频内核/生命周期事件并由 `maintd-sys` 异步汇总。
- **硬件感知防抖调度（`compute_guard.rs`）**：基于电池/AC 状态、全屏前景应用检测及带 TTL 缓存的 NVMe SMART 温度（`query_max_nvme_temp_c_cached`）动态限制 Rayon 并行度与后台 I/O 优先级。

---

## 6. 核心 Win32 / NT / IOCTL 原语速查矩阵

| 模块 | 核心 Win32 / NT / IOCTL 接口 | 核心用途 | 安全与性能保障 |
| :--- | :--- | :--- | :--- |
| `memory_pdh.rs` | `NtQuerySystemInformation`、`PdhAddEnglishCounterW` | 进程 SoA 快照与内核内存遥测 | 单遍对齐缓冲（`~4.7–5.9 ms`） |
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
