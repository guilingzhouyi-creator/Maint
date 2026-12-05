# Win32 / NT Kernel Internals & High-Performance Systems Design

[English](win32-kernel-internals.md) · [简体中文](win32-kernel-internals.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Evolution Chronicle](evolution-and-architecture.md)

> Last Verified: 2026-12-05 (`v0.20.0`)
>
> All OS-specific Windows code in **`Maint`** (repository `pc-maintenance-rs`) lives strictly inside `crates/maint-win32`, binding directly to Windows Kernel, NT APIs, PDH, DXGI, COM, NVML, WOF, Restart Manager, VirtDisk, `icu.dll`, IP Helper, and x86_64 SIMD intrinsics.

---

## 1. Dual-IL Trust & Windowless Execution Architecture

| Component | Integrity Level | Entry / Subsystem | Responsibility & Boundary |
| :--- | :--- | :--- | :--- |
| `maintd-user.exe` | **Medium IL** | `#![windows_subsystem = "windows"]` | Always-on user guardian (`3s/9s` backoff, `RuntimeGovernor`, silent AutoGC + `RefsDirWatcher`, boot spike envelope, headless telemetry bus via HTTP/SSE/Named Pipe, `--bg-exec` Scheduled Task host) |
| `maintd-sys.exe` | **High IL** | `#![windows_subsystem = "windows"]` | Opt-in network supervisor, event-driven DoH guard (`NotifyIpInterfaceChange`), zero-arg `Global\MaintSysMemRescue` self-verified Low-Prio Standby purge, `LockFreeRing` drainer, `--bg-doh-nudge` |
| `maint.exe uac-batch` | **High IL** (single UAC) | Console invoked elevated | Allowlisted `UacPlan` executor (`sys_ops.rs`, `fs_ops.rs`) writing into shadow staging with backup |

- **Zero Console Flashes**: Every background child process runs via `maint_win32::os_env::hidden_command()` (`CREATE_NO_WINDOW = 0x0800_0000`) and COM Scheduled Task XML specifies `<Hidden>true</Hidden>`.
- **Power & Session Lifecycle**: `maintd-user` & `maintd-sys` run a hidden message-only Win32 window loop intercepting `WM_QUERYENDSESSION`, `WM_ENDSESSION`, and `PBT_APMSUSPEND`/`PBT_APMRESUMEAUTOMATIC` alongside `NamedEvent::wait_any` so sleep/reboot persists clean shutdown markers (`daemon-{user,sys}-state.json`) and clears orphaned locks.

---

## 2. NT Memory, Process SoA & Hardware Telemetry (`memory_pdh`, `nvml`, `wmi_storage`)

- **Zero-Allocation Single-Pass Process Snapshot (`ProcessTableSoA`)**:
  - `snapshot_processes_soa` queries `NtQuerySystemInformation(SystemProcessInformation)` into shared `global_aligned_u64_pool()` slabs with `utf16_ascii_lower_to_stack` (`64-bit` SWAR ASCII check + zero-heap stack fold), extracts cumulative per-process I/O bytes directly from `SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4]` (`spi_io_transfer_bytes`), provides O(1) `build_pid_index()` and O(1) `OpenProcess` + `GetExitCodeProcess` liveness checks, and runs lazy per-PID `query_pid_exe_path` / `query_process_command_line`.
  - Standby Priority `0..=7` and Modified/Zero page breakdown via `query_system_memory_lists` (`NtQuerySystemInformation(80)`) normalized via live `system_page_size_bytes()` (`GetSystemInfo`) alongside zero-syscall `read_kuser_interrupt_time_ms` (`KUSER_SHARED_DATA + 0x08`).
  - Cross-IL Type-A vs Type-B Standby gating (`evaluate_low_priority_standby_rescue`): Medium-IL `maintd-user` sends zero-payload `NamedEvent` wake signal when `Free+Zero` is dry, and High-IL `maintd-sys` (`ML;;NW;;;ME` SACL) independently verifies `NtQuerySystemInformation(80)` before executing `NtSetSystemInformation(MemoryPurgeLowPriorityStandbyList)`; gated `trim_process_working_set_measured` (`EmptyWorkingSet`) skips foreground PID, `vmmem*`, active CPU/IO PIDs, and protected names.
- **Medium-IL Kernel Counters (`PdhAddEnglishCounterW` & `query_os_memory_quick`)**:
  - Reads `\Memory\Available Bytes`, `\Memory\Committed Bytes`, `\Memory\Standby Cache *`, `Write Copies/sec`, `\Processor(_Total)\% Interrupt Time`, `% DPC Time`, `\PhysicalDisk(*)\Current Disk Queue Length` & `Avg. Disk sec/Transfer`, dynamically scaling free-RAM standby thresholds proportionally to host installed RAM.
  - Multi-monitor foreground fullscreen detection uses `MonitorFromWindow` + `GetMonitorInfoW` (`MONITOR_DEFAULTTONEAREST`), `query_cpu_hardware_info()` enumerates >64-core multi-group topology via `GetLogicalProcessorInformationEx` under `OnceLock`, `query_nvidia_nvml()` caches resolved NVML proc pointers, and `RunRuntimeGovernor` persists `GOV_PDH_SAMPLER` while checking `PDH_CSTATUS_{VALID,NEW}_DATA`.
  - Localized reads tolerate missing counters without failing the run.
- **0..15m Boot Peak Envelope**:
  - Captures multi-frame peak RSS/commit snapshots (`boot-snapshots.jsonl`) synchronized across wakes/boots (`±60s` `bootTimeUtc` deduplication) so transient boot memory spikes remain visible even after services settle.
- **NVML, DXGI, Pure-Win32 Dev Drive & Bounded WMI (`dxgi_gpu.rs`, `audit/hw_probe.rs`, `governor/runner.rs`, `audit/net_sec.rs`)**:
  - `query_video_adapters_fast()` enumerates DXGI 1.1 hardware adapters paired with display-class Registry driver versions (`< 2 ms` with accurate 64-bit VRAM), falling back to WMI `Win32_VideoController` only when DXGI returns zero adapters.
  - `query_volumes_devdrive_info()` runs strictly via Win32 `query_fixed_volumes()` + handle/flags checks without WMI `MSFT_Volume`, Defender telemetry gates WMI strictly on `ERROR_ACCESS_DENIED`, and remaining WMI calls enforce a bounded `5_000 ms` `WMI_NEXT_TIMEOUT_MS` alongside single-flight `NVME_REFRESH_LOCK`.

---

## 3. High-Throughput NTFS & ReFS Storage Primitives (`filesystem_ntfs`, `usn_journal`, `wof`, `refs_clone`, `vhd_compact`)

### Directory Scanning & Deduplication
- **Top-Level Fast Enumeration (`list_top_level_entries_win32`)**: `FindFirstFileExW(LARGE_FETCH)` collects names, dirs, sizes, and `FILETIME` in one pass (**18.9x** faster on `%TEMP%`: `2005 ms -> 106 ms`).
- **Kernel `NtQueryDirectoryFileEx` Traversal (`get_dir_stats_kernel`)**: Calls native `ntdll!NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` with a pure UTF-16 `\\?\` extended-path stack (`build_child_extended_wide_vec`, zero UTF-16↔UTF-8 roundtrips), exact 80-byte `FileIdFullDirHeader`, zero-syscall WOF detection via `AllocationSize < EndOfFile`, `FILE_ATTR_CLOUD_PLACEHOLDER_MASK` non-hydration safety, and bounded `FileId` dedup across 64 KiB `[u64; 8192]` slabs.
- **Lock-Free Work-Stealing (`walk_kernel_worksteal_inner`)**: `crossbeam_deque` LIFO queues with adaptive backoff across bounded workers constrained by `win32_scan_hints()` and wrapped in `BackgroundThreadPriorityGuard::enter(bg_priority)`.

### Zero-Read USN Journal & MFT FRN Whole-Volume Index
- **`< 0.1 ms` Sticky Multi-Volume USN Mask & Dirty-Parent Sampling (`usn_journal.rs`)**: Tracks per-volume `(journal_id, next_usn, lowest_valid_usn, wrapped, incomplete, drive_free_gb)` plus custom `usn_watch_prefixes` and samples USN dirty-parent targets (`GcRootsIndex` + `sample_dir_hardlink_sharing`) so unmutated audit/AutoGC zones skip disk I/O safely across volume swaps/shrinks.
- **Event-Driven ReFS Directory Watcher (`RefsDirWatcher` · `ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`)**: Because ReFS Dev Drives do not rely on classic NTFS USN semantics, `maintd-user` subscribes to lightweight asynchronous directory-change notifications (`FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_DIR_NAME`) with bounded `CancelIoEx` teardown to trigger low-interference incremental AutoGC cleanly.
- **Single-Pass MFT FRN Volume Index & Shared Cache (`enum_ntfs_mft_frn_index_cached` + `FSCTL_ENUM_USN_DATA`)**: Enumerates up to `1_500_000` `MFT_ENUM_DATA_V0` records directly on elevated NTFS volumes with directory FRN path memoization and single-flight locking, caching drive-level snapshots across `audit` / `dedup` while degrading transparently to lock-free ReFS-cached work-stealing on ReFS or Medium IL.
- **Mounted Dev Drive, Cloud Pins & Cluster Sizing (`GetVolumePathNameW`, `FSCTL_GET_REPARSE_POINT`, `open_file_sequential_read`)**: Distinguishes locally pinned OneDrive directories from NTFS Junctions, resolves mounted Dev Drives via `GetVolumePathNameW`, opens `maint dedup` hash streams with `FILE_FLAG_SEQUENTIAL_SCAN`, and caches O(1) `A–Z` rotational & `GetDiskFreeSpaceW` cluster arrays (`is_rotational_disk`, `query_volume_cluster_bytes`).

### Compression, Sparse Hole Punching, Dedup & VHDX
- **Generalized & Measured WOF (`wof.rs`)**: Invokes `DeviceIoControl(FSCTL_SET_EXTERNAL_BACKING)` (`compress_file_wof_measured`) supporting `WofAlgorithm::{Xpress4k, Xpress8k, Xpress16k, Lzx}` with O(1) ReFS short-circuit and already-compressed pre-skip + read-only `query_compact_os_status`. Before writing, `should_skip_wof_file_with_entropy` computes zero-heap 4 KiB Shannon entropy ($H = -\sum p_i \log_2 p_i$); files exceeding `wof_entropy_skip_threshold` (default `7.6 bits/byte`, e.g., `.zip`, `.zst`, `.pack`, media) are skipped immediately.
- **TOCTOU-Safe Sparse Zero-Range Punching (`punch_zero_ranges_sparse`)**: Holds one exclusive handle through `FSCTL_QUERY_ALLOCATED_RANGES` (`ERROR_MORE_DATA` pagination) and `FSCTL_SET_ZERO_DATA`, calling `FSCTL_SET_SPARSE` only when verified zero holes exist.
- **Chunked ReFS CoW & NTFS Hardlink Deduplication (`refs_clone.rs`)**: `maint dedup` stages candidates (`exact size -> 4 KiB edge -> 8 KiB known_full -> full blake3|sha256`, bounded `250_000`-entry edge cache, skipping `.git/`, protected prefixes, reparse points, and hardlinked `FileId`s). With `--refs-clone --approve`, ReFS volumes share clusters via chunked `< 4 GiB` `FSCTL_DUPLICATE_EXTENTS_TO_FILE`, while opted-in `immutable_dedup_roots` on NTFS safely hardlink identical immutable artifacts cleanly.
- **Native VHDX Compaction (`vhd_compact.rs`)**: Binds directly to `virtdisk.dll` (`OpenVirtualDisk` + `CompactVirtualDisk(COMPACT_VIRTUAL_DISK_FLAG_NONE)`), freeing trailing WSL2 / Docker virtual disk slack without invoking brittle `diskpart.exe` scripts.

---

## 4. Safe Lock Attribution, Service Coordination & System Store Audits

- **Restart Manager Lock Attribution (`lock_probe.rs`)**: `rstrtmgr.dll` (`RmStartSession`, `RmRegisterResources`, `RmGetList`, `RmEndSession`) resolves exact locking PIDs, application names, and `RM_APP_TYPE` instead of blind delete retries (`clean.rs` logs exact blockers when `query_lock_owners = true`).
- **RAII Service Pause & Multi-Account MSI Audits (`services.rs`, `sys_store_audit.rs`)**: `ScopedServicePauseGuard` polls `QueryServiceStatusEx` directly on its held handle (`wuauserv`, `DoSvc`, `bits`), while `collect_registered_msi_packages` enumerates `"s-1-1-0"` (Everyone) with `ERROR_MORE_DATA` dynamic buffers and shares pre-fetched Task Scheduler results (`scan_task_script_orphans`) to avoid duplicate COM crawls and UNC stalls.
- **EcoQoS & Standby Rescue (`hw_guard.rs`, `os_cpu.rs`)**: `ProcessEcoQosGuard` applies `SetProcessInformation(ProcessPowerThrottling)` to keep background daemon ticks energy-efficient; emergency commit thresholds (`>= standby_rescue_commit_pct`, default `90%`) can trigger `NtSetSystemInformation(SystemMemoryListInformation)` low-priority standby purge when explicitly enabled.
- **DriverStore & MSI Orphan Audits (`sys_store_audit.rs`)**: Compares `msi.dll` (`MsiEnumProductsExW` / `MsiEnumPatchesExW`) against `%WINDIR%\Installer\*.{msi,msp}` and parses `%WINDIR%\INF\oem*.inf` + `SetupGetInfDriverStoreLocationW` against active registry `InfPath` bindings without spawning `pnputil.exe` (falling back to `pnputil` only if INF enumeration yields empty), feeding read-only `A16`/`A17` findings and allowlisted reversible T3 actions (`quarantine_orphan_msi`, verified unused `oem*.inf`, `DISM /StartComponentCleanup`).
- **Multi-Source Orphan App & Dangling Reparse Probes (`reg_helpers.rs`, `filesystem_ntfs.rs`)**: Correlates `Uninstall` (`DisplayName`/`Publisher`/`InstallLocation`), `App Paths`, and `Services` registry footprints before flagging dormant AppData caches (`is_orphan_app_candidate`), and detects broken NTFS symlinks/junctions (`find_dangling_reparse_points`) during T0 full audits.

---

## 5. SIMD Dispatch, `LockFreeRing` & `ComputeGuard`

- **Portable Capped SIMD (`simd_utf16.rs`)**: Runtime CPU feature checks select `AVX2` (256-bit `ymm` lanes, deliberately avoiding `AVX-512` to prevent all-core turbo throttling) or `SSE2` (`xmm`) for fast ASCII detection and Win32 UTF-16 case-folding (`SimdDispatchMode::{Auto, Sse2, Scalar}`).
- **Bounded SPSC Telemetry (`event_ring.rs`) & Thread Affinity (`sync.rs`, `hw_guard.rs`)**: `LockFreeRing::split()` produces `!Sync` `(RingProducer, RingConsumer)` endpoints with QPC timestamps drained by `maintd-sys`; `NamedMutex` and `BackgroundThreadPriorityGuard` enforce `!Send + !Sync`.
- **Hardware-Aware Concurrency, Low I/O & Active Yielding (`compute_guard.rs`, `hw_guard.rs`)**: `ComputeGuard` reads AC/battery power, foreground fullscreen state, `user_idle_sec` input recency, `is_active_build_workload()` processes (`cargo`/`rustc`/`msbuild`/etc.), and TTL-cached NVMe SMART temperatures before sizing bounded Rayon pools and `win32_scan_hints()`. `ProcessEcoQosGuard`, `ProcessMemoryPriorityGuard` (`MEMORY_PRIORITY_VERY_LOW`), and `apply_file_very_low_io_priority` (`FileIoPriorityHintInfo = IoPriorityHintVeryLow`) ensure daemon/dedup/entropy reads never evict active IDE/game pages or compete for NVMe queue depth.

---

## 6. Kernel Primitives & IOCTL Reference Matrix

| Module | Primary Win32 / NT / IOCTL APIs | Purpose | Safety / Performance Guarantee |
| :--- | :--- | :--- | :--- |
| `memory_pdh.rs` | `NtQuerySystemInformation`, `PdhAddEnglishCounterW` | Process SoA & kernel memory telemetry | Single-pass aligned buffer (`~4.7–5.9 ms`) |
| `dxgi_gpu.rs` | `CreateDXGIFactory1`, `EnumAdapters1`, Registry `DriverVersion` | Fast GPU enumeration without WMI | `< 2 ms`, accurate 64-bit dedicated VRAM |
| `hw_guard.rs` | `IOCTL_STORAGE_QUERY_PROPERTY` (`id = 49`), `ProcessPowerThrottling` | NVMe thermal read & EcoQoS | Sub-ms SMART read before WMI fallback |
| `filesystem_ntfs.rs` | `NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)`, `SHGetKnownFolderPath` | Zero-alloc NT scan, cloud placeholder guard, hardlink dedup | `FILE_FLAG_SEQUENTIAL_SCAN` + non-hydration mask |
| `usn_journal.rs` | `FSCTL_QUERY_USN_JOURNAL`, `FSCTL_ENUM_USN_DATA` | `< 0.1 ms` dirty mask & cached `$MFT` index | TTL-shared per-volume FRN snapshot |
| `wof.rs` | `FSCTL_SET_EXTERNAL_BACKING`, `WofIsExternalFile` | Lossless NTFS compression (`Xpress`/`Lzx`) | 4 KiB Shannon entropy skip (`> 7.6`) |
| `refs_clone.rs` | `FSCTL_DUPLICATE_EXTENTS_TO_FILE` | Zero-copy ReFS block CoW deduplication | Size + edge + full hash + `PathPrefixTrie` guard |
| `vhd_compact.rs` | `OpenVirtualDisk`, `CompactVirtualDisk` (`virtdisk.dll`) | Offline VHDX slack compaction | Zero `diskpart.exe` child scripts |
| `lock_probe.rs` | `RmStartSession`, `RmRegisterResources`, `RmGetList` | File-lock process attribution | Actionable PID blocker telemetry |
| `sys_store_audit.rs` | `MsiEnumProductsExW`, `SetupGetInfDriverStoreLocationW` | T3 MSI & `oem*.inf` DriverStore orphan audit | Zero `pnputil.exe` subprocesses on primary path |
| `reg_helpers.rs` | `RegOpenKeyExW` (`Uninstall`, `App Paths`, `Services`) | Multi-source installed app footprinting | Prevents false-positive AppData orphan flags |
| `simd_utf16.rs` | `AVX2` (`ymm`) / `SSE2` (`xmm`) intrinsics | Fast ASCII check & UTF-16 case-fold | Capped at `AVX2` (avoids AVX-512 throttling) |
| `tz_lookup.rs` | `icu.dll` (`ucal_getWindowsTimeZoneID`), `SetDynamicTimeZoneInformation` | Dynamic IANA↔Windows TZ resolution & OS sync | Covers ~400+ zones natively; High-IL `Global\MaintSysTzSync` bridge |
| `network_win/` | `GetExtendedTcpTable`, `NotifyIpInterfaceChange` | Vendor-agnostic proxy/TUN discovery & route wakeups | Instant TUN/proxy switch wakeup + pure-Rust RFC 1928 SOCKS5 |
| `telemetry_bus.rs` | `CreateNamedPipeW`, SDDL ACL (`O:SY` / current-user SID), `ReadDirectoryChangesW` | `\\.\pipe\MaintTelemetryV1` push + `RefsDirWatcher` | Current-user SDDL isolation + bounded `CancelIoEx` overlap |
