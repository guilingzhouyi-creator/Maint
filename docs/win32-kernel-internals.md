# Win32 / NT Kernel Internals & High-Performance Systems Design

> [English](win32-kernel-internals.md) · [简体中文](win32-kernel-internals.zh-CN.md) · [Docs Hub](README.md) · [README](../README.md) · [Evolution Chronicle](evolution-and-architecture.md)
>
> Last Verified: 2026-12-12 (`v2.4.0`)
>
> All Windows-specific syscalls in **`Maint`** *(formerly `pc-maintenance-rs`)* live inside `crates/maint-win32`, keeping `crates/maint-core` OS-agnostic while binding directly to NT Native APIs, PDH, DXGI, COM, NVML, WOF, Restart Manager, VirtDisk, `icu.dll`, IP Helper, and AVX2/SSE2 intrinsics.

---

## 1. Dual-IL Trust & Windowless Execution Architecture

| Component | Integrity Level | Modules / Entry | Responsibility & Trust Boundary |
| :--- | :--- | :--- | :--- |
| **`maintd-user.exe`** | **Medium IL** | `#![windows_subsystem = "windows"]` | Always-on user guardian (`3s/9s` backoff, `RuntimeGovernor`, silent AutoGC + `RefsDirWatcher`, boot spike envelope, `companion_loop` with `CompanionSpawnEnv`, Open Bus HTTP/SSE/Named Pipe, `--bg-exec`) |
| **`maintd-sys.exe`** | **High IL** | `cli` / `state` / `rescue` / `main` | Opt-in network/DoH guard (`NotifyIpInterfaceChange`), `.pbprofile` SHA-256 reload guard (`last_profile_sha256`), self-verified Low-Prio Standby purge (`Global\MaintSysMemRescue`), `LockFreeRing` drainer, `--bg-doh-nudge` |
| **`maint.exe uac-batch`** | **High IL** (single UAC) | Allowlisted batch runner | Static-validated `UacPlan` execution (`sys_ops.rs`, `fs_ops.rs`) writing into shadow staging with rollback receipts |

- **Zero console flashes**: Background processes spawn strictly through `maint_win32::os_env::hidden_command()` (`CREATE_NO_WINDOW = 0x0800_0000`) with `<Hidden>true</Hidden>` COM XML tasks.
- **Throttled idle & instant signal wakeups**: `maintd-sys` throttles routine auxiliary config checks (`aux_configs_sig`) to `30s` and sleeps `>= 60s` when inactive, while `daemon_rt::signal_daemons_reload` wakes both daemons immediately via `NamedEvent` on explicit reload/config mutations.
- **Power & session persistence**: Hidden Win32 window loops capture `WM_QUERYENDSESSION`, `WM_ENDSESSION`, and `PBT_APMSUSPEND`/`PBT_APMRESUMEAUTOMATIC` so sleep/shutdown flushes `daemon-{user,sys}-state.json` cleanly.

---

## 2. NT Memory, Process SoA & Hardware Telemetry (`memory_pdh`, `nvml`, `wmi_storage`)

- **Zero-allocation single-pass process snapshot (`ProcessTableSoA`)**:
  - `snapshot_processes_soa` calls `NtQuerySystemInformation(SystemProcessInformation)` into adaptive reusable `NT_PROC_HIGH_WATER_U64S` slabs (`global_aligned_u64_pool()`), folds ASCII case on stack (`utf16_ascii_lower_to_stack`), extracts I/O bytes from `Reserved7[3..=4]` (`spi_io_transfer_bytes`), and provides O(1) `build_pid_index()` + `OpenProcess` / `GetExitCodeProcess` liveness checks.
  - `query_system_memory_lists` (`NtQuerySystemInformation(80)`) reads Standby `0..=7` and Modified/Zero pages alongside zero-syscall `read_kuser_interrupt_time_ms` (`KUSER_SHARED_DATA + 0x08`).
  - Cross-IL Standby rescue gating (`evaluate_low_priority_standby_rescue`): Medium-IL `maintd-user` signals a zero-payload `NamedEvent`, and High-IL `maintd-sys` (`ML;;NW;;;ME` SACL) independently re-verifies `NtQuerySystemInformation(80)` before purging Low-Priority Standby lists; working-set trims skip foreground windows, `vmmem*`, active CPU/IO PIDs, and protected daemons.
- **PDH counters, `0..15m` boot spike envelope & fast hardware probes**:
  - `PdhAddEnglishCounterW` tracks memory, standby, interrupt/DPC %, and disk queues with proportional RAM thresholds; `GetLogicalProcessorInformationEx` enumerates >64-core topologies under `OnceLock`.
  - `boot-snapshots.jsonl` merges `±60s` `bootTimeUtc` peak frames so early boot spikes remain visible long after services settle.
  - `query_video_adapters_fast()` uses DXGI 1.1 (`< 2 ms`) before WMI fallback; `query_volumes_devdrive_info()` uses pure Win32 handles (no `MSFT_Volume` WMI); remaining WMI probes enforce a `5_000 ms` `WMI_NEXT_TIMEOUT_MS` ceiling.

---

## 3. High-Throughput NTFS & ReFS Storage Primitives (`filesystem_ntfs`, `usn_journal`, `wof`, `refs_clone`, `vhd_compact`)

### Directory Scanning & MFT Indexing

- **Top-level fast enumeration (`list_top_level_entries_win32`)**: Single-pass `FindFirstFileExW(LARGE_FETCH)` collects names, dirs, sizes, and `FILETIME` (`18.9x` faster on `%TEMP%`: `2005 ms -> 106 ms`).
- **Unified `NtQueryDirectoryFileEx` work-stealing walk (`walk_kernel_tree_with`, `get_dir_stats_kernel`, `probe_dir_hotspot_tree`)**: Calls native `ntdll!NtQueryDirectoryFileEx` over pure UTF-16 `\\?\` `crossbeam_deque` queues, passes zero-alloc `KernelEntryRef::depth` directly to sinks, enforces `symlink_metadata_long_safe` + explicit iterative stacks (512-depth guard) across `ops.rs` / `find_dangling_reparse_points` / `ProbeIR` for `>260`-character paths, skips UTF-16→`PathBuf` decoding when `DirVisitSink::NEEDS_PARENT_DIR = false`, guards cloud placeholders (`FILE_ATTR_CLOUD_PLACEHOLDER_MASK`), caches volume serials lock-free in `VOLUME_SERIAL_CACHE`, and powers single-pass 64-shard hardlink-deduped multi-level drill-down (`probe_dir_hotspot_tree` / `select_adaptive_hotspot_nodes`).
- **MFT FRN arena & sticky USN cursors**: Elevated NTFS volumes enumerate `MFT_ENUM_DATA_V0` using thread-local `MFT_ENUM_SLAB` reuse into `MftArenaIndex` (`stat_mft_parent_dirs_batch` + O(N) `find_paths_by_leaf_names` arbitrary-depth lookup); `< 0.1 ms` `FSCTL_QUERY_USN_JOURNAL` cursors track per-volume dirty zones while ReFS Dev Drives use async `RefsDirWatcher` (`ReadDirectoryChangesW` + `OVERLAPPED` + `CancelIoEx`).

### Compression, Sparse Hole Punching, CoW Dedup & VHDX

- **WOF compression with Shannon entropy skip (`wof.rs`)**: `compress_file_wof` / `compress_tree_wof` apply `Xpress4k`/`8k`/`16k`/`Lzx` via `FSCTL_SET_EXTERNAL_BACKING` after computing zero-heap 4 KiB Shannon entropy (`> 7.6 bits/byte` skipped immediately) and short-circuiting ReFS volumes.
- **TOCTOU-safe sparse zero punching (`punch_zero_ranges_sparse`)**: Holds an exclusive handle across `FSCTL_QUERY_ALLOCATED_RANGES` and `FSCTL_SET_ZERO_DATA`.
- **ReFS CoW & NTFS hardlink dedup (`refs_clone.rs`)**: `maint dedup` runs size → 4 KiB edge (`MDED05` BLAKE3) → 8 KiB `known_full` → full hash with `PathPrefixTrie` and `FileId` protection; `--refs-clone --approve` clones `< 4 GiB` chunks via `FSCTL_DUPLICATE_EXTENTS_TO_FILE`, while `immutable_dedup_roots` deduplicates via NTFS hardlinks.
- **Offline VHDX compaction (`vhd_compact.rs`)**: Binds directly to `virtdisk.dll` (`OpenVirtualDisk` + `CompactVirtualDisk`), eliminating `diskpart.exe` child scripts.

---

## 4. Lock Attribution, Task Pruning, Aliases & System Store Audits

- **Restart Manager (`lock_probe.rs`)**: Uses `rstrtmgr.dll` (`RmStartSession` / `RmGetList`) to attribute exact locking PIDs and app types when `clean` hits active handles.
- **Scoped service pause & Task Scheduler COM pruning (`services.rs`, `win_tasks.rs`)**: `ScopedServicePauseGuard` polls `QueryServiceStatusEx`; `query_user_and_custom_tasks` prunes `\Microsoft\*` subtrees early during COM enumeration so non-system task inspection avoids system-task overhead.
- **DriverStore & MSI orphan audits (`sys_store_audit.rs`)**: Cross-checks `msi.dll` (`MsiEnumProductsExW`) against `%WINDIR%\Installer` and enumerates published `%WINDIR%\INF\oem*.inf` entries natively via Registry `DriverDatabase\DeviceIds` + INF parsing (no `pnputil.exe` subprocesses or OS-locale text scraping) for `A16`/`A17` findings and allowlisted `maint uac-batch` quarantine.
- **Companion env & SHA-256 process aliases (`companion.rs`)**: `exec_companion_command_with_env` injects `CompanionSpawnEnv` (`CREATE_NO_WINDOW`), while `ensure_process_aliases` keeps isolated `alias_exe` binaries SHA-256 synchronized to `source_exe` via NTFS hardlinks or atomic cross-volume copy.

---

## 5. SIMD Dispatch, `LockFreeRing` & `ComputeGuard`

- **Capped SIMD (`simd_utf16.rs`)**: Dispatches 256-bit `AVX2` (deliberately capping below `AVX-512` to prevent all-core turbo throttling) or `SSE2` for ASCII checks and UTF-16 case folding.
- **SPSC event ring (`event_ring.rs`) & thread affinity**: `LockFreeRing::split()` pairs `!Sync` `(RingProducer, RingConsumer)` with QPC timestamps; `NamedMutex` and `BackgroundThreadPriorityGuard` enforce `!Send + !Sync`.
- **Hardware-aware yielding (`compute_guard.rs`, `hw_guard.rs`)**: `ComputeGuard` checks AC/battery power, foreground fullscreen, `user_idle_sec`, active compilers (`cargo`/`rustc`/`msbuild`), and NVMe SMART temperatures before sizing Rayon pools and `EcoQoS` / `MEMORY_PRIORITY_VERY_LOW` / `IoPriorityHintVeryLow`.

---

## 6. Kernel Primitives & IOCTL Reference Matrix

| Module | Primary Win32 / NT / IOCTL APIs | Purpose | Safety / Performance Guarantee |
| :--- | :--- | :--- | :--- |
| `memory_pdh.rs` | `NtQuerySystemInformation`, `PdhAddEnglishCounterW` | Columnar `ProcessTableSoA` + adaptive `NT_PROC_HIGH_WATER_U64S` slabs | Single-pass aligned scan (`~2.47 ms`) |
| `dxgi_gpu.rs` | `CreateDXGIFactory1`, `EnumAdapters1`, Registry `DriverVersion` | Fast GPU enumeration without WMI | `< 2 ms`, accurate 64-bit dedicated VRAM |
| `hw_guard.rs` | `IOCTL_STORAGE_QUERY_PROPERTY` (`id = 49`), `ProcessPowerThrottling` | NVMe thermal read & EcoQoS | Sub-ms SMART read before WMI fallback |
| `filesystem_ntfs/` | `NtQueryDirectoryFileEx`, `GetVolumeInformationW` | Zero-alloc NT walk, `VOLUME_SERIAL_CACHE`, `NEEDS_PARENT_DIR` skip | `FILE_FLAG_SEQUENTIAL_SCAN` + non-hydration |
| `usn_journal.rs` | `FSCTL_QUERY_USN_JOURNAL`, `FSCTL_ENUM_USN_DATA` | `< 0.1 ms` dirty mask & `$MFT` arena index | Per-volume TTL sticky USN cursors |
| `wof.rs` | `FSCTL_SET_EXTERNAL_BACKING`, `WofIsExternalFile` | Lossless NTFS compression (`Xpress`/`Lzx`) | 4 KiB Shannon entropy skip (`> 7.6`) |
| `refs_clone.rs` | `FSCTL_DUPLICATE_EXTENTS_TO_FILE` | Zero-copy ReFS CoW deduplication | Edge + full hash + `PathPrefixTrie` guard |
| `vhd_compact.rs` | `OpenVirtualDisk`, `CompactVirtualDisk` (`virtdisk.dll`) | Offline VHDX compaction | Zero `diskpart.exe` scripts |
| `lock_probe.rs` | `RmStartSession`, `RmRegisterResources`, `RmGetList` | File-lock PID attribution | Actionable blocker telemetry |
| `sys_store_audit.rs` | `MsiEnumProductsExW`, Registry `DriverDatabase` + `oem*.inf` | Locale-independent T3 MSI & DriverStore audits | Zero `pnputil.exe` subprocesses |
| `companion.rs` | `CreateProcessW` (`CREATE_NO_WINDOW`), `CreateHardLinkW` | `CompanionSpawnEnv` + SHA-256 `ensure_process_aliases` | Hardlink first + atomic cross-volume copy |
| `win_tasks.rs` | Task Scheduler COM (`ITaskService`, `ITaskFolder`) | `query_user_and_custom_tasks`, lifecycle & health | Early `\Microsoft\*` subtree pruning |
| `simd_utf16.rs` | `AVX2` (`ymm`) / `SSE2` (`xmm`) intrinsics | Fast ASCII check & UTF-16 case folding | Capped at `AVX2` |
| `tz_lookup.rs` | `icu.dll` (`ucal_getWindowsTimeZoneID`), `SetDynamicTimeZoneInformation` | IANA↔Windows TZ resolution & High-IL sync | `400+` zones + `Global\MaintSysTzSync` |
| `network_win/` | `GetExtendedTcpTable`, `GetIpForwardTable2`, `NotifyIpInterfaceChange` | Single-pass `TCP_TABLE_OWNER_PID_LISTENER`, proxy/TUN, routes | `MaybeUninit` + `NonNull` + `offset_of!` RAII |
| `telemetry_bus.rs` | `CreateNamedPipeW`, SDDL ACL, `ReadDirectoryChangesW` | `\\.\pipe\MaintTelemetryV1` & `RefsDirWatcher` | Current-user SDDL + `CancelIoEx` overlap |
