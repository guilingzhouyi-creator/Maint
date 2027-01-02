//! Platform adapters implementing OS-agnostic [`maint_core`] PAL traits on Win32.

use crate::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, filetime_to_datetime_utc,
    get_dir_stats_kernel_simple, is_file_locked, stat_file_physical, walk_kernel_tree_with,
};
use crate::os_env::{decode_win_cli_bytes, run_command_capture_bounded};
use crate::wof::sqlite_has_active_sidecar;
use maint_core::{
    KernelDirStats, KernelEntryInfo, KernelFileStat, KernelPathProbePort, UtcTimestamp,
};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Open [`maint_core::PlatformIdentity`] for native Win32 hosts.
pub const WIN32_PLATFORM_IDENTITY: maint_core::PlatformIdentity = maint_core::PlatformIdentity {
    id: "win32-native",
    family: "windows",
    is_native: true,
    path_style: maint_core::PathStyle::WINDOWS,
    exe_suffix: ".exe",
};

/// Concrete Win32 kernel filesystem & subprocess port registered at daemon/CLI startup.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32KernelProbePort;

/// Concrete Win32 HTTP(S) client port backed by `winhttp.dll`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32HttpClientPort;

/// Concrete Win32 process elevation privilege port.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32PrivilegePort;

/// Concrete Win32 CSPRNG entropy port backed by `BCryptGenRandom`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32EntropyPort;

/// Concrete Win32 Named Pipe local IPC bus listener factory port.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32IpcBusListenerPort;

/// Concrete Win32 daemon status & hot-reload control port.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32DaemonControlPort;

/// Concrete Win32 host path defaults & protected root port.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32HostPathsPort;

/// Concrete Win32 hidden-console subprocess spawning port (`CREATE_NO_WINDOW`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32ProcessSpawnPort;

impl maint_core::EntropyPort for Win32EntropyPort {
    fn fill_csprng_bytes(&self, out: &mut [u8]) -> bool {
        crate::fill_csprng_bytes(out)
    }
}

impl maint_core::IpcBusListener for crate::TelemetryPipeListener {
    fn poll_accept_all(&mut self) -> Vec<u64> {
        crate::TelemetryPipeListener::poll_accept_all(self)
    }

    fn poll_inbound_client_lines(&mut self) -> Vec<(u64, String)> {
        crate::TelemetryPipeListener::poll_inbound_client_lines(self)
    }

    fn try_push_to_client(&mut self, client_id: u64, line: &str) -> bool {
        crate::TelemetryPipeListener::try_push_to_client(self, client_id, line)
    }

    fn client_ids(&self) -> Vec<u64> {
        crate::TelemetryPipeListener::client_ids(self)
    }

    fn is_client_connected(&self) -> bool {
        crate::TelemetryPipeListener::is_client_connected(self)
    }
}

impl maint_core::IpcBusListenerPort for Win32IpcBusListenerPort {
    fn bind(&self, endpoint: &str) -> maint_core::Result<Box<dyn maint_core::IpcBusListener>> {
        let pipe_name = endpoint.strip_prefix("pipe://").unwrap_or(endpoint);
        let srv = crate::TelemetryPipeListener::bind(pipe_name)?;
        Ok(Box::new(srv))
    }

    fn supported_schemes(&self) -> &'static [&'static str] {
        &["pipe", r"\\.\pipe\"]
    }
}

impl maint_core::DaemonControlPort for Win32DaemonControlPort {
    fn build_daemon_status_payload(&self, main_dir: &Path, out_dir: &Path) -> serde_json::Value {
        crate::build_daemon_status_payload(main_dir, out_dir)
    }

    fn signal_reload(&self, _out_dir: &Path) -> maint_core::PortOutcome<()> {
        let _ = crate::daemon_rt::signal_daemons_reload(&maint_core::Policy::default());
        maint_core::PortOutcome::Ok(())
    }

    fn signal_wake(&self, wake_target: &str) -> maint_core::PortOutcome<bool> {
        let primary = if wake_target.trim().is_empty() {
            maint_core::config::NetworkProfileCfg::default()
                .resolved_user_wake_event()
                .to_owned()
        } else {
            wake_target.trim().to_owned()
        };
        let ok = crate::sync::NamedEvent::signal_existing(&primary)
            || crate::sync::NamedEvent::signal_existing(crate::constants::EVENT_USER_WAKE_FALLBACK);
        maint_core::PortOutcome::Ok(ok)
    }
}

impl maint_core::HostPathsPort for Win32HostPathsPort {
    fn default_data_dir(&self) -> PathBuf {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return PathBuf::from(local).join("Maint");
        }
        PathBuf::from(crate::cached_system_root()).join("Maintenance")
    }

    fn default_system_root(&self) -> String {
        std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned())
    }

    fn user_dirs(&self) -> maint_core::HostUserDirs {
        let home = std::env::var("USERPROFILE")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| crate::resolve_known_folder_path(crate::WinKnownFolder::Profile))
            .unwrap_or_default();
        let config_dir = std::env::var("APPDATA")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| crate::resolve_known_folder_path(crate::WinKnownFolder::RoamingAppData))
            .unwrap_or_else(|| home.join("AppData").join("Roaming"));
        let data_dir = std::env::var("LOCALAPPDATA")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| crate::resolve_known_folder_path(crate::WinKnownFolder::LocalAppData))
            .unwrap_or_else(|| home.join("AppData").join("Local"));
        maint_core::HostUserDirs {
            home,
            config_dir,
            cache_dir: data_dir.clone(),
            data_dir,
        }
    }

    fn resolve_anchor_table(&self) -> maint_core::HostAnchorTable {
        let u = self.user_dirs();
        let sys_drv = self.default_system_root();
        let sys_root = std::env::var("SystemRoot")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| crate::resolve_known_folder_path(crate::WinKnownFolder::Windows))
            .unwrap_or_else(|| PathBuf::from(format!(r"{sys_drv}\Windows")));
        let sys_data = std::env::var("ProgramData")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| crate::resolve_known_folder_path(crate::WinKnownFolder::ProgramData))
            .unwrap_or_else(|| PathBuf::from(format!(r"{sys_drv}\ProgramData")));
        let mut table = maint_core::HostAnchorTable::new();
        table.set(maint_core::SemanticAnchor::SystemRoot, sys_root);
        table.set(maint_core::SemanticAnchor::SystemData, sys_data);
        table.set(maint_core::SemanticAnchor::SystemTemp, std::env::temp_dir());
        table.set(maint_core::SemanticAnchor::UserHome, u.home);
        table.set(maint_core::SemanticAnchor::UserConfig, u.config_dir);
        table.set(maint_core::SemanticAnchor::UserData, u.data_dir);
        table.set(maint_core::SemanticAnchor::UserCache, u.cache_dir);
        table
    }
}

/// Concrete Win32 platform profile metadata port supplying OS-specific path templates & guards.
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32PlatformProfilePort;

impl maint_core::PlatformProfilePort for Win32PlatformProfilePort {
    fn default_out_dir_expr(&self) -> &'static str {
        crate::constants::WIN32_DEFAULT_OUT_DIR
    }
    fn default_network_root_expr(&self) -> &'static str {
        crate::constants::WIN32_DEFAULT_NETWORK_ROOT
    }
    fn default_ipc_endpoint(&self) -> &'static str {
        crate::constants::WIN32_DEFAULT_DIGEST_PIPE_NAME
    }
    fn target_bundle_triple(&self) -> &'static str {
        "win64"
    }
    fn default_protected_user_prefixes(&self) -> &'static [&'static str] {
        crate::constants::WIN32_DEFAULT_PROTECTED_USER_PREFIXES
    }
    fn shallow_system_roots(&self) -> &'static [&'static str] {
        crate::constants::WIN32_SHALLOW_SYSTEM_ROOTS
    }
    fn protected_process_stems(&self) -> &'static [&'static str] {
        crate::constants::WIN32_WS_TRIM_PROTECTED_NAMES
    }
    fn compression_blocked_substrings(&self) -> &'static [&'static str] {
        crate::constants::WIN32_AUTOGC_LZX_BLOCKED_SUBSTRS
    }
    fn usn_noise_substrings(&self) -> &'static [&'static str] {
        crate::constants::WIN32_USN_NOISE_SUBSTRINGS
    }
    fn elevated_temp_paths(&self) -> &'static [&'static str] {
        crate::constants::WIN32_ELEVATED_TEMP_PATHS
    }
    fn elevated_update_paths(&self) -> &'static [&'static str] {
        crate::constants::WIN32_ELEVATED_UPDATE_PATHS
    }
    fn elevated_gpu_cache_paths(&self) -> &'static [&'static str] {
        crate::constants::WIN32_ELEVATED_GPU_CACHE_PATHS
    }
    fn browser_policy_registry_keys(&self) -> &'static [&'static str] {
        crate::constants::WIN32_BROWSER_POLICY_KEYS
    }
    fn default_blindspot_skip_names(&self) -> &'static [&'static str] {
        crate::constants::WIN32_BLINDSPOT_SKIP_NAMES
    }
    fn ipc_mutex_prefix(&self) -> &'static str {
        crate::constants::IPC_MUTEX_PREFIX
    }
    fn ipc_companion_sync_prefix(&self) -> &'static str {
        crate::constants::DEFAULT_COMPANION_SYNC_MUTEX_PREFIX
    }
    fn ipc_user_power_wake_prefix(&self) -> &'static str {
        crate::constants::IPC_EVENT_USER_POWER_WAKE_PREFIX
    }
    fn ipc_user_net_change_prefix(&self) -> &'static str {
        crate::constants::IPC_EVENT_USER_NET_CHANGE_PREFIX
    }
    fn ipc_sys_power_wake_prefix(&self) -> &'static str {
        crate::constants::IPC_EVENT_SYS_POWER_WAKE_PREFIX
    }
    fn default_supervisor_mutex(&self) -> &'static str {
        crate::constants::DEFAULT_SUPERVISOR_MUTEX
    }
    fn default_user_daemon_mutex(&self) -> &'static str {
        crate::constants::DEFAULT_USER_DAEMON_MUTEX
    }
    fn default_tz_mutex(&self) -> &'static str {
        crate::constants::DEFAULT_TZ_MUTEX
    }
    fn default_user_wake_event(&self) -> &'static str {
        crate::constants::DEFAULT_USER_WAKE_EVENT
    }
    fn default_user_stop_event(&self) -> &'static str {
        crate::constants::DEFAULT_USER_STOP_EVENT
    }
    fn default_user_reload_event(&self) -> &'static str {
        crate::constants::DEFAULT_USER_RELOAD_EVENT
    }
    fn default_sys_wake_event(&self) -> &'static str {
        crate::constants::DEFAULT_SYS_WAKE_EVENT
    }
    fn default_sys_stop_event(&self) -> &'static str {
        crate::constants::DEFAULT_SYS_STOP_EVENT
    }
    fn default_sys_reload_event(&self) -> &'static str {
        crate::constants::DEFAULT_SYS_RELOAD_EVENT
    }
    fn default_sys_mem_rescue_event(&self) -> &'static str {
        crate::constants::DEFAULT_SYS_MEM_RESCUE_EVENT
    }
    fn default_sys_tz_sync_event(&self) -> &'static str {
        crate::constants::DEFAULT_SYS_TZ_SYNC_EVENT
    }
    fn mirror_os_event_log(
        &self,
        cfg: &maint_core::config::WinEventLogCfg,
        ev: &maint_core::logging::MaintEvent<'_>,
    ) {
        crate::win_event_log::maybe_emit_win_event(
            cfg,
            ev.component,
            ev.event,
            ev.level,
            ev.op_id,
            ev.message,
        );
    }
}

/// Concrete Win32 built-in rule catalog port (populated in Phase 5 when clean_catalog rules move into maint-win32).
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32RuleCatalogPort;

impl maint_core::PlatformRuleCatalogPort for Win32RuleCatalogPort {
    fn is_supported(&self) -> bool {
        false
    }
}

impl maint_core::ProcessSpawnPort for Win32ProcessSpawnPort {
    fn command_hidden(&self, program: &std::ffi::OsStr) -> std::process::Command {
        crate::hidden_command(program)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32FsVolumePort;

impl maint_core::pal::cache::FileActivity for Win32FsVolumePort {
    fn busy(&self, path: &std::path::Path, _: maint_core::pal::cache::FileKey) -> Option<bool> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        // Never deny other readers/writers. Detect only handles denying shared reads.
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(_) => Some(false),
            Err(e)
                if e.raw_os_error()
                    == Some(crate::constants::ERROR_SHARING_VIOLATION_U32 as i32) =>
            {
                Some(true)
            }
            Err(_) => None,
        }
    }
}

impl maint_core::FsVolumePort for Win32FsVolumePort {
    fn file_links(
        &self,
        path: &std::path::Path,
        _: &std::fs::Metadata,
    ) -> Option<maint_core::pal::cache::FileLinks> {
        crate::filesystem_ntfs::query_cache_links(path)
    }
    fn directory_watch(
        &self,
        root: &std::path::Path,
    ) -> Option<Box<dyn maint_core::pal::cache::DirectoryWatch>> {
        self.directory_watch_for_mode(root, true)
    }
    fn directory_watch_for_mode(
        &self,
        root: &std::path::Path,
        allow_incremental: bool,
    ) -> Option<Box<dyn maint_core::pal::cache::DirectoryWatch>> {
        if let Some(w) = crate::cache_watch::Win32CacheWatcher::start(root, allow_incremental) {
            return Some(Box::new(w));
        }
        Some(Box::new(crate::sync::DirChangeWatcher::watch_cache(root)?))
    }
    fn file_activity(
        &self,
        _: maint_core::pal::cache::ActivityBudget,
    ) -> Option<Box<dyn maint_core::pal::cache::FileActivity>> {
        Some(Box::new(Self))
    }

    fn sweep_staging(&self, dir: &Path, policy: &maint_core::sync::StageSweep) -> Option<usize> {
        Some(crate::filesystem_ntfs::sweep_staging_win32(dir, policy))
    }

    fn is_supported(&self) -> bool {
        true
    }

    fn query_fixed_volumes(&self) -> maint_core::PortOutcome<Vec<maint_core::VolumeSpaceInfo>> {
        maint_core::PortOutcome::Ok(crate::query_fixed_volumes())
    }

    fn query_drive_free_gb(&self, drive: &str) -> maint_core::PortOutcome<f64> {
        match crate::filesystem_ntfs::query_drive_free_gb(drive) {
            Some(gb) => maint_core::PortOutcome::Ok(gb),
            None => maint_core::PortOutcome::Err(maint_core::MaintError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("unable to query free space for volume `{drive}`"),
            ))),
        }
    }

    fn clear_readonly_attr(&self, path: &Path) -> maint_core::PortOutcome<bool> {
        use std::os::windows::fs::MetadataExt;
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return maint_core::PortOutcome::Ok(false);
        };
        let attrs = meta.file_attributes();
        if (attrs & 0x1) == 0 {
            return maint_core::PortOutcome::Ok(false);
        }
        crate::filesystem_ntfs::clear_readonly_attr(path, attrs);
        maint_core::PortOutcome::Ok(true)
    }

    fn metadata_is_link(&self, metadata: &std::fs::Metadata) -> bool {
        crate::metadata_is_reparse_or_symlink(metadata)
    }
    fn entry_is_link(&self, entry: &std::fs::DirEntry, meta: &std::fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;
        let flags = crate::constants::FILE_ATTR_REPARSE_POINT_U32
            | crate::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & flags != 0
                && self.path_metadata_is_link(&entry.path(), meta))
    }
    fn path_metadata_is_link(&self, path: &Path, metadata: &std::fs::Metadata) -> bool {
        crate::os_env::path_metadata_is_link_or_reparse(path, metadata)
    }
    fn canonical_local_path(&self, path: &Path) -> Option<std::path::PathBuf> {
        crate::os_env::canonical_local_disk_path(path)
    }
    fn is_reparse_or_symlink(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| self.path_metadata_is_link(path, &m))
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32FsOptimizationPort;

impl maint_core::FsOptimizationPort for Win32FsOptimizationPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn supports_cow_clone(&self, path: &Path) -> bool {
        crate::is_refs_volume_path(path)
    }

    fn query_compression_state(&self, path: &Path) -> maint_core::FileCompressionState {
        match crate::wof::query_wof_backing_state(path) {
            crate::wof::WofBackingState::WofBacked(_)
            | crate::wof::WofBackingState::OtherCompressedOrSparse => {
                maint_core::FileCompressionState::Compressed
            }
            crate::wof::WofBackingState::Uncompressed => {
                maint_core::FileCompressionState::Uncompressed
            }
        }
    }

    fn clone_file_extents(&self, src: &Path, dst: &Path) -> maint_core::PortOutcome<bool> {
        match crate::clone_file_extents_refs(src, dst) {
            Ok(_) => maint_core::PortOutcome::Ok(true),
            Err(e) => maint_core::PortOutcome::Err(e),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32HostTelemetryPort;

impl maint_core::HostTelemetryPort for Win32HostTelemetryPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn supports_probe(&self, probe: maint_core::probes::Probe) -> bool {
        matches!(
            probe,
            maint_core::probes::Probe::Memory | maint_core::probes::Probe::Uptime
        )
    }
    fn physical_memory(&self) -> maint_core::PortOutcome<maint_core::probes::PhysicalMemory> {
        match crate::memory_pdh::os_cpu_power::physical_memory() {
            Ok(value) => maint_core::PortOutcome::Ok(value),
            Err(e) => maint_core::PortOutcome::Err(e),
        }
    }
    fn query_os_memory_quick(&self) -> maint_core::PortOutcome<maint_core::OsMemoryQuick> {
        match crate::query_os_memory_quick() {
            Ok(m) => maint_core::PortOutcome::Ok(m),
            Err(e) => maint_core::PortOutcome::Err(e),
        }
    }

    fn query_uptime_secs(&self) -> maint_core::PortOutcome<u64> {
        let (_, up_sec, _) = crate::query_os_boot_and_uptime();
        maint_core::PortOutcome::Ok(up_sec.max(0.0) as u64)
    }

    fn query_host_hardware_quick(&self) -> maint_core::PortOutcome<maint_core::HostHardwareQuick> {
        let cpu = crate::query_cpu_hardware_info();
        let cpu_busy_pct = crate::query_cpu_perf_nt().map_or(0.0, |cur| {
            static LAST_NT_CPU: std::sync::OnceLock<std::sync::Mutex<Option<(u64, i64)>>> =
                std::sync::OnceLock::new();
            let cell = LAST_NT_CPU.get_or_init(|| std::sync::Mutex::new(None));
            let mut guard = cell.lock().ok();
            let prev = guard.as_ref().and_then(|g| **g);
            if let Some(ref mut slot) = guard {
                **slot = Some((cur.ts_100ns, cur.idle_100ns));
            }
            match prev {
                Some((pts, pidle)) if cur.ts_100ns > pts && cur.idle_100ns >= pidle => {
                    let dt = (cur.ts_100ns - pts) as f64;
                    let didle = (cur.idle_100ns - pidle) as f64;
                    ((dt - didle) * 100.0 / dt).clamp(0.0, 100.0)
                }
                _ => 0.0,
            }
        });
        let (_, up_sec, _) = crate::query_os_boot_and_uptime();
        let temp_celsius = crate::query_max_nvme_temp_c_cached(60.0).map(|t| t as f64);
        let system = read_win32_system_identity();
        let if_counters = crate::network_win::traffic::read_interface_counters_by_index();
        let traffic_totals = crate::network_win::traffic::read_traffic().ok();
        let mut fallback_rx = 0u64;
        let mut fallback_tx = 0u64;
        let network_interfaces = crate::query_active_adapters()
            .into_iter()
            .take(32)
            .map(|a| {
                let c = if_counters.get(&a.if_index).copied();
                if let Some(cnt) = c {
                    fallback_rx = fallback_rx.saturating_add(cnt.rx_bytes);
                    fallback_tx = fallback_tx.saturating_add(cnt.tx_bytes);
                }
                let is_virt = c.map_or(a.is_virtual, |cnt| a.is_virtual || !cnt.is_hardware);
                maint_core::NetworkInterfaceSummary {
                    name: a.name,
                    state: "up".to_owned(),
                    mac: a.mac,
                    speed_mbps: (a.speed_mbps > 0).then_some(a.speed_mbps),
                    rx_bytes: c.map(|cnt| cnt.rx_bytes),
                    tx_bytes: c.map(|cnt| cnt.tx_bytes),
                    rx_packets: c.map(|cnt| cnt.rx_packets),
                    tx_packets: c.map(|cnt| cnt.tx_packets),
                    rx_errors: c.map(|cnt| cnt.rx_errors),
                    tx_errors: c.map(|cnt| cnt.tx_errors),
                    rx_drops: c.map(|cnt| cnt.rx_drops),
                    tx_drops: c.map(|cnt| cnt.tx_drops),
                    is_virtual: Some(is_virt),
                }
            })
            .collect();
        let (net_rx_bytes, net_tx_bytes) =
            traffic_totals.map_or((fallback_rx, fallback_tx), |t| (t.rx_bytes, t.tx_bytes));
        let accelerators = read_win32_accelerators();
        maint_core::PortOutcome::Ok(maint_core::HostHardwareQuick {
            cpu_model: cpu.name,
            logical_cores: cpu.logical_procs,
            physical_cores: cpu.cores,
            cpu_arch: Some(std::env::consts::ARCH.to_owned()),
            cpu_mhz: (cpu.max_mhz > 0).then(|| f64::from(cpu.max_mhz)),
            numa_nodes: None,
            load_avg_1m: 0.0,
            load_avg_5m: 0.0,
            load_avg_15m: 0.0,
            cpu_busy_pct,
            temp_celsius,
            net_rx_bytes,
            net_tx_bytes,
            uptime_secs: up_sec.max(0.0) as u64,
            system,
            block_devices: Vec::new(),
            network_interfaces,
            accelerators,
        })
    }
}

fn read_win32_reg_opt(key: &winreg::RegKey, val_name: &str) -> Option<String> {
    key.get_value::<String, _>(val_name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn read_win32_system_identity() -> Option<maint_core::SystemBoardIdentity> {
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey_with_flags(
            crate::constants::REG_SYSTEM_BIOS_SUBKEY,
            winreg::enums::KEY_READ,
        )
        .ok()?;
    let vendor = read_win32_reg_opt(&key, "SystemManufacturer");
    let product_name = read_win32_reg_opt(&key, "SystemProductName");
    let bios_version = read_win32_reg_opt(&key, "BIOSVersion");
    if vendor.is_none() && product_name.is_none() && bios_version.is_none() {
        return None;
    }
    Some(maint_core::SystemBoardIdentity {
        vendor,
        product_name,
        bios_version,
        arch: Some(std::env::consts::ARCH.to_owned()),
    })
}

fn read_win32_accelerators() -> Vec<maint_core::AcceleratorOrPciSummary> {
    #[cfg(feature = "win32-admin-com")]
    {
        crate::dxgi_gpu::query_video_adapters_fast()
            .into_iter()
            .take(16)
            .enumerate()
            .map(|(idx, gpu)| maint_core::AcceleratorOrPciSummary {
                slot: format!("dxgi:{idx}"),
                class_code: None,
                vendor_id: None,
                device_id: None,
                driver: (!gpu.driver.trim().is_empty()).then(|| gpu.driver.trim().to_owned()),
                name: (!gpu.name.trim().is_empty()).then(|| gpu.name.trim().to_owned()),
                memory_mb: (gpu.vram_mb > 0).then_some(gpu.vram_mb),
            })
            .collect()
    }
    #[cfg(not(feature = "win32-admin-com"))]
    {
        let mut out = Vec::new();
        let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
        let Ok(cls) = hklm.open_subkey_with_flags(
            crate::constants::REG_DISPLAY_CLASS_SUBKEY,
            winreg::enums::KEY_READ,
        ) else {
            return out;
        };
        for sub in cls.enum_keys().flatten().take(16) {
            if !sub.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let Ok(k) = cls.open_subkey_with_flags(&sub, winreg::enums::KEY_READ) else {
                continue;
            };
            let Some(name) = read_win32_reg_opt(&k, "DriverDesc") else {
                continue;
            };
            let driver = read_win32_reg_opt(&k, "DriverVersion");
            let memory_mb = k
                .get_value::<u64, _>("HardwareInformation.qwMemorySize")
                .ok()
                .filter(|&b| b > 0)
                .map(|b| b / (1024 * 1024));
            out.push(maint_core::AcceleratorOrPciSummary {
                slot: format!("display:{sub}"),
                class_code: None,
                vendor_id: None,
                device_id: None,
                driver,
                name: Some(name),
                memory_mb,
            });
        }
        out
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32ProcessControlPort;

impl maint_core::ProcessControlPort for Win32ProcessControlPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn terminate_pid(&self, pid: u32) -> maint_core::PortOutcome<bool> {
        maint_core::PortOutcome::Ok(crate::terminate_process_pid(pid))
    }

    fn trim_current_process_idle_memory(&self) -> maint_core::PortOutcome<()> {
        let _ = crate::trim_current_process_idle_memory();
        maint_core::PortOutcome::Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32NetworkProbePort;

impl maint_core::NetworkProbeAndConfigPort for Win32NetworkProbePort {
    fn is_supported(&self) -> bool {
        true
    }

    fn query_network_traffic(&self) -> maint_core::PortOutcome<maint_core::NetworkTrafficCounters> {
        match crate::network_win::traffic::read_traffic() {
            Ok(counters) => maint_core::PortOutcome::Ok(counters),
            Err(error) => maint_core::PortOutcome::Err(error.into()),
        }
    }

    fn query_tcp_listeners(&self) -> maint_core::PortOutcome<Vec<maint_core::TcpListenerRow>> {
        let rows = crate::query_tcp_listener_rows()
            .into_iter()
            .map(|r| maint_core::TcpListenerRow {
                local_addr: r.local_addr,
                local_port: r.local_port,
                pid: r.pid,
            })
            .collect();
        maint_core::PortOutcome::Ok(rows)
    }

    fn current_tz_utc_bias_minutes(&self) -> maint_core::PortOutcome<i32> {
        match crate::tz_lookup::query_current_tz_utc_bias_minutes() {
            Some(m) => maint_core::PortOutcome::Ok(m),
            None => maint_core::PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                capability: "network.timezone_bias",
                platform_id: WIN32_PLATFORM_IDENTITY.id,
                reason: "Win32 timezone bias query returned unavailable".to_owned(),
            }),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Win32TaskAndElevationPort;

impl maint_core::TaskAndElevationPort for Win32TaskAndElevationPort {
    fn is_supported(&self) -> bool {
        true
    }

    fn verify_stripped_binary(&self, path: &Path) -> maint_core::PortOutcome<bool> {
        match crate::verify_stripped_pe32_plus(path) {
            Ok(_) => maint_core::PortOutcome::Ok(true),
            Err(e) => maint_core::PortOutcome::Err(e),
        }
    }
}

impl maint_core::HttpClientPort for Win32HttpClientPort {
    fn request(
        &self,
        method: &str,
        url: &str,
        proxy_host_port: Option<&str>,
        extra_headers: Option<&str>,
        timeout_ms: i32,
        policy: &maint_core::config::HttpClientPolicyCfg,
    ) -> maint_core::Result<maint_core::HttpPortResponse> {
        let resp = crate::network_win::winhttp_request_with_policy(
            method,
            url,
            proxy_host_port,
            extra_headers,
            timeout_ms,
            policy,
        )?;
        Ok(maint_core::HttpPortResponse {
            status: resp.status,
            body: resp.body,
        })
    }

    fn post_json(
        &self,
        url: &str,
        proxy_host_port: Option<&str>,
        json_body: &str,
        extra_headers: Option<&str>,
        timeout_ms: i32,
        policy: &maint_core::config::HttpClientPolicyCfg,
    ) -> maint_core::Result<maint_core::HttpPortResponse> {
        let resp = crate::network_win::winhttp_post_json(
            url,
            proxy_host_port,
            json_body,
            extra_headers,
            timeout_ms,
            policy,
        )?;
        Ok(maint_core::HttpPortResponse {
            status: resp.status,
            body: resp.body,
        })
    }

    fn stream_get(
        &self,
        url: &str,
        extra_headers: Option<&str>,
        timeout_ms: i32,
        policy: &maint_core::config::HttpClientPolicyCfg,
        stop: &std::sync::atomic::AtomicBool,
        on_chunk: &mut dyn FnMut(&[u8]) -> std::io::Result<bool>,
    ) -> maint_core::Result<u32> {
        crate::network_win::winhttp_stream_get(
            url,
            None,
            extra_headers,
            timeout_ms,
            policy,
            stop,
            on_chunk,
        )
    }
}

impl maint_core::PrivilegePort for Win32PrivilegePort {
    fn is_elevated(&self) -> bool {
        crate::os_env::is_current_process_admin()
    }
}

/// Process-wide static instances of Win32 PAL adapters.
pub static WIN32_KERNEL_PROBE_PORT: Win32KernelProbePort = Win32KernelProbePort;
static WIN32_KERNEL_FS_PORT: crate::filesystem_ntfs::Win32KernelFsPort =
    crate::filesystem_ntfs::Win32KernelFsPort;
static WIN32_LOCK_PORT: crate::sync::Win32LockPort = crate::sync::Win32LockPort;
static SYSTEM_CLOCK_PORT: maint_core::SystemClockPort = maint_core::SystemClockPort;
static WIN32_HTTP_CLIENT_PORT: Win32HttpClientPort = Win32HttpClientPort;
static WIN32_PRIVILEGE_PORT: Win32PrivilegePort = Win32PrivilegePort;
static WIN32_ENTROPY_PORT: Win32EntropyPort = Win32EntropyPort;
static WIN32_IPC_BUS_PORT: Win32IpcBusListenerPort = Win32IpcBusListenerPort;
static WIN32_DAEMON_CONTROL_PORT: Win32DaemonControlPort = Win32DaemonControlPort;
static WIN32_HOST_PATHS_PORT: Win32HostPathsPort = Win32HostPathsPort;
static WIN32_PROFILE_PORT: Win32PlatformProfilePort = Win32PlatformProfilePort;
static WIN32_RULE_CATALOG_PORT: Win32RuleCatalogPort = Win32RuleCatalogPort;
static WIN32_PROCESS_SPAWN_PORT: Win32ProcessSpawnPort = Win32ProcessSpawnPort;
static WIN32_FS_VOLUME_PORT: Win32FsVolumePort = Win32FsVolumePort;
static WIN32_FS_OPT_PORT: Win32FsOptimizationPort = Win32FsOptimizationPort;
static WIN32_HOST_TELEMETRY_PORT: Win32HostTelemetryPort = Win32HostTelemetryPort;
static WIN32_PROCESS_CONTROL_PORT: Win32ProcessControlPort = Win32ProcessControlPort;
static WIN32_NETWORK_PROBE_PORT: Win32NetworkProbePort = Win32NetworkProbePort;
static WIN32_TASK_ELEVATION_PORT: Win32TaskAndElevationPort = Win32TaskAndElevationPort;

/// Register Win32 kernel PAL ports into `maint_core` (idempotent).
pub fn init_win32_pal_ports() {
    maint_core::register_platform_ports(maint_core::PlatformPorts {
        backend: maint_core::PalBackendKind::Win32Native,
        identity: WIN32_PLATFORM_IDENTITY,
        clock: &SYSTEM_CLOCK_PORT,
        fs: &WIN32_KERNEL_FS_PORT,
        kernel: &WIN32_KERNEL_PROBE_PORT,
        lock: &WIN32_LOCK_PORT,
        http_client: &WIN32_HTTP_CLIENT_PORT,
        privilege: &WIN32_PRIVILEGE_PORT,
        entropy: &WIN32_ENTROPY_PORT,
        ipc_bus: &WIN32_IPC_BUS_PORT,
        daemon_control: &WIN32_DAEMON_CONTROL_PORT,
        host_paths: &WIN32_HOST_PATHS_PORT,
        profile: &WIN32_PROFILE_PORT,
        rule_catalog: &WIN32_RULE_CATALOG_PORT,
        process_spawn: &WIN32_PROCESS_SPAWN_PORT,
        fs_volume: &WIN32_FS_VOLUME_PORT,
        fs_optimization: &WIN32_FS_OPT_PORT,
        host_telemetry: &WIN32_HOST_TELEMETRY_PORT,
        process_control: &WIN32_PROCESS_CONTROL_PORT,
        network_probe: &WIN32_NETWORK_PROBE_PORT,
        task_elevation: &WIN32_TASK_ELEVATION_PORT,
    });
}

struct OwnedWalkEntry {
    path: PathBuf,
    name: String,
    is_dir: bool,
    is_compressed: bool,
    size_bytes: u64,
    physical_bytes: u64,
    modified_utc: Option<UtcTimestamp>,
}

struct CollectTreeSink {
    include_files: bool,
    out: Mutex<Vec<OwnedWalkEntry>>,
}

impl DirVisitSink for CollectTreeSink {
    type Local = Vec<OwnedWalkEntry>;

    fn should_enter_dir(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) -> bool {
        let name = String::from_utf16_lossy(entry.name_u16);
        let full = entry.parent_dir.join(&name);
        let modified_utc =
            (entry.last_write_ft != 0).then(|| filetime_to_datetime_utc(entry.last_write_ft));
        local.push(OwnedWalkEntry {
            path: full,
            name,
            is_dir: true,
            is_compressed: false,
            size_bytes: 0,
            physical_bytes: 0,
            modified_utc,
        });
        true
    }

    fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
        if !self.include_files {
            return;
        }
        let name = String::from_utf16_lossy(entry.name_u16);
        let full = entry.parent_dir.join(&name);
        let modified_utc =
            (entry.last_write_ft != 0).then(|| filetime_to_datetime_utc(entry.last_write_ft));
        local.push(OwnedWalkEntry {
            path: full,
            name,
            is_dir: false,
            is_compressed: (entry.attributes & 0x800) != 0,
            size_bytes: entry.logical_eof,
            physical_bytes: entry.physical_bytes,
            modified_utc,
        });
    }

    fn merge(&self, locals: Vec<Self::Local>) {
        if let Ok(mut guard) = self.out.lock() {
            for batch in locals {
                guard.extend(batch);
            }
        }
    }
}

impl KernelPathProbePort for Win32KernelProbePort {
    fn is_file_locked(&self, path: &Path) -> bool {
        is_file_locked(path)
    }

    fn sqlite_has_active_sidecar(&self, db_path: &Path) -> bool {
        sqlite_has_active_sidecar(db_path)
    }

    fn stat_file_physical(&self, path: &Path) -> KernelFileStat {
        let st = stat_file_physical(path);
        KernelFileStat {
            logical: st.logical,
            physical: st.physical,
            is_compressed: st.is_compressed,
            mtime_secs: st.mtime_secs,
        }
    }

    fn get_dir_stats(&self, root: &Path, compute_physical: bool) -> KernelDirStats {
        let st = get_dir_stats_kernel_simple(root, compute_physical);
        KernelDirStats {
            file_count: st.file_count,
            logical_bytes: st.logical_bytes,
            physical_bytes: st.physical_bytes,
            max_write_ft: st.max_write_ft,
        }
    }

    fn filetime_to_utc(&self, filetime: u64) -> Option<UtcTimestamp> {
        (filetime != 0).then(|| filetime_to_datetime_utc(filetime))
    }

    fn decode_cli_bytes(&self, bytes: &[u8]) -> String {
        decode_win_cli_bytes(bytes)
    }

    fn query_self_process_resources(
        &self,
    ) -> maint_core::platform_dto::SelfProcessResourceSnapshot {
        crate::query_self_process_resources()
    }

    fn run_command_capture_bounded(
        &self,
        program: &str,
        args: &[&str],
        timeout_ms: u32,
        max_bytes: usize,
    ) -> Option<(bool, Vec<u8>)> {
        let (ok, mut out) = run_command_capture_bounded(
            program,
            args,
            None,
            Duration::from_millis(u64::from(timeout_ms)),
        )?;
        if out.len() > max_bytes {
            out.truncate(max_bytes);
        }
        Some((ok, out))
    }

    fn walk_tree(
        &self,
        root: &Path,
        include_files: bool,
        max_depth: Option<u32>,
        visitor: &mut dyn FnMut(&KernelEntryInfo<'_>),
    ) {
        let sink = CollectTreeSink {
            include_files,
            out: Mutex::new(Vec::new()),
        };
        let (threads, bg_prio) = maint_core::active_guard_pool_hints();
        let opts = KernelDirScanOpts {
            max_depth: max_depth.map(|d| d as usize),
            ..KernelDirScanOpts::default()
        };
        walk_kernel_tree_with(root, opts, threads.min(4), bg_prio, &sink);
        if let Ok(entries) = sink.out.into_inner() {
            for e in entries {
                visitor(&KernelEntryInfo {
                    path: &e.path,
                    name: &e.name,
                    is_dir: e.is_dir,
                    is_compressed: e.is_compressed,
                    size_bytes: e.size_bytes,
                    physical_bytes: e.physical_bytes,
                    modified_utc: e.modified_utc,
                });
            }
        }
    }
}
