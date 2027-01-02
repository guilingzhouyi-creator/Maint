use std::path::Path;

use super::core_ports::{CapabilityUnavailable, PortOutcome};

/// Platform profile metadata & IPC naming port supplying OS-specific path templates,
/// protected lists, IPC namespace prefixes, and release triple so `maint-core` stays OS-agnostic.
pub trait PlatformProfilePort: Send + Sync {
    fn default_out_dir_expr(&self) -> &'static str {
        "$HOME/.local/share/maint"
    }
    fn default_network_root_expr(&self) -> &'static str {
        "$HOME/.local/share/maint/network"
    }
    fn default_ipc_endpoint(&self) -> &'static str {
        "unix:///tmp/maint-telemetry-v1.sock"
    }
    fn target_bundle_triple(&self) -> &'static str {
        "portable"
    }
    fn default_protected_user_prefixes(&self) -> &'static [&'static str] {
        &["~/Documents", "~/Downloads"]
    }
    fn shallow_system_roots(&self) -> &'static [&'static str] {
        &[]
    }
    fn protected_process_stems(&self) -> &'static [&'static str] {
        &["maint", "maint-dev", "maintd-user", "maintd-sys"]
    }
    fn compression_blocked_substrings(&self) -> &'static [&'static str] {
        &[
            "/node_modules/",
            "/.git/",
            "/.cargo/bin/",
            "/cargo/bin/",
            "/.rustup/toolchains/",
            "/rustup/toolchains/",
        ]
    }
    fn usn_noise_substrings(&self) -> &'static [&'static str] {
        &[
            "/cache_data",
            "/gpucache",
            "/dawngraphitecache",
            "/dawnwebgpucache",
            "/shadercache",
            "/code cache",
        ]
    }
    fn elevated_temp_paths(&self) -> &'static [&'static str] {
        &[]
    }
    fn elevated_update_paths(&self) -> &'static [&'static str] {
        &[]
    }
    fn elevated_gpu_cache_paths(&self) -> &'static [&'static str] {
        &[]
    }
    fn browser_policy_registry_keys(&self) -> &'static [&'static str] {
        &[]
    }
    fn default_blindspot_skip_names(&self) -> &'static [&'static str] {
        &["maint", ".cargo", ".rustup"]
    }
    fn ipc_mutex_prefix(&self) -> &'static str {
        "maint_"
    }
    fn ipc_companion_sync_prefix(&self) -> &'static str {
        "maint_companion_sync_"
    }
    fn ipc_user_power_wake_prefix(&self) -> &'static str {
        "maint.user_power_wake."
    }
    fn ipc_user_net_change_prefix(&self) -> &'static str {
        "maint.user_net_change."
    }
    fn ipc_sys_power_wake_prefix(&self) -> &'static str {
        "maint.sys_power_wake."
    }
    fn default_supervisor_mutex(&self) -> &'static str {
        "maint.network_supervisor"
    }
    fn default_user_daemon_mutex(&self) -> &'static str {
        "maint.user_daemon"
    }
    fn default_tz_mutex(&self) -> &'static str {
        "maint.timezone_cascade"
    }
    fn default_user_wake_event(&self) -> &'static str {
        "maint.user_daemon.wake"
    }
    fn default_user_stop_event(&self) -> &'static str {
        "maint.user_daemon.stop"
    }
    fn default_user_reload_event(&self) -> &'static str {
        "maint.user_daemon.reload"
    }
    fn default_sys_wake_event(&self) -> &'static str {
        "maint.sys.doh_wake"
    }
    fn default_sys_stop_event(&self) -> &'static str {
        "maint.sys.stop"
    }
    fn default_sys_reload_event(&self) -> &'static str {
        "maint.sys.reload"
    }
    fn default_sys_mem_rescue_event(&self) -> &'static str {
        "maint.sys.mem_rescue"
    }
    fn default_sys_tz_sync_event(&self) -> &'static str {
        "maint.sys.tz_sync"
    }
    /// Optional platform-native OS event log mirror (e.g. Win32 Event Log) invoked by [`crate::logging::write_maint_event_meta`].
    fn mirror_os_event_log(
        &self,
        _cfg: &crate::config::WinEventLogCfg,
        _ev: &crate::logging::MaintEvent<'_>,
    ) {
    }
}

/// Platform-injected built-in cleanup & probe rule catalog decoupling `maint-observe` from OS-specific rule tables.
pub trait PlatformRuleCatalogPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn builtin_clean_rules(&self) -> Vec<crate::rules::RegisteredRuleSpec> {
        Vec::new()
    }
    fn builtin_clean_rules_filtered(
        &self,
        _ov: Option<&crate::config::CleanCatalogOverrideCfg>,
    ) -> Vec<crate::rules::RegisteredRuleSpec> {
        self.builtin_clean_rules()
    }
}

/// Platform-injected subprocess spawning port (decouples hidden console / `CREATE_NO_WINDOW` from callers).
pub trait ProcessSpawnPort: Send + Sync {
    fn command_hidden(&self, program: &std::ffi::OsStr) -> std::process::Command {
        super::fallback_command_hidden(program)
    }
    fn run_capture_bounded(
        &self,
        program: &str,
        args: &[&str],
        timeout_ms: u32,
        max_bytes: usize,
    ) -> Option<(bool, Vec<u8>)> {
        super::platform_ports()
            .kernel
            .run_command_capture_bounded(program, args, timeout_ms, max_bytes)
    }
}

/// Optional Domain Port 1: Mounted volume discovery & safe filesystem mutations (readonly attr,
/// symlink/reparse detection, resilient cross-volume move, safe recursive removal).
pub trait FsVolumePort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn query_fixed_volumes(&self) -> PortOutcome<Vec<crate::platform_dto::VolumeSpaceInfo>> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "fs_volume.query_fixed_volumes",
            platform_id: super::platform_ports().identity.id,
            reason: "fixed volume enumeration not implemented by active platform port".to_owned(),
        })
    }
    fn query_drive_free_gb(&self, _drive: &str) -> PortOutcome<f64> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "fs_volume.query_drive_free_gb",
            platform_id: super::platform_ports().identity.id,
            reason: "drive free-space query not implemented by active platform port".to_owned(),
        })
    }
    fn clear_readonly_attr(&self, _path: &Path) -> PortOutcome<bool> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "fs_volume.clear_readonly_attr",
            platform_id: super::platform_ports().identity.id,
            reason: "platform-safe readonly attribute clearing not implemented by active port"
                .to_owned(),
        })
    }
    /// Return None only for unsupported platforms. A failed native open or
    /// partial sweep must never be retried through a path-based implementation.
    fn sweep_staging(&self, _dir: &Path, _policy: &crate::sync::StageSweep) -> Option<usize> {
        None
    }
    fn cheap_file_links(&self, _meta: &std::fs::Metadata) -> Option<super::cache::FileLinks> {
        None
    }
    /// Whether `cheap_file_links` can inspect link counts in O(1) without extra path opens.
    fn supports_cheap_file_links(&self) -> bool {
        false
    }
    fn file_links(
        &self,
        _path: &Path,
        _meta: &std::fs::Metadata,
    ) -> Option<super::cache::FileLinks> {
        None
    }
    fn directory_watch(&self, _root: &Path) -> Option<Box<dyn super::cache::DirectoryWatch>> {
        None
    }
    /// Open a directory watcher honoring whether incremental unit deltas are allowed.
    fn directory_watch_for_mode(
        &self,
        root: &Path,
        _allow_incremental: bool,
    ) -> Option<Box<dyn super::cache::DirectoryWatch>> {
        self.directory_watch(root)
    }
    fn file_activity(
        &self,
        _budget: super::cache::ActivityBudget,
    ) -> Option<Box<dyn super::cache::FileActivity>> {
        None
    }
    fn metadata_is_link(&self, metadata: &std::fs::Metadata) -> bool {
        metadata.file_type().is_symlink()
    }
    /// Whether regular directory entries require independent metadata I/O.
    fn prefetch_entry_metadata(&self) -> bool {
        false
    }
    /// Preserve platform-specific link checks without forcing a path allocation for each leaf.
    fn entry_is_link(&self, entry: &std::fs::DirEntry, meta: &std::fs::Metadata) -> bool {
        self.path_metadata_is_link(&entry.path(), meta)
    }
    fn path_metadata_is_link(&self, _path: &Path, metadata: &std::fs::Metadata) -> bool {
        self.metadata_is_link(metadata)
    }
    fn canonical_local_path(&self, path: &Path) -> Option<std::path::PathBuf> {
        let canon = std::fs::canonicalize(path).ok()?;
        if let Some(text) = canon.to_str() {
            if let Some(rest) = text.strip_prefix(r"\\?\") {
                let bytes = rest.as_bytes();
                if bytes.len() >= 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && bytes[2] == b'\\'
                {
                    return Some(std::path::PathBuf::from(rest));
                }
                return None;
            }
            if text.starts_with(r"\\") {
                return None;
            }
        }
        Some(canon)
    }
    fn is_reparse_or_symlink(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| self.path_metadata_is_link(path, &m))
    }
}

/// Optional Domain Port 2: Filesystem storage optimization (transparent compression WOF/btrfs/APFS,
/// CoW block cloning ReFS/FICLONE/clonefile, sparse hole punching, virtual disk compaction).
pub trait FsOptimizationPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn supports_cow_clone(&self, _path: &Path) -> bool {
        false
    }
    fn query_compression_state(&self, _path: &Path) -> crate::platform_dto::FileCompressionState {
        crate::platform_dto::FileCompressionState::Unsupported
    }
    fn clone_file_extents(&self, _src: &Path, _dst: &Path) -> PortOutcome<bool> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "fs_optimization.cow_clone",
            platform_id: super::platform_ports().identity.id,
            reason: "CoW block cloning not supported by active platform port".to_owned(),
        })
    }
}

/// Optional Domain Port 3: Host memory, uptime, and system reliability telemetry.
pub trait HostTelemetryPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn supports_probe(&self, _probe: crate::probes::Probe) -> bool {
        false
    }
    fn physical_memory(&self) -> PortOutcome<crate::probes::PhysicalMemory> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "host_telemetry.physical_memory",
            platform_id: super::platform_ports().identity.id,
            reason: "exact physical memory counters unavailable".into(),
        })
    }
    fn query_os_memory_quick(&self) -> PortOutcome<crate::platform_dto::OsMemoryQuick> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "host_telemetry.memory",
            platform_id: super::platform_ports().identity.id,
            reason: "OS memory telemetry not implemented by active platform port".to_owned(),
        })
    }
    fn query_uptime_secs(&self) -> PortOutcome<u64> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "host_telemetry.uptime",
            platform_id: super::platform_ports().identity.id,
            reason: "OS uptime probe not implemented by active platform port".to_owned(),
        })
    }
    fn query_host_hardware_quick(&self) -> PortOutcome<crate::platform_dto::HostHardwareQuick> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "host_telemetry.hardware",
            platform_id: super::platform_ports().identity.id,
            reason:
                "OS CPU/load/network hardware telemetry not implemented by active platform port"
                    .to_owned(),
        })
    }
}

/// Optional Domain Port 4: Process termination, QoS/priority control, and idle memory hints.
pub trait ProcessControlPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn terminate_pid(&self, _pid: u32) -> PortOutcome<bool> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "process_control.terminate",
            platform_id: super::platform_ports().identity.id,
            reason: "process termination not implemented by active platform port".to_owned(),
        })
    }
    fn trim_current_process_idle_memory(&self) -> PortOutcome<()> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "process_control.trim_idle_memory",
            platform_id: super::platform_ports().identity.id,
            reason: "process working-set trim hint not supported by active platform port"
                .to_owned(),
        })
    }
}

/// Optional Domain Port 5: TCP listener enumeration and system timezone bias probing.
pub trait NetworkProbeAndConfigPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    /// Read cumulative octets without enumerating endpoints or returning interface identifiers.
    fn query_network_traffic(&self) -> PortOutcome<crate::NetworkTrafficCounters> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "network.traffic",
            platform_id: super::platform_ports().identity.id,
            reason: "interface counters unavailable on this platform".to_owned(),
        })
    }

    fn query_tcp_listeners(&self) -> PortOutcome<Vec<crate::platform_dto::TcpListenerRow>> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "network.tcp_listeners",
            platform_id: super::platform_ports().identity.id,
            reason: "TCP listener table probe not implemented by active platform port".to_owned(),
        })
    }
    fn current_tz_utc_bias_minutes(&self) -> PortOutcome<i32> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "network.timezone_bias",
            platform_id: super::platform_ports().identity.id,
            reason: "OS timezone bias probe not implemented by active platform port".to_owned(),
        })
    }
}

/// Optional Domain Port 6: Scheduled task listing, binary hygiene verification, and elevation.
pub trait TaskAndElevationPort: Send + Sync {
    fn is_supported(&self) -> bool {
        false
    }
    fn verify_stripped_binary(&self, _path: &Path) -> PortOutcome<bool> {
        PortOutcome::Unsupported(CapabilityUnavailable {
            capability: "admin.verify_stripped_binary",
            platform_id: super::platform_ports().identity.id,
            reason: "executable format verification not implemented by active platform port"
                .to_owned(),
        })
    }
}
