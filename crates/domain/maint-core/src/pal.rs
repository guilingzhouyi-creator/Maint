pub mod cache;
#[path = "pal/core_ports.rs"]
mod core_ports;
#[path = "pal/domain_ports.rs"]
mod domain_ports;
#[path = "pal/event_stream.rs"]
pub mod event_stream;
#[path = "pal/std_impls.rs"]
mod std_impls;

use crate::error::{MaintError, Result};

pub use core_ports::{
    CapabilityUnavailable, ClockPort, DaemonControlPort, DirEntryMeta, EntropyPort, FileSystemPort,
    HostPathsPort, HttpClientPort, HttpPortResponse, IpcBusListener, IpcBusListenerPort,
    KernelDirStats, KernelEntryInfo, KernelFileStat, KernelPathProbePort, LockPort,
    PlatformIdentity, PortOutcome, PrivilegePort,
};
pub use domain_ports::{
    FsOptimizationPort, FsVolumePort, HostTelemetryPort, NetworkProbeAndConfigPort,
    PlatformProfilePort, PlatformRuleCatalogPort, ProcessControlPort, ProcessSpawnPort,
    TaskAndElevationPort,
};
pub use event_stream::{
    HostEventKind, HostEventRecord, HostEventStreamPort, NoopHostEventStreamPort,
};
pub use std_impls::{
    NoopLockPort, StdDaemonControlPort, StdEntropyPort, StdFileSystemPort, StdFsOptimizationPort,
    StdFsVolumePort, StdHostPathsPort, StdHostTelemetryPort, StdHttpClientPort,
    StdIpcBusListenerPort, StdKernelPathProbePort, StdNetworkProbeAndConfigPort,
    StdPlatformProfilePort, StdPlatformRuleCatalogPort, StdPrivilegePort, StdProcessControlPort,
    StdProcessSpawnPort, StdTaskAndElevationPort, SystemClockPort,
};

#[inline]
pub(crate) fn fallback_command_hidden(program: &std::ffi::OsStr) -> std::process::Command {
    std::process::Command::new(program)
}

/// Run `action` under the active platform's named lock (`LockPort::with_lock`), returning its typed value.
pub fn with_named_lock<T>(
    name: &str,
    timeout_ms: u32,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let mut act = Some(action);
    let mut slot: Option<T> = None;
    platform_ports().lock.with_lock(name, timeout_ms, &mut || {
        if let Some(f) = act.take() {
            slot = Some(f()?);
        }
        Ok(())
    })?;
    slot.ok_or_else(|| MaintError::InvalidConfig("lock action did not execute".to_owned()))
}

/// Validate an open IPC endpoint string (Windows `\\.\pipe\Maint*`, POSIX `*.sock`, or open URI
/// schemes `pipe://`, `unix://`, `ipc://`, `chan://`, `ring://`), rejecting traversal & control chars.
pub fn validate_open_ipc_endpoint(endpoint: &str) -> Result<()> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.chars().any(char::is_control) {
        return Err(MaintError::InvalidConfig(format!(
            "IPC endpoint contains empty/traversal/control characters: `{endpoint}`"
        )));
    }
    let low = trimmed.to_ascii_lowercase();
    let valid_win_pipe = low.starts_with(r"\\.\pipe\maint");
    let valid_uri = low.starts_with("pipe://")
        || low.starts_with("unix://")
        || low.starts_with("ipc://")
        || low.starts_with("chan://")
        || low.starts_with("ring://");
    let valid_sock = low.ends_with(".sock") && (trimmed.starts_with('/') || trimmed.contains('/'));
    if valid_win_pipe || valid_uri || valid_sock {
        return Ok(());
    }
    Err(MaintError::InvalidConfig(format!(
        "telemetry_digest.push.pipe_name must be `\\\\.\\pipe\\Maint*`, `*.sock`, or an open IPC URI (`pipe://`, `unix://`, `ipc://`, `chan://`, `ring://`; got `{trimmed}`)"
    )))
}

/// Identifies which concrete platform backend is currently bound in [`PlatformPorts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PalBackendKind {
    StdFallback,
    Win32Native,
    Native(&'static str),
    TestDouble,
}

/// Unified zero-allocation bundle of platform-injected infrastructure ports
/// (4 required core ports for minimal custom Rust-OS bring-up + 8 optional domain ports).
#[derive(Clone, Copy)]
pub struct PlatformPorts {
    pub backend: PalBackendKind,
    pub identity: PlatformIdentity,
    pub clock: &'static dyn ClockPort,
    pub fs: &'static dyn FileSystemPort,
    pub kernel: &'static dyn KernelPathProbePort,
    pub lock: &'static dyn LockPort,
    pub http_client: &'static dyn HttpClientPort,
    pub privilege: &'static dyn PrivilegePort,
    pub entropy: &'static dyn EntropyPort,
    pub ipc_bus: &'static dyn IpcBusListenerPort,
    pub daemon_control: &'static dyn DaemonControlPort,
    pub host_paths: &'static dyn HostPathsPort,
    pub profile: &'static dyn PlatformProfilePort,
    pub rule_catalog: &'static dyn PlatformRuleCatalogPort,
    pub process_spawn: &'static dyn ProcessSpawnPort,
    pub fs_volume: &'static dyn FsVolumePort,
    pub fs_optimization: &'static dyn FsOptimizationPort,
    pub host_telemetry: &'static dyn HostTelemetryPort,
    pub process_control: &'static dyn ProcessControlPort,
    pub network_probe: &'static dyn NetworkProbeAndConfigPort,
    pub task_elevation: &'static dyn TaskAndElevationPort,
    pub submission_ring: &'static dyn crate::submission_ring::TypedSubmissionRingPort,
}

impl PlatformPorts {
    /// Self-describing capability summary published in MCP `server/discover` and `capabilities`.
    #[must_use]
    pub fn capability_summary(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.identity.id,
            "family": self.identity.family,
            "isNative": self.identity.is_native,
            "pathSeparator": self.identity.path_style.sep.to_string(),
            "caseSensitivePaths": self.identity.path_style.case_sensitive,
            "schemeAwarePaths": self.identity.path_style.scheme_aware,
            "exeSuffix": self.identity.exe_suffix,
            "ipcSchemes": self.ipc_bus.supported_schemes(),
            "domains": {
                "fsVolume": self.fs_volume.is_supported(),
                "fsOptimization": self.fs_optimization.is_supported(),
                "hostTelemetry": self.host_telemetry.is_supported(),
                "processControl": self.process_control.is_supported(),
                "networkProbe": self.network_probe.is_supported(),
                "taskAndElevation": self.task_elevation.is_supported(),
                "ruleCatalog": self.rule_catalog.is_supported(),
                "typedSubmissionRing": self.submission_ring.is_supported(),
            }
        })
    }
}

static KERNEL_PROBE_PORT: std::sync::OnceLock<&'static dyn KernelPathProbePort> =
    std::sync::OnceLock::new();
static PLATFORM_PORTS: std::sync::OnceLock<PlatformPorts> = std::sync::OnceLock::new();
static STD_KERNEL_PROBE_PORT: StdKernelPathProbePort = StdKernelPathProbePort;
static STD_CLOCK_PORT: SystemClockPort = SystemClockPort;
static STD_FS_PORT: StdFileSystemPort = StdFileSystemPort;
static STD_LOCK_PORT: NoopLockPort = NoopLockPort;
static STD_HTTP_CLIENT_PORT: StdHttpClientPort = StdHttpClientPort;
static STD_PRIVILEGE_PORT: StdPrivilegePort = StdPrivilegePort;
static STD_ENTROPY_PORT: StdEntropyPort = StdEntropyPort;
static STD_IPC_BUS_PORT: StdIpcBusListenerPort = StdIpcBusListenerPort;
static STD_DAEMON_CONTROL_PORT: StdDaemonControlPort = StdDaemonControlPort;
static STD_HOST_PATHS_PORT: StdHostPathsPort = StdHostPathsPort;
static STD_PROFILE_PORT: StdPlatformProfilePort = StdPlatformProfilePort;
static STD_RULE_CATALOG_PORT: StdPlatformRuleCatalogPort = StdPlatformRuleCatalogPort;
static STD_PROCESS_SPAWN_PORT: StdProcessSpawnPort = StdProcessSpawnPort;
static STD_FS_VOLUME_PORT: StdFsVolumePort = StdFsVolumePort;
static STD_FS_OPT_PORT: StdFsOptimizationPort = StdFsOptimizationPort;
static STD_HOST_TELEMETRY_PORT: StdHostTelemetryPort = StdHostTelemetryPort;
static STD_PROCESS_CONTROL_PORT: StdProcessControlPort = StdProcessControlPort;
static STD_NETWORK_PROBE_PORT: StdNetworkProbeAndConfigPort = StdNetworkProbeAndConfigPort;
static STD_TASK_ELEVATION_PORT: StdTaskAndElevationPort = StdTaskAndElevationPort;
static STD_SUBMISSION_RING_PORT: crate::submission_ring::StdTypedSubmissionRingPort =
    crate::submission_ring::StdTypedSubmissionRingPort;
static STD_PLATFORM_PORTS: PlatformPorts = PlatformPorts {
    backend: PalBackendKind::StdFallback,
    identity: PlatformIdentity::STD_FALLBACK,
    clock: &STD_CLOCK_PORT,
    fs: &STD_FS_PORT,
    kernel: &STD_KERNEL_PROBE_PORT,
    lock: &STD_LOCK_PORT,
    http_client: &STD_HTTP_CLIENT_PORT,
    privilege: &STD_PRIVILEGE_PORT,
    entropy: &STD_ENTROPY_PORT,
    ipc_bus: &STD_IPC_BUS_PORT,
    daemon_control: &STD_DAEMON_CONTROL_PORT,
    host_paths: &STD_HOST_PATHS_PORT,
    profile: &STD_PROFILE_PORT,
    rule_catalog: &STD_RULE_CATALOG_PORT,
    process_spawn: &STD_PROCESS_SPAWN_PORT,
    fs_volume: &STD_FS_VOLUME_PORT,
    fs_optimization: &STD_FS_OPT_PORT,
    host_telemetry: &STD_HOST_TELEMETRY_PORT,
    process_control: &STD_PROCESS_CONTROL_PORT,
    network_probe: &STD_NETWORK_PROBE_PORT,
    task_elevation: &STD_TASK_ELEVATION_PORT,
    submission_ring: &STD_SUBMISSION_RING_PORT,
};

#[must_use]
pub const fn default_std_platform_ports() -> PlatformPorts {
    STD_PLATFORM_PORTS
}

pub fn register_kernel_probe_port(port: &'static dyn KernelPathProbePort) {
    let _ = KERNEL_PROBE_PORT.set(port);
}

pub fn register_platform_ports(ports: PlatformPorts) {
    let _ = KERNEL_PROBE_PORT.set(ports.kernel);
    let _ = PLATFORM_PORTS.set(ports);
}

#[must_use]
pub fn platform_ports() -> &'static PlatformPorts {
    PLATFORM_PORTS.get().unwrap_or(&STD_PLATFORM_PORTS)
}

#[must_use]
pub fn is_native_pal_initialized() -> bool {
    PLATFORM_PORTS
        .get()
        .is_some_and(|p| p.identity.is_native || !matches!(p.backend, PalBackendKind::StdFallback))
        || KERNEL_PROBE_PORT.get().is_some()
}

#[must_use]
pub fn kernel_probe_port() -> &'static dyn KernelPathProbePort {
    if let Some(p) = PLATFORM_PORTS.get() {
        return p.kernel;
    }
    KERNEL_PROBE_PORT
        .get()
        .copied()
        .unwrap_or(&STD_KERNEL_PROBE_PORT)
}

#[must_use]
pub fn http_client_port() -> &'static dyn HttpClientPort {
    platform_ports().http_client
}

#[must_use]
pub fn privilege_port() -> &'static dyn PrivilegePort {
    platform_ports().privilege
}
