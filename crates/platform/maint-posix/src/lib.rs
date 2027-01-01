//! Zero-unsafe POSIX / Unix platform adapter implementing [`maint_core::PlatformPorts`].
//!
//! Demonstrates clean pluggable OS adaptation without modifying any OS-agnostic crate:
//! - `IpcBusListenerPort`: non-blocking Unix Domain Socket (`0600`) listener on `#[cfg(unix)]`.
//! - `EntropyPort`: `/dev/urandom` CSPRNG reader on `#[cfg(unix)]`.
//! - `HostPathsPort`: XDG / `$HOME/.local/share/maint` & POSIX protected roots.
//! - `ProcessSpawnPort`: standard UTF-8 `std::process::Command`.
//!
//! Compiles cleanly on both Unix and non-Unix hosts so workspace-wide checks never break.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod cache;
#[cfg(unix)]
pub mod companion;
mod host_ports;
mod ipc_uds;
pub mod proc_probes;
mod rule_catalog;
#[cfg(target_os = "linux")]
mod staging;
mod telemetry_ports;

pub use host_ports::{
    PosixDaemonControlPort, PosixEntropyPort, PosixFsVolumePort, PosixHostPathsPort,
    PosixPlatformProfilePort, PosixPrivilegePort, PosixProcessSpawnPort,
    query_self_process_resources_posix,
};
pub use ipc_uds::PosixIpcBusListenerPort;
pub use rule_catalog::PosixRuleCatalogPort;
#[cfg(unix)]
pub use telemetry_ports::{LinuxNetworkSample, sample_linux_network};
pub use telemetry_ports::{
    PosixHostTelemetryPort, PosixNetworkProbeAndConfigPort, parse_posix_tz_offset_minutes,
};

use maint_core::{
    PalBackendKind, PlatformIdentity, PlatformPorts, default_std_platform_ports,
    register_platform_ports,
};

/// Open [`PlatformIdentity`] for POSIX / Unix hosts.
pub const POSIX_PLATFORM_IDENTITY: PlatformIdentity = PlatformIdentity {
    id: "posix-native",
    family: "posix",
    is_native: true,
    path_style: maint_core::PathStyle::POSIX,
    exe_suffix: "",
};

static POSIX_ENTROPY: PosixEntropyPort = PosixEntropyPort;
static POSIX_PRIVILEGE: PosixPrivilegePort = PosixPrivilegePort;
static POSIX_HOST_PATHS: PosixHostPathsPort = PosixHostPathsPort;
static POSIX_PROFILE: PosixPlatformProfilePort = PosixPlatformProfilePort;
static POSIX_RULE_CATALOG: PosixRuleCatalogPort = PosixRuleCatalogPort;
static POSIX_DAEMON_CONTROL: PosixDaemonControlPort = PosixDaemonControlPort;
static POSIX_PROCESS_SPAWN: PosixProcessSpawnPort = PosixProcessSpawnPort;
static POSIX_IPC_BUS: PosixIpcBusListenerPort = PosixIpcBusListenerPort;
static POSIX_FS_VOLUME: PosixFsVolumePort = PosixFsVolumePort;
static POSIX_HOST_TELEMETRY: PosixHostTelemetryPort = PosixHostTelemetryPort;
static POSIX_NETWORK_PROBE: PosixNetworkProbeAndConfigPort = PosixNetworkProbeAndConfigPort;

/// Resolve executable candidates in `PATH` on POSIX/non-Windows hosts without spawning `which`.
#[must_use]
pub fn find_path_executables(
    candidates: &[&str],
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut out = std::collections::BTreeMap::new();
    let Some(path_os) = std::env::var_os("PATH") else {
        return out;
    };
    let dirs: Vec<std::path::PathBuf> = std::env::split_paths(&path_os).collect();
    for &cand in candidates {
        let mut hits = Vec::new();
        for dir in &dirs {
            let p = dir.join(cand);
            if p.is_file() {
                hits.push(p.display().to_string());
            }
        }
        if !hits.is_empty() {
            out.insert(cand.to_owned(), hits);
        }
    }
    out
}

/// Construct the [`PlatformPorts`] bundle for POSIX / Unix hosts.
#[must_use]
pub const fn posix_platform_ports() -> PlatformPorts {
    let mut ports = default_std_platform_ports();
    ports.backend = PalBackendKind::Native("posix-native");
    ports.identity = POSIX_PLATFORM_IDENTITY;
    ports.privilege = &POSIX_PRIVILEGE;
    ports.entropy = &POSIX_ENTROPY;
    ports.ipc_bus = &POSIX_IPC_BUS;
    ports.daemon_control = &POSIX_DAEMON_CONTROL;
    ports.host_paths = &POSIX_HOST_PATHS;
    ports.profile = &POSIX_PROFILE;
    ports.rule_catalog = &POSIX_RULE_CATALOG;
    ports.process_spawn = &POSIX_PROCESS_SPAWN;
    ports.fs_volume = &POSIX_FS_VOLUME;
    ports.host_telemetry = &POSIX_HOST_TELEMETRY;
    ports.network_probe = &POSIX_NETWORK_PROBE;
    ports
}

/// Register POSIX platform ports into `maint_core` (idempotent).
pub fn init_posix_pal_ports() {
    register_platform_ports(posix_platform_ports());
}
