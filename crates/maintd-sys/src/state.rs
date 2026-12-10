use maint_win32::daemon_rt::write_daemon_state_json;
use maint_win32::sync::{DirChangeWatcher, NamedEvent};
use maint_win32::usn_journal::UsnTelemetryBatch;
use serde::Serialize;
use std::path::Path;

pub(crate) struct SysStateSnap<'a> {
    pub uptime_sec: u64,
    pub status: &'a str,
    pub bridge_enabled: bool,
    pub bridge_port: u16,
    pub upstream_port: u16,
    pub port_ready: Option<bool>,
    pub rapid_fails: u32,
    pub fault_notified: bool,
    pub boot_time_utc: &'a str,
    pub clean_shutdown: bool,
    pub last_clean_shutdown_utc: Option<&'a str>,
    pub last_wake_utc: Option<&'a str>,
    pub last_mem_rescue_utc: Option<&'a str>,
    pub mem_rescue_count: u32,
    pub config_generation: u64,
    pub ports_generation: u64,
    pub aux_generation: u64,
    pub hot_reload_lkg: bool,
    pub last_reload_error: Option<&'a str>,
    pub circuit_state: maint_core::CircuitStateKind,
    pub observed_profile_sha256: Option<&'a str>,
    pub telemetry: &'a UsnTelemetryBatch,
}

#[derive(Serialize)]
struct SysStateRecord<'a> {
    schema: u8,
    daemon: &'static str,
    version: &'static str,
    il: &'static str,
    pid: u32,
    ts: String,
    #[serde(rename = "uptimeSec")]
    uptime_sec: u64,
    status: &'a str,
    #[serde(rename = "bridgeEnabled")]
    bridge_enabled: bool,
    #[serde(rename = "bridgePort")]
    bridge_port: u16,
    #[serde(rename = "upstreamPort")]
    upstream_port: u16,
    #[serde(rename = "portReady")]
    port_ready: Option<bool>,
    #[serde(rename = "rapidFails")]
    rapid_fails: u32,
    #[serde(rename = "faultNotified")]
    fault_notified: bool,
    #[serde(rename = "bootTimeUtc")]
    boot_time_utc: &'a str,
    #[serde(rename = "cleanShutdown")]
    clean_shutdown: bool,
    #[serde(rename = "lastCleanShutdownUtc")]
    last_clean_shutdown_utc: Option<&'a str>,
    #[serde(rename = "lastWakeUtc")]
    last_wake_utc: Option<&'a str>,
    #[serde(rename = "lastMemRescueUtc")]
    last_mem_rescue_utc: Option<&'a str>,
    #[serde(rename = "memRescueCount")]
    mem_rescue_count: u32,
    #[serde(rename = "configGeneration")]
    config_generation: u64,
    #[serde(rename = "portsGeneration")]
    ports_generation: u64,
    #[serde(rename = "auxGeneration")]
    aux_generation: u64,
    #[serde(rename = "hotReloadLkg")]
    hot_reload_lkg: bool,
    #[serde(rename = "lastReloadError", skip_serializing_if = "Option::is_none")]
    last_reload_error: Option<&'a str>,
    #[serde(rename = "circuitState")]
    circuit_state: maint_core::CircuitStateKind,
    #[serde(
        rename = "observedProfileSha256",
        skip_serializing_if = "Option::is_none"
    )]
    observed_profile_sha256: Option<&'a str>,
    #[serde(rename = "systemUsnJournalId")]
    system_usn_journal_id: Option<u64>,
    #[serde(rename = "systemUsnNext")]
    system_usn_next: Option<i64>,
    #[serde(rename = "systemUsnLowestValid")]
    system_usn_lowest_valid: Option<i64>,
    #[serde(rename = "systemUsnDirtyPrefixes")]
    system_usn_dirty_prefixes: &'a [String],
    #[serde(rename = "kernelRingDrained")]
    kernel_ring_drained: usize,
    #[serde(rename = "lastKernelEventKind")]
    last_kernel_event_kind: Option<&'static str>,
    #[serde(rename = "lastKernelEventQpc")]
    last_kernel_event_qpc: u64,
}

pub(crate) fn write_sys_state_snapshot(path: &Path, snap: &SysStateSnap<'_>) {
    let rec = SysStateRecord {
        schema: 2,
        daemon: "maintd-sys",
        version: env!("CARGO_PKG_VERSION"),
        il: "High",
        pid: std::process::id(),
        ts: maint_core::now_iso_utc(),
        uptime_sec: snap.uptime_sec,
        status: snap.status,
        bridge_enabled: snap.bridge_enabled,
        bridge_port: snap.bridge_port,
        upstream_port: snap.upstream_port,
        port_ready: snap.port_ready,
        rapid_fails: snap.rapid_fails,
        fault_notified: snap.fault_notified,
        boot_time_utc: snap.boot_time_utc,
        clean_shutdown: snap.clean_shutdown,
        last_clean_shutdown_utc: snap.last_clean_shutdown_utc,
        last_wake_utc: snap.last_wake_utc,
        last_mem_rescue_utc: snap.last_mem_rescue_utc,
        mem_rescue_count: snap.mem_rescue_count,
        config_generation: snap.config_generation,
        ports_generation: snap.ports_generation,
        aux_generation: snap.aux_generation,
        hot_reload_lkg: snap.hot_reload_lkg,
        last_reload_error: snap.last_reload_error,
        circuit_state: snap.circuit_state,
        observed_profile_sha256: snap.observed_profile_sha256,
        system_usn_journal_id: snap.telemetry.usn_journal.map(|u| u.journal_id),
        system_usn_next: snap.telemetry.usn_journal.map(|u| u.next_usn),
        system_usn_lowest_valid: snap.telemetry.usn_journal.map(|u| u.lowest_valid_usn),
        system_usn_dirty_prefixes: &snap.telemetry.dirty_prefixes,
        kernel_ring_drained: snap.telemetry.ring_drained,
        last_kernel_event_kind: snap.telemetry.last_event_kind,
        last_kernel_event_qpc: snap.telemetry.last_event_qpc,
    };
    write_daemon_state_json(path, &rec);
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SysWaitOutcome {
    pub stop: bool,
    pub reload: bool,
    pub mem_rescue: bool,
    pub tz_sync: bool,
    pub usn_dirty: bool,
}

pub(crate) struct SysEventHandles<'a> {
    pub stop_ev: &'a NamedEvent,
    pub wake_ev: &'a NamedEvent,
    pub reload_ev: &'a NamedEvent,
    pub mem_rescue_ev: &'a NamedEvent,
    pub tz_sync_ev: &'a NamedEvent,
}

#[cfg(test)]
pub(crate) fn wait_sys_events(
    stop_ev: &NamedEvent,
    wake_ev: &NamedEvent,
    reload_ev: &NamedEvent,
    mem_rescue_ev: &NamedEvent,
    tz_sync_ev: &NamedEvent,
    timeout_ms: u32,
) -> SysWaitOutcome {
    let mut no_dir = None;
    wait_sys_events_with_watchers(
        SysEventHandles {
            stop_ev,
            wake_ev,
            reload_ev,
            mem_rescue_ev,
            tz_sync_ev,
        },
        &mut no_dir,
        &[],
        timeout_ms,
    )
}

pub(crate) fn wait_sys_events_with_watchers(
    events: SysEventHandles<'_>,
    dir_watch: &mut Option<DirChangeWatcher>,
    extra_usn_handles: &[isize],
    timeout_ms: u32,
) -> SysWaitOutcome {
    let mut extra = Vec::with_capacity(1 + extra_usn_handles.len());
    let dir_idx = dir_watch.as_ref().map(|w| {
        extra.push(w.raw_handle());
        5usize
    });
    let usn_start_idx = 5 + extra.len();
    extra.extend_from_slice(extra_usn_handles);

    match NamedEvent::wait_any_with_extra(
        &[
            events.stop_ev,
            events.wake_ev,
            events.reload_ev,
            events.mem_rescue_ev,
            events.tz_sync_ev,
        ],
        &extra,
        timeout_ms,
    ) {
        Some(0) => SysWaitOutcome {
            stop: true,
            ..Default::default()
        },
        Some(2) => SysWaitOutcome {
            reload: true,
            ..Default::default()
        },
        Some(3) => SysWaitOutcome {
            mem_rescue: true,
            ..Default::default()
        },
        Some(4) => SysWaitOutcome {
            tz_sync: true,
            ..Default::default()
        },
        Some(idx) if dir_idx == Some(idx) => {
            if let Some(w) = dir_watch.as_mut() {
                if !w.rearm() {
                    *dir_watch = None;
                }
            }
            SysWaitOutcome {
                reload: true,
                ..Default::default()
            }
        }
        Some(idx) if idx >= usn_start_idx => SysWaitOutcome {
            usn_dirty: true,
            ..Default::default()
        },
        _ => SysWaitOutcome::default(),
    }
}

pub(crate) fn generic_upstream_fallbacks_cached() -> &'static [&'static str] {
    static CACHE: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            maint_core::config::catalog::KNOWN_PROXY_STACK_SPECS
                .iter()
                .filter(|s| !s.is_bridge)
                .flat_map(|s| s.process_names.iter().copied())
                .collect()
        })
        .as_slice()
}
