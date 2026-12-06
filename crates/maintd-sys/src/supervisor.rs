//! Thin re-export of shared High-IL bridge supervision primitives from `maint-win32`.

#[cfg(feature = "testing")]
pub(crate) use maint_win32::network_win::resolve_bridge_exe;
pub(crate) use maint_win32::network_win::{
    append_svc_log, detect_huorong_active, ensure_packet_driver_running, forward_engine_errors,
    optimize_tcp_stack_once, resolve_bridge_profile, spawn_doh_guard_thread, spawn_proxybridge,
    stop_all_bridges, verify_bridge_integrity,
};
