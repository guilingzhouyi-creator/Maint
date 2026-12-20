//! OS-level user proxy cascade, GeoIP outbound probe, and exit-timezone/WSL/locale orchestration.

mod geoip_wsl;
mod proxy_state;
mod tz_reconcile;

pub use geoip_wsl::{InactiveCascadeCtx, probe_exit_geoip, reconcile_inactive_cascade_state};
pub use proxy_state::{
    ProxyStateCtx, append_user_log, append_user_log_cfg, append_user_log_for_home,
    apply_user_proxy_state, apply_user_proxy_state_with_opts, dedup_ie_proxy_override,
    emit_user_transition_event, plan_curlrc_write, sync_wsl_timezone, teardown_stale_upstream_port,
};
pub use tz_reconcile::{
    ExitTzApplyCtx, RestoreEnvTzCtx, TzConflictReconcileCtx, apply_exit_timezone_and_toolchain,
    reconcile_toolchain_tz_conflicts, restore_cascade_env_and_tz,
};
