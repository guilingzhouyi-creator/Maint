use super::state::DaemonRuntimeState;
use maint_core::logging::LogLevel;
use maint_core::{TzSwitchDecision, UtcTimestamp};
use maint_win32::network_win::{
    ExitTzApplyCtx, append_user_log_cfg, apply_exit_timezone_and_toolchain,
    emit_user_transition_event,
};
use maint_win32::tz_lookup::{query_current_windows_tz, resolve_iana_to_windows_tz};

pub(crate) fn handle_exit_geoip_observation(
    st: &mut DaemonRuntimeState,
    exit_info: maint_core::ExitInfo,
) {
    let now_epoch = u64::try_from(UtcTimestamp::now().timestamp()).unwrap_or(0);
    match st.tz_stabilizer.observe(now_epoch, &exit_info) {
        TzSwitchDecision::Commit(exit) => {
            st.pending_tz_stabilizing = false;
            st.last_stabilize_log = None;
            st.target_win_tz = resolve_iana_to_windows_tz(&exit.iana);
            st.last_exit_ip = exit.ip.clone();
            apply_exit_timezone_and_toolchain(ExitTzApplyCtx {
                exit: &exit,
                toolchain_tz_override: st.network.profile.toolchain_tz_override,
                dynamic_locale_from_exit: st.network.profile.dynamic_locale_from_exit,
                locale_up: &st.network.profile.locale_up,
                wsl_distro: st.wsl_distro.as_deref(),
                sys_tz_sync_event: &st.sys_tz_sync_event,
                archive_dir: &st.archive_dir,
                main_dir: &st.main_dir,
                out_dir: &st.out_dir,
                log_path: &st.tz_log,
                last_file_tz: &mut st.last_wsl_file_tz,
                last_live_tz: &mut st.last_wsl_live_tz,
                dry_run: st.dry_run,
            });
        }
        TzSwitchDecision::Stabilizing {
            target_iana,
            hits,
            required_hits,
            remaining_sec,
        } => {
            st.pending_tz_stabilizing = true;
            let sig = (target_iana.clone(), hits);
            if st.last_stabilize_log.as_ref() != Some(&sig) {
                st.last_stabilize_log = Some(sig);
                append_user_log_cfg(
                    &st.tz_log,
                    "INFO",
                    &format!(
                        "tz_stabilizing ip={} target={target_iana} hits={hits}/{required_hits} remaining_sec={remaining_sec}",
                        exit_info.ip
                    ),
                    st.observability.resolved_daemon_log_rotate_bytes(),
                    st.observability.resolved_daemon_log_keep_files(),
                );
            }
        }
        TzSwitchDecision::CircuitOpen {
            target_iana,
            cooldown_remaining_sec,
        } => {
            st.pending_tz_stabilizing = false;
            st.last_stabilize_log = None;
            let msg = format!(
                "[TZ_FLAP_CIRCUIT_OPEN] suppressed target={target_iana} cooldown_remaining_sec={cooldown_remaining_sec}"
            );
            append_user_log_cfg(
                &st.tz_log,
                "WARN",
                &msg,
                st.observability.resolved_daemon_log_rotate_bytes(),
                st.observability.resolved_daemon_log_keep_files(),
            );
            if !st.dry_run {
                emit_user_transition_event(
                    &st.main_dir,
                    &st.out_dir,
                    "tz_flap_circuit_open",
                    LogLevel::Warn,
                    &msg,
                    Some(serde_json::json!({
                        "target": target_iana,
                        "cooldownSec": cooldown_remaining_sec,
                    })),
                );
            }
        }
        TzSwitchDecision::SameAsActive => {
            st.pending_tz_stabilizing = false;
            if st.last_exit_ip != exit_info.ip {
                append_user_log_cfg(
                    &st.tz_log,
                    "INFO",
                    &format!(
                        "node_alive ip={} iana={} tz={}",
                        exit_info.ip,
                        exit_info.iana,
                        query_current_windows_tz()
                    ),
                    st.observability.resolved_daemon_log_rotate_bytes(),
                    st.observability.resolved_daemon_log_keep_files(),
                );
                st.last_exit_ip = exit_info.ip;
            }
        }
    }
}
