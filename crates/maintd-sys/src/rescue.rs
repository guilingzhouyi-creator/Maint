use maint_core::config::Policy;
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::now_iso_utc;
use maint_win32::doh::remove_wsl_portproxy_with;
use maint_win32::network_win::append_svc_log;
use maint_win32::os_env::write_maint_event;
use maint_win32::sys_info::query_power_transition;
use maint_win32::tz_lookup::{
    query_current_windows_tz, read_tz_sync_request, set_windows_tz, write_tz_sync_request,
};
use maint_win32::{
    evaluate_low_priority_standby_rescue, purge_low_priority_standby_list, query_os_memory_quick,
    query_system_memory_lists,
};
use std::path::Path;
use std::time::Instant;

pub(crate) fn maybe_handle_sys_tz_sync(main_dir: &Path, out_dir: &Path, svc_log: &Path) -> bool {
    let req_path = out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST);
    let Some(mut req) = read_tz_sync_request(&req_path) else {
        return false;
    };
    if req.applied_utc.is_some() || req.target_win_tz.trim().is_empty() {
        return false;
    }
    let cur = query_current_windows_tz();
    let ok = if cur.eq_ignore_ascii_case(&req.target_win_tz) {
        true
    } else {
        set_windows_tz(&req.target_win_tz)
    };
    req.applied_utc = Some(now_iso_utc());
    req.applied_ok = Some(ok);
    let _ = write_tz_sync_request(&req_path, &req);
    let msg = format!(
        "[SYS_TZ_SYNC] target={} iana={} reason={} prev={} ok={ok}",
        req.target_win_tz, req.target_iana, req.reason, cur
    );
    append_svc_log(svc_log, if ok { "INFO" } else { "WARN" }, &msg);
    let op_id = new_op_id("systz");
    let data = serde_json::json!({
        "winTz": req.target_win_tz,
        "iana": req.target_iana,
        "prevWinTz": cur,
        "reason": req.reason,
        "ok": ok,
    });
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir,
        component: "maintd-sys",
        event: "sys_tz_sync",
        message: &msg,
        level: if ok { LogLevel::Info } else { LogLevel::Warn },
        op_id: &op_id,
        data: Some(&data),
    });
    true
}

pub(crate) fn maybe_handle_standby_rescue(
    policy: &Policy,
    main_dir: &Path,
    svc_log: &Path,
    last_rescue_at: &mut Option<Instant>,
    last_rescue_utc: &mut Option<String>,
    rescue_count: &mut u32,
) -> bool {
    let age_min = last_rescue_at.map(|inst| inst.elapsed().as_secs_f64() / 60.0);
    let since_wake_sec = query_power_transition().since_wake_sec;
    let (Some(lists), Ok(mem)) = (query_system_memory_lists(), query_os_memory_quick()) else {
        append_svc_log(
            svc_log,
            "WARN",
            "[MEM_RESCUE_SKIP] reason=kernel_query_unavailable",
        );
        return false;
    };
    let dec = evaluate_low_priority_standby_rescue(
        &lists,
        mem.commit_pct,
        &policy.runtime_monitoring,
        age_min,
        since_wake_sec,
    );
    if !dec.should_purge {
        append_svc_log(
            svc_log,
            "INFO",
            &format!(
                "[MEM_RESCUE_SKIP] reason={:?} commit={}% lowPrio={}G highPrio={}G freeZero={}G",
                dec.skip_reason,
                mem.commit_pct,
                dec.low_prio_gb,
                dec.high_prio_gb,
                dec.free_zero_gb
            ),
        );
        return false;
    }
    match purge_low_priority_standby_list() {
        Ok(true) => {
            *last_rescue_at = Some(Instant::now());
            *rescue_count = rescue_count.saturating_add(1);
            let ts = now_iso_utc();
            *last_rescue_utc = Some(ts);
            let after_low_gb = query_system_memory_lists()
                .map_or(dec.low_prio_gb, |after| after.low_priority_standby_gb);
            let msg = format!(
                "commit={}% lowPrioBefore={}G lowPrioAfter={}G highPrio={}G freeZero={}G",
                mem.commit_pct, dec.low_prio_gb, after_low_gb, dec.high_prio_gb, dec.free_zero_gb
            );
            append_svc_log(svc_log, "INFO", &format!("[MEM_RESCUE] {msg}"));
            let op_id = new_op_id("rescue");
            let _ = write_maint_event(MaintEvent {
                out_dir: None,
                main_dir,
                component: "maintd-sys",
                event: "standby_low_prio_purge",
                message: &msg,
                level: LogLevel::Info,
                op_id: &op_id,
                data: None,
            });
            true
        }
        Ok(false) => {
            append_svc_log(svc_log, "WARN", "[MEM_RESCUE_SKIP] reason=privilege_denied");
            false
        }
        Err(e) => {
            append_svc_log(svc_log, "WARN", &format!("[MEM_RESCUE_ERR] {e}"));
            false
        }
    }
}

pub(crate) fn cleanup_wsl_portproxy_for_setup(
    network: &maint_core::config::NetworkConfig,
    sup: &maint_core::config::SupervisorPolicyCfg,
    svc_log: &Path,
) {
    let Some(wsl_port) = network
        .ports
        .bridges
        .wsl_port_proxy
        .as_ref()
        .map(|w| w.port)
        .filter(|&p| p > 0)
    else {
        return;
    };
    let (ok, changed) = remove_wsl_portproxy_with(wsl_port, sup);
    if changed {
        append_svc_log(
            svc_log,
            "INFO",
            &format!("[PORTPROXY_CLEANUP] listenPort={wsl_port} ok={ok}"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sys_tz_sync_and_portproxy_cleanup_skip_when_absent_or_already_applied() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let svc_log = tmp.path().join("service.log");
        assert!(!maybe_handle_sys_tz_sync(tmp.path(), tmp.path(), &svc_log));

        let req_p = tmp
            .path()
            .join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST);
        if let Some(parent) = req_p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(
            &req_p,
            r#"{"targetWinTz":"Tokyo Standard Time","targetIana":"Asia/Tokyo","reason":"test","appliedUtc":"2026-12-12T00:00:00Z"}"#,
        );
        assert!(!maybe_handle_sys_tz_sync(tmp.path(), tmp.path(), &svc_log));

        let mut net = maint_core::config::NetworkConfig::default();
        net.ports.bridges.wsl_port_proxy = None;
        cleanup_wsl_portproxy_for_setup(
            &net,
            &maint_core::config::SupervisorPolicyCfg::default(),
            &svc_log,
        );
        assert!(!svc_log.exists());
    }
}
