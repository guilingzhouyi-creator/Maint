use crate::gov_gate::{
    OP_SYS_PORTPROXY_CLEAN, OP_SYS_STANDBY_PURGE, OP_SYS_TZ_SYNC, authorize_sys_numeric_op,
};
use maint_core::config::Policy;
use maint_core::logging::{LogLevel, MaintEvent, new_op_id};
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

pub fn maybe_handle_sys_tz_sync(main_dir: &Path, out_dir: &Path, svc_log: &Path) -> bool {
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
    } else if authorize_sys_numeric_op(
        &Policy::default(),
        main_dir,
        Some(out_dir),
        0,
        OP_SYS_TZ_SYNC,
        "sys.tz_sync",
        &format!("sys://tz/{}", req.target_win_tz),
    ) {
        set_windows_tz(&req.target_win_tz)
    } else {
        false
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

pub fn maybe_handle_standby_rescue(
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
            "[STANDBY_PURGE_SKIP] reason=kernel_query_unavailable",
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
                "[STANDBY_PURGE_SKIP] reason={:?} commit={}% lowPrio={}G highPrio={}G freeZero={}G",
                dec.skip_reason,
                mem.commit_pct,
                dec.low_prio_gb,
                dec.high_prio_gb,
                dec.free_zero_gb
            ),
        );
        return false;
    }
    if !authorize_sys_numeric_op(
        policy,
        main_dir,
        None,
        0,
        OP_SYS_STANDBY_PURGE,
        "sys.standby_purge",
        "sys://memory/low_prio_standby",
    ) {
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
            append_svc_log(svc_log, "INFO", &format!("[STANDBY_PURGE] {msg}"));
            let op_id = new_op_id("standby");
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
            append_svc_log(
                svc_log,
                "WARN",
                "[STANDBY_PURGE_SKIP] reason=privilege_denied",
            );
            false
        }
        Err(e) => {
            append_svc_log(svc_log, "WARN", &format!("[STANDBY_PURGE_ERR] {e}"));
            false
        }
    }
}

pub fn cleanup_wsl_portproxy_for_setup(
    policy: &Policy,
    main_dir: &Path,
    policy_epoch: u64,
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
    if !authorize_sys_numeric_op(
        policy,
        main_dir,
        None,
        policy_epoch,
        OP_SYS_PORTPROXY_CLEAN,
        "sys.wsl_portproxy_cleanup",
        &format!("sys://network/portproxy/{wsl_port}"),
    ) {
        return;
    }
    let (ok, changed) = remove_wsl_portproxy_with(wsl_port, sup);
    if changed {
        append_svc_log(
            svc_log,
            "INFO",
            &format!("[PORTPROXY_CLEANUP] listenPort={wsl_port} ok={ok}"),
        );
    }
}
