use super::super::runner::AuditScope;
use super::AuditEvalInput;
use maint_core::config::{LoggingPolicy, expand_env_vars, or_pos_u32};
use maint_core::math::round_n;
use maint_core::{TimeDelta, UtcTimestamp};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

pub(super) fn evaluate_agent_and_runtime_constraints(
    input: &AuditEvalInput<'_>,
    emit: &mut impl FnMut(&str, bool, Option<&str>, String),
) {
    let ag_disk_lim = input
        .policy
        .agent_storage_governance
        .resolved_healthy_all_agents_disk_gb();
    let ag_uncomp_lim = input
        .policy
        .agent_storage_governance
        .resolved_healthy_uncompressed_cold_mb();
    let ag_recl_lim = input
        .policy
        .agent_storage_governance
        .resolved_healthy_reclaimable_safe_mb();
    let ag_ok = input.agent_phys_gb.unwrap_or(0.0) <= ag_disk_lim
        && input.uncomp_cold_mb <= ag_uncomp_lim
        && input.safe_recl_mb <= ag_recl_lim;
    let agents_unscanned = input.agent_phys_gb.is_none_or(|g| g == 0.0)
        && input
            .sess_v
            .as_ref()
            .and_then(|v| v.get("agents").and_then(Value::as_array))
            .is_some_and(Vec::is_empty);
    let phy_disp = if agents_unscanned {
        "n/a (unscanned)".to_owned()
    } else {
        input
            .agent_phys_gb
            .map(|g| format!("{g:.2} GiB"))
            .unwrap_or_else(|| "n/a".to_owned())
    };
    emit(
        "agents.storage_bounded",
        ag_ok,
        None,
        format!(
            "phy={phy_disp}, safeReclaim={} MiB, uncompCold={} MiB",
            input.safe_recl_mb, input.uncomp_cold_mb
        ),
    );

    let dist_tot = input
        .sess_v
        .as_ref()
        .and_then(|v| v.pointer("/totals/distilledTotal").and_then(Value::as_u64))
        .unwrap_or(0);
    let sess_tot = input
        .sess_v
        .as_ref()
        .and_then(|v| v.pointer("/totals/sessionsTotal").and_then(Value::as_u64))
        .unwrap_or(0);
    let hs_roots = input
        .sess_v
        .as_ref()
        .and_then(|v| v.pointer("/totals/highSignalRoots").and_then(Value::as_u64))
        .unwrap_or(0);
    let dm_act = input
        .sess_v
        .as_ref()
        .and_then(|v| {
            v.pointer("/memoryBridge/activeTotal")
                .and_then(Value::as_u64)
        })
        .unwrap_or(0);
    let dm_dbs = input
        .sess_v
        .as_ref()
        .and_then(|v| {
            v.pointer("/memoryBridge/projectDbs")
                .and_then(Value::as_array)
        })
        .map_or(0, Vec::len);
    emit(
        "agents.distillation_ready",
        sess_tot == 0 || dist_tot > 0,
        None,
        format!(
            "distilled={dist_tot}/{sess_tot}, highSigRoots={hs_roots}, memoryBridgeActive={dm_act}(dbs={dm_dbs})"
        ),
    );

    let inf_pid_file = if input.policy.inference_governance.pid_file.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(expand_env_vars(
            &input.policy.inference_governance.pid_file,
        )))
    };
    let zombie_pid = inf_pid_file
        .as_ref()
        .filter(|pf| pf.is_file())
        .and_then(|pf| fs::read_to_string(pf).ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .is_some_and(|pid| !input.procs.contains_pid(pid) && input.inf_health.is_none());
    let unload_ttl = input
        .policy
        .inference_governance
        .resolved_max_idle_unload_sec();
    let inf_stalled = input.inf_health.as_ref().is_some_and(|hv| {
        let (active, loaded, idle_s, _) = crate::json_extract::parse_inference_health_metrics(hv);
        loaded > 0 && active == 0 && idle_s > unload_ttl
    });
    emit(
        "inference.runtime_idle_clean",
        !zombie_pid && !inf_stalled,
        None,
        format!(
            "endpointAlive={}, zombiePid={zombie_pid}, stalledUnload={inf_stalled}, cacheDb={} MiB, mcp={}, llm={}",
            input.inf_health.is_some(),
            input.cache_db_mb,
            input.mcp_cnt,
            input.llm_cnt
        ),
    );

    #[derive(serde::Deserialize, Default)]
    #[serde(default)]
    struct GovWslState {
        #[serde(rename = "wslIdleStreak")]
        wsl_idle_streak: u64,
    }
    let wsl_streak = fs::read_to_string(
        input
            .log_dir
            .join(maint_core::config::catalog::FILE_RUNTIME_GOVERNOR_STATE_JSON),
    )
    .ok()
    .and_then(|s| {
        maint_core::from_json_bytes::<GovWslState>(maint_core::strip_utf8_bom(&s).as_bytes()).ok()
    })
    .map_or(0, |st| st.wsl_idle_streak);
    let idle_probes = or_pos_u32(input.policy.wsl_governor.min_consecutive_idle_probes, 3);
    let max_idle_streak = u64::from(idle_probes) * 2;
    let wsl_ok = !input.vmmem_running || wsl_streak < max_idle_streak;
    emit(
        "wsl.idle_shutdown_active",
        wsl_ok,
        None,
        format!(
            "vmmemRunning={}({} MiB), idleStreak={wsl_streak}/{max_idle_streak}",
            input.vmmem_running,
            round_n(input.vmmem_priv_mb, 0)
        ),
    );
}

pub(super) fn evaluate_security_constraints(
    sv_val: &Value,
    emit: &mut impl FnMut(&str, bool, Option<&str>, String),
) {
    let unreg_cnt = sv_val
        .get("unregisteredHighestTasks")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let rtp_disp = sv_val
        .get("defenderRtpEnabled")
        .and_then(Value::as_bool)
        .map_or_else(|| "unknown".to_owned(), |b| b.to_string());
    emit(
        "elevation.tasks_registered",
        unreg_cnt == 0,
        None,
        format!("unregisteredHighest={unreg_cnt}, defenderRtp={rtp_disp}"),
    );
    let bad_scripts = sv_val
        .get("adminScriptsBad")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let tmp_left = sv_val
        .get("tempUacLeftovers")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    emit(
        "elevation.scripts_guarded",
        bad_scripts == 0 && tmp_left == 0,
        None,
        format!("adminScriptsBad={bad_scripts}, tempUacLeftovers={tmp_left}"),
    );
}

pub(super) fn evaluate_logging_and_context_constraints(
    input: &AuditEvalInput<'_>,
    emit: &mut impl FnMut(&str, bool, Option<&str>, String),
) {
    let inc_cnt = input.log_an.recent_incidents.len();
    if input.scope == AuditScope::Full {
        use maint_core::config::catalog::{
            FILE_AUDIT_LATEST_PREFIX, FILE_AUDIT_LOG, FILE_AUTOGC_LATEST_PREFIX,
            FILE_BOOT_OPT_BACKUP_PREFIX, FILE_DEVDRIVE_SETUP_LOG, FILE_MAINTENANCE_LOG,
        };
        let warn_days =
            LoggingPolicy::load_or_default(input.main_dir).resolved_uncompressed_log_warn_days();
        let cut_warn = input.now_utc - TimeDelta::days(warn_days);
        let stale_unc: usize = [input.log_dir, input.rep_dir]
            .into_iter()
            .flat_map(|d| fs::read_dir(d).into_iter().flatten().flatten())
            .filter(|e| {
                let p = e.path();
                p.is_file()
                    && p.extension().is_some_and(|x| x == "log" || x == "md")
                    && !p.file_name().is_some_and(|n| {
                        let s = n.to_string_lossy();
                        s.starts_with(FILE_AUDIT_LATEST_PREFIX)
                            || s.starts_with(FILE_AUTOGC_LATEST_PREFIX)
                            || s.ends_with("-latest.md")
                            || s == FILE_DEVDRIVE_SETUP_LOG
                            || s == FILE_MAINTENANCE_LOG
                            || s == FILE_AUDIT_LOG
                            || s.starts_with(FILE_BOOT_OPT_BACKUP_PREFIX)
                    })
                    && e.metadata()
                        .and_then(|m| m.modified())
                        .is_ok_and(|t| UtcTimestamp::from(t) < cut_warn)
            })
            .count();
        emit(
            "logging.retention_and_compression",
            stale_unc == 0,
            None,
            format!("uncompressedGt{warn_days}d={stale_unc}, incidentBundles={inc_cnt}"),
        );
    }
    if let Some(cv) = input.ctx_val {
        let rules_ok = cv.get("rulesOk").and_then(Value::as_bool).unwrap_or(false);
        emit(
            "context.rules_bounded",
            rules_ok,
            None,
            format!(
                "verdict={}, rulesOk={rules_ok}",
                cv.get("verdict").and_then(Value::as_str).unwrap_or("?")
            ),
        );
        let cache_ok = cv
            .get("contextCacheOk")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        emit(
            "context.cache_hit_trend",
            cache_ok,
            None,
            format!(
                "cacheHitPct30d={}%, coldSkills={}",
                cv.get("cacheHitPct30d")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0),
                cv.get("coldSkills")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len)
            ),
        );
    }
}
