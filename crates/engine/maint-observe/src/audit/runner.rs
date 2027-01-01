use super::evaluator::classify_constraints;
use super::hw_probe::{
    build_memory_telemetry_value, collect_hardware_telemetry, summarize_process_telemetry,
};
use super::net_sec::{
    build_network_section, build_quick_network_section, build_security_section,
    discover_host_vhdx_and_largest_wsl, run_wsl_audit_script,
};
use super::probe_metrics::{
    AuditHistoryInput, ResolveFindingsInput, build_triage_value, compute_audit_history_payloads,
    compute_drive_space, extract_drive_prefix, load_or_refresh_sessions,
    measure_agent_sqlite_db_mb, measure_inference_cache_mb, resolve_findings_summary,
};
use super::runner_types::{check_audit_cancelled, emit_audit_summary_frame, resolve_audit_policy};
#[cfg(feature = "sqlite-sessions")]
use crate::context_telemetry::invoke_context_audit;
use crate::json_extract::{probe_inference_health, resolve_inference_base_url, val_f64};
use crate::logs::{LogFilterOpts, get_maint_log_analytics};
#[cfg(feature = "memory-file-cache-report")]
use crate::memory_file_cache::build_maint_memory_file_cache_report;
use crate::storage_reclaim::build_maint_storage_reclaim_report;
use maint_core::UtcTimestamp;
use maint_core::error::{MaintError, Result};
use maint_core::logging::new_op_id;
use maint_core::math::round_n;
use maint_core::{StreamFrameKind, StreamSink, emit_typed_frame};
use maint_win32::filesystem_ntfs::query_fixed_volumes;
use serde_json::Value;
use std::path::PathBuf;
use std::time::Instant;

pub use super::runner_types::{AuditConstraintRow, AuditOpts, AuditRunResult, AuditScope};

/// Run host telemetry audit across `Quick|Full|Security|Network|Context` in pure read-only mode.
pub fn run_audit(opts: &AuditOpts<'_>) -> Result<AuditRunResult> {
    run_audit_with_sink(opts, None)
}

/// Execute read-only host audit while streaming incremental `maint.stream.v1` frames into `sink`.
pub fn run_audit_with_sink(
    opts: &AuditOpts<'_>,
    mut sink: Option<&mut dyn StreamSink>,
) -> Result<AuditRunResult> {
    let sw = Instant::now();
    let base_policy = maint_core::pool::global_policy_pool()
        .snapshot_for(opts.main_dir)?
        .policy;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| base_policy.resolved_output_dir());
    let policy = resolve_audit_policy(opts, &out_dir)?;
    let outp = maint_core::OutPaths::new(&out_dir);
    let (log_dir, rep_dir) = (outp.logs_dir(), outp.reports_dir());

    let op_id = new_op_id("audit");
    if let Some(s) = sink.as_deref_mut() {
        let _ = s.emit_frame_value(
            StreamFrameKind::Meta,
            &serde_json::json!({
                "command": "audit",
                "scope": format!("{:?}", opts.scope),
                "opId": &op_id,
            }),
        );
    }
    check_audit_cancelled(&sink, "init")?;
    let now_utc = UtcTimestamp::now();
    let now_iso = now_utc.to_iso_z();
    let udirs = maint_core::host_user_dirs();
    let localapp = udirs.data_dir.to_string_lossy().into_owned();
    let home = udirs.home;
    let is_focused_domain = matches!(
        opts.scope,
        AuditScope::Security | AuditScope::Network | AuditScope::Context
    );

    let net_cfg = maint_core::global_config_plane_pool()
        .snapshot_for(opts.main_dir)
        .map(|s| s.network)
        .unwrap_or_default();
    let sys_drv = policy.resolved_system_drive();
    let dev_drv_path = policy.resolved_dev_drive();
    let dev_drv_prefix = extract_drive_prefix(dev_drv_path.as_deref());

    let (
        hw_res,
        volumes,
        wsl_vhdx_info,
        vhdx_footprints,
        devdrive_volumes,
        inf_health,
        log_an_res,
        gc_built,
        mc_built,
        quick_net_val,
    ) = std::thread::scope(|scope| {
        let h_vol = scope.spawn(|| {
            if is_focused_domain {
                Vec::new()
            } else {
                query_fixed_volumes()
            }
        });
        let h_vhdx = scope.spawn(|| {
            if is_focused_domain {
                (Vec::new(), None)
            } else {
                discover_host_vhdx_and_largest_wsl(&localapp)
            }
        });
        let h_ddv = scope.spawn(|| {
            if is_focused_domain {
                Vec::new()
            } else {
                maint_win32::wmi_storage::query_volumes_devdrive_info()
            }
        });
        let h_inf = scope.spawn(|| {
            if is_focused_domain {
                None
            } else {
                resolve_inference_base_url(&policy.inference_governance.endpoint)
                    .and_then(|base| probe_inference_health(&base, 800).ok())
            }
        });
        let h_log = scope.spawn(|| {
            get_maint_log_analytics(
                Some(&out_dir),
                opts.main_dir,
                &LogFilterOpts {
                    hours: 24,
                    include_external: !is_focused_domain,
                    ..Default::default()
                },
            )
        });
        let h_gc = (!is_focused_domain).then(|| {
            scope.spawn(|| build_maint_storage_reclaim_report(&out_dir, opts.main_dir).ok())
        });
        #[cfg(feature = "memory-file-cache-report")]
        let h_mc = (!is_focused_domain).then(|| {
            scope.spawn(|| {
                build_maint_memory_file_cache_report(&out_dir, opts.main_dir, 48, None).ok()
            })
        });
        #[cfg(not(feature = "memory-file-cache-report"))]
        let h_mc: Option<
            std::thread::ScopedJoinHandle<
                '_,
                Option<crate::memory_file_cache::BuiltMemoryFileCacheReport>,
            >,
        > = None;
        let h_qnet = (opts.scope == AuditScope::Quick).then(|| {
            scope.spawn(|| build_quick_network_section(&net_cfg, opts.main_dir, &out_dir))
        });
        let hw = collect_hardware_telemetry(opts.scope, is_focused_domain, &policy);
        let (vhdx_footprints, wsl_vhdx_info) = h_vhdx.join().unwrap_or((Vec::new(), None));
        (
            hw,
            h_vol.join().unwrap_or_default(),
            wsl_vhdx_info,
            vhdx_footprints,
            h_ddv.join().unwrap_or_default(),
            h_inf.join().unwrap_or(None),
            h_log.join().unwrap_or_else(|_| {
                Err(MaintError::Io(std::io::Error::other(
                    "get_maint_log_analytics worker thread panicked",
                )))
            }),
            h_gc.and_then(|h| h.join().ok().flatten()),
            h_mc.and_then(|h| h.join().ok().flatten()),
            h_qnet.and_then(|h| h.join().ok()),
        )
    });
    let hw = hw_res?;
    let log_an = log_an_res?;
    let pt = summarize_process_telemetry(&hw.procs_soa, hw.boot_utc, &policy);
    let (c_free, c_used, r_free, r_used) =
        compute_drive_space(&volumes, &sys_drv, dev_drv_prefix.as_deref());
    let wsl_snap = (!opts.no_wsl && opts.scope == AuditScope::Full && pt.vmmem_running)
        .then(|| crate::discovery::resolve_wsl_distro(&policy.wsl_governor.distro))
        .flatten()
        .and_then(|d| run_wsl_audit_script(&d, &policy.wsl_governor));
    let wsl_used = wsl_snap.as_ref().map(|w| w.used_gb);
    let wsl_dev_used = wsl_snap.as_ref().map(|w| w.dev_gb);
    let wsl_store_mb = wsl_snap.as_ref().and_then(|w| w.oc_mb);
    let wsl_store_events = wsl_snap.as_ref().and_then(|w| w.oc_events);
    let agent_store_mb =
        measure_agent_sqlite_db_mb(&policy, opts.main_dir, &home, is_focused_domain);

    let (findings_sum, updated_zone_store) = resolve_findings_summary(&ResolveFindingsInput {
        opts,
        policy: &policy,
        out_dir: &out_dir,
        now_utc,
        now_iso: &now_iso,
        c_free,
        r_free,
        dev_drv_prefix: dev_drv_prefix.as_deref(),
        volumes: &volumes,
        procs: &hw.procs_soa,
        is_focused_domain,
    });
    if let Some(s) = sink.as_deref_mut() {
        let _ = s.emit_frame_value(
            StreamFrameKind::Progress,
            &serde_json::json!({
                "phase": "findings_ready",
                "findingsCount": findings_sum.findings.len(),
                "processes": hw.procs_soa.len(),
            }),
        );
    }
    check_audit_cancelled(&sink, "findings")?;
    let cleanable_gb = val_f64(&findings_sum.totals, "cleanableGib").unwrap_or(0.0);
    let cleanable_bytes = findings_sum
        .totals
        .get("cleanableBytes")
        .and_then(Value::as_u64)
        .unwrap_or((cleanable_gb * 1_073_741_824.0) as u64);

    let sess_v = load_or_refresh_sessions(opts, &policy, &home, &out_dir, is_focused_domain);
    let agent_phys_gb = sess_v
        .as_ref()
        .and_then(|v| v.pointer("/totals/physicalGb").and_then(Value::as_f64));
    let safe_recl_mb = sess_v
        .as_ref()
        .and_then(|v| v.pointer("/totals/safeReclaimMb").and_then(Value::as_f64))
        .unwrap_or(0.0);
    let uncomp_cold_mb = sess_v
        .as_ref()
        .and_then(|v| {
            v.pointer("/totals/uncompressedColdMb")
                .and_then(Value::as_f64)
        })
        .unwrap_or(0.0);

    let cache_db_mb = measure_inference_cache_mb(&policy, dev_drv_path.as_deref());
    let net_val = if matches!(opts.scope, AuditScope::Full | AuditScope::Network) {
        Some(build_network_section(
            &net_cfg,
            opts.main_dir,
            &hw.procs_soa,
            &out_dir,
        )?)
    } else {
        quick_net_val
    };
    let sec_val = matches!(opts.scope, AuditScope::Full | AuditScope::Security)
        .then(|| build_security_section(&policy, &net_cfg, opts.main_dir, &out_dir));
    #[cfg(feature = "sqlite-sessions")]
    let ctx_val = (opts.scope == AuditScope::Context || opts.include_context)
        .then(|| {
            invoke_context_audit(&home, &out_dir, opts.main_dir, &policy, false)
                .ok()
                .and_then(|c| {
                    maint_core::from_json_bytes::<Value>(c.agent_summary_json.as_bytes()).ok()
                })
        })
        .flatten();
    #[cfg(not(feature = "sqlite-sessions"))]
    let ctx_val: Option<Value> = None;

    let registry = super::rules::ConstraintRegistry::from_policy_and_dir(&policy, opts.main_dir);
    let constraints =
        super::evaluator::evaluate_audit_constraints(&super::evaluator::AuditEvalInput {
            registry: &registry,
            scope: opts.scope,
            policy: &policy,
            main_dir: opts.main_dir,
            log_dir: &log_dir,
            rep_dir: &rep_dir,
            now_utc,
            sys_drv: &sys_drv,
            c_free,
            wsl_vhdx_info: wsl_vhdx_info.as_ref(),
            wsl_guest_used: wsl_used,
            wsl_dev_used,
            os_mem: &hw.os_mem,
            hiberboot: hw.hiberboot,
            core_boot_gb: pt.core_boot_gb,
            early_app_gb: pt.early_app_gb,
            ghost_commits: &pt.ghost_commits,
            handle_leaks: &pt.handle_leaks,
            mc_delta: &hw.mc_delta,
            proc_priv_sum: pt.proc_priv_sum,
            mc_built: mc_built.as_ref(),
            cpu_hw: &hw.cpu_hw,
            q_len: hw.metrics.q_len,
            intr_pct: hw.metrics.intr_pct,
            dpc_pct: hw.metrics.dpc_pct,
            load_pct: hw.metrics.load_pct,
            clk_ratio: hw.metrics.clk_ratio,
            cur_mhz: hw.metrics.cur_mhz,
            adapters_v: &hw.adapters_v,
            nv: hw.nv.as_ref(),
            phys_disks: &hw.phys_disks,
            volumes: &volumes,
            max_busy: hw.metrics.max_busy,
            max_q: hw.metrics.max_q,
            max_lat: hw.metrics.max_lat,
            agent_phys_gb,
            uncomp_cold_mb,
            safe_recl_mb,
            sess_v: sess_v.as_ref(),
            procs: &hw.procs_soa,
            inf_health: inf_health.as_ref(),
            cache_db_mb,
            mcp_cnt: pt.mcp_cnt,
            llm_cnt: pt.llm_cnt,
            vmmem_running: pt.vmmem_running,
            vmmem_priv_mb: pt.vmmem_priv_mb,
            net_val: net_val.as_ref(),
            sec_val: sec_val.as_ref(),
            ctx_val: ctx_val.as_ref(),
            log_an: &log_an,
        });
    if let Some(s) = sink.as_deref_mut() {
        for c in &constraints {
            if s.should_cancel() {
                return Err(MaintError::Cancelled {
                    op_id: s.op_id().to_owned(),
                    reason: "audit cancelled while streaming constraints".to_owned(),
                });
            }
            let _ = emit_typed_frame(s, StreamFrameKind::Item, c);
        }
    }

    let central_jsonl_kb = round_n(
        outp.maint_events_jsonl()
            .metadata()
            .map(|m| m.len())
            .unwrap_or(0) as f64
            / 1024.0,
        1,
    );
    let inc_cnt = log_an.recent_incidents.len();
    let triage_trigger_mb = policy.thresholds.resolved_triage_cleanable_trigger_mib();
    let (verdict, mut exit_code) = classify_constraints(&constraints);
    if !is_focused_domain && cleanable_bytes > triage_trigger_mb * 1_048_576 && exit_code == 0 {
        exit_code = 10;
    }
    let pass_cnt = constraints.iter().filter(|c| c.pass).count();
    let tot_cnt = constraints.len();
    let hist_path = outp.history_metrics();
    let history_payloads = compute_audit_history_payloads(&AuditHistoryInput {
        hist_path: &hist_path,
        main_dir: opts.main_dir,
        scope: opts.scope,
        policy: &policy,
        hw: &hw,
        pt: &pt,
        now_utc,
        now_iso: &now_iso,
        verdict,
        c_free,
        r_free,
        wsl_used,
        agent_store_mb,
        cleanable_gb,
        agent_phys_gb,
        pass_cnt,
        tot_cnt,
        warn_error_count: log_an.warn_error_count,
        is_focused_domain,
    });
    let triage_val = build_triage_value(super::probe_metrics::AuditTriageInput {
        constraints: &constraints,
        totals: &findings_sum.totals,
        sys_drv: &sys_drv,
        verdict,
        pass_cnt,
        tot_cnt,
        inc_cnt,
        cleanable_trigger_mb: triage_trigger_mb,
    });
    let mem_val = build_memory_telemetry_value(&hw, &pt, hw.procs_soa.len());
    let _ = (opts.quiet, opts.agent_summary);
    let res = super::report::finalize_audit_report(super::report::AuditReportInput {
        opts,
        policy: &policy,
        sys_drv: &sys_drv,
        dev_drv_present: dev_drv_prefix.is_some(),
        out_dir: &out_dir,
        rep_dir: &rep_dir,
        now_iso: &now_iso,
        sw: &sw,
        op_id: &op_id,
        verdict,
        exit_code,
        pass_cnt,
        tot_cnt,
        c_free,
        c_used,
        r_free,
        r_used,
        wsl_vhdx_info: wsl_vhdx_info.as_ref(),
        wsl_used,
        wsl_dev_used,
        agent_store_mb,
        wsl_store_mb,
        wsl_store_events,
        mem_val,
        os_mem: &hw.os_mem,
        mc_delta: &hw.mc_delta,
        cpu_hw: &hw.cpu_hw,
        cur_mhz: hw.metrics.cur_mhz,
        clk_ratio: hw.metrics.clk_ratio,
        load_pct: hw.metrics.load_pct,
        kernel_pct: hw.metrics.kernel_pct,
        intr_pct: hw.metrics.intr_pct,
        dpc_pct: hw.metrics.dpc_pct,
        q_len: hw.metrics.q_len,
        ctx_s: hw.metrics.ctx_s,
        adapters_v: &hw.adapters_v,
        nv: hw.nv.as_ref(),
        phys_disks: &hw.phys_disks,
        volumes: &volumes,
        vhdx_footprints: &vhdx_footprints,
        devdrive_volumes: &devdrive_volumes,
        max_busy: hw.metrics.max_busy,
        max_q: hw.metrics.max_q,
        max_lat: hw.metrics.max_lat,
        triage_val,
        history_payloads,
        updated_zone_store,
        findings_sum: &findings_sum,
        sess_v: sess_v.as_ref(),
        inf_health: inf_health.as_ref(),
        cache_db_mb,
        mcp_cnt: pt.mcp_cnt,
        llm_cnt: pt.llm_cnt,
        vmmem_running: pt.vmmem_running,
        vmmem_priv_mb: pt.vmmem_priv_mb,
        ctx_val: ctx_val.as_ref(),
        sec_val: sec_val.as_ref(),
        net_val: net_val.as_ref(),
        central_jsonl_kb,
        inc_cnt,
        log_an: &log_an,
        gc_built: gc_built.as_ref(),
        mc_built: mc_built.as_ref(),
        constraints: &constraints,
    })?;
    emit_audit_summary_frame(sink, &res);
    Ok(res)
}
