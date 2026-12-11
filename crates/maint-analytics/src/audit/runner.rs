use super::evaluator::classify_constraints;
use super::hw_probe::{build_m6_value, collect_hardware_telemetry, summarize_process_telemetry};
use super::net_sec::{
    build_network_section, build_quick_network_section, build_security_section,
    discover_host_vhdx_and_largest_wsl, run_wsl_audit_script,
};
use super::probe_helpers::{
    build_triage_value, compute_drive_space, extract_drive_prefix, load_or_refresh_sessions,
    measure_agent_sqlite_db_mb, measure_inference_cache_mb, record_audit_history,
    resolve_findings_summary, AuditHistoryInput, ResolveFindingsInput,
};
#[cfg(feature = "sqlite-sessions")]
use crate::context_telemetry::invoke_context_audit;
use crate::gc::build_maint_gc_trend_report;
use crate::logs::{get_maint_log_analytics, LogFilterOpts};
use crate::memcache::build_maint_mem_cache_report;
use crate::shared::val_f64;
use crate::shared::{probe_inference_health, resolve_inference_base_url};
use chrono::Utc;
use maint_core::error::{MaintError, Result};
use maint_core::logging::new_op_id;
use maint_core::math::round_n;
use maint_core::{emit_typed_frame, StreamFrameKind, StreamSink};
use maint_win32::filesystem_ntfs::query_fixed_volumes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditScope {
    Quick,
    Full,
    Security,
    Network,
    Context,
}

impl AuditScope {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "Quick",
            Self::Full => "Full",
            Self::Security => "Security",
            Self::Network => "Network",
            Self::Context => "Context",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub scope: AuditScope,
    pub no_wsl: bool,
    pub quiet: bool,
    pub agent_summary: bool,
    pub include_context: bool,
    pub all_zones: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditConstraintRow {
    pub id: String,
    pub pass: bool,
    pub sev: Cow<'static, str>,
    pub tier: Cow<'static, str>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRunResult {
    #[serde(rename = "exitCode")]
    pub exit_code: i32,
    pub verdict: String,
    #[serde(rename = "reportJsonPath")]
    pub report_json_path: PathBuf,
    #[serde(rename = "reportMdPath")]
    pub report_md_path: PathBuf,
    #[serde(rename = "agentSummaryJson")]
    pub agent_summary_json: String,
    pub report: Value,
}

/// Complete Rust equivalent of `Invoke-Audit.ps1` across `Quick|Full|Security|Network|Context`.
pub fn run_audit(opts: &AuditOpts<'_>) -> Result<AuditRunResult> {
    run_audit_with_sink(opts, None)
}

fn check_audit_cancelled(sink: &Option<&mut dyn StreamSink>, stage: &str) -> Result<()> {
    if let Some(s) = sink.as_deref() {
        if s.should_cancel() {
            return Err(MaintError::Cancelled {
                op_id: s.op_id().to_owned(),
                reason: format!("audit cancelled at `{stage}`"),
            });
        }
    }
    Ok(())
}

/// Execute `Invoke-Audit` while streaming incremental `maint.stream.v1` frames into `sink`.
pub fn run_audit_with_sink(
    opts: &AuditOpts<'_>,
    mut sink: Option<&mut dyn StreamSink>,
) -> Result<AuditRunResult> {
    let sw = Instant::now();
    let policy_arc = maint_core::pool::global_policy_pool()
        .snapshot_for(opts.main_dir)?
        .policy;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy_arc.resolved_output_dir());
    let outp = maint_core::OutPaths::new(&out_dir);
    let ext_path = outp.third_party_extensions();
    let policy = if let Ok(meta) = fs::metadata(&ext_path) {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let f_len = meta.len();
        struct MergedPolicyCache {
            base_ptr: usize,
            ext_path: PathBuf,
            mtime_ns: u128,
            len: u64,
            merged: std::sync::Arc<maint_core::config::Policy>,
        }
        static MERGED_POLICY_CACHE: std::sync::OnceLock<
            std::sync::Mutex<Option<MergedPolicyCache>>,
        > = std::sync::OnceLock::new();
        let base_ptr = std::sync::Arc::as_ptr(&policy_arc) as usize;
        let cache = MERGED_POLICY_CACHE.get_or_init(|| std::sync::Mutex::new(None));
        let cached_hit = cache.lock().ok().and_then(|guard| {
            guard
                .as_ref()
                .filter(|c| {
                    c.base_ptr == base_ptr
                        && c.ext_path == ext_path
                        && c.mtime_ns == mtime_ns
                        && c.len == f_len
                })
                .map(|hit| hit.merged.clone())
        });
        if let Some(hit) = cached_hit {
            hit
        } else {
            let mut merged = (*policy_arc).clone();
            let ext_doc = maint_core::load_third_party_extensions(&out_dir);
            let _ = maint_core::merge_user_extensions_into_policy(&mut merged, &ext_doc);
            let arc = std::sync::Arc::new(merged);
            if let Ok(mut w) = cache.lock() {
                *w = Some(MergedPolicyCache {
                    base_ptr,
                    ext_path,
                    mtime_ns,
                    len: f_len,
                    merged: arc.clone(),
                });
            }
            arc
        }
    } else {
        policy_arc
    };
    let (log_dir, rep_dir) = (outp.logs_dir(), outp.reports_dir());
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(&rep_dir)?;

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
    let now_utc = Utc::now();
    let now_iso = now_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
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

    // Overlap independent volume, WMI DevDrive, VHDX, log-analytics, GC/MC trends, Quick network, and inference probes with the 500ms/2000ms PDH sample window.
    let (
        hw_res,
        volumes,
        m2_info,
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
            scope.spawn(|| build_maint_gc_trend_report(&out_dir, opts.main_dir, false).ok())
        });
        let h_mc = (!is_focused_domain).then(|| {
            scope.spawn(|| build_maint_mem_cache_report(&out_dir, opts.main_dir, 48, None).ok())
        });
        let h_qnet = (opts.scope == AuditScope::Quick).then(|| {
            scope.spawn(|| build_quick_network_section(&net_cfg, opts.main_dir, &out_dir))
        });
        let hw = collect_hardware_telemetry(opts.scope, is_focused_domain, &policy);
        let (vhdx_footprints, m2_info) = h_vhdx.join().unwrap_or((Vec::new(), None));
        (
            hw,
            h_vol.join().unwrap_or_default(),
            m2_info,
            vhdx_footprints,
            h_ddv.join().unwrap_or_default(),
            h_inf.join().unwrap_or(None),
            h_log.join().unwrap_or_else(|_| {
                Err(maint_core::error::MaintError::Io(std::io::Error::other(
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
    let m3_used = wsl_snap.as_ref().map(|w| w.used_gb);
    let m4_dev = wsl_snap.as_ref().map(|w| w.dev_gb);
    let m5_wsl_mb = wsl_snap.as_ref().and_then(|w| w.oc_mb);
    let m5_wsl_events = wsl_snap.as_ref().and_then(|w| w.oc_events);
    let oc_mb = measure_agent_sqlite_db_mb(&policy, opts.main_dir, &home, is_focused_domain);

    let findings_sum = resolve_findings_summary(&ResolveFindingsInput {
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
    let cleanable_gb = val_f64(&findings_sum.totals, "cleanableGb").unwrap_or(0.0);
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
    let sec_val = (matches!(opts.scope, AuditScope::Full | AuditScope::Security))
        .then(|| build_security_section(&policy, &net_cfg, opts.main_dir, &out_dir));
    #[cfg(feature = "sqlite-sessions")]
    let ctx_val = (opts.scope == AuditScope::Context || opts.include_context)
        .then(|| {
            invoke_context_audit(&home, &out_dir, opts.main_dir, &policy, false, &op_id)
                .ok()
                .and_then(|c| serde_json::from_str::<Value>(&c.agent_summary_json).ok())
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
            m2_info: m2_info.as_ref(),
            m3_used,
            m4_dev,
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
    let triage_trigger_mb = policy.thresholds.resolved_triage_cleanable_trigger_mb();
    let (verdict, mut exit_code) = classify_constraints(&constraints);
    if !is_focused_domain && cleanable_bytes > triage_trigger_mb * 1_048_576 && exit_code == 0 {
        exit_code = 10;
    }
    let pass_cnt = constraints.iter().filter(|c| c.pass).count();
    let tot_cnt = constraints.len();
    let hist_path = outp.history_metrics();
    let delta_since = record_audit_history(&AuditHistoryInput {
        hist_path: &hist_path,
        log_dir: &log_dir,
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
        m3_used,
        oc_mb,
        cleanable_gb,
        agent_phys_gb,
        pass_cnt,
        tot_cnt,
        warn_error_count: log_an.warn_error_count,
        is_focused_domain,
    });
    let triage_val = build_triage_value(super::probe_helpers::AuditTriageInput {
        constraints: &constraints,
        totals: &findings_sum.totals,
        sys_drv: &sys_drv,
        verdict,
        pass_cnt,
        tot_cnt,
        inc_cnt,
        cleanable_trigger_mb: triage_trigger_mb,
    });
    let m6_val = build_m6_value(&hw, &pt, hw.procs_soa.len());
    let _ = (opts.quiet, opts.agent_summary);

    let res = super::report::finalize_and_write_audit_report(super::report::AuditReportInput {
        opts,
        policy: &policy,
        sys_drv: &sys_drv,
        dev_drv_present: dev_drv_prefix.is_some(),
        out_dir: &out_dir,
        rep_dir: &rep_dir,
        log_dir: &log_dir,
        hist_path: &hist_path,
        now_utc,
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
        m2_info: m2_info.as_ref(),
        m3_used,
        m4_dev,
        oc_mb,
        m5_wsl_mb,
        m5_wsl_events,
        m6_val,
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
        delta_since,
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
    if let Some(s) = sink {
        let sum_val = serde_json::from_str::<Value>(&res.agent_summary_json).unwrap_or_else(|_| {
            serde_json::json!({
                "ok": res.exit_code == 0,
                "exitCode": res.exit_code,
                "verdict": res.verdict,
                "reportMdPath": res.report_md_path.display().to_string(),
            })
        });
        let _ = s.emit_frame_value(StreamFrameKind::Summary, &sum_val);
    }
    Ok(res)
}
