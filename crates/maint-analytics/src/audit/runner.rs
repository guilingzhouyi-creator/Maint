use super::evaluator::classify_constraints;
use super::hw_probe::{
    build_m6_value, collect_hardware_telemetry, summarize_process_telemetry, HardwareSample,
    ProcessTelemetrySummary,
};
use super::net_sec::{
    build_network_section, build_security_section, find_largest_wsl_vhdx, run_wsl_audit_script,
};
use crate::audit_findings::{
    scan_audit_findings_zoned, summarize_audit_findings, AuditFinding, FindingsSummary,
};
use crate::charts::{parse_utc_flex, val_f64, val_str};
use crate::context_telemetry::invoke_context_audit;
use crate::gc::build_maint_gc_trend_report;
use crate::logs::{get_maint_log_analytics, save_maint_boot_snapshot_entry, LogFilterOpts};
use crate::memcache::build_maint_mem_cache_report;
use crate::scan_zones::{
    select_interleaved_zones, ScanZone, ScanZoneCacheStore, ZoneAuditCacheEntry, ZoneProbeInput,
};
use crate::sessions_pipeline::{run_unified_pipeline, UnifiedPipelineOpts};
use crate::shared::{probe_inference_health, resolve_inference_base_url};
use chrono::{DateTime, Utc};
use maint_core::config::{or_pos_f64, Policy};
use maint_core::error::Result;
use maint_core::logging::new_op_id;
use maint_core::math::round_n;
use maint_core::sync::{read_json_no_bom, strip_utf8_bom};
use maint_win32::filesystem_ntfs::{query_drive_free_gb, query_fixed_volumes};
use maint_win32::memory_pdh::{query_power_and_idle_status, WinProcessInfo};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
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
    pub sev: String,
    pub tier: String,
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
    let sw = Instant::now();
    let policy = Policy::load_from_main_dir(opts.main_dir)?;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let (log_dir, rep_dir) = (out_dir.join("logs"), out_dir.join("reports"));
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(&rep_dir)?;

    let op_id = new_op_id("audit");
    let now_utc = Utc::now();
    let now_iso = now_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    let is_focused_domain = matches!(
        opts.scope,
        AuditScope::Security | AuditScope::Network | AuditScope::Context
    );

    let hw = collect_hardware_telemetry(opts.scope, is_focused_domain, &policy)?;
    let pt = summarize_process_telemetry(&hw.procs, hw.boot_utc, &policy);
    let volumes = if is_focused_domain {
        Vec::new()
    } else {
        query_fixed_volumes()
    };
    let sys_drv = policy.resolved_system_drive();
    let dev_drv_path = policy.resolved_dev_drive();
    let dev_drv_prefix = extract_drive_prefix(dev_drv_path.as_deref());
    let (c_free, c_used, r_free, r_used) =
        compute_drive_space(&volumes, &sys_drv, dev_drv_prefix.as_deref());

    let m2_info = (!is_focused_domain)
        .then(|| find_largest_wsl_vhdx(&localapp))
        .flatten();
    let wsl_snap = (!opts.no_wsl && opts.scope == AuditScope::Full && pt.vmmem_running)
        .then(|| crate::discovery::resolve_wsl_distro(&policy.wsl_governor.distro))
        .flatten()
        .and_then(|d| run_wsl_audit_script(&d));
    let m3_used = wsl_snap.as_ref().map(|w| w.used_gb);
    let m4_dev = wsl_snap.as_ref().map(|w| w.dev_gb);
    let m5_wsl_mb = wsl_snap.as_ref().and_then(|w| w.oc_mb);
    let m5_wsl_events = wsl_snap.as_ref().and_then(|w| w.oc_events);
    let oc_mb = measure_opencode_db_mb(&home, is_focused_domain);

    let findings_sum = resolve_findings_summary(&ResolveFindingsInput {
        opts,
        policy: &policy,
        out_dir: &out_dir,
        now_utc,
        now_iso: &now_iso,
        c_free,
        r_free,
        dev_drv_prefix: dev_drv_prefix.as_deref(),
        procs: &hw.procs,
        is_focused_domain,
    });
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

    let inf_health = if is_focused_domain {
        None
    } else {
        resolve_inference_base_url(&policy.inference_governance.endpoint)
            .and_then(|base| probe_inference_health(&base, 800).ok())
    };
    let cache_db_mb = measure_inference_cache_mb(&policy, dev_drv_path.as_deref());
    let log_an = get_maint_log_analytics(
        Some(&out_dir),
        opts.main_dir,
        &LogFilterOpts {
            hours: 24,
            include_external: !is_focused_domain,
            ..Default::default()
        },
    )?;
    let (gc_built, mc_built) = if is_focused_domain {
        (None, None)
    } else {
        (
            build_maint_gc_trend_report(&out_dir, opts.main_dir, false).ok(),
            build_maint_mem_cache_report(&out_dir, opts.main_dir, 48, None).ok(),
        )
    };
    let net_val = matches!(opts.scope, AuditScope::Full | AuditScope::Network)
        .then(|| build_network_section(&policy, &hw.procs))
        .transpose()?;
    let sec_val = (matches!(opts.scope, AuditScope::Full | AuditScope::Security))
        .then(|| build_security_section(&policy, opts.main_dir));
    let ctx_val = (opts.scope == AuditScope::Context || opts.include_context)
        .then(|| {
            invoke_context_audit(&home, &out_dir, opts.main_dir, &policy, false, &op_id)
                .ok()
                .and_then(|c| serde_json::from_str::<Value>(&c.agent_summary_json).ok())
        })
        .flatten();

    let registry = super::rules::ConstraintRegistry::from_policy_and_dir(&policy, opts.main_dir);
    let constraints =
        super::evaluator::evaluate_audit_constraints(&super::evaluator::AuditEvalInput {
            registry: &registry,
            scope: opts.scope,
            policy: &policy,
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
            procs: &hw.procs,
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

    let central_jsonl_kb = round_n(
        log_dir
            .join("maintenance.jsonl")
            .metadata()
            .map(|m| m.len())
            .unwrap_or(0) as f64
            / 1024.0,
        1,
    );
    let inc_cnt = log_an.recent_incidents.len();
    let (verdict, mut exit_code) = classify_constraints(&constraints);
    if !is_focused_domain && cleanable_bytes > 500 * 1_048_576 && exit_code == 0 {
        exit_code = 10;
    }
    let pass_cnt = constraints.iter().filter(|c| c.pass).count();
    let tot_cnt = constraints.len();
    let hist_path = rep_dir.join("history-metrics.jsonl");
    let delta_since = record_audit_history(&AuditHistoryInput {
        hist_path: &hist_path,
        log_dir: &log_dir,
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
    let triage_val = build_triage_value(
        &constraints,
        &findings_sum.totals,
        &sys_drv,
        verdict,
        pass_cnt,
        tot_cnt,
        inc_cnt,
    );
    let m6_val = build_m6_value(&hw, &pt, hw.procs.len());
    let _ = (opts.quiet, opts.agent_summary);

    super::report::finalize_and_write_audit_report(super::report::AuditReportInput {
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
    })
}

fn extract_drive_prefix(path: Option<&Path>) -> Option<String> {
    path.and_then(|p| {
        let s = p.to_string_lossy();
        let b = s.as_bytes();
        (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
            .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
    })
}

fn compute_drive_space(
    volumes: &[maint_win32::filesystem_ntfs::VolumeSpaceInfo],
    sys_drv: &str,
    dev_drv_prefix: Option<&str>,
) -> (f64, f64, f64, f64) {
    let c_vol = volumes
        .iter()
        .find(|v| v.drive.eq_ignore_ascii_case(sys_drv));
    let r_vol =
        dev_drv_prefix.and_then(|drv| volumes.iter().find(|v| v.drive.eq_ignore_ascii_case(drv)));
    let c_free = c_vol
        .map(|v| v.free_gb)
        .unwrap_or_else(|| query_drive_free_gb(sys_drv).unwrap_or(0.0));
    let c_used = c_vol
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);
    let r_free = r_vol
        .map(|v| v.free_gb)
        .or_else(|| dev_drv_prefix.and_then(query_drive_free_gb))
        .unwrap_or(0.0);
    let r_used = r_vol
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);
    (c_free, c_used, r_free, r_used)
}

fn measure_opencode_db_mb(home: &Path, is_focused_domain: bool) -> f64 {
    if is_focused_domain {
        return 0.0;
    }
    round_n(
        home.join(r".local\share\opencode\opencode.db")
            .metadata()
            .map(|m| m.len())
            .unwrap_or(0) as f64
            / 1_048_576.0,
        1,
    )
}

fn measure_inference_cache_mb(policy: &Policy, dev_drv_path: Option<&Path>) -> f64 {
    let inf_pid_opt = (!policy.inference_governance.pid_file.trim().is_empty()).then(|| {
        PathBuf::from(maint_core::config::expand_env_vars(
            &policy.inference_governance.pid_file,
        ))
    });
    let cache_db_cand = inf_pid_opt
        .as_ref()
        .and_then(|p| p.parent().map(|d| d.join("inference_cache.db")))
        .filter(|p| p.is_file())
        .or_else(|| {
            if !policy.memory_bridge_active() {
                return None;
            }
            dev_drv_path
                .map(|r| r.join(r"dev-memory\runtime\inference_cache.db"))
                .filter(|p| p.is_file())
        })
        .or_else(|| {
            if !policy.memory_bridge_active() {
                return None;
            }
            dev_drv_path
                .map(|r| r.join(r"dev-memory\cache.db"))
                .filter(|p| p.is_file())
        });
    round_n(
        cache_db_cand
            .as_deref()
            .and_then(|p| fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0) as f64
            / 1_048_576.0,
        2,
    )
}

fn load_or_refresh_sessions(
    opts: &AuditOpts<'_>,
    policy: &Policy,
    home: &Path,
    out_dir: &Path,
    is_focused_domain: bool,
) -> Option<Value> {
    if is_focused_domain {
        return None;
    }
    let sess_json_p = out_dir.join(r"analytics\sessions\sessions-analytics-latest.json");
    if opts.scope == AuditScope::Full || !sess_json_p.is_file() {
        let _ = run_unified_pipeline(&UnifiedPipelineOpts {
            mode: "audit-only",
            home,
            out_dir,
            policy_cfg: &policy.gemini_governance,
            main_dir: Some(opts.main_dir),
            policy: Some(policy),
            skip_magpie: false,
            magpie_csv_file: None,
            full_ledger_sync: false,
        });
    }
    read_json_no_bom(&sess_json_p).ok()
}

struct ResolveFindingsInput<'a> {
    opts: &'a AuditOpts<'a>,
    policy: &'a Policy,
    out_dir: &'a Path,
    now_utc: DateTime<Utc>,
    now_iso: &'a str,
    c_free: f64,
    r_free: f64,
    dev_drv_prefix: Option<&'a str>,
    procs: &'a [WinProcessInfo],
    is_focused_domain: bool,
}

fn resolve_findings_summary(input: &ResolveFindingsInput<'_>) -> FindingsSummary {
    let ResolveFindingsInput {
        opts,
        policy,
        out_dir,
        now_utc,
        now_iso,
        c_free,
        r_free,
        dev_drv_prefix,
        procs,
        is_focused_domain,
    } = *input;
    if is_focused_domain {
        return FindingsSummary {
            totals: json!({
                "cleanableBytes": 0u64,
                "cleanableGb": 0.0,
                "r1Gb": 0.0,
                "r1DevDriveGb": 0.0,
                "approvalGb": 0.0,
                "totalFindingsCount": 0usize,
            }),
            findings: Vec::new(),
        };
    }

    let mut zone_store = ScanZoneCacheStore::load(out_dir);
    let pwr_idle = query_power_and_idle_status();
    let defer_heavy = (policy.scan_zones.defer_on_battery && !pwr_idle.on_ac_power)
        || (policy.scan_zones.defer_on_active_fullscreen && pwr_idle.foreground_fullscreen);
    let r_yellow = or_pos_f64(policy.autogc.watermark_yellow_gb, 35.0);
    let c_healthy = or_pos_f64(policy.thresholds.m1_healthy_gb, 100.0);
    let emergency = c_free < c_healthy || (dev_drv_prefix.is_some() && r_free < r_yellow);
    let force_all = opts.scope == AuditScope::Full || opts.all_zones;
    let sel = select_interleaved_zones(
        &zone_store.audit,
        &mut zone_store.next_audit_cursor,
        &ZoneProbeInput {
            cfg: &policy.scan_zones,
            now_utc,
            c_free_gb: c_free,
            r_free_gb: dev_drv_prefix.map(|_| r_free),
            force_all,
            emergency,
            defer_heavy,
            has_dev_drive: dev_drv_prefix.is_some(),
        },
    );
    let active_set = sel.scan_set();
    let zone_sw = Instant::now();
    let (_, scanned_map) = if active_set.is_empty() {
        (
            FindingsSummary {
                totals: json!({}),
                findings: Vec::new(),
            },
            BTreeMap::new(),
        )
    } else {
        scan_audit_findings_zoned(
            policy,
            procs,
            opts.scope == AuditScope::Full,
            Some(&active_set),
        )
    };
    let z_dur_ms = zone_sw.elapsed().as_millis() as u64;
    for z in &sel.scan_zones {
        let z_items = scanned_map.get(z).cloned().unwrap_or_default();
        zone_store.audit.insert(
            z.as_str().to_owned(),
            ZoneAuditCacheEntry {
                scanned_utc: now_iso.to_owned(),
                duration_ms: z_dur_ms,
                c_free_gb: Some(c_free),
                r_free_gb: dev_drv_prefix.map(|_| r_free),
                findings: z_items,
            },
        );
    }
    if !sel.scan_zones.is_empty() {
        let _ = zone_store.save_atomic(out_dir);
    }
    let mut merged_items: Vec<AuditFinding> = Vec::new();
    for z in ScanZone::all() {
        if z.uses_dev_drive() && dev_drv_prefix.is_none() {
            continue;
        }
        if let Some(ent) = zone_store.audit.get(z.as_str()) {
            merged_items.extend(ent.findings.clone());
        } else if let Some(z_items) = scanned_map.get(&z) {
            merged_items.extend(z_items.clone());
        }
    }
    let mut summary = summarize_audit_findings(policy, merged_items);
    if let Some(m) = summary.totals.as_object_mut() {
        m.insert(
            "zonesScanned".to_owned(),
            json!(sel
                .scan_zones
                .iter()
                .map(|z| z.as_str())
                .collect::<Vec<_>>()),
        );
        m.insert(
            "zonesCached".to_owned(),
            json!(sel
                .cached_zones
                .iter()
                .map(|z| z.as_str())
                .collect::<Vec<_>>()),
        );
        m.insert(
            "zonesDeferred".to_owned(),
            json!(sel
                .deferred_zones
                .iter()
                .map(|z| z.as_str())
                .collect::<Vec<_>>()),
        );
    }
    summary
}

struct AuditHistoryInput<'a> {
    hist_path: &'a Path,
    log_dir: &'a Path,
    scope: AuditScope,
    policy: &'a Policy,
    hw: &'a HardwareSample,
    pt: &'a ProcessTelemetrySummary,
    now_utc: DateTime<Utc>,
    now_iso: &'a str,
    verdict: &'a str,
    c_free: f64,
    r_free: f64,
    m3_used: Option<f64>,
    oc_mb: f64,
    cleanable_gb: f64,
    agent_phys_gb: Option<f64>,
    pass_cnt: usize,
    tot_cnt: usize,
    warn_error_count: usize,
    is_focused_domain: bool,
}

fn record_audit_history(input: &AuditHistoryInput<'_>) -> Option<Value> {
    let AuditHistoryInput {
        hist_path,
        log_dir,
        scope,
        policy,
        hw,
        pt,
        now_utc,
        now_iso,
        verdict,
        c_free,
        r_free,
        m3_used,
        oc_mb,
        cleanable_gb,
        agent_phys_gb,
        pass_cnt,
        tot_cnt,
        warn_error_count,
        is_focused_domain,
    } = *input;
    let prev_hist: Option<Value> = fs::read_to_string(hist_path).ok().and_then(|s| {
        strip_utf8_bom(&s)
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .and_then(|l| serde_json::from_str(l).ok())
    });
    let delta_since = prev_hist.as_ref().map(|p| {
        let prev_at = val_str(p, "ts").unwrap_or_default();
        let hrs = parse_utc_flex(&prev_at)
            .map(|dt| round_n((now_utc - dt).num_seconds() as f64 / 3600.0, 1))
            .unwrap_or(0.0);
        json!({
            "previousAt": prev_at,
            "hoursElapsed": hrs,
            "previousVerdict": val_str(p, "verdict").unwrap_or_default(),
            "m1DeltaGb": val_f64(p, "cFreeGb").map(|v| round_n(c_free - v, 2)),
            "rFreeDeltaGb": val_f64(p, "rFreeGb").map(|v| round_n(r_free - v, 2)),
            "m3DeltaGb": m3_used.and_then(|m3| val_f64(p, "wslGb").map(|v| round_n(m3 - v, 2))),
            "m5DeltaMb": val_f64(p, "m5Mb").map(|v| round_n(oc_mb - v, 1)),
            "cleanableDeltaGb": val_f64(p, "cleanableGb").map(|v| round_n(cleanable_gb - v, 2)),
            "memUsedDeltaGb": val_f64(p, "memUsedGb").map(|v| round_n(hw.os_mem.used_gb - v, 2)),
            "commitDeltaPct": val_f64(p, "commitPct").map(|v| round_n(hw.os_mem.commit_pct - v, 1)),
            "nonPagedDeltaGb": val_f64(p, "nonPagedGb").map(|v| round_n(hw.os_mem.non_paged_gb - v, 2)),
        })
    });

    let hist_row = json!({
        "ts": now_iso,
        "scope": scope.as_str(),
        "verdict": verdict,
        "cFreeGb": c_free,
        "rFreeGb": r_free,
        "wslGb": m3_used,
        "m5Mb": oc_mb,
        "memUsedGb": hw.os_mem.used_gb,
        "nonPagedGb": hw.os_mem.non_paged_gb,
        "commitPct": hw.os_mem.commit_pct,
        "coreBootPrivGb": pt.core_boot_gb,
        "earlyAppPrivGb": pt.early_app_gb,
        "bootWinPrivGb": round_n(pt.core_boot_gb + pt.early_app_gb, 2),
        "cleanableGb": cleanable_gb,
        "agentPhysGb": agent_phys_gb,
        "conPass": pass_cnt,
        "conTot": tot_cnt,
        "warnErr24h": warn_error_count,
    });
    if let Ok(mut hf) = OpenOptions::new().create(true).append(true).open(hist_path) {
        let _ = writeln!(
            hf,
            "{}",
            serde_json::to_string(&hist_row).unwrap_or_default()
        );
    }

    if !is_focused_domain {
        let boot_payload =
            crate::shared::build_boot_snapshot_payload(&crate::shared::BootSnapshotInput {
                policy,
                procs: &hw.procs,
                os_mem: &hw.os_mem,
                mc_delta: &hw.mc_delta,
                boot_utc: hw.boot_utc,
                now_iso,
                uptime_hours: hw.up_hr,
                pagefile_used_mb: hw.pf_used_mb,
                pagefile_peak_mb: hw.pf_peak_mb,
                hiberboot: hw.hiberboot,
                sysmain: &hw.sysmain,
                cpu_pct: Some(hw.metrics.load_pct),
                boot_win_max_min: policy.daemon_schedule.boot_spike_window_min as f64,
            });
        let _ = save_maint_boot_snapshot_entry(
            &log_dir.join("boot-snapshots.jsonl"),
            Some(&boot_payload),
            120,
            90,
        );
    }
    delta_since
}

fn build_triage_value(
    constraints: &[AuditConstraintRow],
    totals: &Value,
    sys_drv: &str,
    verdict: &str,
    pass_cnt: usize,
    tot_cnt: usize,
    inc_cnt: usize,
) -> Value {
    let mut anom_counts = BTreeMap::from([
        ("critical".to_owned(), 0usize),
        ("high".to_owned(), 0usize),
        ("medium".to_owned(), 0usize),
        ("info".to_owned(), 0usize),
    ]);
    let mut anomalies: Vec<Value> = Vec::new();
    for c in constraints {
        if !c.pass {
            let bucket = match c.sev.as_str() {
                "S4_CRITICAL" => "critical",
                "S3_HIGH" => "high",
                "S2_MEDIUM" => "medium",
                _ => "info",
            };
            *anom_counts.entry(bucket.to_owned()).or_insert(0) += 1;
            anomalies.push(json!({ "id": c.id, "sev": c.sev, "tier": c.tier, "detail": c.detail }));
        }
    }
    let next_actions = super::triage::build_next_actions(constraints, totals, sys_drv);
    json!({
        "verdict": verdict,
        "constraintsPass": pass_cnt,
        "constraintsTot": tot_cnt,
        "anomalyCounts": anom_counts,
        "anomalies": anomalies,
        "constraints": constraints,
        "incidentBundles": inc_cnt,
        "actionCount": next_actions.len(),
        "nextActions": next_actions,
    })
}
