use super::hw_probe::{HardwareSample, ProcessTelemetrySummary};
use super::runner::{AuditConstraintRow, AuditOpts, AuditScope};
use crate::audit_findings::{
    scan_audit_findings_dynamic, summarize_audit_findings, AuditFinding, FindingsSummary,
};
use crate::charts::{parse_utc_flex, val_f64, val_str};
use crate::clean_catalog::effective_recognition_zones;
use crate::logs::save_maint_boot_snapshot_entry;
use crate::scan_zones::{
    build_usn_dirty_zone_mask, resolve_c_usn_dirty_prefixes, select_dynamic_zones_with_dirty,
    ScanZoneCacheStore, ZoneAuditCacheEntry, ZoneProbeInput,
};
#[cfg(feature = "sqlite-sessions")]
use crate::sessions_pipeline::{run_unified_pipeline, UnifiedPipelineOpts};
use chrono::{DateTime, Utc};
use maint_core::config::{or_pos_f64, Policy};
use maint_core::math::round_n;
use maint_core::sync::{read_json_no_bom, strip_utf8_bom};
use maint_win32::filesystem_ntfs::{query_drive_free_gb, VolumeSpaceInfo};
use maint_win32::memory_pdh::{query_power_and_idle_status, WinProcessInfo};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub(super) fn extract_drive_prefix(path: Option<&Path>) -> Option<String> {
    path.and_then(|p| {
        let s = p.to_string_lossy();
        let b = s.as_bytes();
        (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
            .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
    })
}

pub(super) fn compute_drive_space(
    volumes: &[VolumeSpaceInfo],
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

fn expand_adapter_store_path(raw: &str, home: &Path) -> PathBuf {
    let exp = maint_core::config::expand_env_vars(raw.trim());
    if let Some(rest) = exp.strip_prefix("~/").or_else(|| exp.strip_prefix(r"~\")) {
        return rest
            .split(['/', '\\'])
            .filter(|s| !s.is_empty())
            .fold(home.to_path_buf(), |acc, seg| acc.join(seg));
    }
    PathBuf::from(exp)
}

pub(super) fn measure_agent_sqlite_db_mb(
    policy: &Policy,
    home: &Path,
    is_focused_domain: bool,
) -> f64 {
    if is_focused_domain {
        return 0.0;
    }
    let mut total_bytes = 0u64;
    for ad in &policy.agent_adapters {
        if !ad.enabled || ad.db_rel.trim().is_empty() {
            continue;
        }
        for raw_sp in &ad.store_paths {
            let store = expand_adapter_store_path(raw_sp, home);
            for rel in ad.db_rel.split('|') {
                let r = rel.trim();
                if r.is_empty() {
                    continue;
                }
                let p = store.join(r);
                if p.is_file() {
                    total_bytes =
                        total_bytes.saturating_add(p.metadata().map(|m| m.len()).unwrap_or(0));
                }
            }
        }
    }
    round_n(total_bytes as f64 / 1_048_576.0, 1)
}

pub(super) fn measure_inference_cache_mb(policy: &Policy, _dev_drv_path: Option<&Path>) -> f64 {
    let ig = &policy.inference_governance;
    let inf_pid_opt = (!ig.pid_file.trim().is_empty())
        .then(|| PathBuf::from(maint_core::config::expand_env_vars(&ig.pid_file)));
    let cache_db_cand = (!ig.cache_db_path.trim().is_empty())
        .then(|| PathBuf::from(maint_core::config::expand_env_vars(&ig.cache_db_path)))
        .filter(|p| p.is_file())
        .or_else(|| {
            inf_pid_opt
                .as_ref()
                .and_then(|p| {
                    p.parent()
                        .map(|d| d.join(maint_core::config::catalog::FILE_INFERENCE_CACHE_DB))
                })
                .filter(|p| p.is_file())
        })
        .or_else(|| {
            ig.cache_db_fallback_paths
                .iter()
                .map(|raw| PathBuf::from(maint_core::config::expand_env_vars(raw.trim())))
                .find(|p| p.is_file())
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

pub(super) fn load_or_refresh_sessions(
    opts: &AuditOpts<'_>,
    policy: &Policy,
    home: &Path,
    out_dir: &Path,
    is_focused_domain: bool,
) -> Option<Value> {
    if is_focused_domain {
        return None;
    }
    let sess_json_p = maint_core::OutPaths::new(out_dir).sessions_analytics_latest();
    #[cfg(feature = "sqlite-sessions")]
    if opts.scope == AuditScope::Full {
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
    #[cfg(not(feature = "sqlite-sessions"))]
    let _ = (opts, policy, home);
    read_json_no_bom(&sess_json_p).ok()
}

pub(super) struct ResolveFindingsInput<'a> {
    pub opts: &'a AuditOpts<'a>,
    pub policy: &'a Policy,
    pub out_dir: &'a Path,
    pub now_utc: DateTime<Utc>,
    pub now_iso: &'a str,
    pub c_free: f64,
    pub r_free: f64,
    pub dev_drv_prefix: Option<&'a str>,
    pub procs: &'a [WinProcessInfo],
    pub is_focused_domain: bool,
}

pub(super) fn resolve_findings_summary(input: &ResolveFindingsInput<'_>) -> FindingsSummary {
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
    let r_size_opt = if policy.autogc.normalized_watermark_mode() == "pct" {
        dev_drv_prefix.and_then(|dd| {
            let want = dd.trim_end_matches(['\\', '/']);
            maint_win32::filesystem_ntfs::query_fixed_volumes()
                .into_iter()
                .find(|v| {
                    v.drive
                        .trim_end_matches(['\\', '/'])
                        .eq_ignore_ascii_case(want)
                })
                .map(|v| v.size_gb)
        })
    } else {
        None
    };
    let dev_red = dev_drv_prefix.is_some()
        && crate::autogc::evaluate_dev_watermark(Some(r_free), r_size_opt, &policy.autogc) == "RED";
    let c_full = or_pos_f64(policy.thresholds.m1_full_gb, 80.0);
    let emergency = c_free < c_full || dev_red;
    let force_all = opts.scope == AuditScope::Full || opts.all_zones;
    let zones = effective_recognition_zones(policy);
    let c_usn_head =
        crate::scan_zones::resolve_c_usn_head(&policy.resolved_system_drive(), out_dir);
    let dirty_prefixes = resolve_c_usn_dirty_prefixes(out_dir);
    let dirty_zone_mask = build_usn_dirty_zone_mask(&dirty_prefixes, policy);
    let sel = select_dynamic_zones_with_dirty(
        &zone_store.audit,
        &mut zone_store.next_audit_cursor,
        &zones,
        None,
        &ZoneProbeInput {
            cfg: &policy.scan_zones,
            now_utc,
            c_free_gb: c_free,
            r_free_gb: dev_drv_prefix.map(|_| r_free),
            force_all,
            emergency,
            defer_heavy,
            has_dev_drive: dev_drv_prefix.is_some(),
            c_usn_head,
        },
        dirty_zone_mask,
    );
    let active_set = sel.scan_id_set();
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
        scan_audit_findings_dynamic(
            policy,
            procs,
            opts.scope == AuditScope::Full,
            Some(&active_set),
        )
    };
    let z_dur_ms = zone_sw.elapsed().as_millis() as u64;
    for zid in &sel.scan_zone_ids {
        let z_items = scanned_map.get(zid).cloned().unwrap_or_default();
        zone_store.audit.insert(
            zid.clone(),
            ZoneAuditCacheEntry {
                scanned_utc: now_iso.to_owned(),
                duration_ms: z_dur_ms,
                c_free_gb: Some(c_free),
                r_free_gb: dev_drv_prefix.map(|_| r_free),
                usn_journal_id: c_usn_head.map(|u| u.journal_id),
                usn_next: c_usn_head.map(|u| u.next_usn),
                findings: z_items,
            },
        );
    }
    if !sel.scan_zone_ids.is_empty() {
        let _ = zone_store.save_atomic(out_dir);
    }
    let mut merged_items: Vec<AuditFinding> = Vec::new();
    for z in &zones {
        if z.uses_dev_drive && dev_drv_prefix.is_none() {
            continue;
        }
        if let Some(ent) = zone_store.audit.get(&z.id) {
            merged_items.extend(ent.findings.clone());
        } else if let Some(z_items) = scanned_map.get(&z.id) {
            merged_items.extend(z_items.clone());
        }
    }
    let mut summary = summarize_audit_findings(policy, merged_items);
    if let Some(m) = summary.totals.as_object_mut() {
        m.insert("zonesScanned".to_owned(), json!(sel.scan_zone_ids));
        m.insert("zonesCached".to_owned(), json!(sel.cached_zone_ids));
        m.insert("zonesDeferred".to_owned(), json!(sel.deferred_zone_ids));
        if !sel.skipped_by_cap.is_empty() {
            m.insert(
                "zonesSkippedByCapability".to_owned(),
                json!(sel.skipped_by_cap),
            );
        }
    }
    summary
}

pub(super) struct AuditHistoryInput<'a> {
    pub hist_path: &'a Path,
    pub log_dir: &'a Path,
    pub scope: AuditScope,
    pub policy: &'a Policy,
    pub hw: &'a HardwareSample,
    pub pt: &'a ProcessTelemetrySummary,
    pub now_utc: DateTime<Utc>,
    pub now_iso: &'a str,
    pub verdict: &'a str,
    pub c_free: f64,
    pub r_free: f64,
    pub m3_used: Option<f64>,
    pub oc_mb: f64,
    pub cleanable_gb: f64,
    pub agent_phys_gb: Option<f64>,
    pub pass_cnt: usize,
    pub tot_cnt: usize,
    pub warn_error_count: usize,
    pub is_focused_domain: bool,
}

pub(super) fn record_audit_history(input: &AuditHistoryInput<'_>) -> Option<Value> {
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
            &log_dir.join(maint_core::config::catalog::FILE_BOOT_SNAPSHOTS_JSONL),
            Some(&boot_payload),
            120,
            90,
        );
    }
    delta_since
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_triage_value(
    constraints: &[AuditConstraintRow],
    totals: &Value,
    sys_drv: &str,
    verdict: &str,
    pass_cnt: usize,
    tot_cnt: usize,
    inc_cnt: usize,
    cleanable_trigger_mb: u64,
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
            let bucket = match c.sev.as_ref() {
                "S4_CRITICAL" => "critical",
                "S3_HIGH" => "high",
                "S2_MEDIUM" => "medium",
                _ => "info",
            };
            *anom_counts.entry(bucket.to_owned()).or_insert(0) += 1;
            anomalies.push(json!({ "id": c.id, "sev": c.sev, "tier": c.tier, "detail": c.detail }));
        }
    }
    let next_actions = super::triage::build_next_actions_with_threshold(
        constraints,
        totals,
        sys_drv,
        cleanable_trigger_mb,
    );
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
