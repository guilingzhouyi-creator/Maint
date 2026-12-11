use super::hw_probe::{HardwareSample, ProcessTelemetrySummary};
use super::runner::{AuditConstraintRow, AuditOpts, AuditScope};
use crate::audit_findings::{
    scan_audit_findings_dynamic_in, summarize_audit_findings, AuditFinding, FindingsSummary,
};
use crate::clean_catalog::effective_recognition_zones;
use crate::logs::save_maint_boot_snapshot_entry;
use crate::scan_zones::{
    build_usn_dirty_zone_mask, resolve_system_usn_dirty_prefixes, ScanZoneCacheStore,
    ZoneAuditCacheEntry, ZoneProbeInput,
};
#[cfg(feature = "sqlite-sessions")]
use crate::sessions_pipeline::{run_unified_pipeline, UnifiedPipelineOpts};
use chrono::{DateTime, Utc};
use maint_core::config::Policy;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use maint_core::store::RollingStore;
use maint_core::sync::read_json_no_bom;
use maint_win32::filesystem_ntfs::{query_drive_free_gb, VolumeSpaceInfo};
use maint_win32::memory_pdh::{query_power_and_idle_status, ProcessTableSoA};
use maint_win32::sync::with_named_mutex;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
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

#[inline]
fn expand_adapter_store_path(raw: &str, home: &Path) -> PathBuf {
    maint_core::expand_home_and_env(raw, home)
}

pub(super) fn measure_agent_sqlite_db_mb(
    policy: &Policy,
    main_dir: &Path,
    home: &Path,
    is_focused_domain: bool,
) -> f64 {
    if is_focused_domain {
        return 0.0;
    }
    let roam_app = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
    let adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        home,
        &roam_app,
        Some(main_dir),
    );
    let mut total_bytes = 0u64;
    for ad in &adapters {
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
            mode: "audit",
            home,
            out_dir,
            policy_cfg: &policy.agent_storage_governance,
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
    pub volumes: &'a [VolumeSpaceInfo],
    pub procs: &'a ProcessTableSoA,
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
        volumes,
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
            volumes
                .iter()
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
    let c_full = policy.thresholds.resolved_m1_full_gb();
    let emergency = c_free < c_full || dev_red;
    let force_all = opts.scope == AuditScope::Full || opts.all_zones;
    let zones = effective_recognition_zones(policy);
    let vol_drives: Vec<String> = volumes.iter().map(|v| v.drive.clone()).collect();
    let vol_usn_heads = crate::scan_zones::resolve_volume_usn_heads(
        &vol_drives,
        &policy.resolved_system_drive(),
        out_dir,
    );
    let sys_usn_head = vol_usn_heads
        .get(&crate::scan_zones::normalize_volume_usn_key(
            &policy.resolved_system_drive(),
        ))
        .copied()
        .or_else(|| {
            crate::scan_zones::resolve_system_usn_head(&policy.resolved_system_drive(), out_dir)
        });
    let dirty_prefixes = resolve_system_usn_dirty_prefixes(out_dir);
    let dirty_zone_mask = build_usn_dirty_zone_mask(&dirty_prefixes, policy);
    let sel = crate::scan_zones::select_dynamic_zones_with_dirty_prefixes_and_volumes(
        &zone_store.audit,
        &mut zone_store.next_audit_cursor,
        &zones,
        None,
        &ZoneProbeInput {
            cfg: &policy.scan_zones,
            now_utc,
            system_free_gb: c_free,
            dev_free_gb: dev_drv_prefix.map(|_| r_free),
            force_all,
            emergency,
            defer_heavy,
            has_dev_drive: dev_drv_prefix.is_some(),
            system_usn_head: sys_usn_head,
        },
        &crate::scan_zones::DynamicZoneSignals {
            dirty_zone_mask,
            dirty_prefixes: &dirty_prefixes,
            volume_usn_heads: Some(&vol_usn_heads),
        },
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
        scan_audit_findings_dynamic_in(
            policy,
            procs,
            opts.scope == AuditScope::Full,
            Some(&active_set),
            Some(opts.main_dir),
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
                system_free_gb: Some(c_free),
                dev_free_gb: dev_drv_prefix.map(|_| r_free),
                usn_journal_id: sys_usn_head.map(|u| u.journal_id),
                usn_next: sys_usn_head.map(|u| u.next_usn),
                usn_lowest_valid: sys_usn_head.map(|u| u.lowest_valid_usn),
                volume_usn_heads: vol_usn_heads.clone(),
                findings: z_items,
                ..Default::default()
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
    pub main_dir: &'a Path,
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
        main_dir,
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
    #[derive(Default, Serialize, serde::Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    struct PrevHistoryRow {
        ts: String,
        verdict: String,
        system_free_gb: Option<f64>,
        dev_free_gb: Option<f64>,
        wsl_gb: Option<f64>,
        m5_mb: Option<f64>,
        cleanable_gb: Option<f64>,
        mem_used_gb: Option<f64>,
        commit_pct: Option<f64>,
        non_paged_gb: Option<f64>,
    }

    let lp = maint_core::cached_logging_policy(main_dir);
    let hist_store: RollingStore<PrevHistoryRow> =
        RollingStore::new(hist_path, lp.history_metrics_max_rows.max(1));
    let prev_hist: Option<PrevHistoryRow> = hist_store.read_tail(1).pop();
    #[derive(Serialize)]
    struct HistoryMetricDelta {
        #[serde(rename = "previousAt")]
        previous_at: String,
        #[serde(rename = "hoursElapsed")]
        hours_elapsed: f64,
        #[serde(rename = "previousVerdict")]
        previous_verdict: String,
        #[serde(rename = "m1DeltaGb")]
        m1_delta_gb: Option<f64>,
        #[serde(rename = "devFreeDeltaGb")]
        dev_free_delta_gb: Option<f64>,
        #[serde(rename = "m3DeltaGb")]
        m3_delta_gb: Option<f64>,
        #[serde(rename = "m5DeltaMb")]
        m5_delta_mb: Option<f64>,
        #[serde(rename = "cleanableDeltaGb")]
        cleanable_delta_gb: Option<f64>,
        #[serde(rename = "memUsedDeltaGb")]
        mem_used_delta_gb: Option<f64>,
        #[serde(rename = "commitDeltaPct")]
        commit_delta_pct: Option<f64>,
        #[serde(rename = "nonPagedDeltaGb")]
        non_paged_delta_gb: Option<f64>,
    }

    #[derive(Serialize)]
    struct HistoryMetricRow<'a> {
        ts: &'a str,
        scope: &'a str,
        verdict: &'a str,
        #[serde(rename = "systemFreeGb")]
        system_free_gb: f64,
        #[serde(rename = "devFreeGb")]
        dev_free_gb: f64,
        #[serde(rename = "wslGb")]
        wsl_gb: Option<f64>,
        #[serde(rename = "m5Mb")]
        m5_mb: f64,
        #[serde(rename = "memUsedGb")]
        mem_used_gb: f64,
        #[serde(rename = "nonPagedGb")]
        non_paged_gb: f64,
        #[serde(rename = "commitPct")]
        commit_pct: f64,
        #[serde(rename = "coreBootPrivGb")]
        core_boot_priv_gb: f64,
        #[serde(rename = "earlyAppPrivGb")]
        early_app_priv_gb: f64,
        #[serde(rename = "bootWinPrivGb")]
        boot_win_priv_gb: f64,
        #[serde(rename = "cleanableGb")]
        cleanable_gb: f64,
        #[serde(rename = "agentPhysGb")]
        agent_phys_gb: Option<f64>,
        #[serde(rename = "conPass")]
        con_pass: usize,
        #[serde(rename = "conTot")]
        con_tot: usize,
        #[serde(rename = "warnErr24h")]
        warn_err_24h: usize,
    }

    let delta_since = prev_hist.as_ref().and_then(|p| {
        let hrs = parse_utc_flex(&p.ts)
            .map(|dt| round_n((now_utc - dt).num_seconds() as f64 / 3600.0, 1))
            .unwrap_or(0.0);
        let delta = HistoryMetricDelta {
            previous_at: p.ts.clone(),
            hours_elapsed: hrs,
            previous_verdict: p.verdict.clone(),
            m1_delta_gb: p.system_free_gb.map(|v| round_n(c_free - v, 2)),
            dev_free_delta_gb: p.dev_free_gb.map(|v| round_n(r_free - v, 2)),
            m3_delta_gb: m3_used.and_then(|m3| p.wsl_gb.map(|v| round_n(m3 - v, 2))),
            m5_delta_mb: p.m5_mb.map(|v| round_n(oc_mb - v, 1)),
            cleanable_delta_gb: p.cleanable_gb.map(|v| round_n(cleanable_gb - v, 2)),
            mem_used_delta_gb: p.mem_used_gb.map(|v| round_n(hw.os_mem.used_gb - v, 2)),
            commit_delta_pct: p.commit_pct.map(|v| round_n(hw.os_mem.commit_pct - v, 1)),
            non_paged_delta_gb: p
                .non_paged_gb
                .map(|v| round_n(hw.os_mem.non_paged_gb - v, 2)),
        };
        serde_json::to_value(delta).ok()
    });

    let hist_row = HistoryMetricRow {
        ts: now_iso,
        scope: scope.as_str(),
        verdict,
        system_free_gb: c_free,
        dev_free_gb: r_free,
        wsl_gb: m3_used,
        m5_mb: oc_mb,
        mem_used_gb: hw.os_mem.used_gb,
        non_paged_gb: hw.os_mem.non_paged_gb,
        commit_pct: hw.os_mem.commit_pct,
        core_boot_priv_gb: pt.core_boot_gb,
        early_app_priv_gb: pt.early_app_gb,
        boot_win_priv_gb: round_n(pt.core_boot_gb + pt.early_app_gb, 2),
        cleanable_gb,
        agent_phys_gb,
        con_pass: pass_cnt,
        con_tot: tot_cnt,
        warn_err_24h: warn_error_count,
    };
    let hist_lock = hist_store.lock_key();
    let _ = with_named_mutex(&hist_lock, 1500, || {
        hist_store.append_serialized_capped(&hist_row)
    });

    if !is_focused_domain {
        let boot_payload =
            crate::shared::build_boot_snapshot_payload(&crate::shared::BootSnapshotInput {
                policy,
                procs: &hw.procs_soa,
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
            lp.boot_snapshots_max_rows.max(1),
            lp.boot_snapshot_keep_days.max(1),
        );
    }
    delta_since
}

pub(super) struct AuditTriageInput<'a> {
    pub constraints: &'a [AuditConstraintRow],
    pub totals: &'a Value,
    pub sys_drv: &'a str,
    pub verdict: &'a str,
    pub pass_cnt: usize,
    pub tot_cnt: usize,
    pub inc_cnt: usize,
    pub cleanable_trigger_mb: u64,
}

pub(super) fn build_triage_value(input: AuditTriageInput<'_>) -> Value {
    let AuditTriageInput {
        constraints,
        totals,
        sys_drv,
        verdict,
        pass_cnt,
        tot_cnt,
        inc_cnt,
        cleanable_trigger_mb,
    } = input;
    #[derive(Default, Serialize)]
    struct AnomalyCounts {
        critical: usize,
        high: usize,
        medium: usize,
        info: usize,
    }

    #[derive(Serialize)]
    struct TriageAnomalyRow<'a> {
        id: &'a str,
        sev: &'a str,
        tier: &'a str,
        detail: &'a str,
    }

    #[derive(Serialize)]
    struct TriageReport<'a> {
        verdict: &'a str,
        #[serde(rename = "constraintsPass")]
        constraints_pass: usize,
        #[serde(rename = "constraintsTot")]
        constraints_tot: usize,
        #[serde(rename = "anomalyCounts")]
        anomaly_counts: AnomalyCounts,
        anomalies: Vec<TriageAnomalyRow<'a>>,
        constraints: &'a [AuditConstraintRow],
        #[serde(rename = "incidentBundles")]
        incident_bundles: usize,
        #[serde(rename = "actionCount")]
        action_count: usize,
        #[serde(rename = "nextActions")]
        next_actions: Vec<Value>,
    }

    let mut anom_counts = AnomalyCounts::default();
    let mut anomalies = Vec::new();
    for c in constraints {
        if !c.pass {
            match c.sev.as_ref() {
                "S4_CRITICAL" => anom_counts.critical += 1,
                "S3_HIGH" => anom_counts.high += 1,
                "S2_MEDIUM" => anom_counts.medium += 1,
                _ => anom_counts.info += 1,
            }
            anomalies.push(TriageAnomalyRow {
                id: &c.id,
                sev: &c.sev,
                tier: &c.tier,
                detail: &c.detail,
            });
        }
    }
    let next_actions = super::triage::build_next_actions_with_threshold(
        constraints,
        totals,
        sys_drv,
        cleanable_trigger_mb,
    );
    let triage = TriageReport {
        verdict,
        constraints_pass: pass_cnt,
        constraints_tot: tot_cnt,
        anomaly_counts: anom_counts,
        anomalies,
        constraints,
        incident_bundles: inc_cnt,
        action_count: next_actions.len(),
        next_actions,
    };
    serde_json::to_value(triage).unwrap_or(Value::Null)
}
