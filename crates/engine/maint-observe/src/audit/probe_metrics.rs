pub(super) use super::history_triage::{
    AuditHistoryInput, AuditTriageInput, BuiltHistoryPayloads, build_triage_value,
    compute_audit_history_payloads,
};
use super::runner::{AuditOpts, AuditScope};
use crate::audit_findings::{
    AuditFinding, FindingsSummary, scan_audit_findings_by_zone_in, summarize_audit_findings,
};
use crate::clean_catalog::effective_recognition_zones;
use crate::scan_zones::{
    ScanZoneCacheStore, ZoneAuditCacheEntry, ZoneProbeInput, build_usn_dirty_zone_mask,
    resolve_system_usn_dirty_prefixes,
};
use maint_core::UtcTimestamp;
use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_core::sync::read_json_no_bom;
use maint_win32::filesystem_ntfs::{VolumeSpaceInfo, query_drive_free_gb};
use maint_win32::memory_pdh::{ProcessTableSoA, query_power_and_idle_status};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EmptyTotals {
    cleanable_bytes: u64,
    cleanable_gib: f64,
    policy_rule_system_gib: f64,
    policy_rule_dev_drive_gib: f64,
    approval_required_gib: f64,
    total_findings_count: usize,
}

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
    let sys_vol = volumes
        .iter()
        .find(|v| v.drive.eq_ignore_ascii_case(sys_drv));
    let dev_vol =
        dev_drv_prefix.and_then(|drv| volumes.iter().find(|v| v.drive.eq_ignore_ascii_case(drv)));
    let sys_free = sys_vol
        .map(|v| v.free_gb)
        .unwrap_or_else(|| query_drive_free_gb(sys_drv).unwrap_or(0.0));
    let sys_used = sys_vol
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);
    let dev_free = dev_vol
        .map(|v| v.free_gb)
        .or_else(|| dev_drv_prefix.and_then(query_drive_free_gb))
        .unwrap_or(0.0);
    let dev_used = dev_vol
        .map(|v| round_n(v.size_gb - v.free_gb, 2))
        .unwrap_or(0.0);
    (sys_free, sys_used, dev_free, dev_used)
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
    let roam_app = maint_core::host_user_dirs().config_dir;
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

/// Optional session refresh callback injected by `maint-remediate` for `AuditScope::Full`.
pub type SessionAuditRefreshFn = fn(&Policy, &Path, &Path, &Path);

static SESSION_AUDIT_REFRESHER: std::sync::OnceLock<SessionAuditRefreshFn> =
    std::sync::OnceLock::new();

/// Register the full-audit session refresh callback.
pub fn register_session_audit_refresher(hook: SessionAuditRefreshFn) {
    let _ = SESSION_AUDIT_REFRESHER.set(hook);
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
    if opts.scope == AuditScope::Full
        && let Some(refresh) = SESSION_AUDIT_REFRESHER.get()
    {
        refresh(policy, opts.main_dir, home, out_dir);
    }
    read_json_no_bom(&sess_json_p).ok()
}

pub(super) struct ResolveFindingsInput<'a> {
    pub opts: &'a AuditOpts<'a>,
    pub policy: &'a Policy,
    pub out_dir: &'a Path,
    pub now_utc: UtcTimestamp,
    pub now_iso: &'a str,
    pub c_free: f64,
    pub r_free: f64,
    pub dev_drv_prefix: Option<&'a str>,
    pub volumes: &'a [VolumeSpaceInfo],
    pub procs: &'a ProcessTableSoA,
    pub is_focused_domain: bool,
}

/// Pure read-only zone finding evaluation: returns `(FindingsSummary, Option<ScanZoneCacheStore>)` so callers in `maint-ops`/`maint-remediate` may persist updated caches without disk writes inside `maint-observe`.
pub(super) fn resolve_findings_summary(
    input: &ResolveFindingsInput<'_>,
) -> (FindingsSummary, Option<ScanZoneCacheStore>) {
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
        return (
            FindingsSummary {
                totals: maint_core::to_json_value(EmptyTotals {
                    cleanable_bytes: 0,
                    cleanable_gib: 0.0,
                    policy_rule_system_gib: 0.0,
                    policy_rule_dev_drive_gib: 0.0,
                    approval_required_gib: 0.0,
                    total_findings_count: 0,
                })
                .unwrap_or(Value::Null),
                findings: Vec::new(),
            },
            None,
        );
    }

    let mut zone_store = ScanZoneCacheStore::load(out_dir);
    let pwr_idle = query_power_and_idle_status();
    let defer_heavy = (policy.scan_zones.defer_on_battery && !pwr_idle.on_ac_power)
        || (policy.scan_zones.defer_on_active_fullscreen && pwr_idle.foreground_fullscreen);
    let r_size_opt = (policy.autogc.normalized_watermark_mode() == "pct")
        .then(|| {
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
        })
        .flatten();
    let dev_red = dev_drv_prefix.is_some()
        && crate::json_extract::evaluate_dev_watermark(Some(r_free), r_size_opt, &policy.autogc)
            == "RED";
    let sys_critical = policy.thresholds.resolved_system_volume_free_critical_gib();
    let emergency = c_free < sys_critical || dev_red;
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
    let mut scanned_map = if active_set.is_empty() {
        BTreeMap::new()
    } else {
        scan_audit_findings_by_zone_in(
            policy,
            procs,
            opts.scope == AuditScope::Full,
            Some(&active_set),
            Some(opts.main_dir),
        )
    };
    let z_dur_ms = zone_sw.elapsed().as_millis() as u64;
    for zid in &sel.scan_zone_ids {
        let z_items = scanned_map.remove(zid).unwrap_or_default();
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
    let updated_zone_store = (!sel.scan_zone_ids.is_empty()).then_some(zone_store);

    let mut merged_items: Vec<AuditFinding> = Vec::new();
    let store_ref = updated_zone_store.as_ref();
    for z in &zones {
        if z.uses_dev_drive && dev_drv_prefix.is_none() {
            continue;
        }
        if let Some(ent) = store_ref.and_then(|s| s.audit.get(&z.id)) {
            merged_items.extend(ent.findings.clone());
        } else if let Some(z_items) = scanned_map.get(&z.id) {
            merged_items.extend(z_items.clone());
        }
    }
    let mut summary = summarize_audit_findings(policy, merged_items);
    if let Some(m) = summary.totals.as_object_mut() {
        m.insert(
            "zonesScanned".to_owned(),
            maint_core::to_json_value(&sel.scan_zone_ids).unwrap_or(Value::Null),
        );
        m.insert(
            "zonesCached".to_owned(),
            maint_core::to_json_value(&sel.cached_zone_ids).unwrap_or(Value::Null),
        );
        m.insert(
            "zonesDeferred".to_owned(),
            maint_core::to_json_value(&sel.deferred_zone_ids).unwrap_or(Value::Null),
        );
        if !sel.skipped_by_cap.is_empty() {
            m.insert(
                "zonesSkippedByCapability".to_owned(),
                maint_core::to_json_value(&sel.skipped_by_cap).unwrap_or(Value::Null),
            );
        }
    }
    (summary, updated_zone_store)
}
