mod blindspot;
mod cargo_venv;
mod finding_helpers;
mod system_probes;

pub use crate::json_extract::AuditFinding;
pub use blindspot::{is_orphan_app_candidate, scan_blind_spot_dirs};
pub use cargo_venv::collect_dev_stale_venvs;
use cargo_venv::collect_dev_workspace_cargo_zone;
use system_probes::collect_os_temp_zone;
pub use system_probes::{
    collect_multi_version_app_dirs, parse_dism_component_store_recommendation,
    parse_human_size_bytes, probe_driver_store_stale, probe_installer_orphans,
    probe_winsxs_dism_reclaimable,
};

use crate::clean_catalog::{
    CleanRuleApproval, build_host_path_env, collect_blindspot_skip_names,
    effective_recognition_zones, effective_registered_rules_with_overrides,
    resolve_rule_origin_opt,
};
use crate::probe_engine::{AuditFindingProjCtx, evaluate_registered_rule_host};
pub(in crate::audit_findings) use finding_helpers::{
    DirStatsSessionGuard, FindingInput, dir_finding_bytes, dir_stats_session_cached, make_finding,
};
use finding_helpers::{collect_agent_store_zone, collect_dangling_reparse_zone};
use maint_core::config::Policy;
use maint_core::math::bytes_to_gb;
use maint_core::rules::{ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE, ZONE_OS_TEMP};
use maint_core::{FastHashMap, FastHashSet, ProbeProjection};
use maint_win32::memory_pdh::ProcessTableSoA;
use rayon::prelude::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct FindingsSummary {
    pub totals: Value,
    pub findings: Vec<AuditFinding>,
}

// (re-exports consolidated at top of audit_findings/mod.rs)

#[derive(Default)]
pub(super) struct ZoneBuckets {
    builtin: [Vec<AuditFinding>; 4],
    extra: BTreeMap<String, Vec<AuditFinding>>,
}

impl ZoneBuckets {
    #[inline]
    fn builtin_slot(zone_id: &str) -> Option<usize> {
        match zone_id {
            ZONE_OS_TEMP => Some(0),
            ZONE_DEV_DRIVE => Some(1),
            ZONE_AI_AGENTS => Some(2),
            ZONE_CACHES_BLINDSPOT => Some(3),
            _ => None,
        }
    }

    #[inline]
    pub(super) fn push(&mut self, zone_id: &str, f: AuditFinding) {
        if let Some(slot) = Self::builtin_slot(zone_id) {
            self.builtin[slot].push(f);
        } else {
            self.extra.entry(zone_id.to_owned()).or_default().push(f);
        }
    }

    pub(super) fn extend(&mut self, zone_id: &str, items: impl IntoIterator<Item = AuditFinding>) {
        if let Some(slot) = Self::builtin_slot(zone_id) {
            self.builtin[slot].extend(items);
        } else {
            self.extra
                .entry(zone_id.to_owned())
                .or_default()
                .extend(items);
        }
    }

    fn into_btree(mut self) -> BTreeMap<String, Vec<AuditFinding>> {
        let slots = [
            ZONE_OS_TEMP,
            ZONE_DEV_DRIVE,
            ZONE_AI_AGENTS,
            ZONE_CACHES_BLINDSPOT,
        ];
        for (idx, &zid) in slots.iter().enumerate() {
            let bucket = std::mem::take(&mut self.builtin[idx]);
            if !bucket.is_empty() {
                self.extra.insert(zid.to_owned(), bucket);
            }
        }
        self.extra
    }
}

/// Dynamic string-zoned findings scanner backing both built-in `ScanZone`s and custom registered zones.
#[must_use]
pub fn scan_audit_findings_dynamic(
    policy: &Policy,
    procs: &ProcessTableSoA,
    full_scan: bool,
    active_zone_ids: Option<&HashSet<String>>,
) -> (FindingsSummary, BTreeMap<String, Vec<AuditFinding>>) {
    scan_audit_findings_dynamic_in(policy, procs, full_scan, active_zone_ids, None)
}

/// Dynamic string-zoned findings scanner honoring `catalog-overrides.local.json` under `main_dir`.
#[must_use]
pub fn scan_audit_findings_dynamic_in(
    policy: &Policy,
    procs: &ProcessTableSoA,
    full_scan: bool,
    active_zone_ids: Option<&HashSet<String>>,
    main_dir: Option<&Path>,
) -> (FindingsSummary, BTreeMap<String, Vec<AuditFinding>>) {
    let by_zone =
        scan_audit_findings_by_zone_in(policy, procs, full_scan, active_zone_ids, main_dir);
    let total_len: usize = by_zone.values().map(Vec::len).sum();
    let mut items = Vec::with_capacity(total_len);
    for list in by_zone.values() {
        items.extend(list.iter().cloned());
    }
    (summarize_audit_findings(policy, items), by_zone)
}

/// Zero-duplicate-clone zone scanner returning findings grouped solely by zone id.
#[must_use]
pub fn scan_audit_findings_by_zone_in(
    policy: &Policy,
    procs: &ProcessTableSoA,
    full_scan: bool,
    active_zone_ids: Option<&HashSet<String>>,
    main_dir: Option<&Path>,
) -> BTreeMap<String, Vec<AuditFinding>> {
    let _dir_cache_guard = DirStatsSessionGuard::enter();
    let want_zone = |zid: &str| active_zone_ids.is_none_or(|s| s.contains(zid));
    let env = build_host_path_env(policy);
    let zones = effective_recognition_zones(policy);
    let clean_ov = main_dir.and_then(|dir| {
        maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(dir)
            .ok()
            .and_then(|s| s.catalog_overrides.clean_catalog.clone())
    });
    let mut rules = effective_registered_rules_with_overrides(policy, clean_ov.as_ref());
    rules.retain(|r| {
        if !want_zone(&r.zone_id) {
            return false;
        }
        if !full_scan && r.zone_id == ZONE_CACHES_BLINDSPOT && !r.lock_procs.is_empty() {
            return false;
        }
        if !maint_core::should_activate_rule_detect(r, &env, &|p| p.exists()) {
            return false;
        }
        if let Some(ref ori) = r.origin
            && let Some(p) = resolve_rule_origin_opt(ori, &env)
            && !p.exists()
        {
            return false;
        }
        true
    });

    let running = procs.collect_running_names_lower();
    let mut by_zone = ZoneBuckets::default();

    if want_zone(ZONE_OS_TEMP) {
        collect_os_temp_zone(policy, &mut by_zone);
    }

    let sys_drv = env.system_drive_prefix();
    let fallback_recycle_root = format!("{sys_drv}\\$Recycle.Bin");
    let rule_default_min_bytes = policy.thresholds.resolved_rule_default_min_mib() * 1_048_576;
    let report_only_tag = CleanRuleApproval::ReportOnly.as_str();
    let probed: Vec<(String, AuditFinding)> = crate::pool::run_in_default_bounded_pool(|| {
        rules
            .par_iter()
            .filter_map(|r| {
                let ev = evaluate_registered_rule_host(r, &env, policy, full_scan).ok()?;
                let b = ev.matched_physical_bytes;
                if b < r.min_report_bytes {
                    return None;
                }
                if let Some(trig_gb) = r.trigger_gb {
                    let b_gb = b as f64 / maint_core::math::BYTES_PER_GIB;
                    if b_gb < trig_gb
                        && !r.approval.eq_ignore_ascii_case(report_only_tag)
                        && b < rule_default_min_bytes
                    {
                        return None;
                    }
                }
                let locked = r.lock_procs.iter().any(|lp| {
                    if lp.bytes().any(|c| c.is_ascii_uppercase()) {
                        running.contains(lp.to_ascii_lowercase().as_str())
                    } else {
                        running.contains(lp.as_str())
                    }
                });
                let cleanable_eff = r.cleanable
                    && b > 0
                    && !ev.is_protected
                    && r.trigger_gb
                        .is_none_or(|tg| (b as f64 / maint_core::math::BYTES_PER_GIB) >= tg);
                Some((
                    r.zone_id.clone(),
                    r.project(
                        &ev,
                        &AuditFindingProjCtx {
                            cleanable_eff,
                            running_lock: locked,
                            fallback_recycle_root: fallback_recycle_root.clone(),
                        },
                    ),
                ))
            })
            .collect()
    });
    for (zid, f) in probed {
        by_zone.push(&zid, f);
    }

    if want_zone(ZONE_DEV_DRIVE) {
        collect_dev_workspace_cargo_zone(policy, env.dev_workspace(), &mut by_zone);
        if full_scan {
            by_zone.extend(ZONE_DEV_DRIVE, collect_dev_stale_venvs(policy));
        }
    }

    if full_scan && want_zone(ZONE_CACHES_BLINDSPOT) {
        by_zone.extend(
            ZONE_CACHES_BLINDSPOT,
            collect_multi_version_app_dirs(policy),
        );
    }

    if want_zone(ZONE_AI_AGENTS) {
        collect_agent_store_zone(policy, &env, main_dir, &mut by_zone);
    }

    if full_scan && want_zone(ZONE_CACHES_BLINDSPOT) {
        let home_dir = env.home().unwrap_or_else(|| Path::new(""));
        let user_data_dir = env.user_data().unwrap_or_else(|| Path::new(""));
        let user_config_dir = env.user_config().unwrap_or_else(|| Path::new(""));
        let known_skip_dyn = collect_blindspot_skip_names(&zones, &rules, &env);
        let skip_refs: FastHashSet<&str> = known_skip_dyn.iter().map(String::as_str).collect();
        let blind = scan_blind_spot_dirs(
            policy,
            home_dir,
            &user_data_dir.to_string_lossy(),
            &user_config_dir.to_string_lossy(),
            &skip_refs,
            main_dir,
        );
        by_zone.extend(ZONE_CACHES_BLINDSPOT, blind);
        collect_dangling_reparse_zone(policy, home_dir, user_data_dir, &mut by_zone);
    }

    if full_scan
        && want_zone(ZONE_OS_TEMP)
        && maint_core::privilege_port().is_elevated()
        && let Some(sys_root) = env.system_root()
    {
        if let Some(f) = probe_winsxs_dism_reclaimable(sys_root) {
            by_zone.push(ZONE_OS_TEMP, f);
        }
        if let Some(f) = probe_driver_store_stale(sys_root) {
            by_zone.push(ZONE_OS_TEMP, f);
        }
        if let Some(f) = probe_installer_orphans(sys_root) {
            by_zone.push(ZONE_OS_TEMP, f);
        }
    }

    for cm in crate::json_extract::execute_custom_measures_for_phase(policy, "probe", true, false) {
        let name = if cm.label.is_empty() {
            format!("CustomProbe: {}", cm.id)
        } else {
            format!("CustomProbe: {} ({})", cm.label, cm.id)
        };
        let note = if cm.output_excerpt.is_empty() {
            cm.status.clone()
        } else {
            format!("{}: {}", cm.status, cm.output_excerpt)
        };
        let zkey = if cm.zone_id.is_empty() {
            ZONE_CACHES_BLINDSPOT
        } else {
            cm.zone_id.as_str()
        };
        by_zone.push(
            zkey,
            make_finding(FindingInput {
                id: "custom.probe",
                name: &name,
                path: env.home().unwrap_or_else(|| Path::new("")),
                bytes: 0,
                approval: report_only_tag,
                elevate: false,
                cleanable: false,
                running_lock: false,
                note: &note,
            }),
        );
    }

    by_zone.into_btree()
}

#[must_use]
pub fn summarize_audit_findings(policy: &Policy, items: Vec<AuditFinding>) -> FindingsSummary {
    let dev_root_opt = policy.resolved_dev_drive();
    let mut cleanable_b = 0u64;
    let mut policy_sys_b = 0u64;
    let mut policy_dev_b = 0u64;
    let mut appr_b = 0u64;
    let mut seen_paths: FastHashMap<String, usize> = FastHashMap::default();

    let dev_prefix_low = dev_root_opt.as_ref().map(|p| {
        let mut s = p.to_string_lossy().to_ascii_lowercase();
        if !s.ends_with('\\') {
            s.push('\\');
        }
        s
    });
    let policy_approval_min = policy.thresholds.resolved_elevated_approval_threshold_gib();
    let policy_tag = CleanRuleApproval::PolicyRule.as_str();
    for f in &items {
        if f.cleanable && !f.running_lock {
            cleanable_b = cleanable_b.saturating_add(f.bytes);
        } else if f.approval == policy_tag {
            let p_low = f.path.to_ascii_lowercase();
            let cnt = seen_paths.entry(p_low.clone()).or_insert(0);
            *cnt += 1;
            if *cnt == 1 {
                if dev_prefix_low
                    .as_deref()
                    .is_some_and(|pref| p_low.starts_with(pref))
                {
                    policy_dev_b = policy_dev_b.saturating_add(f.bytes);
                } else {
                    policy_sys_b = policy_sys_b.saturating_add(f.bytes);
                }
            }
            if f.gb >= policy_approval_min {
                appr_b = appr_b.saturating_add(f.bytes);
            }
        }
    }

    let totals = json!({
        "cleanableBytes": cleanable_b,
        "cleanableGib": bytes_to_gb(cleanable_b, 2),
        "policyRuleSystemGib": bytes_to_gb(policy_sys_b, 2),
        "policyRuleDevDriveGib": bytes_to_gb(policy_dev_b, 2),
        "approvalRequiredGib": bytes_to_gb(appr_b, 2),
        "totalFindingsCount": items.len(),
    });
    FindingsSummary {
        totals,
        findings: items,
    }
}
