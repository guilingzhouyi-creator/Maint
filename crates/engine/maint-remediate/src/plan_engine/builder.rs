use maint_core::config::Policy;
use maint_core::config::catalog::{self, ACCESS_TIER_REVERSIBLE_LOCAL};
use maint_core::error::{MaintError, Result};
use maint_core::sync::sha256_json_canonical;
use maint_core::{OutPaths, TimeDelta, UtcTimestamp, is_safe_op_id};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::autogc::{AutoGcOpts, run_auto_gc};
use crate::clean::{CleanOpts, run_clean};
use crate::dedup::{DedupExecutionMode, DedupOpts, run_dedup};

use super::sessions::append_session_plan_steps;
use super::{
    PLAN_KIND_NTFS_HARDLINK_DEDUP, PLAN_KIND_QUARANTINE_CLEAN, PLAN_KIND_REFS_CLONE_DEDUP,
    PLAN_KIND_SEAL_COLD_ARCHIVE,
};

pub const PLAN_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_TTL_MINUTES: i64 = catalog::DEFAULT_PLAN_TTL_MINUTES;

pub use maint_core::platform_dto::PlanTarget;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanStep {
    #[serde(rename = "stepId")]
    pub step_id: String,
    pub kind: String,
    pub tier: String,
    #[serde(rename = "actionId")]
    pub action_id: String,
    #[serde(rename = "targetPath")]
    pub target_path: String,
    #[serde(rename = "estimatedMb")]
    pub estimated_mb: f64,
    #[serde(rename = "safeAuto")]
    pub safe_auto: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintPlan {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "planId")]
    pub plan_id: String,
    #[serde(rename = "createdAtUtc")]
    pub created_at_utc: String,
    #[serde(rename = "expiresAtUtc")]
    pub expires_at_utc: String,
    #[serde(rename = "maintHome")]
    pub maint_home: String,
    #[serde(rename = "outDir")]
    pub out_dir: String,
    pub target: String,
    pub steps: Vec<PlanStep>,
    #[serde(rename = "fingerprintSha256")]
    pub fingerprint_sha256: String,
}

#[derive(Serialize)]
pub struct PlanFingerprintPayload<'a> {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "planId")]
    pub plan_id: &'a str,
    #[serde(rename = "createdAtUtc")]
    pub created_at_utc: &'a str,
    #[serde(rename = "expiresAtUtc")]
    pub expires_at_utc: &'a str,
    #[serde(rename = "maintHome")]
    pub maint_home: &'a str,
    #[serde(rename = "outDir")]
    pub out_dir: &'a str,
    pub target: &'a str,
    pub steps: &'a [PlanStep],
}

/// Stream canonical JSON payload straight into `Sha256Writer` via `&mut dyn Write` (zero full-JSON String allocation).
pub fn compute_plan_fingerprint_sha256(payload: &PlanFingerprintPayload<'_>) -> Result<String> {
    Ok(sha256_json_canonical(payload)?)
}

#[must_use]
pub fn quarantine_root(out_dir: &Path, plan_id: &str) -> PathBuf {
    OutPaths::new(out_dir).quarantine_dir().join(plan_id)
}

/// Optional filters for building remediation and session lifecycle plans.
pub struct PlanBuildOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub target: PlanTarget,
    pub categories: &'a [String],
    pub max_temp_days: i64,
    pub include_cold_seal: Option<bool>,
    pub reclaim_categories: &'a [String],
    pub only_zones: &'a [String],
    pub all_zones: bool,
    pub dedup_root: Option<&'a Path>,
    pub dedup_min_kb: Option<u64>,
    pub dedup_mode: Option<&'a str>,
}

/// Build an immutable, fingerprinted, short-TTL remediation plan without side effects.
pub fn build_plan_from_scan(
    main_dir: &Path,
    out_dir: &Path,
    target: PlanTarget,
    categories: &[String],
    max_temp_days: i64,
) -> Result<MaintPlan> {
    build_plan_from_scan_opts(&PlanBuildOpts {
        main_dir,
        out_dir,
        target,
        categories,
        max_temp_days,
        include_cold_seal: None,
        reclaim_categories: &[],
        only_zones: &[],
        all_zones: false,
        dedup_root: None,
        dedup_min_kb: None,
        dedup_mode: None,
    })
}

/// Build an immutable remediation plan with full session/tier options.
pub fn build_plan_from_scan_opts(opts: &PlanBuildOpts<'_>) -> Result<MaintPlan> {
    let main_dir = opts.main_dir;
    let out_dir = opts.out_dir;
    let target = opts.target;
    let categories = opts.categories;
    let max_temp_days = opts.max_temp_days;
    let policy = maint_core::global_policy_pool()
        .snapshot_for(main_dir)?
        .policy;
    let now = UtcTimestamp::now();
    let plan_id = format!("plan-{}-{}", now.to_compact_iso(), std::process::id());
    let mut steps = Vec::new();
    let mut next_idx = 1usize;

    if matches!(target, PlanTarget::Clean | PlanTarget::All) {
        let cats = if categories.is_empty() {
            maint_observe::clean_catalog::all_reversible_clean_categories(&policy)
        } else {
            categories.to_vec()
        };
        let rep = run_clean(CleanOpts {
            main_dir,
            out_dir_override: Some(out_dir),
            categories: cats,
            paths: Vec::new(),
            approve: false,
            max_temp_days,
            include_wsl: false,
        })?;
        for act in rep.actions {
            if act.before_mb <= 0.0 {
                continue;
            }
            let p = Path::new(&act.target);
            if policy.ensure_safe_to_delete_tree(p).is_err() {
                continue;
            }
            steps.push(PlanStep {
                step_id: format!("S{next_idx:03}"),
                kind: PLAN_KIND_QUARANTINE_CLEAN.to_owned(),
                tier: ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
                action_id: act.category,
                target_path: act.target,
                estimated_mb: act.before_mb,
                safe_auto: true,
            });
            next_idx += 1;
        }
    }

    if matches!(target, PlanTarget::Autogc | PlanTarget::All) {
        let mut plan_ag = AutoGcOpts::new(main_dir);
        plan_ag.out_dir_override = Some(out_dir);
        plan_ag.dry_run = true;
        plan_ag.ignore_boot_quiet = true;
        plan_ag.only_zone_ids = opts.only_zones.to_vec();
        plan_ag.all_zones = opts.all_zones;
        let ag = run_auto_gc(&plan_ag)?;
        for cand in ag.candidates {
            if !cand.safe_auto || cand.locked || cand.reclaimable_bytes == 0 {
                continue;
            }
            if cand.action_kind != "RemoveDir" {
                continue;
            }
            let p = Path::new(&cand.path);
            if policy.ensure_safe_to_delete_tree(p).is_err() {
                continue;
            }
            steps.push(PlanStep {
                step_id: format!("S{next_idx:03}"),
                kind: PLAN_KIND_QUARANTINE_CLEAN.to_owned(),
                tier: ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
                action_id: cand.id,
                target_path: cand.path,
                estimated_mb: cand.reclaimable_mb,
                safe_auto: true,
            });
            next_idx += 1;
        }
    }

    if matches!(target, PlanTarget::Dedup | PlanTarget::All) {
        let scan_root_opt = opts
            .dedup_root
            .map(Path::to_path_buf)
            .or_else(|| policy.resolved_dev_drive())
            .or_else(|| {
                (target == PlanTarget::Dedup).then(|| {
                    policy
                        .autogc
                        .immutable_dedup_roots
                        .first()
                        .map(|r| PathBuf::from(maint_core::config::expand_env_vars(r.trim())))
                        .unwrap_or_else(|| main_dir.to_path_buf())
                })
            });
        if let Some(scan_root) = scan_root_opt.filter(|p| p.is_dir()) {
            let min_kb = opts.dedup_min_kb.unwrap_or(256).max(1);
            let want_mode = DedupExecutionMode::from_str_opt(opts.dedup_mode);
            if let Ok(drep) = run_dedup(
                &policy,
                &DedupOpts {
                    root: scan_root,
                    min_kb,
                    refs_clone: false,
                    execution_mode: DedupExecutionMode::DryRun,
                    dry_run: true,
                    ignore_hw_guard: false,
                    cache_dir: Some(OutPaths::new(out_dir).state_dir()),
                    ..Default::default()
                },
            ) {
                let allow_ntfs = !drep.is_refs_volume
                    && (want_mode == DedupExecutionMode::NtfsImmutableHardlink
                        || (want_mode == DedupExecutionMode::AutoByVolume
                            && !policy.autogc.immutable_dedup_roots.is_empty()));
                if drep.is_refs_volume || allow_ntfs {
                    let kind = if drep.is_refs_volume {
                        PLAN_KIND_REFS_CLONE_DEDUP
                    } else {
                        PLAN_KIND_NTFS_HARDLINK_DEDUP
                    };
                    let protected_trie = policy.compiled_protected_trie();
                    for grp in drep.groups {
                        let Some(src_path) = grp.paths.first() else {
                            continue;
                        };
                        if protected_trie.contains_or_is_descendant(Path::new(src_path)) {
                            continue;
                        }
                        let file_mb =
                            ((grp.file_bytes as f64 / 1_048_576.0) * 100.0).round() / 100.0;
                        for dup_path in grp.paths.iter().skip(1) {
                            if protected_trie.contains_or_is_descendant(Path::new(dup_path)) {
                                continue;
                            }
                            steps.push(PlanStep {
                                step_id: format!("S{next_idx:03}"),
                                kind: kind.to_owned(),
                                tier: ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
                                action_id: src_path.clone(),
                                target_path: dup_path.clone(),
                                estimated_mb: file_mb.max(0.01),
                                safe_auto: drep.is_refs_volume,
                            });
                            next_idx += 1;
                        }
                    }
                }
            }
        }
    }

    if matches!(target, PlanTarget::Sessions | PlanTarget::All) {
        append_session_plan_steps(
            main_dir,
            out_dir,
            &policy,
            opts.include_cold_seal,
            opts.reclaim_categories,
            &mut steps,
            &mut next_idx,
        );
    }

    let created_at_utc = now.to_rfc3339();
    let expires_at_utc = (now + TimeDelta::minutes(DEFAULT_TTL_MINUTES)).to_rfc3339();
    let maint_home_str = main_dir.display().to_string();
    let out_dir_str = out_dir.display().to_string();
    let target_str = target.as_str().to_owned();
    let fingerprint_sha256 = compute_plan_fingerprint_sha256(&PlanFingerprintPayload {
        schema_version: PLAN_SCHEMA_VERSION,
        plan_id: &plan_id,
        created_at_utc: &created_at_utc,
        expires_at_utc: &expires_at_utc,
        maint_home: &maint_home_str,
        out_dir: &out_dir_str,
        target: &target_str,
        steps: &steps,
    })?;
    Ok(MaintPlan {
        schema_version: PLAN_SCHEMA_VERSION,
        plan_id,
        created_at_utc,
        expires_at_utc,
        maint_home: maint_home_str,
        out_dir: out_dir_str,
        target: target_str,
        steps,
        fingerprint_sha256,
    })
}

pub fn load_and_validate_plan(plan_path: &Path) -> Result<(MaintPlan, Policy)> {
    let raw = fs::read_to_string(plan_path).map_err(|source| MaintError::IoPath {
        path: plan_path.to_path_buf(),
        source,
    })?;
    let clean = maint_core::strip_utf8_bom(&raw);
    let plan: MaintPlan = maint_core::from_json_bytes(clean.as_bytes())?;
    if plan.schema_version != PLAN_SCHEMA_VERSION {
        return Err(MaintError::InvalidConfig(format!(
            "unsupported plan schemaVersion {}",
            plan.schema_version
        )));
    }
    if !is_safe_op_id(&plan.plan_id) {
        return Err(MaintError::InvalidConfig(format!(
            "disallowed planId `{}`",
            plan.plan_id
        )));
    }
    let expected_fp = compute_plan_fingerprint_sha256(&PlanFingerprintPayload {
        schema_version: plan.schema_version,
        plan_id: &plan.plan_id,
        created_at_utc: &plan.created_at_utc,
        expires_at_utc: &plan.expires_at_utc,
        maint_home: &plan.maint_home,
        out_dir: &plan.out_dir,
        target: &plan.target,
        steps: &plan.steps,
    })?;
    if !plan.fingerprint_sha256.eq_ignore_ascii_case(&expected_fp) {
        return Err(MaintError::InvalidConfig(
            "plan fingerprint mismatch (plan modified)".to_owned(),
        ));
    }
    let exp_dt = maint_core::parse_rfc3339(&plan.expires_at_utc).ok_or_else(|| {
        MaintError::InvalidConfig(format!("invalid expiresAtUtc `{}`", plan.expires_at_utc))
    })?;
    if UtcTimestamp::now() > exp_dt {
        return Err(MaintError::InvalidConfig(format!(
            "plan `{}` expired at {}",
            plan.plan_id, plan.expires_at_utc
        )));
    }
    for s in &plan.steps {
        if !matches!(
            s.kind.as_str(),
            PLAN_KIND_QUARANTINE_CLEAN
                | super::PLAN_KIND_LZX_COMPRESS
                | super::PLAN_KIND_XPRESS4K_COMPRESS
                | PLAN_KIND_REFS_CLONE_DEDUP
                | PLAN_KIND_NTFS_HARDLINK_DEDUP
                | PLAN_KIND_SEAL_COLD_ARCHIVE
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "disallowed plan step kind `{}`",
                s.kind
            )));
        }
        if !is_safe_op_id(&s.step_id) {
            return Err(MaintError::InvalidConfig(format!(
                "disallowed stepId `{}`",
                s.step_id
            )));
        }
    }
    let policy = (*maint_core::global_policy_pool()
        .snapshot_for(Path::new(&plan.maint_home))?
        .policy)
        .clone();
    Ok((plan, policy))
}
