//! Immutable, SHA-256 fingerprinted, short-TTL remediation plan builder, validator, executor, and rollback engine.

use crate::autogc::{run_auto_gc, AutoGcOpts};
use crate::clean::{run_clean, CleanOpts};
use crate::dedup::{run_dedup, DedupExecutionMode, DedupOpts};
use crate::sessions_pipeline::{run_unified_pipeline, UnifiedPipelineOpts};
use chrono::{DateTime, Duration, Utc};
use maint_core::config::catalog::{self, FILE_ROLLBACK_JSON};
use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use maint_core::sync::write_atomic_utf8;
use maint_core::{is_safe_op_id, lexically_normalize_abs, sha256_hex_bytes, OutPaths};
use maint_sessions::sessions_archive::{
    restore_cold_session, seal_cold_session, SealedArchiveReceipt,
};
use maint_sessions::sessions_catalog::{
    export_normalized_ir_jsonl, list_active_cold_candidates, open_sessions_catalog_readonly,
    resolve_session_source_paths, search_sessions_fts,
};
use maint_win32::refs_clone::{clone_file_extents_refs, RefsCloneOutcome};
use maint_win32::wof::{
    compress_file_wof, compress_tree_wof, WofAlgorithm, WofCompressOpts, DEFAULT_LZX_MIN_BYTES,
};
use maint_win32::{move_cross_volume_safe, move_to_quarantine_resilient};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

pub const PLAN_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_TTL_MINUTES: i64 = 30;
pub const PLAN_KIND_QUARANTINE_CLEAN: &str = catalog::ACTION_KIND_QUARANTINE_CLEAN;
pub const PLAN_KIND_LZX_COMPRESS: &str = catalog::ACTION_KIND_LZX_COMPRESS;
pub const PLAN_KIND_XPRESS4K_COMPRESS: &str = catalog::ACTION_KIND_XPRESS4K_COMPRESS;
pub const PLAN_KIND_REFS_CLONE_DEDUP: &str = catalog::ACTION_KIND_REFS_CLONE_DEDUP;
pub const PLAN_KIND_NTFS_HARDLINK_DEDUP: &str = catalog::ACTION_KIND_NTFS_HARDLINK_DEDUP;
pub const PLAN_KIND_SEAL_COLD_ARCHIVE: &str = catalog::ACTION_KIND_SEAL_COLD_ARCHIVE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanTarget {
    Clean,
    Autogc,
    Dedup,
    Sessions,
    All,
}

impl PlanTarget {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Autogc => "autogc",
            Self::Dedup => "dedup",
            Self::Sessions => "sessions",
            Self::All => "all",
        }
    }
}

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

fn default_rollback_kind() -> String {
    "quarantine".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackItem {
    #[serde(rename = "stepId")]
    pub step_id: String,
    #[serde(rename = "itemKind", default = "default_rollback_kind")]
    pub item_kind: String,
    #[serde(rename = "originalPath")]
    pub original_path: String,
    #[serde(rename = "quarantinedPath", default)]
    pub quarantined_path: String,
    #[serde(
        rename = "archiveId",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub archive_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackReceipt {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "planId")]
    pub plan_id: String,
    #[serde(rename = "appliedAtUtc")]
    pub applied_at_utc: String,
    pub items: Vec<RollbackItem>,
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

pub fn compute_plan_fingerprint_sha256(payload: &PlanFingerprintPayload<'_>) -> Result<String> {
    let raw = serde_json::to_string(payload)?;
    Ok(sha256_hex_bytes(raw.as_bytes()))
}

fn is_path_within_dir(candidate: &Path, root: &Path) -> bool {
    let Ok(cand_abs) = lexically_normalize_abs(candidate) else {
        return false;
    };
    let Ok(root_abs) = lexically_normalize_abs(root) else {
        return false;
    };
    let cand_norm = maint_core::config::normalize_win_path(&cand_abs).to_ascii_lowercase();
    let root_norm = maint_core::config::normalize_win_path(&root_abs).to_ascii_lowercase();
    if cand_norm.is_empty() || root_norm.is_empty() || cand_norm == root_norm {
        return false;
    }
    let prefix = format!("{}\\", root_norm.trim_end_matches('\\'));
    cand_norm.starts_with(&prefix)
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
    let now = Utc::now();
    let plan_id = format!(
        "plan-{}-{}",
        now.format("%Y%m%dT%H%M%SZ"),
        std::process::id()
    );
    let mut steps = Vec::new();
    let mut next_idx = 1usize;

    if matches!(target, PlanTarget::Clean | PlanTarget::All) {
        let cats = if categories.is_empty() {
            vec![
                "A1".to_owned(),
                "A3".to_owned(),
                "A4".to_owned(),
                "A8".to_owned(),
                "A12".to_owned(),
                "A13".to_owned(),
                "A15".to_owned(),
            ]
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
                tier: "T1_USER_AUTO_SAFE".to_owned(),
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
                tier: "T1_USER_AUTO_SAFE".to_owned(),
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
                                tier: "T1_USER_AUTO_SAFE".to_owned(),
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
    let expires_at_utc = (now + Duration::minutes(DEFAULT_TTL_MINUTES)).to_rfc3339();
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
    let plan: MaintPlan = serde_json::from_str(maint_core::strip_utf8_bom(&raw))?;
    if plan.schema_version != PLAN_SCHEMA_VERSION {
        return Err(MaintError::InvalidConfig(format!(
            "unsupported plan schemaVersion {}",
            plan.schema_version
        )));
    }
    if !is_safe_op_id(&plan.plan_id) {
        return Err(MaintError::InvalidConfig(format!(
            "unsafe planId `{}`",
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
    let exp_dt = DateTime::parse_from_rfc3339(&plan.expires_at_utc)
        .map_err(|e| MaintError::InvalidConfig(format!("invalid expiresAtUtc: {e}")))?
        .with_timezone(&Utc);
    if Utc::now() > exp_dt {
        return Err(MaintError::InvalidConfig(format!(
            "plan `{}` expired at {}",
            plan.plan_id, plan.expires_at_utc
        )));
    }
    for s in &plan.steps {
        if !matches!(
            s.kind.as_str(),
            PLAN_KIND_QUARANTINE_CLEAN
                | PLAN_KIND_LZX_COMPRESS
                | PLAN_KIND_XPRESS4K_COMPRESS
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
                "unsafe stepId `{}`",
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

/// Apply an approved plan by quarantining removable items, running WOF compression, deduplicating, or sealing cold archives.
pub fn apply_plan_file(
    plan_path: &Path,
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
    let (plan, policy) = load_and_validate_plan(plan_path)?;
    let effective_dry_run = dry_run || !approve;
    if !effective_dry_run {
        policy.require_mutation_safelist()?;
    }
    let q_dir = quarantine_root(out_dir, &plan.plan_id);
    let mut rollback_items = Vec::new();
    let mut step_results = Vec::new();

    let apply_res: Result<()> = (|| {
        for step in &plan.steps {
            let target = Path::new(&step.target_path);
            if step.kind == PLAN_KIND_QUARANTINE_CLEAN {
                policy.ensure_safe_to_delete_tree(target)?;
            } else {
                policy.ensure_unprotected(target)?;
            }
            if !target.exists() {
                step_results.push(json!({
                    "stepId": step.step_id,
                    "status": "SKIPPED_MISSING",
                    "target": step.target_path,
                }));
                continue;
            }
            if effective_dry_run {
                step_results.push(json!({
                    "stepId": step.step_id,
                    "kind": step.kind,
                    "status": "DRYRUN",
                    "target": step.target_path,
                }));
                continue;
            }
            match step.kind.as_str() {
                PLAN_KIND_QUARANTINE_CLEAN => {
                    let dst = q_dir.join("items").join(&step.step_id);
                    let transfer = move_to_quarantine_resilient(target, &dst)?;
                    if transfer.moved_files > 0 || dst.exists() {
                        rollback_items.push(RollbackItem {
                            step_id: step.step_id.clone(),
                            item_kind: "quarantine".to_owned(),
                            original_path: step.target_path.clone(),
                            quarantined_path: dst.display().to_string(),
                            archive_id: String::new(),
                        });
                    }
                    if transfer.is_clean() {
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": "QUARANTINED",
                            "target": step.target_path,
                            "quarantinedPath": dst.display().to_string(),
                        }));
                    } else {
                        let locked_samples: Vec<Value> = transfer
                            .skipped_locked
                            .iter()
                            .take(5)
                            .map(|l| {
                                json!({
                                    "path": l.path.display().to_string(),
                                    "osError": l.os_error,
                                    "lockingProcesses": l.locking_processes,
                                })
                            })
                            .collect();
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": if transfer.moved_files > 0 {
                                "PARTIAL_QUARANTINED"
                            } else {
                                "SKIPPED_LOCKED"
                            },
                            "target": step.target_path,
                            "movedFiles": transfer.moved_files,
                            "lockedCount": transfer.skipped_locked.len(),
                            "lockedSamples": locked_samples,
                            "quarantinedPath": if dst.exists() {
                                Some(dst.display().to_string())
                            } else {
                                None
                            },
                        }));
                    }
                }
                PLAN_KIND_LZX_COMPRESS => {
                    if target.is_dir() {
                        let sum = compress_tree_wof(
                            target,
                            &WofCompressOpts {
                                min_bytes: 4096.max(DEFAULT_LZX_MIN_BYTES),
                                ..Default::default()
                            },
                        );
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": "COMPRESSED",
                            "compressedFiles": sum.files_compressed,
                        }));
                    } else if target.is_file() {
                        let len = fs::metadata(target).map(|m| m.len()).unwrap_or(0);
                        let high_entropy = maint_win32::should_skip_wof_file_with_entropy(
                            target, len, 0, 4096, None,
                        );
                        let ok = if high_entropy {
                            false
                        } else {
                            compress_file_wof(target, WofAlgorithm::Lzx, None)?.compressed
                        };
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": if ok { "COMPRESSED" } else { "SKIPPED_LZX" },
                        }));
                    } else {
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": "SKIPPED_NON_FILE",
                        }));
                    }
                }
                PLAN_KIND_XPRESS4K_COMPRESS => {
                    if target.is_file() {
                        let len = fs::metadata(target).map(|m| m.len()).unwrap_or(0);
                        let ok = if maint_win32::should_skip_wof_file_with_entropy(
                            target, len, 0, 4096, None,
                        ) {
                            false
                        } else {
                            compress_file_wof(target, WofAlgorithm::Xpress4k, None)?.compressed
                        };
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": if ok { "COMPRESSED_XPRESS4K" } else { "SKIPPED_WOF" },
                        }));
                    } else {
                        step_results.push(json!({
                            "stepId": step.step_id,
                            "status": "SKIPPED_NON_FILE",
                        }));
                    }
                }
                PLAN_KIND_SEAL_COLD_ARCHIVE => {
                    let (agent, session_id) = parse_seal_action_id(&step.action_id, &step.step_id);
                    let receipt = seal_cold_session(
                        out_dir,
                        agent,
                        session_id,
                        &[target.to_path_buf()],
                        &policy.session_governance.archive_vault,
                        true,
                        |p| policy.is_protected_path(p),
                    )?;
                    rollback_items.push(RollbackItem {
                        step_id: step.step_id.clone(),
                        item_kind: "sealed_archive".to_owned(),
                        original_path: step.target_path.clone(),
                        quarantined_path: String::new(),
                        archive_id: receipt.archive_id.clone(),
                    });
                    step_results.push(json!({
                        "stepId": step.step_id,
                        "status": "SEALED",
                        "archiveId": receipt.archive_id,
                        "packPath": receipt.pack_path,
                        "rawBytes": receipt.raw_bytes,
                        "packedBytes": receipt.packed_bytes,
                        "dedupSavedBytes": receipt.dedup_saved_bytes,
                    }));
                }
                PLAN_KIND_REFS_CLONE_DEDUP => {
                    let src = Path::new(&step.action_id);
                    if policy.is_protected_path(src) {
                        return Err(MaintError::ProtectedPath {
                            path: step.action_id.clone(),
                        });
                    }
                    match clone_file_extents_refs(src, target)? {
                        RefsCloneOutcome::Cloned {
                            logical_bytes,
                            cluster_bytes,
                        } => {
                            step_results.push(json!({
                                "stepId": step.step_id,
                                "status": "CLONED",
                                "source": step.action_id,
                                "target": step.target_path,
                                "logicalBytes": logical_bytes,
                                "clusterBytes": cluster_bytes,
                            }));
                        }
                        RefsCloneOutcome::SkippedUnsupported(reason) => {
                            step_results.push(json!({
                                "stepId": step.step_id,
                                "status": "SKIPPED_REFS_CLONE",
                                "reason": reason,
                            }));
                        }
                    }
                }
                PLAN_KIND_NTFS_HARDLINK_DEDUP => {
                    let src = Path::new(&step.action_id);
                    if policy.is_protected_path(src) {
                        return Err(MaintError::ProtectedPath {
                            path: step.action_id.clone(),
                        });
                    }
                    match maint_win32::link_immutable_duplicate_ntfs(src, target)? {
                        maint_win32::NtfsImmutableLinkOutcome::Linked { saved_bytes } => {
                            step_results.push(json!({
                                "stepId": step.step_id,
                                "status": "HARDLINKED",
                                "source": step.action_id,
                                "target": step.target_path,
                                "savedBytes": saved_bytes,
                            }));
                        }
                        maint_win32::NtfsImmutableLinkOutcome::Skipped(reason) => {
                            step_results.push(json!({
                                "stepId": step.step_id,
                                "status": "SKIPPED_NTFS_HARDLINK",
                                "reason": reason,
                            }));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    })();

    let receipt_path = q_dir.join(FILE_ROLLBACK_JSON);
    if !effective_dry_run && !rollback_items.is_empty() {
        let receipt = RollbackReceipt {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: plan.plan_id.clone(),
            applied_at_utc: Utc::now().to_rfc3339(),
            items: rollback_items,
        };
        let mut s = maint_core::to_pretty_json(&receipt)?;
        s.push('\n');
        write_atomic_utf8(&receipt_path, &s)?;
    }
    apply_res?;
    #[cfg(feature = "telemetry-digest")]
    if !effective_dry_run && !step_results.is_empty() {
        let obs_cfg = maint_core::cached_logging_policy(Path::new(&plan.maint_home));
        if obs_cfg.telemetry_digest.enabled && obs_cfg.telemetry_digest.push.enabled {
            let _ = crate::telemetry_digest::emit_lifecycle_cloud_event(
                out_dir,
                Path::new(&plan.maint_home),
                "dev.maint.telemetry.gc.completed.v1",
                &plan.plan_id,
                vec![format!("planStepsApplied={}", step_results.len())],
                &obs_cfg.telemetry_digest,
            );
        }
    }

    Ok(json!({
        "ok": true,
        "planId": plan.plan_id,
        "dryRun": effective_dry_run,
        "stepCount": step_results.len(),
        "rollbackManifest": if !effective_dry_run && receipt_path.is_file() {
            Some(receipt_path.display().to_string())
        } else {
            None
        },
        "steps": step_results,
    }))
}

/// Restore quarantined items from a plan's `rollback.json` receipt.
pub fn rollback_plan_file(plan_path: &Path, out_dir: &Path, dry_run: bool) -> Result<Value> {
    let raw = fs::read_to_string(plan_path).map_err(|source| MaintError::IoPath {
        path: plan_path.to_path_buf(),
        source,
    })?;
    let val: Value = serde_json::from_str(maint_core::strip_utf8_bom(&raw))?;
    let plan_id = val
        .get("planId")
        .and_then(Value::as_str)
        .ok_or_else(|| MaintError::InvalidConfig("missing planId".to_owned()))?;
    if !is_safe_op_id(plan_id) {
        return Err(MaintError::InvalidConfig(format!(
            "unsafe planId `{plan_id}`"
        )));
    }
    let home_dir_str = val
        .get("maintHome")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            MaintError::InvalidConfig("missing maintHome in rollback plan".to_owned())
        })?;
    let policy = (*maint_core::pool::global_policy_pool()
        .snapshot_for(Path::new(home_dir_str))?
        .policy)
        .clone();
    policy.require_mutation_safelist()?;

    let q_root = quarantine_root(out_dir, plan_id);
    let receipt_path = q_root.join(FILE_ROLLBACK_JSON);
    if !receipt_path.is_file() {
        return Ok(json!({
            "ok": true,
            "planId": plan_id,
            "status": "NO_ROLLBACK_ITEMS",
            "restored": 0,
        }));
    }
    let rec_raw = fs::read_to_string(&receipt_path)?;
    let receipt: RollbackReceipt = serde_json::from_str(maint_core::strip_utf8_bom(&rec_raw))?;
    let mut results = Vec::new();
    let mut restored_cnt = 0usize;
    let mut remaining = Vec::new();

    for item in receipt.items {
        if item.item_kind == "sealed_archive" {
            if item.archive_id.is_empty() {
                results.push(json!({ "stepId": item.step_id, "status": "MISSING_ARCHIVE_ID" }));
                continue;
            }
            let rec = restore_cold_session(out_dir, &item.archive_id, dry_run, true, |p| {
                policy.is_protected_path(p)
            })?;
            if dry_run {
                results.push(json!({
                    "stepId": item.step_id,
                    "status": "DRYRUN_RESTORE_ARCHIVE",
                    "archiveId": rec.archive_id,
                    "restoredPaths": rec.restored_paths,
                }));
                remaining.push(item);
            } else {
                restored_cnt += rec.files_restored.max(1);
                results.push(json!({
                    "stepId": item.step_id,
                    "status": "RESTORED_ARCHIVE",
                    "archiveId": rec.archive_id,
                    "filesRestored": rec.files_restored,
                    "verifiedSha256": rec.verified_sha256,
                    "restoredPaths": rec.restored_paths,
                }));
            }
            continue;
        }
        let orig = Path::new(&item.original_path);
        let quar = Path::new(&item.quarantined_path);
        policy.ensure_safe_to_delete_tree(orig)?;
        if !is_path_within_dir(quar, &q_root) {
            return Err(MaintError::ProtectedPath {
                path: format!(
                    "quarantinedPath escapes plan quarantine root: {}",
                    item.quarantined_path
                ),
            });
        }
        if !quar.exists() {
            results.push(json!({ "stepId": item.step_id, "status": "MISSING_QUARANTINE" }));
            continue;
        }
        let quar_meta = fs::symlink_metadata(quar)?;
        if maint_win32::metadata_is_reparse_or_symlink(&quar_meta) {
            return Err(MaintError::ProtectedPath {
                path: format!(
                    "quarantinedPath is a reparse point/symlink: {}",
                    item.quarantined_path
                ),
            });
        }
        if orig.exists() {
            results.push(json!({ "stepId": item.step_id, "status": "SKIPPED_TARGET_EXISTS" }));
            remaining.push(item);
            continue;
        }
        if dry_run {
            results.push(json!({ "stepId": item.step_id, "status": "DRYRUN_RESTORE", "target": item.original_path }));
            remaining.push(item);
            continue;
        }
        move_cross_volume_safe(quar, orig, false)?;
        restored_cnt += 1;
        results.push(
            json!({ "stepId": item.step_id, "status": "RESTORED", "target": item.original_path }),
        );
    }

    if !dry_run {
        if remaining.is_empty() {
            let _ = fs::remove_dir_all(quarantine_root(out_dir, plan_id));
        } else {
            let updated = RollbackReceipt {
                schema_version: receipt.schema_version,
                plan_id: receipt.plan_id,
                applied_at_utc: receipt.applied_at_utc,
                items: remaining,
            };
            let _ = write_atomic_utf8(&receipt_path, &maint_core::to_pretty_json(&updated)?);
        }
    }

    Ok(json!({
        "ok": true,
        "planId": plan_id,
        "dryRun": dry_run,
        "restored": restored_cnt,
        "items": results,
    }))
}

pub struct SessionLifecyclePlanOpts<'a> {
    pub mode: &'a str,
    pub out_dir: &'a Path,
    pub policy: &'a Policy,
    pub agent: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub archive_id: Option<&'a str>,
    pub query: Option<&'a str>,
    pub sources: &'a [PathBuf],
    pub allow_mut: bool,
}

fn parse_seal_action_id<'a>(action_id: &'a str, fallback_id: &'a str) -> (&'a str, &'a str) {
    let trimmed = action_id.strip_prefix("seal:").unwrap_or(action_id);
    if let Some((agent, sid)) = trimmed.split_once(':') {
        let a = if agent.trim().is_empty() {
            "unknown"
        } else {
            agent.trim()
        };
        let s = if sid.trim().is_empty() {
            fallback_id
        } else {
            sid.trim()
        };
        (a, s)
    } else {
        ("unknown", fallback_id)
    }
}

fn append_session_plan_steps(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    include_cold_seal: Option<bool>,
    reclaim_categories: &[String],
    steps: &mut Vec<PlanStep>,
    next_idx: &mut usize,
) {
    let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    let Ok(summary) = run_unified_pipeline(&UnifiedPipelineOpts {
        mode: "audit",
        home: &home,
        out_dir,
        policy_cfg: &policy.agent_storage_governance,
        main_dir: Some(main_dir),
        policy: Some(policy),
        skip_magpie: true,
        magpie_csv_file: None,
        full_ledger_sync: false,
    }) else {
        return;
    };

    let cat_match = |cat: &str| -> bool {
        reclaim_categories.is_empty()
            || reclaim_categories
                .iter()
                .any(|c| c.eq_ignore_ascii_case(cat))
    };
    let already_targeted = |existing: &[PlanStep], path: &str| -> bool {
        existing
            .iter()
            .any(|s| s.target_path.eq_ignore_ascii_case(path))
    };

    for cand in &summary.reclaim_candidates {
        if !cat_match(&cand.rule_id) || already_targeted(steps, &cand.path) {
            continue;
        }
        let p = Path::new(&cand.path);
        if cand.action_kind == PLAN_KIND_QUARANTINE_CLEAN && cand.safe_auto {
            if policy.ensure_safe_to_delete_tree(p).is_err() {
                continue;
            }
            steps.push(PlanStep {
                step_id: format!("S{:03}", *next_idx),
                kind: PLAN_KIND_QUARANTINE_CLEAN.to_owned(),
                tier: "T1_USER_AUTO_SAFE".to_owned(),
                action_id: cand.rule_id.clone(),
                target_path: cand.path.clone(),
                estimated_mb: cand.mb.max(0.01),
                safe_auto: true,
            });
            *next_idx += 1;
        } else if cand.action_kind == PLAN_KIND_SEAL_COLD_ARCHIVE
            && include_cold_seal.unwrap_or(policy.session_governance.archive_vault.enabled)
            && policy.ensure_unprotected(p).is_ok()
        {
            let sid = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("cand-{}", *next_idx));
            steps.push(PlanStep {
                step_id: format!("S{:03}", *next_idx),
                kind: PLAN_KIND_SEAL_COLD_ARCHIVE.to_owned(),
                tier: "T2_USER_APPROVAL_GATED".to_owned(),
                action_id: format!("seal:{}:{sid}", cand.agent),
                target_path: cand.path.clone(),
                estimated_mb: cand.mb.max(0.01),
                safe_auto: false,
            });
            *next_idx += 1;
        }
    }

    if reclaim_categories.is_empty() || cat_match("wof") {
        for path_str in &summary.lzx_pending_paths {
            if already_targeted(steps, path_str) {
                continue;
            }
            let p = Path::new(path_str);
            if policy.ensure_unprotected(p).is_err() || !p.is_file() {
                continue;
            }
            let is_sqlite = p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                matches!(e.to_ascii_lowercase().as_str(), "db" | "sqlite" | "sqlite3")
            });
            let logical_mb = fs::metadata(p)
                .map(|m| ((m.len() as f64 * 0.45 / 1_048_576.0) * 100.0).round() / 100.0)
                .unwrap_or(0.01)
                .max(0.01);
            steps.push(PlanStep {
                step_id: format!("S{:03}", *next_idx),
                kind: if is_sqlite {
                    PLAN_KIND_XPRESS4K_COMPRESS.to_owned()
                } else {
                    PLAN_KIND_LZX_COMPRESS.to_owned()
                },
                tier: "T1_USER_AUTO_SAFE".to_owned(),
                action_id: if is_sqlite {
                    "wof.sqlite.xpress4k".to_owned()
                } else {
                    "wof.session.lzx".to_owned()
                },
                target_path: path_str.clone(),
                estimated_mb: logical_mb,
                safe_auto: true,
            });
            *next_idx += 1;
        }
    }

    if include_cold_seal.unwrap_or(policy.session_governance.archive_vault.enabled) {
        let min_cold_secs =
            i64::from(policy.session_governance.archive_vault.min_cold_days.max(7)) * 86_400;
        let cutoff_ts = Utc::now().timestamp().saturating_sub(min_cold_secs);
        if let Ok(con) = open_sessions_catalog_readonly(out_dir) {
            if let Ok(rows) = list_active_cold_candidates(&con, 64) {
                for row in rows {
                    if already_targeted(steps, &row.source_path) {
                        continue;
                    }
                    let parsed_ts = row
                        .last_modified_ts
                        .parse::<f64>()
                        .ok()
                        .filter(|v| v.is_finite() && *v > 0.0)
                        .map(|v| v.round() as i64)
                        .or_else(|| {
                            DateTime::parse_from_rfc3339(&row.last_modified_ts)
                                .ok()
                                .map(|dt| dt.timestamp())
                        })
                        .unwrap_or(i64::MAX);
                    if parsed_ts > cutoff_ts {
                        continue;
                    }
                    let p = Path::new(&row.source_path);
                    if !p.exists() || policy.ensure_unprotected(p).is_err() {
                        continue;
                    }
                    steps.push(PlanStep {
                        step_id: format!("S{:03}", *next_idx),
                        kind: PLAN_KIND_SEAL_COLD_ARCHIVE.to_owned(),
                        tier: "T2_USER_APPROVAL_GATED".to_owned(),
                        action_id: format!("seal:{}:{}", row.agent, row.session_id),
                        target_path: row.source_path,
                        estimated_mb: row.logical_mb.max(0.01),
                        safe_auto: false,
                    });
                    *next_idx += 1;
                }
            }
        }
    }
}

/// Shared CLI & MCP dispatcher for session catalog FTS5 search, IR export, Level 4 seal, and lossless restore.
pub fn run_session_lifecycle_op(opts: &SessionLifecyclePlanOpts<'_>) -> Result<Value> {
    if let Some(q) = opts.query.map(str::trim).filter(|s| !s.is_empty()) {
        let con = open_sessions_catalog_readonly(opts.out_dir)?;
        let hits = search_sessions_fts(&con, q, opts.agent, 50)?;
        return Ok(json!({
            "ok": true,
            "mode": "search",
            "query": q,
            "agent": opts.agent,
            "count": hits.len(),
            "hits": hits,
        }));
    }
    match opts.mode {
        "export-ir" => {
            let con = open_sessions_catalog_readonly(opts.out_dir)?;
            let ir_path = OutPaths::new(opts.out_dir).sessions_ir_jsonl();
            let count = export_normalized_ir_jsonl(&con, &ir_path)?;
            Ok(json!({
                "ok": true,
                "mode": "export-ir",
                "irPath": ir_path.display().to_string(),
                "exportedRows": count,
            }))
        }
        "seal" => {
            let sid = opts
                .session_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    MaintError::InvalidConfig("seal mode requires `sessionId`".to_owned())
                })?;
            let (resolved_agent, resolved_sources) = if opts.sources.is_empty() {
                let con = open_sessions_catalog_readonly(opts.out_dir)?;
                resolve_session_source_paths(&con, sid, opts.agent)?
            } else {
                (
                    opts.agent.unwrap_or("unknown").to_owned(),
                    opts.sources.to_vec(),
                )
            };
            if resolved_sources.is_empty() {
                return Err(MaintError::InvalidConfig(format!(
                    "no existing source files resolved for session `{sid}`"
                )));
            }
            for p in &resolved_sources {
                opts.policy.ensure_unprotected(p)?;
            }
            if !opts.allow_mut {
                return Ok(json!({
                    "ok": true,
                    "mode": "seal",
                    "dryRun": true,
                    "status": "REQUIRES_APPROVE_AND_NO_DRYRUN",
                    "agent": resolved_agent,
                    "sessionId": sid,
                    "sources": resolved_sources.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                }));
            }
            opts.policy.require_mutation_safelist()?;
            let receipt: SealedArchiveReceipt = seal_cold_session(
                opts.out_dir,
                &resolved_agent,
                sid,
                &resolved_sources,
                &opts.policy.session_governance.archive_vault,
                true,
                |p| opts.policy.is_protected_path(p),
            )?;
            Ok(serde_json::to_value(receipt)?)
        }
        "restore" => {
            let aid = opts
                .archive_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    MaintError::InvalidConfig("restore mode requires `archiveId`".to_owned())
                })?;
            if opts.allow_mut {
                opts.policy.require_mutation_safelist()?;
            }
            let receipt = restore_cold_session(opts.out_dir, aid, !opts.allow_mut, true, |p| {
                opts.policy.is_protected_path(p)
            })?;
            Ok(serde_json::to_value(receipt)?)
        }
        other => Err(MaintError::InvalidConfig(format!(
            "unsupported session lifecycle mode `{other}`"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::capabilities::{build_capability_registry, init_maint_home, ProbeSnapshot};

    #[test]
    fn load_and_validate_plan_accepts_ntfs_hardlink_dedup_step() {
        let Ok(td) = tempfile::tempdir() else { return };
        let home = td.path().join("home");
        let out_dir = td.path().join("out");
        let reg = build_capability_registry(ProbeSnapshot {
            maint_home: home.clone(),
            home_source: "test".to_owned(),
            out_dir: out_dir.clone(),
            system_drive: "C:".to_owned(),
            ..Default::default()
        });
        assert!(init_maint_home(&home, &reg, true).is_ok());

        let now = Utc::now();
        let steps = vec![PlanStep {
            step_id: "S001".to_owned(),
            kind: PLAN_KIND_NTFS_HARDLINK_DEDUP.to_owned(),
            tier: "T1_USER_AUTO_SAFE".to_owned(),
            action_id: td.path().join("src.bin").display().to_string(),
            target_path: td.path().join("dup.bin").display().to_string(),
            estimated_mb: 1.0,
            safe_auto: false,
        }];
        let created = now.to_rfc3339();
        let expires = (now + Duration::minutes(30)).to_rfc3339();
        let home_s = home.display().to_string();
        let out_s = out_dir.display().to_string();
        let fp = compute_plan_fingerprint_sha256(&PlanFingerprintPayload {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: "plan-ntfs-dedup-test",
            created_at_utc: &created,
            expires_at_utc: &expires,
            maint_home: &home_s,
            out_dir: &out_s,
            target: "dedup",
            steps: &steps,
        })
        .unwrap_or_default();
        let plan = MaintPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: "plan-ntfs-dedup-test".to_owned(),
            created_at_utc: created,
            expires_at_utc: expires,
            maint_home: home_s,
            out_dir: out_s,
            target: "dedup".to_owned(),
            steps,
            fingerprint_sha256: fp,
        };
        let plan_p = td.path().join("plan.json");
        assert!(fs::write(
            &plan_p,
            maint_core::to_pretty_json(&plan).unwrap_or_default()
        )
        .is_ok());
        assert!(load_and_validate_plan(&plan_p).is_ok());
    }

    #[test]
    fn apply_plan_writes_rollback_receipt_on_partial_locked_quarantine() {
        use std::os::windows::fs::OpenOptionsExt;
        let Ok(td) = tempfile::tempdir() else { return };
        let home = td.path().join("home");
        let out_dir = td.path().join("out");
        let reg = build_capability_registry(ProbeSnapshot {
            maint_home: home.clone(),
            home_source: "test".to_owned(),
            out_dir: out_dir.clone(),
            system_drive: "C:".to_owned(),
            ..Default::default()
        });
        assert!(init_maint_home(&home, &reg, true).is_ok());

        let target_dir = td.path().join("cache_partial");
        assert!(fs::create_dir_all(&target_dir).is_ok());
        let ok_file = target_dir.join("ok.bin");
        let locked_file = target_dir.join("busy.bin");
        assert!(fs::write(&ok_file, b"reclaimable").is_ok());
        assert!(fs::write(&locked_file, b"held").is_ok());
        let Ok(hold) = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_file)
        else {
            return;
        };

        let now = Utc::now();
        let steps = vec![PlanStep {
            step_id: "S001".to_owned(),
            kind: PLAN_KIND_QUARANTINE_CLEAN.to_owned(),
            tier: "T1_USER_AUTO_SAFE".to_owned(),
            action_id: "A1".to_owned(),
            target_path: target_dir.display().to_string(),
            estimated_mb: 0.01,
            safe_auto: true,
        }];
        let created = now.to_rfc3339();
        let expires = (now + Duration::minutes(30)).to_rfc3339();
        let home_s = home.display().to_string();
        let out_s = out_dir.display().to_string();
        let fp = compute_plan_fingerprint_sha256(&PlanFingerprintPayload {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: "plan-partial-lock-test",
            created_at_utc: &created,
            expires_at_utc: &expires,
            maint_home: &home_s,
            out_dir: &out_s,
            target: "clean",
            steps: &steps,
        })
        .unwrap_or_default();
        let plan = MaintPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: "plan-partial-lock-test".to_owned(),
            created_at_utc: created,
            expires_at_utc: expires,
            maint_home: home_s,
            out_dir: out_s,
            target: "clean".to_owned(),
            steps,
            fingerprint_sha256: fp,
        };
        let plan_p = td.path().join("plan_partial.json");
        assert!(fs::write(
            &plan_p,
            maint_core::to_pretty_json(&plan).unwrap_or_default()
        )
        .is_ok());

        let applied = apply_plan_file(&plan_p, &out_dir, false, true);
        assert!(applied.is_ok(), "apply_plan_file failed: {applied:?}");
        if let Ok(val) = applied {
            assert_eq!(val.get("ok").and_then(Value::as_bool), Some(true));
            assert!(val
                .get("rollbackManifest")
                .and_then(Value::as_str)
                .is_some_and(|p| Path::new(p).is_file()));
            let st = val
                .get("steps")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|s| s.get("status"))
                .and_then(Value::as_str);
            assert_eq!(st, Some("PARTIAL_QUARANTINED"));
        }
        assert!(!ok_file.exists());
        assert!(locked_file.is_file());
        drop(hold);
    }
}
