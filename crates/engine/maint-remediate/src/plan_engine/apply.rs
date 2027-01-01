use maint_core::UtcTimestamp;
use maint_core::config::catalog::FILE_ROLLBACK_JSON;
use maint_core::error::{MaintError, Result};
use maint_core::sync::write_atomic_utf8;
use maint_sessions::archive::{SealColdSessionOpts, seal_cold_session};
use maint_win32::refs_clone::{RefsCloneOutcome, clone_file_extents_refs};
use maint_win32::wof::{
    DEFAULT_LZX_MIN_BYTES, WofAlgorithm, WofCompressOpts, compress_file_wof, compress_tree_wof,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

use super::builder::{PLAN_SCHEMA_VERSION, load_and_validate_plan, quarantine_root};
use super::sessions::parse_seal_action_id;
use super::{
    PLAN_KIND_LZX_COMPRESS, PLAN_KIND_NTFS_HARDLINK_DEDUP, PLAN_KIND_QUARANTINE_CLEAN,
    PLAN_KIND_REFS_CLONE_DEDUP, PLAN_KIND_SEAL_COLD_ARCHIVE, PLAN_KIND_XPRESS4K_COMPRESS,
};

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
    #[serde(rename = "stateUndo", default, skip_serializing_if = "Option::is_none")]
    pub state_undo: Option<maint_core::StateUndoEntry>,
    #[serde(
        rename = "placementMode",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub placement_mode: Option<String>,
    #[serde(
        rename = "quarantineRoot",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub quarantine_root: Option<String>,
    #[serde(rename = "volumeId", default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    #[serde(rename = "sha256", default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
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
#[serde(rename_all = "camelCase")]
struct LockedSample {
    path: String,
    os_error: i32,
    locking_processes: Vec<String>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanStepOutcome<'a> {
    step_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'a str>,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantined_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    placement_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quarantine_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    moved_files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    locked_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    locked_samples: Option<Vec<LockedSample>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compressed_files: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pack_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    packed_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dedup_saved_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logical_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cluster_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    saved_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl<'a> PlanStepOutcome<'a> {
    fn status(step_id: &'a str, status: &'static str) -> Self {
        Self {
            step_id,
            status,
            ..Self::default()
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanApplyReport<'a> {
    ok: bool,
    plan_id: &'a str,
    dry_run: bool,
    step_count: usize,
    rollback_manifest: Option<String>,
    steps: Vec<PlanStepOutcome<'a>>,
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
        let step_targets: Vec<PathBuf> = plan
            .steps
            .iter()
            .map(|s| PathBuf::from(&s.target_path))
            .collect();
        let has_delete_or_seal = !step_targets.is_empty()
            && plan.steps.iter().any(|s| {
                s.kind == PLAN_KIND_QUARANTINE_CLEAN || s.kind == PLAN_KIND_SEAL_COLD_ARCHIVE
            });
        let _receipt = crate::authorize_remediate_and_consume(
            None,
            &policy,
            Some(out_dir),
            &maint_governance::GovernanceRequest {
                op_id: &plan.plan_id,
                action_name: "plan.apply",
                required_tier: maint_core::AccessTier::ReversibleLocal,
                dry_run: false,
                approve: true,
                target_paths: &step_targets,
                requires_safelist: true,
                requires_delete_tree_guard: has_delete_or_seal,
            },
        )?;
    }
    let q_dir = quarantine_root(out_dir, &plan.plan_id);
    let receipt_path = q_dir.join(FILE_ROLLBACK_JSON);
    let mut rollback_items = Vec::new();
    let mut step_results: Vec<PlanStepOutcome<'_>> = Vec::new();

    // Keep owned step strings alive across the report serialization via index-free borrows from `plan`.
    let apply_res: Result<()> = (|| {
        for step in &plan.steps {
            let target = Path::new(&step.target_path);
            if step.kind == PLAN_KIND_QUARANTINE_CLEAN {
                policy.ensure_safe_to_delete_tree(target)?;
            } else {
                policy.ensure_unprotected(target)?;
            }
            if !target.exists() {
                step_results.push(PlanStepOutcome {
                    target: Some(&step.target_path),
                    ..PlanStepOutcome::status(&step.step_id, "SKIPPED_MISSING")
                });
                continue;
            }
            if effective_dry_run {
                step_results.push(PlanStepOutcome {
                    kind: Some(&step.kind),
                    target: Some(&step.target_path),
                    ..PlanStepOutcome::status(&step.step_id, "DRYRUN")
                });
                continue;
            }
            match step.kind.as_str() {
                PLAN_KIND_QUARANTINE_CLEAN => {
                    let est_bytes = (step.estimated_mb.max(0.0) * 1_048_576.0).round() as u64;
                    let req = super::placement::PlacementRequest {
                        main_dir: Path::new(&plan.maint_home),
                        out_dir,
                        plan_id: &plan.plan_id,
                        target_path: target,
                        estimated_bytes: est_bytes,
                        allow_same_volume: true,
                    };
                    let out = super::placement_exec::execute_quarantine_step_adaptive(
                        &req,
                        &policy,
                        &step.step_id,
                        &receipt_path,
                        &mut rollback_items,
                    )?;
                    let pm = Some(out.decision.mode.as_str().to_owned());
                    let qr = Some(out.decision.plan_dir.display().to_string());
                    if out.report.is_clean() {
                        step_results.push(PlanStepOutcome {
                            target: Some(&step.target_path),
                            quarantined_path: Some(out.dst_path.display().to_string()),
                            placement_mode: pm,
                            quarantine_root: qr,
                            ..PlanStepOutcome::status(&step.step_id, "QUARANTINED")
                        });
                    } else {
                        let status = if out.report.moved_files > 0 {
                            "PARTIAL_QUARANTINED"
                        } else {
                            "SKIPPED_LOCKED"
                        };
                        let locked_count = out.report.skipped_locked.len();
                        let locked_samples: Vec<LockedSample> = out
                            .report
                            .skipped_locked
                            .iter()
                            .take(5)
                            .map(|l| LockedSample {
                                path: l.path.display().to_string(),
                                os_error: l.os_error,
                                locking_processes: l.locking_processes.clone(),
                            })
                            .collect();
                        step_results.push(PlanStepOutcome {
                            target: Some(&step.target_path),
                            moved_files: Some(out.report.moved_files),
                            locked_count: Some(locked_count),
                            locked_samples: Some(locked_samples),
                            quarantined_path: out
                                .dst_path
                                .exists()
                                .then(|| out.dst_path.display().to_string()),
                            placement_mode: pm,
                            quarantine_root: qr,
                            ..PlanStepOutcome::status(&step.step_id, status)
                        });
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
                        step_results.push(PlanStepOutcome {
                            compressed_files: Some(sum.files_compressed),
                            ..PlanStepOutcome::status(&step.step_id, "COMPRESSED")
                        });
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
                        step_results.push(PlanStepOutcome::status(
                            &step.step_id,
                            if ok { "COMPRESSED" } else { "SKIPPED_LZX" },
                        ));
                    } else {
                        step_results
                            .push(PlanStepOutcome::status(&step.step_id, "SKIPPED_NON_FILE"));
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
                        step_results.push(PlanStepOutcome::status(
                            &step.step_id,
                            if ok {
                                "COMPRESSED_XPRESS4K"
                            } else {
                                "SKIPPED_WOF"
                            },
                        ));
                    } else {
                        step_results
                            .push(PlanStepOutcome::status(&step.step_id, "SKIPPED_NON_FILE"));
                    }
                }
                PLAN_KIND_SEAL_COLD_ARCHIVE => {
                    let (agent, session_id) = parse_seal_action_id(&step.action_id, &step.step_id);
                    let receipt = seal_cold_session(
                        &SealColdSessionOpts {
                            out_dir,
                            agent,
                            session_id,
                            sources: &[target.to_path_buf()],
                            cfg: &policy.session_governance.archive_vault,
                            remove_originals: true,
                            verify_after_seal: true,
                        },
                        |p| policy.is_protected_path(p),
                    )?;
                    rollback_items.push(RollbackItem {
                        step_id: step.step_id.clone(),
                        item_kind: "sealed_archive".to_owned(),
                        original_path: step.target_path.clone(),
                        quarantined_path: String::new(),
                        archive_id: receipt.archive_id.clone(),
                        state_undo: None,
                        placement_mode: None,
                        quarantine_root: None,
                        volume_id: None,
                        sha256: None,
                    });
                    step_results.push(PlanStepOutcome {
                        archive_id: Some(receipt.archive_id),
                        pack_path: Some(receipt.pack_path),
                        raw_bytes: Some(receipt.raw_bytes),
                        packed_bytes: Some(receipt.packed_bytes),
                        dedup_saved_bytes: Some(receipt.dedup_saved_bytes),
                        ..PlanStepOutcome::status(&step.step_id, "SEALED")
                    });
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
                            step_results.push(PlanStepOutcome {
                                source: Some(&step.action_id),
                                target: Some(&step.target_path),
                                logical_bytes: Some(logical_bytes),
                                cluster_bytes: Some(cluster_bytes),
                                ..PlanStepOutcome::status(&step.step_id, "CLONED")
                            });
                        }
                        RefsCloneOutcome::SkippedUnsupported(reason) => {
                            step_results.push(PlanStepOutcome {
                                reason: Some(reason.to_owned()),
                                ..PlanStepOutcome::status(&step.step_id, "SKIPPED_REFS_CLONE")
                            });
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
                            step_results.push(PlanStepOutcome {
                                source: Some(&step.action_id),
                                target: Some(&step.target_path),
                                saved_bytes: Some(saved_bytes),
                                ..PlanStepOutcome::status(&step.step_id, "HARDLINKED")
                            });
                        }
                        maint_win32::NtfsImmutableLinkOutcome::Skipped(reason) => {
                            step_results.push(PlanStepOutcome {
                                reason: Some(reason.to_owned()),
                                ..PlanStepOutcome::status(&step.step_id, "SKIPPED_NTFS_HARDLINK")
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    })();

    if !effective_dry_run && !rollback_items.is_empty() {
        let receipt = RollbackReceipt {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: plan.plan_id.clone(),
            applied_at_utc: UtcTimestamp::now().to_rfc3339(),
            items: rollback_items,
        };
        let mut s = maint_core::to_pretty_json(&receipt)?;
        s.push('\n');
        write_atomic_utf8(&receipt_path, &s)?;
    }
    apply_res?;

    Ok(maint_core::to_json_value(PlanApplyReport {
        ok: true,
        plan_id: &plan.plan_id,
        dry_run: effective_dry_run,
        step_count: step_results.len(),
        rollback_manifest: (!effective_dry_run && receipt_path.is_file())
            .then(|| receipt_path.display().to_string()),
        steps: step_results,
    })?)
}
