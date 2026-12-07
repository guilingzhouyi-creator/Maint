use super::runner::AutoGcCandidate;
use maint_core::config::catalog::{
    ACTION_KIND_CARGO_SWEEP, ACTION_KIND_COMPACT_NTFS_PATHS, ACTION_KIND_GIT_MAINTAIN,
    ACTION_KIND_NONE, ACTION_KIND_NTFS_IMMUTABLE_HARDLINK, ACTION_KIND_REFS_BLOCK_CLONE,
    ACTION_KIND_REMOVE_DIR, ACTION_KIND_REMOVE_PATHS_SIDECAR, ACTION_KIND_SPARSE_ZERO_PUNCH,
    ACTION_KIND_SQLITE_VACUUM, ACTION_KIND_TRIM_SCCACHE_LRU, ACTION_KIND_VHDX_COMPACT,
};
use maint_core::math::{bytes_to_gb, bytes_to_mb};
use serde_json::Value;
use std::path::Path;

/// Declarative Auto-GC rule classification table joining categories to governance action tiers.
#[derive(Debug, Clone, Copy)]
pub struct AutoGcRuleSpec {
    pub category: &'static str,
    pub action_tier: &'static str,
    pub default_action_kind: &'static str,
    pub auto_safe_eligible: bool,
}

pub const AUTOGC_RULES: &[AutoGcRuleSpec] = &[
    AutoGcRuleSpec {
        category: "IncrementalPrune",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_REMOVE_PATHS_SIDECAR,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "OrphanBucket",
        action_tier: "T2_USER_APPROVAL_GATED",
        default_action_kind: ACTION_KIND_REMOVE_DIR,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "UnindexedProject",
        action_tier: "T0_READONLY",
        default_action_kind: ACTION_KIND_NONE,
        auto_safe_eligible: false,
    },
    AutoGcRuleSpec {
        category: "SccacheTrim",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_TRIM_SCCACHE_LRU,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "GradleCache",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_REMOVE_PATHS_SIDECAR,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "ToolLogs",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_REMOVE_DIR,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "DormantTool",
        action_tier: "T0_READONLY",
        default_action_kind: ACTION_KIND_NONE,
        auto_safe_eligible: false,
    },
    AutoGcRuleSpec {
        category: "ToolchainCache",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_REMOVE_DIR,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "DeadToolchainFingerprint",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_REMOVE_DIR,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "DormantProjectArtifact",
        action_tier: "T2_USER_APPROVAL_GATED",
        default_action_kind: ACTION_KIND_REMOVE_DIR,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "AgentNtfsCompact",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_COMPACT_NTFS_PATHS,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "ColdWofCompress",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_COMPACT_NTFS_PATHS,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "RefsBlockClone",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_REFS_BLOCK_CLONE,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "NtfsImmutableHardlink",
        action_tier: "T2_USER_APPROVAL_GATED",
        default_action_kind: ACTION_KIND_NTFS_IMMUTABLE_HARDLINK,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "SparseZeroPunch",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_SPARSE_ZERO_PUNCH,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "SqliteVacuum",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: ACTION_KIND_SQLITE_VACUUM,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "VhdxCompact",
        action_tier: "T3_ELEVATED_BATCH",
        default_action_kind: ACTION_KIND_VHDX_COMPACT,
        auto_safe_eligible: false,
    },
    AutoGcRuleSpec {
        category: "CustomAutoGc",
        action_tier: "T2_CONFIRM",
        default_action_kind: ACTION_KIND_REMOVE_PATHS_SIDECAR,
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "GitRepoBloat",
        action_tier: "T2_USER_APPROVAL_GATED",
        default_action_kind: ACTION_KIND_GIT_MAINTAIN,
        auto_safe_eligible: true,
    },
];

/// Typed dispatch action decoded from [`AutoGcCandidate`] (`actionKind` + `actionMeta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoGcAction {
    None,
    CargoSweep {
        manifest_dir: String,
        cap_mb: u64,
        days: u64,
        force_sweep: bool,
        preserve_binaries: bool,
        keep_incremental: usize,
    },
    RemoveDir,
    TrimSccacheLru,
    RemovePathsSidecar,
    CompactNtfsPaths,
    RefsBlockClone,
    NtfsImmutableHardlink,
    SparseZeroPunch,
    SqliteVacuum,
    VhdxCompact,
    GitMaintain {
        repo_root: String,
        mode: String,
    },
}

impl AutoGcAction {
    #[must_use]
    pub fn from_candidate(cand: &AutoGcCandidate, policy: &maint_core::config::Policy) -> Self {
        match cand.action_kind.as_str() {
            ACTION_KIND_CARGO_SWEEP => {
                let manifest_dir = cand
                    .action_meta
                    .get("manifestDir")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let cap_mb = cand
                    .action_meta
                    .get("capMb")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let days = cand
                    .action_meta
                    .get("days")
                    .and_then(Value::as_u64)
                    .unwrap_or(14);
                let force_sweep = cand
                    .action_meta
                    .get("forceSweep")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let preserve_binaries = cand
                    .action_meta
                    .get("preserveBinaries")
                    .and_then(Value::as_bool)
                    .unwrap_or(policy.autogc.preserve_cargo_binaries);
                let keep_incremental = cand
                    .action_meta
                    .get("keepIncremental")
                    .and_then(Value::as_u64)
                    .map_or_else(
                        || policy.autogc.resolved_cargo_incremental_keep_sessions(),
                        |v| v as usize,
                    );
                Self::CargoSweep {
                    manifest_dir,
                    cap_mb,
                    days,
                    force_sweep,
                    preserve_binaries,
                    keep_incremental,
                }
            }
            ACTION_KIND_REMOVE_DIR => Self::RemoveDir,
            ACTION_KIND_TRIM_SCCACHE_LRU => Self::TrimSccacheLru,
            ACTION_KIND_REMOVE_PATHS_SIDECAR => Self::RemovePathsSidecar,
            ACTION_KIND_COMPACT_NTFS_PATHS => Self::CompactNtfsPaths,
            ACTION_KIND_REFS_BLOCK_CLONE => Self::RefsBlockClone,
            ACTION_KIND_NTFS_IMMUTABLE_HARDLINK => Self::NtfsImmutableHardlink,
            ACTION_KIND_SPARSE_ZERO_PUNCH => Self::SparseZeroPunch,
            ACTION_KIND_SQLITE_VACUUM => Self::SqliteVacuum,
            ACTION_KIND_VHDX_COMPACT => Self::VhdxCompact,
            ACTION_KIND_GIT_MAINTAIN => Self::GitMaintain {
                repo_root: cand
                    .action_meta
                    .get("repoRoot")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                mode: cand
                    .action_meta
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("incremental_repack")
                    .to_owned(),
            },
            _ => Self::None,
        }
    }
}

pub(crate) struct CandidateSpec<'a> {
    pub id: String,
    pub category: &'a str,
    pub title: String,
    pub path: &'a Path,
    pub total_bytes_for_display: u64,
    pub reclaimable_bytes: u64,
    pub safe_auto: bool,
    pub locked: bool,
    pub reason: String,
    pub action_kind: &'static str,
    pub action_meta: Value,
}

pub(crate) fn build_candidate(spec: CandidateSpec<'_>) -> AutoGcCandidate {
    AutoGcCandidate {
        id: spec.id,
        category: spec.category.to_owned(),
        title: spec.title,
        path: spec.path.display().to_string(),
        total_bytes: None,
        total_gb: bytes_to_gb(spec.total_bytes_for_display, 2),
        total_mb: bytes_to_mb(spec.total_bytes_for_display, 1),
        reclaimable_bytes: spec.reclaimable_bytes,
        reclaimable_gb: bytes_to_gb(spec.reclaimable_bytes, 2),
        reclaimable_mb: bytes_to_mb(spec.reclaimable_bytes, 1),
        safe_auto: spec.safe_auto,
        locked: spec.locked,
        soft_locked: false,
        reason: spec.reason,
        action_kind: spec.action_kind.to_owned(),
        action_meta: spec.action_meta,
        executed: false,
    }
}
