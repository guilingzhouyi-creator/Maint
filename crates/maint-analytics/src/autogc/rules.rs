use super::runner::AutoGcCandidate;
use maint_win32::memory_pdh::round_n;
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
        default_action_kind: "RemovePathsSidecar",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "OrphanBucket",
        action_tier: "T2_USER_APPROVAL_GATED",
        default_action_kind: "RemoveDir",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "UnindexedProject",
        action_tier: "T0_READONLY",
        default_action_kind: "None",
        auto_safe_eligible: false,
    },
    AutoGcRuleSpec {
        category: "SccacheTrim",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: "TrimSccacheLru",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "GradleCache",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: "RemovePathsSidecar",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "ToolLogs",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: "RemoveDir",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "DormantTool",
        action_tier: "T0_READONLY",
        default_action_kind: "None",
        auto_safe_eligible: false,
    },
    AutoGcRuleSpec {
        category: "ToolchainCache",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: "RemoveDir",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "DeadToolchainFingerprint",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: "RemoveDir",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "DormantProjectArtifact",
        action_tier: "T2_USER_APPROVAL_GATED",
        default_action_kind: "RemoveDir",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "AgentNtfsCompact",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: "CompactNtfsPaths",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "ColdWofCompress",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: "CompactNtfsPaths",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "RefsBlockClone",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: "RefsBlockClone",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "NtfsImmutableHardlink",
        action_tier: "T2_USER_APPROVAL_GATED",
        default_action_kind: "NtfsImmutableHardlink",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "SparseZeroPunch",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: "SparseZeroPunch",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "SqliteVacuum",
        action_tier: "T1_USER_AUTO_SAFE",
        default_action_kind: "SqliteVacuum",
        auto_safe_eligible: true,
    },
    AutoGcRuleSpec {
        category: "VhdxCompact",
        action_tier: "T3_ELEVATED_BATCH",
        default_action_kind: "VhdxCompact",
        auto_safe_eligible: false,
    },
    AutoGcRuleSpec {
        category: "CustomAutoGc",
        action_tier: "T2_CONFIRM",
        default_action_kind: "RemovePathsSidecar",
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
}

impl AutoGcAction {
    #[must_use]
    pub fn from_candidate(cand: &AutoGcCandidate, policy: &maint_core::config::Policy) -> Self {
        match cand.action_kind.as_str() {
            "CargoSweep" => {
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
            "RemoveDir" => Self::RemoveDir,
            "TrimSccacheLru" => Self::TrimSccacheLru,
            "RemovePathsSidecar" => Self::RemovePathsSidecar,
            "CompactNtfsPaths" => Self::CompactNtfsPaths,
            "RefsBlockClone" => Self::RefsBlockClone,
            "NtfsImmutableHardlink" => Self::NtfsImmutableHardlink,
            "SparseZeroPunch" => Self::SparseZeroPunch,
            "SqliteVacuum" => Self::SqliteVacuum,
            "VhdxCompact" => Self::VhdxCompact,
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
        total_gb: round_n(spec.total_bytes_for_display as f64 / 1_073_741_824.0, 2),
        total_mb: round_n(spec.total_bytes_for_display as f64 / 1_048_576.0, 1),
        reclaimable_bytes: spec.reclaimable_bytes,
        reclaimable_gb: round_n(spec.reclaimable_bytes as f64 / 1_073_741_824.0, 2),
        reclaimable_mb: round_n(spec.reclaimable_bytes as f64 / 1_048_576.0, 1),
        safe_auto: spec.safe_auto,
        locked: spec.locked,
        soft_locked: false,
        reason: spec.reason,
        action_kind: spec.action_kind.to_owned(),
        action_meta: spec.action_meta,
        executed: false,
    }
}
