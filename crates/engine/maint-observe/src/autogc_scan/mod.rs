//! Pure read-only AutoGC candidate models, rules, ecosystem/dormant/git probes, and directory scanners.

pub mod cargo_pruner;
mod dormant_scan;
pub mod ecosystem;
pub mod git_probe;
mod git_probe_items;
mod git_probe_worktrees;
pub mod rules;
pub mod scanners;

pub use dormant_scan::DormantToolEntry;

pub use ecosystem::{
    DeadToolchainBuildHit, EnrichedDormantArtifact, GcRootsIndex, evaluate_ecosystem_artifacts,
};
pub use rules::{AUTOGC_RULES, AutoGcAction, AutoGcRuleSpec, CandidateSpec, build_candidate};
pub use scanners::{
    collect_redundant_incremental_sessions, discover_cargo_registry_src_roots,
    evaluate_dev_watermark, evaluate_watched_data_drives, scan_dormant_tools,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoGcCandidate {
    pub id: String,
    pub category: String,
    pub title: String,
    pub path: String,
    #[serde(rename = "totalBytes")]
    pub total_bytes: Option<u64>,
    #[serde(rename = "totalGb")]
    pub total_gb: f64,
    #[serde(rename = "totalMb")]
    pub total_mb: f64,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    #[serde(rename = "reclaimableGb")]
    pub reclaimable_gb: f64,
    #[serde(rename = "reclaimableMb")]
    pub reclaimable_mb: f64,
    #[serde(rename = "safeAuto")]
    pub safe_auto: bool,
    pub locked: bool,
    #[serde(rename = "softLocked")]
    pub soft_locked: bool,
    pub reason: String,
    #[serde(rename = "actionKind")]
    pub action_kind: String,
    #[serde(rename = "actionMeta")]
    pub action_meta: Value,
    pub executed: bool,
}
