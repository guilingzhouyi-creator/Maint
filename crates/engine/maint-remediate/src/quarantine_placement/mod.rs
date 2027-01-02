//! Shared adaptive quarantine volume routing, root ownership indexing, rollback receipt types,
//! and two-phase cleanup decoupled from `dedup`/`blake3` feature gates.

pub mod placement;
pub mod placement_exec;
pub mod placement_roots;
mod quarantine;

use maint_core::OutPaths;
use maint_core::config::catalog;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const PLAN_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_TTL_MINUTES: i64 = catalog::DEFAULT_PLAN_TTL_MINUTES;

#[must_use]
pub fn quarantine_root(out_dir: &Path, plan_id: &str) -> PathBuf {
    OutPaths::new(out_dir).quarantine_dir().join(plan_id)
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
    #[serde(
        rename = "orphanWalOptInBypass",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub orphan_wal_opt_in_bypass: Option<bool>,
    #[serde(rename = "ruleId", default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackReceipt {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "planId")]
    pub plan_id: String,
    #[serde(rename = "appliedAtUtc")]
    pub applied_at_utc: String,
    #[serde(rename = "maintHome", default, skip_serializing_if = "Option::is_none")]
    pub maint_home: Option<String>,
    pub items: Vec<RollbackItem>,
}

pub use placement::{
    HostVolumeProbe, PlacementDecision, PlacementDiagnostic, PlacementMode, PlacementRequest,
    VolumeProbePort, select_quarantine_placement,
};
pub use placement_exec::{
    AdaptiveStepMeta, QuarantineTransferOutcome, execute_quarantine_step_adaptive,
    execute_quarantine_step_adaptive_with_meta,
};
pub use placement_roots::{
    QuarantineRootEntry, QuarantineRootsIndex, collect_external_plan_roots, home_owner_hash,
    is_authorized_plan_quarantine_root, load_roots_index, measure_plan_total_quarantine_bytes,
    register_quarantine_root, remove_plan_with_external_roots, roots_index_path,
    verify_owner_marker_matches,
};
pub use quarantine::{
    QuarantinePurgeItem, QuarantinePurgeReport, QuarantineRemovalOutcome,
    measure_quarantine_dir_bytes, measure_quarantine_usage, purge_expired_plan_quarantines,
    purge_expired_plan_quarantines_for_home, purge_expired_plan_quarantines_with_policy,
    purge_quarantine_dir_with_permit, remove_quarantine_dir_with_report,
};
