//! Immutable, SHA-256 fingerprinted, short-TTL remediation plan builder, validator, executor, and rollback engine.

mod apply;
mod builder;
pub mod placement;
pub mod placement_exec;
pub mod placement_roots;
mod quarantine;
mod rollback;
mod sessions;

use maint_core::config::catalog;

pub const PLAN_KIND_QUARANTINE_CLEAN: &str = catalog::ACTION_KIND_QUARANTINE_CLEAN;
pub const PLAN_KIND_LZX_COMPRESS: &str = catalog::ACTION_KIND_LZX_COMPRESS;
pub const PLAN_KIND_XPRESS4K_COMPRESS: &str = catalog::ACTION_KIND_XPRESS4K_COMPRESS;
pub const PLAN_KIND_REFS_CLONE_DEDUP: &str = catalog::ACTION_KIND_REFS_CLONE_DEDUP;
pub const PLAN_KIND_NTFS_HARDLINK_DEDUP: &str = catalog::ACTION_KIND_NTFS_HARDLINK_DEDUP;
pub const PLAN_KIND_SEAL_COLD_ARCHIVE: &str = catalog::ACTION_KIND_SEAL_COLD_ARCHIVE;

pub use apply::{RollbackItem, RollbackReceipt, apply_plan_file};
pub use builder::{
    DEFAULT_TTL_MINUTES, MaintPlan, PLAN_SCHEMA_VERSION, PlanBuildOpts, PlanFingerprintPayload,
    PlanStep, PlanTarget, build_plan_from_scan, build_plan_from_scan_opts,
    compute_plan_fingerprint_sha256, load_and_validate_plan, quarantine_root,
};
pub use placement::{
    HostVolumeProbe, PlacementDecision, PlacementDiagnostic, PlacementMode, PlacementRequest,
    VolumeProbePort, select_quarantine_placement,
};
pub use placement_exec::{QuarantineTransferOutcome, execute_quarantine_step_adaptive};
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
pub use rollback::{rollback_plan_file, rollback_plan_file_with_approval};
pub use sessions::{SessionLifecyclePlanOpts, run_session_lifecycle_op};
