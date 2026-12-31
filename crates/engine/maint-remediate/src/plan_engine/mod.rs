//! Immutable, SHA-256 fingerprinted, short-TTL remediation plan builder, validator, executor, and rollback engine.

mod apply;
mod builder;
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
pub use quarantine::{
    QuarantinePurgeItem, QuarantinePurgeReport, measure_quarantine_usage,
    purge_expired_plan_quarantines, purge_expired_plan_quarantines_for_home,
    purge_expired_plan_quarantines_with_policy, purge_quarantine_dir_with_permit,
};
pub use rollback::{rollback_plan_file, rollback_plan_file_with_approval};
pub use sessions::{SessionLifecyclePlanOpts, run_session_lifecycle_op};
