pub mod cargo_buckets;
pub mod cargo_buckets_budget;
pub mod cargo_pruner;
pub mod executors;
pub mod runner;
pub(crate) mod wof_prefilter;

pub use maint_observe::autogc_scan::{
    AUTOGC_RULES, AutoGcCandidate, AutoGcRuleSpec, DeadToolchainBuildHit, EnrichedDormantArtifact,
    GcRootsIndex, collect_redundant_incremental_sessions, discover_cargo_registry_src_roots,
    ecosystem, evaluate_dev_watermark, evaluate_ecosystem_artifacts, evaluate_watched_data_drives,
    git_probe, rules, scanners,
};

pub use runner::{
    AutoGcExecutedEntry, AutoGcOpts, AutoGcReport, run_auto_gc, run_auto_gc_with_sink,
};

pub(crate) fn append_gc_log(log_path: &std::path::Path, line: &str) {
    maint_core::logging::append_rotating_component_lines_locked(
        log_path,
        "autogc",
        "INFO",
        std::iter::once(line),
        maint_core::config::catalog::DEFAULT_USER_DAEMON_LOG_MAX_BYTES * 2,
        maint_core::config::catalog::DEFAULT_USER_DAEMON_LOG_KEEP_FILES,
        &maint_win32::sync::Win32LockPort,
    );
}

pub(crate) fn save_zone_cache_atomic(
    store: &maint_observe::scan_zones::ScanZoneCacheStore,
    out_dir: &std::path::Path,
) -> maint_core::error::Result<()> {
    let p = maint_observe::scan_zones::ScanZoneCacheStore::cache_path(out_dir);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut raw = serde_json::to_string(store)?;
    raw.push('\n');
    maint_core::sync::write_atomic_utf8(&p, &raw)
}
