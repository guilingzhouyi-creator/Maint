pub mod cargo_buckets;
pub mod cargo_pruner;
mod dormant_scan;
pub mod ecosystem;
pub mod executors;
pub mod git_probe;
pub mod rules;
pub mod runner;
pub mod scanners;

pub use ecosystem::{
    evaluate_ecosystem_artifacts, DeadToolchainBuildHit, EnrichedDormantArtifact, GcRootsIndex,
};
pub use rules::{AutoGcRuleSpec, AUTOGC_RULES};

pub use runner::{
    run_auto_gc, run_auto_gc_with_sink, AutoGcCandidate, AutoGcExecutedEntry, AutoGcOpts,
    AutoGcReport,
};
pub use scanners::{
    collect_redundant_incremental_sessions, discover_cargo_registry_src_roots,
    evaluate_dev_watermark, evaluate_watched_data_drives,
};

#[cfg(test)]
mod tests;
