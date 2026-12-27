mod catalog_merge;
mod env_planner;
mod types;
mod types_de;
mod validate_eval;
mod walk_planner;

pub use catalog_merge::{
    builtin_recognition_zones, builtin_recognition_zones_with_catalog, capability_satisfied,
    is_valid_registry_id, merge_rule_specs, merge_zone_specs, merge_zone_specs_with_catalog,
    validate_matcher_spec,
};
pub use env_planner::{AcPatternMatcher, HostPathEnv, RegisteredRuleSpec};
pub use types::{
    AutoGcPathRuleSpec, HostAnchorTable, PathOriginSpec, RecognitionZoneSpec, RuleMatcherSpec,
    SCHED_NON_FAILURE_CODES, SemanticAnchor, ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE,
    ZONE_OS_TEMP, is_shallow_system_root,
};
pub use validate_eval::{
    eval_aged_entries, eval_keep_newest_subdirs, eval_versioned_subdirs, eval_zombie_empty_dirs,
    glob_match_ci, glob_match_relpath_ci, should_activate_rule_detect, validate_zones_and_rules,
    validate_zones_rules_and_autogc,
};
pub use walk_planner::{AnchorGroupedWalkPlanner, PlannedWalkRoot, resolve_origin_path};
