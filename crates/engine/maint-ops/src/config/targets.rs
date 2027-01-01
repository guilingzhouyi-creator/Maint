//! Unified 8-target configuration plane SSOT re-exported from [`maint_observe::facade::config_read`].

pub use maint_observe::facade::config_read::{
    ConfigTargetKind, FILE_GOVERNANCE_PROFILE_JSON, FILE_GOVERNANCE_PROFILE_LOCAL_JSON,
    FILE_INTEGRATIONS_JSON, FILE_INTEGRATIONS_LOCAL_JSON, IntegrationsCfg, load_base_json,
    load_default_json, load_effective_target_json, load_overlay_json, resolve_target_and_domain,
    resolve_target_paths_with_out, target_from_domain,
};
use std::path::{Path, PathBuf};

pub fn resolve_target_paths(main_dir: &Path, target: ConfigTargetKind) -> (PathBuf, PathBuf) {
    let out_dir = maint_core::discovery::resolve_out_dir_from_home(main_dir, None);
    resolve_target_paths_with_out(main_dir, &out_dir, target)
}
