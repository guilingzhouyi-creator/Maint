mod dto;
mod host_leaks;
mod infra;
mod migrate;
mod ops;
mod ops_extra;
mod targets;
mod validate;

pub use host_leaks::{
    FileHostLeakReport, HOST_LOCAL_GOVERNANCE_POINTERS, HOST_LOCAL_LOGGING_POINTERS,
    HOST_LOCAL_NETWORK_POINTERS, HOST_LOCAL_POLICY_POINTERS, config_split_local,
    extract_host_local_from_value, find_all_host_local_leaks, find_host_local_leaks_in_base,
    strip_host_local_from_value,
};
pub use infra::{
    commit_high_il_file_ops, commit_high_il_file_ops_with_out, invalidate_target_cache,
    record_config_mutation_event, signal_daemons_reload_json, write_config_backup_in_out_dir,
};
pub use migrate::config_migrate_v4_to_v5;
pub use ops::{
    ConfigPatchReq, compute_top_level_diff, config_domains, config_get, config_inventory,
    config_patch_or_set, config_set,
};
pub use ops_extra::{config_diff, config_reset_overlay, config_schema_summary, config_validate};
pub use targets::{
    ConfigTargetKind, FILE_GOVERNANCE_PROFILE_JSON, FILE_GOVERNANCE_PROFILE_LOCAL_JSON,
    FILE_INTEGRATIONS_JSON, FILE_INTEGRATIONS_LOCAL_JSON, IntegrationsCfg, load_base_json,
    load_default_json, load_effective_target_json, load_overlay_json, resolve_target_and_domain,
    resolve_target_paths, resolve_target_paths_with_out, target_from_domain,
};
pub use validate::validate_merged_target;
