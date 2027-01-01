//! Compact JSON object deserialization for additional `maint-core` config/rule structs.

use crate::compact_json_struct;
use crate::config::catalog_overrides::CatalogOverridesDoc;
use crate::config::network_cfg::PortsConfig;
use crate::config::policy::{
    CompanionLivenessProbeSpec, CompanionWatchReloadCfg, CustomCommandMeasureSpec,
    DohGuardPolicyCfg, GitGcCfg, HardwareGuardCfg,
};
use crate::config::session_cfg::SessionAutoLifecycleCfg;
use crate::config::telemetry_cfg::DigestPushCfg;
use crate::network_stacks::NetworkStackSpec;
use crate::rules::{AutoGcPathRuleSpec, RegisteredRuleSpec};

compact_json_struct!(NetworkStackSpec {
    "id" => id,
    "owner" => owner,
    "enabled" => enabled,
    "optional" => optional,
    "priority" => priority,
    "default_ports" => default_ports,
    "process_names" => process_names,
    "direct_hosts" => direct_hosts,
    "direct_domains" => direct_domains,
    "direct_ports" => direct_ports,
    "proxy_hosts" => proxy_hosts,
    "proxy_domains" => proxy_domains,
    "proxy_ports" => proxy_ports,
    "notes" => notes;
    serde:
    "mode" => mode,
    "profile_format" => profile_format,
    "process_aliases" => process_aliases,
    "extra_rules" => extra_rules,
    "env_policy" => env_policy,
});

compact_json_struct!(RegisteredRuleSpec {
    "id" => id,
    "zoneId" => zone_id,
    "name" => name,
    "approval" => approval,
    "actionTier" => action_tier,
    "elevate" => elevate,
    "cleanable" => cleanable,
    "usePhys" => use_phys,
    "minReportBytes" => min_report_bytes,
    "triggerGb" => trigger_gb,
    "lockProcs" => lock_procs,
    "requiresCapabilities" => requires_capabilities,
    "serviceDeps" => service_deps,
    "note" => note,
    "enabled" => enabled;
    serde:
    "origin" => origin,
    "matcher" => matcher,
    "detectPaths" => detect_paths,
});

compact_json_struct!(AutoGcPathRuleSpec {
    "id" => id,
    "zoneId" => zone_id,
    "category" => category,
    "title" => title,
    "actionTier" => action_tier,
    "actionKind" => action_kind,
    "safeAuto" => safe_auto,
    "minReclaimMb" => min_reclaim_mb,
    "triggerWatermark" => trigger_watermark,
    "lockProcs" => lock_procs,
    "wofCompressOnly" => wof_compress_only,
    "minAgeDays" => min_age_days,
    "deferredTrigger" => deferred_trigger,
    "exitDebounceSec" => exit_debounce_sec,
    "deferredTtlHours" => deferred_ttl_hours,
    "deferredCooldownHours" => deferred_cooldown_hours,
    "note" => note,
    "enabled" => enabled;
    serde:
    "origin" => origin,
    "matcher" => matcher,
});

compact_json_struct!(CompanionLivenessProbeSpec {
    "id" => id,
    "url" => url,
    "method" => method,
    "bearer_token_env" => bearer_token_env,
    "env_file" => env_file,
    "timeout_ms" => timeout_ms,
    "interval_sec" => interval_sec,
    "expected_status" => expected_status,
    "unhealthy_threshold" => unhealthy_threshold,
    "recovery_cooldown_sec" => recovery_cooldown_sec,
    "recover_command" => recover_command,
    "recover_arguments" => recover_arguments,
    "allow_non_loopback" => allow_non_loopback;
    serde:
    "json_equals" => json_equals,
});

compact_json_struct!(CompanionWatchReloadCfg {
    "enabled" => enabled,
    "watch_paths" => watch_paths,
    "include_extensions" => include_extensions,
    "ignore_dirs" => ignore_dirs,
    "debounce_sec" => debounce_sec,
    "poll_interval_sec" => poll_interval_sec,
    "auto_pause_ttl_sec" => auto_pause_ttl_sec,
    "validate_json" => validate_json,
    "preflight_command" => preflight_command,
    "preflight_arguments" => preflight_arguments,
    "reload_command" => reload_command,
    "reload_arguments" => reload_arguments,
});

compact_json_struct!(CatalogOverridesDoc {
    "schema" => schema,
    "updated" => updated,
    "servicePauseAllowlist" => service_pause_allowlist;
    serde:
    "agentCatalog" => agent_catalog,
    "governanceMatrix" => governance_matrix,
    "elevationRegistry" => elevation_registry,
    "proxyStacks" => proxy_stacks,
    "cleanCatalog" => clean_catalog,
    "portAppRules" => port_app_rules,
    "toolchainProbes" => toolchain_probes,
});

compact_json_struct!(DigestPushCfg {
    "enabled" => enabled,
    "jsonl_stream_enabled" => jsonl_stream_enabled,
    "jsonl_max_entries" => jsonl_max_entries,
    "mcp_subscribe_enabled" => mcp_subscribe_enabled,
    "sse_enabled" => sse_enabled,
    "sse_bind_addr" => sse_bind_addr,
    "sse_port" => sse_port,
    "sse_require_bearer" => sse_require_bearer,
    "trusted_hosts" => trusted_hosts,
    "require_audience" => require_audience,
    "max_concurrent_mcp_requests" => max_concurrent_mcp_requests,
    "rate_limit_rps" => rate_limit_rps,
    "named_pipe_enabled" => named_pipe_enabled,
    "pipe_name" => pipe_name;
    serde:
    "traffic" => traffic,
    "webhooks" => webhooks,
    "otlp_export_endpoints" => otlp_export_endpoints,
});

compact_json_struct!(HardwareGuardCfg {
    "enabled" => enabled,
    "max_scan_threads" => max_scan_threads,
    "battery_scan_threads" => battery_scan_threads,
    "background_io_priority" => background_io_priority,
    "defer_autogc_on_battery" => defer_autogc_on_battery,
    "defer_autogc_on_fullscreen" => defer_autogc_on_fullscreen,
    "defer_autogc_on_active_build" => defer_autogc_on_active_build,
    "active_input_throttle_sec" => active_input_throttle_sec,
    "active_build_scan_threads" => active_build_scan_threads,
    "nvme_temp_throttle_c" => nvme_temp_throttle_c,
    "nvme_temp_defer_c" => nvme_temp_defer_c,
    "nvme_temp_cache_ttl_sec" => nvme_temp_cache_ttl_sec,
    "simd_mode" => simd_mode,
    "allowed_nvme_protocol_drivers" => allowed_nvme_protocol_drivers,
    "allowed_storage_temp_drivers" => allowed_storage_temp_drivers,
    "skip_sleeping_dgpu_probes" => skip_sleeping_dgpu_probes,
    "leak_min_span_sec" => leak_min_span_sec,
    "leak_min_r_squared_bp" => leak_min_r_squared_bp,
    "leak_handle_min_baseline" => leak_handle_min_baseline,
    "leak_handle_extreme_threshold" => leak_handle_extreme_threshold,
});

compact_json_struct!(GitGcCfg {
    "enabled" => enabled,
    "safe_auto_clean_tmp_objects" => safe_auto_clean_tmp_objects,
    "safe_auto_prune_dead_worktrees" => safe_auto_prune_dead_worktrees,
    "safe_auto_repack_loose" => safe_auto_repack_loose,
    "scan_linked_worktree_artifacts" => scan_linked_worktree_artifacts,
    "extra_repo_roots" => extra_repo_roots,
    "worktree_parent_roots" => worktree_parent_roots,
    "detect_merged_stale_worktrees" => detect_merged_stale_worktrees,
    "base_ref" => base_ref,
    "stale_worktree_idle_hours" => stale_worktree_idle_hours,
    "stale_worktree_min_report_mb" => stale_worktree_min_report_mb,
    "safe_auto_clean_orphan_empty_dirs" => safe_auto_clean_orphan_empty_dirs,
    "orphan_dir_idle_hours" => orphan_dir_idle_hours,
    "loose_object_threshold" => loose_object_threshold,
    "pack_fragment_threshold" => pack_fragment_threshold,
    "min_idle_hours" => min_idle_hours,
    "tmp_min_age_hours" => tmp_min_age_hours,
    "min_report_mb" => min_report_mb,
    "include_vcs_dirs" => include_vcs_dirs,
    "max_discovery_depth" => max_discovery_depth,
    "scan_nested_repos" => scan_nested_repos,
});

compact_json_struct!(SessionAutoLifecycleCfg {
    "enabled" => enabled,
    "mode" => mode,
    "interval_hours" => interval_hours,
    "defer_when_busy" => defer_when_busy,
    "auto_l1_wof_compact" => auto_l1_wof_compact,
    "auto_l2_quarantine_clean" => auto_l2_quarantine_clean,
    "auto_l4_cold_seal" => auto_l4_cold_seal,
    "seal_min_age_days" => seal_min_age_days,
    "seal_require_distilled" => seal_require_distilled,
    "seal_max_items_per_run" => seal_max_items_per_run,
    "seal_max_mb_per_run" => seal_max_mb_per_run,
    "l1_compact_max_files_per_run" => l1_compact_max_files_per_run,
    "auto_sync_memory_bridge" => auto_sync_memory_bridge,
    "memory_bridge_sync_interval_hours" => memory_bridge_sync_interval_hours,
    "target_agents" => target_agents,
    "include_reclaim_rules" => include_reclaim_rules,
    "exclude_reclaim_rules" => exclude_reclaim_rules,
    "sync_with_autogc_ai_zone" => sync_with_autogc_ai_zone,
});

compact_json_struct!(CustomCommandMeasureSpec {
    "id" => id,
    "label" => label,
    "zone_id" => zone_id,
    "phase" => phase,
    "executable" => executable,
    "args" => args,
    "dry_run_args" => dry_run_args,
    "working_dir" => working_dir,
    "timeout_sec" => timeout_sec,
    "requires_approve" => requires_approve,
    "enabled" => enabled,
});

compact_json_struct!(DohGuardPolicyCfg {
    "browser_registry_keys" => browser_registry_keys,
    "browser_doh_templates" => browser_doh_templates,
    "browser_preferred_languages" => browser_preferred_languages,
    "disable_quic" => disable_quic,
    "disable_non_proxied_udp" => disable_non_proxied_udp,
    "enforce_privacy_policies" => enforce_privacy_policies,
    "location_service_name" => location_service_name,
    "stale_servers_to_purge" => stale_servers_to_purge,
    "probe_domains" => probe_domains,
    "probe_timeout_sec" => probe_timeout_sec,
    "retry_delay_sec" => retry_delay_sec,
    "failopen_cooldown_minutes" => failopen_cooldown_minutes,
    "restart_flag_file" => restart_flag_file,
});

compact_json_struct!(PortsConfig {
    "schema" => schema,
    "block" => block,
    "updated" => updated;
    serde:
    "roles" => roles,
    "bridges" => bridges,
    "bandPlan" => band_plan,
    "bands" => bands,
    "ephemeralPolicies" => ephemeral_policies,
    "retired" => retired,
    "clientBindings" => client_bindings,
    "appRules" => app_rules,
    "listenerProtocols" => listener_protocols,
});
