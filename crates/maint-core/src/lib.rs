pub mod arena;
#[doc(hidden)]
pub mod __macro_support {
    pub use regex::Regex;
}

/// Lazily compile and cache a static regular expression validated at development/CI time.
#[macro_export]
macro_rules! static_regex {
    ($pattern:expr $(,)?) => {{
        static RX: ::std::sync::OnceLock<$crate::__macro_support::Regex> =
            ::std::sync::OnceLock::new();
        // ALLOW_REASON: compile-time constant regex validated by CI tests inside `static_regex!`.
        #[allow(clippy::expect_used)]
        {
            RX.get_or_init(|| {
                $crate::__macro_support::Regex::new($pattern)
                    .expect("static_regex! requires a valid regex pattern")
            })
        }
    }};
}
pub mod capabilities;
pub mod changelog;
#[cfg(any(feature = "dev-ops", test))]
pub mod compat;
pub mod config;
pub mod config_plane;
pub mod discovery;
pub mod error;
pub mod json_val;
pub mod lifecycle;
pub mod logging;
pub mod manual;
pub mod math;
pub mod mcp_contract;
pub mod network_stacks;
pub mod pal;
pub mod pool;
pub mod probe_ir;
pub mod redaction;
pub mod release_report;
pub mod rules;
pub mod store;
pub mod stream;
pub mod sync;
pub mod third_party;
pub mod tz_state;
pub mod version;

pub use arena::{
    group_sorted_collisions, partition_duplicates_by, CompactName, FastBuildHasher, FastHashMap,
    FastHashSet, GuardedTarget, InlineText, PathNodeId, PathTrieArena, StringInterner, SymId,
    Unchecked, Validated,
};
pub use capabilities::{
    build_capability_registry, build_upgrade_ssot_files, init_maint_home,
    init_maint_home_with_network, CapabilityRegistry, InitReport, NetworkInitMode,
    NetworkManagementDisclosure, ProbeSnapshot, UpgradeSsotPlan,
};
#[cfg(any(test, feature = "dev-ops"))]
pub use changelog::lint_bilingual_changelogs;
#[cfg(feature = "dev-ops")]
pub use changelog::{
    classify_bump_from_commits_and_diff, compose_release_body, compose_release_body_with_diff,
    compose_release_body_with_diff_localized, extract_commit_details, extract_unreleased_body,
    format_change_scope_note, merge_markdown_sections, parse_commits_for_changelog,
    parse_conventional_commit, parse_git_log_records, recommend_bump_from_commits,
    render_commits_markdown, render_commits_markdown_localized, summarize_commit_categories,
    sync_unreleased_section, sync_unreleased_section_with_diff,
    sync_unreleased_section_with_diff_localized, validate_commit_message, BumpClassificationReport,
    ChangeImpactTier, ChangelogCategoryBreakdown, ChangelogSection, GitCommitInput, ParsedCommit,
    RecommendedBump,
};
pub use changelog::{
    extract_version_section, lint_changelog_text, normalize_subsection_key,
    rewrite_unresolvable_doc_links_for_doc, rewrite_unresolvable_doc_links_for_prod,
    ChangelogLintReport,
};
#[cfg(any(feature = "dev-ops", test))]
pub use compat::{
    evaluate_compat_workspace, evaluate_compat_workspace_for_paths, render_compat_markdown,
    render_compat_sarif, AllowSuppressionEntry, CompatAuditReport, CompatBudgetCeiling,
    CompatCategory, CompatDimensionMetrics, CompatEntry, CompatEntryStatus, CompatViolation,
    InteropBoundaryEntry, COMPAT_REGISTRY, CURRENT_COMPAT_BUDGET, MAX_COMPAT_TTL_MINORS,
};
pub use config::{
    catalog, classify_observed_listener, detect_proxy_stack_for_process, expand_env_vars,
    expand_home_and_env, normalize_win_path, ActionTier, AgentAdapterSpec, AgentCatalogOverrideCfg,
    AppLogRetentionCfg, CatalogOverridesDoc, CleanBehaviorCfg, CompanionLivenessProbeSpec,
    CompanionSupervisorSpec, CompanionWatchReloadCfg, ContextGovCfg, CustomCommandMeasureSpec,
    CustomProjectMarkerSpec, DeployPipelineCfg, DetectedProxyEndpoint, DnsDohConfig,
    DnsHealthState, DocsContractCfg, ElevationRegistry, ElevationRegistryOverrideCfg,
    GovernanceMatrix, GovernanceMatrixOverrideCfg, HardwareGuardCfg, HomePaths, HotReloadCfg,
    InferenceGovCfg, LedgerCategoryRuleSpec, LocaleTriplet, LoggingPolicy, MemoryBridgeCfg,
    MonitoredPluginSpec, NetworkConfig, NormalizedPortEntry, NormalizedPortMap,
    NormalizedPortSummary, ObservabilityConfig, OrphanPruneRuleSpec, OutPaths, PathPrefixTrie,
    Policy, PortAppCategory, PortClassification, PortsConfig, ProcessIsolationCfg, ProxySetupPaths,
    ProxyTransportKind, RepoPaths, RuntimeMonCfg, RuntimePoolsCfg, ScheduledTaskTemplateSpec,
    TaskHealthPolicyCfg, TasksCatalogCfg, TelemetryDigestCfg, ThirdPartyLogCfg, WslGovCfg,
    DEFAULT_CASCADE_NO_PROXY, DEFAULT_OUT_DIR, DEFAULT_PROXYPAIR_DIR, DEFAULT_WSL_PROXY_SCRIPT,
};
pub use config_plane::{
    build_domain_inventory, domain_spec, global_config_plane_pool, ConfigDomainFingerprints,
    ConfigDomainId, ConfigDomainSpec, ConfigDomainStatusRow, ConfigPlanePool, ConfigPlaneSnapshot,
    CoreHostView, DaemonRuntimeView, DomainGenerationSet, SessionsMemoryView, StorageGcView,
    CONFIG_DOMAIN_SPECS,
};
pub use discovery::{
    maint_exe_display, resolve_maint_home, resolve_out_dir_from_home, MaintHomeResolution,
};
pub use error::{MaintError, MaintErrorEnvelope, Result};
pub use json_val::{
    mcp_ro_annotations, rpc_err, rpc_ok, to_pretty_json, val_bool, val_f64, val_i64, val_str,
    val_str_arr,
};
pub use lifecycle::{
    BackoffSchedule, CircuitBreaker, CircuitBreakerPolicyCfg, CircuitStateKind, CircuitTransition,
    DagEdgeSummary, DagNodeInput, DagNodeSummary, DependencyDag, DependencyKind, DependencySpec,
    LifecyclePhase, ManagedResourceKind, ManagedResourceSpec, ManagedSlotState, ManagedUnitKind,
    ProbePhaseRole, ProbePipelineState, ProbeRunner, ProbeSpec, ProbeTargetKind, ProbeVerdict,
    ReconcileAction, ReconcileStepInput,
};
pub use logging::{
    append_raw, append_rotating_component_lines_locked, append_rotating_component_lines_with,
    append_rotating_component_lines_with_cfg, append_third_party_component_log,
    component_source_scope, compress_file_to_gz, current_trace_context, enable_async_log_sink,
    flush_async_log_sink, flush_pending_rotated_archives, for_each_any_log_line,
    for_each_line_memchr, for_each_matching_line_memchr, format_utc_compact_iso, get_line_utc,
    is_third_party_component, log_metrics_snapshot, new_op_id, parse_utc_datetime,
    read_any_log_lines, rotate_log_file, shutdown_async_log_sink, utc_compact_iso_stamp,
    write_maint_event_meta_with, write_maint_event_meta_with_cfg, write_maint_event_with,
    AppendComponentLogOpts, LogLevel, LogRuntimeSnapshot, MaintEvent, MaintEventMeta,
    ThirdPartyComponentLog, TraceContext, TraceScope, UTC_COMPACT_ISO_FMT,
};
pub use manual::{
    append_manual_history_line, archive_excess_history_entries, update_manual_snapshot_line,
    validate_utf8_no_bom_nl,
};
pub use math::{
    bytes_to_mb, fmt_commas_u64, fmt_commas_usd, format_utc_iso, is_ascii_uuid, now_iso_utc,
    percent_decode, quantile, round_n, select_top_k_unstable_by, sort_by_f64_key, strip_exe_suffix,
    unix_secs_to_filetime_100ns, BoundedRing, BoundedTopK, RunningStats, BYTES_PER_GIB,
    BYTES_PER_KIB, BYTES_PER_MIB, FILETIME_TICKS_PER_SEC, UNIX_EPOCH_IN_FILETIME_SECS,
};
pub use mcp_contract::{
    bound_mcp_response_payload, build_mcp_protocol_catalog_payload, build_output_schema,
    canonical_tool_output_schema, dispatch_mcp_jsonrpc, filter_mcp_tools,
    format_mcp_resource_read_ok, format_mcp_tool_call_err, format_mcp_tool_call_ok,
    mcp_catalog_entry, mcp_tool_cluster, negotiate_mcp_protocol_version, redact_error_envelope,
    validate_clustered_action_args, validate_reports_kind_section, McpBackendEngine,
    McpToolCallErr, McpToolCallResult, McpToolCatalogEntry, McpToolCluster, ALL_MCP_CLUSTERS,
    MAX_MCP_RESPONSE_BYTES, MAX_MCP_STDIO_LINE_BYTES, MCP_TOOL_CATALOG, SUPPORTED_MCP_LOG_LEVELS,
    SUPPORTED_MCP_VERSIONS,
};
pub use network_stacks::{
    analyze_compiled_rule_shadows, compile_network_snapshot, compile_network_stacks,
    diff_pb_profiles, load_admin_network_stacks, merge_network_stacks,
    resolve_all_companion_network_envs, resolve_companion_network_env,
    save_admin_network_stacks_local, validate_network_stack_spec, validate_network_stacks_doc,
    CidrPrefix, CidrRadixSet, CompiledNetworkStacks, DomainSuffixTrie, LkgCompileRing,
    NetworkCompileSnapshot, NetworkEnvCaseMode, NetworkEnvPolicySpec, NetworkLkgEntry,
    NetworkNoProxyMode, NetworkProcessAliasSpec, NetworkRouteMode, NetworkRuleDelta,
    NetworkRuleProvenance, NetworkRuleSpec, NetworkSnapshotDiff, NetworkStackConflict,
    NetworkStackSpec, NetworkStacksDoc, PbProxyConfig, PbProxyRule, PortRangeSet,
    ProxyBridgeProfileDoc, ResolvedCompanionNetwork, DEFAULT_NETWORK_LKG_KEEP,
    NETWORK_STACKS_SCHEMA,
};
pub use pal::{
    ClockPort, CommandOutput, DirEntryMeta, FileSystemPort, HttpPort, LockPort, NoopLockPort,
    PalHttpResponse, PrivilegePort, ProcessPort, StdFileSystemPort, SystemClockPort,
    UnprivilegedPort,
};
pub use pool::{
    all_core_pool_stats, apply_json_pointer_value, aux_configs_sig, cached_agent_catalog,
    cached_doh_config, cached_elevation_registry, cached_governance_matrix, cached_logging_policy,
    cached_ports_config, global_agent_catalog_cache, global_aligned_u64_pool, global_doh_cache,
    global_elevation_registry_cache, global_governance_cache, global_io_buffer_pool,
    global_logging_policy_cache, global_path_vec_pool, global_policy_pool, global_ports_cache,
    global_regex_pool, global_u16_scratch_pool, invalidate_aux_config_caches, ports_file_sig,
    read_json_pointer_value, remove_json_pointer_value, reset_config_local_overlay,
    update_config_local_overlay, update_policy_local_overlay, AlignedU64Pool, BoundedLruCache,
    ByteBufferPool, CachedSnapshot, ConfigSnapshotCache, ConfigSnapshotPool, CorePoolsSummary,
    ObjectPool, PathVecPool, PolicySnapshot, PoolStats, PooledByteBuf, PooledGuard, RegexPool,
    U16ScratchPool,
};
pub use probe_ir::{
    evaluate_rule_matcher_pure, evaluate_rule_matcher_pure_with_opts, MatchedLeaf, ProbeEvaluation,
    ProbeProjection, RuleEvalOpts, RuleEvaluatorPort,
};
pub use redaction::{
    anomaly_domain, anomaly_signature, domain_hint_cmd, event_sig_id, event_signature,
    redact_json_value, redact_text, redact_text_cow, redact_user_paths_cow, sha1_hex8,
};
pub use release_report::{
    append_deployment_ledger_jsonl, parse_deployment_ledger, render_deployments_index_markdown,
    DeploymentLedgerEntry,
};
#[cfg(feature = "dev-ops")]
pub use release_report::{
    classify_repo_area, compute_artifact_delta, parse_cargo_test_summary, parse_git_numstat,
    render_release_dossier_markdown, AreaChangeStat, ArtifactDelta, BenchDeltaHighlight,
    CheckStatus, ReleaseBenchSummary, ReleaseChangeSummary, ReleaseDossier, VerificationGateEntry,
};
pub use rules::{
    builtin_recognition_zones, capability_satisfied, eval_aged_entries, eval_keep_newest_subdirs,
    eval_versioned_subdirs, eval_zombie_empty_dirs, glob_match_ci, glob_match_relpath_ci,
    is_shallow_system_root, is_valid_registry_id, merge_rule_specs, merge_zone_specs,
    resolve_origin_path, should_activate_rule_detect, validate_matcher_spec,
    validate_zones_and_rules, validate_zones_rules_and_autogc, AcPatternMatcher,
    AutoGcPathRuleSpec, HostPathEnv, PathOriginSpec, RecognitionZoneSpec, RegisteredRuleSpec,
    RuleMatcherSpec, SCHED_NON_FAILURE_CODES, ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT,
    ZONE_DEV_DRIVE, ZONE_OS_TEMP,
};
pub use store::{read_tail_lines, write_capped_lines, RollingStore};
pub use stream::{
    emit_stream_envelope, emit_stream_error, emit_typed_frame, NdjsonFrameV1, NdjsonWriterSink,
    NoopStreamSink, OwnedNdjsonFrameV1, StreamFrameKind, StreamSink, VecStreamSink,
    STREAM_SCHEMA_V1,
};
pub use sync::{
    camel_to_snake_key, contains_ignore_ascii_case, contains_local_file_uri,
    extract_zip_archive_safe, find_repo_root_near, is_safe_op_id, lexically_normalize_abs,
    named_mutex_key, path_mutex_name, read_json_no_bom, read_utf8_no_bom, sha256_bytes_raw,
    sha256_file_raw, sha256_hex_bytes, sha256_hex_file, sha256_parts_hex_buf, sha256_reader_raw,
    starts_with_ignore_ascii_case, strip_utf8_bom, sweep_stale_sync_artifacts,
    sweep_stale_sync_artifacts_in, truncate_chars_ellipsis, write_atomic_utf8, TempSandboxDir,
    ZipExtractLimits,
};
pub use third_party::{
    build_extension_topology, clear_companion_pause_flag, is_reserved_core_task_path,
    load_third_party_extensions, merge_user_extensions_into_policy, save_third_party_extensions,
    validate_third_party_doc, validate_third_party_safe_companion, validate_third_party_safe_task,
    write_companion_pause_flag, CompanionPauseState, ThirdPartyExtensionsDoc,
    THIRD_PARTY_EXTENSIONS_SCHEMA,
};
pub use tz_state::{
    dedup_semicolon_list, parse_geoip_json, ExitInfo, TzSwitchDecision, TzSwitchStabilizer,
};
pub use version::SemVer3;
#[cfg(feature = "dev-ops")]
pub use version::{
    compute_next_version, read_workspace_version, stamp_changelog_release,
    stamp_changelog_with_notes, write_workspace_version_atomic, BumpIntent,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn sha256_parts_hex_buf_matches_concatenated_hex_bytes() {
        let mut buf = [0u8; 64];
        let streamed = sha256_parts_hex_buf(
            &[b"magpie", b"|", b"2026-12-07T00:00:00Z", b"|", b"ok"],
            &mut buf,
        );
        assert_eq!(
            streamed,
            sha256_hex_bytes(b"magpie|2026-12-07T00:00:00Z|ok")
        );
    }

    #[test]
    fn bom_helpers_strip_leading_bom_and_parse_json() {
        assert_eq!(strip_utf8_bom("\u{FEFF}{\"ok\":true}"), "{\"ok\":true}");
        assert_eq!(strip_utf8_bom("plain"), "plain");
        if let Ok(td) = tempfile::tempdir() {
            let jp = td.path().join("bom.json");
            assert!(std::fs::write(&jp, "\u{FEFF}{\"k\":42}\n").is_ok());
            let v: Result<serde_json::Value> = read_json_no_bom(&jp);
            assert_eq!(
                v.ok().and_then(|x| x.get("k").and_then(|k| k.as_i64())),
                Some(42)
            );
        }
    }

    #[test]
    fn redaction_strips_credentials_and_tokens() {
        let out = redact_text("https://alice:s3cr3t@example.com Bearer tok_abc_123 api_key=xyz999");
        assert!(!out.contains("s3cr3t"));
        assert!(!out.contains("tok_abc_123"));
        assert!(!out.contains("xyz999"));
        assert!(out.contains("https://***@example.com"));
        assert!(out.contains("Bearer ***"));
        assert!(out.contains("api_key=***"));
    }

    #[test]
    fn anomaly_domain_matches_powershell_matrix() {
        assert_eq!(anomaly_domain("mem-audit", "Ghost=2"), "MEM");
        assert_eq!(
            anomaly_domain("runtime-governor", "infPid=123 privMb=7000 vramResMb=6000"),
            "MEM"
        );
        assert_eq!(
            anomaly_domain(
                "runtime-governor",
                "Process foo#100 monotonic growth dPriv=+320MB"
            ),
            "MEM"
        );
        assert_eq!(anomaly_domain("gpu-audit", "VRAM=96%"), "GPU");
        assert_eq!(anomaly_domain("disk-audit", "Lat=50ms"), "DISK");
        assert_eq!(
            anomaly_domain("dev-memory", "inference_server op=rerank priv=7000MB"),
            "AGENT"
        );
    }

    #[test]
    fn anomaly_signatures_collapse_identical_incidents() {
        let s1 = anomaly_signature(
            r#"{"ts":"2026-11-27T01:14:09.465Z","level":"WARN","component":"mem-audit","event":"mem_threshold_warn","opId":"audit-20261127-011238Z-d98e","pid":35484,"message":"used=11.78GB commit=71.4% Ghosts=[python#30612:845.5M/7.67x]"}"#,
        );
        let s2 = anomaly_signature(
            r#"{"ts":"2026-11-27T01:25:12.901Z","level":"WARN","component":"mem-audit","event":"mem_threshold_warn","opId":"audit-20261127-012423Z-d5e3","pid":18512,"message":"used=13.09GB commit=72.8% Ghosts=[python#99999:840.9M/7.63x]"}"#,
        );
        assert_eq!(s1, s2);

        let i1 = anomaly_signature(
            r#"{"ts":"2026-11-27T12:38:01.000Z","level":"WARN","component":"dev-memory","event":"inference_mem_spike","pid":1001,"message":"inference_server op=rerank items=20 hits=0 misses=20 maxTokens=1800 dur=900ms priv=7100.5MB vramAlloc=2280.0MB vramPeakRes=6200.0MB"}"#,
        );
        let i2 = anomaly_signature(
            r#"{"ts":"2026-11-27T12:48:01.000Z","level":"WARN","component":"dev-memory","event":"inference_mem_spike","pid":2002,"message":"inference_server op=rerank items=20 hits=12 misses=8 maxTokens=1800 dur=950ms priv=8400.1MB vramAlloc=2284.4MB vramPeakRes=7500.0MB"}"#,
        );
        assert_eq!(i1, i2);

        let m1 = anomaly_signature(
            r#"{"ts":"2026-11-28T07:19:33Z","level":"WARN","component":"runtime-governor","event":"runtime_mem_spike","pid":1,"message":"infPid=45196 privMb=5112.1 vramAllocMb=2284.4 vramResMb=2706 usedGb=23.39 freeGb=8.41 commitPct=81.9 pagesInSec=4706.2 copyHitPct=100 top=[pythonw#45196:5112M]"}"#,
        );
        let m2 = anomaly_signature(
            r#"{"ts":"2026-11-28T08:49:33Z","level":"WARN","component":"runtime-governor","event":"runtime_mem_spike","pid":2,"message":"infPid=24416 privMb=2397.8 vramAllocMb=8.1 vramResMb=20 usedGb=27.33 freeGb=4.47 commitPct=85.1 pagesInSec=242684.5 copyHitPct=0 top=[rust-analyzer#22212:2293M]"}"#,
        );
        assert_eq!(m1, m2);
    }

    #[test]
    fn protected_path_guard_enforces_prefixes_case_insensitively() {
        let pol = Policy {
            protected_prefixes: vec![r"C:\Maintenance".to_owned(), r"R:\CODE".to_owned()],
            ..Default::default()
        };
        assert!(pol.is_protected_path(Path::new(r"c:\maintenance\AGENTS.md")));
        assert!(pol.is_protected_path(Path::new(r"r:/code/")));
        assert!(!pol.is_protected_path(Path::new(r"R:\cargo-build\abc")));
        assert!(pol.is_ancestor_of_protected(Path::new(r"C:\")));
        assert!(pol.ensure_safe_to_delete_tree(Path::new(r"C:\")).is_err());
        assert!(pol.ensure_safe_to_delete_tree(Path::new(r"R:\")).is_err());
        assert!(pol
            .ensure_safe_to_delete_tree(Path::new(r"R:\cargo-build\abc"))
            .is_ok());
    }

    #[test]
    fn redaction_strips_structured_json_data_and_tokens() {
        let mut payload = serde_json::json!({
            "msg": "key sk-abcdefghijklmnopqrstuvwxyz123456 leaked",
            "apiKey": "raw_secret_val",
            "inTokens": 5000,
            "nested": ["AIzaSyDummyGoogleKey1234567890", "ghp_1234567890abcdefghij123456"]
        });
        redact_json_value(&mut payload);
        assert_eq!(payload["apiKey"], "***");
        assert_eq!(payload["inTokens"], 5000);
        let serialized = payload.to_string();
        assert!(!serialized.contains("abcdefghijklmnopqrstuvwxyz"));
        assert!(!serialized.contains("AIzaSyDummy"));
        assert!(!serialized.contains("ghp_12345678"));
    }

    #[test]
    fn named_mutex_and_atomic_write_work() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        if let Some(d) = dir {
            let p = d.path().join("sub").join("test.json");
            assert!(write_atomic_utf8(&p, "{\"ok\":true}\n").is_ok());
            assert_eq!(
                std::fs::read_to_string(&p).ok().as_deref(),
                Some("{\"ok\":true}\n")
            );
        }
        assert!(named_mutex_key("Local\\X").starts_with("Local\\Maint_"));
        assert_eq!(path_mutex_name("a/b").len(), "Local\\Maint_".len() + 16);
    }

    #[test]
    fn resolve_maint_home_honors_explicit_and_exe_parent_precedence() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(td) = dir else { return };
        let fake_home = td.path().join("custom-home");
        let bin_dir = fake_home.join("bin");
        let cfg_dir = fake_home.join("config");
        assert!(std::fs::create_dir_all(&bin_dir).is_ok());
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        assert!(write_atomic_utf8(&cfg_dir.join("policy.json"), "{}\n").is_ok());

        let fake_exe = bin_dir.join("maint.exe");
        let res_exe = resolve_maint_home(None, Some(&fake_exe));
        assert_eq!(res_exe.main_dir, fake_home);
        assert_eq!(res_exe.source, "exe_parent");
        assert!(res_exe.initialized);

        let res_cli = resolve_maint_home(Some(Path::new(r"Z:\OverrideHome")), Some(&fake_exe));
        assert_eq!(res_cli.source, "cli_arg");
        assert_eq!(res_cli.main_dir, Path::new(r"Z:\OverrideHome"));
    }

    #[test]
    fn policy_validate_rejects_inverted_thresholds_and_bad_regex() {
        let mut p = Policy::default();
        p.thresholds.m1_healthy_gb = 40.0;
        p.thresholds.m1_full_gb = 50.0;
        assert!(p.validate().is_err());

        p.thresholds.m1_full_gb = 20.0;
        p.a1_temp_exclude_regex = "[unclosed".to_owned();
        assert!(p.validate().is_err());

        p.a1_temp_exclude_regex = r"^foo$".to_owned();
        assert!(p.validate().is_ok());
    }

    #[test]
    fn init_maint_home_bootstraps_clean_empty_directory() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(td) = dir else { return };
        let home = td.path().join("fresh-home");
        let reg = build_capability_registry(ProbeSnapshot {
            maint_home: home.clone(),
            home_source: "cli_arg".to_owned(),
            out_dir: td.path().join("data"),
            system_drive: "C:".to_owned(),
            ..Default::default()
        });
        let rep = init_maint_home(&home, &reg, false);
        assert!(rep.is_ok());
        let loaded = Policy::load_from_main_dir(&home);
        assert!(loaded.is_ok());
        if let Ok(pol) = loaded {
            assert_eq!(pol.resolved_system_drive(), "C:");
            assert!(pol.resolved_dev_drive().is_none());
            assert!(!pol.autogc.auto_safe_tier1);
            assert!(pol.scan_zones.interleaved_enabled);
            assert_eq!(pol.daemon_schedule.governor_idle_interval_sec, 600);
            assert_eq!(pol.daemon_schedule.governor_pressure_interval_sec, 120);
            assert_eq!(pol.daemon_schedule.stable_poll_sleep_ms, 9000);
            assert!(pol.hardware_guard.enabled);
            assert_eq!(pol.hardware_guard.max_scan_threads, 4);
        }
        let obs = LoggingPolicy::load_or_default(&home);
        assert_eq!(obs.resolved_trend_max_rows(), 3072);
    }

    #[test]
    fn hardware_guard_validation_and_redaction_memchr_parity() {
        let mut hg = HardwareGuardCfg::default();
        assert!(hg.validate().is_ok());
        hg.simd_mode = "avx512".to_owned();
        assert!(hg.validate().is_err());
        hg.simd_mode = "auto".to_owned();
        hg.nvme_temp_defer_c = 50;
        hg.nvme_temp_throttle_c = 65;
        assert!(hg.validate().is_err());

        // Redaction prefilter parity across clean and secret-bearing strings
        let clean = "2026-12-02T10:00:00Z [INFO] [audit] usedGb=12.4 standbyGb=14.2";
        assert_eq!(redact_text(clean), clean);
        let secret = "https://u:p@host/api?token=abc Bearer t1 sk-1234567890abcdef123 AIza1234567890abcdefghij ghp_1234567890abcdefghij123";
        let red = redact_text(secret);
        assert!(!red.contains("u:p@"));
        assert!(!red.contains("t1"));
        assert!(!red.contains("sk-1234567890"));
        assert!(!red.contains("AIza1234567890"));
        assert!(!red.contains("ghp_1234567890"));

        // memchr line streaming with CRLF, BOM, and missing trailing LF
        let raw = "\u{FEFF}line1\r\nline2\nlast";
        let mut got = Vec::new();
        let res = for_each_line_memchr(std::io::Cursor::new(raw.as_bytes()), |idx, b| {
            got.push((idx, String::from_utf8_lossy(b).into_owned()));
        });
        assert!(res.is_ok());
        assert_eq!(
            got,
            vec![
                (0, "line1".to_owned()),
                (1, "line2".to_owned()),
                (2, "last".to_owned())
            ]
        );
    }

    #[test]
    fn fuzz_seed_regression_smoke() {
        let adv_strings = [
            "",
            "\0\u{FFFD}\r\n",
            "***???***",
            "Bearer \0secret\tghp_abc12345678901234567890",
            r#"{"a":{"b":{"c":[]}},"arr":[1,true,null,"中文{[}]\\\""]}"#,
        ];
        for seed in adv_strings {
            let _ = redact_text(seed);
            let _ = rules::glob_match_ci(seed, "SampleFile.log");
            let _ = rules::glob_match_ci("*Sample*", seed);
            let _ = to_pretty_json(&seed);
        }
        let mut base = serde_json::json!({ "version": "2.0", "nested": { "k": 1 } });
        for overlay in [
            serde_json::Value::Null,
            serde_json::json!({ "nested": { "k": 2, "extra": [1, 2] } }),
            serde_json::json!([1, 2, 3]),
        ] {
            config::merge_json_overlay(&mut base, overlay);
        }
    }
}
