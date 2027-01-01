#![forbid(unsafe_code)]

pub use maint_primitives::{
    AdaptiveSubtreeSet, FastFxHasher64, FileStamp, GpuPowerState, HANDLE_SCAN_START_GATE,
    HandleScanConfig, HandleScanCursor, HandleScanEvent, HandleScanHit, HandleScanOutcome,
    HandleScanRequest, HybridCpuTopology, LeakTrendPolicy, MAX_HANDLE_SCAN_LINE_BYTES, MftDataRun,
    NtBirthTicks, PCT_GUARD_BELOW_75, PCT_GUARD_BELOW_85, PCT_GUARD_BELOW_90,
    PCW_PROCESSOR_BASE_ID, PCW_PROCESSOR_NUMERATOR_ID, PROCESS_DISK_COUNTERS_LEN, PcwFreqSample,
    ProcessDiskCounters, ProcessInstanceId, ProcessInstanceState, ProcessPowerState,
    ProcessTerminateOutcome, RegistryHive, RegistryValueSnapshot, ServiceStartMode,
    SignatureAuditPolicy, SignatureAuditResult, SignatureState, SparseOrderTable,
    StateRestoreStatus, StateUndoEntry, StorageDriverSafety, TrendSample, TrendVerdict,
    TrigramBloom, WindowedShrinkTracker, arena, bounds, cache_padded, ct_eq_bytes,
    decode_mft_run_list, decode_pcw_freq_counterset, decode_process_disk_counters_trailer,
    dequantize_pct_eighth_guarded, diffuse_idle_residual, dod_telemetry, eytzinger, fnv1a64_bytes,
    fnv1a64_str, fnv1a64_update, fuse_filter, german_str, governance_port, handle_scan, hash_util,
    hex_nibble, is_ascii_hex_with_len, is_nonzero_ascii_hex_id, limits, perception, process_id,
    quantize_pct_eighth_guarded, radix_rules, signatures, state_undo, stats, strings, win_codecs,
};
#[cfg(feature = "regex-rules")]
#[doc(hidden)]
pub mod __macro_support {
    pub use regex::Regex;
}

/// Lazily compile and cache a static regular expression validated at development/CI time.
#[cfg(feature = "regex-rules")]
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
pub mod companion;
pub mod config;
pub mod config_plane;
pub mod discovery;
pub mod error;
pub mod exec_ctx;
pub mod json_val;
pub mod lifecycle;
pub mod logging;
pub mod manual;
pub mod math;
pub mod net_url;
pub mod network_envelope;
pub mod network_stacks;
pub mod open_bus;
pub mod pal;
pub mod platform_dto;
pub mod pool;
pub mod probe_ir;
pub mod probes;
pub mod redaction;
pub mod release_report;
pub mod rules;
pub mod store;
pub mod stream;
pub mod submission_ring;
pub mod sync;
pub mod third_party;
pub mod tz_state;
pub mod utc_time;
pub mod version;

pub use arena::{
    CompactName, FastBuildHasher, FastHashMap, FastHashSet, GuardedTarget, InlineText, PathNodeId,
    PathStyle, PathTrieArena, StringInterner, SymId, Unchecked, Validated, group_sorted_collisions,
    partition_duplicates_by,
};
pub use bounds::{
    BoundRangeF64, BoundRangeI64, BoundRangeU32, BoundRangeU64, BoundRangeUsize, BoundedI64,
    BoundedU32, BoundedU64, BoundedUsize, NonEmptyTrimmed, OptF32,
};
pub use cache_padded::{CACHE_LINE_BYTES_ARM64_BIG, CACHE_LINE_BYTES_X86_RISCV, CachePadded};
pub use capabilities::{
    CapabilityRegistry, InitReport, NetworkInitMode, NetworkManagementDisclosure, ProbeSnapshot,
    UpgradeSsotPlan, build_capability_registry, build_upgrade_ssot_files, init_maint_home,
    init_maint_home_with_network,
};
pub use config::{
    AccessTier, AgentAdapterSpec, AgentCatalogOverrideCfg, AppLogRetentionCfg, CatalogOverridesDoc,
    CleanBehaviorCfg, CleanCatalogOverrideCfg, CliLeakCategoryRule, CompanionLivenessProbeSpec,
    CompanionReadinessCheckSpec, CompanionSupervisorSpec, CompanionWatchReloadCfg, ContextGovCfg,
    CustomCommandMeasureSpec, CustomProjectMarkerSpec, DEFAULT_CASCADE_NO_PROXY, DEFAULT_OUT_DIR,
    DEFAULT_WSL_PROXY_SCRIPT, DeferredGcCfg, DeferredTriggerMode, DeployPipelineCfg,
    DetectedProxyEndpoint, DnsDohConfig, DnsHealthState, DocsContractCfg, DomainClassifierRuleSpec,
    ElevationRegistry, ElevationRegistryOverrideCfg, ExternalReadOnlySourceSpec, GovernanceMatrix,
    GovernanceMatrixOverrideCfg, GovernanceRuntimeCfg, HardwareGuardCfg, HomePaths, HotReloadCfg,
    InferenceGovCfg, LedgerCategoryRuleSpec, LocaleTriplet, LoggingPolicy, MemoryBridgeCfg,
    MonitoredPluginSpec, NetworkConfig, NormalizedPortEntry, NormalizedPortMap,
    NormalizedPortSummary, ObservabilityConfig, OrphanPruneRuleSpec, OutPaths, PathPrefixTrie,
    PluginProbeSpec, Policy, PortAppCategory, PortAppRuleOverrideSpec, PortClassification,
    PortsConfig, ProcessIsolationCfg, ProxySetupPaths, ProxyStackCatalogOverrideCfg,
    ProxyStackOverrideSpec, ProxyTransportKind, QuarantinePlacementMode, RepoPaths, RuntimeMonCfg,
    RuntimePoolsCfg, ScheduledTaskTemplateSpec, TaskEventTriggerSpec, TaskHealthPolicyCfg,
    TaskPathBinding, TasksCatalogCfg, TelemetryDigestCfg, ThirdPartyLogCfg, ToolchainProbeSpec,
    WslCleanRuleSpec, WslGovCfg, catalog, classify_observed_listener,
    detect_proxy_stack_for_process, expand_env_vars, expand_home_and_env, normalize_win_path,
};
pub use config_plane::{
    CONFIG_DOMAIN_SPECS, ConfigDomainFingerprints, ConfigDomainId, ConfigDomainSpec,
    ConfigDomainStatusRow, ConfigPlanePool, ConfigPlaneSnapshot, CoreHostView, DaemonRuntimeView,
    DomainGenerationSet, SessionsMemoryView, StorageGcView, build_domain_inventory, domain_spec,
    global_config_plane_pool,
};
pub use discovery::{
    HostUserDirs, MaintHomeResolution, host_user_dirs, maint_exe_display, resolve_maint_home,
    resolve_out_dir_from_home,
};
pub use error::{MaintError, MaintErrorEnvelope, Result};
pub use exec_ctx::{ExecutionContext, ExposurePolicy};
pub use eytzinger::{BitSet64, BitSetOnesIter, EytzingerIndex};
pub use fuse_filter::BinaryFuse8;
pub use german_str::{GERMAN_STR_INLINE_MAX, GermanString16, GermanStringArena};
pub use governance_port::{GovernancePolicyDenial, GovernancePolicyPort};
pub use json_val::{
    from_json_bytes, from_json_value, mcp_ro_annotations, rpc_err, rpc_ok, to_json_value,
    to_pretty_json, val_bool, val_f64, val_i64, val_str, val_str_arr, write_json_bytes,
};
pub use lifecycle::{
    BackoffSchedule, CircuitBreaker, CircuitBreakerPolicyCfg, CircuitStateKind, CircuitTransition,
    DagEdgeSummary, DagNodeInput, DagNodeSummary, DependencyDag, DependencyKind, DependencySpec,
    LifecyclePhase, ManagedResourceKind, ManagedResourceSpec, ManagedSlotState, ManagedUnitKind,
    ProbePhaseRole, ProbePipelineState, ProbeRunner, ProbeSpec, ProbeTargetKind, ProbeVerdict,
    ReconcileAction, ReconcileStepInput,
};
pub use logging::{
    AppendComponentLogOpts, LogLevel, LogRuntimeSnapshot, MaintEvent, MaintEventMeta,
    ThirdPartyComponentLog, TraceContext, TraceScope, UTC_COMPACT_ISO_FMT, append_raw,
    append_rotating_component_lines_locked, append_rotating_component_lines_with,
    append_rotating_component_lines_with_cfg, append_third_party_component_log,
    component_source_scope, compress_file_to_gz, current_trace_context, enable_async_log_sink,
    enable_async_log_sink_with_policy, flush_async_log_sink, flush_pending_rotated_archives,
    for_each_any_log_line, for_each_line_memchr, for_each_matching_line_memchr,
    format_utc_compact_iso, get_line_utc, is_third_party_component, log_metrics_snapshot,
    new_op_id, parse_utc_datetime, read_any_log_lines, rotate_log_file, shutdown_async_log_sink,
    utc_compact_iso_stamp, write_maint_event, write_maint_event_meta, write_maint_event_meta_with,
    write_maint_event_meta_with_cfg, write_maint_event_with,
};
pub use manual::{
    append_manual_history_line, archive_excess_history_entries,
    rewrite_unresolvable_doc_links_for_doc, rewrite_unresolvable_doc_links_for_prod,
    update_manual_snapshot_line, validate_utf8_no_bom_nl,
};
pub use math::{
    BYTES_PER_GIB, BYTES_PER_KIB, BYTES_PER_MIB, BoundedRing, BoundedTopK, FILETIME_TICKS_PER_SEC,
    RunningStats, UNIX_EPOCH_IN_FILETIME_SECS, bytes_to_mb, fmt_commas_u64, fmt_commas_usd,
    format_utc_iso, is_ascii_uuid, now_iso_utc, now_iso_utc_stack, percent_decode, quantile,
    round_n, select_top_k_unstable_by, sort_by_f64_key, strip_exe_suffix,
    unix_secs_to_filetime_100ns,
};
pub use network_stacks::{
    CidrPrefix, CidrRadixSet, CompiledNetworkStacks, DEFAULT_NETWORK_LKG_KEEP, DomainSuffixTrie,
    LkgCompileRing, NETWORK_STACKS_SCHEMA, NetworkCompileSnapshot, NetworkEnvCaseMode,
    NetworkEnvPolicySpec, NetworkLkgEntry, NetworkNoProxyMode, NetworkProcessAliasSpec,
    NetworkRouteMode, NetworkRuleDelta, NetworkRuleProvenance, NetworkRuleSpec,
    NetworkSnapshotDiff, NetworkStackConflict, NetworkStackSpec, NetworkStacksDoc, PbProxyConfig,
    PbProxyRule, PortRangeSet, ProxyBridgeProfileDoc, ResolvedCompanionNetwork,
    analyze_compiled_rule_shadows, compile_network_snapshot, compile_network_stacks,
    diff_pb_profiles, load_admin_network_stacks, merge_network_stacks,
    resolve_all_companion_network_envs, resolve_companion_network_env,
    save_admin_network_stacks_local, validate_network_stack_spec, validate_network_stacks_doc,
};
pub use pal::{
    CapabilityUnavailable, ClockPort, DaemonControlPort, DirEntryMeta, EntropyPort, FileSystemPort,
    FsOptimizationPort, FsVolumePort, HostPathsPort, HostTelemetryPort, HttpClientPort,
    HttpPortResponse, IpcBusListener, IpcBusListenerPort, KernelDirStats, KernelEntryInfo,
    KernelFileStat, KernelPathProbePort, LockPort, NetworkProbeAndConfigPort, NoopLockPort,
    PalBackendKind, PlatformIdentity, PlatformPorts, PlatformProfilePort, PlatformRuleCatalogPort,
    PortOutcome, PrivilegePort, ProcessControlPort, ProcessSpawnPort, StdDaemonControlPort,
    StdEntropyPort, StdFileSystemPort, StdFsOptimizationPort, StdFsVolumePort, StdHostPathsPort,
    StdHostTelemetryPort, StdHttpClientPort, StdIpcBusListenerPort, StdKernelPathProbePort,
    StdNetworkProbeAndConfigPort, StdPlatformProfilePort, StdPlatformRuleCatalogPort,
    StdPrivilegePort, StdProcessControlPort, StdProcessSpawnPort, StdTaskAndElevationPort,
    SystemClockPort, TaskAndElevationPort, default_std_platform_ports, http_client_port,
    is_native_pal_initialized, kernel_probe_port, platform_ports, privilege_port,
    register_kernel_probe_port, register_platform_ports, validate_open_ipc_endpoint,
    with_named_lock,
};
pub use platform_dto::{
    AcceleratorOrPciSummary, BlockDeviceSummary, FileCompressionState, HostHardwareQuick,
    NetworkInterfaceSummary, NetworkTrafficCounters, OsMemoryQuick, PeerNodeTelemetrySnapshot,
    SystemBoardIdentity, TcpListenerRow, VolumeForecast, VolumeScanBackend, VolumeSpaceInfo,
    WorkspaceRoleScope,
};
pub use pool::{
    AlignedU64Pool, BoundedLruCache, ByteBufferPool, CachedSnapshot, CompiledRegex,
    ConfigSnapshotCache, ConfigSnapshotPool, CorePoolsSummary, ObjectPool, PathVecPool,
    PolicySnapshot, PoolStats, PooledByteBuf, PooledGuard, RegexPool, U16ScratchPool,
    active_guard_pool_hints, all_core_pool_stats, apply_json_pointer_value, aux_configs_sig,
    cached_agent_catalog, cached_logging_policy, global_agent_catalog_cache,
    global_aligned_u64_pool, global_io_buffer_pool, global_logging_policy_cache,
    global_path_vec_pool, global_policy_pool, global_regex_pool, global_u16_scratch_pool,
    invalidate_aux_config_caches, read_json_pointer_value, remove_json_pointer_value,
    reset_config_local_overlay, scope_map_bounded, set_guard_pool_hints,
    update_config_local_overlay, update_policy_local_overlay,
};
pub use probe_ir::{
    MatchedLeaf, ProbeEvaluation, ProbeProjection, RuleEvalOpts, RuleEvaluatorPort,
    evaluate_rule_matcher_pure, evaluate_rule_matcher_pure_with_opts,
};
pub use redaction::{
    anomaly_domain, anomaly_signature, domain_hint_cmd, domain_hint_cmd_with_rules, event_sig_id,
    event_signature, redact_json_value, redact_text, redact_text_cow, redact_user_paths_cow,
    sha1_hex8,
};
pub use release_report::{
    DeploymentLedgerEntry, append_deployment_ledger_jsonl, parse_deployment_ledger,
    render_deployments_index_markdown,
};
pub use rules::{
    AcPatternMatcher, AnchorGroupedWalkPlanner, AutoGcPathRuleSpec, HostAnchorTable, HostPathEnv,
    PathOriginSpec, PlannedWalkRoot, RecognitionZoneSpec, RegisteredRuleSpec, RuleMatcherSpec,
    SCHED_NON_FAILURE_CODES, SemanticAnchor, ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE,
    ZONE_OS_TEMP, builtin_recognition_zones, capability_satisfied, eval_aged_entries,
    eval_keep_newest_subdirs, eval_versioned_subdirs, eval_zombie_empty_dirs, glob_match_ci,
    glob_match_relpath_ci, is_shallow_system_root, is_valid_registry_id, merge_rule_specs,
    merge_zone_specs, resolve_origin_path, should_activate_rule_detect, validate_matcher_spec,
    validate_zones_and_rules, validate_zones_rules_and_autogc,
};
pub use stats::{
    ChangePointAlert, ChangePointDirection, CusumDetector, DdSketch, EwmaState, EwmaTracker,
    detect_series_change_points,
};
pub use store::{RollingStore, read_tail_lines, scan_tail_jsonl_bytes_rev, write_capped_lines};
pub use stream::{
    NdjsonFrameV1, NdjsonWriterSink, OwnedNdjsonFrameV1, STREAM_SCHEMA_V1, StreamFrameKind,
    StreamPageSummary, StreamSink, emit_stream_envelope, emit_stream_error, emit_typed_frame,
    format_ndjson_frame_redacted,
};
pub use strings::{
    ApprovalMode, HEX_PAIRS, Severity, encode_hex_lower, push_hex_lower, push_hex_lower_32,
};
pub use submission_ring::{TypedIoCqe, TypedIoSqe};
pub use sync::{
    Sha256Writer, TempStageDir, ZipExtractLimits, camel_to_snake_key, contains_ignore_ascii_case,
    contains_local_file_uri, extract_zip_archive_safe, find_git_repo_root_in_ancestors,
    find_repo_root_near, is_safe_op_id, lexically_normalize_abs, named_mutex_key, path_mutex_name,
    read_json_no_bom, read_utf8_no_bom, sha256_bytes_raw, sha256_file_raw, sha256_hex_bytes,
    sha256_hex_file, sha256_parts_hex_into, sha256_reader_raw, starts_with_ignore_ascii_case,
    strip_utf8_bom, sweep_stale_sync_artifacts, sweep_stale_sync_artifacts_in,
    truncate_chars_ellipsis, write_atomic_utf8, write_json_atomic, write_json_atomic_no_sync,
};
pub use third_party::effective_policy_with_user_extensions;
pub use third_party::{
    CompanionPauseState, THIRD_PARTY_EXTENSIONS_SCHEMA, ThirdPartyExtensionsDoc,
    build_extension_topology, clear_companion_pause_flag, is_reserved_core_task_path,
    load_third_party_extensions, merge_user_extensions_into_policy, save_third_party_extensions,
    validate_third_party_doc, validate_third_party_safe_companion, validate_third_party_safe_task,
    validate_third_party_safe_task_with_policy, write_companion_pause_flag,
};
pub use tz_state::{
    ExitInfo, TzSwitchDecision, TzSwitchStabilizer, dedup_semicolon_list, parse_geoip_json,
};
pub use utc_time::{
    CivilDate, CivilDateTime, OffsetDateTime, TimeDelta, UtcTimestamp, Weekday,
    format_local_rfc3339_from_civil, parse_rfc3339,
};
pub use version::SemVer3;
