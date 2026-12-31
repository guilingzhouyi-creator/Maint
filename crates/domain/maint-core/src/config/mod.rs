pub mod catalog;
pub mod catalog_overrides;
pub mod compact_de;
mod compact_de_extra;
mod compact_de_impls;
mod compact_de_logging;
pub mod governance_cfg;
pub mod logging_cfg;
pub mod network_cfg;
pub mod policy;
pub mod prefix_trie;
pub mod session_cfg;
pub mod telemetry_cfg;

pub use catalog::{DEFAULT_OUT_DIR, HomePaths, OutPaths, ProxySetupPaths, RepoPaths};
pub use catalog_overrides::{
    AgentCatalogOverrideCfg, CATALOG_OVERRIDES_SCHEMA, CatalogOverridesDoc,
    CleanCatalogOverrideCfg, ElevationRegistryOverrideCfg, GovernanceMatrixOverrideCfg,
    PortAppRuleOverrideSpec, ProxyStackCatalogOverrideCfg, ProxyStackOverrideSpec,
    ToolchainProbeSpec,
};

use crate::error::Result;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub use governance_cfg::{
    AccessTier, AuditMetricBag, CompareOp, DeclarativeConstraintRule, DocsContractCfg,
    ElevationRegistry, ElevationTaskEntry, ElevationTiers, GovernanceConstraintSpec,
    GovernanceLedgerFlushMode, GovernanceMatrix, GovernanceRuntimeCfg, evaluate_declarative_rule,
};
pub use logging_cfg::{
    ComponentRotationCfg, DistillCfg, DomainClassifierRuleSpec, ExternalReadOnlySourceSpec,
    LifecycleCfg, LoggingPolicy, ObservabilityConfig, ThirdPartyLogCfg, WinEventLogCfg,
};
pub use network_cfg::{
    BandInfo, BandPlanEntry, ClientBindingFormat, ClientPortBinding, DetectedProxyEndpoint,
    DnsDohConfig, DnsHealthState, DohEndpointSet, DohRotationCfg, EphemeralPolicies,
    ExternalDynamicSvc, NetworkConfig, NormalizedPortEntry, NormalizedPortMap,
    NormalizedPortSummary, PortAppCategory, PortClassification, PortRole, PortsBridges,
    PortsConfig, ProxyTransportKind, RegisteredService, RetiredPort, WslPortProxyCfg,
    classify_observed_listener, detect_proxy_stack_for_process,
};
pub use policy::{
    AgentAdapterSpec, AgentStorageGovCfg, AppLogRetentionCfg, AutoGcCfg, CleanBehaviorCfg,
    CliLeakCategoryRule, CompanionLivenessProbeSpec, CompanionReadinessCheckSpec,
    CompanionSupervisorSpec, CompanionWatchReloadCfg, ContextGovCfg, CustomCommandMeasureSpec,
    CustomProjectMarkerSpec, DEFAULT_AGENT_HEALTHY_ALL_DISK_GB,
    DEFAULT_AGENT_HEALTHY_RECLAIMABLE_SAFE_MB, DEFAULT_AGENT_HEALTHY_UNCOMPRESSED_COLD_MB,
    DEFAULT_BOOT_CORE_PRIV_HEALTHY_GIB, DEFAULT_BOOT_WINDOW_MINUTES,
    DEFAULT_CARGO_BUCKET_MIN_REPORT_MB, DEFAULT_CARGO_CAP_GREEN_MB, DEFAULT_CARGO_CAP_RED_MB,
    DEFAULT_CARGO_CAP_YELLOW_MB, DEFAULT_CARGO_INCREMENTAL_KEEP_SESSIONS,
    DEFAULT_CARGO_INCREMENTAL_WINDOW_H, DEFAULT_CARGO_SWEEP_DAYS_GREEN,
    DEFAULT_CARGO_SWEEP_DAYS_PRESSURE, DEFAULT_CASCADE_NO_PROXY, DEFAULT_CLOCK_THROTTLE_RATIO,
    DEFAULT_COMMIT_WARN_PERCENT, DEFAULT_CPU_QUEUE_PER_CORE_WARN, DEFAULT_CPU_WARN_PERCENT,
    DEFAULT_CRASH_DUMP_MIN_REPORT_MIB, DEFAULT_DISK_BUSY_WARN_PERCENT,
    DEFAULT_DISK_LATENCY_WARN_MS, DEFAULT_DISK_QUEUE_WARN, DEFAULT_DORMANT_ARTIFACT_MIN_MB,
    DEFAULT_DORMANT_MIN_AGE_DAYS, DEFAULT_DORMANT_TOOL_MIN_MB, DEFAULT_DPC_WARN_PERCENT,
    DEFAULT_ELEVATED_APPROVAL_THRESHOLD_GIB, DEFAULT_GHOST_COMMIT_MIN_MIB,
    DEFAULT_GHOST_COMMIT_RATIO, DEFAULT_GOV_DEV_YELLOW_COOLDOWN_H,
    DEFAULT_GOV_SYSTEM_LOW_COOLDOWN_H, DEFAULT_GPU_TEMP_HIGH_CELSIUS,
    DEFAULT_GPU_TEMP_WARN_CELSIUS, DEFAULT_HANDLE_WARN_SYS, DEFAULT_HANDLE_WARN_USER,
    DEFAULT_MAX_IDLE_UNLOAD_SEC, DEFAULT_MEMORY_COMMIT_WINDOW_MINUTES,
    DEFAULT_MEMORY_STANDBY_HEALTHY_GIB, DEFAULT_NONPAGED_POOL_HIGH_GIB,
    DEFAULT_NONPAGED_POOL_WARN_GIB, DEFAULT_RULE_DEFAULT_MIN_MIB, DEFAULT_SCCACHE_CAP_GREEN_GB,
    DEFAULT_SCCACHE_CAP_RED_GB, DEFAULT_SCCACHE_CAP_YELLOW_GB, DEFAULT_SCCACHE_MIN_AGE_H,
    DEFAULT_SQLITE_VACUUM_MIN_FREELIST_PCT, DEFAULT_SQLITE_VACUUM_MIN_WAL_MB,
    DEFAULT_SYSTEM_VOLUME_FREE_CRITICAL_GIB, DEFAULT_SYSTEM_VOLUME_FREE_HEALTHY_GIB,
    DEFAULT_TEMP_FILE_RETENTION_DAYS, DEFAULT_TIER1_MAX_ITEM_GB, DEFAULT_TREND_MAX_ROWS,
    DEFAULT_TREND_MIN_INTERVAL_SEC, DEFAULT_TRIAGE_CLEANABLE_TRIGGER_MIB,
    DEFAULT_USN_NOISE_SUBSTRINGS, DEFAULT_VOLUME_FREE_MIN_GIB, DEFAULT_VOLUME_FREE_WARN_PERCENT,
    DEFAULT_VRAM_WARN_PERCENT, DEFAULT_WATERMARK_RED_GB, DEFAULT_WATERMARK_RED_PCT,
    DEFAULT_WATERMARK_YELLOW_GB, DEFAULT_WATERMARK_YELLOW_PCT,
    DEFAULT_WORKSPACE_VOLUME_FREE_HEALTHY_GIB, DEFAULT_WSL_DEV_HEALTHY_GIB,
    DEFAULT_WSL_GUEST_HEALTHY_GIB, DEFAULT_WSL_PROXY_SCRIPT, DEFAULT_WSL_VHDX_HEALTHY_GIB,
    DaemonScheduleCfg, DeferredGcCfg, DeferredTriggerMode, DeployPipelineCfg, DohDefaultsCfg,
    DohGuardPolicyCfg, HardwareGuardCfg, HotReloadCfg, HttpClientPolicyCfg, HttpsProbeCfg,
    HttpsProbeMode, HttpsProbeTarget, InferenceGovCfg, LedgerCategoryRuleSpec, LocaleTriplet,
    MAX_DEFERRED_COOLDOWN_HOURS, MAX_DEFERRED_DEBOUNCE_SEC, MAX_DEFERRED_TTL_HOURS, McpProfileCfg,
    MemoryBridgeCfg, MonitoredPluginSpec, NetworkLogRotationCfg, NetworkProfileCfg,
    OrphanPruneRuleSpec, PeerNodeSpec, PluginProbeSpec, Policy, ProcessIsolationCfg,
    QuarantinePlacementMode, RuntimeMonCfg, RuntimePoolsCfg, ScanZoneCfg,
    ScheduledTaskTemplateSpec, SignatureAuditCfg, SupervisorPolicyCfg, SystemTuningCfg,
    TaskEventTriggerSpec, TaskHealthPolicyCfg, TaskPathBinding, TasksCatalogCfg, ThresholdsCfg,
    WorkspaceAliasCfg, WslCleanCfg, WslCleanRuleSpec, WslGovCfg, parse_https_probe_target,
};
pub use prefix_trie::PathPrefixTrie;
pub use session_cfg::{
    AdapterOverrideSpec, AgentCatalogDoc, AgentParserSpec, AgentTierPolicySpec, ArchiveVaultCfg,
    GatewayInteropProfileCfg, ProtobufWireMapSpec, ReclaimRuleOverrideSpec,
    SessionAutoLifecycleCfg, SessionGovernanceCfg, SessionLifecyclePreset, SessionReclaimRuleSpec,
    SqliteSessionQuerySpec, SubAgentGcCfg, UsageCsvAdapterSpec, default_agent_catalog_doc,
    load_agent_catalog_doc, validate_readonly_select_sql,
};
pub use telemetry_cfg::{
    DEFAULT_DIGEST_PIPE_NAME, DEFAULT_DIGEST_SSE_BIND, DEFAULT_DIGEST_SSE_PORT, DigestPushCfg,
    DigestWebhookSpec, TelemetryDigestCfg, TrafficProbeCfg,
};

#[inline]
#[must_use]
pub fn or_pos_f64(val: f64, default: f64) -> f64 {
    if val > 0.0 { val } else { default }
}

#[inline]
#[must_use]
pub fn or_pos_u32(val: u32, default: u32) -> u32 {
    if val > 0 { val } else { default }
}

#[inline]
#[must_use]
pub fn or_pos_u64(val: u64, default: u64) -> u64 {
    if val > 0 { val } else { default }
}

#[inline]
#[must_use]
pub fn or_pos_usize(val: usize, default: usize) -> usize {
    if val > 0 { val } else { default }
}

/// Deserialize a `serde_json::Value` via the shared slice deserializer.
pub fn parse_json_value<T: serde::de::DeserializeOwned>(val: &Value) -> Result<T> {
    let bytes = serde_json::to_vec(val)?;
    Ok(crate::json_val::from_json_bytes(&bytes)?)
}

/// Expand `%VAR%` environment placeholders using case-insensitive lookup matching Windows `[Environment]::ExpandEnvironmentVariables`.
#[must_use]
pub fn expand_env_vars(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_owned();
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len() + 32);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(rel_end) = raw[i + 1..].find('%')
        {
            let end = i + 1 + rel_end;
            let key = &raw[i + 1..end];
            if !key.is_empty()
                && !key.contains(['\\', '/', ' '])
                && let Some(val) = lookup_env_ci(key)
            {
                out.push_str(&val);
                i = end + 1;
                continue;
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn lookup_env_ci(target: &str) -> Option<String> {
    if let Ok(v) = std::env::var(target) {
        return Some(v);
    }
    if !crate::pal::platform_ports()
        .identity
        .path_style
        .case_sensitive
    {
        return None;
    }
    for (k, v) in std::env::vars_os() {
        if let Some(ks) = k.to_str()
            && ks.eq_ignore_ascii_case(target)
        {
            return Some(v.to_string_lossy().into_owned());
        }
    }
    None
}

/// Expand leading `~/`, `~\`, `$HOME`, `%USERPROFILE%`, and `%VAR%` environment placeholders into a normalized `PathBuf`.
#[must_use]
pub fn expand_home_and_env(raw: &str, home: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return PathBuf::new();
    }
    if trimmed == "~" || trimmed == "$HOME" {
        return home.to_path_buf();
    }
    let style = crate::pal::platform_ports().identity.path_style;
    let norm_sep = |s: String| -> String {
        if style.sep == '\\' && !s.contains("://") && !s.starts_with('/') {
            s.replace('/', "\\")
        } else {
            s
        }
    };
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix(r"~\"))
    {
        return home.join(norm_sep(expand_env_vars(rest)));
    }
    if let Some(rest) = trimmed
        .strip_prefix("$HOME/")
        .or_else(|| trimmed.strip_prefix(r"$HOME\"))
    {
        return home.join(norm_sep(expand_env_vars(rest)));
    }
    let home_str = home.to_string_lossy();
    let expanded_home = trimmed.replace("$HOME", &home_str);
    PathBuf::from(norm_sep(expand_env_vars(&expanded_home)))
}

/// Normalize Windows path for case-insensitive prefix comparisons (strips trailing slash except `X:\`).
#[must_use]
pub fn normalize_win_path(p: &Path) -> String {
    let raw = p.to_string_lossy().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if stripped.len() > 3 {
        stripped.trim_end_matches('\\').to_owned()
    } else {
        stripped.to_owned()
    }
}

/// Derive optional site-local overlay path (`foo.json` -> `foo.local.json`).
#[must_use]
pub fn local_overlay_path(base_path: &Path) -> Option<PathBuf> {
    let stem = base_path.file_stem()?.to_str()?;
    let file_name = match base_path.extension().and_then(|e| e.to_str()) {
        Some(ext) if !ext.is_empty() => format!("{stem}.local.{ext}"),
        _ => format!("{stem}.local"),
    };
    Some(base_path.with_file_name(file_name))
}

/// Recursively deep-merge a JSON overlay (`overlay`) into `base`.
pub fn merge_json_overlay(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(base_map), Value::Object(over_map)) => {
            for (k, v) in over_map {
                match base_map.get_mut(&k) {
                    Some(existing) if existing.is_object() && v.is_object() => {
                        merge_json_overlay(existing, v);
                    }
                    _ => {
                        base_map.insert(k, v);
                    }
                }
            }
        }
        (base_slot, new_val) => *base_slot = new_val,
    }
}

/// Read JSON from `base_path`, stripping optional UTF-8 BOM, and deep-merge any sibling `*.local.json` overlay.
pub fn load_json_with_local_overlay(base_path: &Path) -> Result<Value> {
    let mut root: Value = crate::sync::read_json_no_bom(base_path)?;
    if let Some(local_p) = local_overlay_path(base_path)
        && let Some(overlay) = read_optional_overlay(&local_p)?
    {
        merge_json_overlay(&mut root, overlay);
    }
    Ok(root)
}

/// Only absence and JSON whitespace (after BOM stripping) mean no local settings.
pub fn read_optional_overlay(path: &Path) -> Result<Option<Value>> {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(crate::MaintError::IoPath {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let clean = crate::sync::strip_utf8_bom_bytes(&raw);
    if clean
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Ok(None);
    }
    let value: Value = crate::from_json_bytes(clean)?;
    if !value.is_object() {
        return Err(crate::MaintError::InvalidConfig(format!(
            "{} must contain a JSON object",
            path.display()
        )));
    }
    Ok(Some(value))
}
