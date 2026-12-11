pub mod catalog;
pub mod catalog_overrides;
pub mod governance_cfg;
pub mod logging_cfg;
pub mod network_cfg;
pub mod policy;
pub mod prefix_trie;
pub mod session_cfg;
pub mod telemetry_cfg;

pub use catalog::{HomePaths, OutPaths, ProxySetupPaths, RepoPaths, DEFAULT_OUT_DIR};
pub use catalog_overrides::{
    AgentCatalogOverrideCfg, CatalogOverridesDoc, ElevationRegistryOverrideCfg,
    GovernanceMatrixOverrideCfg, PortAppRuleOverrideSpec, ProxyStackCatalogOverrideCfg,
    ProxyStackOverrideSpec, ToolchainProbeSpec, CATALOG_OVERRIDES_SCHEMA,
};

use crate::error::Result;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub use governance_cfg::{
    ActionTier, DocsContractCfg, ElevationRegistry, ElevationTaskEntry, ElevationTiers,
    GovernanceConstraintSpec, GovernanceMatrix,
};
pub use logging_cfg::{
    ComponentRotationCfg, DistillCfg, DomainClassifierRuleSpec, ExternalReadOnlySourceSpec,
    LifecycleCfg, LoggingPolicy, ObservabilityConfig, ThirdPartyLogCfg, WinEventLogCfg,
};
pub use network_cfg::{
    classify_observed_listener, detect_proxy_stack_for_process, BandInfo, BandPlanEntry,
    ClientBindingFormat, ClientPortBinding, DetectedProxyEndpoint, DnsDohConfig, DnsHealthState,
    DohEndpointSet, DohRotationCfg, EphemeralPolicies, ExternalDynamicSvc, NetworkConfig,
    NormalizedPortEntry, NormalizedPortMap, NormalizedPortSummary, PortAppCategory,
    PortClassification, PortRole, PortsBridges, PortsConfig, ProxyTransportKind, RegisteredService,
    RetiredPort, WslPortProxyCfg,
};
pub use policy::{
    parse_https_probe_target, AgentAdapterSpec, AgentStorageGovCfg, AppLogRetentionCfg, AutoGcCfg,
    CleanBehaviorCfg, CliLeakCategoryRule, CompanionLivenessProbeSpec, CompanionSupervisorSpec,
    CompanionWatchReloadCfg, ContextGovCfg, CustomCommandMeasureSpec, CustomProjectMarkerSpec,
    DaemonScheduleCfg, DeployPipelineCfg, DohDefaultsCfg, DohGuardPolicyCfg, HardwareGuardCfg,
    HotReloadCfg, HttpClientPolicyCfg, HttpsProbeCfg, HttpsProbeTarget, InferenceGovCfg,
    LedgerCategoryRuleSpec, LocaleTriplet, McpProfileCfg, MemoryBridgeCfg, MonitoredPluginSpec,
    NetworkLogRotationCfg, NetworkProfileCfg, OrphanPruneRuleSpec, PluginProbeSpec, Policy,
    ProcessIsolationCfg, RuntimeMonCfg, RuntimePoolsCfg, ScanZoneCfg, ScheduledTaskTemplateSpec,
    SupervisorPolicyCfg, SystemTuningCfg, TaskEventTriggerSpec, TaskHealthPolicyCfg,
    TasksCatalogCfg, ThresholdsCfg, WorkspaceAliasCfg, WslCleanCfg, WslCleanRuleSpec, WslGovCfg,
    DEFAULT_A1_DAYS, DEFAULT_A6_MIN_REPORT_MB, DEFAULT_AGENT_HEALTHY_ALL_DISK_GB,
    DEFAULT_AGENT_HEALTHY_RECLAIMABLE_SAFE_MB, DEFAULT_AGENT_HEALTHY_UNCOMPRESSED_COLD_MB,
    DEFAULT_CARGO_BUCKET_MIN_REPORT_MB, DEFAULT_CARGO_CAP_GREEN_MB, DEFAULT_CARGO_CAP_RED_MB,
    DEFAULT_CARGO_CAP_YELLOW_MB, DEFAULT_CARGO_INCREMENTAL_KEEP_SESSIONS,
    DEFAULT_CARGO_INCREMENTAL_WINDOW_H, DEFAULT_CARGO_SWEEP_DAYS_GREEN,
    DEFAULT_CARGO_SWEEP_DAYS_PRESSURE, DEFAULT_CASCADE_NO_PROXY, DEFAULT_DORMANT_ARTIFACT_MIN_MB,
    DEFAULT_DORMANT_MIN_AGE_DAYS, DEFAULT_DORMANT_TOOL_MIN_MB, DEFAULT_GOV_DEV_YELLOW_COOLDOWN_H,
    DEFAULT_GOV_SYSTEM_LOW_COOLDOWN_H, DEFAULT_M1_FULL_GB, DEFAULT_M1_HEALTHY_GB,
    DEFAULT_M2_HEALTHY_GB, DEFAULT_M3_HEALTHY_GB, DEFAULT_M4_HEALTHY_GB,
    DEFAULT_M6_BOOT_WINDOW_MINUTES, DEFAULT_M6_COMMIT_WARN_PCT,
    DEFAULT_M6_CORE_BOOT_PRIV_HEALTHY_GB, DEFAULT_M6_CORE_WINDOW_MINUTES,
    DEFAULT_M6_GHOST_COMMIT_MIN_MB, DEFAULT_M6_GHOST_COMMIT_RATIO, DEFAULT_M6_HANDLE_WARN_SYS,
    DEFAULT_M6_HANDLE_WARN_USER, DEFAULT_M6_NONPAGE_HIGH_GB, DEFAULT_M6_NONPAGE_WARN_GB,
    DEFAULT_M7_CLOCK_THROTTLE_RATIO, DEFAULT_M7_CPU_WARN_PCT, DEFAULT_M7_DPC_WARN_PCT,
    DEFAULT_M7_QUEUE_PER_CORE_WARN, DEFAULT_M8_TEMP_HIGH_C, DEFAULT_M8_TEMP_WARN_C,
    DEFAULT_M8_VRAM_WARN_PCT, DEFAULT_M9_DISK_BUSY_WARN_PCT, DEFAULT_M9_DISK_LATENCY_WARN_MS,
    DEFAULT_M9_DISK_QUEUE_WARN, DEFAULT_M9_VOL_FREE_MIN_GB, DEFAULT_M9_VOL_FREE_WARN_PCT,
    DEFAULT_MAX_IDLE_UNLOAD_SEC, DEFAULT_RULE_MIN_MB, DEFAULT_SCCACHE_CAP_GREEN_GB,
    DEFAULT_SCCACHE_CAP_RED_GB, DEFAULT_SCCACHE_CAP_YELLOW_GB, DEFAULT_SCCACHE_MIN_AGE_H,
    DEFAULT_SQLITE_VACUUM_MIN_FREELIST_PCT, DEFAULT_SQLITE_VACUUM_MIN_WAL_MB,
    DEFAULT_TIER1_MAX_ITEM_GB, DEFAULT_TREND_MAX_ROWS, DEFAULT_TREND_MIN_INTERVAL_SEC,
    DEFAULT_TRIAGE_CLEANABLE_TRIGGER_MB, DEFAULT_USN_NOISE_SUBSTRINGS, DEFAULT_WATERMARK_RED_GB,
    DEFAULT_WATERMARK_RED_PCT, DEFAULT_WATERMARK_YELLOW_GB, DEFAULT_WATERMARK_YELLOW_PCT,
    DEFAULT_WSL_PROXY_SCRIPT,
};
pub use prefix_trie::PathPrefixTrie;
pub use session_cfg::{
    default_agent_catalog_doc, load_agent_catalog_doc, validate_readonly_select_sql,
    AdapterOverrideSpec, AgentCatalogDoc, AgentParserSpec, AgentTierPolicySpec, ArchiveVaultCfg,
    GatewayInteropProfileCfg, ProtobufWireMapSpec, ReclaimRuleOverrideSpec,
    SessionAutoLifecycleCfg, SessionGovernanceCfg, SessionLifecyclePreset, SessionReclaimRuleSpec,
    SqliteSessionQuerySpec, SubAgentGcCfg,
};
pub use telemetry_cfg::{
    DigestPushCfg, DigestWebhookSpec, TelemetryDigestCfg, DEFAULT_DIGEST_PIPE_NAME,
    DEFAULT_DIGEST_SSE_BIND, DEFAULT_DIGEST_SSE_PORT,
};

#[inline]
#[must_use]
pub fn or_pos_f64(val: f64, default: f64) -> f64 {
    if val > 0.0 {
        val
    } else {
        default
    }
}

#[inline]
#[must_use]
pub fn or_pos_u32(val: u32, default: u32) -> u32 {
    if val > 0 {
        val
    } else {
        default
    }
}

#[inline]
#[must_use]
pub fn or_pos_u64(val: u64, default: u64) -> u64 {
    if val > 0 {
        val
    } else {
        default
    }
}

#[inline]
#[must_use]
pub fn or_pos_usize(val: usize, default: usize) -> usize {
    if val > 0 {
        val
    } else {
        default
    }
}

/// Deserialize a merged `serde_json::Value` through the canonical `StrRead` JSON parser,
/// avoiding duplicate `ValueDeserializer` monomorphization across large config structs.
pub fn parse_json_value<T: serde::de::DeserializeOwned>(val: &Value) -> Result<T> {
    let raw = serde_json::to_string(val)?;
    Ok(serde_json::from_str(&raw)?)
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
        if bytes[i] == b'%' {
            if let Some(rel_end) = raw[i + 1..].find('%') {
                let end = i + 1 + rel_end;
                let key = &raw[i + 1..end];
                if !key.is_empty() && !key.contains(['\\', '/', ' ']) {
                    if let Some(val) = lookup_env_ci(key) {
                        out.push_str(&val);
                        i = end + 1;
                        continue;
                    }
                }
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
    #[cfg(windows)]
    {
        None
    }
    #[cfg(not(windows))]
    {
        for (k, v) in std::env::vars_os() {
            if let Some(ks) = k.to_str() {
                if ks.eq_ignore_ascii_case(target) {
                    return Some(v.to_string_lossy().into_owned());
                }
            }
        }
        None
    }
}

/// Expand leading `~/`, `~\`, `$HOME`, `%USERPROFILE%`, and `%VAR%` environment placeholders into a normalized `PathBuf`.
#[must_use]
pub fn expand_home_and_env(raw: &str, home: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return PathBuf::new();
    }
    if trimmed == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix(r"~\"))
    {
        let expanded = expand_env_vars(rest);
        return home.join(expanded.replace('/', "\\"));
    }
    if let Some(rest) = trimmed
        .strip_prefix("$HOME/")
        .or_else(|| trimmed.strip_prefix(r"$HOME\"))
    {
        let expanded = expand_env_vars(rest);
        return home.join(expanded.replace('/', "\\"));
    }
    if trimmed == "$HOME" {
        return home.to_path_buf();
    }
    let home_str = home.to_string_lossy();
    let expanded_home = trimmed.replace("$HOME", &home_str);
    PathBuf::from(expand_env_vars(&expanded_home).replace('/', "\\"))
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
/// Nested JSON objects merge key-by-key; arrays and scalars replace the base value.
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
    if let Some(local_p) = local_overlay_path(base_path).filter(|p| p.is_file()) {
        let overlay: Value = crate::sync::read_json_no_bom(&local_p)?;
        merge_json_overlay(&mut root, overlay);
    }
    Ok(root)
}

#[cfg(test)]
mod overlay_tests {
    use crate::config::{ExternalReadOnlySourceSpec, LoggingPolicy, Policy};

    #[test]
    fn policy_and_logging_load_merge_site_local_overlays_recursively() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg_dir = td.path().join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());

        let base_pol = serde_json::json!({
            "version": "2.0",
            "system_drive": "C:",
            "dev_drive_root": "",
            "thresholds": {
                "m1_healthy_gb": 100.0,
                "m1_full_gb": 80.0
            },
            "code_roots": []
        });
        let local_pol = serde_json::json!({
            "dev_drive_root": "D:\\",
            "thresholds": {
                "m1_full_gb": 75.0
            },
            "code_roots": ["D:\\Work"]
        });
        assert!(std::fs::write(cfg_dir.join("policy.json"), base_pol.to_string()).is_ok());
        assert!(std::fs::write(cfg_dir.join("policy.local.json"), local_pol.to_string()).is_ok());

        let loaded = Policy::load_from_main_dir(td.path());
        assert!(loaded.is_ok(), "overlay policy failed: {:?}", loaded.err());
        if let Ok(pol) = loaded {
            assert_eq!(pol.version, "2.0");
            assert_eq!(pol.dev_drive_root, r"D:\");
            assert!((pol.thresholds.m1_healthy_gb - 100.0).abs() < 1e-6);
            assert!((pol.thresholds.m1_full_gb - 75.0).abs() < 1e-6);
            assert_eq!(pol.code_roots, vec![r"D:\Work".to_owned()]);
        }

        let base_log = serde_json::json!({
            "schema": 3,
            "distill": {
                "enabled": true,
                "adjacentDays": 3,
                "externalReadOnlySources": ["%LOCALAPPDATA%\\base.log"]
            }
        });
        let local_log = serde_json::json!({
            "distill": {
                "externalReadOnlySources": ["D:\\site\\extra.log"]
            }
        });
        assert!(std::fs::write(cfg_dir.join("logging-policy.json"), base_log.to_string()).is_ok());
        assert!(std::fs::write(
            cfg_dir.join("logging-policy.local.json"),
            local_log.to_string()
        )
        .is_ok());

        let lp = LoggingPolicy::load_or_default(td.path());
        assert!(lp.distill.enabled);
        assert_eq!(lp.distill.adjacent_days, 3);
        assert_eq!(
            lp.distill.external_read_only_sources,
            vec![ExternalReadOnlySourceSpec::Path(
                r"D:\site\extra.log".to_owned()
            )]
        );
    }
}
