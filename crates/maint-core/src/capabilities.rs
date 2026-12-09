use crate::config::{
    ElevationRegistry, GovernanceMatrix, LoggingPolicy, NetworkProfileCfg, Policy, PortsConfig,
    ThresholdsCfg,
};
use crate::error::Result;
use crate::sync::write_atomic_utf8;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "UPPERCASE")]
pub enum CapabilityStatus {
    Available,
    Skipped { reason: String },
    Degraded { detail: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredVolume {
    pub drive: String,
    pub filesystem: String,
    #[serde(rename = "isSystem")]
    pub is_system: bool,
    #[serde(rename = "isDevDrive")]
    pub is_dev_drive: bool,
    #[serde(rename = "sizeGb")]
    pub size_gb: f64,
    #[serde(rename = "freeGb")]
    pub free_gb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuCapability {
    pub present: bool,
    pub adapter_names: Vec<String>,
    pub nvml_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxyCapability {
    pub configured: bool,
    pub ports_json_present: bool,
    pub bridge_exe_present: bool,
    pub proxy_detected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkManagementDisclosure {
    #[serde(rename = "disclosureNeeded", default)]
    pub disclosure_needed: bool,
    #[serde(rename = "currentlyManaged", default)]
    pub currently_managed: bool,
    #[serde(rename = "portsConfigPresent", default)]
    pub ports_config_present: bool,
    #[serde(rename = "activePreset", default)]
    pub active_preset: String,
    #[serde(rename = "detectedListenersCount", default)]
    pub detected_listeners_count: usize,
    #[serde(rename = "listeningPortsSample", default)]
    pub listening_ports_sample: Vec<String>,
    #[serde(rename = "availablePresets", default)]
    pub available_presets: Vec<String>,
    #[serde(rename = "detectedProxyApps", default)]
    pub detected_proxy_apps: Vec<String>,
    #[serde(rename = "normalizedCategories", default)]
    pub normalized_categories: BTreeMap<String, usize>,
    #[serde(rename = "recommendedProtocols", default)]
    pub recommended_protocols: Vec<String>,
    #[serde(rename = "promptSummary", default)]
    pub prompt_summary: String,
    #[serde(skip)]
    pub discovered_listeners: Vec<(u16, String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NetworkInitMode {
    #[default]
    Ask,
    Managed,
    Skip,
    Preset(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WindowsOptimizationCapability {
    #[serde(rename = "defenderRtpEnabled", default)]
    pub defender_rtp_enabled: Option<bool>,
    #[serde(rename = "devDriveProtection", default)]
    pub dev_drive_protection: Option<bool>,
    #[serde(rename = "defenderExclusionPathsCount", default)]
    pub defender_exclusion_paths_count: Option<usize>,
    #[serde(rename = "memoryCompressionRunning", default)]
    pub memory_compression_running: bool,
    #[serde(rename = "wslConfigPresent", default)]
    pub wsl_config_present: bool,
    #[serde(rename = "wslAutoMemoryReclaim", default)]
    pub wsl_auto_memory_reclaim: Option<String>,
    #[serde(rename = "wslSparseVhdConfigured", default)]
    pub wsl_sparse_vhd_configured: Option<bool>,
    #[serde(rename = "longPathsEnabled", default)]
    pub long_paths_enabled: Option<bool>,
    #[serde(rename = "developerModeEnabled", default)]
    pub developer_mode_enabled: Option<bool>,
    #[serde(rename = "pendingReboot", default)]
    pub pending_reboot: bool,
    #[serde(rename = "activePowerScheme", default)]
    pub active_power_scheme: Option<String>,
}

/// Parse `%USERPROFILE%\.wslconfig` INI settings for generalized WSL2 memory/VHD optimization telemetry.
#[must_use]
pub fn parse_wslconfig_settings(raw: &str) -> (Option<String>, Option<bool>) {
    let mut reclaim = None;
    let mut sparse = None;
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.starts_with('[') || trimmed.starts_with(';') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "automemoryreclaim" if !val.is_empty() => {
                reclaim = Some(val.to_owned());
            }
            "sparsevhd" => {
                let low = val.to_ascii_lowercase();
                if matches!(low.as_str(), "true" | "1" | "yes") {
                    sparse = Some(true);
                } else if matches!(low.as_str(), "false" | "0" | "no") {
                    sparse = Some(false);
                }
            }
            _ => {}
        }
    }
    (reclaim, sparse)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredAgentStore {
    pub id: String,
    pub path: String,
    pub present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedCapability {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityRegistry {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "maintHome")]
    pub maint_home: String,
    #[serde(rename = "homeSource")]
    pub home_source: String,
    #[serde(rename = "outDir")]
    pub out_dir: String,
    #[serde(rename = "systemDrive")]
    pub system_drive: String,
    #[serde(rename = "devDriveRoot")]
    pub dev_drive_root: Option<String>,
    pub volumes: Vec<DiscoveredVolume>,
    #[serde(rename = "wslDistros")]
    pub wsl_distros: Vec<String>,
    pub gpu: GpuCapability,
    #[serde(rename = "proxyStack")]
    pub proxy_stack: ProxyCapability,
    #[serde(rename = "agentStores")]
    pub agent_stores: Vec<DiscoveredAgentStore>,
    #[serde(rename = "memoryBridgeAvailable")]
    pub memory_bridge_available: bool,
    #[serde(default)]
    pub toolchains: Vec<String>,
    #[serde(rename = "windowsOptimization", default)]
    pub windows_optimization: WindowsOptimizationCapability,
    #[serde(rename = "toolCachePaths", default)]
    pub tool_cache_paths: BTreeMap<String, String>,
    #[serde(rename = "networkDisclosure", default)]
    pub network_disclosure: NetworkManagementDisclosure,
    #[serde(rename = "degradedOrSkipped")]
    pub degraded_or_skipped: Vec<SkippedCapability>,
}

/// Pure OS-agnostic input bundle fed by platform probes to build a `CapabilityRegistry`.
#[derive(Debug, Clone, Default)]
pub struct ProbeSnapshot {
    pub maint_home: PathBuf,
    pub home_source: String,
    pub out_dir: PathBuf,
    pub system_drive: String,
    pub volumes: Vec<DiscoveredVolume>,
    pub wsl_distros: Vec<String>,
    pub gpu: GpuCapability,
    pub proxy_stack: ProxyCapability,
    pub agent_stores: Vec<DiscoveredAgentStore>,
    pub memory_bridge_available: bool,
    pub toolchains: Vec<String>,
    pub windows_optimization: WindowsOptimizationCapability,
    pub tool_cache_paths: BTreeMap<String, String>,
    pub network_disclosure: NetworkManagementDisclosure,
}

/// Construct a deterministic `CapabilityRegistry` classifying optional subsystems gracefully.
#[must_use]
pub fn build_capability_registry(snap: ProbeSnapshot) -> CapabilityRegistry {
    let dev_drive = snap
        .volumes
        .iter()
        .find(|v| !v.is_system && v.is_dev_drive)
        .or_else(|| snap.volumes.iter().find(|v| !v.is_system))
        .map(|v| {
            format!(
                "{}{}",
                v.drive.trim_end_matches(['\\', '/']),
                std::path::MAIN_SEPARATOR
            )
        });

    let mut skipped = Vec::new();
    if dev_drive.is_none() {
        skipped.push(SkippedCapability {
            id: "dev_drive".to_owned(),
            reason: "no secondary/ReFS Dev Drive detected; secondary-volume probes skipped"
                .to_owned(),
        });
    }
    if snap.wsl_distros.is_empty() {
        skipped.push(SkippedCapability {
            id: "wsl".to_owned(),
            reason: "no WSL distributions detected".to_owned(),
        });
    }
    if !snap.gpu.nvml_available {
        skipped.push(SkippedCapability {
            id: "nvml".to_owned(),
            reason: "nvml.dll telemetry unavailable; NVIDIA GPU probes degraded/skipped".to_owned(),
        });
    }
    if !snap.proxy_stack.configured {
        skipped.push(SkippedCapability {
            id: "network_stack".to_owned(),
            reason: "network_profile neutral/disabled by default; opt in via `maint init --network-mode managed|preset` or MCP `maint_net_config`".to_owned(),
        });
    }
    if !snap.memory_bridge_available {
        skipped.push(SkippedCapability {
            id: "memory_bridge".to_owned(),
            reason: "no optional memory_bridge hook configured/present".to_owned(),
        });
    }

    CapabilityRegistry {
        schema_version: 1,
        maint_home: snap.maint_home.display().to_string(),
        home_source: snap.home_source,
        out_dir: snap.out_dir.display().to_string(),
        system_drive: snap.system_drive,
        dev_drive_root: dev_drive,
        volumes: snap.volumes,
        wsl_distros: snap.wsl_distros,
        gpu: snap.gpu,
        proxy_stack: snap.proxy_stack,
        agent_stores: snap.agent_stores,
        memory_bridge_available: snap.memory_bridge_available,
        toolchains: snap.toolchains,
        windows_optimization: snap.windows_optimization,
        tool_cache_paths: snap.tool_cache_paths,
        network_disclosure: snap.network_disclosure,
        degraded_or_skipped: skipped,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct InitReport {
    #[serde(rename = "maintHome")]
    pub maint_home: String,
    #[serde(rename = "writtenFiles")]
    pub written_files: Vec<String>,
    #[serde(rename = "skippedFiles")]
    pub skipped_files: Vec<String>,
    #[serde(
        rename = "networkGovernanceNotice",
        skip_serializing_if = "Option::is_none"
    )]
    pub network_governance_notice: Option<String>,
}

/// Generate a standalone baseline config layout under `<main_dir>\config\` with neutral defaults unless opted-in.
pub fn init_maint_home(
    main_dir: &Path,
    registry: &CapabilityRegistry,
    force: bool,
) -> Result<InitReport> {
    init_maint_home_with_network(main_dir, registry, force, NetworkInitMode::Ask)
}

/// Generate standalone baseline config layout and optionally configure normalized local network port/stack governance.
pub fn init_maint_home_with_network(
    main_dir: &Path,
    registry: &CapabilityRegistry,
    force: bool,
    net_mode: NetworkInitMode,
) -> Result<InitReport> {
    let cfg_dir = crate::HomePaths::new(main_dir).config_dir();
    fs::create_dir_all(&cfg_dir)?;
    let home_ref = if registry.maint_home.trim().is_empty() {
        main_dir
    } else {
        Path::new(&registry.maint_home)
    };

    let mut written = Vec::new();
    let mut skipped = Vec::new();

    // Keep core policy.json machine-agnostic; host-specific Dev Drive roots go into policy.local.json.
    let mut policy = Box::new(Policy {
        version: "2.0".to_owned(),
        output_dir: registry.out_dir.clone(),
        system_drive: registry.system_drive.clone(),
        dev_drive_root: String::new(),
        elevation_registry_path: r"config\elevation-registry.json".to_owned(),
        logging_policy_path: r"config\logging-policy.json".to_owned(),
        governance_matrix_path: r"config\governance-matrix.json".to_owned(),
        protected_prefixes: vec![
            home_ref.display().to_string(),
            r"%USERPROFILE%\Documents".to_owned(),
            r"%USERPROFILE%\Downloads".to_owned(),
        ],
        thresholds: ThresholdsCfg {
            m1_healthy_gb: crate::config::DEFAULT_M1_HEALTHY_GB,
            m1_full_gb: crate::config::DEFAULT_M1_FULL_GB,
            m2_healthy_gb: crate::config::DEFAULT_M2_HEALTHY_GB,
            m3_healthy_gb: crate::config::DEFAULT_M3_HEALTHY_GB,
            m4_healthy_gb: crate::config::DEFAULT_M4_HEALTHY_GB,
            m6_core_window_minutes: crate::config::DEFAULT_M6_CORE_WINDOW_MINUTES,
            m6_boot_window_minutes: crate::config::DEFAULT_M6_BOOT_WINDOW_MINUTES,
            m6_core_boot_priv_healthy_gb: crate::config::DEFAULT_M6_CORE_BOOT_PRIV_HEALTHY_GB,
            m6_nonpaged_warn_gb: crate::config::DEFAULT_M6_NONPAGE_WARN_GB,
            m6_nonpaged_high_gb: crate::config::DEFAULT_M6_NONPAGE_HIGH_GB,
            m6_commit_warn_pct: crate::config::DEFAULT_M6_COMMIT_WARN_PCT,
            m7_cpu_warn_pct: crate::config::DEFAULT_M7_CPU_WARN_PCT,
            m7_queue_per_core_warn: crate::config::DEFAULT_M7_QUEUE_PER_CORE_WARN,
            m7_dpc_warn_pct: crate::config::DEFAULT_M7_DPC_WARN_PCT,
            m7_clock_throttle_ratio: crate::config::DEFAULT_M7_CLOCK_THROTTLE_RATIO,
            m8_temp_warn_c: crate::config::DEFAULT_M8_TEMP_WARN_C,
            m8_temp_high_c: crate::config::DEFAULT_M8_TEMP_HIGH_C,
            m8_vram_warn_pct: crate::config::DEFAULT_M8_VRAM_WARN_PCT,
            m9_disk_queue_warn: crate::config::DEFAULT_M9_DISK_QUEUE_WARN,
            m9_disk_latency_warn_ms: crate::config::DEFAULT_M9_DISK_LATENCY_WARN_MS,
            a1_days: crate::config::DEFAULT_A1_DAYS,
            ..Default::default()
        },
        ..Default::default()
    });
    policy.wsl_governor.distro = registry
        .wsl_distros
        .first()
        .cloned()
        .unwrap_or_else(|| "auto".to_owned());

    let mut extra_ports_doc: Option<PortsConfig> = None;
    let mut notice: Option<String> = None;
    match &net_mode {
        NetworkInitMode::Managed => {
            policy.network_ssot_path = r"config\ports.json".to_owned();
            policy.network_profile = NetworkProfileCfg::preset_local_ports();
            extra_ports_doc = Some(PortsConfig::build_neutral_managed_template(
                &registry.network_disclosure.discovered_listeners,
            ));
        }
        NetworkInitMode::Preset(preset) => {
            let p_low = preset.trim().to_ascii_lowercase();
            if p_low == "proxypair_doh" || p_low == "proxypair" {
                policy.network_ssot_path = r"config\ports.json".to_owned();
                policy.network_profile = NetworkProfileCfg::preset_proxypair();
                extra_ports_doc = Some(PortsConfig::preset_proxypair());
            } else if p_low == "auto_proxy" || p_low == "auto" {
                policy.network_ssot_path = r"config\ports.json".to_owned();
                policy.network_profile = NetworkProfileCfg::preset_auto_proxy();
                extra_ports_doc = Some(PortsConfig::build_neutral_managed_template(
                    &registry.network_disclosure.discovered_ports(),
                ));
            } else if p_low == "local_ports" || p_low == "local" {
                policy.network_ssot_path = r"config\ports.json".to_owned();
                policy.network_profile = NetworkProfileCfg::preset_local_ports();
                extra_ports_doc = Some(PortsConfig::build_neutral_managed_template(
                    &registry.network_disclosure.discovered_ports(),
                ));
            } else {
                policy.network_profile = NetworkProfileCfg::default();
                policy.network_profile.managed_by_user = Some(false);
            }
        }
        NetworkInitMode::Skip => {
            policy.network_profile = NetworkProfileCfg::default();
            policy.network_profile.managed_by_user = Some(false);
        }
        NetworkInitMode::Ask => {
            policy.network_profile = NetworkProfileCfg::default();
            if registry.network_disclosure.disclosure_needed {
                notice = Some(registry.network_disclosure.prompt_summary.clone());
            }
        }
    }
    let net_elev_enabled = policy.network_profile.enabled;
    policy.memory_bridge.enabled = Some(registry.memory_bridge_available);
    policy.autogc = crate::config::AutoGcCfg {
        auto_safe_tier1: false,
        watermark_yellow_gb: crate::config::DEFAULT_WATERMARK_YELLOW_GB,
        watermark_red_gb: crate::config::DEFAULT_WATERMARK_RED_GB,
        ..Default::default()
    };
    policy.runtime_monitoring.trend_max_rows = crate::config::DEFAULT_TREND_MAX_ROWS;
    policy.runtime_monitoring.trend_min_interval_sec =
        crate::config::DEFAULT_TREND_MIN_INTERVAL_SEC;
    policy.validate()?;

    let mut files: Vec<(&str, String)> = vec![
        (
            "policy.json",
            format!("{}\n", serde_json::to_string_pretty(&policy)?),
        ),
        (
            "logging-policy.json",
            format!(
                "{}\n",
                serde_json::to_string_pretty(&LoggingPolicy::default())?
            ),
        ),
        (
            "elevation-registry.json",
            format!(
                "{}\n",
                serde_json::to_string_pretty(&ElevationRegistry::default_for_capabilities(
                    net_elev_enabled,
                    home_ref,
                ))?
            ),
        ),
        (
            "governance-matrix.json",
            format!(
                "{}\n",
                serde_json::to_string_pretty(&GovernanceMatrix::default_baseline())?
            ),
        ),
    ];
    if let Some(ports_cfg) = extra_ports_doc {
        files.push((
            "ports.json",
            format!("{}\n", serde_json::to_string_pretty(&ports_cfg)?),
        ));
    }

    for (name, body) in files {
        let p = cfg_dir.join(name);
        if p.exists() && !force {
            skipped.push(p.display().to_string());
        } else {
            write_atomic_utf8(&p, &body)?;
            written.push(p.display().to_string());
        }
    }

    if let Some(ref dev_root) = registry.dev_drive_root {
        let trimmed = dev_root.trim();
        if !trimmed.is_empty() {
            let local_p = crate::HomePaths::new(main_dir).policy_local();
            if !local_p.exists() || force {
                let local_body = format!(
                    "{}\n",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "dev_drive_root": trimmed,
                    }))?
                );
                write_atomic_utf8(&local_p, &local_body)?;
                written.push(local_p.display().to_string());
            } else {
                skipped.push(local_p.display().to_string());
            }
        }
    }

    Ok(InitReport {
        maint_home: main_dir.display().to_string(),
        written_files: written,
        skipped_files: skipped,
        network_governance_notice: notice,
    })
}

#[derive(Debug, Clone, Default)]
pub struct UpgradeSsotPlan {
    /// `(relative_target_path, staged_source_path)` for non-destructive config alignment on upgrades.
    pub staged_files: Vec<(String, PathBuf)>,
    pub updated_keys: Vec<String>,
    pub warnings: Vec<String>,
}

/// Stage machine-agnostic SSOT baseline updates (`governance-matrix.json`, missing `agent-catalog.json` /
/// `logging-policy.json` / `elevation-registry.json`) without clobbering existing `policy.json` or `*.local.json`.
pub fn build_upgrade_ssot_files(
    stage_dir: &Path,
    target_home: &Path,
    cap: &CapabilityRegistry,
) -> Result<UpgradeSsotPlan> {
    let target_hp = crate::HomePaths::new(target_home);
    let stage_hp = crate::HomePaths::new(stage_dir);
    let stage_cfg = stage_hp.config_dir();
    fs::create_dir_all(&stage_cfg)?;

    let mut plan = UpgradeSsotPlan::default();
    let baseline_gm = GovernanceMatrix::default_baseline();
    let cur_gm =
        crate::sync::read_json_no_bom::<GovernanceMatrix>(&target_hp.governance_matrix()).ok();
    let gm_needs_refresh = match cur_gm {
        None => true,
        Some(ref gm) => {
            gm.schema < baseline_gm.schema
                || gm.constraints.len() != baseline_gm.constraints.len()
                || gm
                    .constraints
                    .iter()
                    .zip(baseline_gm.constraints.iter())
                    .any(|(a, b)| a.id != b.id || a.tier != b.tier || a.rule != b.rule)
        }
    };
    if gm_needs_refresh {
        let out_p = stage_hp.governance_matrix();
        let body = format!("{}\n", serde_json::to_string_pretty(&baseline_gm)?);
        write_atomic_utf8(&out_p, &body)?;
        plan.staged_files.push((
            crate::config::catalog::REL_GOVERNANCE_MATRIX_JSON.to_owned(),
            out_p,
        ));
        plan.updated_keys.push("governance_matrix".to_owned());
    }

    if !target_hp.agent_catalog().is_file() {
        let out_p = stage_hp.agent_catalog();
        let body = format!(
            "{}\n",
            serde_json::to_string_pretty(crate::config::default_agent_catalog_doc())?
        );
        write_atomic_utf8(&out_p, &body)?;
        plan.staged_files.push((
            format!(
                "{}\\{}",
                crate::config::catalog::REL_CONFIG_DIR,
                crate::config::catalog::FILE_AGENT_CATALOG_JSON
            ),
            out_p,
        ));
        plan.updated_keys.push("agent_catalog".to_owned());
    }

    if !target_hp.logging_policy().is_file() {
        let out_p = stage_hp.logging_policy();
        let body = format!(
            "{}\n",
            serde_json::to_string_pretty(&LoggingPolicy::default())?
        );
        write_atomic_utf8(&out_p, &body)?;
        plan.staged_files.push((
            crate::config::catalog::REL_LOGGING_POLICY_JSON.to_owned(),
            out_p,
        ));
        plan.updated_keys.push("logging_policy".to_owned());
    }

    if !target_hp.elevation_registry().is_file() {
        let home_ref = if cap.maint_home.trim().is_empty() {
            target_home
        } else {
            Path::new(&cap.maint_home)
        };
        let out_p = stage_hp.elevation_registry();
        let body = format!(
            "{}\n",
            serde_json::to_string_pretty(&ElevationRegistry::default_for_capabilities(
                cap.proxy_stack.configured,
                home_ref,
            ))?
        );
        write_atomic_utf8(&out_p, &body)?;
        plan.staged_files.push((
            crate::config::catalog::REL_ELEVATION_REGISTRY_JSON.to_owned(),
            out_p,
        ));
        plan.updated_keys.push("elevation_registry".to_owned());
    }

    if let Ok(raw_pol) = crate::sync::read_json_no_bom::<serde_json::Value>(&target_hp.policy()) {
        if raw_pol
            .get("dev_drive_root")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        {
            plan.warnings.push(
                "config\\policy.json still defines non-empty `dev_drive_root`; prefer moving host-specific overrides into config\\policy.local.json"
                    .to_owned(),
            );
        }
    }

    Ok(plan)
}

impl NetworkManagementDisclosure {
    #[must_use]
    pub fn discovered_ports(&self) -> Vec<(u16, String, String)> {
        self.discovered_listeners.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_wslconfig_settings_extracts_reclaim_and_sparse_flags() {
        let raw = "\
# global WSL settings
[wsl2]
memory=12GB
[experimental]
autoMemoryReclaim=gradual # reclaim idle page cache
sparseVhd = true
";
        let (reclaim, sparse) = parse_wslconfig_settings(raw);
        assert_eq!(reclaim.as_deref(), Some("gradual"));
        assert_eq!(sparse, Some(true));
    }
}
