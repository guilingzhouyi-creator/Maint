use crate::config::{ElevationRegistry, GovernanceMatrix, LoggingPolicy, Policy, ThresholdsCfg};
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
    pub clash_detected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WindowsOptimizationCapability {
    #[serde(rename = "defenderRtpEnabled", default)]
    pub defender_rtp_enabled: Option<bool>,
    #[serde(rename = "devDriveProtection", default)]
    pub dev_drive_protection: Option<bool>,
    #[serde(rename = "defenderExclusionPathsCount", default)]
    pub defender_exclusion_paths_count: usize,
    #[serde(rename = "memoryCompressionRunning", default)]
    pub memory_compression_running: bool,
    #[serde(rename = "wslConfigPresent", default)]
    pub wsl_config_present: bool,
    #[serde(rename = "wslAutoMemoryReclaim", default)]
    pub wsl_auto_memory_reclaim: Option<String>,
    #[serde(rename = "wslSparseVhdConfigured", default)]
    pub wsl_sparse_vhd_configured: Option<bool>,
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
            id: "proxy_stack".to_owned(),
            reason: "ProxyBridge/ports.json not configured; proxy & DoH probes skipped".to_owned(),
        });
    }
    if !snap.memory_bridge_available {
        skipped.push(SkippedCapability {
            id: "memory_bridge".to_owned(),
            reason: "no optional devmem_bridge hook configured/present".to_owned(),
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
}

/// Generate a standalone baseline config layout under `<main_dir>\config\` derived from discovered capabilities.
pub fn init_maint_home(
    main_dir: &Path,
    registry: &CapabilityRegistry,
    force: bool,
) -> Result<InitReport> {
    let cfg_dir = main_dir.join("config");
    fs::create_dir_all(&cfg_dir)?;
    let home_ref = if registry.maint_home.trim().is_empty() {
        main_dir
    } else {
        Path::new(&registry.maint_home)
    };

    let mut written = Vec::new();
    let mut skipped = Vec::new();

    // Keep core policy.json machine-agnostic; host-specific Dev Drive roots go into policy.local.json.
    let mut policy = Policy {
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
            m1_healthy_gb: 60.0,
            m1_full_gb: 30.0,
            m2_healthy_gb: 30.0,
            m3_healthy_gb: 15.0,
            m4_healthy_gb: 2.0,
            m6_core_window_minutes: 1.5,
            m6_boot_window_minutes: 5.0,
            m6_core_boot_priv_healthy_gb: 6.5,
            m6_nonpaged_warn_gb: 2.2,
            m6_nonpaged_high_gb: 3.0,
            m6_commit_warn_pct: 80.0,
            m7_cpu_warn_pct: 85.0,
            m7_queue_per_core_warn: 2.0,
            m7_dpc_warn_pct: 15.0,
            m7_clock_throttle_ratio: 0.55,
            m8_temp_warn_c: 85.0,
            m8_temp_high_c: 92.0,
            m8_vram_warn_pct: 95.0,
            m9_disk_queue_warn: 6,
            m9_disk_latency_warn_ms: 35.0,
            a1_days: 7,
            ..Default::default()
        },
        ..Default::default()
    };
    policy.wsl_governor.distro = registry
        .wsl_distros
        .first()
        .cloned()
        .unwrap_or_else(|| "auto".to_owned());
    policy.network_profile.enabled = registry.proxy_stack.configured;
    policy.memory_bridge.enabled = Some(registry.memory_bridge_available);
    policy.autogc = crate::config::AutoGcCfg {
        auto_safe_tier1: false,
        watermark_yellow_gb: crate::config::DEFAULT_WATERMARK_YELLOW_GB,
        watermark_red_gb: crate::config::DEFAULT_WATERMARK_RED_GB,
        ..Default::default()
    };
    policy.runtime_monitoring.trend_max_rows = 3072;
    policy.runtime_monitoring.trend_min_interval_sec = 120.0;
    policy.validate()?;

    let files = [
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
                    registry.proxy_stack.configured,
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
            let local_p = cfg_dir.join("policy.local.json");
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
    })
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
