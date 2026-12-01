use crate::config::{
    ElevationRegistry, GovernanceConstraintSpec, GovernanceMatrix, LoggingPolicy, Policy,
    ThresholdsCfg,
};
use crate::error::Result;
use crate::sync::write_atomic_utf8;
use serde::{Deserialize, Serialize};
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
}

/// Construct a deterministic `CapabilityRegistry` classifying optional subsystems gracefully.
#[must_use]
pub fn build_capability_registry(snap: ProbeSnapshot) -> CapabilityRegistry {
    let dev_drive = snap
        .volumes
        .iter()
        .find(|v| !v.is_system && v.is_dev_drive)
        .or_else(|| snap.volumes.iter().find(|v| !v.is_system))
        .map(|v| format!(r"{}\", v.drive.trim_end_matches(['\\', '/'])));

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

    let mut written = Vec::new();
    let mut skipped = Vec::new();

    let mut policy = Policy {
        version: "2.0".to_owned(),
        output_dir: registry.out_dir.clone(),
        system_drive: registry.system_drive.clone(),
        dev_drive_root: registry.dev_drive_root.clone().unwrap_or_default(),
        elevation_registry_path: r"config\elevation-registry.json".to_owned(),
        logging_policy_path: r"config\logging-policy.json".to_owned(),
        governance_matrix_path: r"config\governance-matrix.json".to_owned(),
        protected_prefixes: vec![
            main_dir.display().to_string(),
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
    policy.autogc.auto_safe_tier1 = false;
    policy.autogc.watermark_yellow_gb = 35.0;
    policy.autogc.watermark_red_gb = 20.0;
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
                serde_json::to_string_pretty(&ElevationRegistry {
                    schema: 2,
                    ..Default::default()
                })?
            ),
        ),
        (
            "governance-matrix.json",
            format!(
                "{}\n",
                serde_json::to_string_pretty(&GovernanceMatrix {
                    schema: 2,
                    constraints: vec![GovernanceConstraintSpec {
                        id: "CON-DISK-01".to_owned(),
                        tier: "S2_MEDIUM".to_owned(),
                        rule: "system_drive free space >= m1_healthy_gb".to_owned(),
                    }],
                    ..Default::default()
                })?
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

    Ok(InitReport {
        maint_home: main_dir.display().to_string(),
        written_files: written,
        skipped_files: skipped,
    })
}
