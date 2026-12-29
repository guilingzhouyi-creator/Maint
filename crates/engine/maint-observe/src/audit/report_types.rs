use maint_win32::filesystem_ntfs::VolumeSpaceInfo;
use maint_win32::nvml::NvidiaTelemetry;
use maint_win32::wmi_storage::{PhysicalDiskHealth, VideoAdapterStatus, VolumeDevDriveInfo};
use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SystemVolumeBaseline<'a> {
    pub drive: &'a str,
    pub system_free_gib: f64,
    pub system_used_gib: f64,
    pub healthy: bool,
    pub need_full: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WslVhdxBaseline {
    pub path: String,
    pub logical_gib: f64,
    pub physical_gib: f64,
    pub is_sparse: bool,
    pub healthy: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WslGuestBaseline {
    pub wsl_used_gib: Option<f64>,
    pub healthy: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WslDevBaseline {
    pub dev_total_gib: Option<f64>,
    pub healthy: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AgentStoreBaseline {
    pub win_mib: f64,
    pub win_events: u64,
    pub wsl_mib: Option<f64>,
    pub wsl_events: Option<u64>,
    pub healthy: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CpuBaseline<'a> {
    pub name: &'a str,
    pub cores: u32,
    pub logical_procs: u32,
    pub current_mhz: u32,
    pub max_mhz: u32,
    pub clock_ratio: f64,
    pub load_pct: f64,
    pub kernel_pct: f64,
    pub interrupt_pct: f64,
    pub dpc_pct: f64,
    pub queue_len: i64,
    pub ctx_switch_per_sec: u64,
}

#[derive(Serialize)]
pub(super) struct GpuBaseline<'a> {
    pub adapters: &'a [VideoAdapterStatus],
    pub nvidia: Option<&'a NvidiaTelemetry>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct StorageHardwareBaseline<'a> {
    pub physical_disks: &'a [PhysicalDiskHealth],
    pub volumes: &'a [VolumeSpaceInfo],
    pub dev_drive_volumes: &'a [VolumeDevDriveInfo],
    pub vhdx_footprints: &'a [Value],
    pub max_busy_pct: f64,
    pub max_queue_len: u32,
    pub max_latency_ms: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DevDriveBaseline {
    pub present: bool,
    pub dev_free_gib: f64,
    pub dev_used_gib: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AuditBaseline<'a> {
    pub system_volume: SystemVolumeBaseline<'a>,
    pub wsl_vhdx: Option<WslVhdxBaseline>,
    pub wsl_guest: WslGuestBaseline,
    pub wsl_dev: WslDevBaseline,
    pub agent_store: AgentStoreBaseline,
    pub memory: &'a Value,
    pub cpu: CpuBaseline<'a>,
    pub gpu: GpuBaseline<'a>,
    pub storage: StorageHardwareBaseline<'a>,
    pub dev_drive: DevDriveBaseline,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AuditCompactTriage<'a> {
    pub constraints_pass: usize,
    pub constraints_tot: usize,
    pub anomaly_counts: &'a Value,
    pub anomalies: &'a [String],
    pub next_actions: &'a Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AuditCompactDrives {
    pub system_free_gib: f64,
    pub dev_free_gib: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AuditCompactSummary<'a> {
    pub schema_version: &'static str,
    pub version: &'static str,
    pub timestamp: &'a str,
    pub scope: &'static str,
    pub duration_sec: f64,
    pub verdict: &'a str,
    pub exit_code: i32,
    pub triage: AuditCompactTriage<'a>,
    pub drives: AuditCompactDrives,
    pub zones_scanned: Option<&'a Value>,
    pub zones_cached: Option<&'a Value>,
    pub mem_used_gib: f64,
    pub commit_pct: f64,
    pub cache_regime: &'a str,
    pub gpu_temp_celsius: Option<u32>,
    pub max_disk_latency_ms: f64,
}
