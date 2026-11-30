use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_MAIN_DIR: &str = r"C:\Maintenance";
pub const DEFAULT_OUT_DIR: &str = r"%LOCALAPPDATA%\PC-Maintenance";
pub const DEFAULT_PROXYPAIR_DIR: &str = r"%LOCALAPPDATA%\AntigravityProxyPair";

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
    for (k, v) in std::env::vars_os() {
        if let Some(ks) = k.to_str() {
            if ks.eq_ignore_ascii_case(target) {
                return Some(v.to_string_lossy().into_owned());
            }
        }
    }
    None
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ThresholdsCfg {
    pub m1_healthy_gb: f64,
    pub m1_full_gb: f64,
    pub m2_healthy_gb: f64,
    pub m3_healthy_gb: f64,
    pub m4_healthy_gb: f64,
    pub m5_healthy_mb: f64,
    pub m6_core_window_minutes: f64,
    pub m6_boot_window_minutes: f64,
    pub m6_core_boot_priv_healthy_gb: f64,
    pub m6_boot_priv_healthy_gb: f64,
    pub m6_nonpaged_warn_gb: f64,
    pub m6_nonpaged_high_gb: f64,
    pub m6_commit_warn_pct: f64,
    pub m6_spike_record_gb: f64,
    pub m6_ghost_commit_min_mb: f64,
    pub m6_ghost_commit_ratio: f64,
    pub m6_dup_worker_min_mb: f64,
    pub m6_dup_worker_fail_mb: f64,
    pub m6_handle_warn_user: u32,
    pub m6_handle_warn_sys: u32,
    pub m7_cpu_warn_pct: f64,
    pub m7_queue_per_core_warn: f64,
    pub m7_dpc_warn_pct: f64,
    pub m7_hot_proc_pct: f64,
    pub m7_clock_throttle_ratio: f64,
    pub m8_temp_warn_c: f64,
    pub m8_temp_high_c: f64,
    pub m8_vram_warn_pct: f64,
    pub m8_shared_proc_warn_mb: f64,
    pub m9_vol_free_warn_pct: f64,
    pub m9_vol_free_min_gb: f64,
    pub m9_disk_busy_warn_pct: f64,
    pub m9_disk_queue_warn: u32,
    pub m9_disk_latency_warn_ms: f64,
    pub r1_approval_gb: f64,
    pub a1_days: u32,
    pub a2_dxcache_trigger_gb: f64,
    pub a7_recycle_trigger_gb: f64,
    pub a9_nvidia_trigger_gb: f64,
    pub a11_unity_trigger_gb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GeminiGovCfg {
    pub hot_window_days: u32,
    pub transcript_full_prune_days: u32,
    pub logs_chunks_prune_days: u32,
    pub brain_media_prune_days: u32,
    pub sysgen_shard_prune_days: u32,
    pub subagent_archived_days: u32,
    pub ntfs_compress_after_days: u32,
    pub magpie_request_archive_compact_days: u32,
    pub magpie_request_archive_prune_days: u32,
    pub ntfs_algorithm: String,
    pub healthy_total_disk_gb: f64,
    pub healthy_all_agents_disk_gb: f64,
    pub healthy_reclaimable_safe_mb: f64,
    pub healthy_uncompressed_cold_mb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ContextGovCfg {
    pub rolling_days: u32,
    pub recent_days: u32,
    pub primary_workspace: String,
    pub max_global_gemini_kb: f64,
    pub max_total_rules_kb: f64,
    pub max_skills_frontmatter_chars: usize,
    pub cold_skill_max_reads_30d: u32,
    pub cold_skill_min_bytes: usize,
    pub cold_subagent_max_calls_30d: u32,
    pub cold_mcp_max_calls_30d: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DevMemorySyncCfg {
    pub enabled: bool,
    pub min_signal_score: u32,
    pub max_insert_per_run: usize,
    pub core_repos: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct InferenceGovCfg {
    pub endpoint: String,
    pub pid_file: String,
    pub max_idle_unload_sec: f64,
    pub auto_unload_on_idle_sec: f64,
    pub unloaded_bloat_exit_priv_mb: f64,
    pub unloaded_bloat_min_idle_sec: f64,
    pub governor_high_commit_pct: f64,
    pub orphan_min_age_minutes: f64,
    pub require_idle_exit: bool,
    pub max_python_mcp_priv_mb: f64,
    pub max_inference_priv_mb: f64,
    pub max_inference_vram_reserved_mb: f64,
    pub governor_spike_free_gb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WslGovCfg {
    pub distro: String,
    pub idle_shutdown_minutes: f64,
    pub min_consecutive_idle_probes: u32,
    pub audit_restore_if_was_stopped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RuntimeMonCfg {
    pub trend_max_rows: usize,
    pub leak_track_min_priv_mb: f64,
    pub leak_min_growth_mb: f64,
    pub leak_min_windows: usize,
    pub static_ghost_max_delta_mb: f64,
    pub standby_warn_gb: f64,
    pub standby_squeeze_max_free_zero_gb: f64,
    pub standby_squeeze_max_avail_gb: f64,
    pub standby_pages_in_warn: f64,
    pub idle_gradle_min_age_minutes: f64,
    pub cache_miss_pages_warn: f64,
    pub cache_miss_severe_pages: f64,
    pub cache_miss_copy_hit_floor_pct: f64,
    pub spike_alert_cooldown_minutes: f64,
    pub defender_warn_priv_mb: f64,
    pub proc_macro_temp_min_age_minutes: f64,
    pub temp_hygiene_interval_hours: f64,
    pub auto_prune_temp_hygiene: bool,
    pub memcache_report_interval_minutes: f64,
    pub log_distill_interval_hours: f64,
    pub copy_hit_warn_pct: f64,
    pub soft_fault_warn_pct: f64,
    pub repurpose_thrash_per_sec: f64,
    pub mem_creep_warn_slope_gb_h: f64,
    pub standby_squeeze_slope_gb_h: f64,
    pub copy_active_min_ops_per_sec: f64,
    pub trend_min_interval_sec: f64,
    pub cold_media_standby_min_gb: f64,
    pub static_reserver_max_growth_mb: f64,
    pub static_reserver_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AutoGcCfg {
    pub auto_safe_tier1: bool,
    pub tier1_max_item_gb: f64,
    pub auto_prune_r_drive_below_gb: f64,
    pub governor_auto_trigger: bool,
    pub governor_r_yellow_cooldown_hours: f64,
    pub governor_c_low_cooldown_hours: f64,
    pub governor_busy_backoff_minutes: f64,
    pub watermark_yellow_gb: f64,
    pub watermark_red_gb: f64,
    pub sccache_cap_green_gb: f64,
    pub sccache_cap_yellow_gb: f64,
    pub sccache_cap_red_gb: f64,
    pub sccache_min_file_age_hours: f64,
    pub gradle_keep_versions: usize,
    pub openviking_min_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SystemTuningCfg {
    pub enable_memory_compression: bool,
    pub disable_paging_executive: bool,
    pub pagefile_initial_mb: u32,
    pub pagefile_max_mb: u32,
    pub defender_scan_cpu_factor: u32,
    pub defender_dev_exclusions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Policy {
    pub version: String,
    pub manual_path: String,
    pub archive_path: String,
    pub output_dir: String,
    pub dev_drive_root: String,
    pub thresholds: ThresholdsCfg,
    pub gemini_governance: GeminiGovCfg,
    pub context_governance: ContextGovCfg,
    pub dev_memory_sync: DevMemorySyncCfg,
    pub a1_temp_exclude_regex: String,
    pub a6_exclude_dir_regex: String,
    pub code_roots: Vec<String>,
    pub build_artifact_names: Vec<String>,
    pub protected_prefixes: Vec<String>,
    pub network_ssot_path: String,
    pub elevation_registry_path: String,
    pub logging_policy_path: String,
    pub governance_matrix_path: String,
    pub inference_governance: InferenceGovCfg,
    pub wsl_governor: WslGovCfg,
    pub runtime_monitoring: RuntimeMonCfg,
    pub autogc: AutoGcCfg,
    pub system_tuning: SystemTuningCfg,
}

impl Policy {
    /// Load policy JSON from `<main_dir>\config\policy.json`.
    pub fn load_from_main_dir(main_dir: &Path) -> Result<Self> {
        let p = main_dir.join("config").join("policy.json");
        let text = std::fs::read_to_string(&p).map_err(|source| MaintError::IoPath {
            path: p.clone(),
            source,
        })?;
        let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
        Ok(serde_json::from_str(trimmed)?)
    }

    #[must_use]
    pub fn resolved_output_dir(&self) -> PathBuf {
        let raw = if self.output_dir.trim().is_empty() {
            DEFAULT_OUT_DIR
        } else {
            &self.output_dir
        };
        PathBuf::from(expand_env_vars(raw))
    }

    /// Check whether `candidate` falls inside any `protected_prefixes` directory or matches one verbatim.
    #[must_use]
    pub fn is_protected_path(&self, candidate: &Path) -> bool {
        let norm_target = normalize_win_path(candidate);
        if norm_target.is_empty() {
            return true;
        }
        let target_lower = norm_target.to_ascii_lowercase();
        for raw_pref in &self.protected_prefixes {
            let expanded = expand_env_vars(raw_pref);
            let norm_pref = normalize_win_path(Path::new(&expanded)).to_ascii_lowercase();
            if norm_pref.is_empty() {
                continue;
            }
            if target_lower == norm_pref {
                return true;
            }
            let with_sep = if norm_pref.ends_with('\\') {
                norm_pref
            } else {
                format!("{norm_pref}\\")
            };
            if target_lower.starts_with(&with_sep) {
                return true;
            }
        }
        false
    }

    pub fn ensure_unprotected(&self, candidate: &Path) -> Result<()> {
        if self.is_protected_path(candidate) {
            return Err(MaintError::ProtectedPath {
                path: candidate.display().to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DistillCfg {
    pub enabled: bool,
    #[serde(rename = "adjacentDays")]
    pub adjacent_days: i64,
    #[serde(rename = "maxBundleBytes")]
    pub max_bundle_bytes: usize,
    #[serde(rename = "maxBundleCount")]
    pub max_bundle_count: usize,
    #[serde(rename = "dedupSignatures")]
    pub dedup_signatures: bool,
    #[serde(rename = "anomalyRegex")]
    pub anomaly_regex: String,
    #[serde(rename = "ignoreLineRegex")]
    pub ignore_line_regex: String,
    #[serde(rename = "externalReadOnlySources")]
    pub external_read_only_sources: Vec<String>,
    #[serde(rename = "maxContextFiles")]
    pub max_context_files: usize,
    #[serde(rename = "contextTailLines")]
    pub context_tail_lines: usize,
    #[serde(rename = "externalTailLines")]
    pub external_tail_lines: usize,
    #[serde(rename = "externalNoiseRegex")]
    pub external_noise_regex: String,
}

impl Default for DistillCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            adjacent_days: 3,
            max_bundle_bytes: 49_152,
            max_bundle_count: 20,
            dedup_signatures: true,
            anomaly_regex: String::from(
                r#"(?i)\[(ERROR|FATAL)\]|\b(ERROR|FATAL|REFUSED|ABORT|UAC_CANCELLED)\b|"level"\s*:\s*"(ERROR|WARN)"|exit=[1-9]|errs=[1-9]|checks FAILED"#,
            ),
            ignore_line_regex: String::from(
                r"(?i)errors=0|err=0|skipped=0|exit=0|FAILED=0|\b0 parse error\(s\)|0 error\(s\)",
            ),
            external_read_only_sources: Vec::new(),
            max_context_files: 8,
            context_tail_lines: 35,
            external_tail_lines: 600,
            external_noise_regex: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LifecycleCfg {
    #[serde(rename = "hotWindowDays")]
    pub hot_window_days: i64,
    #[serde(rename = "compressAfterDays")]
    pub compress_after_days: i64,
    #[serde(rename = "compressLargeClosedLogsBytes")]
    pub compress_large_closed_logs_bytes: u64,
    #[serde(rename = "compressLargeClosedLogsAfterHours")]
    pub compress_large_closed_logs_after_hours: i64,
    #[serde(rename = "reclaimCompressedAfterDays")]
    pub reclaim_compressed_after_days: i64,
    #[serde(rename = "reclaimLegacyUncompressedAfterDays")]
    pub reclaim_legacy_uncompressed_after_days: i64,
    #[serde(rename = "maxTotalStorageMb")]
    pub max_total_storage_mb: f64,
    #[serde(rename = "neverDelete")]
    pub never_delete: Vec<String>,
    #[serde(rename = "protectedPatterns")]
    pub protected_patterns: Vec<String>,
}

impl Default for LifecycleCfg {
    fn default() -> Self {
        Self {
            hot_window_days: 3,
            compress_after_days: 3,
            compress_large_closed_logs_bytes: 65_536,
            compress_large_closed_logs_after_hours: 12,
            reclaim_compressed_after_days: 14,
            reclaim_legacy_uncompressed_after_days: 7,
            max_total_storage_mb: 50.0,
            never_delete: vec![
                "maintenance.jsonl".to_owned(),
                "maintenance.log".to_owned(),
                "audit.log".to_owned(),
                "audit-latest.md".to_owned(),
                "audit-latest.json".to_owned(),
                "autogc-latest.md".to_owned(),
                "autogc-latest.json".to_owned(),
                "autogc-paths.json".to_owned(),
                "context-audit-latest.md".to_owned(),
                "context-audit-latest.json".to_owned(),
                "context-history.jsonl".to_owned(),
                "gc-trend-latest.md".to_owned(),
                "gc-trend-latest.json".to_owned(),
                "mem-cache-trend-latest.md".to_owned(),
                "mem-cache-trend-latest.json".to_owned(),
                "gc-ledger.jsonl".to_owned(),
                "history-metrics.jsonl".to_owned(),
                "boot-snapshots.jsonl".to_owned(),
                "resource-spikes.jsonl".to_owned(),
                "runtime-trend.jsonl".to_owned(),
                "runtime-governor-state.json".to_owned(),
                "elevated-system-snapshot.json".to_owned(),
                "distill-index.json".to_owned(),
                "incidents-index.json".to_owned(),
            ],
            protected_patterns: vec![
                r"^devdrive-setup\.log$".to_owned(),
                r"^boot-opt-backup-.*\.json(?:\.gz)?$".to_owned(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingPolicy {
    pub schema: u32,
    pub updated: String,
    #[serde(rename = "logDir")]
    pub log_dir: String,
    #[serde(rename = "reportDir")]
    pub report_dir: String,
    #[serde(rename = "incidentDir")]
    pub incident_dir: String,
    #[serde(rename = "centralJsonl")]
    pub central_jsonl: String,
    #[serde(rename = "centralText")]
    pub central_text: String,
    #[serde(rename = "maxFileBytes")]
    pub max_file_bytes: u64,
    #[serde(rename = "keepArchives")]
    pub keep_archives: usize,
    #[serde(rename = "historyMetricsMaxRows")]
    pub history_metrics_max_rows: usize,
    #[serde(rename = "bootSnapshotsMaxRows")]
    pub boot_snapshots_max_rows: usize,
    #[serde(rename = "resourceSpikesMaxRows")]
    pub resource_spikes_max_rows: usize,
    #[serde(rename = "runtimeTrendMaxRows")]
    pub runtime_trend_max_rows: usize,
    #[serde(rename = "gcLedgerMaxRows")]
    pub gc_ledger_max_rows: usize,
    #[serde(rename = "bootSnapshotKeepDays")]
    pub boot_snapshot_keep_days: i64,
    #[serde(rename = "rollbackBackupKeepDays")]
    pub rollback_backup_keep_days: i64,
    pub distill: DistillCfg,
    pub lifecycle: LifecycleCfg,
}

impl Default for LoggingPolicy {
    fn default() -> Self {
        Self {
            schema: 3,
            updated: String::new(),
            log_dir: r"%LOCALAPPDATA%\PC-Maintenance\logs".to_owned(),
            report_dir: r"%LOCALAPPDATA%\PC-Maintenance\reports".to_owned(),
            incident_dir: r"%LOCALAPPDATA%\PC-Maintenance\logs\incidents".to_owned(),
            central_jsonl: "maintenance.jsonl".to_owned(),
            central_text: "maintenance.log".to_owned(),
            max_file_bytes: 2_097_152,
            keep_archives: 6,
            history_metrics_max_rows: 90,
            boot_snapshots_max_rows: 30,
            resource_spikes_max_rows: 40,
            runtime_trend_max_rows: 2016,
            gc_ledger_max_rows: 5000,
            boot_snapshot_keep_days: 60,
            rollback_backup_keep_days: 30,
            distill: DistillCfg::default(),
            lifecycle: LifecycleCfg::default(),
        }
    }
}

impl LoggingPolicy {
    pub fn load_or_default(main_dir: &Path) -> Self {
        let lp = main_dir.join("config").join("logging-policy.json");
        if let Ok(text) = std::fs::read_to_string(&lp) {
            let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
            if let Ok(parsed) = serde_json::from_str::<Self>(trimmed) {
                return parsed;
            }
        }
        Self::default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PortRole {
    pub port: u16,
    #[serde(rename = "udpPort")]
    pub udp_port: Option<u16>,
    pub band: String,
    #[serde(rename = "exposurePolicy")]
    pub exposure_policy: String,
    pub owner: String,
    pub configurable: bool,
    pub where_located: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BandPlanEntry {
    pub id: String,
    pub range: [u16; 2],
    pub policy: String,
    #[serde(rename = "exposurePolicy")]
    pub exposure_policy: String,
    #[serde(rename = "exceptionPorts")]
    pub exception_ports: Vec<u16>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RegisteredService {
    pub name: String,
    pub ports: Vec<u16>,
    pub process: String,
    #[serde(rename = "exposurePolicy")]
    pub exposure_policy: String,
    #[serde(rename = "targetPort")]
    pub target_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BandInfo {
    pub range: [u16; 2],
    pub policy: String,
    #[serde(rename = "registeredServices")]
    pub registered_services: Vec<RegisteredService>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WslPortProxyCfg {
    pub port: u16,
    pub band: String,
    #[serde(rename = "exposurePolicy")]
    pub exposure_policy: String,
    pub listen: String,
    #[serde(rename = "targetHost")]
    pub target_host: String,
    #[serde(rename = "targetPortRole")]
    pub target_port_role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PortsBridges {
    #[serde(rename = "wslPortProxy")]
    pub wsl_port_proxy: Option<WslPortProxyCfg>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EphemeralPolicies {
    #[serde(rename = "loopbackProcesses")]
    pub loopback_processes: Vec<String>,
    #[serde(rename = "securityDriverProcesses")]
    pub security_driver_processes: Vec<String>,
    #[serde(rename = "externalDynamicServices")]
    pub external_dynamic_services: Vec<ExternalDynamicSvc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ExternalDynamicSvc {
    pub process: String,
    #[serde(rename = "minPort")]
    pub min_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RetiredPort {
    pub port: u16,
    pub was: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PortsConfig {
    pub schema: u32,
    pub block: String,
    pub updated: String,
    pub roles: BTreeMap<String, PortRole>,
    pub bridges: PortsBridges,
    #[serde(rename = "bandPlan")]
    pub band_plan: Vec<BandPlanEntry>,
    pub bands: BTreeMap<String, BandInfo>,
    #[serde(rename = "ephemeralPolicies")]
    pub ephemeral_policies: Option<EphemeralPolicies>,
    pub retired: Vec<RetiredPort>,
}

impl PortsConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
        Ok(serde_json::from_str(trimmed)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DohEndpointSet {
    pub server: String,
    pub secondary: String,
    pub template: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DohRotationCfg {
    pub enabled: bool,
    #[serde(rename = "periodDays")]
    pub period_days: u32,
    pub sets: Vec<DohEndpointSet>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DnsDohConfig {
    pub schema: u32,
    pub server: String,
    pub secondary: String,
    pub template: String,
    pub ipv6: String,
    #[serde(rename = "ipv6Secondary")]
    pub ipv6_secondary: String,
    #[serde(rename = "ipv6Template")]
    pub ipv6_template: String,
    pub rotation: DohRotationCfg,
}

impl DnsDohConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
        Ok(serde_json::from_str(trimmed)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DnsHealthState {
    pub failures: u32,
    #[serde(rename = "firstFailAt")]
    pub first_fail_at: String,
    #[serde(rename = "cooldownUntil")]
    pub cooldown_until: String,
}
