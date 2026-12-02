use crate::config::{expand_env_vars, normalize_win_path, DEFAULT_OUT_DIR, DEFAULT_PROXYPAIR_DIR};
use crate::error::{MaintError, Result};
use crate::rules::{validate_zones_and_rules, RecognitionZoneSpec, RegisteredRuleSpec};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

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
    pub projects_dir: String,
    pub core_repos: Vec<String>,
    pub noise_keywords: Vec<String>,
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
    pub boot_quiet_minutes: Option<f64>,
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
pub struct WorkspaceAliasCfg {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DohDefaultsCfg {
    pub server: String,
    pub secondary: String,
    pub template: String,
    pub ipv6_server: String,
    pub ipv6_secondary: String,
    pub ipv6_template: String,
}

impl Default for DohDefaultsCfg {
    fn default() -> Self {
        Self {
            server: "1.12.12.12".to_owned(),
            secondary: "120.53.53.53".to_owned(),
            template: "https://doh.pub/dns-query".to_owned(),
            ipv6_server: String::new(),
            ipv6_secondary: String::new(),
            ipv6_template: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkProfileCfg {
    pub enabled: bool,
    pub doh_guard_standalone: bool,
    pub proxy_root: String,
    pub upstream_role: String,
    pub bridge_role: String,
    pub upstream_process_names: Vec<String>,
    pub bridge_process_names: Vec<String>,
    pub supervisor_mutex: String,
    pub user_daemon_mutex: String,
    pub tz_mutex: String,
    pub user_wake_event: String,
    pub user_stop_event: String,
    pub sys_wake_event: String,
    pub sys_stop_event: String,
    pub supervisor_task_name: String,
    pub wsl_proxy_script: String,
    pub fallback_iana_tz: Option<String>,
    pub geoip_endpoints: Vec<String>,
    pub doh_defaults: DohDefaultsCfg,
}

impl Default for NetworkProfileCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            doh_guard_standalone: false,
            proxy_root: DEFAULT_PROXYPAIR_DIR.to_owned(),
            upstream_role: "upstream".to_owned(),
            bridge_role: "bridge".to_owned(),
            upstream_process_names: vec!["verge-mihomo".to_owned(), "clash-verge".to_owned()],
            bridge_process_names: vec!["proxybridge_cli".to_owned()],
            supervisor_mutex: r"Global\AntigravityProxyPairSupervisor".to_owned(),
            user_daemon_mutex: r"Local\PCMaintUserDaemon".to_owned(),
            tz_mutex: r"Local\AntigravityTimezoneCascadeWatcher".to_owned(),
            user_wake_event: r"Local\PCMaintUserDaemonWake".to_owned(),
            user_stop_event: r"Local\PCMaintUserDaemonStop".to_owned(),
            sys_wake_event: r"Global\MaintSysDohWake".to_owned(),
            sys_stop_event: r"Global\MaintSysStop".to_owned(),
            supervisor_task_name: r"\ProxyBridge-Supervisor".to_owned(),
            wsl_proxy_script: "/etc/profile.d/wsl_proxy.sh".to_owned(),
            fallback_iana_tz: None,
            geoip_endpoints: vec![
                "http://ip-api.com/json/?fields=status,country,city,timezone,query".to_owned(),
                "https://ipinfo.io/json".to_owned(),
            ],
            doh_defaults: DohDefaultsCfg::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonScheduleCfg {
    pub governor_interval_sec: u64,
    pub governor_idle_interval_sec: u64,
    pub governor_pressure_interval_sec: u64,
    pub geoip_poll_sec: u64,
    pub user_heartbeat_sec: u64,
    pub sys_heartbeat_sec: u64,
    pub poll_sleep_ms: u32,
    pub stable_poll_sleep_ms: u32,
    pub state_snapshot_interval_sec: u64,
    pub boot_spike_window_min: u64,
    pub boot_spike_interval_sec: u64,
    pub backoff_sec: Vec<u64>,
    pub circuit_break_after: u32,
    pub stable_polls_after_start: u32,
    pub user_daemon_task_name: String,
}

impl Default for DaemonScheduleCfg {
    fn default() -> Self {
        Self {
            governor_interval_sec: 300,
            governor_idle_interval_sec: 600,
            governor_pressure_interval_sec: 120,
            geoip_poll_sec: 150,
            user_heartbeat_sec: 1800,
            sys_heartbeat_sec: 900,
            poll_sleep_ms: 3000,
            stable_poll_sleep_ms: 9000,
            state_snapshot_interval_sec: 300,
            boot_spike_window_min: 15,
            boot_spike_interval_sec: 60,
            backoff_sec: vec![3, 6, 12, 24, 48, 60],
            circuit_break_after: 5,
            stable_polls_after_start: 4,
            user_daemon_task_name: r"\PC-Maintenance-RuntimeGovernor".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanZoneCfg {
    pub interleaved_enabled: bool,
    pub interleaved_max_zones_per_run: usize,
    pub os_temp_ttl_hours: f64,
    pub dev_drive_ttl_hours: f64,
    pub ai_agents_ttl_hours: f64,
    pub caches_blindspot_ttl_hours: f64,
    pub volume_delta_reprobe_gb: f64,
    pub defer_on_battery: bool,
    pub defer_on_active_fullscreen: bool,
}

impl Default for ScanZoneCfg {
    fn default() -> Self {
        Self {
            interleaved_enabled: true,
            interleaved_max_zones_per_run: 1,
            os_temp_ttl_hours: 6.0,
            dev_drive_ttl_hours: 12.0,
            ai_agents_ttl_hours: 12.0,
            caches_blindspot_ttl_hours: 24.0,
            volume_delta_reprobe_gb: 0.5,
            defer_on_battery: true,
            defer_on_active_fullscreen: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryBridgeCfg {
    pub enabled: Option<bool>,
    pub script_path: String,
    pub python_bin: String,
    pub timeout_sec: u64,
}

impl Default for MemoryBridgeCfg {
    fn default() -> Self {
        Self {
            enabled: None,
            script_path: r"lib\devmem_bridge.py".to_owned(),
            python_bin: "python".to_owned(),
            timeout_sec: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AgentAdapterSpec {
    pub id: String,
    pub kind: String,
    pub store_paths: Vec<String>,
    pub bin_paths: Vec<String>,
    pub db_rel: String,
    pub extra_cache_dirs: Vec<String>,
    pub rollout_rel: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct McpProfileCfg {
    pub profile: String,
    pub expose_mutation_tools: bool,
    pub default_dry_run: bool,
    pub summary_only_plans: bool,
}

impl Default for McpProfileCfg {
    fn default() -> Self {
        Self {
            profile: "standard".to_owned(),
            expose_mutation_tools: true,
            default_dry_run: true,
            summary_only_plans: true,
        }
    }
}

/// Customizable opt-in WSL safe-cleanup configuration (off by default to protect CON-WSL-01 sleep invariants).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WslCleanCfg {
    #[serde(rename = "includeInClean")]
    pub include_in_clean: bool,
    #[serde(rename = "includeInAutogc")]
    pub include_in_autogc: bool,
    #[serde(rename = "cleanMergedWorktrees")]
    pub clean_merged_worktrees: bool,
    #[serde(rename = "keepVscVersions")]
    pub keep_vsc_versions: usize,
    #[serde(rename = "keepNvmVersions")]
    pub keep_nvm_versions: usize,
    #[serde(rename = "cleanOpencodeEvents")]
    pub clean_opencode_events: bool,
    #[serde(rename = "protectedPrefixes")]
    pub protected_prefixes: Vec<String>,
}

impl Default for WslCleanCfg {
    fn default() -> Self {
        Self {
            include_in_clean: false,
            include_in_autogc: false,
            clean_merged_worktrees: false,
            keep_vsc_versions: 2,
            keep_nvm_versions: 2,
            clean_opencode_events: true,
            protected_prefixes: vec![
                ".codex/sessions".to_owned(),
                ".codex/packages".to_owned(),
                ".local/share/uv/python".to_owned(),
                ".gemini/antigravity".to_owned(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Policy {
    pub version: String,
    pub manual_path: String,
    pub archive_path: String,
    pub output_dir: String,
    pub system_drive: String,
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
    pub workspace_aliases: Vec<WorkspaceAliasCfg>,
    pub extra_workspace_roots: Vec<String>,
    pub network_ssot_path: String,
    pub elevation_registry_path: String,
    pub logging_policy_path: String,
    pub governance_matrix_path: String,
    pub inference_governance: InferenceGovCfg,
    pub wsl_governor: WslGovCfg,
    pub runtime_monitoring: RuntimeMonCfg,
    pub autogc: AutoGcCfg,
    pub scan_zones: ScanZoneCfg,
    pub system_tuning: SystemTuningCfg,
    pub network_profile: NetworkProfileCfg,
    pub daemon_schedule: DaemonScheduleCfg,
    pub memory_bridge: MemoryBridgeCfg,
    pub agent_adapters: Vec<AgentAdapterSpec>,
    pub registered_zones: Vec<RecognitionZoneSpec>,
    pub registered_rules: Vec<RegisteredRuleSpec>,
    pub mcp: McpProfileCfg,
    #[serde(rename = "wsl_clean")]
    pub wsl_clean: WslCleanCfg,
}

fn validate_non_neg(name: &str, v: f64) -> Result<()> {
    if !v.is_finite() || v < 0.0 {
        return Err(MaintError::InvalidConfig(format!(
            "{name} must be finite and >= 0 (got {v})"
        )));
    }
    Ok(())
}

impl Policy {
    /// Load and validate policy JSON from `<main_dir>\config\policy.json` (merging optional `policy.local.json`).
    pub fn load_from_main_dir(main_dir: &Path) -> Result<Self> {
        let p = main_dir.join("config").join("policy.json");
        let merged = super::load_json_with_local_overlay(&p)?;
        let parsed: Self = serde_json::from_value(merged)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validate structural invariants, numeric ranges, URL schemes, and filter regexes.
    pub fn validate(&self) -> Result<()> {
        let t = &self.thresholds;
        for (name, v) in [
            ("thresholds.m1_healthy_gb", t.m1_healthy_gb),
            ("thresholds.m1_full_gb", t.m1_full_gb),
            ("thresholds.m2_healthy_gb", t.m2_healthy_gb),
            ("thresholds.m3_healthy_gb", t.m3_healthy_gb),
            ("thresholds.m4_healthy_gb", t.m4_healthy_gb),
            ("thresholds.m6_nonpaged_warn_gb", t.m6_nonpaged_warn_gb),
            ("thresholds.m6_nonpaged_high_gb", t.m6_nonpaged_high_gb),
            ("thresholds.m6_commit_warn_pct", t.m6_commit_warn_pct),
            ("thresholds.m7_cpu_warn_pct", t.m7_cpu_warn_pct),
            ("thresholds.m8_temp_warn_c", t.m8_temp_warn_c),
            ("thresholds.m8_temp_high_c", t.m8_temp_high_c),
            (
                "autogc.watermark_yellow_gb",
                self.autogc.watermark_yellow_gb,
            ),
            ("autogc.watermark_red_gb", self.autogc.watermark_red_gb),
            (
                "scan_zones.os_temp_ttl_hours",
                self.scan_zones.os_temp_ttl_hours,
            ),
            (
                "scan_zones.dev_drive_ttl_hours",
                self.scan_zones.dev_drive_ttl_hours,
            ),
            (
                "scan_zones.ai_agents_ttl_hours",
                self.scan_zones.ai_agents_ttl_hours,
            ),
            (
                "scan_zones.caches_blindspot_ttl_hours",
                self.scan_zones.caches_blindspot_ttl_hours,
            ),
            (
                "scan_zones.volume_delta_reprobe_gb",
                self.scan_zones.volume_delta_reprobe_gb,
            ),
        ] {
            validate_non_neg(name, v)?;
        }
        if t.m1_healthy_gb > 0.0 && t.m1_full_gb > t.m1_healthy_gb {
            return Err(MaintError::InvalidConfig(format!(
                "thresholds.m1_full_gb ({}) cannot exceed thresholds.m1_healthy_gb ({})",
                t.m1_full_gb, t.m1_healthy_gb
            )));
        }
        if t.m6_nonpaged_high_gb > 0.0 && t.m6_nonpaged_warn_gb > t.m6_nonpaged_high_gb {
            return Err(MaintError::InvalidConfig(format!(
                "thresholds.m6_nonpaged_warn_gb ({}) cannot exceed m6_nonpaged_high_gb ({})",
                t.m6_nonpaged_warn_gb, t.m6_nonpaged_high_gb
            )));
        }
        if t.m8_temp_high_c > 0.0 && t.m8_temp_warn_c > t.m8_temp_high_c {
            return Err(MaintError::InvalidConfig(format!(
                "thresholds.m8_temp_warn_c ({}) cannot exceed m8_temp_high_c ({})",
                t.m8_temp_warn_c, t.m8_temp_high_c
            )));
        }
        if self.autogc.watermark_yellow_gb > 0.0
            && self.autogc.watermark_red_gb > self.autogc.watermark_yellow_gb
        {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.watermark_red_gb ({}) cannot exceed autogc.watermark_yellow_gb ({})",
                self.autogc.watermark_red_gb, self.autogc.watermark_yellow_gb
            )));
        }
        if self.wsl_clean.keep_vsc_versions == 0 || self.wsl_clean.keep_nvm_versions == 0 {
            return Err(MaintError::InvalidConfig(
                "wsl_clean.keepVscVersions and keepNvmVersions must be >= 1".to_owned(),
            ));
        }
        for (name, rx) in [
            ("a1_temp_exclude_regex", &self.a1_temp_exclude_regex),
            ("a6_exclude_dir_regex", &self.a6_exclude_dir_regex),
        ] {
            if !rx.trim().is_empty() && Regex::new(rx).is_err() {
                return Err(MaintError::InvalidConfig(format!(
                    "invalid regex in {name}: {rx}"
                )));
            }
        }
        let ep = self.inference_governance.endpoint.trim();
        if !ep.is_empty() && !ep.starts_with("http://") && !ep.starts_with("https://") {
            return Err(MaintError::InvalidConfig(format!(
                "inference_governance.endpoint must start with http:// or https:// (got {ep})"
            )));
        }
        validate_zones_and_rules(&self.registered_zones, &self.registered_rules, None, |p| {
            self.is_protected_path(p)
        })?;
        Ok(())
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

    /// Resolve system drive prefix (`"C:"`) from `policy.system_drive` or `%SystemDrive%`.
    #[must_use]
    pub fn resolved_system_drive(&self) -> String {
        let raw = if !self.system_drive.trim().is_empty() {
            expand_env_vars(self.system_drive.trim())
        } else {
            std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned())
        };
        let cleaned = raw.trim().trim_end_matches(['\\', '/']);
        if cleaned.len() == 1 && cleaned.as_bytes()[0].is_ascii_alphabetic() {
            format!("{}:", cleaned.to_ascii_uppercase())
        } else if cleaned.len() >= 2 && cleaned.as_bytes()[1] == b':' {
            format!("{}:", (cleaned.as_bytes()[0] as char).to_ascii_uppercase())
        } else {
            "C:".to_owned()
        }
    }

    /// Return configured Dev Drive root ONLY if specified and present on disk (never invents `R:\`).
    #[must_use]
    pub fn resolved_dev_drive(&self) -> Option<PathBuf> {
        let raw = self.dev_drive_root.trim();
        if raw.is_empty() {
            return None;
        }
        let expanded = expand_env_vars(raw);
        let p = PathBuf::from(expanded.trim());
        p.exists().then_some(p)
    }

    /// Return drive prefixes (`"C:"`, plus configured Dev Drive prefix if present) to inspect/summarize.
    #[must_use]
    pub fn monitored_drives(&self) -> Vec<String> {
        let mut out = BTreeSet::new();
        out.insert(self.resolved_system_drive());
        if let Some(dev_p) = self.resolved_dev_drive() {
            let s = dev_p.to_string_lossy();
            let b = s.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                out.insert(format!("{}:", (b[0] as char).to_ascii_uppercase()));
            }
        }
        out.into_iter().collect()
    }

    /// Resolve relative config path against `main_dir` when non-empty and not already absolute.
    #[must_use]
    pub fn resolve_cfg_path(&self, raw: &str, main_dir: &Path, fallback_rel: &str) -> PathBuf {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return main_dir.join(fallback_rel);
        }
        let expanded = expand_env_vars(trimmed);
        let p = PathBuf::from(expanded);
        if p.is_absolute() {
            p
        } else {
            main_dir.join(p)
        }
    }

    /// Extract uppercase `<X>:` drive prefix for the resolved Dev Drive, if present.
    #[must_use]
    pub fn resolved_dev_drive_prefix(&self) -> Option<String> {
        let p = self.resolved_dev_drive()?;
        let s = p.to_string_lossy();
        let bytes = s.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
        } else {
            None
        }
    }

    /// Resolve configured `network_ssot_path` parent setup dir or `network_profile.proxy_root\setup`.
    #[must_use]
    pub fn resolved_proxy_setup_dir(&self) -> PathBuf {
        let ssot = self.network_ssot_path.trim();
        if !ssot.is_empty() {
            let p = PathBuf::from(expand_env_vars(ssot));
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    return parent.to_path_buf();
                }
            }
        }
        PathBuf::from(expand_env_vars(&self.network_profile.proxy_root)).join("setup")
    }

    /// Whether the memory bridge hook is active (explicit `memory_bridge.enabled` overrides `dev_memory_sync.enabled`).
    #[must_use]
    pub fn memory_bridge_active(&self) -> bool {
        self.memory_bridge
            .enabled
            .unwrap_or(self.dev_memory_sync.enabled)
    }

    /// Resolve path to optional memory bridge script if enabled and present on disk.
    #[must_use]
    pub fn resolved_memory_bridge_script(&self, main_dir: &Path) -> Option<PathBuf> {
        if !self.memory_bridge_active() {
            return None;
        }
        let p = self.resolve_cfg_path(
            &self.memory_bridge.script_path,
            main_dir,
            r"lib\devmem_bridge.py",
        );
        p.is_file().then_some(p)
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

    /// Check whether `candidate` is a parent directory containing any `protected_prefixes` descendant.
    #[must_use]
    pub fn is_ancestor_of_protected(&self, candidate: &Path) -> bool {
        let norm_target = normalize_win_path(candidate).to_ascii_lowercase();
        if norm_target.is_empty() {
            return true;
        }
        let target_prefix = if norm_target.ends_with('\\') {
            norm_target.clone()
        } else {
            format!("{norm_target}\\")
        };
        for raw_pref in &self.protected_prefixes {
            let expanded = expand_env_vars(raw_pref);
            let norm_pref = normalize_win_path(Path::new(&expanded)).to_ascii_lowercase();
            if norm_pref.is_empty() {
                continue;
            }
            if norm_pref == norm_target || norm_pref.starts_with(&target_prefix) {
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

    /// Guard recursive directory deletion against both protected targets and ancestors of protected prefixes.
    pub fn ensure_safe_to_delete_tree(&self, candidate: &Path) -> Result<()> {
        if self.is_protected_path(candidate) || self.is_ancestor_of_protected(candidate) {
            return Err(MaintError::ProtectedPath {
                path: candidate.display().to_string(),
            });
        }
        Ok(())
    }

    /// Fail-closed whitelist guard (`tw93/Mole` invariant): refuse any mutation when
    /// `protected_prefixes` is empty or resolves solely to blank entries.
    pub fn require_mutation_safelist(&self) -> Result<()> {
        let valid_count = self
            .protected_prefixes
            .iter()
            .filter(|raw| !normalize_win_path(Path::new(&expand_env_vars(raw))).is_empty())
            .count();
        if valid_count == 0 {
            return Err(MaintError::InvalidConfig(
                "fail-closed guard refused mutation: policy.protected_prefixes is empty or unresolved"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}
