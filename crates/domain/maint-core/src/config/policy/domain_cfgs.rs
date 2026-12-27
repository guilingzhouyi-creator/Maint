use super::network_profile_cfg::non_empty_trimmed;
use super::thresholds::DEFAULT_MAX_IDLE_UNLOAD_SEC;
use crate::config::{or_pos_f64, or_pos_usize};
use serde::{Deserialize, Serialize};

/// Config-driven monitored plugin telemetry & context-budget specification (`context_governance.monitored_plugins`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitoredPluginSpec {
    pub id: String,
    pub kind: String,
    pub dir: String,
    pub mcp_config_rel: String,
    pub server_key: String,
    pub rules_rel: String,
    pub max_rule_bytes: u64,
    pub forbidden_eager_tools: Vec<String>,
    pub enabled: bool,
}

impl Default for MonitoredPluginSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            kind: "mcp_plugin".to_owned(),
            dir: String::new(),
            mcp_config_rel: "mcp_config.json".to_owned(),
            server_key: String::new(),
            rules_rel: r"rules\AGENTS.md".to_owned(),
            max_rule_bytes: 0,
            forbidden_eager_tools: Vec::new(),
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct CliLeakCategoryRule {
    pub category: String,
    pub patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct PluginProbeSpec {
    pub id: String,
    pub rel_path: String,
    pub max_bytes: u64,
    pub rule_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(default)]
pub struct ContextGovCfg {
    pub enabled: Option<bool>,
    pub rolling_days: u32,
    pub recent_days: u32,
    pub primary_workspace: String,
    pub config_dir: String,
    pub mcp_registry_dir: String,
    pub expected_mcp_servers: Vec<String>,
    pub monitored_plugins: Vec<MonitoredPluginSpec>,
    pub cli_filter_audit_enabled: bool,
    pub cli_filter_config_dir: String,
    pub auth_credential_files: Vec<String>,
    pub forbidden_plugins: Vec<String>,
    pub global_rule_files: Vec<String>,
    pub tracked_batch_tools: Vec<String>,
    pub cli_leak_categories: Vec<CliLeakCategoryRule>,
    pub plugin_probes: Vec<PluginProbeSpec>,
    pub max_global_agent_kb: f64,
    pub max_total_rules_kb: f64,
    pub max_skills_frontmatter_chars: usize,
    pub cold_skill_max_reads_30d: u32,
    pub cold_skill_min_bytes: usize,
    pub cold_subagent_max_calls_30d: u32,
    pub cold_mcp_max_calls_30d: u32,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(default)]
pub struct InferenceGovCfg {
    pub enabled: Option<bool>,
    pub endpoint: String,
    pub pid_file: String,
    pub cache_db_path: String,
    pub cache_db_fallback_paths: Vec<String>,
    pub process_names: Vec<String>,
    pub mcp_process_tokens: Vec<String>,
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

impl InferenceGovCfg {
    #[must_use]
    pub fn resolved_max_idle_unload_sec(&self) -> f64 {
        or_pos_f64(self.max_idle_unload_sec, DEFAULT_MAX_IDLE_UNLOAD_SEC)
    }
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(default)]
pub struct WslGovCfg {
    pub distro: String,
    pub idle_shutdown_minutes: f64,
    pub min_consecutive_idle_probes: u32,
    pub audit_restore_if_was_stopped: bool,
    pub ignored_daemon_args_patterns: Vec<String>,
    pub custom_shim_markers: Vec<String>,
    pub workspace_roots: Vec<String>,
    pub agent_db_probes: Vec<String>,
    pub temp_patterns: Vec<String>,
    pub default_branch: String,
    pub busy_load_1m_threshold: f64,
    pub busy_proc_cpu_pct: f64,
    pub enable_gentle_drop_caches: bool,
    pub drop_caches_min_vmmem_mb: f64,
    pub drop_caches_min_linux_cache_mb: f64,
    pub drop_caches_cooldown_minutes: f64,
}

impl WslGovCfg {
    #[must_use]
    pub fn resolved_busy_load_1m_threshold(&self) -> f64 {
        or_pos_f64(self.busy_load_1m_threshold, 0.35).clamp(0.05, 32.0)
    }

    #[must_use]
    pub fn resolved_busy_proc_cpu_pct(&self) -> f64 {
        or_pos_f64(self.busy_proc_cpu_pct, 2.0).clamp(0.2, 100.0)
    }

    #[must_use]
    pub fn resolved_drop_caches_min_vmmem_mb(&self) -> f64 {
        or_pos_f64(self.drop_caches_min_vmmem_mb, 3072.0).clamp(256.0, 131_072.0)
    }

    #[must_use]
    pub fn resolved_drop_caches_min_linux_cache_mb(&self) -> f64 {
        or_pos_f64(self.drop_caches_min_linux_cache_mb, 1024.0).clamp(128.0, 65_536.0)
    }

    #[must_use]
    pub fn resolved_drop_caches_cooldown_minutes(&self) -> f64 {
        or_pos_f64(self.drop_caches_cooldown_minutes, 10.0).clamp(1.0, 240.0)
    }
}

/// Config-driven orphan child-process cleanup specification (`runtime_monitoring.extra_orphan_rules`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OrphanPruneRuleSpec {
    pub id: String,
    pub process_names: Vec<String>,
    pub cmdline_contains_any: Vec<String>,
    pub require_orphan_parent: bool,
    pub min_age_minutes: f64,
    pub min_priv_mb: f64,
    pub max_cpu_pct: f64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(default)]
pub struct RuntimeMonCfg {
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
    pub memory_file_cache_report_interval_minutes: f64,
    pub log_distill_interval_hours: f64,
    pub copy_hit_warn_pct: f64,
    pub soft_fault_warn_pct: f64,
    pub repurpose_thrash_per_sec: f64,
    pub mem_creep_warn_slope_gb_h: f64,
    pub standby_squeeze_slope_gb_h: f64,
    pub copy_active_min_ops_per_sec: f64,
    pub cold_media_standby_min_gb: f64,
    pub static_reserver_max_growth_mb: f64,
    pub static_reserver_names: Vec<String>,
    pub enable_low_priority_standby_rescue: bool,
    pub standby_rescue_commit_pct: f64,
    pub sys_mem_rescue_event: String,
    pub standby_rescue_min_low_prio_gb: f64,
    pub standby_rescue_cooldown_minutes: f64,
    pub enable_idle_ws_trim: bool,
    pub ws_trim_commit_pct: f64,
    pub ws_trim_min_idle_minutes: f64,
    pub ws_trim_min_priv_mb: f64,
    pub ws_trim_max_pids_per_tick: usize,
    pub ws_trim_cooldown_minutes: f64,
    pub ws_trim_protected_names: Vec<String>,
    pub extra_orphan_rules: Vec<OrphanPruneRuleSpec>,
    pub worker_eco_qos: bool,
    pub enable_idle_eco_qos: bool,
    pub eco_qos_target_names: Vec<String>,
    pub mcp_worker_cmd_tokens_extra: Vec<String>,
}

impl Default for RuntimeMonCfg {
    fn default() -> Self {
        Self {
            leak_track_min_priv_mb: 0.0,
            leak_min_growth_mb: 0.0,
            leak_min_windows: 0,
            static_ghost_max_delta_mb: 0.0,
            standby_warn_gb: 0.0,
            standby_squeeze_max_free_zero_gb: 0.0,
            standby_squeeze_max_avail_gb: 0.0,
            standby_pages_in_warn: 0.0,
            idle_gradle_min_age_minutes: 0.0,
            cache_miss_pages_warn: 0.0,
            cache_miss_severe_pages: 0.0,
            cache_miss_copy_hit_floor_pct: 0.0,
            spike_alert_cooldown_minutes: 0.0,
            defender_warn_priv_mb: 0.0,
            proc_macro_temp_min_age_minutes: 0.0,
            temp_hygiene_interval_hours: 0.0,
            auto_prune_temp_hygiene: false,
            memory_file_cache_report_interval_minutes: 0.0,
            log_distill_interval_hours: 0.0,
            copy_hit_warn_pct: 0.0,
            soft_fault_warn_pct: 0.0,
            repurpose_thrash_per_sec: 0.0,
            mem_creep_warn_slope_gb_h: 0.0,
            standby_squeeze_slope_gb_h: 0.0,
            copy_active_min_ops_per_sec: 0.0,
            cold_media_standby_min_gb: 0.0,
            static_reserver_max_growth_mb: 0.0,
            static_reserver_names: Vec::new(),
            enable_low_priority_standby_rescue: false,
            standby_rescue_commit_pct: 90.0,
            sys_mem_rescue_event: String::new(),
            standby_rescue_min_low_prio_gb: 2.0,
            standby_rescue_cooldown_minutes: 10.0,
            enable_idle_ws_trim: false,
            ws_trim_commit_pct: 72.0,
            ws_trim_min_idle_minutes: 15.0,
            ws_trim_min_priv_mb: 256.0,
            ws_trim_max_pids_per_tick: 6,
            ws_trim_cooldown_minutes: 15.0,
            ws_trim_protected_names: Vec::new(),
            extra_orphan_rules: Vec::new(),
            worker_eco_qos: true,
            enable_idle_eco_qos: false,
            eco_qos_target_names: Vec::new(),
            mcp_worker_cmd_tokens_extra: Vec::new(),
        }
    }
}

impl RuntimeMonCfg {
    #[must_use]
    pub fn resolved_standby_rescue_commit_pct(&self) -> f64 {
        or_pos_f64(self.standby_rescue_commit_pct, 90.0).clamp(75.0, 99.0)
    }

    #[must_use]
    pub fn resolved_sys_mem_rescue_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_mem_rescue_event,
            crate::pal::platform_ports()
                .profile
                .default_sys_mem_rescue_event(),
        )
    }

    #[must_use]
    pub fn resolved_standby_rescue_min_low_prio_gb(&self) -> f64 {
        or_pos_f64(self.standby_rescue_min_low_prio_gb, 2.0).clamp(0.5, 64.0)
    }

    #[must_use]
    pub fn resolved_standby_rescue_cooldown_minutes(&self) -> f64 {
        or_pos_f64(self.standby_rescue_cooldown_minutes, 10.0).clamp(1.0, 240.0)
    }

    #[must_use]
    pub fn resolved_ws_trim_commit_pct(&self) -> f64 {
        or_pos_f64(self.ws_trim_commit_pct, 72.0).clamp(50.0, 98.0)
    }

    #[must_use]
    pub fn resolved_ws_trim_min_idle_minutes(&self) -> f64 {
        or_pos_f64(self.ws_trim_min_idle_minutes, 15.0).clamp(2.0, 1440.0)
    }

    #[must_use]
    pub fn resolved_ws_trim_min_priv_mb(&self) -> f64 {
        or_pos_f64(self.ws_trim_min_priv_mb, 256.0).clamp(64.0, 65_536.0)
    }

    #[must_use]
    pub fn resolved_ws_trim_max_pids_per_tick(&self) -> usize {
        or_pos_usize(self.ws_trim_max_pids_per_tick, 6).clamp(1, 32)
    }

    #[must_use]
    pub fn resolved_ws_trim_cooldown_minutes(&self) -> f64 {
        or_pos_f64(self.ws_trim_cooldown_minutes, 15.0).clamp(1.0, 240.0)
    }
}
