use crate::config::prefix_trie::PathPrefixTrie;
use crate::config::{
    expand_env_vars, normalize_win_path, or_pos_f64, or_pos_u32, or_pos_u64, or_pos_usize,
    DEFAULT_OUT_DIR, DEFAULT_PROXYPAIR_DIR,
};
use crate::error::{MaintError, Result};
use crate::rules::{
    is_valid_registry_id, validate_zones_rules_and_autogc, AutoGcPathRuleSpec, RecognitionZoneSpec,
    RegisteredRuleSpec,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

pub const DEFAULT_WATERMARK_YELLOW_GB: f64 = 35.0;
pub const DEFAULT_WATERMARK_RED_GB: f64 = 20.0;
pub const DEFAULT_WATERMARK_YELLOW_PCT: f64 = 30.0;
pub const DEFAULT_WATERMARK_RED_PCT: f64 = 15.0;
pub const DEFAULT_GOV_SYSTEM_LOW_COOLDOWN_H: f64 = 6.0;
pub const DEFAULT_GOV_DEV_YELLOW_COOLDOWN_H: f64 = 4.0;
pub const DEFAULT_SCCACHE_CAP_GREEN_GB: f64 = 12.0;
pub const DEFAULT_SCCACHE_CAP_YELLOW_GB: f64 = 8.0;
pub const DEFAULT_SCCACHE_CAP_RED_GB: f64 = 4.0;
pub const DEFAULT_SCCACHE_MIN_AGE_H: f64 = 12.0;
pub const DEFAULT_TIER1_MAX_ITEM_GB: f64 = 2.0;
pub const DEFAULT_CARGO_CAP_GREEN_MB: u64 = 8192;
pub const DEFAULT_CARGO_CAP_YELLOW_MB: u64 = 6144;
pub const DEFAULT_CARGO_CAP_RED_MB: u64 = 4096;
pub const DEFAULT_CARGO_SWEEP_DAYS_GREEN: u64 = 14;
pub const DEFAULT_CARGO_SWEEP_DAYS_PRESSURE: u64 = 7;
pub const DEFAULT_CARGO_BUCKET_MIN_REPORT_MB: u64 = 512;
pub const DEFAULT_CARGO_INCREMENTAL_WINDOW_H: f64 = 6.0;
pub const DEFAULT_CARGO_INCREMENTAL_KEEP_SESSIONS: usize = 1;
pub const DEFAULT_DORMANT_MIN_AGE_DAYS: f64 = 30.0;
pub const DEFAULT_DORMANT_TOOL_MIN_MB: u64 = 64;
pub const DEFAULT_DORMANT_ARTIFACT_MIN_MB: u64 = 128;
pub const DEFAULT_SQLITE_VACUUM_MIN_FREELIST_PCT: f64 = 20.0;
pub const DEFAULT_SQLITE_VACUUM_MIN_WAL_MB: u64 = 4;
pub const DEFAULT_TRIAGE_CLEANABLE_TRIGGER_MB: u64 = 500;
pub const DEFAULT_A6_MIN_REPORT_MB: u64 = 20;
pub const DEFAULT_RULE_MIN_MB: u64 = 250;
pub const DEFAULT_M1_HEALTHY_GB: f64 = 100.0;
pub const DEFAULT_M1_FULL_GB: f64 = 80.0;
pub const DEFAULT_WSL_PROXY_SCRIPT: &str = "/etc/profile.d/wsl_proxy.sh";
pub const DEFAULT_CASCADE_NO_PROXY: &str = "localhost,127.0.0.1,192.168.*,10.*";
pub const DEFAULT_M2_HEALTHY_GB: f64 = 30.0;
pub const DEFAULT_M3_HEALTHY_GB: f64 = 15.0;
pub const DEFAULT_M4_HEALTHY_GB: f64 = 2.0;
pub const DEFAULT_M6_CORE_WINDOW_MINUTES: f64 = 1.5;
pub const DEFAULT_M6_CORE_BOOT_PRIV_HEALTHY_GB: f64 = 6.5;
pub const DEFAULT_M6_NONPAGE_WARN_GB: f64 = 2.2;
pub const DEFAULT_M6_NONPAGE_HIGH_GB: f64 = 3.0;
pub const DEFAULT_M6_COMMIT_WARN_PCT: f64 = 80.0;
pub const DEFAULT_M6_GHOST_COMMIT_MIN_MB: f64 = 300.0;
pub const DEFAULT_M6_GHOST_COMMIT_RATIO: f64 = 3.2;
pub const DEFAULT_M6_HANDLE_WARN_SYS: u32 = 15_000;
pub const DEFAULT_M6_HANDLE_WARN_USER: u32 = 8_000;
pub const DEFAULT_M6_BOOT_WINDOW_MINUTES: f64 = 5.0;
pub const DEFAULT_M7_CPU_WARN_PCT: f64 = 85.0;
pub const DEFAULT_M7_QUEUE_PER_CORE_WARN: f64 = 2.0;
pub const DEFAULT_M7_DPC_WARN_PCT: f64 = 15.0;
pub const DEFAULT_M7_CLOCK_THROTTLE_RATIO: f64 = 0.55;
pub const DEFAULT_M8_TEMP_WARN_C: f64 = 85.0;
pub const DEFAULT_M8_TEMP_HIGH_C: f64 = 92.0;
pub const DEFAULT_M8_VRAM_WARN_PCT: f64 = 95.0;
pub const DEFAULT_M9_DISK_QUEUE_WARN: u32 = 6;
pub const DEFAULT_M9_DISK_LATENCY_WARN_MS: f64 = 35.0;
pub const DEFAULT_M9_DISK_BUSY_WARN_PCT: f64 = 90.0;
pub const DEFAULT_M9_VOL_FREE_WARN_PCT: f64 = 8.0;
pub const DEFAULT_M9_VOL_FREE_MIN_GB: f64 = 20.0;
pub const DEFAULT_A1_DAYS: u32 = 7;
pub const DEFAULT_AGENT_HEALTHY_ALL_DISK_GB: f64 = 15.0;
pub const DEFAULT_AGENT_HEALTHY_UNCOMPRESSED_COLD_MB: f64 = 1536.0;
pub const DEFAULT_AGENT_HEALTHY_RECLAIMABLE_SAFE_MB: f64 = 1536.0;
pub const DEFAULT_MAX_IDLE_UNLOAD_SEC: f64 = 600.0;
pub const DEFAULT_TREND_MAX_ROWS: usize = 3072;
pub const DEFAULT_TREND_MIN_INTERVAL_SEC: f64 = 240.0;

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
    pub a6_min_report_mb: u64,
    pub triage_cleanable_trigger_mb: u64,
    pub rule_default_min_mb: u64,
}

impl ThresholdsCfg {
    #[must_use]
    pub fn resolved_triage_cleanable_trigger_mb(&self) -> u64 {
        or_pos_u64(
            self.triage_cleanable_trigger_mb,
            DEFAULT_TRIAGE_CLEANABLE_TRIGGER_MB,
        )
    }

    #[must_use]
    pub fn resolved_a6_min_report_mb(&self) -> u64 {
        or_pos_u64(self.a6_min_report_mb, DEFAULT_A6_MIN_REPORT_MB)
    }

    #[must_use]
    pub fn resolved_rule_default_min_mb(&self) -> u64 {
        or_pos_u64(self.rule_default_min_mb, DEFAULT_RULE_MIN_MB)
    }

    #[must_use]
    pub fn resolved_m1_healthy_gb(&self) -> f64 {
        or_pos_f64(self.m1_healthy_gb, DEFAULT_M1_HEALTHY_GB)
    }

    #[must_use]
    pub fn resolved_m1_full_gb(&self) -> f64 {
        or_pos_f64(self.m1_full_gb, DEFAULT_M1_FULL_GB)
    }

    #[must_use]
    pub fn resolved_m2_healthy_gb(&self) -> f64 {
        or_pos_f64(self.m2_healthy_gb, DEFAULT_M2_HEALTHY_GB)
    }

    #[must_use]
    pub fn resolved_m3_healthy_gb(&self) -> f64 {
        or_pos_f64(self.m3_healthy_gb, DEFAULT_M3_HEALTHY_GB)
    }

    #[must_use]
    pub fn resolved_m4_healthy_gb(&self) -> f64 {
        or_pos_f64(self.m4_healthy_gb, DEFAULT_M4_HEALTHY_GB)
    }

    #[must_use]
    pub fn resolved_m6_core_window_minutes(&self) -> f64 {
        or_pos_f64(self.m6_core_window_minutes, DEFAULT_M6_CORE_WINDOW_MINUTES)
    }

    #[must_use]
    pub fn resolved_m6_core_boot_priv_healthy_gb(&self) -> f64 {
        or_pos_f64(
            self.m6_core_boot_priv_healthy_gb,
            DEFAULT_M6_CORE_BOOT_PRIV_HEALTHY_GB,
        )
    }

    #[must_use]
    pub fn resolved_m6_nonpaged_warn_gb(&self) -> f64 {
        or_pos_f64(self.m6_nonpaged_warn_gb, DEFAULT_M6_NONPAGE_WARN_GB)
    }

    #[must_use]
    pub fn resolved_m6_nonpaged_high_gb(&self) -> f64 {
        or_pos_f64(self.m6_nonpaged_high_gb, DEFAULT_M6_NONPAGE_HIGH_GB)
    }

    #[must_use]
    pub fn resolved_m6_commit_warn_pct(&self) -> f64 {
        or_pos_f64(self.m6_commit_warn_pct, DEFAULT_M6_COMMIT_WARN_PCT)
    }

    #[must_use]
    pub fn resolved_m6_ghost_commit_min_mb(&self) -> f64 {
        or_pos_f64(self.m6_ghost_commit_min_mb, DEFAULT_M6_GHOST_COMMIT_MIN_MB)
    }

    #[must_use]
    pub fn resolved_m6_ghost_commit_ratio(&self) -> f64 {
        or_pos_f64(self.m6_ghost_commit_ratio, DEFAULT_M6_GHOST_COMMIT_RATIO)
    }

    #[must_use]
    pub fn resolved_m6_handle_warn_sys(&self) -> u32 {
        or_pos_u32(self.m6_handle_warn_sys, DEFAULT_M6_HANDLE_WARN_SYS)
    }

    #[must_use]
    pub fn resolved_m6_handle_warn_user(&self) -> u32 {
        or_pos_u32(self.m6_handle_warn_user, DEFAULT_M6_HANDLE_WARN_USER)
    }

    #[must_use]
    pub fn resolved_m7_cpu_warn_pct(&self) -> f64 {
        or_pos_f64(self.m7_cpu_warn_pct, DEFAULT_M7_CPU_WARN_PCT)
    }

    #[must_use]
    pub fn resolved_m7_queue_per_core_warn(&self) -> f64 {
        or_pos_f64(self.m7_queue_per_core_warn, DEFAULT_M7_QUEUE_PER_CORE_WARN)
    }

    #[must_use]
    pub fn resolved_m7_dpc_warn_pct(&self) -> f64 {
        or_pos_f64(self.m7_dpc_warn_pct, DEFAULT_M7_DPC_WARN_PCT)
    }

    #[must_use]
    pub fn resolved_m7_clock_throttle_ratio(&self) -> f64 {
        or_pos_f64(
            self.m7_clock_throttle_ratio,
            DEFAULT_M7_CLOCK_THROTTLE_RATIO,
        )
    }

    #[must_use]
    pub fn resolved_m8_temp_warn_c(&self) -> f64 {
        or_pos_f64(self.m8_temp_warn_c, DEFAULT_M8_TEMP_WARN_C)
    }

    #[must_use]
    pub fn resolved_m8_temp_high_c(&self) -> f64 {
        or_pos_f64(self.m8_temp_high_c, DEFAULT_M8_TEMP_HIGH_C)
    }

    #[must_use]
    pub fn resolved_m8_vram_warn_pct(&self) -> f64 {
        or_pos_f64(self.m8_vram_warn_pct, DEFAULT_M8_VRAM_WARN_PCT)
    }

    #[must_use]
    pub fn resolved_m9_disk_queue_warn(&self) -> u32 {
        or_pos_u32(self.m9_disk_queue_warn, DEFAULT_M9_DISK_QUEUE_WARN)
    }

    #[must_use]
    pub fn resolved_m9_disk_latency_warn_ms(&self) -> f64 {
        or_pos_f64(
            self.m9_disk_latency_warn_ms,
            DEFAULT_M9_DISK_LATENCY_WARN_MS,
        )
    }

    #[must_use]
    pub fn resolved_m9_disk_busy_warn_pct(&self) -> f64 {
        or_pos_f64(self.m9_disk_busy_warn_pct, DEFAULT_M9_DISK_BUSY_WARN_PCT)
    }

    #[must_use]
    pub fn resolved_m9_vol_free_warn_pct(&self) -> f64 {
        or_pos_f64(self.m9_vol_free_warn_pct, DEFAULT_M9_VOL_FREE_WARN_PCT)
    }

    #[must_use]
    pub fn resolved_m9_vol_free_min_gb(&self) -> f64 {
        or_pos_f64(self.m9_vol_free_min_gb, DEFAULT_M9_VOL_FREE_MIN_GB)
    }
}

impl GeminiGovCfg {
    #[must_use]
    pub fn resolved_healthy_all_agents_disk_gb(&self) -> f64 {
        or_pos_f64(
            self.healthy_all_agents_disk_gb,
            DEFAULT_AGENT_HEALTHY_ALL_DISK_GB,
        )
    }

    #[must_use]
    pub fn resolved_healthy_uncompressed_cold_mb(&self) -> f64 {
        or_pos_f64(
            self.healthy_uncompressed_cold_mb,
            DEFAULT_AGENT_HEALTHY_UNCOMPRESSED_COLD_MB,
        )
    }

    #[must_use]
    pub fn resolved_healthy_reclaimable_safe_mb(&self) -> f64 {
        or_pos_f64(
            self.healthy_reclaimable_safe_mb,
            DEFAULT_AGENT_HEALTHY_RECLAIMABLE_SAFE_MB,
        )
    }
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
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
    pub rtk_audit_enabled: bool,
    pub rtk_config_dir: String,
    pub auth_credential_files: Vec<String>,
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
    pub enabled: Option<bool>,
    pub endpoint: String,
    pub pid_file: String,
    pub cache_db_path: String,
    pub cache_db_fallback_paths: Vec<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WslGovCfg {
    pub distro: String,
    pub idle_shutdown_minutes: f64,
    pub min_consecutive_idle_probes: u32,
    pub audit_restore_if_was_stopped: bool,
    pub ignored_daemon_args_patterns: Vec<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

impl Default for RuntimeMonCfg {
    fn default() -> Self {
        Self {
            trend_max_rows: 0,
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
            memcache_report_interval_minutes: 0.0,
            log_distill_interval_hours: 0.0,
            copy_hit_warn_pct: 0.0,
            soft_fault_warn_pct: 0.0,
            repurpose_thrash_per_sec: 0.0,
            mem_creep_warn_slope_gb_h: 0.0,
            standby_squeeze_slope_gb_h: 0.0,
            copy_active_min_ops_per_sec: 0.0,
            trend_min_interval_sec: 0.0,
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
            super::catalog::DEFAULT_SYS_MEM_RESCUE_EVENT,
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

    #[must_use]
    pub fn resolved_trend_max_rows(&self) -> usize {
        or_pos_usize(self.trend_max_rows, DEFAULT_TREND_MAX_ROWS)
    }

    #[must_use]
    pub fn resolved_trend_min_interval_sec(&self) -> f64 {
        or_pos_f64(self.trend_min_interval_sec, DEFAULT_TREND_MIN_INTERVAL_SEC)
    }
}

/// Safe cleanup behavior toggles (`policy.json -> clean_behavior`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CleanBehaviorCfg {
    pub query_lock_owners: bool,
    pub delay_delete_on_reboot: bool,
    pub empty_recycle_bin_min_mb: u64,
    pub coordinate_update_services: bool,
}

impl Default for CleanBehaviorCfg {
    fn default() -> Self {
        Self {
            query_lock_owners: true,
            delay_delete_on_reboot: false,
            empty_recycle_bin_min_mb: 1024,
            coordinate_update_services: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoGcCfg {
    pub auto_safe_tier1: bool,
    pub tier1_max_item_gb: f64,
    pub tier1_max_item_unbounded: bool,
    pub auto_prune_dev_drive_below_gb: f64,
    pub governor_auto_trigger: bool,
    pub governor_dev_yellow_cooldown_hours: f64,
    pub governor_system_low_cooldown_hours: f64,
    pub governor_busy_backoff_minutes: f64,
    pub watermark_mode: String,
    pub watermark_yellow_gb: f64,
    pub watermark_red_gb: f64,
    pub watermark_yellow_pct: f64,
    pub watermark_red_pct: f64,
    pub sccache_cap_green_gb: f64,
    pub sccache_cap_yellow_gb: f64,
    pub sccache_cap_red_gb: f64,
    pub sccache_min_file_age_hours: f64,
    pub gradle_keep_versions: usize,
    pub openviking_min_files: usize,
    pub boot_quiet_minutes: Option<f64>,
    pub cargo_cap_green_mb: u64,
    pub cargo_cap_yellow_mb: u64,
    pub cargo_cap_red_mb: u64,
    pub cargo_sweep_days_green: u64,
    pub cargo_sweep_days_pressure: u64,
    pub cargo_bucket_min_report_mb: u64,
    pub cargo_incremental_window_hours: f64,
    pub cargo_incremental_keep_sessions: usize,
    pub dormant_min_age_days: f64,
    pub dormant_tool_min_mb: u64,
    pub dormant_artifact_min_mb: u64,
    pub dormant_skip_extra: Vec<String>,
    pub sqlite_vacuum_min_freelist_pct: f64,
    pub sqlite_vacuum_min_wal_mb: u64,
    pub lzx_blocked_substrings_extra: Vec<String>,
    pub watched_data_drives: Vec<String>,
    pub data_drive_yellow_gb: f64,
    pub data_drive_red_gb: f64,
    pub wof_algorithm: String,
    pub wof_entropy_skip_threshold: f64,
    pub compact_vhdx_native: bool,
    pub auto_clean_dormant_artifacts: bool,
    pub auto_dedup_refs_clone: bool,
    pub auto_dedup_ntfs_hardlink: bool,
    pub immutable_dedup_roots: Vec<String>,
    pub auto_sparse_punch_cold: bool,
    pub sparse_punch_min_mb: u64,
    pub wof_cold_compress_roots: Vec<String>,
    pub wof_cold_min_age_days: f64,
    pub wof_min_savings_pct: f64,
    pub gc_protected_roots: Vec<String>,
}

impl Default for AutoGcCfg {
    fn default() -> Self {
        Self {
            auto_safe_tier1: false,
            tier1_max_item_gb: DEFAULT_TIER1_MAX_ITEM_GB,
            tier1_max_item_unbounded: false,
            auto_prune_dev_drive_below_gb: DEFAULT_WATERMARK_YELLOW_GB,
            governor_auto_trigger: false,
            governor_dev_yellow_cooldown_hours: DEFAULT_GOV_DEV_YELLOW_COOLDOWN_H,
            governor_system_low_cooldown_hours: DEFAULT_GOV_SYSTEM_LOW_COOLDOWN_H,
            governor_busy_backoff_minutes: 5.0,
            watermark_mode: "gb".to_owned(),
            watermark_yellow_gb: DEFAULT_WATERMARK_YELLOW_GB,
            watermark_red_gb: DEFAULT_WATERMARK_RED_GB,
            watermark_yellow_pct: DEFAULT_WATERMARK_YELLOW_PCT,
            watermark_red_pct: DEFAULT_WATERMARK_RED_PCT,
            sccache_cap_green_gb: DEFAULT_SCCACHE_CAP_GREEN_GB,
            sccache_cap_yellow_gb: DEFAULT_SCCACHE_CAP_YELLOW_GB,
            sccache_cap_red_gb: DEFAULT_SCCACHE_CAP_RED_GB,
            sccache_min_file_age_hours: DEFAULT_SCCACHE_MIN_AGE_H,
            gradle_keep_versions: 2,
            openviking_min_files: 64,
            boot_quiet_minutes: None,
            cargo_cap_green_mb: DEFAULT_CARGO_CAP_GREEN_MB,
            cargo_cap_yellow_mb: DEFAULT_CARGO_CAP_YELLOW_MB,
            cargo_cap_red_mb: DEFAULT_CARGO_CAP_RED_MB,
            cargo_sweep_days_green: DEFAULT_CARGO_SWEEP_DAYS_GREEN,
            cargo_sweep_days_pressure: DEFAULT_CARGO_SWEEP_DAYS_PRESSURE,
            cargo_bucket_min_report_mb: DEFAULT_CARGO_BUCKET_MIN_REPORT_MB,
            cargo_incremental_window_hours: DEFAULT_CARGO_INCREMENTAL_WINDOW_H,
            cargo_incremental_keep_sessions: DEFAULT_CARGO_INCREMENTAL_KEEP_SESSIONS,
            dormant_min_age_days: DEFAULT_DORMANT_MIN_AGE_DAYS,
            dormant_tool_min_mb: DEFAULT_DORMANT_TOOL_MIN_MB,
            dormant_artifact_min_mb: DEFAULT_DORMANT_ARTIFACT_MIN_MB,
            dormant_skip_extra: Vec::new(),
            sqlite_vacuum_min_freelist_pct: DEFAULT_SQLITE_VACUUM_MIN_FREELIST_PCT,
            sqlite_vacuum_min_wal_mb: DEFAULT_SQLITE_VACUUM_MIN_WAL_MB,
            lzx_blocked_substrings_extra: Vec::new(),
            watched_data_drives: Vec::new(),
            data_drive_yellow_gb: 50.0,
            data_drive_red_gb: 25.0,
            wof_algorithm: "adaptive".to_owned(),
            wof_entropy_skip_threshold: 7.6,
            compact_vhdx_native: true,
            auto_clean_dormant_artifacts: false,
            auto_dedup_refs_clone: false,
            auto_dedup_ntfs_hardlink: false,
            immutable_dedup_roots: Vec::new(),
            auto_sparse_punch_cold: false,
            sparse_punch_min_mb: 64,
            wof_cold_compress_roots: Vec::new(),
            wof_cold_min_age_days: 3.0,
            wof_min_savings_pct: 10.0,
            gc_protected_roots: Vec::new(),
        }
    }
}

impl AutoGcCfg {
    /// Canonical watermark calculation mode: `"pct"` (volume %) or `"gb"` (absolute GB, default).
    #[must_use]
    pub fn normalized_watermark_mode(&self) -> &'static str {
        if self.watermark_mode.trim().eq_ignore_ascii_case("pct") {
            "pct"
        } else {
            "gb"
        }
    }

    #[must_use]
    pub fn resolved_watermark_yellow_gb(&self) -> f64 {
        or_pos_f64(self.watermark_yellow_gb, DEFAULT_WATERMARK_YELLOW_GB)
    }

    #[must_use]
    pub fn resolved_watermark_red_gb(&self) -> f64 {
        or_pos_f64(self.watermark_red_gb, DEFAULT_WATERMARK_RED_GB)
    }

    #[must_use]
    pub fn resolved_watermark_yellow_pct(&self) -> f64 {
        or_pos_f64(self.watermark_yellow_pct, DEFAULT_WATERMARK_YELLOW_PCT).min(100.0)
    }

    #[must_use]
    pub fn resolved_watermark_red_pct(&self) -> f64 {
        or_pos_f64(self.watermark_red_pct, DEFAULT_WATERMARK_RED_PCT).min(100.0)
    }

    /// Resolve per-item Tier-1 cap in GB; returns `None` when explicitly unbounded (`tier1_max_item_unbounded`).
    #[must_use]
    pub fn resolved_tier1_max_item_gb(&self) -> Option<f64> {
        if self.tier1_max_item_unbounded {
            None
        } else {
            Some(or_pos_f64(
                self.tier1_max_item_gb,
                DEFAULT_TIER1_MAX_ITEM_GB,
            ))
        }
    }

    #[must_use]
    pub fn resolved_gov_dev_yellow_cooldown_hours(&self) -> f64 {
        or_pos_f64(
            self.governor_dev_yellow_cooldown_hours,
            DEFAULT_GOV_DEV_YELLOW_COOLDOWN_H,
        )
    }

    #[must_use]
    pub fn resolved_gov_system_low_cooldown_hours(&self) -> f64 {
        or_pos_f64(
            self.governor_system_low_cooldown_hours,
            DEFAULT_GOV_SYSTEM_LOW_COOLDOWN_H,
        )
    }

    #[must_use]
    pub fn resolved_sccache_cap_gb(&self, watermark: &str) -> f64 {
        match watermark {
            "RED" => or_pos_f64(self.sccache_cap_red_gb, DEFAULT_SCCACHE_CAP_RED_GB),
            "YELLOW" => or_pos_f64(self.sccache_cap_yellow_gb, DEFAULT_SCCACHE_CAP_YELLOW_GB),
            _ => or_pos_f64(self.sccache_cap_green_gb, DEFAULT_SCCACHE_CAP_GREEN_GB),
        }
    }

    #[must_use]
    pub fn resolved_sccache_min_age_hours(&self) -> f64 {
        or_pos_f64(self.sccache_min_file_age_hours, DEFAULT_SCCACHE_MIN_AGE_H)
    }

    #[must_use]
    pub fn resolved_cargo_cap_mb(&self, watermark: &str) -> u64 {
        match watermark {
            "RED" => or_pos_u64(self.cargo_cap_red_mb, DEFAULT_CARGO_CAP_RED_MB),
            "YELLOW" => or_pos_u64(self.cargo_cap_yellow_mb, DEFAULT_CARGO_CAP_YELLOW_MB),
            _ => or_pos_u64(self.cargo_cap_green_mb, DEFAULT_CARGO_CAP_GREEN_MB),
        }
    }

    #[must_use]
    pub fn resolved_cargo_sweep_days(&self, watermark: &str, force_sweep: bool) -> u64 {
        if watermark == "GREEN" && !force_sweep {
            or_pos_u64(self.cargo_sweep_days_green, DEFAULT_CARGO_SWEEP_DAYS_GREEN)
        } else {
            or_pos_u64(
                self.cargo_sweep_days_pressure,
                DEFAULT_CARGO_SWEEP_DAYS_PRESSURE,
            )
        }
    }

    #[must_use]
    pub fn resolved_cargo_bucket_min_report_mb(&self) -> u64 {
        or_pos_u64(
            self.cargo_bucket_min_report_mb,
            DEFAULT_CARGO_BUCKET_MIN_REPORT_MB,
        )
    }

    #[must_use]
    pub fn resolved_cargo_incremental_window_hours(&self) -> f64 {
        or_pos_f64(
            self.cargo_incremental_window_hours,
            DEFAULT_CARGO_INCREMENTAL_WINDOW_H,
        )
    }

    #[must_use]
    pub fn resolved_cargo_incremental_keep_sessions(&self) -> usize {
        or_pos_usize(
            self.cargo_incremental_keep_sessions,
            DEFAULT_CARGO_INCREMENTAL_KEEP_SESSIONS,
        )
    }

    #[must_use]
    pub fn resolved_dormant_min_age_days(&self) -> f64 {
        or_pos_f64(self.dormant_min_age_days, DEFAULT_DORMANT_MIN_AGE_DAYS)
    }

    #[must_use]
    pub fn resolved_dormant_tool_min_mb(&self) -> u64 {
        or_pos_u64(self.dormant_tool_min_mb, DEFAULT_DORMANT_TOOL_MIN_MB)
    }

    #[must_use]
    pub fn resolved_dormant_artifact_min_mb(&self) -> u64 {
        or_pos_u64(
            self.dormant_artifact_min_mb,
            DEFAULT_DORMANT_ARTIFACT_MIN_MB,
        )
    }

    #[must_use]
    pub fn resolved_sqlite_vacuum_min_freelist_pct(&self) -> f64 {
        or_pos_f64(
            self.sqlite_vacuum_min_freelist_pct,
            DEFAULT_SQLITE_VACUUM_MIN_FREELIST_PCT,
        )
    }

    /// Canonical uppercase `X:` drive roots for non-system data drives monitored alongside `C:`/`R:`.
    #[must_use]
    pub fn resolved_watched_data_drives(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for raw in &self.watched_data_drives {
            let trimmed = raw.trim().trim_end_matches(['\\', '/']);
            if trimmed.len() >= 2
                && trimmed.as_bytes()[0].is_ascii_alphabetic()
                && trimmed.as_bytes()[1] == b':'
            {
                let norm = format!("{}:", (trimmed.as_bytes()[0] as char).to_ascii_uppercase());
                if !out.iter().any(|existing| existing == &norm) {
                    out.push(norm);
                }
            }
        }
        out
    }

    #[must_use]
    pub fn resolved_data_drive_yellow_gb(&self) -> f64 {
        or_pos_f64(self.data_drive_yellow_gb, 50.0)
    }

    #[must_use]
    pub fn resolved_data_drive_red_gb(&self) -> f64 {
        or_pos_f64(self.data_drive_red_gb, 25.0).min(self.resolved_data_drive_yellow_gb())
    }

    #[must_use]
    pub fn resolved_wof_algorithm(&self) -> &'static str {
        match self.wof_algorithm.trim().to_ascii_lowercase().as_str() {
            "xpress4k" => "xpress4k",
            "xpress8k" => "xpress8k",
            "xpress16k" => "xpress16k",
            "lzx" => "lzx",
            _ => "adaptive",
        }
    }

    #[must_use]
    pub fn resolved_wof_entropy_threshold(&self) -> f64 {
        or_pos_f64(self.wof_entropy_skip_threshold, 7.6).clamp(5.0, 7.99)
    }

    #[must_use]
    pub fn resolved_sparse_punch_min_bytes(&self) -> u64 {
        or_pos_u64(self.sparse_punch_min_mb, 64).saturating_mul(1_048_576)
    }

    #[must_use]
    pub fn resolved_wof_cold_min_age_days(&self) -> f64 {
        or_pos_f64(self.wof_cold_min_age_days, 3.0)
    }

    #[must_use]
    pub fn resolved_wof_min_savings_pct(&self) -> f64 {
        if self.wof_min_savings_pct.is_finite() && self.wof_min_savings_pct >= 0.0 {
            self.wof_min_savings_pct.min(90.0)
        } else {
            10.0
        }
    }

    /// Standard read-only observation preset (zero background deletions, dedup, or compression).
    #[must_use]
    pub fn preset_read_only(existing: &Self) -> Self {
        let mut next = existing.clone();
        next.auto_safe_tier1 = false;
        next.governor_auto_trigger = false;
        next.auto_clean_dormant_artifacts = false;
        next.auto_dedup_refs_clone = false;
        next.auto_dedup_ntfs_hardlink = false;
        next.auto_sparse_punch_cold = false;
        next
    }

    /// Recommended silent Windows hygiene preset: prunes dead toolchains/incremental builds, compresses cold logs/sessions, and clones ReFS CoW duplicates cleanly when idle.
    #[must_use]
    pub fn preset_silent_hygiene(existing: &Self) -> Self {
        let mut next = existing.clone();
        next.auto_safe_tier1 = true;
        next.governor_auto_trigger = true;
        next.auto_clean_dormant_artifacts = false;
        next.auto_dedup_refs_clone = true;
        next.auto_dedup_ntfs_hardlink = !next.immutable_dedup_roots.is_empty();
        next.auto_sparse_punch_cold = true;
        next.compact_vhdx_native = true;
        next.wof_algorithm = "adaptive".to_owned();
        next
    }

    /// High-pressure developer preset: lowers pressure cooldowns and enables dormant artifact pruning + sparse zero punching.
    #[must_use]
    pub fn preset_dev_aggressive(existing: &Self) -> Self {
        let mut next = Self::preset_silent_hygiene(existing);
        next.auto_clean_dormant_artifacts = true;
        next.governor_dev_yellow_cooldown_hours = 1.0;
        next.governor_system_low_cooldown_hours = 1.0;
        next.wof_cold_min_age_days = 1.0;
        next
    }

    /// Detect which canonical disk preset best matches the current `AutoGcCfg` flags.
    #[must_use]
    pub fn detected_preset(&self) -> &'static str {
        if !self.auto_safe_tier1 && !self.governor_auto_trigger {
            "read_only"
        } else if self.auto_clean_dormant_artifacts {
            "dev_aggressive"
        } else {
            "silent_hygiene"
        }
    }

    /// Validate watermark mode, percentage bounds, monotonic caps, and finite non-negatives.
    pub fn validate(&self) -> Result<()> {
        for (name, v) in [
            ("autogc.watermark_yellow_gb", self.watermark_yellow_gb),
            ("autogc.watermark_red_gb", self.watermark_red_gb),
            ("autogc.watermark_yellow_pct", self.watermark_yellow_pct),
            ("autogc.watermark_red_pct", self.watermark_red_pct),
            ("autogc.sccache_cap_green_gb", self.sccache_cap_green_gb),
            ("autogc.sccache_cap_yellow_gb", self.sccache_cap_yellow_gb),
            ("autogc.sccache_cap_red_gb", self.sccache_cap_red_gb),
            (
                "autogc.sccache_min_file_age_hours",
                self.sccache_min_file_age_hours,
            ),
            ("autogc.tier1_max_item_gb", self.tier1_max_item_gb),
            (
                "autogc.cargo_incremental_window_hours",
                self.cargo_incremental_window_hours,
            ),
            ("autogc.dormant_min_age_days", self.dormant_min_age_days),
            (
                "autogc.sqlite_vacuum_min_freelist_pct",
                self.sqlite_vacuum_min_freelist_pct,
            ),
            ("autogc.data_drive_yellow_gb", self.data_drive_yellow_gb),
            ("autogc.data_drive_red_gb", self.data_drive_red_gb),
            ("autogc.wof_cold_min_age_days", self.wof_cold_min_age_days),
            ("autogc.wof_min_savings_pct", self.wof_min_savings_pct),
        ] {
            validate_non_neg(name, v)?;
        }
        if self.wof_min_savings_pct > 90.0 {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.wof_min_savings_pct cannot exceed 90.0 (got {})",
                self.wof_min_savings_pct
            )));
        }
        if self.data_drive_yellow_gb > 0.0
            && self.data_drive_red_gb > 0.0
            && self.data_drive_red_gb > self.data_drive_yellow_gb
        {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.data_drive_red_gb ({}) cannot exceed autogc.data_drive_yellow_gb ({})",
                self.data_drive_red_gb, self.data_drive_yellow_gb
            )));
        }
        let wm_mode = self.watermark_mode.trim();
        if !wm_mode.is_empty()
            && !wm_mode.eq_ignore_ascii_case("gb")
            && !wm_mode.eq_ignore_ascii_case("pct")
        {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.watermark_mode must be `gb` or `pct` (got `{wm_mode}`)"
            )));
        }
        if self.watermark_yellow_pct > 100.0 || self.watermark_red_pct > 100.0 {
            return Err(MaintError::InvalidConfig(format!(
                "autogc watermark pct cannot exceed 100.0 (yellow={}, red={})",
                self.watermark_yellow_pct, self.watermark_red_pct
            )));
        }
        if self.watermark_yellow_pct > 0.0 && self.watermark_red_pct > self.watermark_yellow_pct {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.watermark_red_pct ({}) cannot exceed autogc.watermark_yellow_pct ({})",
                self.watermark_red_pct, self.watermark_yellow_pct
            )));
        }
        if self.watermark_yellow_gb > 0.0 && self.watermark_red_gb > self.watermark_yellow_gb {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.watermark_red_gb ({}) cannot exceed autogc.watermark_yellow_gb ({})",
                self.watermark_red_gb, self.watermark_yellow_gb
            )));
        }
        if (self.sccache_cap_yellow_gb > 0.0
            && self.sccache_cap_red_gb > self.sccache_cap_yellow_gb)
            || (self.sccache_cap_green_gb > 0.0
                && self.sccache_cap_yellow_gb > self.sccache_cap_green_gb)
            || (self.sccache_cap_green_gb > 0.0
                && self.sccache_cap_red_gb > self.sccache_cap_green_gb)
        {
            return Err(MaintError::InvalidConfig(format!(
                "autogc sccache caps must satisfy red <= yellow <= green (red={}, yellow={}, green={})",
                self.sccache_cap_red_gb, self.sccache_cap_yellow_gb, self.sccache_cap_green_gb
            )));
        }
        if (self.cargo_cap_yellow_mb > 0 && self.cargo_cap_red_mb > self.cargo_cap_yellow_mb)
            || (self.cargo_cap_green_mb > 0 && self.cargo_cap_yellow_mb > self.cargo_cap_green_mb)
            || (self.cargo_cap_green_mb > 0 && self.cargo_cap_red_mb > self.cargo_cap_green_mb)
        {
            return Err(MaintError::InvalidConfig(format!(
                "autogc cargo bucket caps must satisfy red <= yellow <= green (red={}, yellow={}, green={})",
                self.cargo_cap_red_mb, self.cargo_cap_yellow_mb, self.cargo_cap_green_mb
            )));
        }
        Ok(())
    }

    #[must_use]
    pub fn resolved_sqlite_vacuum_min_wal_bytes(&self) -> u64 {
        or_pos_u64(
            self.sqlite_vacuum_min_wal_mb,
            DEFAULT_SQLITE_VACUUM_MIN_WAL_MB,
        ) * 1_048_576
    }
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

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct DohDefaultsCfg {
    pub server: String,
    pub secondary: String,
    pub template: String,
    pub ipv6_server: String,
    pub ipv6_secondary: String,
    pub ipv6_template: String,
}

impl DohDefaultsCfg {
    /// Optional preset carrying AliDNS/DNSPod IPv4 bootstrap defaults for ProxyPair users.
    #[must_use]
    pub fn preset_proxypair() -> Self {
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct HttpClientPolicyCfg {
    pub user_agent: String,
    pub proxy_bypass: String,
    pub no_proxy: String,
    pub session_pool_max: usize,
    pub max_response_bytes: usize,
}

impl Default for HttpClientPolicyCfg {
    fn default() -> Self {
        Self {
            user_agent: crate::config::catalog::DEFAULT_HTTP_USER_AGENT.to_owned(),
            proxy_bypass: "<local>".to_owned(),
            no_proxy: "localhost,127.0.0.1".to_owned(),
            session_pool_max: 8,
            max_response_bytes: 2 * 1024 * 1024,
        }
    }
}

impl HttpClientPolicyCfg {
    #[must_use]
    pub fn resolved_user_agent(&self) -> &str {
        non_empty_trimmed(
            &self.user_agent,
            crate::config::catalog::DEFAULT_HTTP_USER_AGENT,
        )
    }

    #[must_use]
    pub fn resolved_proxy_bypass(&self) -> &str {
        non_empty_trimmed(&self.proxy_bypass, "<local>")
    }

    #[must_use]
    pub fn resolved_no_proxy(&self) -> &str {
        non_empty_trimmed(&self.no_proxy, "localhost,127.0.0.1")
    }

    #[must_use]
    pub fn resolved_session_pool_max(&self) -> usize {
        or_pos_usize(self.session_pool_max, 8)
    }

    #[must_use]
    pub fn resolved_max_response_bytes(&self) -> usize {
        or_pos_usize(self.max_response_bytes, 2 * 1024 * 1024)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct NetworkLogRotationCfg {
    /// Directory scope: `"root"` or `"archive"`.
    pub scope: String,
    pub file_name: String,
    pub max_bytes: u64,
    pub keep_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DohGuardPolicyCfg {
    pub browser_registry_keys: Vec<String>,
    pub browser_doh_templates: Vec<String>,
    pub browser_preferred_languages: String,
    pub disable_quic: bool,
    pub disable_non_proxied_udp: bool,
    pub stale_servers_to_purge: Vec<String>,
    pub probe_domains: Vec<String>,
    pub probe_timeout_sec: u64,
    pub retry_delay_sec: u64,
    pub failopen_cooldown_minutes: i64,
    pub restart_flag_file: String,
}

impl Default for DohGuardPolicyCfg {
    fn default() -> Self {
        Self {
            browser_registry_keys: Vec::new(),
            browser_doh_templates: Vec::new(),
            browser_preferred_languages: String::new(),
            disable_quic: false,
            disable_non_proxied_udp: false,
            stale_servers_to_purge: Vec::new(),
            probe_domains: vec!["example.com".to_owned()],
            probe_timeout_sec: 12,
            retry_delay_sec: 5,
            failopen_cooldown_minutes: 30,
            restart_flag_file: String::new(),
        }
    }
}

impl DohGuardPolicyCfg {
    #[must_use]
    pub fn preset_proxypair() -> Self {
        Self {
            browser_registry_keys: vec![
                r"SOFTWARE\Policies\Google\Chrome".to_owned(),
                r"SOFTWARE\Policies\Microsoft\Edge".to_owned(),
            ],
            browser_doh_templates: vec![
                "https://223.5.5.5/dns-query{?dns}".to_owned(),
                "https://1.12.12.12/dns-query{?dns}".to_owned(),
                "https://dns.alidns.com/dns-query{?dns}".to_owned(),
                "https://doh.pub/dns-query{?dns}".to_owned(),
            ],
            browser_preferred_languages: "en-US,en".to_owned(),
            disable_quic: true,
            disable_non_proxied_udp: true,
            stale_servers_to_purge: vec![
                "120.53.53.53".to_owned(),
                "223.5.5.5".to_owned(),
                "223.6.6.6".to_owned(),
                "1.12.12.12".to_owned(),
                "2400:3200::1".to_owned(),
            ],
            probe_domains: vec!["example.com".to_owned(), "www.baidu.com".to_owned()],
            probe_timeout_sec: 12,
            retry_delay_sec: 5,
            failopen_cooldown_minutes: 30,
            restart_flag_file: "restart-mihomo.flag".to_owned(),
        }
    }

    #[must_use]
    pub fn resolved_probe_domains(&self) -> Vec<&str> {
        let clean: Vec<&str> = self
            .probe_domains
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if clean.is_empty() {
            vec!["example.com"]
        } else {
            clean
        }
    }

    #[must_use]
    pub fn resolved_probe_timeout_sec(&self) -> u64 {
        or_pos_u64(self.probe_timeout_sec, 12)
    }

    #[must_use]
    pub fn resolved_retry_delay_sec(&self) -> u64 {
        or_pos_u64(self.retry_delay_sec, 5)
    }

    #[must_use]
    pub fn resolved_failopen_cooldown_minutes(&self) -> i64 {
        if self.failopen_cooldown_minutes > 0 {
            self.failopen_cooldown_minutes
        } else {
            30
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SupervisorPolicyCfg {
    pub bridge_exe_candidates: Vec<String>,
    pub bridge_profile_candidates: Vec<String>,
    pub bridge_hash_rel_path: String,
    pub packet_driver_service: String,
    pub packet_driver_sys_file: String,
    pub portproxy_fw_rule_prefix: String,
    pub portproxy_remote_cidrs: String,
    pub cleanup_firewall_rules: Vec<String>,
    pub tcpip6_disabled_components: Option<u32>,
    pub tcp_fin_wait2_delay: Option<u32>,
    pub tcp_timed_wait_delay: Option<u32>,
    pub tcp_max_user_port: Option<u32>,
    pub wsl_proxy_disable_flag: String,
    pub log_rotations: Vec<NetworkLogRotationCfg>,
}

impl Default for SupervisorPolicyCfg {
    fn default() -> Self {
        Self {
            bridge_exe_candidates: Vec::new(),
            bridge_profile_candidates: Vec::new(),
            bridge_hash_rel_path: String::new(),
            packet_driver_service: String::new(),
            packet_driver_sys_file: String::new(),
            portproxy_fw_rule_prefix: "Maint WSL proxy".to_owned(),
            portproxy_remote_cidrs: "172.16.0.0/12,192.168.0.0/16,127.0.0.1".to_owned(),
            cleanup_firewall_rules: Vec::new(),
            tcpip6_disabled_components: None,
            tcp_fin_wait2_delay: None,
            tcp_timed_wait_delay: None,
            tcp_max_user_port: None,
            wsl_proxy_disable_flag: "wsl-proxy-disabled.flag".to_owned(),
            log_rotations: Vec::new(),
        }
    }
}

impl SupervisorPolicyCfg {
    #[must_use]
    pub fn preset_proxypair() -> Self {
        Self {
            bridge_exe_candidates: vec![
                r"%ProgramFiles%\ProxyBridge\ProxyBridge_CLI.exe".to_owned(),
                r"%PROXY_SETUP%\ProxyBridge_CLI.exe".to_owned(),
                r"%PROXY_ROOT%\ProxyBridge_CLI.exe".to_owned(),
            ],
            bridge_profile_candidates: vec![
                r"%LOCALAPPDATA%\ProxyBridge\antigravity.pbprofile".to_owned(),
                r"%PROXY_SETUP%\antigravity.pbprofile".to_owned(),
            ],
            bridge_hash_rel_path: r"archive\proxybridge-cli.sha256".to_owned(),
            packet_driver_service: "WinDivert".to_owned(),
            packet_driver_sys_file: "WinDivert64.sys".to_owned(),
            portproxy_fw_rule_prefix: "CCSwitch WSL proxy".to_owned(),
            portproxy_remote_cidrs: "172.16.0.0/12,192.168.0.0/16,127.0.0.1".to_owned(),
            cleanup_firewall_rules: vec![
                "AntigravityProxyPair-Block-Direct-IPv6-Outbound".to_owned(),
                "AntigravityProxyPair-Allow-Mihomo-IPv6-Outbound".to_owned(),
            ],
            tcpip6_disabled_components: Some(40),
            tcp_fin_wait2_delay: Some(30),
            tcp_timed_wait_delay: Some(30),
            tcp_max_user_port: Some(65534),
            wsl_proxy_disable_flag: "wsl-proxy-disabled.flag".to_owned(),
            log_rotations: vec![
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "service.log".to_owned(),
                    max_bytes: 2 * 1024 * 1024,
                    keep_files: 6,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "cascade.log".to_owned(),
                    max_bytes: 512 * 1024,
                    keep_files: 5,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "stack.log".to_owned(),
                    max_bytes: 512 * 1024,
                    keep_files: 5,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "timezone-cascade.log".to_owned(),
                    max_bytes: 512 * 1024,
                    keep_files: 5,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "bridge.log".to_owned(),
                    max_bytes: 8 * 1024 * 1024,
                    keep_files: 10,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "bridge-error.log".to_owned(),
                    max_bytes: 1024 * 1024,
                    keep_files: 4,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "runner.log".to_owned(),
                    max_bytes: 1024 * 1024,
                    keep_files: 3,
                },
                NetworkLogRotationCfg {
                    scope: "root".to_owned(),
                    file_name: "fatal.log".to_owned(),
                    max_bytes: 1024 * 1024,
                    keep_files: 3,
                },
                NetworkLogRotationCfg {
                    scope: "archive".to_owned(),
                    file_name: "dns-guard.log".to_owned(),
                    max_bytes: 512 * 1024,
                    keep_files: 5,
                },
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LocaleTriplet {
    pub locale_name: String,
    pub s_language: String,
    pub locale_hex: String,
}

impl Default for LocaleTriplet {
    fn default() -> Self {
        Self {
            locale_name: "en-US".to_owned(),
            s_language: "ENU".to_owned(),
            locale_hex: "00000409".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkProfileCfg {
    pub enabled: bool,
    pub preset: String,
    pub managed_by_user: Option<bool>,
    pub doh_guard_standalone: bool,
    pub auto_detect_proxy: bool,
    pub proxy_env_cascade: bool,
    pub timezone_cascade: bool,
    pub toolchain_tz_override: bool,
    pub dynamic_locale_from_exit: bool,
    pub tz_switch_stabilize_sec: u64,
    pub tz_switch_min_confirm_hits: u32,
    pub tz_confirm_interval_sec: u64,
    pub tz_flap_max_switches: u32,
    pub tz_flap_window_sec: u64,
    pub tz_flap_cooldown_sec: u64,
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
    pub sys_tz_sync_event: String,
    pub supervisor_task_name: String,
    pub wsl_proxy_script: String,
    pub fallback_iana_tz: Option<String>,
    pub geoip_endpoints: Vec<String>,
    pub geoip_timeout_ms: i32,
    pub probe_timeout_ms: u64,
    pub user_log_rotate_bytes: u64,
    pub user_log_keep_files: usize,
    pub locale_up: LocaleTriplet,
    pub locale_down: LocaleTriplet,
    pub doh_defaults: DohDefaultsCfg,
    pub http_client: HttpClientPolicyCfg,
    pub doh_policy: DohGuardPolicyCfg,
    pub supervisor_policy: SupervisorPolicyCfg,
}

impl Default for NetworkProfileCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            preset: "neutral".to_owned(),
            managed_by_user: None,
            doh_guard_standalone: false,
            auto_detect_proxy: false,
            proxy_env_cascade: false,
            timezone_cascade: false,
            toolchain_tz_override: false,
            dynamic_locale_from_exit: false,
            tz_switch_stabilize_sec: 12,
            tz_switch_min_confirm_hits: 2,
            tz_confirm_interval_sec: 8,
            tz_flap_max_switches: 3,
            tz_flap_window_sec: 180,
            tz_flap_cooldown_sec: 120,
            proxy_root: String::new(),
            upstream_role: String::new(),
            bridge_role: String::new(),
            upstream_process_names: Vec::new(),
            bridge_process_names: Vec::new(),
            supervisor_mutex: r"Global\MaintNetworkSupervisor".to_owned(),
            user_daemon_mutex: r"Local\MaintUserDaemon".to_owned(),
            tz_mutex: r"Local\MaintTimezoneCascadeWatcher".to_owned(),
            user_wake_event: r"Local\MaintUserDaemonWake".to_owned(),
            user_stop_event: r"Local\MaintUserDaemonStop".to_owned(),
            sys_wake_event: r"Global\MaintSysDohWake".to_owned(),
            sys_stop_event: r"Global\MaintSysStop".to_owned(),
            sys_tz_sync_event: crate::config::catalog::DEFAULT_SYS_TZ_SYNC_EVENT.to_owned(),
            supervisor_task_name: String::new(),
            wsl_proxy_script: String::new(),
            fallback_iana_tz: None,
            geoip_endpoints: Vec::new(),
            geoip_timeout_ms: 3500,
            probe_timeout_ms: 900,
            user_log_rotate_bytes: 512 * 1024,
            user_log_keep_files: 5,
            locale_up: LocaleTriplet::default(),
            locale_down: LocaleTriplet::default(),
            doh_defaults: DohDefaultsCfg::default(),
            http_client: HttpClientPolicyCfg::default(),
            doh_policy: DohGuardPolicyCfg::default(),
            supervisor_policy: SupervisorPolicyCfg::default(),
        }
    }
}

impl NetworkProfileCfg {
    /// Vendor-agnostic adaptive proxy & exit-timezone/toolchain preset (zero Clash/ProxyBridge assumptions).
    #[must_use]
    pub fn preset_auto_proxy() -> Self {
        Self {
            enabled: true,
            preset: "auto_proxy".to_owned(),
            managed_by_user: Some(true),
            auto_detect_proxy: true,
            proxy_env_cascade: false,
            timezone_cascade: true,
            toolchain_tz_override: true,
            dynamic_locale_from_exit: true,
            proxy_root: r"%LOCALAPPDATA%\Maint\network".to_owned(),
            wsl_proxy_script: DEFAULT_WSL_PROXY_SCRIPT.to_owned(),
            geoip_endpoints: crate::config::catalog::DEFAULT_GEOIP_ENDPOINTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            ..Self::default()
        }
    }

    /// Neutral local port & stack governance preset (no third-party proxy vendor defaults).
    #[must_use]
    pub fn preset_local_ports() -> Self {
        Self {
            enabled: true,
            preset: "local_ports".to_owned(),
            managed_by_user: Some(true),
            doh_guard_standalone: false,
            auto_detect_proxy: true,
            proxy_root: r"%LOCALAPPDATA%\Maint\network".to_owned(),
            ..Self::default()
        }
    }

    /// Explicit opt-in ProxyPair + Clash Verge/Mihomo + DoH preset preserving full legacy stack orchestration.
    #[must_use]
    pub fn preset_proxypair() -> Self {
        Self {
            enabled: true,
            preset: "proxypair_doh".to_owned(),
            managed_by_user: Some(true),
            doh_guard_standalone: false,
            auto_detect_proxy: true,
            proxy_env_cascade: true,
            timezone_cascade: true,
            toolchain_tz_override: true,
            dynamic_locale_from_exit: false,
            proxy_root: DEFAULT_PROXYPAIR_DIR.to_owned(),
            upstream_role: "upstream".to_owned(),
            bridge_role: "bridge".to_owned(),
            upstream_process_names: vec!["verge-mihomo".to_owned(), "clash-verge".to_owned()],
            bridge_process_names: vec!["proxybridge_cli".to_owned()],
            supervisor_mutex: r"Global\AntigravityProxyPairSupervisor".to_owned(),
            user_daemon_mutex: r"Local\MaintUserDaemon".to_owned(),
            tz_mutex: r"Local\AntigravityTimezoneCascadeWatcher".to_owned(),
            user_wake_event: r"Local\MaintUserDaemonWake".to_owned(),
            user_stop_event: r"Local\MaintUserDaemonStop".to_owned(),
            sys_wake_event: r"Global\MaintSysDohWake".to_owned(),
            sys_stop_event: r"Global\MaintSysStop".to_owned(),
            supervisor_task_name: r"\ProxyBridge-Supervisor".to_owned(),
            wsl_proxy_script: DEFAULT_WSL_PROXY_SCRIPT.to_owned(),
            fallback_iana_tz: None,
            geoip_endpoints: vec![
                "http://ip-api.com/json/?fields=status,country,countryCode,city,timezone,query"
                    .to_owned(),
                "https://ipinfo.io/json".to_owned(),
            ],
            geoip_timeout_ms: 3500,
            probe_timeout_ms: 900,
            user_log_rotate_bytes: 512 * 1024,
            user_log_keep_files: 5,
            locale_up: LocaleTriplet::default(),
            locale_down: LocaleTriplet {
                locale_name: "zh-CN".to_owned(),
                s_language: "CHS".to_owned(),
                locale_hex: "00000804".to_owned(),
            },
            doh_defaults: DohDefaultsCfg::preset_proxypair(),
            http_client: HttpClientPolicyCfg {
                no_proxy: DEFAULT_CASCADE_NO_PROXY.to_owned(),
                ..HttpClientPolicyCfg::default()
            },
            doh_policy: DohGuardPolicyCfg::preset_proxypair(),
            supervisor_policy: SupervisorPolicyCfg::preset_proxypair(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn resolved_supervisor_mutex(&self) -> &str {
        non_empty_trimmed(&self.supervisor_mutex, r"Global\MaintNetworkSupervisor")
    }

    #[must_use]
    pub fn resolved_user_daemon_mutex(&self) -> &str {
        non_empty_trimmed(&self.user_daemon_mutex, r"Local\MaintUserDaemon")
    }

    #[must_use]
    pub fn resolved_tz_mutex(&self) -> &str {
        non_empty_trimmed(&self.tz_mutex, r"Local\MaintTimezoneCascadeWatcher")
    }

    #[must_use]
    pub fn resolved_user_wake_event(&self) -> &str {
        non_empty_trimmed(&self.user_wake_event, r"Local\MaintUserDaemonWake")
    }

    #[must_use]
    pub fn resolved_user_stop_event(&self) -> &str {
        non_empty_trimmed(&self.user_stop_event, r"Local\MaintUserDaemonStop")
    }

    #[must_use]
    pub fn resolved_sys_wake_event(&self) -> &str {
        non_empty_trimmed(&self.sys_wake_event, r"Global\MaintSysDohWake")
    }

    #[must_use]
    pub fn resolved_sys_stop_event(&self) -> &str {
        non_empty_trimmed(&self.sys_stop_event, r"Global\MaintSysStop")
    }

    #[must_use]
    pub fn resolved_sys_tz_sync_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_tz_sync_event,
            crate::config::catalog::DEFAULT_SYS_TZ_SYNC_EVENT,
        )
    }

    #[must_use]
    pub fn resolved_geoip_endpoints(&self) -> Vec<&str> {
        let configured: Vec<&str> = self
            .geoip_endpoints
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if configured.is_empty() {
            crate::config::catalog::DEFAULT_GEOIP_ENDPOINTS.to_vec()
        } else {
            configured
        }
    }

    #[must_use]
    pub fn resolved_tz_switch_stabilize_sec(&self) -> u64 {
        if self.tz_switch_stabilize_sec > 0 {
            self.tz_switch_stabilize_sec
        } else {
            12
        }
    }

    #[must_use]
    pub fn resolved_tz_switch_min_confirm_hits(&self) -> u32 {
        if self.tz_switch_min_confirm_hits > 0 {
            self.tz_switch_min_confirm_hits
        } else {
            2
        }
    }

    #[must_use]
    pub fn resolved_tz_confirm_interval_sec(&self) -> u64 {
        if self.tz_confirm_interval_sec > 0 {
            self.tz_confirm_interval_sec
        } else {
            8
        }
    }

    #[must_use]
    pub fn resolved_tz_flap_max_switches(&self) -> u32 {
        if self.tz_flap_max_switches > 0 {
            self.tz_flap_max_switches
        } else {
            3
        }
    }

    #[must_use]
    pub fn resolved_tz_flap_window_sec(&self) -> u64 {
        if self.tz_flap_window_sec > 0 {
            self.tz_flap_window_sec
        } else {
            180
        }
    }

    #[must_use]
    pub fn resolved_tz_flap_cooldown_sec(&self) -> u64 {
        if self.tz_flap_cooldown_sec > 0 {
            self.tz_flap_cooldown_sec
        } else {
            120
        }
    }

    #[must_use]
    pub fn resolved_supervisor_task_name(&self) -> &str {
        self.supervisor_task_name.trim()
    }

    #[must_use]
    pub fn resolved_wsl_proxy_script(&self) -> &str {
        self.wsl_proxy_script.trim()
    }

    #[must_use]
    pub fn resolved_geoip_timeout_ms(&self) -> i32 {
        if self.geoip_timeout_ms > 0 {
            self.geoip_timeout_ms
        } else {
            3500
        }
    }

    #[must_use]
    pub fn resolved_probe_timeout_ms(&self) -> u64 {
        or_pos_u64(self.probe_timeout_ms, 900)
    }

    #[must_use]
    pub fn resolved_user_log_rotate_bytes(&self) -> u64 {
        or_pos_u64(self.user_log_rotate_bytes, 512 * 1024)
    }

    #[must_use]
    pub fn resolved_user_log_keep_files(&self) -> usize {
        or_pos_usize(self.user_log_keep_files, 5)
    }
}

#[inline]
fn non_empty_trimmed<'a>(raw: &'a str, fallback: &'a str) -> &'a str {
    let t = raw.trim();
    if t.is_empty() {
        fallback
    } else {
        t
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
    pub port_down_grace_polls: u32,
    pub clash_exit_grace_ms: u32,
    pub upstream_down_thresh_proc: u32,
    pub upstream_down_thresh_no_proc: u32,
    pub power_resume_wall_jump_sec: i64,
    pub bridge_bind_probe_attempts: u32,
    pub bridge_bind_probe_ms: u64,
    pub engine_error_chunk_bytes: usize,
    pub doh_guard_wait_ms: u32,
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
            port_down_grace_polls: 3,
            clash_exit_grace_ms: 5000,
            upstream_down_thresh_proc: 6,
            upstream_down_thresh_no_proc: 2,
            power_resume_wall_jump_sec: 90,
            bridge_bind_probe_attempts: 40,
            bridge_bind_probe_ms: 500,
            engine_error_chunk_bytes: 4096,
            doh_guard_wait_ms: 600_000,
            user_daemon_task_name: r"\Maint-RuntimeGovernor".to_owned(),
        }
    }
}

impl DaemonScheduleCfg {
    #[must_use]
    pub fn resolved_backoff_schedule(&self) -> Vec<u64> {
        if self.backoff_sec.is_empty() {
            Self::default().backoff_sec
        } else {
            self.backoff_sec.clone()
        }
    }

    #[must_use]
    pub fn resolved_circuit_break_after(&self) -> u32 {
        or_pos_u32(self.circuit_break_after, 5)
    }

    #[must_use]
    pub fn resolved_stable_polls_after_start(&self) -> u32 {
        or_pos_u32(self.stable_polls_after_start, 4)
    }

    #[must_use]
    pub fn resolved_sys_heartbeat_sec(&self) -> u64 {
        or_pos_u64(self.sys_heartbeat_sec, 900)
    }

    #[must_use]
    pub fn resolved_poll_sleep_ms(&self) -> u32 {
        or_pos_u32(self.poll_sleep_ms, 3000)
    }

    #[must_use]
    pub fn resolved_stable_poll_sleep_ms(&self) -> u32 {
        or_pos_u32(self.stable_poll_sleep_ms, 9000)
    }

    #[must_use]
    pub fn resolved_state_snapshot_interval_sec(&self) -> u64 {
        or_pos_u64(self.state_snapshot_interval_sec, 300)
    }

    #[must_use]
    pub fn resolved_port_down_grace_polls(&self) -> u32 {
        or_pos_u32(self.port_down_grace_polls, 3)
    }

    #[must_use]
    pub fn resolved_clash_exit_grace_ms(&self) -> u32 {
        or_pos_u32(self.clash_exit_grace_ms, 5000)
    }

    #[must_use]
    pub fn resolved_upstream_down_thresh_proc(&self) -> u32 {
        or_pos_u32(self.upstream_down_thresh_proc, 6)
    }

    #[must_use]
    pub fn resolved_upstream_down_thresh_no_proc(&self) -> u32 {
        or_pos_u32(self.upstream_down_thresh_no_proc, 2)
    }

    #[must_use]
    pub fn resolved_power_resume_wall_jump_sec(&self) -> i64 {
        if self.power_resume_wall_jump_sec > 0 {
            self.power_resume_wall_jump_sec
        } else {
            90
        }
    }

    #[must_use]
    pub fn resolved_bridge_bind_probe_attempts(&self) -> u32 {
        or_pos_u32(self.bridge_bind_probe_attempts, 40)
    }

    #[must_use]
    pub fn resolved_bridge_bind_probe_ms(&self) -> u64 {
        or_pos_u64(self.bridge_bind_probe_ms, 500)
    }

    #[must_use]
    pub fn resolved_engine_error_chunk_bytes(&self) -> usize {
        or_pos_usize(self.engine_error_chunk_bytes, 4096)
    }

    #[must_use]
    pub fn resolved_doh_guard_wait_ms(&self) -> u32 {
        or_pos_u32(self.doh_guard_wait_ms, 600_000)
    }

    #[must_use]
    pub fn resolved_user_daemon_task_name(&self) -> &str {
        non_empty_trimmed(&self.user_daemon_task_name, r"\Maint-RuntimeGovernor")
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
            script_path: String::new(),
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
    pub label: String,
    pub store_paths: Vec<String>,
    pub bin_paths: Vec<String>,
    pub db_rel: String,
    pub db_warn_mb: f64,
    pub extra_cache_dirs: Vec<String>,
    pub log_dirs: Vec<String>,
    pub log_prune_days: u32,
    pub worktree_dirs: Vec<String>,
    pub archive_dirs: Vec<String>,
    pub archive_compact_days: u32,
    pub archive_prune_days: u32,
    pub auth_rel_paths: Vec<String>,
    pub vendor_safelist_names: Vec<String>,
    pub lzx_compress_enabled: bool,
    pub rollout_rel: String,
    pub enabled: bool,
    pub parser: Option<super::session_cfg::AgentParserSpec>,
    pub compression: Option<super::session_cfg::AgentTierPolicySpec>,
    pub reclaim_rules: Vec<super::session_cfg::SessionReclaimRuleSpec>,
}

/// Config-driven external diagnostic probe or user-authorized cleanup measure (`policy.custom_measures`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomCommandMeasureSpec {
    pub id: String,
    pub label: String,
    pub zone_id: String,
    pub phase: String,
    pub executable: String,
    pub args: Vec<String>,
    pub dry_run_args: Vec<String>,
    pub working_dir: String,
    pub timeout_sec: u64,
    pub requires_approve: bool,
    pub enabled: bool,
}

impl Default for CustomCommandMeasureSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            label: String::new(),
            zone_id: "caches_blindspot".to_owned(),
            phase: "probe".to_owned(),
            executable: String::new(),
            args: Vec::new(),
            dry_run_args: Vec::new(),
            working_dir: String::new(),
            timeout_sec: 15,
            requires_approve: true,
            enabled: false,
        }
    }
}

/// Additional project marker / artifact directory tuple for dormant dev project sweeps.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CustomProjectMarkerSpec {
    pub marker_file: String,
    pub artifact_dir: String,
    pub kind: String,
    pub max_age_days: Option<f64>,
    pub safe_auto: bool,
    pub min_mb: Option<u64>,
    pub protect_if_present: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct McpProfileCfg {
    pub profile: String,
    pub expose_mutation_tools: bool,
    pub default_dry_run: bool,
    pub summary_only_plans: bool,
    pub extensions_exposure: String,
}

impl Default for McpProfileCfg {
    fn default() -> Self {
        Self {
            profile: "standard".to_owned(),
            expose_mutation_tools: true,
            default_dry_run: true,
            summary_only_plans: true,
            extensions_exposure: "auto".to_owned(),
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
            clean_opencode_events: false,
            protected_prefixes: vec![".ssh".to_owned(), ".gnupg".to_owned()],
        }
    }
}

/// Systematic upgrade/deploy pipeline controls, shadow-worker isolation, and rollback settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DeployPipelineCfg {
    pub uac_timeout_sec: u32,
    pub use_shadow_uac_worker: bool,
    pub auto_rollback_on_verify_fail: bool,
    pub rollback_keep_generations: usize,
    pub skip_daemon_restart_on_config_only: bool,
    pub daemon_stop_wait_ms: u64,
    pub daemon_stop_poll_ms: u64,
    pub daemon_force_kill_after_ms: u64,
    pub daemon_start_retries: u32,
    pub daemon_start_probe_attempts: u32,
    pub daemon_start_probe_ms: u64,
    pub sandbox_verify_bench_iterations: usize,
    pub cleanup_legacy_shims_default: bool,
    pub elevated_temp_paths: Vec<String>,
    pub elevated_update_paths: Vec<String>,
    pub elevated_nvidia_paths: Vec<String>,
}

impl Default for DeployPipelineCfg {
    fn default() -> Self {
        Self {
            uac_timeout_sec: 240,
            use_shadow_uac_worker: true,
            auto_rollback_on_verify_fail: true,
            rollback_keep_generations: 1,
            skip_daemon_restart_on_config_only: true,
            daemon_stop_wait_ms: 5000,
            daemon_stop_poll_ms: 150,
            daemon_force_kill_after_ms: 2500,
            daemon_start_retries: 3,
            daemon_start_probe_attempts: 8,
            daemon_start_probe_ms: 250,
            sandbox_verify_bench_iterations: 2,
            cleanup_legacy_shims_default: true,
            elevated_temp_paths: Vec::new(),
            elevated_update_paths: Vec::new(),
            elevated_nvidia_paths: Vec::new(),
        }
    }
}

impl DeployPipelineCfg {
    #[must_use]
    pub fn resolved_uac_timeout_sec(&self) -> u32 {
        or_pos_u32(self.uac_timeout_sec, 240)
    }

    #[must_use]
    pub fn resolved_rollback_keep_generations(&self) -> usize {
        self.rollback_keep_generations.max(1)
    }

    #[must_use]
    pub fn resolved_daemon_stop_poll_ms(&self) -> u64 {
        or_pos_u64(self.daemon_stop_poll_ms, 150)
    }

    #[must_use]
    pub fn resolved_daemon_stop_wait_ms(&self) -> u64 {
        or_pos_u64(self.daemon_stop_wait_ms, 5000)
    }

    #[must_use]
    pub fn resolved_daemon_force_kill_after_ms(&self) -> u64 {
        or_pos_u64(self.daemon_force_kill_after_ms, 2500)
    }

    #[must_use]
    pub fn resolved_daemon_start_retries(&self) -> u32 {
        or_pos_u32(self.daemon_start_retries, 3)
    }

    #[must_use]
    pub fn resolved_daemon_start_probe_attempts(&self) -> u32 {
        or_pos_u32(self.daemon_start_probe_attempts, 8)
    }

    #[must_use]
    pub fn resolved_daemon_start_probe_ms(&self) -> u64 {
        or_pos_u64(self.daemon_start_probe_ms, 250)
    }

    #[must_use]
    pub fn resolved_bench_iterations(&self) -> usize {
        or_pos_usize(self.sandbox_verify_bench_iterations, 2)
    }

    #[must_use]
    pub fn resolved_elevated_temp_paths(&self) -> Vec<String> {
        if self.elevated_temp_paths.is_empty() {
            super::catalog::DEFAULT_ELEVATED_TEMP_PATHS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            self.elevated_temp_paths.clone()
        }
    }

    #[must_use]
    pub fn resolved_elevated_update_paths(&self) -> Vec<String> {
        if self.elevated_update_paths.is_empty() {
            super::catalog::DEFAULT_ELEVATED_UPDATE_PATHS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            self.elevated_update_paths.clone()
        }
    }

    #[must_use]
    pub fn resolved_elevated_nvidia_paths(&self) -> Vec<String> {
        if self.elevated_nvidia_paths.is_empty() {
            super::catalog::DEFAULT_ELEVATED_NVIDIA_PATHS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            self.elevated_nvidia_paths.clone()
        }
    }
}

/// Zero-downtime runtime configuration hot-reload settings for `maintd-user` and `maintd-sys`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HotReloadCfg {
    pub enabled: bool,
    pub check_interval_sec: u64,
    pub user_reload_event: String,
    pub sys_reload_event: String,
    pub watch_ports_json: bool,
    pub rollback_to_lkg_on_invalid: bool,
}

impl Default for HotReloadCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval_sec: 10,
            user_reload_event: r"Local\MaintUserDaemonReload".to_owned(),
            sys_reload_event: r"Global\MaintSysReload".to_owned(),
            watch_ports_json: true,
            rollback_to_lkg_on_invalid: true,
        }
    }
}

impl HotReloadCfg {
    #[must_use]
    pub fn resolved_check_interval_sec(&self) -> u64 {
        or_pos_u64(self.check_interval_sec, 10)
    }

    #[must_use]
    pub fn resolved_user_reload_event(&self) -> &str {
        non_empty_trimmed(&self.user_reload_event, r"Local\MaintUserDaemonReload")
    }

    #[must_use]
    pub fn resolved_sys_reload_event(&self) -> &str {
        non_empty_trimmed(&self.sys_reload_event, r"Global\MaintSysReload")
    }
}

/// Declarative template for a windowless Windows Scheduled Task managed by `maint tasks install`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScheduledTaskTemplateSpec {
    pub id: String,
    pub task_path: String,
    pub description: String,
    pub target_binary: String,
    pub arguments: String,
    pub highest_run_level: bool,
    pub trigger_kind: String,
    pub time_hms: String,
    pub day_of_week: String,
    pub delay_iso: Option<String>,
    pub include_network_profile_event: bool,
    pub enabled: bool,
}

impl Default for ScheduledTaskTemplateSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            task_path: String::new(),
            description: String::new(),
            target_binary: "maintd-user.exe".to_owned(),
            arguments: String::new(),
            highest_run_level: false,
            trigger_kind: "logon".to_owned(),
            time_hms: "04:00:00".to_owned(),
            day_of_week: "Sunday".to_owned(),
            delay_iso: None,
            include_network_profile_event: false,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TasksCatalogCfg {
    pub specs: Vec<ScheduledTaskTemplateSpec>,
}

impl Default for TasksCatalogCfg {
    fn default() -> Self {
        Self {
            specs: vec![
                ScheduledTaskTemplateSpec {
                    id: "runtime_governor".to_owned(),
                    task_path: r"\Maint-RuntimeGovernor".to_owned(),
                    description: "Windowless Medium-IL RuntimeGovernor & TZ/Proxy Cascade daemon"
                        .to_owned(),
                    target_binary: "maintd-user.exe".to_owned(),
                    arguments: String::new(),
                    highest_run_level: false,
                    trigger_kind: "logon".to_owned(),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: "boot_mem_probe".to_owned(),
                    task_path: r"\Maint-BootMemProbe".to_owned(),
                    description: "Windowless cold-boot memory & startup spike probe (Logon+3m)"
                        .to_owned(),
                    target_binary: "maintd-user.exe".to_owned(),
                    arguments: "--bg-exec audit --scope Quick --no-wsl --quiet".to_owned(),
                    highest_run_level: false,
                    trigger_kind: "logon".to_owned(),
                    delay_iso: Some("PT3M".to_owned()),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: "rust_worker_gc".to_owned(),
                    task_path: r"\Maint-RustWorkerGC".to_owned(),
                    description: "Windowless daily low-risk LZX/orphan AutoGC worker".to_owned(),
                    target_binary: "maintd-user.exe".to_owned(),
                    arguments: "--bg-exec autogc --auto-compact-cold --skip-context-audit"
                        .to_owned(),
                    highest_run_level: false,
                    trigger_kind: "daily".to_owned(),
                    time_hms: "04:00:00".to_owned(),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: "junk_scan".to_owned(),
                    task_path: r"\Maint-JunkScan".to_owned(),
                    description: "Windowless weekly full host health audit".to_owned(),
                    target_binary: "maintd-user.exe".to_owned(),
                    arguments: "--bg-exec audit --scope Full --quiet".to_owned(),
                    highest_run_level: false,
                    trigger_kind: "weekly".to_owned(),
                    time_hms: "06:00:00".to_owned(),
                    day_of_week: "Sunday".to_owned(),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: "dns_doh_guard".to_owned(),
                    task_path: r"\Maint-DohGuard".to_owned(),
                    description: "Windowless High-IL DoH wakeup on logon and network change"
                        .to_owned(),
                    target_binary: "maintd-sys.exe".to_owned(),
                    arguments: "--bg-doh-nudge".to_owned(),
                    highest_run_level: true,
                    trigger_kind: "logon".to_owned(),
                    include_network_profile_event: true,
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: "proxy_supervisor".to_owned(),
                    task_path: r"\ProxyBridge-Supervisor".to_owned(),
                    description: "Windowless High-IL ProxyBridge/WinDivert & DoH supervisor daemon"
                        .to_owned(),
                    target_binary: "maintd-sys.exe".to_owned(),
                    arguments: String::new(),
                    highest_run_level: true,
                    trigger_kind: "logon".to_owned(),
                    delay_iso: Some("PT20S".to_owned()),
                    ..Default::default()
                },
            ],
        }
    }
}

/// Configurable bounds for shared regex, I/O buffer, HTTP session, and parallel hash verification pools.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimePoolsCfg {
    pub regex_pool_max_entries: usize,
    pub io_buffer_size_bytes: usize,
    pub io_buffer_pool_max_slots: usize,
    pub http_session_pool_max_entries: usize,
    pub deploy_hash_threads: usize,
}

impl Default for RuntimePoolsCfg {
    fn default() -> Self {
        Self {
            regex_pool_max_entries: 128,
            io_buffer_size_bytes: 65_536,
            io_buffer_pool_max_slots: 16,
            http_session_pool_max_entries: 8,
            deploy_hash_threads: 4,
        }
    }
}

/// Hardware-safety guardrails controlling bounded scan concurrency, background I/O priority, NVMe thermals, and SIMD mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HardwareGuardCfg {
    pub enabled: bool,
    pub max_scan_threads: usize,
    pub battery_scan_threads: usize,
    pub background_io_priority: bool,
    pub defer_autogc_on_battery: bool,
    pub defer_autogc_on_fullscreen: bool,
    pub defer_autogc_on_active_build: bool,
    pub active_input_throttle_sec: u64,
    pub active_build_scan_threads: usize,
    pub nvme_temp_throttle_c: i64,
    pub nvme_temp_defer_c: i64,
    pub nvme_temp_cache_ttl_sec: f64,
    pub simd_mode: String,
}

impl Default for HardwareGuardCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            max_scan_threads: 4,
            battery_scan_threads: 2,
            background_io_priority: true,
            defer_autogc_on_battery: true,
            defer_autogc_on_fullscreen: true,
            defer_autogc_on_active_build: true,
            active_input_throttle_sec: 5,
            active_build_scan_threads: 1,
            nvme_temp_throttle_c: 65,
            nvme_temp_defer_c: 72,
            nvme_temp_cache_ttl_sec: 15.0,
            simd_mode: "auto".to_owned(),
        }
    }
}

impl HardwareGuardCfg {
    pub fn validate(&self) -> Result<()> {
        if self.max_scan_threads == 0
            || self.battery_scan_threads == 0
            || self.active_build_scan_threads == 0
        {
            return Err(MaintError::InvalidConfig(
                "hardware_guard.max_scan_threads, battery_scan_threads, and active_build_scan_threads must be >= 1"
                    .to_owned(),
            ));
        }
        if self.nvme_temp_throttle_c <= 0
            || self.nvme_temp_defer_c < self.nvme_temp_throttle_c
            || self.nvme_temp_defer_c > 120
        {
            return Err(MaintError::InvalidConfig(format!(
                "hardware_guard NVMe thermal thresholds invalid: throttle={}C defer={}C",
                self.nvme_temp_throttle_c, self.nvme_temp_defer_c
            )));
        }
        if !self.nvme_temp_cache_ttl_sec.is_finite() || self.nvme_temp_cache_ttl_sec < 0.0 {
            return Err(MaintError::InvalidConfig(format!(
                "hardware_guard.nvme_temp_cache_ttl_sec must be finite and >= 0 (got {})",
                self.nvme_temp_cache_ttl_sec
            )));
        }
        let m = self.simd_mode.trim();
        if !matches!(m, "auto" | "sse2" | "scalar") {
            return Err(MaintError::InvalidConfig(format!(
                "hardware_guard.simd_mode must be 'auto', 'sse2', or 'scalar' (got '{m}')"
            )));
        }
        Ok(())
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
    pub session_governance: super::session_cfg::SessionGovernanceCfg,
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
    pub deploy_pipeline: DeployPipelineCfg,
    pub hot_reload: HotReloadCfg,
    pub tasks_catalog: TasksCatalogCfg,
    pub runtime_pools: RuntimePoolsCfg,
    pub hardware_guard: HardwareGuardCfg,
    pub memory_bridge: MemoryBridgeCfg,
    pub telemetry_digest: super::telemetry_cfg::TelemetryDigestCfg,
    pub agent_adapters: Vec<AgentAdapterSpec>,
    pub custom_measures: Vec<CustomCommandMeasureSpec>,
    pub custom_project_markers: Vec<CustomProjectMarkerSpec>,
    pub blindspot_vendor_safelist_extra: Vec<String>,
    pub dev_drive_skip_dirs_extra: Vec<String>,
    pub registered_zones: Vec<RecognitionZoneSpec>,
    pub registered_rules: Vec<RegisteredRuleSpec>,
    pub registered_autogc_paths: Vec<AutoGcPathRuleSpec>,
    pub mcp: McpProfileCfg,
    #[serde(rename = "wsl_clean")]
    pub wsl_clean: WslCleanCfg,
    pub clean_behavior: CleanBehaviorCfg,
    pub process_families: BTreeMap<String, String>,
    #[doc(hidden)]
    #[serde(skip)]
    pub protected_trie_cache: Arc<RwLock<Option<Arc<PathPrefixTrie>>>>,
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
        self.autogc.validate()?;
        self.hardware_guard.validate()?;
        self.session_governance.validate()?;
        self.telemetry_digest.validate()?;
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
            (
                "wsl_governor.busy_load_1m_threshold",
                self.wsl_governor.busy_load_1m_threshold,
            ),
            (
                "wsl_governor.busy_proc_cpu_pct",
                self.wsl_governor.busy_proc_cpu_pct,
            ),
            (
                "wsl_governor.drop_caches_min_vmmem_mb",
                self.wsl_governor.drop_caches_min_vmmem_mb,
            ),
            (
                "wsl_governor.drop_caches_min_linux_cache_mb",
                self.wsl_governor.drop_caches_min_linux_cache_mb,
            ),
            (
                "wsl_governor.drop_caches_cooldown_minutes",
                self.wsl_governor.drop_caches_cooldown_minutes,
            ),
            (
                "runtime_monitoring.standby_rescue_min_low_prio_gb",
                self.runtime_monitoring.standby_rescue_min_low_prio_gb,
            ),
            (
                "runtime_monitoring.standby_rescue_cooldown_minutes",
                self.runtime_monitoring.standby_rescue_cooldown_minutes,
            ),
            (
                "runtime_monitoring.ws_trim_commit_pct",
                self.runtime_monitoring.ws_trim_commit_pct,
            ),
            (
                "runtime_monitoring.ws_trim_min_idle_minutes",
                self.runtime_monitoring.ws_trim_min_idle_minutes,
            ),
            (
                "runtime_monitoring.ws_trim_min_priv_mb",
                self.runtime_monitoring.ws_trim_min_priv_mb,
            ),
            (
                "runtime_monitoring.ws_trim_cooldown_minutes",
                self.runtime_monitoring.ws_trim_cooldown_minutes,
            ),
        ] {
            validate_non_neg(name, v)?;
        }
        let mut seen_orphan_rules = BTreeSet::new();
        for rule in &self.runtime_monitoring.extra_orphan_rules {
            if !is_valid_registry_id(&rule.id) {
                return Err(MaintError::InvalidConfig(format!(
                    "invalid runtime_monitoring.extra_orphan_rules[].id `{}`",
                    rule.id
                )));
            }
            if !seen_orphan_rules.insert(rule.id.to_ascii_lowercase()) {
                return Err(MaintError::InvalidConfig(format!(
                    "duplicate runtime_monitoring.extra_orphan_rules[].id `{}`",
                    rule.id
                )));
            }
            validate_non_neg(
                "runtime_monitoring.extra_orphan_rules[].min_age_minutes",
                rule.min_age_minutes,
            )?;
            validate_non_neg(
                "runtime_monitoring.extra_orphan_rules[].min_priv_mb",
                rule.min_priv_mb,
            )?;
            validate_non_neg(
                "runtime_monitoring.extra_orphan_rules[].max_cpu_pct",
                rule.max_cpu_pct,
            )?;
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
        validate_zones_rules_and_autogc(
            &self.registered_zones,
            &self.registered_rules,
            &self.registered_autogc_paths,
            None,
            |p| self.is_protected_path(p),
        )?;
        validate_custom_measures(&self.custom_measures, |p| self.is_protected_path(p))?;
        for (field, roots, allow_protected) in [
            (
                "autogc.immutable_dedup_roots",
                &self.autogc.immutable_dedup_roots,
                false,
            ),
            (
                "autogc.wof_cold_compress_roots",
                &self.autogc.wof_cold_compress_roots,
                false,
            ),
            (
                "autogc.gc_protected_roots",
                &self.autogc.gc_protected_roots,
                true,
            ),
        ] {
            for raw in roots {
                let t = raw.trim();
                if t.is_empty() {
                    continue;
                }
                if t.contains("..") {
                    return Err(MaintError::InvalidConfig(format!(
                        "{field} cannot contain '..': {t}"
                    )));
                }
                let p = PathBuf::from(expand_env_vars(t));
                if crate::rules::is_shallow_system_root(&p) {
                    return Err(MaintError::InvalidConfig(format!(
                        "{field} refuses shallow OS/drive root `{}`",
                        p.display()
                    )));
                }
                if !allow_protected && self.is_protected_path(&p) {
                    return Err(MaintError::ProtectedPath {
                        path: p.display().to_string(),
                    });
                }
            }
        }
        for cm in &self.custom_project_markers {
            if let Some(days) = cm.max_age_days {
                validate_non_neg("custom_project_markers[].max_age_days", days)?;
            }
        }
        let mut seen_adapters = BTreeSet::new();
        for ad in &self.agent_adapters {
            if !is_valid_registry_id(&ad.id) {
                return Err(MaintError::InvalidConfig(format!(
                    "invalid agent_adapters[].id `{}` (allowed: [A-Za-z0-9_-])",
                    ad.id
                )));
            }
            if !seen_adapters.insert(ad.id.to_ascii_lowercase()) {
                return Err(MaintError::InvalidConfig(format!(
                    "duplicate agent_adapters[].id `{}`",
                    ad.id
                )));
            }
            if let Some(sqlite_spec) = ad.parser.as_ref().and_then(|p| p.sqlite_spec.as_ref()) {
                sqlite_spec.validate()?;
            }
        }
        let mut seen_plugins = BTreeSet::new();
        for pl in &self.context_governance.monitored_plugins {
            if !is_valid_registry_id(&pl.id) {
                return Err(MaintError::InvalidConfig(format!(
                    "invalid context_governance.monitored_plugins[].id `{}`",
                    pl.id
                )));
            }
            if !seen_plugins.insert(pl.id.to_ascii_lowercase()) {
                return Err(MaintError::InvalidConfig(format!(
                    "duplicate context_governance.monitored_plugins[].id `{}`",
                    pl.id
                )));
            }
        }
        let ext_exp = self.mcp.extensions_exposure.trim().to_ascii_lowercase();
        if !ext_exp.is_empty()
            && !matches!(ext_exp.as_str(), "auto" | "always" | "full_only" | "off")
        {
            return Err(MaintError::InvalidConfig(format!(
                "mcp.extensions_exposure must be 'auto', 'always', 'full_only', or 'off' (got '{}')",
                self.mcp.extensions_exposure
            )));
        }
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

    /// Resolve setup dir relative to `main_dir` when `network_ssot_path` or `proxy_root` is relative.
    #[must_use]
    pub fn resolved_proxy_setup_dir_in(&self, main_dir: &Path) -> PathBuf {
        let ssot = self.network_ssot_path.trim();
        if !ssot.is_empty() {
            let p = PathBuf::from(expand_env_vars(ssot));
            let abs = if p.is_absolute() { p } else { main_dir.join(p) };
            if let Some(parent) = abs.parent() {
                if !parent.as_os_str().is_empty() {
                    return parent.to_path_buf();
                }
            }
        }
        let root_raw = self.network_profile.proxy_root.trim();
        if root_raw.is_empty() {
            return main_dir.join("config");
        }
        let root_p = PathBuf::from(expand_env_vars(root_raw));
        let abs_root = if root_p.is_absolute() {
            root_p
        } else {
            main_dir.join(root_p)
        };
        abs_root.join("setup")
    }

    /// Whether the memory bridge hook is active (explicit `memory_bridge.enabled` overrides `dev_memory_sync.enabled`).
    #[must_use]
    pub fn memory_bridge_active(&self) -> bool {
        self.memory_bridge
            .enabled
            .unwrap_or(self.dev_memory_sync.enabled)
    }

    /// Resolve path to optional memory bridge script if enabled, configured, and present on disk.
    #[must_use]
    pub fn resolved_memory_bridge_script(&self, main_dir: &Path) -> Option<PathBuf> {
        if !self.memory_bridge_active() {
            return None;
        }
        let raw = self.memory_bridge.script_path.trim();
        if raw.is_empty() {
            return None;
        }
        let p = self.resolve_cfg_path(raw, main_dir, raw);
        p.is_file().then_some(p)
    }

    fn resolve_protected_trie(&self) -> Arc<PathPrefixTrie> {
        if let Ok(guard) = self.protected_trie_cache.read() {
            if let Some(ref existing) = *guard {
                if existing.matches_current(&self.protected_prefixes) {
                    return Arc::clone(existing);
                }
            }
        }
        let compiled = Arc::new(PathPrefixTrie::compile(&self.protected_prefixes));
        if let Ok(mut guard) = self.protected_trie_cache.write() {
            *guard = Some(Arc::clone(&compiled));
        }
        compiled
    }

    /// Check whether `candidate` falls inside any `protected_prefixes` directory or matches one verbatim.
    #[must_use]
    pub fn is_protected_path(&self, candidate: &Path) -> bool {
        if normalize_win_path(candidate).is_empty() {
            return true;
        }
        if self.protected_prefixes.is_empty() {
            return false;
        }
        self.resolve_protected_trie()
            .contains_or_is_descendant(candidate)
    }

    /// Check whether `candidate` is a parent directory containing any `protected_prefixes` descendant.
    #[must_use]
    pub fn is_ancestor_of_protected(&self, candidate: &Path) -> bool {
        if normalize_win_path(candidate).is_empty() {
            return true;
        }
        if self.protected_prefixes.is_empty() {
            return false;
        }
        self.resolve_protected_trie()
            .is_ancestor_or_equal(candidate)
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

fn validate_custom_measures<F>(specs: &[CustomCommandMeasureSpec], is_protected: F) -> Result<()>
where
    F: Fn(&Path) -> bool,
{
    const SHELL_METACHARS: &[char] = &[';', '&', '|', '>', '<', '`', '$', '\r', '\n', '\0', '"'];
    const DISALLOWED_SHELLS: &[&str] = &[
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "wscript",
        "wscript.exe",
        "cscript",
        "cscript.exe",
        "mshta",
        "mshta.exe",
        "bash",
        "bash.exe",
        "sh",
        "sh.exe",
    ];
    let mut seen = BTreeSet::new();
    for m in specs {
        if !is_valid_registry_id(&m.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid custom_measures[].id `{}` (allowed: [A-Za-z0-9_-])",
                m.id
            )));
        }
        if !seen.insert(m.id.to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate custom_measures[].id `{}`",
                m.id
            )));
        }
        let phase = m.phase.trim().to_ascii_lowercase();
        if !matches!(phase.as_str(), "probe" | "clean" | "autogc") {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].phase must be 'probe', 'clean', or 'autogc' (got '{}')",
                m.id, m.phase
            )));
        }
        if !m.zone_id.trim().is_empty() && !is_valid_registry_id(&m.zone_id) {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].zone_id `{}` invalid",
                m.id, m.zone_id
            )));
        }
        if m.timeout_sec == 0 || m.timeout_sec > 120 {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].timeout_sec must be in 1..=120 (got {})",
                m.id, m.timeout_sec
            )));
        }
        let exe_trimmed = m.executable.trim();
        if exe_trimmed.is_empty() {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].executable cannot be empty",
                m.id
            )));
        }
        if exe_trimmed.chars().any(|c| SHELL_METACHARS.contains(&c)) || exe_trimmed.contains("..") {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].executable contains forbidden shell characters or '..'",
                m.id
            )));
        }
        let base_exe = Path::new(exe_trimmed)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(exe_trimmed)
            .to_ascii_lowercase();
        if DISALLOWED_SHELLS.contains(&base_exe.as_str()) {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].executable `{}` is a blocked shell wrapper; specify the target binary directly",
                m.id, exe_trimmed
            )));
        }
        for arg in m.args.iter().chain(m.dry_run_args.iter()) {
            if arg.contains(['\r', '\n', '\0']) {
                return Err(MaintError::InvalidConfig(format!(
                    "custom_measures[{}] argument contains control characters",
                    m.id
                )));
            }
        }
        let wd = m.working_dir.trim();
        if !wd.is_empty() {
            if wd.contains("..") {
                return Err(MaintError::InvalidConfig(format!(
                    "custom_measures[{}].working_dir cannot contain '..'",
                    m.id
                )));
            }
            let wd_p = PathBuf::from(expand_env_vars(wd));
            if is_protected(&wd_p) {
                return Err(MaintError::ProtectedPath {
                    path: wd_p.display().to_string(),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_has_neutral_extension_defaults() {
        let pol = Policy::default();
        assert!(pol.validate().is_ok());
        assert!(pol.agent_adapters.is_empty());
        assert!(pol.custom_measures.is_empty());
        assert!(pol.memory_bridge.script_path.is_empty());
        assert_eq!(pol.memory_bridge.enabled, None);
        assert!(!pol.wsl_clean.clean_opencode_events);
        assert!(pol.context_governance.monitored_plugins.is_empty());
        assert!(!pol.context_governance.rtk_audit_enabled);
        assert_eq!(pol.mcp.extensions_exposure, "auto");
    }

    #[test]
    fn custom_measure_rejects_shell_wrappers_and_metacharacters() {
        let mut pol = Policy::default();
        pol.custom_measures.push(CustomCommandMeasureSpec {
            id: "bad_shell".to_owned(),
            executable: "powershell.exe".to_owned(),
            phase: "probe".to_owned(),
            timeout_sec: 10,
            ..Default::default()
        });
        assert!(pol.validate().is_err());

        pol.custom_measures[0].executable = "tool.exe & whoami".to_owned();
        assert!(pol.validate().is_err());

        pol.custom_measures[0].executable = "cargo-cache.exe".to_owned();
        pol.custom_measures[0].args = vec!["--list".to_owned()];
        assert!(pol.validate().is_ok());
    }

    #[test]
    fn autogc_presets_and_root_guards_work_cleanly() {
        let base = AutoGcCfg::default();
        let ro = AutoGcCfg::preset_read_only(&base);
        assert_eq!(ro.detected_preset(), "read_only");
        assert!(!ro.auto_safe_tier1);
        assert!(!ro.governor_auto_trigger);

        let sh = AutoGcCfg::preset_silent_hygiene(&base);
        assert_eq!(sh.detected_preset(), "silent_hygiene");
        assert!(sh.auto_safe_tier1);
        assert!(sh.governor_auto_trigger);
        assert!(sh.auto_dedup_refs_clone);
        assert!(!sh.auto_clean_dormant_artifacts);

        let ag = AutoGcCfg::preset_dev_aggressive(&base);
        assert_eq!(ag.detected_preset(), "dev_aggressive");
        assert!(ag.auto_clean_dormant_artifacts);

        let mut pol = Policy::default();
        pol.autogc.immutable_dedup_roots = vec![r"C:\Windows".to_owned()];
        assert!(pol.validate().is_err());

        pol.autogc.immutable_dedup_roots = vec![r"R:\packages".to_owned()];
        pol.autogc.gc_protected_roots = vec![r"R:\active-workspace".to_owned()];
        assert!(pol.validate().is_ok());
    }
}
