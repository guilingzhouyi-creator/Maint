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
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

mod autogc_cfg;
mod https_probe_cfg;
mod network_profile_cfg;
mod runtime_cfg;

pub use autogc_cfg::*;
pub use https_probe_cfg::{parse_https_probe_target, HttpsProbeCfg, HttpsProbeTarget};
pub use network_profile_cfg::*;
pub use runtime_cfg::*;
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
pub const DEFAULT_GIT_LOOSE_OBJECT_THRESHOLD: u64 = 2_000;
pub const DEFAULT_GIT_PACK_FRAGMENT_THRESHOLD: u64 = 3;
pub const DEFAULT_GIT_MIN_IDLE_HOURS: f64 = 4.0;
pub const DEFAULT_GIT_TMP_MIN_AGE_HOURS: f64 = 6.0;
pub const DEFAULT_GIT_MIN_REPORT_MB: u64 = 16;
pub const DEFAULT_PROJECT_DISCOVERY_MAX_DEPTH: usize = 12;
pub const DEFAULT_GIT_DISCOVERY_MAX_DEPTH: usize = 12;
pub const DEFAULT_COLD_ASSET_MAX_DEPTH: usize = 16;
pub const DEFAULT_HOTSPOT_DRILLDOWN_DEPTH: usize = 8;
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

impl AgentStorageGovCfg {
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
pub struct AgentStorageGovCfg {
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
    pub enable_idle_eco_qos: bool,
    pub eco_qos_target_names: Vec<String>,
    pub mcp_worker_cmd_tokens_extra: Vec<String>,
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
    pub agent_storage_governance: AgentStorageGovCfg,
    pub session_governance: super::session_cfg::SessionGovernanceCfg,
    pub context_governance: ContextGovCfg,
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
    pub companion_supervisors: Vec<CompanionSupervisorSpec>,
    pub runtime_pools: RuntimePoolsCfg,
    pub hardware_guard: HardwareGuardCfg,
    pub memory_bridge: MemoryBridgeCfg,
    pub telemetry_digest: super::telemetry_cfg::TelemetryDigestCfg,
    pub agent_adapters: Vec<AgentAdapterSpec>,
    pub custom_measures: Vec<CustomCommandMeasureSpec>,
    pub custom_project_markers: Vec<CustomProjectMarkerSpec>,
    pub custom_ledger_category_rules: Vec<LedgerCategoryRuleSpec>,
    pub blindspot_vendor_safelist_extra: Vec<String>,
    pub dev_drive_skip_dirs_extra: Vec<String>,
    pub registered_zones: Vec<RecognitionZoneSpec>,
    pub registered_rules: Vec<RegisteredRuleSpec>,
    pub registered_autogc_paths: Vec<AutoGcPathRuleSpec>,
    pub mcp: McpProfileCfg,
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
        let parsed: Self = if super::local_overlay_path(&p).is_some_and(|lp| lp.is_file()) {
            let merged = super::load_json_with_local_overlay(&p)?;
            serde_json::from_value(merged)?
        } else {
            crate::sync::read_json_no_bom(&p)?
        };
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
        self.network_profile.https_probe.validate()?;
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
            if !rx.trim().is_empty() && crate::pool::global_regex_pool().get_or_compile(rx).is_err()
            {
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
                if p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    return Err(MaintError::InvalidConfig(format!(
                        "{field} expanded path cannot contain '..': {}",
                        p.display()
                    )));
                }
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
        let mut seen_companions = BTreeSet::new();
        for comp in &self.companion_supervisors {
            comp.validate()?;
            if !seen_companions.insert(comp.id.to_ascii_lowercase()) {
                return Err(MaintError::InvalidConfig(format!(
                    "duplicate companion_supervisors[].id `{}`",
                    comp.id
                )));
            }
        }
        self.tasks_catalog.validate()?;
        for rule in &self.custom_ledger_category_rules {
            if rule.pattern.trim().is_empty() || rule.category.trim().is_empty() {
                return Err(MaintError::InvalidConfig(
                    "custom_ledger_category_rules[] requires non-empty pattern and category"
                        .to_owned(),
                ));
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

    /// Resolve runtime proxy setup workspace (`network_profile.proxy_root\setup` when set, else `network_ssot_path` parent).
    #[must_use]
    pub fn resolved_proxy_setup_dir(&self) -> PathBuf {
        let root_raw = self.network_profile.proxy_root.trim();
        if !root_raw.is_empty() {
            return PathBuf::from(expand_env_vars(root_raw)).join("setup");
        }
        let ssot = self.network_ssot_path.trim();
        if !ssot.is_empty() {
            let p = PathBuf::from(expand_env_vars(ssot));
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    return parent.to_path_buf();
                }
            }
        }
        PathBuf::from(expand_env_vars(DEFAULT_PROXYPAIR_DIR)).join("setup")
    }

    /// Resolve runtime proxy setup workspace relative to `main_dir`.
    #[must_use]
    pub fn resolved_proxy_setup_dir_in(&self, main_dir: &Path) -> PathBuf {
        let root_raw = self.network_profile.proxy_root.trim();
        if !root_raw.is_empty() {
            let root_p = PathBuf::from(expand_env_vars(root_raw));
            let abs_root = if root_p.is_absolute() {
                root_p
            } else {
                main_dir.join(root_p)
            };
            return abs_root.join("setup");
        }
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
        main_dir.join("config")
    }

    /// Resolve the canonical `ports.json` SSOT path (`network_ssot_path` or `<main_dir>\config\ports.json`).
    #[must_use]
    pub fn resolved_ports_config_path_in(&self, main_dir: &Path) -> PathBuf {
        let ssot = self.network_ssot_path.trim();
        if !ssot.is_empty() {
            let p = PathBuf::from(expand_env_vars(ssot));
            return if p.is_absolute() || main_dir.as_os_str().is_empty() {
                p
            } else {
                main_dir.join(p)
            };
        }
        if !main_dir.as_os_str().is_empty() {
            return crate::config::catalog::HomePaths::new(main_dir).ports_config();
        }
        self.resolved_proxy_setup_dir()
            .join(crate::config::catalog::FILE_PORTS_JSON)
    }

    /// Resolve the canonical `ports.json` SSOT path without an explicit home dir.
    #[must_use]
    pub fn resolved_ports_config_path(&self) -> PathBuf {
        let ssot = self.network_ssot_path.trim();
        if !ssot.is_empty() {
            let p = PathBuf::from(expand_env_vars(ssot));
            if p.is_absolute() {
                return p;
            }
            return crate::discovery::resolve_maint_home(None, None)
                .main_dir
                .join(&p);
        }
        self.resolved_proxy_setup_dir()
            .join(crate::config::catalog::FILE_PORTS_JSON)
    }

    /// Resolve the canonical `dns-doh-config.json` SSOT path under `<main_dir>\config\`.
    #[must_use]
    pub fn resolved_doh_config_path_in(&self, main_dir: &Path) -> PathBuf {
        if !main_dir.as_os_str().is_empty() {
            return crate::config::catalog::HomePaths::new(main_dir).dns_doh_config();
        }
        self.resolved_proxy_setup_dir()
            .join(crate::config::catalog::REL_ARCHIVE_DNS_DOH_CONFIG)
    }

    /// Whether the memory bridge hook is active (`memory_bridge.enabled`).
    #[must_use]
    pub fn memory_bridge_active(&self) -> bool {
        self.memory_bridge.enabled.unwrap_or(false)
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

    /// Expose compiled `PathPrefixTrie` once for hot directory walkers so callers avoid per-path fingerprint checks.
    #[must_use]
    pub fn compiled_protected_trie(&self) -> Arc<PathPrefixTrie> {
        self.resolve_protected_trie()
    }

    /// Check whether `candidate` falls inside any `protected_prefixes` directory or matches one verbatim.
    #[must_use]
    pub fn is_protected_path(&self, candidate: &Path) -> bool {
        if is_candidate_empty_fast(candidate) {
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
        if is_candidate_empty_fast(candidate) {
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

#[inline]
fn is_candidate_empty_fast(candidate: &Path) -> bool {
    let os = candidate.as_os_str();
    if os.is_empty() {
        return true;
    }
    if let Some(s) = os.to_str() {
        let t = s.trim();
        t.strip_prefix(r"\\?\")
            .or_else(|| t.strip_prefix("//?/"))
            .unwrap_or(t)
            .trim_matches(['\\', '/'])
            .is_empty()
    } else {
        normalize_win_path(candidate).is_empty()
    }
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

        // `Policy::validate()` rejects shallow OS / protected origins even without an injected `HostPathEnv`.
        let mut unsafe_rule_pol = Policy {
            protected_prefixes: vec![r"C:\Windows\System32".to_owned()],
            ..Default::default()
        };
        unsafe_rule_pol
            .registered_autogc_paths
            .push(crate::rules::AutoGcPathRuleSpec {
                id: "bad_win_rule".to_owned(),
                origin: crate::rules::PathOriginSpec::Absolute {
                    path: r"C:\Windows\System32".to_owned(),
                },
                action_kind: "RemoveDir".to_owned(),
                ..Default::default()
            });
        assert!(unsafe_rule_pol.validate().is_err());

        let mut shallow_rule_pol = Policy::default();
        shallow_rule_pol
            .registered_autogc_paths
            .push(crate::rules::AutoGcPathRuleSpec {
                id: "bad_shallow_rule".to_owned(),
                origin: crate::rules::PathOriginSpec::Absolute {
                    path: r"C:\Windows".to_owned(),
                },
                action_kind: "RemoveDir".to_owned(),
                ..Default::default()
            });
        assert!(shallow_rule_pol.validate().is_err());
    }

    #[test]
    fn git_gc_defaults_validation_and_read_only_preset() {
        let mut pol = Policy::default();
        assert!(!pol.autogc.git_gc.enabled);
        assert!(!pol.autogc.git_gc.safe_auto_clean_tmp_objects);
        assert!(!pol.autogc.git_gc.safe_auto_prune_dead_worktrees);
        assert!(!pol.autogc.git_gc.safe_auto_repack_loose);
        assert!(!pol.autogc.dormant_subcache_independent_age);
        assert!(!pol.autogc.dormant_include_nested_artifacts);
        assert!(!pol.autogc.report_protected_dev_artifacts);
        assert_eq!(
            pol.autogc.git_gc.resolved_vcs_dirs(),
            vec![".git".to_owned()]
        );
        assert!(pol.validate().is_ok());

        pol.autogc.git_gc.safe_auto_repack_loose = true;
        pol.autogc.git_gc.safe_auto_prune_dead_worktrees = true;
        pol.autogc.git_gc.safe_auto_clean_tmp_objects = true;
        let ro = AutoGcCfg::preset_read_only(&pol.autogc);
        assert!(!ro.git_gc.safe_auto_repack_loose);
        assert!(!ro.git_gc.safe_auto_prune_dead_worktrees);
        assert!(!ro.git_gc.safe_auto_clean_tmp_objects);

        pol.autogc.git_gc.extra_repo_roots = vec![r"C:\Windows".to_owned()];
        assert!(pol.validate().is_err());
        pol.autogc.git_gc.extra_repo_roots = vec![r"..\escape".to_owned()];
        assert!(pol.validate().is_err());
        pol.autogc.git_gc.extra_repo_roots.clear();
        pol.autogc.git_gc.include_vcs_dirs = vec![r"foo/bar".to_owned()];
        assert!(pol.validate().is_err());
    }
}
