use crate::config::{or_pos_f64, or_pos_u32, or_pos_u64};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
pub const DEFAULT_GIT_STALE_WORKTREE_IDLE_HOURS: f64 = 48.0;
pub const DEFAULT_GIT_STALE_WORKTREE_MIN_REPORT_MB: u64 = 64;
pub const DEFAULT_GIT_ORPHAN_DIR_IDLE_HOURS: f64 = 24.0;
pub const DEFAULT_ISOLATED_TARGET_PREFIX: &str = "target-";
pub const DEFAULT_ISOLATED_TARGET_MIN_IDLE_HOURS: f64 = 48.0;
pub const DEFAULT_ISOLATED_TARGET_EMPTY_IDLE_HOURS: f64 = 24.0;
pub const DEFAULT_ISOLATED_TARGET_MIN_REPORT_MB: u64 = 64;
pub const DEFAULT_ISOLATED_TARGET_TOTAL_WARN_MB: u64 = 512;
pub const DEFAULT_PROJECT_DISCOVERY_MAX_DEPTH: usize = 12;
pub const DEFAULT_GIT_DISCOVERY_MAX_DEPTH: usize = 12;
pub const DEFAULT_COLD_ASSET_MAX_DEPTH: usize = 16;
pub const DEFAULT_HOTSPOT_DRILLDOWN_DEPTH: usize = 8;
pub const DEFAULT_SQLITE_VACUUM_MIN_FREELIST_PCT: f64 = 20.0;
pub const DEFAULT_SQLITE_VACUUM_MIN_WAL_MB: u64 = 4;
pub const DEFAULT_TRIAGE_CLEANABLE_TRIGGER_MIB: u64 = 500;
pub const DEFAULT_CRASH_DUMP_MIN_REPORT_MIB: u64 = 20;
pub const DEFAULT_RULE_DEFAULT_MIN_MIB: u64 = 250;
pub const DEFAULT_SYSTEM_VOLUME_FREE_HEALTHY_GIB: f64 = 100.0;
pub const DEFAULT_SYSTEM_VOLUME_FREE_CRITICAL_GIB: f64 = 80.0;
pub const DEFAULT_WORKSPACE_VOLUME_FREE_HEALTHY_GIB: f64 = 35.0;
pub const DEFAULT_WSL_PROXY_SCRIPT: &str = "/etc/profile.d/wsl_proxy.sh";
pub const DEFAULT_CASCADE_NO_PROXY: &str = "localhost,127.0.0.1,192.168.*,10.*";
pub const DEFAULT_WSL_VHDX_HEALTHY_GIB: f64 = 30.0;
pub const DEFAULT_WSL_GUEST_HEALTHY_GIB: f64 = 15.0;
pub const DEFAULT_WSL_DEV_HEALTHY_GIB: f64 = 2.0;
pub const DEFAULT_MEMORY_STANDBY_HEALTHY_GIB: f64 = 2.0;
pub const DEFAULT_MEMORY_COMMIT_WINDOW_MINUTES: f64 = 1.5;
pub const DEFAULT_BOOT_WINDOW_MINUTES: f64 = 5.0;
pub const DEFAULT_BOOT_CORE_PRIV_HEALTHY_GIB: f64 = 6.5;
pub const DEFAULT_NONPAGED_POOL_WARN_GIB: f64 = 2.2;
pub const DEFAULT_NONPAGED_POOL_HIGH_GIB: f64 = 3.0;
pub const DEFAULT_COMMIT_WARN_PERCENT: f64 = 80.0;
pub const DEFAULT_GHOST_COMMIT_MIN_MIB: f64 = 300.0;
pub const DEFAULT_GHOST_COMMIT_RATIO: f64 = 3.2;
pub const DEFAULT_DUP_WORKER_MIN_MIB: f64 = 500.0;
pub const DEFAULT_DUP_WORKER_FAIL_MIB: f64 = 1500.0;
pub const DEFAULT_HANDLE_WARN_SYS: u32 = 15_000;
pub const DEFAULT_HANDLE_WARN_USER: u32 = 8_000;
pub const DEFAULT_CPU_WARN_PERCENT: f64 = 85.0;
pub const DEFAULT_CPU_QUEUE_PER_CORE_WARN: f64 = 2.0;
pub const DEFAULT_DPC_WARN_PERCENT: f64 = 15.0;
pub const DEFAULT_CLOCK_THROTTLE_RATIO: f64 = 0.55;
pub const DEFAULT_GPU_TEMP_WARN_CELSIUS: f64 = 85.0;
pub const DEFAULT_GPU_TEMP_HIGH_CELSIUS: f64 = 92.0;
pub const DEFAULT_VRAM_WARN_PERCENT: f64 = 95.0;
pub const DEFAULT_DISK_QUEUE_WARN: u32 = 6;
pub const DEFAULT_DISK_LATENCY_WARN_MS: f64 = 35.0;
pub const DEFAULT_DISK_BUSY_WARN_PERCENT: f64 = 90.0;
pub const DEFAULT_VOLUME_FREE_WARN_PERCENT: f64 = 8.0;
pub const DEFAULT_VOLUME_FREE_MIN_GIB: f64 = 20.0;
pub const DEFAULT_ELEVATED_APPROVAL_THRESHOLD_GIB: f64 = 2.0;
pub const DEFAULT_TEMP_FILE_RETENTION_DAYS: u32 = 7;
pub const DEFAULT_AGENT_HEALTHY_ALL_DISK_GB: f64 = 15.0;
pub const DEFAULT_AGENT_HEALTHY_UNCOMPRESSED_COLD_MB: f64 = 1536.0;
pub const DEFAULT_AGENT_HEALTHY_RECLAIMABLE_SAFE_MB: f64 = 1536.0;
pub const DEFAULT_MAX_IDLE_UNLOAD_SEC: f64 = 600.0;
pub const DEFAULT_TREND_MAX_ROWS: usize = 3072;
pub const DEFAULT_TREND_MIN_INTERVAL_SEC: f64 = 240.0;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ThresholdsCfg {
    pub system_volume_free_healthy_gib: f64,
    pub system_volume_free_critical_gib: f64,
    pub workspace_volume_free_healthy_gib: f64,
    pub wsl_vhdx_healthy_gib: f64,
    pub wsl_guest_healthy_gib: f64,
    pub wsl_dev_healthy_gib: f64,
    pub memory_standby_healthy_gib: f64,
    pub memory_commit_window_minutes: f64,
    pub boot_window_minutes: f64,
    pub boot_core_priv_healthy_gib: f64,
    pub boot_priv_healthy_gib: f64,
    pub nonpaged_pool_warn_gib: f64,
    pub nonpaged_pool_high_gib: f64,
    pub commit_warn_percent: f64,
    pub memory_spike_record_gib: f64,
    pub ghost_commit_min_mib: f64,
    pub ghost_commit_ratio: f64,
    pub dup_worker_min_mib: f64,
    pub dup_worker_fail_mib: f64,
    pub handle_warn_user: u32,
    pub handle_warn_sys: u32,
    pub cpu_warn_percent: f64,
    pub cpu_queue_per_core_warn: f64,
    pub dpc_warn_percent: f64,
    pub hot_proc_percent: f64,
    pub clock_throttle_ratio: f64,
    pub gpu_temp_warn_celsius: f64,
    pub gpu_temp_high_celsius: f64,
    pub vram_warn_percent: f64,
    pub shared_proc_vram_warn_mib: f64,
    pub volume_free_warn_percent: f64,
    pub volume_free_min_gib: f64,
    pub disk_busy_warn_percent: f64,
    pub disk_queue_warn: u32,
    pub disk_latency_warn_ms: f64,
    pub elevated_approval_threshold_gib: f64,
    pub temp_file_retention_days: u32,
    pub crash_dump_min_report_mib: u64,
    pub triage_cleanable_trigger_mib: u64,
    pub rule_default_min_mib: u64,
    pub rule_triggers_gib: BTreeMap<String, f64>,
}

impl ThresholdsCfg {
    #[must_use]
    pub fn resolved_triage_cleanable_trigger_mib(&self) -> u64 {
        or_pos_u64(
            self.triage_cleanable_trigger_mib,
            DEFAULT_TRIAGE_CLEANABLE_TRIGGER_MIB,
        )
    }

    #[must_use]
    pub fn resolved_crash_dump_min_report_mib(&self) -> u64 {
        or_pos_u64(
            self.crash_dump_min_report_mib,
            DEFAULT_CRASH_DUMP_MIN_REPORT_MIB,
        )
    }

    #[must_use]
    pub fn resolved_rule_default_min_mib(&self) -> u64 {
        or_pos_u64(self.rule_default_min_mib, DEFAULT_RULE_DEFAULT_MIN_MIB)
    }

    #[must_use]
    pub fn resolved_temp_file_retention_days(&self) -> i64 {
        i64::from(or_pos_u32(
            self.temp_file_retention_days,
            DEFAULT_TEMP_FILE_RETENTION_DAYS,
        ))
    }

    #[must_use]
    pub fn resolved_elevated_approval_threshold_gib(&self) -> f64 {
        or_pos_f64(
            self.elevated_approval_threshold_gib,
            DEFAULT_ELEVATED_APPROVAL_THRESHOLD_GIB,
        )
    }

    #[must_use]
    pub fn resolved_rule_trigger_gib(&self, key: &str, default_gib: f64) -> f64 {
        self.rule_triggers_gib
            .get(key)
            .copied()
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(default_gib)
    }

    #[must_use]
    pub fn resolved_system_volume_free_healthy_gib(&self) -> f64 {
        or_pos_f64(
            self.system_volume_free_healthy_gib,
            DEFAULT_SYSTEM_VOLUME_FREE_HEALTHY_GIB,
        )
    }

    #[must_use]
    pub fn resolved_system_volume_free_critical_gib(&self) -> f64 {
        or_pos_f64(
            self.system_volume_free_critical_gib,
            DEFAULT_SYSTEM_VOLUME_FREE_CRITICAL_GIB,
        )
    }

    #[must_use]
    pub fn resolved_workspace_volume_free_healthy_gib(&self) -> f64 {
        or_pos_f64(
            self.workspace_volume_free_healthy_gib,
            DEFAULT_WORKSPACE_VOLUME_FREE_HEALTHY_GIB,
        )
    }

    #[must_use]
    pub fn resolved_wsl_vhdx_healthy_gib(&self) -> f64 {
        or_pos_f64(self.wsl_vhdx_healthy_gib, DEFAULT_WSL_VHDX_HEALTHY_GIB)
    }

    #[must_use]
    pub fn resolved_wsl_guest_healthy_gib(&self) -> f64 {
        or_pos_f64(self.wsl_guest_healthy_gib, DEFAULT_WSL_GUEST_HEALTHY_GIB)
    }

    #[must_use]
    pub fn resolved_wsl_dev_healthy_gib(&self) -> f64 {
        or_pos_f64(self.wsl_dev_healthy_gib, DEFAULT_WSL_DEV_HEALTHY_GIB)
    }

    #[must_use]
    pub fn resolved_memory_standby_healthy_gib(&self) -> f64 {
        or_pos_f64(
            self.memory_standby_healthy_gib,
            DEFAULT_MEMORY_STANDBY_HEALTHY_GIB,
        )
    }

    #[must_use]
    pub fn resolved_memory_commit_window_minutes(&self) -> f64 {
        or_pos_f64(
            self.memory_commit_window_minutes,
            DEFAULT_MEMORY_COMMIT_WINDOW_MINUTES,
        )
    }

    #[must_use]
    pub fn resolved_boot_window_minutes(&self) -> f64 {
        or_pos_f64(self.boot_window_minutes, DEFAULT_BOOT_WINDOW_MINUTES)
    }

    #[must_use]
    pub fn resolved_boot_core_priv_healthy_gib(&self) -> f64 {
        or_pos_f64(
            self.boot_core_priv_healthy_gib,
            DEFAULT_BOOT_CORE_PRIV_HEALTHY_GIB,
        )
    }

    #[must_use]
    pub fn resolved_nonpaged_pool_warn_gib(&self) -> f64 {
        or_pos_f64(self.nonpaged_pool_warn_gib, DEFAULT_NONPAGED_POOL_WARN_GIB)
    }

    #[must_use]
    pub fn resolved_nonpaged_pool_high_gib(&self) -> f64 {
        or_pos_f64(self.nonpaged_pool_high_gib, DEFAULT_NONPAGED_POOL_HIGH_GIB)
    }

    #[must_use]
    pub fn resolved_commit_warn_percent(&self) -> f64 {
        or_pos_f64(self.commit_warn_percent, DEFAULT_COMMIT_WARN_PERCENT)
    }

    #[must_use]
    pub fn resolved_ghost_commit_min_mib(&self) -> f64 {
        or_pos_f64(self.ghost_commit_min_mib, DEFAULT_GHOST_COMMIT_MIN_MIB)
    }

    #[must_use]
    pub fn resolved_ghost_commit_ratio(&self) -> f64 {
        or_pos_f64(self.ghost_commit_ratio, DEFAULT_GHOST_COMMIT_RATIO)
    }

    #[must_use]
    pub fn resolved_dup_worker_min_mib(&self) -> f64 {
        or_pos_f64(self.dup_worker_min_mib, DEFAULT_DUP_WORKER_MIN_MIB)
    }

    #[must_use]
    pub fn resolved_dup_worker_fail_mib(&self) -> f64 {
        or_pos_f64(self.dup_worker_fail_mib, DEFAULT_DUP_WORKER_FAIL_MIB)
    }

    #[must_use]
    pub fn resolved_handle_warn_sys(&self) -> u32 {
        or_pos_u32(self.handle_warn_sys, DEFAULT_HANDLE_WARN_SYS)
    }

    #[must_use]
    pub fn resolved_handle_warn_user(&self) -> u32 {
        or_pos_u32(self.handle_warn_user, DEFAULT_HANDLE_WARN_USER)
    }

    #[must_use]
    pub fn resolved_cpu_warn_percent(&self) -> f64 {
        or_pos_f64(self.cpu_warn_percent, DEFAULT_CPU_WARN_PERCENT)
    }

    #[must_use]
    pub fn resolved_cpu_queue_per_core_warn(&self) -> f64 {
        or_pos_f64(
            self.cpu_queue_per_core_warn,
            DEFAULT_CPU_QUEUE_PER_CORE_WARN,
        )
    }

    #[must_use]
    pub fn resolved_dpc_warn_percent(&self) -> f64 {
        or_pos_f64(self.dpc_warn_percent, DEFAULT_DPC_WARN_PERCENT)
    }

    #[must_use]
    pub fn resolved_clock_throttle_ratio(&self) -> f64 {
        or_pos_f64(self.clock_throttle_ratio, DEFAULT_CLOCK_THROTTLE_RATIO)
    }

    #[must_use]
    pub fn resolved_gpu_temp_warn_celsius(&self) -> f64 {
        or_pos_f64(self.gpu_temp_warn_celsius, DEFAULT_GPU_TEMP_WARN_CELSIUS)
    }

    #[must_use]
    pub fn resolved_gpu_temp_high_celsius(&self) -> f64 {
        or_pos_f64(self.gpu_temp_high_celsius, DEFAULT_GPU_TEMP_HIGH_CELSIUS)
    }

    #[must_use]
    pub fn resolved_vram_warn_percent(&self) -> f64 {
        or_pos_f64(self.vram_warn_percent, DEFAULT_VRAM_WARN_PERCENT)
    }

    #[must_use]
    pub fn resolved_disk_queue_warn(&self) -> u32 {
        or_pos_u32(self.disk_queue_warn, DEFAULT_DISK_QUEUE_WARN)
    }

    #[must_use]
    pub fn resolved_disk_latency_warn_ms(&self) -> f64 {
        or_pos_f64(self.disk_latency_warn_ms, DEFAULT_DISK_LATENCY_WARN_MS)
    }

    #[must_use]
    pub fn resolved_disk_busy_warn_percent(&self) -> f64 {
        or_pos_f64(self.disk_busy_warn_percent, DEFAULT_DISK_BUSY_WARN_PERCENT)
    }

    #[must_use]
    pub fn resolved_volume_free_warn_percent(&self) -> f64 {
        or_pos_f64(
            self.volume_free_warn_percent,
            DEFAULT_VOLUME_FREE_WARN_PERCENT,
        )
    }

    #[must_use]
    pub fn resolved_volume_free_min_gib(&self) -> f64 {
        or_pos_f64(self.volume_free_min_gib, DEFAULT_VOLUME_FREE_MIN_GIB)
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
    pub gateway_request_archive_compact_days: u32,
    pub gateway_request_archive_prune_days: u32,
    pub active_session_env_vars: Vec<String>,
    pub ntfs_algorithm: String,
    pub healthy_total_disk_gb: f64,
    pub healthy_all_agents_disk_gb: f64,
    pub healthy_reclaimable_safe_mb: f64,
    pub healthy_uncompressed_cold_mb: f64,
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
