use super::super::*;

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
    pub reconcile_tasks_on_binary_upgrade: bool,
    pub drain_bg_workers_on_deploy: bool,
    pub drain_wait_ms: u64,
    pub verify_runtime_daemon_version: bool,
    pub release_repo_url: String,
    pub elevated_temp_paths: Vec<String>,
    pub elevated_update_paths: Vec<String>,
    pub elevated_gpu_cache_paths: Vec<String>,
}

impl Default for DeployPipelineCfg {
    fn default() -> Self {
        Self {
            uac_timeout_sec: crate::config::catalog::DEFAULT_UAC_BATCH_TIMEOUT_SEC as u32,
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
            reconcile_tasks_on_binary_upgrade: true,
            drain_bg_workers_on_deploy: true,
            drain_wait_ms: 4000,
            verify_runtime_daemon_version: true,
            release_repo_url: String::new(),
            elevated_temp_paths: Vec::new(),
            elevated_update_paths: Vec::new(),
            elevated_gpu_cache_paths: Vec::new(),
        }
    }
}

impl DeployPipelineCfg {
    #[must_use]
    pub fn resolved_uac_timeout_sec(&self) -> u32 {
        or_pos_u32(
            self.uac_timeout_sec,
            crate::config::catalog::DEFAULT_UAC_BATCH_TIMEOUT_SEC as u32,
        )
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
    pub fn resolved_drain_wait_ms(&self) -> u64 {
        or_pos_u64(self.drain_wait_ms, 4000)
    }

    #[must_use]
    pub fn resolved_release_repo_url(&self) -> &str {
        let trimmed = self.release_repo_url.trim();
        if trimmed.is_empty() {
            env!("CARGO_PKG_REPOSITORY")
        } else {
            trimmed
        }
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
            crate::pal::platform_ports()
                .profile
                .elevated_temp_paths()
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
            crate::pal::platform_ports()
                .profile
                .elevated_update_paths()
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            self.elevated_update_paths.clone()
        }
    }

    #[must_use]
    pub fn resolved_elevated_gpu_cache_paths(&self) -> Vec<String> {
        if self.elevated_gpu_cache_paths.is_empty() {
            crate::pal::platform_ports()
                .profile
                .elevated_gpu_cache_paths()
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            self.elevated_gpu_cache_paths.clone()
        }
    }
}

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
        let profile = &crate::pal::platform_ports().profile;
        Self {
            enabled: true,
            check_interval_sec: 10,
            user_reload_event: profile.default_user_reload_event().to_owned(),
            sys_reload_event: profile.default_sys_reload_event().to_owned(),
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
        non_empty_trimmed(
            &self.user_reload_event,
            crate::pal::platform_ports()
                .profile
                .default_user_reload_event(),
        )
    }

    #[must_use]
    pub fn resolved_sys_reload_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_reload_event,
            crate::pal::platform_ports()
                .profile
                .default_sys_reload_event(),
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LedgerCategoryRuleSpec {
    pub pattern: String,
    pub category: String,
    pub enabled: bool,
}

impl Default for LedgerCategoryRuleSpec {
    fn default() -> Self {
        Self {
            pattern: String::new(),
            category: String::new(),
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimePoolsCfg {
    pub regex_pool_max_entries: usize,
    pub io_buffer_size_bytes: usize,
    pub io_buffer_pool_max_slots: usize,
    pub http_session_pool_max_entries: usize,
    pub deploy_hash_threads: usize,
    pub companion_worker_pool_size: usize,
}

impl Default for RuntimePoolsCfg {
    fn default() -> Self {
        Self {
            regex_pool_max_entries: crate::config::catalog::DEFAULT_REGEX_POOL_MAX_ENTRIES,
            io_buffer_size_bytes: crate::config::catalog::DEFAULT_IO_BUF_BYTES,
            io_buffer_pool_max_slots: crate::config::catalog::DEFAULT_IO_BUF_POOL_SLOTS,
            http_session_pool_max_entries:
                crate::config::catalog::DEFAULT_HTTP_SESSION_POOL_MAX_ENTRIES,
            deploy_hash_threads: crate::config::catalog::DEFAULT_DEPLOY_HASH_THREADS,
            companion_worker_pool_size: crate::config::catalog::DEFAULT_COMPANION_WORKER_POOL_SIZE,
        }
    }
}

impl RuntimePoolsCfg {
    #[must_use]
    pub fn resolved_regex_pool_max_entries(&self) -> usize {
        if self.regex_pool_max_entries > 0 {
            self.regex_pool_max_entries.clamp(16, 4096)
        } else {
            crate::config::catalog::DEFAULT_REGEX_POOL_MAX_ENTRIES
        }
    }

    #[must_use]
    pub fn resolved_io_buffer_size_bytes(&self) -> usize {
        if self.io_buffer_size_bytes > 0 {
            self.io_buffer_size_bytes.clamp(4096, 1_048_576)
        } else {
            crate::config::catalog::DEFAULT_IO_BUF_BYTES
        }
    }

    #[must_use]
    pub fn resolved_deploy_hash_threads(&self) -> usize {
        if self.deploy_hash_threads > 0 {
            self.deploy_hash_threads.clamp(1, 16)
        } else {
            crate::config::catalog::DEFAULT_DEPLOY_HASH_THREADS
        }
    }
}

/// Neutral default Windows inbox storage controller allowlist for NVMe protocol IOCTLs.
/// Excludes third-party RAID/VMD controllers (e.g. `iaStorVD`) known to hang or BSOD 0x139.
pub const DEFAULT_ALLOWED_NVME_PROTOCOL_DRIVERS: &[&str] = &["stornvme"];
/// Neutral default Windows inbox storage controller allowlist for temperature IOCTLs.
pub const DEFAULT_ALLOWED_STORAGE_TEMP_DRIVERS: &[&str] =
    &["stornvme", "storahci", "atapi", "usbstor", "uaspstor"];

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
    /// Config-driven allowlist for raw NVMe protocol IOCTLs; empty uses neutral inbox defaults.
    pub allowed_nvme_protocol_drivers: Vec<String>,
    /// Config-driven allowlist for storage temperature IOCTLs; empty uses neutral inbox defaults.
    pub allowed_storage_temp_drivers: Vec<String>,
    /// Skip invasive dGPU telemetry polling when PnP reports low-power sleep (`D1..=D3`).
    pub skip_sleeping_dgpu_probes: bool,
    /// Minimum span (seconds) required before flagging a monotonic resource-leak trend.
    pub leak_min_span_sec: u64,
    /// Minimum OLS `R^2` in basis points (`8000` = `0.80`) for leak-trend detection.
    pub leak_min_r_squared_bp: u32,
    /// Minimum baseline handle count before tracking a process for sustained handle growth.
    pub leak_handle_min_baseline: u64,
    /// Immediate extreme handle-count alert ceiling for non-System processes.
    pub leak_handle_extreme_threshold: u64,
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
            allowed_nvme_protocol_drivers: Vec::new(),
            allowed_storage_temp_drivers: Vec::new(),
            skip_sleeping_dgpu_probes: true,
            leak_min_span_sec: 600,
            leak_min_r_squared_bp: 8_000,
            leak_handle_min_baseline: 1_000,
            leak_handle_extreme_threshold: 100_000,
        }
    }
}

impl HardwareGuardCfg {
    #[must_use]
    pub fn resolved_nvme_protocol_drivers(&self) -> Vec<&str> {
        if self.allowed_nvme_protocol_drivers.is_empty() {
            DEFAULT_ALLOWED_NVME_PROTOCOL_DRIVERS.to_vec()
        } else {
            self.allowed_nvme_protocol_drivers
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect()
        }
    }

    #[must_use]
    pub fn resolved_storage_temp_drivers(&self) -> Vec<&str> {
        if self.allowed_storage_temp_drivers.is_empty() {
            DEFAULT_ALLOWED_STORAGE_TEMP_DRIVERS.to_vec()
        } else {
            self.allowed_storage_temp_drivers
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect()
        }
    }

    #[must_use]
    pub fn resolved_leak_trend_policy(&self) -> maint_primitives::LeakTrendPolicy {
        maint_primitives::LeakTrendPolicy {
            min_span_ms: self.leak_min_span_sec.max(60).saturating_mul(1_000),
            bucket_count: 5,
            min_r_squared_bp: self.leak_min_r_squared_bp.clamp(1, 10_000),
            min_rise_abs: self.leak_handle_min_baseline.max(1),
            min_rise_ratio_bp: 5_000,
        }
    }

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
        if self.leak_min_span_sec < 60 {
            return Err(MaintError::InvalidConfig(format!(
                "hardware_guard.leak_min_span_sec must be >= 60 (got {})",
                self.leak_min_span_sec
            )));
        }
        if !(1..=10_000).contains(&self.leak_min_r_squared_bp) {
            return Err(MaintError::InvalidConfig(format!(
                "hardware_guard.leak_min_r_squared_bp must be in 1..=10000 (got {})",
                self.leak_min_r_squared_bp
            )));
        }
        if self.leak_handle_extreme_threshold < self.leak_handle_min_baseline {
            return Err(MaintError::InvalidConfig(format!(
                "hardware_guard.leak_handle_extreme_threshold ({}) must be >= leak_handle_min_baseline ({})",
                self.leak_handle_extreme_threshold, self.leak_handle_min_baseline
            )));
        }
        Ok(())
    }
}
