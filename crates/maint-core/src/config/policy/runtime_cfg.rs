use super::network_profile_cfg::non_empty_trimmed;
use super::*;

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
    pub task_watch_interval_sec: u64,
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
            user_daemon_task_name: crate::config::catalog::TASK_PATH_RUNTIME_GOVERNOR.to_owned(),
            task_watch_interval_sec: 60,
        }
    }
}

impl DaemonScheduleCfg {
    /// Compute the adaptive governor cadence during the early cold-boot spike window.
    #[must_use]
    pub fn compute_boot_adaptive_interval_sec(
        boot_spike_win_sec: u64,
        up_sec_now: u64,
        boot_spike_iv: u64,
        recommended_sec: u64,
    ) -> u64 {
        if boot_spike_win_sec > 0 && up_sec_now <= boot_spike_win_sec {
            if up_sec_now <= 300 {
                boot_spike_iv.min(recommended_sec)
            } else {
                boot_spike_iv.saturating_mul(3).min(recommended_sec)
            }
        } else {
            recommended_sec
        }
    }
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

    #[must_use]
    pub fn resolved_task_watch_interval_sec(&self) -> u64 {
        or_pos_u64(self.task_watch_interval_sec, 60).clamp(15, 3600)
    }
}

pub const DEFAULT_USN_NOISE_SUBSTRINGS: &[&str] = &[
    r"\appdata\local\temp",
    r"\windows\temp",
    r"\windows\prefetch",
    r"\cache_data",
    r"\gpucache",
    r"\dawngraphitecache",
    r"\dawnwebgpucache",
    r"\shadercache",
    r"\code cache",
];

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
    pub usn_noise_substrings: Vec<String>,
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
            usn_noise_substrings: DEFAULT_USN_NOISE_SUBSTRINGS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

impl ScanZoneCfg {
    /// Normalize configured USN dirty-prefix transient noise substrings to lowercase non-empty tokens.
    #[must_use]
    pub fn resolved_usn_noise_substrings(&self) -> Vec<String> {
        self.usn_noise_substrings
            .iter()
            .filter_map(|s| {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_ascii_lowercase())
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryBridgeCfg {
    pub enabled: Option<bool>,
    pub kind: String,
    pub script_path: String,
    pub python_bin: String,
    pub timeout_sec: u64,
    pub min_signal_score: u32,
    pub max_insert_per_run: usize,
    pub projects_dir: String,
    pub core_repos: Vec<String>,
    pub noise_keywords: Vec<String>,
}

impl Default for MemoryBridgeCfg {
    fn default() -> Self {
        Self {
            enabled: None,
            kind: String::new(),
            script_path: String::new(),
            python_bin: "python".to_owned(),
            timeout_sec: 30,
            min_signal_score: 0,
            max_insert_per_run: 0,
            projects_dir: String::new(),
            core_repos: Vec::new(),
            noise_keywords: Vec::new(),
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
    pub parser: Option<crate::config::session_cfg::AgentParserSpec>,
    pub compression: Option<crate::config::session_cfg::AgentTierPolicySpec>,
    pub reclaim_rules: Vec<crate::config::session_cfg::SessionReclaimRuleSpec>,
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
    pub reconcile_tasks_on_binary_upgrade: bool,
    pub drain_bg_workers_on_deploy: bool,
    pub drain_wait_ms: u64,
    pub verify_runtime_daemon_version: bool,
    pub release_repo_url: String,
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
            rollback_keep_generations: 2,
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
            crate::config::catalog::DEFAULT_ELEVATED_TEMP_PATHS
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
            crate::config::catalog::DEFAULT_ELEVATED_UPDATE_PATHS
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
            crate::config::catalog::DEFAULT_ELEVATED_NVIDIA_PATHS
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
            user_reload_event: crate::config::catalog::DEFAULT_USER_RELOAD_EVENT.to_owned(),
            sys_reload_event: crate::config::catalog::DEFAULT_SYS_RELOAD_EVENT.to_owned(),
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
            crate::config::catalog::DEFAULT_USER_RELOAD_EVENT,
        )
    }

    #[must_use]
    pub fn resolved_sys_reload_event(&self) -> &str {
        non_empty_trimmed(
            &self.sys_reload_event,
            crate::config::catalog::DEFAULT_SYS_RELOAD_EVENT,
        )
    }
}

/// Config-driven GC/Clean ledger title/path category mapping rule (`policy.custom_ledger_category_rules`).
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

/// Optional lifecycle health-monitoring and auto-recovery policy for a scheduled task.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TaskHealthPolicyCfg {
    pub enabled: bool,
    /// Maximum allowed silence since last run before flagging overdue (0 disables check).
    pub expected_max_interval_sec: u64,
    /// Maximum allowed duration in Running state before flagging stuck timeout (0 disables check).
    pub max_running_sec: u64,
    /// Exit codes besides `0` treated as healthy completion.
    pub allowed_exit_codes: Vec<i32>,
    /// Automatically re-trigger task via COM when an unexpected failure exit code is observed.
    pub restart_on_failure: bool,
    /// Circuit-breaker cap for consecutive auto-restarts.
    pub max_consecutive_failures: u32,
    /// Minimum cooldown seconds between auto-restart attempts.
    pub restart_cooldown_sec: u64,
}

impl Default for TaskHealthPolicyCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            expected_max_interval_sec: 0,
            max_running_sec: 0,
            allowed_exit_codes: Vec::new(),
            restart_on_failure: false,
            max_consecutive_failures: 3,
            restart_cooldown_sec: 120,
        }
    }
}

impl TaskHealthPolicyCfg {
    #[must_use]
    pub fn is_exit_code_allowed(&self, code: i32) -> bool {
        code == 0 || self.allowed_exit_codes.contains(&code)
    }

    pub fn validate(&self, label: &str) -> Result<()> {
        if self.restart_on_failure && self.restart_cooldown_sec < 30 {
            return Err(MaintError::InvalidConfig(format!(
                "{label}.health_check.restart_cooldown_sec must be >= 30 when restart_on_failure=true (got {})",
                self.restart_cooldown_sec
            )));
        }
        Ok(())
    }
}

fn is_valid_hms(raw: &str) -> bool {
    let t = raw.trim();
    let mut parts = t.split(':');
    let (Some(h), Some(m), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if h.len() != 2 || m.len() != 2 || s.len() != 2 {
        return false;
    }
    let (Ok(hh), Ok(mm), Ok(ss)) = (h.parse::<u8>(), m.parse::<u8>(), s.parse::<u8>()) else {
        return false;
    };
    hh < 24 && mm < 60 && ss < 60
}

fn is_valid_day_of_week(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "sunday" | "monday" | "tuesday" | "wednesday" | "thursday" | "friday" | "saturday"
    )
}

/// Validate Task Scheduler ISO-8601 duration strings (`P[nD][T[nH][nM][nS]]`, e.g. `PT0S`, `PT15M`, `P1D`).
#[must_use]
pub fn is_valid_iso8601_duration(raw: &str, allow_zero: bool) -> bool {
    let t = raw.trim();
    let Some(rest) = t.strip_prefix('P') else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let (date_part, time_part) = match rest.split_once('T') {
        Some((d, tm)) => (d, Some(tm)),
        None => (rest, None),
    };
    let mut saw_unit = false;
    let mut nonzero = false;
    let parse_segments = |seg: &str, allowed_units: &[u8]| -> Option<(bool, bool)> {
        let mut idx = 0usize;
        let mut last_unit_rank = 0usize;
        let mut any_unit = false;
        let mut any_nz = false;
        let b = seg.as_bytes();
        while idx < b.len() {
            let num_start = idx;
            while idx < b.len() && b[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == num_start || idx >= b.len() {
                return None;
            }
            let num_val = seg[num_start..idx].parse::<u64>().ok()?;
            let unit = b[idx];
            idx += 1;
            let rank = allowed_units.iter().position(|&u| u == unit)?;
            if any_unit && rank <= last_unit_rank {
                return None;
            }
            last_unit_rank = rank;
            any_unit = true;
            if num_val > 0 {
                any_nz = true;
            }
        }
        Some((any_unit, any_nz))
    };
    if !date_part.is_empty() {
        let Some((u, nz)) = parse_segments(date_part, b"D") else {
            return false;
        };
        saw_unit |= u;
        nonzero |= nz;
    }
    if let Some(tm) = time_part {
        if tm.is_empty() {
            return false;
        }
        let Some((u, nz)) = parse_segments(tm, b"HMS") else {
            return false;
        };
        saw_unit |= u;
        nonzero |= nz;
    }
    saw_unit && (allow_zero || nonzero)
}

/// Declarative template for a windowless Windows Scheduled Task managed by `maint tasks`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScheduledTaskTemplateSpec {
    pub id: String,
    pub task_path: String,
    pub description: String,
    pub target_binary: String,
    pub arguments: String,
    pub working_dir: String,
    pub highest_run_level: bool,
    pub trigger_kind: String,
    pub time_hms: String,
    pub day_of_week: String,
    pub delay_iso: Option<String>,
    pub repetition_interval_iso: Option<String>,
    pub repetition_duration_iso: Option<String>,
    pub execution_time_limit_iso: Option<String>,
    pub restart_on_failure_count: u8,
    pub restart_on_failure_interval_iso: Option<String>,
    pub start_when_available: Option<bool>,
    pub disallow_start_if_on_batteries: Option<bool>,
    pub include_network_profile_event: bool,
    pub enabled: bool,
    pub health_check: TaskHealthPolicyCfg,
    /// Optional third-party task flag (`true` prevents missing/disabled optional tasks from degrading host audit).
    #[serde(default)]
    pub optional: bool,
    /// Owning application/extension identifier for grouping and isolation (e.g. `qq-agent-stack`).
    #[serde(default)]
    pub owner: String,
    /// Dedicated component log channel override (defaults to `ext-task:<id>` for custom tasks).
    #[serde(default)]
    pub log_component: String,
    /// Optional upstream dependencies checked before task execution/watch recovery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<crate::lifecycle::DependencySpec>,
    /// Unified circuit breaker policy for monitored task restarts.
    #[serde(default)]
    pub circuit_breaker: crate::lifecycle::CircuitBreakerPolicyCfg,
}

impl Default for ScheduledTaskTemplateSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            task_path: String::new(),
            description: String::new(),
            target_binary: crate::config::catalog::BIN_MAINTD_USER_EXE.to_owned(),
            arguments: String::new(),
            working_dir: String::new(),
            highest_run_level: false,
            trigger_kind: "logon".to_owned(),
            time_hms: "04:00:00".to_owned(),
            day_of_week: "Sunday".to_owned(),
            delay_iso: None,
            repetition_interval_iso: None,
            repetition_duration_iso: None,
            execution_time_limit_iso: None,
            restart_on_failure_count: 0,
            restart_on_failure_interval_iso: None,
            start_when_available: None,
            disallow_start_if_on_batteries: None,
            include_network_profile_event: false,
            enabled: true,
            health_check: TaskHealthPolicyCfg::default(),
            optional: false,
            owner: String::new(),
            log_component: String::new(),
            depends_on: Vec::new(),
            circuit_breaker: crate::lifecycle::CircuitBreakerPolicyCfg::default(),
        }
    }
}

impl ScheduledTaskTemplateSpec {
    #[must_use]
    pub fn resolved_owner(&self) -> &str {
        let o = self.owner.trim();
        if o.is_empty() {
            "custom"
        } else {
            o
        }
    }

    /// Resolve whether this template targets an internal `maint*` core binary vs a third-party executable.
    #[must_use]
    pub fn is_third_party_task(&self) -> bool {
        let tb = self.target_binary.trim().to_ascii_lowercase();
        let core_bin = tb.is_empty()
            || tb.ends_with("maint.exe")
            || tb.ends_with("maintd-user.exe")
            || tb.ends_with("maintd-sys.exe");
        !core_bin || !self.owner.trim().is_empty() || !self.log_component.trim().is_empty()
    }

    #[must_use]
    pub fn resolved_log_component(&self) -> String {
        let custom = self.log_component.trim();
        if !custom.is_empty() {
            return custom.to_owned();
        }
        if self.is_third_party_task() {
            format!("ext-task:{}", self.id.trim())
        } else {
            "maintd-user".to_owned()
        }
    }

    #[must_use]
    pub fn resolved_log_file_stem(&self) -> String {
        let o = self.owner.trim();
        if !o.is_empty() {
            o.to_owned()
        } else {
            format!("task-{}", self.id.trim())
        }
    }

    /// Validate task template schema, trigger values, safe task path, and health policy bounds.
    pub fn validate(&self, allow_microsoft_prefix: bool) -> Result<()> {
        if !crate::rules::is_valid_registry_id(&self.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid tasks_catalog task id `{}` (allowed: [A-Za-z0-9_-])",
                self.id
            )));
        }
        let tp = self.task_path.trim();
        if tp.is_empty() || !tp.starts_with('\\') || tp.ends_with('\\') {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`].task_path must start with '\\' and have a non-empty task name (got '{}')",
                self.id, self.task_path
            )));
        }
        if tp.contains("..")
            || tp.contains('/')
            || tp
                .chars()
                .any(|c| matches!(c, '<' | '>' | '"' | '*' | '?' | '|') || c.is_control())
        {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`].task_path contains invalid path characters: '{}'",
                self.id, self.task_path
            )));
        }
        if !allow_microsoft_prefix && tp.to_ascii_lowercase().starts_with(r"\microsoft\") {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`].task_path cannot target protected \\Microsoft\\ namespace",
                self.id
            )));
        }
        if self.target_binary.contains(['\r', '\n', '\0'])
            || self.arguments.contains(['\r', '\n', '\0'])
            || self.working_dir.contains(['\r', '\n', '\0'])
        {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`] command/arguments/working_dir contains control characters",
                self.id
            )));
        }
        let kind = self.trigger_kind.trim().to_ascii_lowercase();
        if !matches!(
            kind.as_str(),
            "logon" | "daily" | "weekly" | "interval" | "boot" | "idle"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`].trigger_kind must be logon|daily|weekly|interval|boot|idle (got '{}')",
                self.id, self.trigger_kind
            )));
        }
        if (matches!(kind.as_str(), "daily" | "weekly")
            || (!self.time_hms.trim().is_empty() && kind == "interval"))
            && !is_valid_hms(&self.time_hms)
        {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`].time_hms must be HH:MM:SS (got '{}')",
                self.id, self.time_hms
            )));
        }
        if kind == "weekly" && !is_valid_day_of_week(&self.day_of_week) {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`].day_of_week invalid: '{}'",
                self.id, self.day_of_week
            )));
        }
        if kind == "interval" {
            let iv = self
                .repetition_interval_iso
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            if iv.is_empty() || !is_valid_iso8601_duration(iv, false) {
                return Err(MaintError::InvalidConfig(format!(
                    "tasks_catalog[`{}`] with trigger_kind='interval' requires non-zero ISO-8601 repetition_interval_iso (e.g. 'PT15M')",
                    self.id
                )));
            }
        }
        for (fname, val, allow_zero) in [
            ("delay_iso", self.delay_iso.as_deref(), true),
            (
                "repetition_interval_iso",
                self.repetition_interval_iso.as_deref(),
                false,
            ),
            (
                "repetition_duration_iso",
                self.repetition_duration_iso.as_deref(),
                false,
            ),
            (
                "execution_time_limit_iso",
                self.execution_time_limit_iso.as_deref(),
                true,
            ),
            (
                "restart_on_failure_interval_iso",
                self.restart_on_failure_interval_iso.as_deref(),
                false,
            ),
        ] {
            if let Some(raw) = val.map(str::trim).filter(|s| !s.is_empty()) {
                if !is_valid_iso8601_duration(raw, allow_zero) {
                    return Err(MaintError::InvalidConfig(format!(
                        "tasks_catalog[`{}`].{fname} invalid ISO-8601 duration: '{raw}'",
                        self.id
                    )));
                }
            }
        }
        self.health_check
            .validate(&format!("tasks_catalog[`{}`]", self.id))?;
        if self.owner.contains(['\r', '\n', '\0', '/', '\\']) || self.owner.contains("..") {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`].owner contains invalid path characters",
                self.id
            )));
        }
        if self.log_component.contains(['\r', '\n', '\0', '/', '\\'])
            || self.log_component.contains("..")
        {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`].log_component contains invalid path characters",
                self.id
            )));
        }
        self.circuit_breaker
            .validate(&format!("tasks_catalog[`{}`]", self.id))?;
        Ok(())
    }
}

impl crate::lifecycle::ManagedResourceSpec for ScheduledTaskTemplateSpec {
    fn unit_id(&self) -> &str {
        &self.id
    }

    fn resource_kind(&self) -> crate::lifecycle::ManagedResourceKind {
        crate::lifecycle::ManagedResourceKind::ScheduledTask
    }

    fn unit_owner(&self) -> &str {
        self.resolved_owner()
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn spec_fingerprint(&self) -> u64 {
        let bytes = serde_json::to_string(self).unwrap_or_default();
        crate::sync::sha256_bytes_raw(bytes.as_bytes())
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .map_or(0, u64::from_le_bytes)
    }

    fn unit_dependencies(&self) -> &[crate::lifecycle::DependencySpec] {
        &self.depends_on
    }

    fn circuit_policy(&self) -> crate::lifecycle::CircuitBreakerPolicyCfg {
        let mut pol = self.circuit_breaker;
        if self.health_check.enabled && self.health_check.max_consecutive_failures > 0 {
            pol.failure_threshold = self.health_check.max_consecutive_failures;
        }
        if self.health_check.restart_cooldown_sec >= 30 {
            pol.cooldown_base_sec = self.health_check.restart_cooldown_sec;
        }
        pol
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TasksCatalogCfg {
    pub specs: Vec<ScheduledTaskTemplateSpec>,
    /// Site-local task additions/overrides merged on top of built-in `specs` by `task_path`.
    pub custom_specs: Vec<ScheduledTaskTemplateSpec>,
}

impl TasksCatalogCfg {
    /// Validate built-in `specs` and site-local `custom_specs` (unique `id` and `task_path` in `custom_specs`).
    pub fn validate(&self) -> Result<()> {
        for spec in &self.specs {
            spec.validate(false)?;
        }
        let mut seen_custom_ids = std::collections::BTreeSet::new();
        let mut seen_custom_paths = std::collections::BTreeSet::new();
        for spec in &self.custom_specs {
            spec.validate(false)?;
            if !seen_custom_ids.insert(spec.id.trim().to_ascii_lowercase()) {
                return Err(MaintError::InvalidConfig(format!(
                    "duplicate tasks_catalog.custom_specs[].id `{}`",
                    spec.id
                )));
            }
            if !seen_custom_paths.insert(spec.task_path.trim().to_ascii_lowercase()) {
                return Err(MaintError::InvalidConfig(format!(
                    "duplicate tasks_catalog.custom_specs[].task_path `{}`",
                    spec.task_path
                )));
            }
        }
        Ok(())
    }
}

impl Default for TasksCatalogCfg {
    fn default() -> Self {
        use crate::config::catalog::{
            BIN_MAINTD_SYS_EXE, BIN_MAINTD_USER_EXE, TASK_PATH_BOOT_MEM_PROBE, TASK_PATH_DOH_GUARD,
            TASK_PATH_JUNK_SCAN, TASK_PATH_RUNTIME_GOVERNOR, TASK_PATH_RUST_WORKER_GC,
        };
        Self {
            specs: vec![
                ScheduledTaskTemplateSpec {
                    id: "runtime_governor".to_owned(),
                    task_path: TASK_PATH_RUNTIME_GOVERNOR.to_owned(),
                    description: "Windowless Medium-IL RuntimeGovernor & TZ/Proxy Cascade daemon"
                        .to_owned(),
                    target_binary: BIN_MAINTD_USER_EXE.to_owned(),
                    arguments: String::new(),
                    highest_run_level: false,
                    trigger_kind: "logon".to_owned(),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: "boot_mem_probe".to_owned(),
                    task_path: TASK_PATH_BOOT_MEM_PROBE.to_owned(),
                    description: "Windowless cold-boot memory & startup spike probe (Logon+3m)"
                        .to_owned(),
                    target_binary: BIN_MAINTD_USER_EXE.to_owned(),
                    arguments: "--bg-exec audit --scope Quick --no-wsl --quiet".to_owned(),
                    highest_run_level: false,
                    trigger_kind: "logon".to_owned(),
                    delay_iso: Some("PT3M".to_owned()),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: "rust_worker_gc".to_owned(),
                    task_path: TASK_PATH_RUST_WORKER_GC.to_owned(),
                    description: "Windowless daily low-risk LZX/orphan AutoGC worker".to_owned(),
                    target_binary: BIN_MAINTD_USER_EXE.to_owned(),
                    arguments: "--bg-exec autogc --auto-compact-cold --skip-context-audit"
                        .to_owned(),
                    highest_run_level: false,
                    trigger_kind: "daily".to_owned(),
                    time_hms: "04:00:00".to_owned(),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: "junk_scan".to_owned(),
                    task_path: TASK_PATH_JUNK_SCAN.to_owned(),
                    description: "Windowless weekly full host health audit".to_owned(),
                    target_binary: BIN_MAINTD_USER_EXE.to_owned(),
                    arguments: "--bg-exec audit --scope Full --quiet".to_owned(),
                    highest_run_level: false,
                    trigger_kind: "weekly".to_owned(),
                    time_hms: "06:00:00".to_owned(),
                    day_of_week: "Sunday".to_owned(),
                    ..Default::default()
                },
                ScheduledTaskTemplateSpec {
                    id: "dns_doh_guard".to_owned(),
                    task_path: TASK_PATH_DOH_GUARD.to_owned(),
                    description: "Windowless High-IL DoH wakeup on logon and network change"
                        .to_owned(),
                    target_binary: BIN_MAINTD_SYS_EXE.to_owned(),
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
                    target_binary: BIN_MAINTD_SYS_EXE.to_owned(),
                    arguments: String::new(),
                    highest_run_level: true,
                    trigger_kind: "logon".to_owned(),
                    delay_iso: Some("PT20S".to_owned()),
                    ..Default::default()
                },
            ],
            custom_specs: Vec::new(),
        }
    }
}

/// Declarative HTTP + JSON semantic keep-alive probe attached to a [`CompanionSupervisorSpec`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CompanionLivenessProbeSpec {
    pub id: String,
    pub url: String,
    pub method: String,
    pub bearer_token_env: String,
    pub env_file: String,
    pub timeout_ms: u64,
    pub interval_sec: u64,
    pub expected_status: u16,
    /// RFC 6901 JSON Pointer -> expected JSON value assertions (e.g. `"/retcode": 0`, `"/data/online": true`).
    pub json_equals: std::collections::BTreeMap<String, serde_json::Value>,
    pub unhealthy_threshold: u32,
    pub recovery_cooldown_sec: u64,
    /// Optional targeted recovery command (e.g., sub-service restart); falls back to companion `stop_command` + `start_command`.
    pub recover_command: String,
    pub recover_arguments: String,
    pub allow_non_loopback: bool,
}

impl Default for CompanionLivenessProbeSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            url: String::new(),
            method: "GET".to_owned(),
            bearer_token_env: String::new(),
            env_file: String::new(),
            timeout_ms: 3000,
            interval_sec: 120,
            expected_status: 200,
            json_equals: std::collections::BTreeMap::new(),
            unhealthy_threshold: 2,
            recovery_cooldown_sec: 300,
            recover_command: String::new(),
            recover_arguments: String::new(),
            allow_non_loopback: false,
        }
    }
}

impl CompanionLivenessProbeSpec {
    #[must_use]
    pub fn resolved_timeout_ms(&self) -> u64 {
        or_pos_u64(self.timeout_ms, 3000).clamp(300, 15_000)
    }

    #[must_use]
    pub fn resolved_interval_sec(&self) -> u64 {
        or_pos_u64(self.interval_sec, 120).clamp(15, 3600)
    }

    #[must_use]
    pub fn resolved_expected_status(&self) -> u16 {
        if self.expected_status == 0 {
            200
        } else {
            self.expected_status
        }
    }

    #[must_use]
    pub fn resolved_unhealthy_threshold(&self) -> u32 {
        if self.unhealthy_threshold == 0 {
            2
        } else {
            self.unhealthy_threshold.clamp(1, 20)
        }
    }

    #[must_use]
    pub fn resolved_recovery_cooldown_sec(&self) -> u64 {
        or_pos_u64(self.recovery_cooldown_sec, 300).clamp(30, 86_400)
    }

    #[must_use]
    pub fn resolved_method(&self) -> &str {
        if self.method.trim().eq_ignore_ascii_case("POST") {
            "POST"
        } else {
            "GET"
        }
    }

    #[must_use]
    pub fn is_loopback_url(raw_url: &str) -> bool {
        let lower = raw_url.trim().to_ascii_lowercase();
        let after_scheme = lower
            .strip_prefix("http://")
            .or_else(|| lower.strip_prefix("https://"))
            .unwrap_or("");
        let host_port = after_scheme.split('/').next().unwrap_or("");
        if host_port.starts_with("[::1]") {
            return true;
        }
        let host = host_port.split(':').next().unwrap_or("");
        host == "127.0.0.1" || host == "localhost"
    }

    pub fn validate(&self, comp_id: &str) -> Result<()> {
        if !crate::rules::is_valid_registry_id(&self.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid companion_supervisors[`{comp_id}`].liveness_checks[].id `{}`",
                self.id
            )));
        }
        let u = self.url.trim();
        let u_low = u.to_ascii_lowercase();
        if !(u_low.starts_with("http://") || u_low.starts_with("https://")) {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{comp_id}`].liveness_checks[`{}`].url must start with http:// or https://",
                self.id
            )));
        }
        if !self.allow_non_loopback && !Self::is_loopback_url(u) {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{comp_id}`].liveness_checks[`{}`].url targets non-loopback host without allow_non_loopback=true",
                self.id
            )));
        }
        let m = self.method.trim();
        if !m.is_empty() && !m.eq_ignore_ascii_case("GET") && !m.eq_ignore_ascii_case("POST") {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{comp_id}`].liveness_checks[`{}`].method must be GET or POST",
                self.id
            )));
        }
        if self.expected_status != 0 && !(100..=599).contains(&self.expected_status) {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{comp_id}`].liveness_checks[`{}`].expected_status out of range (100..=599)",
                self.id
            )));
        }
        for ptr in self.json_equals.keys() {
            if !ptr.starts_with('/') {
                return Err(MaintError::InvalidConfig(format!(
                    "companion_supervisors[`{comp_id}`].liveness_checks[`{}`].json_equals key `{ptr}` must be an RFC 6901 JSON Pointer starting with '/'",
                    self.id
                )));
            }
        }
        if self.env_file.contains("..")
            || self.env_file.contains(['\r', '\n', '\0'])
            || self.recover_command.contains(['\r', '\n', '\0'])
            || self.recover_arguments.contains(['\r', '\n', '\0'])
        {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{comp_id}`].liveness_checks[`{}`] contains unsafe path/control characters",
                self.id
            )));
        }
        Ok(())
    }
}

/// Bounded log retention rule for third-party application log globs (`maint companion logs --prune`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppLogRetentionCfg {
    pub enabled: bool,
    pub keep_latest_files: usize,
    pub max_age_days: u32,
}

impl Default for AppLogRetentionCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            keep_latest_files: 10,
            max_age_days: 7,
        }
    }
}

impl AppLogRetentionCfg {
    #[must_use]
    pub fn resolved_keep_latest_files(&self) -> usize {
        self.keep_latest_files.clamp(1, 200)
    }

    #[must_use]
    pub fn resolved_max_age_days(&self) -> u32 {
        if self.max_age_days == 0 {
            7
        } else {
            self.max_age_days.clamp(1, 365)
        }
    }
}

/// Opt-in declarative source/config hot-reload watcher hosted inside `maintd-user`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CompanionWatchReloadCfg {
    pub enabled: bool,
    pub watch_paths: Vec<String>,
    pub include_extensions: Vec<String>,
    pub ignore_dirs: Vec<String>,
    pub debounce_sec: u64,
    pub poll_interval_sec: u64,
    pub auto_pause_ttl_sec: u64,
    pub validate_json: bool,
    pub preflight_command: String,
    pub preflight_arguments: String,
    pub reload_command: String,
    pub reload_arguments: String,
}

impl Default for CompanionWatchReloadCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            watch_paths: Vec::new(),
            include_extensions: vec![
                ".py".to_owned(),
                ".json".to_owned(),
                ".yaml".to_owned(),
                ".yml".to_owned(),
            ],
            ignore_dirs: vec![
                "__pycache__".to_owned(),
                ".venv".to_owned(),
                ".git".to_owned(),
                "node_modules".to_owned(),
                "target".to_owned(),
            ],
            debounce_sec: 8,
            poll_interval_sec: 3,
            auto_pause_ttl_sec: 300,
            validate_json: true,
            preflight_command: String::new(),
            preflight_arguments: String::new(),
            reload_command: String::new(),
            reload_arguments: String::new(),
        }
    }
}

impl CompanionWatchReloadCfg {
    #[must_use]
    pub fn resolved_debounce_sec(&self) -> u64 {
        self.debounce_sec.clamp(2, 120)
    }

    #[must_use]
    pub fn resolved_poll_interval_sec(&self) -> u64 {
        self.poll_interval_sec.clamp(2, 60)
    }

    #[must_use]
    pub fn resolved_auto_pause_ttl_sec(&self) -> u64 {
        if self.auto_pause_ttl_sec == 0 {
            300
        } else {
            self.auto_pause_ttl_sec.clamp(30, 86_400)
        }
    }

    pub fn validate(&self, comp_id: &str) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.watch_paths.is_empty() {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{comp_id}`].watch_reload.watch_paths cannot be empty when enabled"
            )));
        }
        for wp in &self.watch_paths {
            let clean = wp.trim();
            if clean.is_empty() || clean.contains("..") || clean.contains(['\r', '\n', '\0']) {
                return Err(MaintError::InvalidConfig(format!(
                    "companion_supervisors[`{comp_id}`].watch_reload.watch_paths invalid: {wp}"
                )));
            }
        }
        for raw_c in [&self.preflight_command, &self.reload_command] {
            if raw_c.contains(['\r', '\n', '\0']) {
                return Err(MaintError::InvalidConfig(format!(
                    "companion_supervisors[`{comp_id}`].watch_reload command contains control chars"
                )));
            }
        }
        Ok(())
    }
}

/// Optional Win32 Job Object containment & timeout settings for companion child commands.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProcessIsolationCfg {
    /// Attach spawned start/stop/recovery commands to a tracked Win32 Job Object.
    pub use_job_object: bool,
    /// When `true` alongside `stop_on_daemon_exit`, attach `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    /// Must remain `false` for zero-downtime live companions across `maint deploy` daemon restarts.
    pub kill_on_daemon_exit: bool,
    /// Optional memory commit ceiling in MiB enforced per job when `use_job_object = true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_mb: Option<u64>,
    /// Optional CPU rate percentage cap (`1..=100`) enforced when `use_job_object = true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_rate_pct: Option<u32>,
    /// Timeout in seconds for spawned companion lifecycle/reload worker commands (`0` => default 120s).
    pub execution_timeout_sec: u64,
}

impl Default for ProcessIsolationCfg {
    fn default() -> Self {
        Self {
            use_job_object: true,
            kill_on_daemon_exit: false,
            memory_limit_mb: None,
            cpu_rate_pct: None,
            execution_timeout_sec: 120,
        }
    }
}

impl ProcessIsolationCfg {
    #[must_use]
    pub fn resolved_execution_timeout_sec(&self) -> u64 {
        or_pos_u64(self.execution_timeout_sec, 120).clamp(10, 1800)
    }

    pub fn validate(&self, comp_id: &str) -> Result<()> {
        if let Some(pct) = self.cpu_rate_pct {
            if pct == 0 || pct > 100 {
                return Err(MaintError::InvalidConfig(format!(
                    "companion_supervisors[`{comp_id}`].isolation.cpu_rate_pct must be 1..=100 (got {pct})"
                )));
            }
        }
        if let Some(mem) = self.memory_limit_mb {
            if mem < 16 {
                return Err(MaintError::InvalidConfig(format!(
                    "companion_supervisors[`{comp_id}`].isolation.memory_limit_mb must be >= 16 (got {mem})"
                )));
            }
        }
        Ok(())
    }
}

/// Declarative dependency-coupled companion service supervisor managed by `maintd-user` and `maint companion`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CompanionSupervisorSpec {
    pub id: String,
    pub enabled: bool,
    pub dep_host: String,
    pub dep_port: u16,
    pub dep_process_name: String,
    pub dep_probe_timeout_ms: u64,
    /// `"auto"` (use kernel TCP listener table for loopback readiness ports), `"listen_socket"`, or `"tcp_connect"`.
    pub probe_mode: String,
    /// Consecutive unhealthy probes required before spawning `start_command` (0 => default 3).
    pub unhealthy_threshold: u32,
    /// Probe cadence in seconds for `maintd-user` companion watch (0 => default 15s, clamped 3..=300).
    pub probe_interval_sec: u64,
    pub startup_grace_sec: u64,
    pub down_grace_sec: u64,
    pub restart_cooldown_sec: u64,
    pub readiness_ports: Vec<u16>,
    pub start_command: String,
    pub start_arguments: String,
    pub stop_command: String,
    pub stop_arguments: String,
    pub working_dir: String,
    pub pause_flag_files: Vec<String>,
    pub keep_alive: bool,
    pub stop_on_dependency_down: bool,
    pub stop_on_daemon_exit: bool,
    /// Marks this companion as optional so disabled/absent instances remain informational.
    pub optional: bool,
    /// Owning application/extension identifier used to separate companion logs cleanly.
    pub owner: String,
    /// Dedicated component identifier for central & companion logs (defaults to `companion:<id>`).
    pub log_component: String,
    /// Optional HTTP + JSON semantic liveness probes to detect hung/logged-out companions even with open ports.
    pub liveness_checks: Vec<CompanionLivenessProbeSpec>,
    /// Optional read-only globs for inspecting external companion log errors (`maint companion logs`).
    pub app_log_globs: Vec<String>,
    /// Optional bounded retention policy for matched `app_log_globs` (`maint companion logs --prune`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_log_retention: Option<AppLogRetentionCfg>,
    /// Opt-in debounced source/config hot-reload watcher hosted by `maintd-user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch_reload: Option<CompanionWatchReloadCfg>,
    /// Optional reference to a declared `NetworkStackSpec.id` controlling companion env/routing policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_stack_id: Option<String>,
    /// Optional DAG upstream dependencies (`companion_healthy`, `network_stack_ready`, `tcp_port_open`, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<crate::lifecycle::DependencySpec>,
    /// Optional startup readiness gate probe (masks early liveness faults during slow boot).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_probe: Option<crate::lifecycle::ProbeSpec>,
    /// Optional readiness probes gating downstream DAG dependents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub readiness_probes: Vec<crate::lifecycle::ProbeSpec>,
    /// Unified circuit breaker and exponential backoff policy.
    #[serde(default)]
    pub circuit_breaker: crate::lifecycle::CircuitBreakerPolicyCfg,
    /// Win32 Job Object containment & worker timeout policy (`kill_on_daemon_exit = false` by default).
    #[serde(default)]
    pub isolation: ProcessIsolationCfg,
}

impl Default for CompanionSupervisorSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            dep_host: "127.0.0.1".to_owned(),
            dep_port: 0,
            dep_process_name: String::new(),
            dep_probe_timeout_ms: 400,
            probe_mode: "auto".to_owned(),
            unhealthy_threshold: 3,
            probe_interval_sec: 15,
            startup_grace_sec: 2,
            down_grace_sec: 15,
            restart_cooldown_sec: 60,
            readiness_ports: Vec::new(),
            start_command: String::new(),
            start_arguments: String::new(),
            stop_command: String::new(),
            stop_arguments: String::new(),
            working_dir: String::new(),
            pause_flag_files: Vec::new(),
            keep_alive: true,
            stop_on_dependency_down: true,
            stop_on_daemon_exit: false,
            optional: false,
            owner: String::new(),
            log_component: String::new(),
            liveness_checks: Vec::new(),
            app_log_globs: Vec::new(),
            app_log_retention: None,
            watch_reload: None,
            network_stack_id: None,
            depends_on: Vec::new(),
            startup_probe: None,
            readiness_probes: Vec::new(),
            circuit_breaker: crate::lifecycle::CircuitBreakerPolicyCfg::default(),
            isolation: ProcessIsolationCfg::default(),
        }
    }
}

impl CompanionSupervisorSpec {
    #[must_use]
    pub fn resolved_owner(&self) -> &str {
        let o = self.owner.trim();
        if o.is_empty() {
            self.id.trim()
        } else {
            o
        }
    }

    #[must_use]
    pub fn resolved_log_component(&self) -> String {
        let custom = self.log_component.trim();
        if custom.is_empty() {
            format!("companion:{}", self.id.trim())
        } else {
            custom.to_owned()
        }
    }

    #[must_use]
    pub fn resolved_log_file_stem(&self) -> String {
        self.resolved_owner().to_owned()
    }
    #[must_use]
    pub fn resolved_dep_host(&self) -> &str {
        non_empty_trimmed(&self.dep_host, "127.0.0.1")
    }

    #[must_use]
    pub fn resolved_probe_timeout_ms(&self) -> u64 {
        self.dep_probe_timeout_ms.clamp(100, 5000)
    }

    #[must_use]
    pub fn resolved_probe_mode(&self) -> &str {
        let mode = self.probe_mode.trim();
        if mode.eq_ignore_ascii_case("listen_socket") {
            "listen_socket"
        } else if mode.eq_ignore_ascii_case("tcp_connect") {
            "tcp_connect"
        } else {
            "auto"
        }
    }

    #[must_use]
    pub fn resolved_unhealthy_threshold(&self) -> u32 {
        if self.unhealthy_threshold == 0 {
            3
        } else {
            self.unhealthy_threshold.clamp(1, 20)
        }
    }

    #[must_use]
    pub fn resolved_probe_interval_sec(&self) -> u64 {
        if self.probe_interval_sec == 0 {
            15
        } else {
            self.probe_interval_sec.clamp(3, 300)
        }
    }

    /// Project legacy `dep_*` / `network_stack_id` fields alongside explicit `depends_on` into one canonical DAG list.
    #[must_use]
    pub fn effective_dependencies(&self) -> Vec<crate::lifecycle::DependencySpec> {
        use crate::lifecycle::{DependencyKind, DependencySpec};
        let mut out = self.depends_on.clone();
        if self.dep_port > 0 {
            let target = DependencyKind::TcpPortOpen {
                host: self.resolved_dep_host().to_owned(),
                port: self.dep_port,
            };
            if !out.iter().any(|d| d.target == target) {
                out.push(DependencySpec {
                    target,
                    required: true,
                    startup_only: false,
                });
            }
        }
        let proc_name = self.dep_process_name.trim();
        if !proc_name.is_empty() {
            let target = DependencyKind::ProcessRunning {
                image: proc_name.to_owned(),
            };
            if !out.iter().any(|d| d.target == target) {
                out.push(DependencySpec {
                    target,
                    required: true,
                    startup_only: false,
                });
            }
        }
        if let Some(nsid) = self
            .network_stack_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let target = DependencyKind::NetworkStackReady {
                id: nsid.to_owned(),
            };
            if !out.iter().any(|d| d.target == target) {
                out.push(DependencySpec {
                    target,
                    required: false,
                    startup_only: true,
                });
            }
        }
        out
    }

    pub fn validate(&self) -> Result<()> {
        if !crate::rules::is_valid_registry_id(&self.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid companion_supervisors[].id `{}` (allowed: [A-Za-z0-9_-])",
                self.id
            )));
        }
        if self.dep_port == 0
            && self.dep_process_name.trim().is_empty()
            && self.depends_on.is_empty()
            && self
                .network_stack_id
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{}`] requires dep_port > 0, dep_process_name, depends_on, or network_stack_id",
                self.id
            )));
        }
        let pm = self.probe_mode.trim();
        if !pm.is_empty()
            && !matches!(
                pm.to_ascii_lowercase().as_str(),
                "auto" | "listen_socket" | "tcp_connect"
            )
        {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{}`].probe_mode `{}` invalid (expected auto|listen_socket|tcp_connect)",
                self.id, self.probe_mode
            )));
        }
        if self.start_command.trim().is_empty() {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{}`].start_command cannot be empty",
                self.id
            )));
        }
        for flag in &self.pause_flag_files {
            if flag.contains("..") {
                return Err(MaintError::InvalidConfig(format!(
                    "companion_supervisors[`{}`].pause_flag_files cannot contain '..': {flag}",
                    self.id
                )));
            }
        }
        let mut seen_probes = std::collections::BTreeSet::new();
        for probe in &self.liveness_checks {
            probe.validate(&self.id)?;
            if !seen_probes.insert(probe.id.trim().to_ascii_lowercase()) {
                return Err(MaintError::InvalidConfig(format!(
                    "duplicate companion_supervisors[`{}`].liveness_checks[].id `{}`",
                    self.id, probe.id
                )));
            }
        }
        for glob in &self.app_log_globs {
            if glob.contains("..") || glob.contains(['\r', '\n', '\0']) {
                return Err(MaintError::InvalidConfig(format!(
                    "companion_supervisors[`{}`].app_log_globs contains invalid path characters: {glob}",
                    self.id
                )));
            }
        }
        if let Some(ref wr) = self.watch_reload {
            wr.validate(&self.id)?;
        }
        if let Some(ref nsid) = self.network_stack_id {
            if !nsid.trim().is_empty() && !crate::rules::is_valid_registry_id(nsid.trim()) {
                return Err(MaintError::InvalidConfig(format!(
                    "companion_supervisors[`{}`].network_stack_id `{}` invalid (allowed: [A-Za-z0-9_-])",
                    self.id, nsid
                )));
            }
        }
        if let Some(ref sp) = self.startup_probe {
            sp.validate(&format!(
                "companion_supervisors[`{}`].startup_probe",
                self.id
            ))?;
        }
        for rp in &self.readiness_probes {
            rp.validate(&format!(
                "companion_supervisors[`{}`].readiness_probes",
                self.id
            ))?;
        }
        self.circuit_breaker
            .validate(&format!("companion_supervisors[`{}`]", self.id))?;
        self.isolation.validate(&self.id)?;
        Ok(())
    }
}

impl crate::lifecycle::ManagedResourceSpec for CompanionSupervisorSpec {
    fn unit_id(&self) -> &str {
        &self.id
    }

    fn resource_kind(&self) -> crate::lifecycle::ManagedResourceKind {
        crate::lifecycle::ManagedResourceKind::Companion
    }

    fn unit_owner(&self) -> &str {
        self.resolved_owner()
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn spec_fingerprint(&self) -> u64 {
        let bytes = serde_json::to_string(self).unwrap_or_default();
        crate::sync::sha256_bytes_raw(bytes.as_bytes())
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .map_or(0, u64::from_le_bytes)
    }

    fn unit_dependencies(&self) -> &[crate::lifecycle::DependencySpec] {
        &self.depends_on
    }

    fn circuit_policy(&self) -> crate::lifecycle::CircuitBreakerPolicyCfg {
        let mut pol = self.circuit_breaker;
        if self.restart_cooldown_sec > 0 {
            pol.cooldown_base_sec = self.restart_cooldown_sec;
        }
        pol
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasks_catalog_validation_accepts_interval_boot_idle_and_rejects_bad_inputs() {
        let mut cat = TasksCatalogCfg::default();
        assert!(cat.validate().is_ok());

        cat.custom_specs.push(ScheduledTaskTemplateSpec {
            id: "probe_interval".to_owned(),
            task_path: r"\Maint-ProbeInterval".to_owned(),
            target_binary: "cmd.exe".to_owned(),
            arguments: "/c exit 0".to_owned(),
            trigger_kind: "interval".to_owned(),
            repetition_interval_iso: Some("PT15M".to_owned()),
            execution_time_limit_iso: Some("PT5M".to_owned()),
            health_check: TaskHealthPolicyCfg {
                enabled: true,
                restart_on_failure: true,
                restart_cooldown_sec: 60,
                ..Default::default()
            },
            ..Default::default()
        });
        assert!(cat.validate().is_ok());

        let mut bad = cat.clone();
        bad.custom_specs[0].task_path = r"\Microsoft\Windows\Evil".to_owned();
        assert!(bad.validate().is_err());

        let mut bad_iv = cat.clone();
        bad_iv.custom_specs[0].repetition_interval_iso = Some("PT0S".to_owned());
        assert!(bad_iv.validate().is_err());

        let mut dup = cat;
        let second = dup.custom_specs[0].clone();
        dup.custom_specs.push(second);
        assert!(dup.validate().is_err());
    }
}
