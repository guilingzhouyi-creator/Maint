mod deploy_pools;
mod perception_cfg;
mod scan_mcp;

pub use deploy_pools::{
    DeployPipelineCfg, HardwareGuardCfg, HotReloadCfg, LedgerCategoryRuleSpec, RuntimePoolsCfg,
};
pub use perception_cfg::SignatureAuditCfg;
pub use scan_mcp::{
    AgentAdapterSpec, CustomCommandMeasureSpec, CustomProjectMarkerSpec,
    DEFAULT_USN_NOISE_SUBSTRINGS, McpProfileCfg, MemoryBridgeCfg, PeerNodeSpec, ScanZoneCfg,
    WslCleanCfg, WslCleanRuleSpec,
};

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
    pub upstream_exit_grace_ms: u32,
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
        use crate::config::catalog::*;
        Self {
            governor_interval_sec: DEFAULT_DAEMON_GOV_INTERVAL_SEC,
            governor_idle_interval_sec: DEFAULT_DAEMON_IDLE_INTERVAL_SEC,
            governor_pressure_interval_sec: DEFAULT_DAEMON_PRESSURE_INTERVAL_SEC,
            geoip_poll_sec: DEFAULT_DAEMON_GEOIP_POLL_SEC,
            user_heartbeat_sec: DEFAULT_DAEMON_USER_HEARTBEAT_SEC,
            sys_heartbeat_sec: DEFAULT_DAEMON_SYS_HEARTBEAT_SEC,
            poll_sleep_ms: DEFAULT_DAEMON_POLL_SLEEP_MS,
            stable_poll_sleep_ms: DEFAULT_DAEMON_STABLE_POLL_SLEEP_MS,
            state_snapshot_interval_sec: DEFAULT_DAEMON_SNAPSHOT_INTERVAL_SEC,
            boot_spike_window_min: DEFAULT_DAEMON_BOOT_SPIKE_WINDOW_MIN,
            boot_spike_interval_sec: DEFAULT_DAEMON_BOOT_SPIKE_IV_SEC,
            backoff_sec: DEFAULT_DAEMON_BACKOFF_SEC.to_vec(),
            circuit_break_after: DEFAULT_DAEMON_CIRCUIT_BREAK_AFTER,
            stable_polls_after_start: DEFAULT_DAEMON_STABLE_POLLS_AFTER_START,
            port_down_grace_polls: DEFAULT_DAEMON_PORT_DOWN_GRACE_POLLS,
            upstream_exit_grace_ms: DEFAULT_DAEMON_UPSTREAM_EXIT_GRACE_MS,
            upstream_down_thresh_proc: DEFAULT_DAEMON_UPSTREAM_DOWN_THRESH_PROC,
            upstream_down_thresh_no_proc: DEFAULT_DAEMON_UPSTREAM_DOWN_THRESH_NO_PROC,
            power_resume_wall_jump_sec: DEFAULT_DAEMON_POWER_RESUME_WALL_JUMP_SEC,
            bridge_bind_probe_attempts: DEFAULT_DAEMON_BRIDGE_BIND_PROBE_ATTEMPTS,
            bridge_bind_probe_ms: DEFAULT_DAEMON_BRIDGE_BIND_PROBE_MS,
            engine_error_chunk_bytes: DEFAULT_DAEMON_ENGINE_ERROR_CHUNK_BYTES,
            doh_guard_wait_ms: DEFAULT_DAEMON_DOH_GUARD_WAIT_MS,
            user_daemon_task_name: TASK_PATH_RUNTIME_GOVERNOR.to_owned(),
            task_watch_interval_sec: RANGE_DAEMON_TASK_WATCH_INTERVAL_SEC.default,
        }
    }
}

impl DaemonScheduleCfg {
    #[must_use]
    pub fn compute_boot_adaptive_interval_sec(
        boot_spike_win_sec: u64,
        up_sec_now: u64,
        boot_spike_iv: u64,
        recommended_sec: u64,
    ) -> u64 {
        if boot_spike_win_sec > 0 && up_sec_now <= boot_spike_win_sec {
            if up_sec_now <= crate::config::catalog::DEFAULT_DAEMON_GOV_INTERVAL_SEC {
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
            crate::config::catalog::DEFAULT_DAEMON_BACKOFF_SEC.to_vec()
        } else {
            self.backoff_sec.clone()
        }
    }

    #[must_use]
    pub fn resolved_circuit_break_after(&self) -> u32 {
        or_pos_u32(
            self.circuit_break_after,
            crate::config::catalog::DEFAULT_DAEMON_CIRCUIT_BREAK_AFTER,
        )
    }

    #[must_use]
    pub fn resolved_stable_polls_after_start(&self) -> u32 {
        or_pos_u32(
            self.stable_polls_after_start,
            crate::config::catalog::DEFAULT_DAEMON_STABLE_POLLS_AFTER_START,
        )
    }

    #[must_use]
    pub fn resolved_sys_heartbeat_sec(&self) -> u64 {
        or_pos_u64(
            self.sys_heartbeat_sec,
            crate::config::catalog::DEFAULT_DAEMON_SYS_HEARTBEAT_SEC,
        )
    }

    #[must_use]
    pub fn resolved_poll_sleep_ms(&self) -> u32 {
        or_pos_u32(
            self.poll_sleep_ms,
            crate::config::catalog::DEFAULT_DAEMON_POLL_SLEEP_MS,
        )
    }

    #[must_use]
    pub fn resolved_stable_poll_sleep_ms(&self) -> u32 {
        or_pos_u32(
            self.stable_poll_sleep_ms,
            crate::config::catalog::DEFAULT_DAEMON_STABLE_POLL_SLEEP_MS,
        )
    }

    #[must_use]
    pub fn resolved_state_snapshot_interval_sec(&self) -> u64 {
        or_pos_u64(
            self.state_snapshot_interval_sec,
            crate::config::catalog::DEFAULT_DAEMON_SNAPSHOT_INTERVAL_SEC,
        )
    }

    #[must_use]
    pub fn resolved_port_down_grace_polls(&self) -> u32 {
        or_pos_u32(
            self.port_down_grace_polls,
            crate::config::catalog::DEFAULT_DAEMON_PORT_DOWN_GRACE_POLLS,
        )
    }

    #[must_use]
    pub fn resolved_upstream_exit_grace_ms(&self) -> u32 {
        or_pos_u32(
            self.upstream_exit_grace_ms,
            crate::config::catalog::DEFAULT_DAEMON_UPSTREAM_EXIT_GRACE_MS,
        )
    }

    #[must_use]
    pub fn resolved_upstream_down_thresh_proc(&self) -> u32 {
        or_pos_u32(
            self.upstream_down_thresh_proc,
            crate::config::catalog::DEFAULT_DAEMON_UPSTREAM_DOWN_THRESH_PROC,
        )
    }

    #[must_use]
    pub fn resolved_upstream_down_thresh_no_proc(&self) -> u32 {
        or_pos_u32(
            self.upstream_down_thresh_no_proc,
            crate::config::catalog::DEFAULT_DAEMON_UPSTREAM_DOWN_THRESH_NO_PROC,
        )
    }

    #[must_use]
    pub fn resolved_power_resume_wall_jump_sec(&self) -> i64 {
        if self.power_resume_wall_jump_sec > 0 {
            self.power_resume_wall_jump_sec
        } else {
            crate::config::catalog::DEFAULT_DAEMON_POWER_RESUME_WALL_JUMP_SEC
        }
    }

    #[must_use]
    pub fn resolved_bridge_bind_probe_attempts(&self) -> u32 {
        or_pos_u32(
            self.bridge_bind_probe_attempts,
            crate::config::catalog::DEFAULT_DAEMON_BRIDGE_BIND_PROBE_ATTEMPTS,
        )
    }

    #[must_use]
    pub fn resolved_bridge_bind_probe_ms(&self) -> u64 {
        or_pos_u64(
            self.bridge_bind_probe_ms,
            crate::config::catalog::DEFAULT_DAEMON_BRIDGE_BIND_PROBE_MS,
        )
    }

    #[must_use]
    pub fn resolved_engine_error_chunk_bytes(&self) -> usize {
        or_pos_usize(
            self.engine_error_chunk_bytes,
            crate::config::catalog::DEFAULT_DAEMON_ENGINE_ERROR_CHUNK_BYTES,
        )
    }

    #[must_use]
    pub fn resolved_doh_guard_wait_ms(&self) -> u32 {
        or_pos_u32(
            self.doh_guard_wait_ms,
            crate::config::catalog::DEFAULT_DAEMON_DOH_GUARD_WAIT_MS,
        )
    }

    #[must_use]
    pub fn resolved_user_daemon_task_name(&self) -> &str {
        non_empty_trimmed(
            &self.user_daemon_task_name,
            crate::config::catalog::TASK_PATH_RUNTIME_GOVERNOR,
        )
    }

    #[must_use]
    pub fn resolved_task_watch_interval_sec(&self) -> u64 {
        crate::config::catalog::RANGE_DAEMON_TASK_WATCH_INTERVAL_SEC
            .resolve(self.task_watch_interval_sec)
    }
}
