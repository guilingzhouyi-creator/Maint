use super::network_profile_cfg::non_empty_trimmed;
use super::*;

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
