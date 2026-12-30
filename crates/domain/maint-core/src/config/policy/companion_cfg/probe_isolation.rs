use super::*;

/// Declarative HTTP + JSON semantic keep-alive probe attached to a [`CompanionSupervisorSpec`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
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
            method: crate::config::catalog::DEFAULT_HTTP_METHOD_GET.to_owned(),
            bearer_token_env: String::new(),
            env_file: String::new(),
            timeout_ms: crate::config::catalog::RANGE_COMPANION_PROBE_TIMEOUT_MS.default,
            interval_sec: crate::config::catalog::RANGE_COMPANION_INTERVAL_SEC.default,
            expected_status: crate::config::catalog::DEFAULT_HTTP_EXPECTED_STATUS,
            json_equals: std::collections::BTreeMap::new(),
            unhealthy_threshold: crate::config::catalog::RANGE_COMPANION_UNHEALTHY_THRESHOLD
                .default,
            recovery_cooldown_sec: crate::config::catalog::RANGE_COMPANION_COOLDOWN_SEC.default,
            recover_command: String::new(),
            recover_arguments: String::new(),
            allow_non_loopback: false,
        }
    }
}

impl CompanionLivenessProbeSpec {
    #[must_use]
    pub fn resolved_timeout_ms(&self) -> u64 {
        crate::config::catalog::RANGE_COMPANION_PROBE_TIMEOUT_MS.resolve(self.timeout_ms)
    }

    #[must_use]
    pub fn resolved_interval_sec(&self) -> u64 {
        crate::config::catalog::RANGE_COMPANION_INTERVAL_SEC.resolve(self.interval_sec)
    }

    #[must_use]
    pub fn resolved_expected_status(&self) -> u16 {
        if self.expected_status == 0 {
            crate::config::catalog::DEFAULT_HTTP_EXPECTED_STATUS
        } else {
            self.expected_status
        }
    }

    #[must_use]
    pub fn resolved_unhealthy_threshold(&self) -> u32 {
        crate::config::catalog::RANGE_COMPANION_UNHEALTHY_THRESHOLD
            .resolve(self.unhealthy_threshold)
    }

    #[must_use]
    pub fn resolved_recovery_cooldown_sec(&self) -> u64 {
        crate::config::catalog::RANGE_COMPANION_COOLDOWN_SEC.resolve(self.recovery_cooldown_sec)
    }

    #[must_use]
    pub fn resolved_method(&self) -> &str {
        if self
            .method
            .trim()
            .eq_ignore_ascii_case(crate::config::catalog::DEFAULT_HTTP_METHOD_POST)
        {
            crate::config::catalog::DEFAULT_HTTP_METHOD_POST
        } else {
            crate::config::catalog::DEFAULT_HTTP_METHOD_GET
        }
    }

    #[must_use]
    pub fn is_loopback_url(raw_url: &str) -> bool {
        crate::net_url::is_loopback_url(raw_url, false)
    }

    pub fn validate(&self, comp_id: &str) -> Result<()> {
        if !crate::rules::is_valid_registry_id(&self.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid companion_supervisors[`{comp_id}`].liveness_checks[].id `{}`",
                self.id
            )));
        }
        let u = self.url.trim();
        let starts_http = (u
            .get(..7)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://")))
            || (u
                .get(..8)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://")));
        if !starts_http {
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
                "companion_supervisors[`{comp_id}`].liveness_checks[`{}`] contains disallowed path/control characters",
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
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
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

/// Optional OS-level process containment & timeout settings for companion child commands.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProcessIsolationCfg {
    pub use_job_object: bool,
    pub kill_on_daemon_exit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_rate_pct: Option<u32>,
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
        if let Some(pct) = self.cpu_rate_pct
            && (pct == 0 || pct > 100)
        {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{comp_id}`].isolation.cpu_rate_pct must be 1..=100 (got {pct})"
            )));
        }
        if let Some(mem) = self.memory_limit_mb
            && mem < 16
        {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{comp_id}`].isolation.memory_limit_mb must be >= 16 (got {mem})"
            )));
        }
        Ok(())
    }
}

fn default_heartbeat_max_age_sec() -> u64 {
    60
}

/// Optional portless readiness probe attached to a [`CompanionSupervisorSpec`] (Issue #109).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompanionReadinessCheckSpec {
    /// Verify a PID file points to a live process (optionally matching image basename).
    PidFile {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_image: Option<String>,
    },
    /// Verify a heartbeat file exists and its mtime is within `max_age_sec` (`5..=3600`).
    HeartbeatFile {
        path: String,
        #[serde(default = "default_heartbeat_max_age_sec")]
        max_age_sec: u64,
    },
    /// Verify a matching running process image (optionally narrowed by cmdline substring).
    ProcessMatch {
        image: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cmdline_contains: Option<String>,
    },
}

impl CompanionReadinessCheckSpec {
    #[must_use]
    pub fn resolved_max_age_sec(max_age_sec: u64) -> u64 {
        or_pos_u64(max_age_sec, 60).clamp(5, 3600)
    }

    pub fn validate(&self, comp_id: &str) -> Result<()> {
        let check_path = |raw: &str, field: &str| -> Result<()> {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains(['\r', '\n', '\0'])
            {
                return Err(MaintError::InvalidConfig(format!(
                    "companion_supervisors[`{comp_id}`].readiness_checks[].{field} invalid: `{raw}`"
                )));
            }
            Ok(())
        };
        match self {
            Self::PidFile { path, expect_image } => {
                check_path(path, "path")?;
                if let Some(img) = expect_image
                    && (img.trim().is_empty() || img.contains(['\r', '\n', '\0']))
                {
                    return Err(MaintError::InvalidConfig(format!(
                        "companion_supervisors[`{comp_id}`].readiness_checks[].expect_image invalid"
                    )));
                }
            }
            Self::HeartbeatFile { path, max_age_sec } => {
                check_path(path, "path")?;
                if !(5..=3600).contains(max_age_sec) {
                    return Err(MaintError::InvalidConfig(format!(
                        "companion_supervisors[`{comp_id}`].readiness_checks[].max_age_sec must be 5..=3600 (got {max_age_sec})"
                    )));
                }
            }
            Self::ProcessMatch {
                image,
                cmdline_contains,
            } => {
                let img = image.trim();
                if img.is_empty()
                    || img == "*"
                    || img.contains(['\r', '\n', '\0'])
                    || cmdline_contains
                        .as_deref()
                        .is_some_and(|s| s.contains(['\r', '\n', '\0']))
                {
                    return Err(MaintError::InvalidConfig(format!(
                        "companion_supervisors[`{comp_id}`].readiness_checks[].process_match invalid"
                    )));
                }
            }
        }
        Ok(())
    }
}
