use super::super::*;

/// Optional lifecycle health-monitoring and auto-recovery policy for a scheduled task.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TaskHealthPolicyCfg {
    pub enabled: bool,
    pub expected_max_interval_sec: u64,
    pub max_running_sec: u64,
    pub allowed_exit_codes: Vec<i32>,
    pub restart_on_failure: bool,
    pub max_consecutive_failures: u32,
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
            restart_cooldown_sec: crate::config::catalog::RANGE_TASK_RESTART_COOLDOWN_SEC.default,
        }
    }
}

impl TaskHealthPolicyCfg {
    #[must_use]
    pub fn is_exit_code_allowed(&self, code: i32) -> bool {
        code == 0 || self.allowed_exit_codes.contains(&code)
    }

    pub fn validate(&self, label: &str) -> Result<()> {
        let min_cd = crate::config::catalog::RANGE_TASK_RESTART_COOLDOWN_SEC.min;
        if self.restart_on_failure && self.restart_cooldown_sec < min_cd {
            return Err(MaintError::InvalidConfig(format!(
                "{label}.health_check.restart_cooldown_sec must be >= {min_cd} when restart_on_failure=true (got {})",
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

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct TaskEventTriggerSpec {
    pub subscription_xml: String,
    pub delay_iso: Option<String>,
}

/// Declarative dynamic task-path binding resolving built-in daemon/supervisor task names from policy/network config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskPathBinding {
    UserDaemon,
    ProxySupervisor,
}

/// Declarative template for a windowless Scheduled Task managed by `maint tasks`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScheduledTaskTemplateSpec {
    pub id: String,
    pub task_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_binding: Option<TaskPathBinding>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_subscription: Option<TaskEventTriggerSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    pub enabled: bool,
    pub health_check: TaskHealthPolicyCfg,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub log_component: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<crate::lifecycle::DependencySpec>,
    #[serde(default)]
    pub circuit_breaker: crate::lifecycle::CircuitBreakerPolicyCfg,
}

impl Default for ScheduledTaskTemplateSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            task_path: String::new(),
            path_binding: None,
            description: String::new(),
            target_binary: crate::config::catalog::BIN_MAINTD_USER_EXE.to_owned(),
            arguments: String::new(),
            working_dir: String::new(),
            highest_run_level: false,
            trigger_kind: crate::config::catalog::TASK_TRIGGER_LOGON.to_owned(),
            time_hms: crate::config::catalog::TASK_TIME_0400.to_owned(),
            day_of_week: crate::config::catalog::TASK_DAY_SUNDAY.to_owned(),
            delay_iso: None,
            repetition_interval_iso: None,
            repetition_duration_iso: None,
            execution_time_limit_iso: None,
            restart_on_failure_count: 0,
            restart_on_failure_interval_iso: None,
            start_when_available: None,
            disallow_start_if_on_batteries: None,
            include_network_profile_event: false,
            event_subscription: None,
            priority: None,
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
        if o.is_empty() { "custom" } else { o }
    }

    #[must_use]
    pub fn is_third_party_task(&self) -> bool {
        let tb = self.target_binary.trim();
        let tail = tb.rsplit(['\\', '/']).next().unwrap_or(tb);
        let core_bin = tb.is_empty()
            || crate::config::catalog::CORE_BINARIES
                .iter()
                .any(|b| tail.eq_ignore_ascii_case(b));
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

    pub fn validate(&self, allow_microsoft_prefix: bool) -> Result<()> {
        if !crate::rules::is_valid_registry_id(&self.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid tasks_catalog task id `{}` (allowed: [A-Za-z0-9_-])",
                self.id
            )));
        }
        let tp = self.task_path.trim();
        let is_scheme = tp.split_once("://").is_some_and(|(scheme, rest)| {
            !scheme.is_empty()
                && !rest.is_empty()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        });
        let has_valid_prefix = tp.starts_with('\\')
            || tp.starts_with('/')
            || is_scheme
            || tp
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if tp.is_empty()
            || !has_valid_prefix
            || tp.ends_with('\\')
            || tp.ends_with('/')
            || tp == "\\"
            || tp == "/"
        {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`].task_path must be a valid Windows (`\\Name`), POSIX (`/name`), scheme (`sys://name`), or symbolic task id (got '{}')",
                self.id, self.task_path
            )));
        }
        if tp.contains("..")
            || (tp.starts_with('\\') && tp.contains('/'))
            || tp
                .chars()
                .any(|c| matches!(c, '<' | '>' | '"' | '*' | '?' | '|') || c.is_control())
        {
            return Err(MaintError::InvalidConfig(format!(
                "tasks_catalog[`{}`].task_path contains invalid path characters: '{}'",
                self.id, self.task_path
            )));
        }
        let tp_low = tp.to_ascii_lowercase();
        if !allow_microsoft_prefix
            && (tp_low.starts_with(r"\microsoft\") || tp_low.starts_with("/microsoft/"))
        {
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
            if let Some(raw) = val.map(str::trim).filter(|s| !s.is_empty())
                && !is_valid_iso8601_duration(raw, allow_zero)
            {
                return Err(MaintError::InvalidConfig(format!(
                    "tasks_catalog[`{}`].{fname} invalid ISO-8601 duration: '{raw}'",
                    self.id
                )));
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
        let mut writer = crate::sync::Sha256Writer::new();
        if serde_json::to_writer(&mut writer as &mut dyn std::io::Write, self).is_err() {
            return 0;
        }
        writer
            .finalize_raw()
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
