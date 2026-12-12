use super::*;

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

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct TaskEventTriggerSpec {
    pub subscription_xml: String,
    pub delay_iso: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_subscription: Option<TaskEventTriggerSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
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
        if o.is_empty() {
            "custom"
        } else {
            o
        }
    }

    /// Resolve whether this template targets an internal `maint*` core binary vs a third-party executable.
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
                    task_path: crate::config::catalog::TASK_PATH_PROXY_SUPERVISOR.to_owned(),
                    description: "Windowless High-IL network supervisor & DoH daemon".to_owned(),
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
