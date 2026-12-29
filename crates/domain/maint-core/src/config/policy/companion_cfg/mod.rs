mod probe_isolation;

pub use probe_isolation::{
    AppLogRetentionCfg, CompanionLivenessProbeSpec, CompanionReadinessCheckSpec,
    CompanionWatchReloadCfg, ProcessIsolationCfg,
};

use super::*;

/// Declarative dependency-coupled companion service supervisor managed by `maintd-user` and `maint companion`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct CompanionSupervisorSpec {
    pub id: String,
    pub enabled: bool,
    pub probe_mode: String,
    pub spawn_mode: String,
    pub unhealthy_threshold: u32,
    pub probe_interval_sec: u64,
    pub startup_grace_sec: u64,
    pub down_grace_sec: u64,
    pub restart_cooldown_sec: u64,
    pub readiness_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub readiness_checks: Vec<CompanionReadinessCheckSpec>,
    pub start_command: String,
    pub start_arguments: String,
    pub stop_command: String,
    pub stop_arguments: String,
    pub working_dir: String,
    pub pause_flag_files: Vec<String>,
    pub keep_alive: bool,
    pub stop_on_dependency_down: bool,
    pub stop_on_daemon_exit: bool,
    pub optional: bool,
    pub owner: String,
    pub log_component: String,
    pub liveness_checks: Vec<CompanionLivenessProbeSpec>,
    pub app_log_globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_log_retention: Option<AppLogRetentionCfg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watch_reload: Option<CompanionWatchReloadCfg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_stack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<crate::lifecycle::DependencySpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_probe: Option<crate::lifecycle::ProbeSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub readiness_probes: Vec<crate::lifecycle::ProbeSpec>,
    #[serde(default)]
    pub circuit_breaker: crate::lifecycle::CircuitBreakerPolicyCfg,
    #[serde(default)]
    pub isolation: ProcessIsolationCfg,
}

impl Default for CompanionSupervisorSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            probe_mode: "auto".to_owned(),
            spawn_mode: "wait".to_owned(),
            unhealthy_threshold: 3,
            probe_interval_sec: 15,
            startup_grace_sec: 2,
            down_grace_sec: 15,
            restart_cooldown_sec: 60,
            readiness_ports: Vec::new(),
            readiness_checks: Vec::new(),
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
        if o.is_empty() { self.id.trim() } else { o }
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
    pub fn resolved_spawn_mode(&self) -> &str {
        if self.spawn_mode.trim().eq_ignore_ascii_case("detached") {
            "detached"
        } else {
            "wait"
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

    /// Resolve explicit `depends_on` specs plus optional `network_stack_id` into one canonical DAG list.
    #[must_use]
    pub fn resolved_depends_on(&self) -> Vec<crate::lifecycle::DependencySpec> {
        use crate::lifecycle::{DependencyKind, DependencySpec};
        let mut out = self.depends_on.clone();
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
        if self.depends_on.is_empty()
            && self
                .network_stack_id
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{}`] requires depends_on or network_stack_id",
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
        let sm = self.spawn_mode.trim();
        if !sm.is_empty() && !matches!(sm.to_ascii_lowercase().as_str(), "wait" | "detached") {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{}`].spawn_mode `{}` invalid (expected wait|detached)",
                self.id, self.spawn_mode
            )));
        }
        for rc in &self.readiness_checks {
            rc.validate(&self.id)?;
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
        if let Some(ref nsid) = self.network_stack_id
            && !nsid.trim().is_empty()
            && !crate::rules::is_valid_registry_id(nsid.trim())
        {
            return Err(MaintError::InvalidConfig(format!(
                "companion_supervisors[`{}`].network_stack_id `{}` invalid (allowed: [A-Za-z0-9_-])",
                self.id, nsid
            )));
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
        if self.restart_cooldown_sec > 0 {
            pol.cooldown_base_sec = self.restart_cooldown_sec;
        }
        pol
    }
}
