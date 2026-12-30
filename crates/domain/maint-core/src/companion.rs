//! Portable companion observations and pure policy decisions.
use crate::config::{
    CompanionLivenessProbeSpec, CompanionReadinessCheckSpec, CompanionSupervisorSpec, OutPaths,
    expand_env_vars,
};
use serde::Serialize;
use serde_json::Value;
use std::{path::Path, time::UNIX_EPOCH};

pub const MAX_WAIT_SECONDS: u64 = 60;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionLivenessLive {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionLiveProbe {
    pub id: String,
    pub enabled: bool,
    pub dependency_up: bool,
    pub dependency_port_open: bool,
    pub dependency_proc_alive: bool,
    pub all_companions_up: bool,
    pub any_companion_up: bool,
    pub semantic_healthy: bool,
    pub listening_ports: Vec<u16>,
    pub paused: bool,
    pub paused_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub liveness: Vec<CompanionLivenessLive>,
}

/// Aggregated result from evaluating portless [`CompanionReadinessCheckSpec`] entries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortlessReadinessOutcome {
    pub configured: usize,
    pub passed: usize,
    pub any_up: bool,
    pub all_up: bool,
}

/// Check whether a heartbeat file exists and its modification time is within `max_age_sec`.
#[must_use]
pub fn check_heartbeat_file_at(path: &Path, max_age_sec: u64, now_unix: i64) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    let Ok(dur) = mtime.duration_since(UNIX_EPOCH) else {
        return false;
    };
    let Ok(mtime_sec) = i64::try_from(dur.as_secs()) else {
        return false;
    };
    let age_sec = now_unix.saturating_sub(mtime_sec);
    let eff_max = i64::try_from(CompanionReadinessCheckSpec::resolved_max_age_sec(
        max_age_sec,
    ))
    .unwrap_or(60);
    age_sec <= eff_max
}

/// Evaluate HTTP status & RFC 6901 JSON Pointer assertions for a semantic keep-alive probe.
#[must_use]
pub fn evaluate_liveness_response(
    probe: &CompanionLivenessProbeSpec,
    status: u16,
    body: &[u8],
) -> (bool, String) {
    let want_status = probe.resolved_expected_status();
    if status != want_status {
        return (
            false,
            format!("http_status={status} expected={want_status}"),
        );
    }
    if probe.json_equals.is_empty() {
        return (true, format!("http_status={status}"));
    }
    let Ok(json_val) = crate::from_json_bytes::<Value>(body) else {
        return (false, "invalid_json_response".to_owned());
    };
    for (ptr, expected) in &probe.json_equals {
        match json_val.pointer(ptr) {
            Some(actual) if actual == expected => {}
            Some(_) => return (false, "json_assertion_failed".into()),
            None => return (false, "missing_pointer".into()),
        }
    }
    (
        true,
        format!(
            "http_status={status} assertions={}",
            probe.json_equals.len()
        ),
    )
}

/// Canonical pause files are written by write_companion_pause_flag.
/// Malformed expiry metadata must never cause an automatic restart.
#[must_use]
pub fn check_pause_flag_active_at(path: &Path, now_unix: i64) -> bool {
    if !path.is_file() {
        return false;
    }
    if !path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        return true;
    }
    let Ok(state) = crate::sync::read_json_no_bom::<Value>(path) else {
        return true;
    };
    if state.get("enabled") == Some(&Value::Bool(false)) {
        return false;
    }
    state
        .get("expiresAt")
        .and_then(Value::as_i64)
        .is_none_or(|expiry| expiry <= 0 || now_unix < expiry)
}
#[must_use]
pub fn check_pause_flag_active(path: &Path) -> bool {
    check_pause_flag_active_at(path, crate::UtcTimestamp::now().timestamp())
}

pub fn pause_sources(
    spec: &CompanionSupervisorSpec,
    out_dir: Option<&Path>,
    now: i64,
) -> Vec<String> {
    let mut sources = Vec::new();
    if let Some(dir) = out_dir {
        let path = OutPaths::new(dir).companion_pause_file(&spec.id);
        if check_pause_flag_active_at(&path, now) {
            sources.push(path.display().to_string());
        }
    }
    for flag in &spec.pause_flag_files {
        let path = expand_env_vars(flag.trim());
        if !path.is_empty() && check_pause_flag_active_at(Path::new(&path), now) {
            sources.push(path);
        }
    }
    sources
}

/// Determine which OS tables a selection needs before visiting any processes.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct ProbePlan {
    pub ports: bool,
    pub processes: bool,
}
impl ProbePlan {
    pub fn for_specs<'a>(specs: impl IntoIterator<Item = &'a CompanionSupervisorSpec>) -> Self {
        let mut plan = Self::default();
        for spec in specs.into_iter().filter(|s| s.enabled) {
            let passive = spec.resolved_probe_mode() != "tcp_connect";
            plan.ports |= passive && !spec.readiness_ports.is_empty();
            plan.processes |= spec
                .readiness_checks
                .iter()
                .any(|c| matches!(c, CompanionReadinessCheckSpec::ProcessMatch { .. }));
            for dep in spec.depends_on.iter().filter(|d| d.required) {
                match &dep.target {
                    crate::DependencyKind::TcpPortOpen { .. } => plan.ports |= passive,
                    crate::DependencyKind::ProcessRunning { .. } => plan.processes = true,
                    _ => {}
                }
            }
            if plan.ports && plan.processes {
                break;
            }
        }
        plan
    }
}
