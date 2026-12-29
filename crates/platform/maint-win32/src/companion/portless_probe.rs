use super::health_probe::CompanionProbeContext;
use crate::memory_pdh::{
    find_matching_process_pids_ci, is_pid_alive_fast, query_pid_exe_path,
    query_process_command_line,
};
use maint_core::config::{CompanionReadinessCheckSpec, expand_env_vars};
use std::path::Path;
use std::time::UNIX_EPOCH;

/// Aggregated result from evaluating portless [`CompanionReadinessCheckSpec`] entries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortlessReadinessOutcome {
    pub configured: usize,
    pub passed: usize,
    pub any_up: bool,
    pub all_up: bool,
}

/// Parse the first positive integer PID from a PID file (`> 4` to skip System/Idle pseudo-PIDs).
#[must_use]
pub fn parse_pid_file_text(raw: &str) -> Option<u32> {
    let tok = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))?;
    let pid = tok.parse::<u32>().ok()?;
    (pid > 4).then_some(pid)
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

fn check_pid_file(path: &Path, expect_image: Option<&str>) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let Some(pid) = parse_pid_file_text(&raw) else {
        return false;
    };
    if !is_pid_alive_fast(pid) {
        return false;
    }
    if let Some(want) = expect_image.map(str::trim).filter(|s| !s.is_empty()) {
        let Some(exe) = query_pid_exe_path(pid) else {
            return false;
        };
        let leaf = Path::new(&exe)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let want_stem = maint_core::strip_exe_suffix(want);
        let leaf_stem = maint_core::strip_exe_suffix(leaf);
        return leaf.eq_ignore_ascii_case(want) || leaf_stem.eq_ignore_ascii_case(want_stem);
    }
    true
}

fn check_process_match(
    image: &str,
    cmdline_contains: Option<&str>,
    ctx: Option<&CompanionProbeContext>,
) -> bool {
    let img = image.trim();
    if img.is_empty() {
        return false;
    }
    let sub = cmdline_contains
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    if sub.is_none()
        && let Some(hit) = ctx.and_then(|c| c.process_alive(img))
    {
        return hit;
    }
    let pids = find_matching_process_pids_ci(&[img.to_owned()], &[]);
    if pids.is_empty() {
        return false;
    }
    let Some(want_sub) = sub else {
        return true;
    };
    pids.into_iter().any(|pid| {
        query_process_command_line(pid)
            .is_some_and(|cl| cl.to_ascii_lowercase().contains(&want_sub))
    })
}

/// Evaluate all configured portless readiness checks without opening or listening on any TCP port.
#[must_use]
pub fn evaluate_portless_readiness(
    checks: &[CompanionReadinessCheckSpec],
    ctx: Option<&CompanionProbeContext>,
    now_unix: i64,
) -> PortlessReadinessOutcome {
    if checks.is_empty() {
        return PortlessReadinessOutcome::default();
    }
    let mut passed = 0usize;
    for chk in checks {
        let ok = match chk {
            CompanionReadinessCheckSpec::PidFile { path, expect_image } => {
                let expanded = expand_env_vars(path.trim());
                !expanded.is_empty()
                    && check_pid_file(Path::new(&expanded), expect_image.as_deref())
            }
            CompanionReadinessCheckSpec::HeartbeatFile { path, max_age_sec } => {
                let expanded = expand_env_vars(path.trim());
                !expanded.is_empty()
                    && check_heartbeat_file_at(Path::new(&expanded), *max_age_sec, now_unix)
            }
            CompanionReadinessCheckSpec::ProcessMatch {
                image,
                cmdline_contains,
            } => check_process_match(image, cmdline_contains.as_deref(), ctx),
        };
        if ok {
            passed += 1;
        }
    }
    let configured = checks.len();
    PortlessReadinessOutcome {
        configured,
        passed,
        any_up: passed > 0,
        all_up: passed == configured,
    }
}
