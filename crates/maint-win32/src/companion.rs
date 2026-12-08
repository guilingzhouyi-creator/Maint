use crate::memory_pdh::find_matching_process_pids_ci;
use crate::network_win::{query_listening_port_set, tcp_connect_probe};
use crate::os_env::hidden_command;
use maint_core::config::{expand_env_vars, CompanionSupervisorSpec};
use maint_core::sync::read_json_no_bom;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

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
    pub listening_ports: Vec<u16>,
    pub paused: bool,
    pub paused_by: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompanionAction {
    None,
    Start,
    Stop,
}

#[derive(Debug, Clone, Default)]
pub struct CompanionEvalState {
    pub dep_up_since: Option<Instant>,
    pub dep_down_since: Option<Instant>,
    pub last_action_at: Option<Instant>,
    pub managed_running: bool,
    pub in_flight: bool,
    pub consecutive_failures: u32,
    pub unhealthy_streak: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct CompanionEvalInput {
    pub enabled: bool,
    pub keep_alive: bool,
    pub stop_on_dependency_down: bool,
    pub dep_alive: bool,
    pub all_companions_up: bool,
    pub any_companion_up: bool,
    pub paused: bool,
    pub has_stop_cmd: bool,
    pub startup_grace_sec: u64,
    pub down_grace_sec: u64,
    pub restart_cooldown_sec: u64,
    pub unhealthy_threshold: u32,
    pub now: Instant,
}

/// Evaluate pure edge/hysteresis transition for a dependency-coupled companion service.
#[must_use]
pub fn evaluate_companion_transition(
    st: &mut CompanionEvalState,
    inp: CompanionEvalInput,
) -> CompanionAction {
    if !inp.enabled {
        st.dep_up_since = None;
        st.dep_down_since = None;
        st.unhealthy_streak = 0;
        return CompanionAction::None;
    }

    if inp.dep_alive {
        st.dep_down_since = None;
        let up_since = *st.dep_up_since.get_or_insert(inp.now);
        let up_elapsed = inp.now.saturating_duration_since(up_since);
        if inp.all_companions_up {
            st.managed_running = true;
            st.consecutive_failures = 0;
            st.unhealthy_streak = 0;
            return CompanionAction::None;
        }
        if !inp.any_companion_up {
            st.managed_running = false;
        }
        if st.in_flight || inp.paused || !inp.keep_alive {
            st.unhealthy_streak = 0;
            return CompanionAction::None;
        }
        st.unhealthy_streak = st.unhealthy_streak.saturating_add(1);
        if up_elapsed < Duration::from_secs(inp.startup_grace_sec) {
            return CompanionAction::None;
        }
        let req_unhealthy = inp.unhealthy_threshold.max(1);
        if st.unhealthy_streak < req_unhealthy {
            return CompanionAction::None;
        }
        let eff_cooldown = inp.restart_cooldown_sec.saturating_mul(
            1u64.checked_shl(st.consecutive_failures.min(3))
                .unwrap_or(8),
        );
        if let Some(prev) = st.last_action_at {
            if inp.now.saturating_duration_since(prev) < Duration::from_secs(eff_cooldown) {
                return CompanionAction::None;
            }
        }
        st.last_action_at = Some(inp.now);
        st.unhealthy_streak = 0;
        return CompanionAction::Start;
    }

    // Dependency is currently absent.
    st.dep_up_since = None;
    st.unhealthy_streak = 0;
    let down_since = *st.dep_down_since.get_or_insert(inp.now);
    let down_elapsed = inp.now.saturating_duration_since(down_since);
    if !inp.any_companion_up {
        st.managed_running = false;
        return CompanionAction::None;
    }
    if st.in_flight || !inp.stop_on_dependency_down || !inp.has_stop_cmd {
        return CompanionAction::None;
    }
    if down_elapsed < Duration::from_secs(inp.down_grace_sec) {
        return CompanionAction::None;
    }
    if let Some(prev) = st.last_action_at {
        if inp.now.saturating_duration_since(prev)
            < Duration::from_secs(inp.restart_cooldown_sec.min(15))
        {
            return CompanionAction::None;
        }
    }
    st.last_action_at = Some(inp.now);
    st.managed_running = false;
    CompanionAction::Stop
}

fn check_pause_flag_active(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        return read_json_no_bom::<Value>(path)
            .is_ok_and(|v| v.get("enabled").and_then(Value::as_bool).unwrap_or(false));
    }
    true
}

#[inline]
fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed == "127.0.0.1" || trimmed == "::1" || trimmed.eq_ignore_ascii_case("localhost")
}

/// Probe dependency reachability, companion readiness ports, and pause flags cleanly without spawning children.
#[must_use]
pub fn probe_companion_health(spec: &CompanionSupervisorSpec) -> CompanionLiveProbe {
    let host = spec.resolved_dep_host();
    let timeout_ms = spec.resolved_probe_timeout_ms();
    let probe_mode = spec.resolved_probe_mode();
    let use_listen_table = probe_mode != "tcp_connect";
    let listen_ports = if use_listen_table {
        Some(query_listening_port_set())
    } else {
        None
    };

    let dep_port_ok = if spec.dep_port > 0 {
        if let Some(ref set) = listen_ports {
            if probe_mode == "listen_socket" || is_loopback_host(host) {
                set.contains(&spec.dep_port)
            } else {
                tcp_connect_probe(host, spec.dep_port, timeout_ms).0
            }
        } else {
            tcp_connect_probe(host, spec.dep_port, timeout_ms).0
        }
    } else {
        true
    };
    let dep_proc_ok = if spec.dep_process_name.trim().is_empty() {
        true
    } else {
        !find_matching_process_pids_ci(&[spec.dep_process_name.trim().to_owned()], &[]).is_empty()
    };
    let dep_up = (spec.dep_port > 0 || !spec.dep_process_name.trim().is_empty())
        && dep_port_ok
        && dep_proc_ok;

    let mut listening_ports = Vec::new();
    for &p in &spec.readiness_ports {
        if p == 0 {
            continue;
        }
        let open = match &listen_ports {
            Some(set) => set.contains(&p),
            None => tcp_connect_probe("127.0.0.1", p, 250).0,
        };
        if open {
            listening_ports.push(p);
        }
    }
    let any_companion_up = !listening_ports.is_empty();
    let configured_ports: usize = spec.readiness_ports.iter().filter(|&&p| p > 0).count();
    let all_companions_up = configured_ports > 0 && listening_ports.len() == configured_ports;

    let mut paused_by = Vec::new();
    for raw_flag in &spec.pause_flag_files {
        let trimmed = raw_flag.trim();
        if trimmed.is_empty() {
            continue;
        }
        let expanded = expand_env_vars(trimmed);
        if check_pause_flag_active(Path::new(&expanded)) {
            paused_by.push(expanded);
        }
    }

    CompanionLiveProbe {
        id: spec.id.clone(),
        enabled: spec.enabled,
        dependency_up: dep_up,
        dependency_port_open: spec.dep_port > 0 && dep_port_ok,
        dependency_proc_alive: !spec.dep_process_name.trim().is_empty() && dep_proc_ok,
        all_companions_up,
        any_companion_up,
        listening_ports,
        paused: !paused_by.is_empty(),
        paused_by,
    }
}

/// Split CLI arguments while respecting double/single quoted spans without shell interpolation.
#[must_use]
pub fn split_cli_args(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;

    for ch in raw.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => {
                cur.push(ch);
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            None => {
                cur.push(ch);
                in_token = true;
            }
        }
    }
    if in_token {
        args.push(cur);
    }
    args
}

/// Spawn companion start/stop command completely windowless (`CREATE_NO_WINDOW`) and return exit code.
pub fn exec_companion_command(
    raw_cmd: &str,
    raw_args: &str,
    raw_work_dir: &str,
) -> std::io::Result<i32> {
    let cmd_str = expand_env_vars(raw_cmd.trim());
    if cmd_str.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty companion command",
        ));
    }
    let expanded_args = expand_env_vars(raw_args.trim());
    let arg_vec = split_cli_args(&expanded_args);
    let mut cmd = hidden_command(&cmd_str);
    if !raw_work_dir.trim().is_empty() {
        let wd = expand_env_vars(raw_work_dir.trim());
        if Path::new(&wd).is_dir() {
            cmd.current_dir(wd);
        }
    }
    cmd.args(&arg_vec)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let st = cmd.status()?;
    Ok(st.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_cli_args_preserves_quoted_paths() {
        let parsed = split_cli_args(
            r#"-NoProfile -WindowStyle Hidden -File "R:\CODE\qq agent\start-stack.ps1" --fast"#,
        );
        assert_eq!(
            parsed,
            vec![
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-File",
                r"R:\CODE\qq agent\start-stack.ps1",
                "--fast",
            ]
        );
    }

    #[test]
    fn evaluate_companion_lifecycle_covers_boot_pause_flap_and_dep_exit() {
        let t0 = Instant::now();
        let mut st = CompanionEvalState::default();
        let base = CompanionEvalInput {
            enabled: true,
            keep_alive: true,
            stop_on_dependency_down: true,
            dep_alive: true,
            all_companions_up: false,
            any_companion_up: false,
            paused: false,
            has_stop_cmd: true,
            startup_grace_sec: 2,
            down_grace_sec: 15,
            restart_cooldown_sec: 60,
            unhealthy_threshold: 1,
            now: t0,
        };

        // Within startup grace -> waits cleanly.
        assert_eq!(
            evaluate_companion_transition(&mut st, base),
            CompanionAction::None
        );

        // Past startup grace + paused -> does NOT start during maintenance.
        assert_eq!(
            evaluate_companion_transition(
                &mut st,
                CompanionEvalInput {
                    paused: true,
                    now: t0 + Duration::from_secs(3),
                    ..base
                }
            ),
            CompanionAction::None
        );

        // Unpaused past grace -> Start!
        assert_eq!(
            evaluate_companion_transition(
                &mut st,
                CompanionEvalInput {
                    paused: false,
                    now: t0 + Duration::from_secs(4),
                    ..base
                }
            ),
            CompanionAction::Start
        );

        // Anti-flap: threshold=3 requires 3 consecutive unhealthy polls after healthy/cooldown.
        let mut st_flap = CompanionEvalState::default();
        let flap_in = CompanionEvalInput {
            unhealthy_threshold: 3,
            now: t0 + Duration::from_secs(5),
            ..base
        };
        assert_eq!(
            evaluate_companion_transition(&mut st_flap, flap_in),
            CompanionAction::None
        );
        assert_eq!(
            evaluate_companion_transition(
                &mut st_flap,
                CompanionEvalInput {
                    now: t0 + Duration::from_secs(20),
                    ..flap_in
                }
            ),
            CompanionAction::None
        );
        assert_eq!(
            evaluate_companion_transition(
                &mut st_flap,
                CompanionEvalInput {
                    now: t0 + Duration::from_secs(35),
                    ..flap_in
                }
            ),
            CompanionAction::Start
        );

        // Brief dependency flap (<15s) while companions UP -> waits, does NOT stop!
        assert_eq!(
            evaluate_companion_transition(
                &mut st,
                CompanionEvalInput {
                    dep_alive: false,
                    all_companions_up: true,
                    any_companion_up: true,
                    now: t0 + Duration::from_secs(10),
                    ..base
                }
            ),
            CompanionAction::None
        );
        assert_eq!(
            evaluate_companion_transition(
                &mut st,
                CompanionEvalInput {
                    dep_alive: false,
                    all_companions_up: true,
                    any_companion_up: true,
                    now: t0 + Duration::from_secs(20),
                    ..base
                }
            ),
            CompanionAction::None
        );

        // Dependency confirmed DOWN (>= 15s elapsed since t0+10) -> Stop!
        assert_eq!(
            evaluate_companion_transition(
                &mut st,
                CompanionEvalInput {
                    dep_alive: false,
                    all_companions_up: true,
                    any_companion_up: true,
                    now: t0 + Duration::from_secs(26),
                    ..base
                }
            ),
            CompanionAction::Stop
        );
    }

    #[test]
    fn check_pause_flag_supports_json_enabled_and_sentinel_files() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let mj = td.path().join("maintenance.json");
        let _ = std::fs::write(&mj, r#"{"enabled":false}"#);
        assert!(!check_pause_flag_active(&mj));
        let _ = std::fs::write(&mj, r#"{"enabled":true}"#);
        assert!(check_pause_flag_active(&mj));

        let sentinel = td.path().join("manual-stop.flag");
        assert!(!check_pause_flag_active(&sentinel));
        let _ = std::fs::write(&sentinel, "1");
        assert!(check_pause_flag_active(&sentinel));
    }
}
