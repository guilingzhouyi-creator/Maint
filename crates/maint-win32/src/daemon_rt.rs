use crate::memory_pdh::{query_pid_exe_path, snapshot_process_names};
use crate::sync::{NamedEvent, NamedMutex};
use maint_core::config::catalog;
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;

/// Persisted shutdown/boot markers loaded from a daemon state file at startup.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PrevDaemonStateMeta {
    #[serde(rename = "cleanShutdown")]
    pub clean_shutdown: Option<bool>,
    #[serde(rename = "lastCleanShutdownUtc")]
    pub last_clean_shutdown_utc: Option<String>,
    #[serde(rename = "bootTimeUtc")]
    pub boot_time_utc: String,
    pub ts: String,
}

/// Read prior daemon state metadata cleanly, defaulting on missing/corrupt files.
#[must_use]
pub fn read_prev_daemon_meta(state_path: &Path) -> PrevDaemonStateMeta {
    read_json_no_bom(state_path).unwrap_or_default()
}

/// Serialize a typed daemon state snapshot atomically without intermediate `serde_json::Value` trees.
pub fn write_daemon_state_json<T: Serialize>(path: &Path, snap: &T) {
    if let Ok(mut js) = serde_json::to_string_pretty(snap) {
        js.push('\n');
        let _ = write_atomic_utf8(path, &js);
    }
}

/// Create a named Win32 auto-reset event using `primary` name or `fallback` global/local name, exiting `3` on OS failure.
pub fn create_named_event_or_exit(
    primary: &str,
    fallback: &str,
    medium_signallable: bool,
) -> Arc<NamedEvent> {
    let ev_res = if medium_signallable {
        NamedEvent::create_auto_reset_medium_signallable(primary)
            .or_else(|_| NamedEvent::create_auto_reset_medium_signallable(fallback))
    } else {
        NamedEvent::create_auto_reset(primary).or_else(|_| NamedEvent::create_auto_reset(fallback))
    };
    Arc::new(match ev_res {
        Ok(ev) => ev,
        Err(_) => std::process::exit(3),
    })
}

/// Live snapshot of resident `maintd-sys` and `maintd-user` processes and named mutexes.
#[derive(Debug, Clone, Default)]
pub struct ResidentDaemonsSnapshot {
    pub sys_pids: Vec<u32>,
    pub user_pids: Vec<u32>,
    pub sys_mutex_alive: bool,
    pub user_mutex_alive: bool,
}

impl ResidentDaemonsSnapshot {
    #[must_use]
    pub fn any_alive(&self) -> bool {
        !self.sys_pids.is_empty()
            || !self.user_pids.is_empty()
            || self.sys_mutex_alive
            || self.user_mutex_alive
    }
}

/// Normalize a lowercase process name (including `.old-sync` renamed images) to canonical daemon binary name.
#[must_use]
pub fn canonical_daemon_bin_name(name_lower: &str) -> Option<&'static str> {
    let base = name_lower.trim();
    if base == "maintd-sys"
        || base == catalog::BIN_MAINTD_SYS_EXE
        || base.starts_with("maintd-sys.exe.")
    {
        Some(catalog::BIN_MAINTD_SYS_EXE)
    } else if base == "maintd-user"
        || base == catalog::BIN_MAINTD_USER_EXE
        || base.starts_with("maintd-user.exe.")
    {
        Some(catalog::BIN_MAINTD_USER_EXE)
    } else {
        None
    }
}

/// Discover resident daemons anchored to `target_home\bin` alongside their IPC mutex liveness.
#[must_use]
pub fn discover_resident_daemons(target_home: &Path, pol: &Policy) -> ResidentDaemonsSnapshot {
    let target_bin_dir = maint_core::HomePaths::new(target_home).bin_dir();
    let target_bin_norm =
        maint_core::config::normalize_win_path(&target_bin_dir).to_ascii_lowercase();
    let target_bin_prefix = format!("{target_bin_norm}\\");
    let sup_mutex = pol.network_profile.resolved_supervisor_mutex();
    let user_mutex = pol.network_profile.resolved_user_daemon_mutex();
    let mut snap = ResidentDaemonsSnapshot {
        sys_mutex_alive: NamedMutex::is_existing(sup_mutex),
        user_mutex_alive: NamedMutex::is_existing(user_mutex),
        ..Default::default()
    };
    for p in snapshot_process_names() {
        let Some(canon) = canonical_daemon_bin_name(&p.name_lower) else {
            continue;
        };
        let in_target_home = match query_pid_exe_path(p.pid) {
            Some(exe) if !exe.trim().is_empty() => {
                let exe_norm =
                    maint_core::config::normalize_win_path(Path::new(&exe)).to_ascii_lowercase();
                exe_norm.starts_with(&target_bin_prefix)
            }
            _ => target_bin_dir.join(canon).is_file(),
        };
        if !in_target_home {
            continue;
        }
        if canon == catalog::BIN_MAINTD_SYS_EXE {
            snap.sys_pids.push(p.pid);
        } else {
            snap.user_pids.push(p.pid);
        }
    }
    snap
}

fn read_daemon_state_val(path: &Path) -> Value {
    read_json_no_bom(path).unwrap_or(Value::Null)
}

fn state_generation(state: &Value) -> Option<u64> {
    state.get("configGeneration").and_then(Value::as_u64)
}

/// Build the unified JSON status payload for `maint daemon status` and MCP `maint_daemon_status`.
#[must_use]
pub fn build_daemon_status_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let pol = maint_core::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_default();
    let outp = maint_core::OutPaths::new(out_dir);
    let sup_mutex = pol.network_profile.resolved_supervisor_mutex();
    let user_mutex = pol.network_profile.resolved_user_daemon_mutex();
    let sys_state = read_daemon_state_val(&outp.daemon_sys_state());
    let user_state = read_daemon_state_val(&outp.daemon_user_state());
    let daemons = discover_resident_daemons(main_dir, &pol);

    json!({
        "ok": true,
        "maintHome": main_dir.display().to_string(),
        "outDir": out_dir.display().to_string(),
        "sysDaemon": {
            "il": "High",
            "mutex": sup_mutex,
            "mutexAlive": daemons.sys_mutex_alive,
            "pids": daemons.sys_pids,
            "snapshot": sys_state,
        },
        "userDaemon": {
            "il": "Medium",
            "mutex": user_mutex,
            "mutexAlive": daemons.user_mutex_alive,
            "pids": daemons.user_pids,
            "snapshot": user_state,
        }
    })
}

/// Validate policy, signal user/system daemon hot-reload events, and poll generation advancement.
pub fn trigger_daemon_reload_and_verify(main_dir: &Path, out_dir: &Path) -> Result<Value> {
    let pol = maint_core::global_policy_pool()
        .force_reload(main_dir)?
        .policy;
    pol.validate()?;

    let outp = maint_core::OutPaths::new(out_dir);
    let sys_state_path = outp.daemon_sys_state();
    let user_state_path = outp.daemon_user_state();
    let sys_before = read_daemon_state_val(&sys_state_path);
    let user_before = read_daemon_state_val(&user_state_path);
    let sys_gen_before = state_generation(&sys_before);
    let user_gen_before = state_generation(&user_before);

    let user_ev = pol.hot_reload.resolved_user_reload_event();
    let sys_ev = pol.hot_reload.resolved_sys_reload_event();
    let user_signaled = NamedEvent::signal_existing(user_ev);
    let sys_signaled = NamedEvent::signal_existing(sys_ev);

    let mut sys_after = sys_before;
    let mut user_after = user_before;
    if user_signaled || sys_signaled {
        for _ in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if user_signaled {
                user_after = read_daemon_state_val(&user_state_path);
            }
            if sys_signaled {
                sys_after = read_daemon_state_val(&sys_state_path);
            }
            let u_bumped = !user_signaled || state_generation(&user_after) != user_gen_before;
            let s_bumped = !sys_signaled || state_generation(&sys_after) != sys_gen_before;
            if u_bumped && s_bumped {
                break;
            }
        }
    }

    Ok(json!({
        "ok": true,
        "maintHome": main_dir.display().to_string(),
        "outDir": out_dir.display().to_string(),
        "policyVersion": pol.version,
        "signal": {
            "userEvent": user_ev,
            "sysEvent": sys_ev,
            "userSignaled": user_signaled,
            "sysSignaled": sys_signaled,
        },
        "userDaemon": {
            "mutexAlive": NamedMutex::is_existing(pol.network_profile.resolved_user_daemon_mutex()),
            "generationBefore": user_gen_before,
            "generationAfter": state_generation(&user_after),
            "hotReloadLkg": user_after.get("hotReloadLkg").cloned().unwrap_or(Value::Null),
        },
        "sysDaemon": {
            "mutexAlive": NamedMutex::is_existing(pol.network_profile.resolved_supervisor_mutex()),
            "generationBefore": sys_gen_before,
            "generationAfter": state_generation(&sys_after),
            "hotReloadLkg": sys_after.get("hotReloadLkg").cloned().unwrap_or(Value::Null),
        }
    }))
}
