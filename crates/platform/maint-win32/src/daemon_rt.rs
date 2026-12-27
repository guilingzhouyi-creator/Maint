use crate::memory_pdh::{query_pid_exe_path, query_process_command_line, snapshot_processes_soa};
use crate::sync::{NamedEvent, NamedMutex};
use maint_core::config::Policy;
use maint_core::config::catalog;
use maint_core::error::Result;
use maint_core::sync::read_json_no_bom;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;

/// Shared header fields across `maintd-user` and `maintd-sys` state JSON snapshots.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonStateHeader<'a> {
    pub schema: u8,
    pub daemon: &'static str,
    pub version: &'static str,
    pub il: &'static str,
    pub pid: u32,
    pub ts: String,
    pub uptime_sec: u64,
    pub status: &'a str,
    pub boot_time_utc: &'a str,
    pub clean_shutdown: bool,
    pub last_clean_shutdown_utc: Option<&'a str>,
    pub last_wake_utc: Option<&'a str>,
    pub config_generation: u64,
    pub ports_generation: u64,
    pub aux_generation: u64,
    pub hot_reload_lkg: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reload_error: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_metrics: Option<maint_core::logging::LogRuntimeSnapshot>,
}

/// Lightweight PID check for `logs\autogc-active.json` using zero-table `is_pid_alive_fast`.
#[must_use]
pub fn is_autogc_active_lock_alive(out_dir: &Path) -> bool {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct LockPid {
        pid: u32,
    }
    let p = out_dir.join(catalog::REL_AUTOGC_ACTIVE_LOCK);
    if !p.is_file() {
        return false;
    }
    read_json_no_bom::<LockPid>(&p)
        .is_ok_and(|meta| meta.pid > 4 && crate::memory_pdh::is_pid_alive_fast(meta.pid))
}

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

/// Serialize a typed daemon state snapshot atomically without `fsync` or intermediate `serde_json::Value` trees.
pub fn write_daemon_state_json<T: Serialize>(path: &Path, snap: &T) {
    let _ = maint_core::write_json_atomic_no_sync(path, snap);
}

/// Signal both `maintd-user` and `maintd-sys` hot-reload named events (`(user_ok, sys_ok)`).
#[must_use]
pub fn signal_daemons_reload(policy: &Policy) -> (bool, bool) {
    (
        NamedEvent::signal_existing(policy.hot_reload.resolved_user_reload_event()),
        NamedEvent::signal_existing(policy.hot_reload.resolved_sys_reload_event()),
    )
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
    pub bg_worker_pids: Vec<u32>,
    pub purgatory_processes: Vec<(u32, String)>,
    pub purgatory_daemons: Vec<(u32, String)>,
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

/// Discover resident daemons, transient `--bg-*` workers, and stale purgatory `.old-sync` images anchored to `target_home`.
#[must_use]
pub fn discover_resident_daemons(
    target_home: &Path,
    net_profile: &maint_core::config::NetworkProfileCfg,
) -> ResidentDaemonsSnapshot {
    let target_bin_dir = maint_core::HomePaths::new(target_home).bin_dir();
    let target_purgatory_dir = target_home.join(catalog::REL_PURGATORY_BACKUP);
    let target_bin_norm =
        maint_core::config::normalize_win_path(&target_bin_dir).to_ascii_lowercase();
    let target_purg_norm =
        maint_core::config::normalize_win_path(&target_purgatory_dir).to_ascii_lowercase();
    let target_bin_prefix = format!("{target_bin_norm}\\");
    let target_purg_prefix = format!("{target_purg_norm}\\");
    let sup_mutex = net_profile.resolved_supervisor_mutex();
    let user_mutex = net_profile.resolved_user_daemon_mutex();
    let self_pid = std::process::id();
    let mut snap = ResidentDaemonsSnapshot {
        sys_mutex_alive: NamedMutex::is_existing(sup_mutex),
        user_mutex_alive: NamedMutex::is_existing(user_mutex),
        ..Default::default()
    };
    for p in snapshot_processes_soa().iter() {
        let is_maint_cli = p.name_lower == "maint"
            || p.name_lower == catalog::BIN_MAINT_EXE
            || p.name_lower.starts_with("maint.exe.");
        let canon = canonical_daemon_bin_name(p.name_lower);
        if canon.is_none() && !is_maint_cli {
            continue;
        }
        let exe_opt = query_pid_exe_path(p.pid);
        let (in_target_home, in_purgatory, exe_display) = match exe_opt {
            Some(exe) if !exe.trim().is_empty() => {
                let exe_norm =
                    maint_core::config::normalize_win_path(Path::new(&exe)).to_ascii_lowercase();
                let purg =
                    exe_norm.starts_with(&target_purg_prefix) || exe_norm.ends_with(".old-sync");
                let in_home = exe_norm.starts_with(&target_bin_prefix) || purg;
                (in_home, purg, exe)
            }
            _ => {
                let fallback = canon.is_some_and(|c| target_bin_dir.join(c).is_file());
                (fallback, false, p.name_lower.to_owned())
            }
        };
        if !in_target_home {
            continue;
        }
        let cmd_lower = query_process_command_line(p.pid)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let is_daemon_img = canon.is_some()
            && !cmd_lower.contains("--bg-exec")
            && !cmd_lower.contains(maint_core::config::catalog::TASK_ARG_DOH_GUARD);
        if in_purgatory && p.pid != self_pid {
            snap.purgatory_processes.push((p.pid, exe_display.clone()));
            if is_daemon_img {
                snap.purgatory_daemons.push((p.pid, exe_display));
            }
        }
        if is_maint_cli {
            if p.pid != self_pid && !cmd_lower.contains("mcp-serve") {
                snap.bg_worker_pids.push(p.pid);
            }
            continue;
        }
        if !is_daemon_img {
            snap.bg_worker_pids.push(p.pid);
            continue;
        }
        if canon == Some(catalog::BIN_MAINTD_SYS_EXE) {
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

fn state_ports_generation(state: &Value) -> Option<u64> {
    state.get("portsGeneration").and_then(Value::as_u64)
}

fn state_aux_generation(state: &Value) -> Option<u64> {
    state.get("auxGeneration").and_then(Value::as_u64)
}

fn state_hot_reload_lkg(state: &Value) -> bool {
    state.get("hotReloadLkg").and_then(Value::as_bool) == Some(true)
}

/// Build the unified JSON status payload for `maint daemon status` and MCP `maint_daemon_status`.
#[must_use]
pub fn build_daemon_status_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let plane = maint_core::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let net_profile = plane
        .as_ref()
        .map(|s| s.network.profile.clone())
        .unwrap_or_default();
    let outp = maint_core::OutPaths::new(out_dir);
    let sup_mutex = net_profile.resolved_supervisor_mutex();
    let user_mutex = net_profile.resolved_user_daemon_mutex();
    let sys_state = read_daemon_state_val(&outp.daemon_sys_state());
    let user_state = read_daemon_state_val(&outp.daemon_user_state());
    let daemons = discover_resident_daemons(main_dir, &net_profile);

    json!({
        "ok": true,
        "maintHome": main_dir.display().to_string(),
        "outDir": out_dir.display().to_string(),
        "bgWorkerPids": daemons.bg_worker_pids,
        "purgatoryProcesses": daemons.purgatory_processes.iter().map(|(pid, exe)| json!({ "pid": pid, "exe": exe })).collect::<Vec<_>>(),
        "purgatoryDaemons": daemons.purgatory_daemons.iter().map(|(pid, exe)| json!({ "pid": pid, "exe": exe })).collect::<Vec<_>>(),
        "sysDaemon": {
            "il": crate::constants::Win32IntegrityLevel::for_daemon(true).as_str(),
            "mutex": sup_mutex,
            "mutexAlive": daemons.sys_mutex_alive,
            "pids": daemons.sys_pids,
            "snapshot": sys_state,
        },
        "userDaemon": {
            "il": crate::constants::Win32IntegrityLevel::for_daemon(false).as_str(),
            "mutex": user_mutex,
            "mutexAlive": daemons.user_mutex_alive,
            "pids": daemons.user_pids,
            "snapshot": user_state,
        }
    })
}

/// Validate unified ConfigPlane, signal user/system daemon hot-reload events, and poll generation advancement + last-known-good health.
pub fn trigger_daemon_reload_and_verify(main_dir: &Path, out_dir: &Path) -> Result<Value> {
    let plane = maint_core::global_config_plane_pool().force_reload(main_dir)?;
    let pol = &plane.policy;
    let net = &plane.network;
    pol.validate()?;
    net.validate()?;
    maint_core::invalidate_aux_config_caches(main_dir);

    let outp = maint_core::OutPaths::new(out_dir);
    let sys_state_path = outp.daemon_sys_state();
    let user_state_path = outp.daemon_user_state();
    let sys_before = read_daemon_state_val(&sys_state_path);
    let user_before = read_daemon_state_val(&user_state_path);
    let sys_gen_before = state_generation(&sys_before);
    let user_gen_before = state_generation(&user_before);
    let sys_ports_before = state_ports_generation(&sys_before);
    let user_ports_before = state_ports_generation(&user_before);
    let sys_aux_before = state_aux_generation(&sys_before);
    let user_aux_before = state_aux_generation(&user_before);
    let user_alive = NamedMutex::is_existing(net.profile.resolved_user_daemon_mutex());
    let sys_alive = NamedMutex::is_existing(net.profile.resolved_supervisor_mutex());

    let user_ev = pol.hot_reload.resolved_user_reload_event();
    let sys_ev = pol.hot_reload.resolved_sys_reload_event();
    let user_signaled = NamedEvent::signal_existing(user_ev);
    let sys_signaled = NamedEvent::signal_existing(sys_ev);

    let mut sys_after = sys_before.clone();
    let mut user_after = user_before.clone();
    let mut user_verified = !user_alive || !user_signaled;
    let mut sys_verified = !sys_alive || !sys_signaled;
    if user_signaled || sys_signaled {
        for _ in 0..catalog::DEFAULT_DAEMON_RELOAD_POLL_ATTEMPTS {
            std::thread::sleep(std::time::Duration::from_millis(
                catalog::DEFAULT_DAEMON_RELOAD_POLL_INTERVAL_MS,
            ));
            if user_signaled {
                user_after = read_daemon_state_val(&user_state_path);
                let gen_bumped = state_generation(&user_after) != user_gen_before;
                let ports_bumped = state_ports_generation(&user_after) != user_ports_before;
                let aux_bumped = state_aux_generation(&user_after) != user_aux_before;
                let ts_bumped = user_after.get("ts") != user_before.get("ts");
                user_verified = gen_bumped || ports_bumped || aux_bumped || ts_bumped;
            }
            if sys_signaled {
                sys_after = read_daemon_state_val(&sys_state_path);
                let gen_bumped = state_generation(&sys_after) != sys_gen_before;
                let ports_bumped = state_ports_generation(&sys_after) != sys_ports_before;
                let aux_bumped = state_aux_generation(&sys_after) != sys_aux_before;
                let ts_bumped = sys_after.get("ts") != sys_before.get("ts");
                sys_verified = gen_bumped || ports_bumped || aux_bumped || ts_bumped;
            }
            if user_verified && sys_verified {
                break;
            }
        }
    }

    let user_lkg = user_alive && state_hot_reload_lkg(&user_after);
    let sys_lkg = sys_alive && state_hot_reload_lkg(&sys_after);
    let mut errors = Vec::new();
    if user_alive && !user_verified {
        errors.push("userDaemon failed to acknowledge reload within 2s".to_owned());
    }
    if sys_alive && !sys_verified {
        errors.push("sysDaemon failed to acknowledge reload within 2s".to_owned());
    }
    if user_lkg {
        errors.push("userDaemon fell back to hotReloadLkg=true after reload".to_owned());
    }
    if sys_lkg {
        errors.push("sysDaemon fell back to hotReloadLkg=true after reload".to_owned());
    }

    Ok(json!({
        "ok": errors.is_empty(),
        "errors": errors,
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
            "mutexAlive": user_alive,
            "acknowledged": user_verified,
            "generationBefore": user_gen_before,
            "generationAfter": state_generation(&user_after),
            "portsGenerationAfter": state_ports_generation(&user_after),
            "auxGenerationBefore": user_aux_before,
            "auxGenerationAfter": state_aux_generation(&user_after),
            "hotReloadLkg": user_after.get("hotReloadLkg").cloned().unwrap_or(Value::Null),
            "lastReloadError": user_after.get("lastReloadError").cloned().unwrap_or(Value::Null),
        },
        "sysDaemon": {
            "mutexAlive": sys_alive,
            "acknowledged": sys_verified,
            "generationBefore": sys_gen_before,
            "generationAfter": state_generation(&sys_after),
            "portsGenerationAfter": state_ports_generation(&sys_after),
            "auxGenerationBefore": sys_aux_before,
            "auxGenerationAfter": state_aux_generation(&sys_after),
            "hotReloadLkg": sys_after.get("hotReloadLkg").cloned().unwrap_or(Value::Null),
            "lastReloadError": sys_after.get("lastReloadError").cloned().unwrap_or(Value::Null),
        }
    }))
}
