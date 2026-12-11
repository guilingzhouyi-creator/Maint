//! High-IL proxy bridge supervision, TCP stack tuning, packet driver management, and DoH guard worker helpers.

use crate::doh::{ensure_doh_tick_for_network, DohPaths};
use crate::memory_pdh::{any_process_matches_ci, terminate_process_pid};
use crate::network_win::{
    query_service_state, start_service_by_name, IpInterfaceWatcher, WinServiceState,
};
use crate::sync::NamedEvent;
use crate::sys_info::stop_requested;
use maint_core::config::{expand_env_vars, NetworkConfig, SupervisorPolicyCfg};
use maint_core::config_plane::global_config_plane_pool;
use maint_core::logging::{
    append_rotating_component_lines_locked, append_rotating_component_lines_with, rotate_log_file,
    AppendComponentLogOpts,
};
use maint_core::sync::{read_json_no_bom, sha256_hex_bytes, write_atomic_utf8};
use maint_core::{sha256_hex_file, ProxyBridgeProfileDoc};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::Duration;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

pub fn append_svc_log(log_path: &Path, level: &str, msg: &str) {
    append_rotating_component_lines_locked(
        log_path,
        "maintd-sys",
        level,
        std::iter::once(msg),
        2 * 1024 * 1024,
        6,
        &crate::sync::Win32LockPort,
    );
}

/// Write guarded, redacted, `LoggingPolicy`-bound `maintd-sys` log entry with optional `WARN+` central mirroring.
pub fn append_svc_log_for_home(
    main_dir: &Path,
    out_dir: Option<&Path>,
    log_path: &Path,
    level: &str,
    msg: &str,
) {
    append_rotating_component_lines_with(
        AppendComponentLogOpts {
            main_dir,
            out_dir,
            log_path,
            component: "maintd-sys",
            level,
            msgs: std::iter::once(msg),
            elevated: crate::os_env::is_current_process_admin(),
        },
        &crate::sync::Win32LockPort,
    );
}

fn expand_supervisor_candidate(raw: &str, root: &Path, setup_dir: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let replaced = trimmed
        .replace("%PROXY_SETUP%", &setup_dir.display().to_string())
        .replace("%PROXY_ROOT%", &root.display().to_string());
    let expanded = expand_env_vars(&replaced);
    (!expanded.trim().is_empty()).then(|| PathBuf::from(expanded.trim()))
}

#[must_use]
pub fn resolve_bridge_exe(
    root: &Path,
    setup_dir: &Path,
    sup: &SupervisorPolicyCfg,
) -> Option<PathBuf> {
    sup.bridge_exe_candidates
        .iter()
        .filter_map(|raw| expand_supervisor_candidate(raw, root, setup_dir))
        .find(|p| p.is_file())
}

#[must_use]
pub fn resolve_bridge_profile(
    root: &Path,
    setup_dir: &Path,
    sup: &SupervisorPolicyCfg,
) -> Option<PathBuf> {
    sup.bridge_profile_candidates
        .iter()
        .filter_map(|raw| expand_supervisor_candidate(raw, root, setup_dir))
        .find(|p| p.is_file())
}

/// Compute SHA-256 hex digest of `.pbprofile` only when it parses cleanly as a valid [`ProxyBridgeProfileDoc`].
/// Fail-closed against half-written or invalid JSON profiles so running bridges stay alive safely.
#[must_use]
pub fn compute_bridge_profile_sha256_validated(path: &Path) -> Option<String> {
    let raw = fs::read(path).ok()?;
    let _: ProxyBridgeProfileDoc = read_json_no_bom(path).ok()?;
    Some(sha256_hex_bytes(&raw))
}

pub fn verify_bridge_integrity(
    root: &Path,
    setup_dir: &Path,
    sup: &SupervisorPolicyCfg,
    log_path: &Path,
) -> Option<PathBuf> {
    let exe_cand = resolve_bridge_exe(root, setup_dir, sup)?;
    let hash_rel = sup.bridge_hash_rel_path.trim();
    if hash_rel.is_empty() {
        return Some(exe_cand);
    }
    let hash_file = setup_dir.join(hash_rel);
    let actual = match sha256_hex_file(&exe_cand) {
        Ok((h, _)) => h,
        Err(e) => {
            append_svc_log(
                log_path,
                "ERROR",
                &format!(
                    "{} SHA-256 computation failed (fail-closed): {e}",
                    exe_cand.display()
                ),
            );
            return None;
        }
    };
    if hash_file.is_file() {
        let expected = match fs::read_to_string(&hash_file) {
            Ok(s) => s,
            Err(e) => {
                append_svc_log(
                    log_path,
                    "ERROR",
                    &format!(
                        "Failed to read bridge SHA-256 manifest {} (fail-closed): {e}",
                        hash_file.display()
                    ),
                );
                return None;
            }
        };
        let exp_clean = expected.trim().to_ascii_lowercase();
        let valid_hex = exp_clean.len() == 64 && exp_clean.bytes().all(|b| b.is_ascii_hexdigit());
        if !valid_hex || exp_clean != actual {
            append_svc_log(
                log_path,
                "ERROR",
                &format!(
                    "{} SHA-256 verification failed! expected='{}' actual={actual}",
                    exe_cand.display(),
                    if exp_clean.is_empty() {
                        "<empty>"
                    } else {
                        &exp_clean
                    }
                ),
            );
            return None;
        }
    } else if let Err(e) = write_atomic_utf8(&hash_file, &format!("{actual}\n")) {
        append_svc_log(
            log_path,
            "ERROR",
            &format!(
                "Failed to pin initial bridge SHA-256 manifest {} (fail-closed): {e}",
                hash_file.display()
            ),
        );
        return None;
    }
    Some(exe_cand)
}

pub fn optimize_tcp_stack_once(sup: &SupervisorPolicyCfg, log_path: &Path) {
    let (Some(want_fin), Some(want_tw), Some(want_mup)) = (
        sup.tcp_fin_wait2_delay,
        sup.tcp_timed_wait_delay,
        sup.tcp_max_user_port,
    ) else {
        return;
    };
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(tcp) = hklm.open_subkey_with_flags(
        crate::constants::REG_TCPIP_PARAMS_SUBKEY,
        KEY_READ | KEY_WRITE,
    ) else {
        return;
    };
    let fin_cur = tcp.get_value::<u32, _>("TcpFinWait2Delay").ok();
    let tw_cur = tcp.get_value::<u32, _>("TcpTimedWaitDelay").ok();
    let mup_cur = tcp.get_value::<u32, _>("MaxUserPort").ok();
    if fin_cur != Some(want_fin) || tw_cur != Some(want_tw) || mup_cur != Some(want_mup) {
        let _ = tcp.set_value("TcpFinWait2Delay", &want_fin);
        let _ = tcp.set_value("TcpTimedWaitDelay", &want_tw);
        let _ = tcp.set_value("MaxUserPort", &want_mup);
        append_svc_log(
            log_path,
            "INFO",
            &format!(
                "Optimized TCP stack (TcpFinWait2Delay={want_fin}s, TcpTimedWaitDelay={want_tw}s, MaxUserPort={want_mup})"
            ),
        );
    }
}

pub fn ensure_packet_driver_running(exe_path: &Path, sup: &SupervisorPolicyCfg, log_path: &Path) {
    let svc_name = sup.packet_driver_service.trim();
    if svc_name.is_empty() {
        return;
    }
    match query_service_state(svc_name) {
        WinServiceState::Running | WinServiceState::StartPending => {}
        WinServiceState::Missing => {
            let sys_file = sup.packet_driver_sys_file.trim();
            let sys_same = !sys_file.is_empty()
                && exe_path
                    .parent()
                    .is_some_and(|p| p.join(sys_file).is_file());
            if !sys_same {
                append_svc_log(
                    log_path,
                    "WARN",
                    &format!(
                        "{svc_name} driver service and {} both missing",
                        if sys_file.is_empty() {
                            "<sys>"
                        } else {
                            sys_file
                        }
                    ),
                );
            }
        }
        other => {
            append_svc_log(
                log_path,
                "WARN",
                &format!(
                    "{svc_name} state={}; attempting StartService",
                    other.as_str()
                ),
            );
            if let Err(e) = start_service_by_name(svc_name) {
                append_svc_log(
                    log_path,
                    "ERROR",
                    &format!("{svc_name} StartService failed: {e}"),
                );
            } else {
                std::thread::sleep(Duration::from_millis(800));
            }
        }
    }
}

pub fn spawn_proxybridge(
    exe_path: &Path,
    profile_path: &Path,
    work_dir: &Path,
    bridge_log: &Path,
    bridge_err: &Path,
) -> Option<Child> {
    spawn_bridge_with_spec(
        exe_path,
        profile_path,
        work_dir,
        bridge_log,
        bridge_err,
        &SupervisorPolicyCfg::default(),
    )
}

/// Spawn a configured proxy relay/bridge binary using `SupervisorPolicyCfg.bridge_cli_args` and configured log rotations.
pub fn spawn_bridge_with_spec(
    exe_path: &Path,
    profile_path: &Path,
    work_dir: &Path,
    bridge_log: &Path,
    bridge_err: &Path,
    sup: &SupervisorPolicyCfg,
) -> Option<Child> {
    let (out_max, out_keep) = sup
        .log_rotations
        .iter()
        .find(|r| r.file_name.eq_ignore_ascii_case("bridge.log"))
        .map_or((8 * 1024 * 1024, 10), |r| {
            (r.max_bytes.max(65_536), r.keep_files.max(1))
        });
    let (err_max, err_keep) = sup
        .log_rotations
        .iter()
        .find(|r| r.file_name.eq_ignore_ascii_case("bridge-error.log"))
        .map_or((1024 * 1024, 4), |r| {
            (r.max_bytes.max(65_536), r.keep_files.max(1))
        });
    let _ = rotate_log_file(bridge_log, out_max, out_keep, true);
    let _ = rotate_log_file(bridge_err, err_max, err_keep, true);
    let stdout_f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(bridge_log)
        .ok()?;
    let stderr_f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(bridge_err)
        .ok()?;
    let profile_str = profile_path.to_string_lossy().into_owned();
    let args: Vec<String> = if sup.bridge_cli_args.is_empty() {
        vec![
            "--profile".to_owned(),
            profile_str,
            "--verbose".to_owned(),
            "1".to_owned(),
        ]
    } else {
        sup.bridge_cli_args
            .iter()
            .map(|a| a.replace("{profile}", &profile_str))
            .collect()
    };

    let mut cmd = crate::os_env::hidden_command(exe_path);
    cmd.current_dir(work_dir)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_f))
        .stderr(Stdio::from(stderr_f));
    cmd.spawn().ok()
}

pub fn stop_all_bridges(child: &mut Option<Child>, extra_pids: &[u32]) {
    if let Some(ref mut ch) = child {
        let _ = ch.kill();
        let _ = ch.wait();
    }
    *child = None;
    for &pid in extra_pids {
        let _ = terminate_process_pid(pid);
    }
}

/// Forward engine error deltas via `LoggingPolicy`-governed, redacted, mutex-guarded writer when `main_dir` is provided.
pub fn forward_engine_errors_for_home(
    main_dir: Option<&Path>,
    out_dir: Option<&Path>,
    bridge_err: &Path,
    offset: &mut u64,
    svc_log: &Path,
    chunk_bytes: usize,
) {
    let Ok(meta) = fs::metadata(bridge_err) else {
        return;
    };
    let len = meta.len();
    if len < *offset {
        *offset = 0;
    }
    if len <= *offset {
        return;
    }
    let Ok(mut f) = File::open(bridge_err) else {
        return;
    };
    if f.seek(SeekFrom::Start(*offset)).is_err() {
        return;
    }
    let mut pooled = maint_core::global_io_buffer_pool().acquire();
    let max_take = chunk_bytes.clamp(512, pooled.len());
    let take = ((len - *offset) as usize).min(max_take);
    if let Ok(n) = f.read(&mut pooled[..take]) {
        *offset += n as u64;
        let text = String::from_utf8_lossy(&pooled[..n]);
        let batch: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| format!("[ENGINE] {t}"))
            .collect();
        if !batch.is_empty() {
            let refs: Vec<&str> = batch.iter().map(String::as_str).collect();
            if let Some(md) = main_dir {
                append_rotating_component_lines_with(
                    AppendComponentLogOpts {
                        main_dir: md,
                        out_dir,
                        log_path: svc_log,
                        component: "maintd-sys",
                        level: "WARN",
                        msgs: refs,
                        elevated: crate::os_env::is_current_process_admin(),
                    },
                    &crate::sync::Win32LockPort,
                );
            } else {
                append_rotating_component_lines_locked(
                    svc_log,
                    "maintd-sys",
                    "WARN",
                    refs,
                    2 * 1024 * 1024,
                    6,
                    &crate::sync::Win32LockPort,
                );
            }
        }
    }
}

/// Detect whether any caller-configured security/AV process names are active (`SupervisorPolicyCfg.conflict_av_processes`).
#[must_use]
pub fn detect_conflict_av_processes(av_names: &[String]) -> bool {
    let needles: Vec<String> = av_names
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if needles.is_empty() {
        return false;
    }
    any_process_matches_ci(&needles, &[])
}

pub fn spawn_doh_guard_thread(
    main_dir: PathBuf,
    setup_dir: PathBuf,
    archive_dir: PathBuf,
    wake: Arc<NamedEvent>,
    wait_ms_cfg: Arc<std::sync::atomic::AtomicU32>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let watcher_hold = IpInterfaceWatcher::register(Arc::clone(&wake)).ok();
        while !stop_requested() {
            let snap = global_config_plane_pool().snapshot_for(&main_dir);
            let net_cfg = snap
                .as_ref()
                .map(|s| (*s.network).clone())
                .unwrap_or_else(|_| NetworkConfig::default());
            if net_cfg.profile.enabled {
                let net_file = maint_core::HomePaths::new(&main_dir).network();
                let paths = DohPaths::with_files(&setup_dir, &archive_dir, &net_file, &net_file);
                let _ = ensure_doh_tick_for_network(&paths, &net_cfg, true, true);
            }
            if stop_requested() {
                break;
            }
            let wait_ms = wait_ms_cfg
                .load(std::sync::atomic::Ordering::Relaxed)
                .max(10_000);
            let _ = wake.wait(wait_ms);
        }
        drop(watcher_hold);
    })
}
