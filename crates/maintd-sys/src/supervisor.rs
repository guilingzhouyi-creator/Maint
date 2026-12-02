use maint_core::logging::rotate_log_file;
use maint_core::now_iso_utc;
use maint_core::sha256_hex_file;
use maint_core::sync::write_atomic_utf8;
use maint_win32::doh::ensure_doh_tick;
use maint_win32::network_win::{
    is_clash_gui_proc, query_service_state, start_service_by_name, IpInterfaceWatcher,
    WinServiceState,
};
use maint_win32::sync::NamedEvent;
use maint_win32::sys_info::stop_requested;
use maint_win32::{snapshot_process_names, terminate_process_pid};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::Duration;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

pub(crate) fn append_svc_log(log_path: &Path, level: &str, msg: &str) {
    let _ = rotate_log_file(log_path, 2 * 1024 * 1024, 6, true);
    if let Some(p) = log_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(
            f,
            "{} [{level:<5}] [maintd-sys] [{}] {msg}",
            now_iso_utc().replace('T', " "),
            std::process::id()
        );
    }
}

pub(crate) fn is_configured_upstream(name_lower: &str, cfg_names: &[String]) -> bool {
    if cfg_names.is_empty() {
        is_clash_gui_proc(name_lower)
    } else {
        cfg_names
            .iter()
            .any(|n| name_lower.contains(&n.trim().to_ascii_lowercase()))
    }
}

pub(crate) fn is_configured_bridge(name_lower: &str, cfg_names: &[String]) -> bool {
    if cfg_names.is_empty() {
        is_proxybridge_proc(name_lower)
    } else {
        cfg_names
            .iter()
            .any(|n| name_lower.contains(&n.trim().to_ascii_lowercase()))
    }
}

pub(crate) fn resolve_bridge_exe(root: &Path, setup_dir: &Path) -> Option<PathBuf> {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_owned());
    [
        PathBuf::from(pf).join(r"ProxyBridge\ProxyBridge_CLI.exe"),
        setup_dir.join("ProxyBridge_CLI.exe"),
        root.join("ProxyBridge_CLI.exe"),
    ]
    .into_iter()
    .find(|p| p.is_file())
}

pub(crate) fn resolve_bridge_profile(setup_dir: &Path) -> Option<PathBuf> {
    let localapp = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let candidates = [
        (!localapp.is_empty())
            .then(|| PathBuf::from(&localapp).join(r"ProxyBridge\antigravity.pbprofile")),
        Some(setup_dir.join("antigravity.pbprofile")),
    ];
    candidates.into_iter().flatten().find(|p| p.is_file())
}

pub(crate) fn verify_bridge_integrity(
    root: &Path,
    setup_dir: &Path,
    log_path: &Path,
) -> Option<PathBuf> {
    let exe_cand = resolve_bridge_exe(root, setup_dir)?;
    let hash_file = setup_dir.join(r"archive\proxybridge-cli.sha256");
    if let Ok((actual, _)) = sha256_hex_file(&exe_cand) {
        if hash_file.is_file() {
            if let Ok(expected) = fs::read_to_string(&hash_file) {
                let exp_clean = expected.trim().to_ascii_lowercase();
                if !exp_clean.is_empty() && exp_clean != actual {
                    append_svc_log(
                        log_path,
                        "ERROR",
                        &format!(
                            "ProxyBridge_CLI.exe SHA-256 mismatch! expected={exp_clean} actual={actual}"
                        ),
                    );
                    return None;
                }
            }
        } else {
            let _ = write_atomic_utf8(&hash_file, &format!("{actual}\n"));
        }
    }
    Some(exe_cand)
}

pub(crate) fn optimize_tcp_stack_once(log_path: &Path) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(tcp) = hklm.open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        KEY_READ | KEY_WRITE,
    ) else {
        return;
    };
    let fin_cur = tcp.get_value::<u32, _>("TcpFinWait2Delay").ok();
    let tw_cur = tcp.get_value::<u32, _>("TcpTimedWaitDelay").ok();
    let mup_cur = tcp.get_value::<u32, _>("MaxUserPort").ok();
    if fin_cur != Some(30) || tw_cur != Some(30) || mup_cur != Some(65534) {
        let _ = tcp.set_value("TcpFinWait2Delay", &30u32);
        let _ = tcp.set_value("TcpTimedWaitDelay", &30u32);
        let _ = tcp.set_value("MaxUserPort", &65534u32);
        append_svc_log(
            log_path,
            "INFO",
            "Optimized TCP stack (TcpFinWait2Delay=30s, TcpTimedWaitDelay=30s, MaxUserPort=65534)",
        );
    }
}

pub(crate) fn ensure_windivert_running(exe_path: &Path, log_path: &Path) {
    match query_service_state("WinDivert") {
        WinServiceState::Running | WinServiceState::StartPending => {}
        WinServiceState::Missing => {
            let sys_same = exe_path
                .parent()
                .is_some_and(|p| p.join("WinDivert64.sys").is_file());
            if !sys_same {
                append_svc_log(
                    log_path,
                    "WARN",
                    "WinDivert driver service and WinDivert64.sys both missing",
                );
            }
        }
        other => {
            append_svc_log(
                log_path,
                "WARN",
                &format!(
                    "WinDivert state={}; attempting StartService",
                    other.as_str()
                ),
            );
            if let Err(e) = start_service_by_name("WinDivert") {
                append_svc_log(
                    log_path,
                    "ERROR",
                    &format!("WinDivert StartService failed: {e}"),
                );
            } else {
                std::thread::sleep(Duration::from_millis(800));
            }
        }
    }
}

pub(crate) fn spawn_proxybridge(
    exe_path: &Path,
    profile_path: &Path,
    work_dir: &Path,
    bridge_log: &Path,
    bridge_err: &Path,
) -> Option<Child> {
    let _ = rotate_log_file(bridge_log, 8 * 1024 * 1024, 10, true);
    let _ = rotate_log_file(bridge_err, 1024 * 1024, 4, true);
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

    let mut cmd = maint_win32::hidden_command(exe_path);
    cmd.current_dir(work_dir)
        .args(["--profile", &profile_str, "--verbose", "1"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_f))
        .stderr(Stdio::from(stderr_f));
    cmd.spawn().ok()
}

pub(crate) fn stop_all_bridges(child: &mut Option<Child>, extra_pids: &[u32]) {
    if let Some(ref mut ch) = child {
        let _ = ch.kill();
        let _ = ch.wait();
    }
    *child = None;
    for &pid in extra_pids {
        let _ = terminate_process_pid(pid);
    }
}

pub(crate) fn forward_engine_errors(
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
        for line in text.lines() {
            let t = line.trim();
            if !t.is_empty() {
                append_svc_log(svc_log, "WARN", &format!("[ENGINE] {t}"));
            }
        }
    }
}

pub(crate) fn detect_huorong_active() -> bool {
    snapshot_process_names()
        .iter()
        .any(|p| p.name_lower.contains("hipsmain") || p.name_lower.contains("sysdiag"))
}

pub(crate) fn is_proxybridge_proc(name_lower: &str) -> bool {
    matches!(name_lower, "proxybridge_cli" | "proxybridge_cli.exe")
}

pub(crate) fn spawn_doh_guard_thread(
    setup_dir: PathBuf,
    archive_dir: PathBuf,
    wake: Arc<NamedEvent>,
    wait_ms_cfg: Arc<std::sync::atomic::AtomicU32>,
) {
    std::thread::spawn(move || {
        let watcher_hold = IpInterfaceWatcher::register(Arc::clone(&wake)).ok();
        while !stop_requested() {
            let _ = ensure_doh_tick(&setup_dir, &archive_dir, true, true);
            let wait_ms = wait_ms_cfg
                .load(std::sync::atomic::Ordering::Relaxed)
                .max(10_000);
            let _ = wake.wait(wait_ms);
        }
        drop(watcher_hold);
    });
}
