#![windows_subsystem = "windows"]

#[cfg(feature = "mimalloc-alloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod supervisor;

use maint_core::config::{expand_env_vars, Policy};
use maint_core::discovery::{resolve_maint_home, resolve_out_dir_from_home};
use maint_core::logging::{new_op_id, LogLevel, MaintEvent};
use maint_core::now_iso_utc;
use maint_core::pool::global_policy_pool;
use maint_core::ports_file_sig;
#[cfg(test)]
use maint_core::sha256_hex_file;
#[cfg(test)]
use maint_core::sync::write_atomic_utf8;
use maint_win32::daemon_rt::{
    create_named_event_or_exit, read_prev_daemon_meta, write_daemon_state_json,
};
use maint_win32::doh::{
    apply_proxy_hardening_with, ensure_doh_tick_with, remove_wsl_portproxy_with,
    resolve_wsl_portproxy_listen_port,
};
#[cfg(feature = "testing")]
use maint_win32::network_win::query_service_state;
use maint_win32::network_win::{
    set_winhttp_session_pool_max_entries, tcp_connect_probe, test_socks5_upstream,
};
use maint_win32::os_env::{is_current_process_admin, write_maint_event};
use maint_win32::sync::{NamedEvent, NamedMutex};
use maint_win32::sys_info::{
    enable_ctrl_c_handler, install_lifecycle_message_pump, mark_shutdown_flushed,
    query_os_boot_and_uptime, query_power_transition, stop_requested, take_wake_requested,
};
use maint_win32::tz_lookup::{
    query_current_windows_tz, read_tz_sync_request, set_windows_tz, write_tz_sync_request,
};
use maint_win32::{
    evaluate_low_priority_standby_rescue, find_matching_process_pids_ci,
    purge_low_priority_standby_list, query_os_memory_quick, query_system_memory_lists,
    terminate_process_pid,
};
use serde::Serialize;
use std::fs;
#[cfg(feature = "testing")]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
#[cfg(test)]
use std::time::UNIX_EPOCH;
use std::time::{Duration, Instant};
#[cfg(feature = "testing")]
use supervisor::resolve_bridge_exe;
use supervisor::{
    append_svc_log, detect_huorong_active, ensure_packet_driver_running, forward_engine_errors,
    optimize_tcp_stack_once, resolve_bridge_profile, spawn_doh_guard_thread, spawn_proxybridge,
    stop_all_bridges, verify_bridge_integrity,
};

#[derive(Debug, Default)]
struct Args {
    #[cfg(feature = "testing")]
    self_test: bool,
    once: bool,
    root_dir: Option<PathBuf>,
    main_dir: Option<PathBuf>,
    skip_doh: bool,
    /// Windowless High-IL DoH wake/nudge entrypoint for Scheduled Tasks (`\DNS-DoH-Guard`).
    bg_doh_nudge: bool,
}

impl Args {
    fn try_parse_from<I, T>(iter: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let mut out = Self::default();
        let mut it = iter.into_iter().map(Into::into);
        let _prog = it.next();
        while let Some(arg) = it.next() {
            match arg.as_str() {
                #[cfg(feature = "testing")]
                "--self-test" => out.self_test = true,
                "--once" => out.once = true,
                "--skip-doh" => out.skip_doh = true,
                "--bg-doh-nudge" => out.bg_doh_nudge = true,
                "--root-dir" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "missing --root-dir value".to_owned())?;
                    out.root_dir = Some(PathBuf::from(v));
                }
                "--home" | "--main-dir" => {
                    let v = it.next().ok_or_else(|| format!("missing {arg} value"))?;
                    out.main_dir = Some(PathBuf::from(v));
                }
                "-V" | "--version" => {
                    return Err(format!("maintd-sys {}", env!("CARGO_PKG_VERSION")))
                }
                "-h" | "--help" => {
                    return Err("maintd-sys [--once] [--skip-doh] [--bg-doh-nudge] [--root-dir PATH] [--home PATH] [--main-dir PATH]".to_owned());
                }
                other => return Err(format!("unknown flag: {other}")),
            }
        }
        Ok(out)
    }

    fn parse_cli() -> Self {
        let raw: Vec<String> = std::env::args().collect();
        match Self::try_parse_from(raw.iter().cloned()) {
            Ok(a) => a,
            Err(msg) => {
                if raw
                    .iter()
                    .any(|a| matches!(a.as_str(), "-V" | "--version" | "-h" | "--help"))
                {
                    println!("{msg}");
                    std::process::exit(0);
                }
                eprintln!("{msg}");
                std::process::exit(2);
            }
        }
    }
}

#[cfg(feature = "testing")]
#[derive(Debug, Serialize)]
struct SelfTestResult {
    ok: bool,
    is_admin: bool,
    root_dir: String,
    ports_valid: bool,
    bridge_exe_present: bool,
    bridge_profile_present: bool,
    windivert_state: String,
    supervisor_mutex_held: bool,
}

fn resolve_proxy_root(cli_root: Option<PathBuf>, policy: &Policy) -> PathBuf {
    cli_root.unwrap_or_else(|| PathBuf::from(expand_env_vars(&policy.network_profile.proxy_root)))
}

fn resolve_main_dir(cli_main: Option<PathBuf>) -> PathBuf {
    resolve_maint_home(cli_main.as_deref(), std::env::current_exe().ok().as_deref()).main_dir
}

struct SysStateSnap<'a> {
    uptime_sec: u64,
    status: &'a str,
    bridge_enabled: bool,
    bridge_port: u16,
    upstream_port: u16,
    port_ready: Option<bool>,
    rapid_fails: u32,
    fault_notified: bool,
    boot_time_utc: &'a str,
    clean_shutdown: bool,
    last_clean_shutdown_utc: Option<&'a str>,
    last_wake_utc: Option<&'a str>,
    last_mem_rescue_utc: Option<&'a str>,
    mem_rescue_count: u32,
    config_generation: u64,
    hot_reload_lkg: bool,
    telemetry: &'a UsnTelemetryBatch,
}

#[derive(Serialize)]
struct SysStateRecord<'a> {
    schema: u8,
    daemon: &'static str,
    version: &'static str,
    il: &'static str,
    pid: u32,
    ts: String,
    #[serde(rename = "uptimeSec")]
    uptime_sec: u64,
    status: &'a str,
    #[serde(rename = "bridgeEnabled")]
    bridge_enabled: bool,
    #[serde(rename = "bridgePort")]
    bridge_port: u16,
    #[serde(rename = "upstreamPort")]
    upstream_port: u16,
    #[serde(rename = "portReady")]
    port_ready: Option<bool>,
    #[serde(rename = "rapidFails")]
    rapid_fails: u32,
    #[serde(rename = "faultNotified")]
    fault_notified: bool,
    #[serde(rename = "bootTimeUtc")]
    boot_time_utc: &'a str,
    #[serde(rename = "cleanShutdown")]
    clean_shutdown: bool,
    #[serde(rename = "lastCleanShutdownUtc")]
    last_clean_shutdown_utc: Option<&'a str>,
    #[serde(rename = "lastWakeUtc")]
    last_wake_utc: Option<&'a str>,
    #[serde(rename = "lastMemRescueUtc")]
    last_mem_rescue_utc: Option<&'a str>,
    #[serde(rename = "memRescueCount")]
    mem_rescue_count: u32,
    #[serde(rename = "configGeneration")]
    config_generation: u64,
    #[serde(rename = "hotReloadLkg")]
    hot_reload_lkg: bool,
    #[serde(rename = "systemUsnJournalId")]
    system_usn_journal_id: Option<u64>,
    #[serde(rename = "systemUsnNext")]
    system_usn_next: Option<i64>,
    #[serde(rename = "systemUsnLowestValid")]
    system_usn_lowest_valid: Option<i64>,
    #[serde(rename = "systemUsnDirtyPrefixes")]
    system_usn_dirty_prefixes: &'a [String],
    #[serde(rename = "kernelRingDrained")]
    kernel_ring_drained: usize,
    #[serde(rename = "lastKernelEventKind")]
    last_kernel_event_kind: Option<&'static str>,
    #[serde(rename = "lastKernelEventQpc")]
    last_kernel_event_qpc: u64,
}

struct UsnTelemetryBatch {
    usn_journal: Option<maint_win32::usn_journal::UsnJournalHead>,
    dirty_prefixes: Vec<String>,
    ring_drained: usize,
    last_event_kind: Option<&'static str>,
    last_event_qpc: u64,
}

struct UsnDirtyTracker {
    prev_heads: std::collections::HashMap<String, maint_win32::usn_journal::UsnJournalHead>,
    refs_watchers: Vec<(String, maint_win32::RefsDirWatcher)>,
    sticky_dirty_prefixes: std::collections::VecDeque<(String, u8)>,
    sticky_dirty_set: maint_core::FastHashSet<String>,
    ring: maint_win32::LockFreeRing<maint_win32::KernelEventSample, 64>,
}

impl UsnDirtyTracker {
    fn new() -> Self {
        Self {
            prev_heads: std::collections::HashMap::new(),
            refs_watchers: Vec::new(),
            sticky_dirty_prefixes: std::collections::VecDeque::with_capacity(128),
            sticky_dirty_set: Default::default(),
            ring: maint_win32::LockFreeRing::new(),
        }
    }

    fn ensure_refs_watchers(&mut self, vols: &[maint_win32::VolumeSpaceInfo]) {
        let desired: Vec<String> = vols
            .iter()
            .filter(|v| v.fs.eq_ignore_ascii_case("refs"))
            .map(|v| v.drive.clone())
            .collect();
        self.refs_watchers
            .retain(|(drv, _)| desired.iter().any(|d| d.eq_ignore_ascii_case(drv)));
        for drv in desired {
            if !self
                .refs_watchers
                .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(&drv))
            {
                let root = Path::new(&drv);
                if let Some(w) = maint_win32::RefsDirWatcher::start(root) {
                    self.refs_watchers.push((drv, w));
                }
            }
        }
    }

    fn record_event(&mut self, kind: maint_win32::KernelEventKind, count_or_pid: u32) {
        let _ = self
            .ring
            .try_push(maint_win32::KernelEventSample::now(kind, count_or_pid));
    }

    fn drain_telemetry(&mut self) -> (usize, Option<&'static str>, u64) {
        let mut drained = Vec::new();
        let n = self.ring.drain_batch(&mut drained, 64);
        let last = drained.last().copied();
        let kind_str = last.map(|ev| match ev.kind {
            maint_win32::KernelEventKind::UsnDirtyTick => "UsnDirtyTick",
            maint_win32::KernelEventKind::ProcessSample => "ProcessSample",
            maint_win32::KernelEventKind::ConfigHotReload => "ConfigHotReload",
            maint_win32::KernelEventKind::BridgeRestart => "BridgeRestart",
        });
        (n, kind_str, last.map_or(0, |ev| ev.qpc_ticks))
    }

    fn collect(&mut self, sys_drive: &str) -> UsnTelemetryBatch {
        let (batch, _) = self.collect_with_delta(sys_drive);
        batch
    }

    fn collect_with_delta(&mut self, sys_drive: &str) -> (UsnTelemetryBatch, bool) {
        let sys_head = maint_win32::usn_journal::query_ntfs_usn_head(sys_drive);
        let all_vols = maint_win32::filesystem_ntfs::query_fixed_volumes();
        self.ensure_refs_watchers(&all_vols);
        let fixed_ntfs: Vec<String> = {
            let mut list: Vec<String> = all_vols
                .iter()
                .filter(|v| v.fs.eq_ignore_ascii_case("ntfs"))
                .map(|v| v.drive.clone())
                .collect();
            if list.is_empty() {
                list.push(sys_drive.to_owned());
            }
            list
        };
        let mut newly_dirty: Vec<String> = Vec::new();
        let mut any_wrap_or_dirty = false;
        for drv in fixed_ntfs {
            let cur = if drv.eq_ignore_ascii_case(sys_drive) {
                sys_head
            } else {
                maint_win32::usn_journal::query_ntfs_usn_head(&drv)
            };
            let Some(mut now_h) = cur else {
                continue;
            };
            if let Some(prev) = self.prev_heads.get(&drv).copied() {
                if prev.journal_id != now_h.journal_id || now_h.lowest_valid_usn > prev.next_usn {
                    // Journal reset or wrapped: keep root marked dirty so next zone pass rescans cleanly.
                    any_wrap_or_dirty = true;
                    newly_dirty.push(format!("{drv}\\"));
                } else if now_h.next_usn > prev.next_usn {
                    if let Some(summary) = maint_win32::usn_journal::read_usn_dirty_parents(
                        &drv,
                        prev.next_usn,
                        now_h.journal_id,
                        4096,
                    ) {
                        // Step monotonically only to `summary.next_usn` so unread records aren't skipped.
                        now_h.next_usn = summary.next_usn.max(prev.next_usn);
                        if summary.wrapped || summary.incomplete {
                            any_wrap_or_dirty = true;
                            newly_dirty.push(format!("{drv}\\"));
                        }
                        if !summary.dirty_paths.is_empty() {
                            any_wrap_or_dirty = true;
                            newly_dirty.extend(summary.dirty_paths);
                        }
                        self.record_event(
                            maint_win32::KernelEventKind::UsnDirtyTick,
                            summary.records_read.min(u32::MAX as usize) as u32,
                        );
                    }
                }
            }
            self.prev_heads.insert(drv, now_h);
        }
        // Merge non-blocking ReFS `ReadDirectoryChangesW` dirty directory notifications cleanly.
        let mut refs_dirty_total = 0usize;
        for (_drv, watcher) in &mut self.refs_watchers {
            let refs_dirty = watcher.poll_dirty_prefixes(32);
            if !refs_dirty.is_empty() {
                any_wrap_or_dirty = true;
                refs_dirty_total = refs_dirty_total.saturating_add(refs_dirty.len());
                newly_dirty.extend(refs_dirty);
            }
        }
        if refs_dirty_total > 0 {
            self.record_event(
                maint_win32::KernelEventKind::UsnDirtyTick,
                refs_dirty_total.min(u32::MAX as usize) as u32,
            );
        }
        // Decay existing sticky prefixes independently per tick so old unrelated prefixes expire naturally.
        self.sticky_dirty_prefixes.retain_mut(|(prefix, ttl)| {
            *ttl = ttl.saturating_sub(1);
            if *ttl == 0 {
                self.sticky_dirty_set.remove(&prefix.to_ascii_lowercase());
                false
            } else {
                true
            }
        });
        if any_wrap_or_dirty {
            for p in newly_dirty {
                let p_low = p.to_ascii_lowercase();
                if self.sticky_dirty_set.contains(&p_low) {
                    if let Some((_, ttl)) = self
                        .sticky_dirty_prefixes
                        .iter_mut()
                        .find(|(x, _)| x.eq_ignore_ascii_case(&p))
                    {
                        *ttl = 6;
                    }
                } else {
                    if self.sticky_dirty_prefixes.len() >= 128 {
                        if let Some((old_p, _)) = self.sticky_dirty_prefixes.pop_front() {
                            self.sticky_dirty_set.remove(&old_p.to_ascii_lowercase());
                        }
                    }
                    self.sticky_dirty_set.insert(p_low);
                    self.sticky_dirty_prefixes.push_back((p, 6));
                }
            }
        }
        let (ring_drained, last_event_kind, last_event_qpc) = self.drain_telemetry();
        let effective_head = self.prev_heads.get(sys_drive).copied().or(sys_head);
        let batch = UsnTelemetryBatch {
            usn_journal: effective_head,
            dirty_prefixes: self
                .sticky_dirty_prefixes
                .iter()
                .map(|(p, _)| p.clone())
                .collect(),
            ring_drained,
            last_event_kind,
            last_event_qpc,
        };
        (batch, any_wrap_or_dirty)
    }
}

fn write_sys_state_snapshot(path: &Path, snap: &SysStateSnap<'_>) {
    let rec = SysStateRecord {
        schema: 2,
        daemon: "maintd-sys",
        version: env!("CARGO_PKG_VERSION"),
        il: "High",
        pid: std::process::id(),
        ts: maint_core::now_iso_utc(),
        uptime_sec: snap.uptime_sec,
        status: snap.status,
        bridge_enabled: snap.bridge_enabled,
        bridge_port: snap.bridge_port,
        upstream_port: snap.upstream_port,
        port_ready: snap.port_ready,
        rapid_fails: snap.rapid_fails,
        fault_notified: snap.fault_notified,
        boot_time_utc: snap.boot_time_utc,
        clean_shutdown: snap.clean_shutdown,
        last_clean_shutdown_utc: snap.last_clean_shutdown_utc,
        last_wake_utc: snap.last_wake_utc,
        last_mem_rescue_utc: snap.last_mem_rescue_utc,
        mem_rescue_count: snap.mem_rescue_count,
        config_generation: snap.config_generation,
        hot_reload_lkg: snap.hot_reload_lkg,
        system_usn_journal_id: snap.telemetry.usn_journal.map(|u| u.journal_id),
        system_usn_next: snap.telemetry.usn_journal.map(|u| u.next_usn),
        system_usn_lowest_valid: snap.telemetry.usn_journal.map(|u| u.lowest_valid_usn),
        system_usn_dirty_prefixes: &snap.telemetry.dirty_prefixes,
        kernel_ring_drained: snap.telemetry.ring_drained,
        last_kernel_event_kind: snap.telemetry.last_event_kind,
        last_kernel_event_qpc: snap.telemetry.last_event_qpc,
    };
    write_daemon_state_json(path, &rec);
}

fn wait_sys_events(
    stop_ev: &NamedEvent,
    wake_ev: &NamedEvent,
    reload_ev: &NamedEvent,
    mem_rescue_ev: &NamedEvent,
    tz_sync_ev: &NamedEvent,
    timeout_ms: u32,
) -> (bool, bool, bool) {
    match NamedEvent::wait_any(
        &[stop_ev, wake_ev, reload_ev, mem_rescue_ev, tz_sync_ev],
        timeout_ms,
    ) {
        Some(2) => (true, false, false),
        Some(3) => (false, true, false),
        Some(4) => (false, false, true),
        _ => (false, false, false),
    }
}

fn maybe_handle_sys_tz_sync(main_dir: &Path, out_dir: &Path, svc_log: &Path) -> bool {
    let req_path = out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST);
    let Some(mut req) = read_tz_sync_request(&req_path) else {
        return false;
    };
    if req.applied_utc.is_some() || req.target_win_tz.trim().is_empty() {
        return false;
    }
    let cur = query_current_windows_tz();
    let ok = if cur.eq_ignore_ascii_case(&req.target_win_tz) {
        true
    } else {
        set_windows_tz(&req.target_win_tz)
    };
    req.applied_utc = Some(now_iso_utc());
    req.applied_ok = Some(ok);
    let _ = write_tz_sync_request(&req_path, &req);
    let msg = format!(
        "[SYS_TZ_SYNC] target={} iana={} reason={} prev={} ok={ok}",
        req.target_win_tz, req.target_iana, req.reason, cur
    );
    append_svc_log(svc_log, if ok { "INFO" } else { "WARN" }, &msg);
    let op_id = new_op_id("systz");
    let data = serde_json::json!({
        "winTz": req.target_win_tz,
        "iana": req.target_iana,
        "prevWinTz": cur,
        "reason": req.reason,
        "ok": ok,
    });
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir,
        component: "maintd-sys",
        event: "sys_tz_sync",
        message: &msg,
        level: if ok { LogLevel::Info } else { LogLevel::Warn },
        op_id: &op_id,
        data: Some(&data),
    });
    true
}

fn generic_upstream_fallbacks_cached() -> &'static [&'static str] {
    static CACHE: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            maint_core::config::catalog::KNOWN_PROXY_STACK_SPECS
                .iter()
                .filter(|s| !s.is_bridge)
                .flat_map(|s| s.process_names.iter().copied())
                .collect()
        })
        .as_slice()
}

fn maybe_handle_standby_rescue(
    policy: &Policy,
    main_dir: &Path,
    svc_log: &Path,
    last_rescue_at: &mut Option<Instant>,
    last_rescue_utc: &mut Option<String>,
    rescue_count: &mut u32,
) -> bool {
    let age_min = last_rescue_at.map(|inst| inst.elapsed().as_secs_f64() / 60.0);
    let since_wake_sec = query_power_transition().since_wake_sec;
    let (Some(lists), Ok(mem)) = (query_system_memory_lists(), query_os_memory_quick()) else {
        append_svc_log(
            svc_log,
            "WARN",
            "[MEM_RESCUE_SKIP] reason=kernel_query_unavailable",
        );
        return false;
    };
    let dec = evaluate_low_priority_standby_rescue(
        &lists,
        mem.commit_pct,
        &policy.runtime_monitoring,
        age_min,
        since_wake_sec,
    );
    if !dec.should_purge {
        append_svc_log(
            svc_log,
            "INFO",
            &format!(
                "[MEM_RESCUE_SKIP] reason={:?} commit={}% lowPrio={}G highPrio={}G freeZero={}G",
                dec.skip_reason,
                mem.commit_pct,
                dec.low_prio_gb,
                dec.high_prio_gb,
                dec.free_zero_gb
            ),
        );
        return false;
    }
    match purge_low_priority_standby_list() {
        Ok(true) => {
            *last_rescue_at = Some(Instant::now());
            *rescue_count = rescue_count.saturating_add(1);
            let ts = now_iso_utc();
            *last_rescue_utc = Some(ts);
            let after_low_gb = query_system_memory_lists()
                .map_or(dec.low_prio_gb, |after| after.low_priority_standby_gb);
            let msg = format!(
                "commit={}% lowPrioBefore={}G lowPrioAfter={}G highPrio={}G freeZero={}G",
                mem.commit_pct, dec.low_prio_gb, after_low_gb, dec.high_prio_gb, dec.free_zero_gb
            );
            append_svc_log(svc_log, "INFO", &format!("[MEM_RESCUE] {msg}"));
            let op_id = new_op_id("rescue");
            let _ = write_maint_event(MaintEvent {
                out_dir: None,
                main_dir,
                component: "maintd-sys",
                event: "standby_low_prio_purge",
                message: &msg,
                level: LogLevel::Info,
                op_id: &op_id,
                data: None,
            });
            true
        }
        Ok(false) => {
            append_svc_log(svc_log, "WARN", "[MEM_RESCUE_SKIP] reason=privilege_denied");
            false
        }
        Err(e) => {
            append_svc_log(svc_log, "WARN", &format!("[MEM_RESCUE_ERR] {e}"));
            false
        }
    }
}

#[cfg(feature = "testing")]
fn verify_admin_or_exit(self_test: bool) -> bool {
    self_test || is_current_process_admin()
}

#[cfg(not(feature = "testing"))]
fn verify_admin_or_exit() -> bool {
    is_current_process_admin()
}

fn cleanup_wsl_portproxy_for_setup(
    setup_dir: &Path,
    sup: &maint_core::config::SupervisorPolicyCfg,
    svc_log: &Path,
) {
    let Some(wsl_port) = resolve_wsl_portproxy_listen_port(setup_dir) else {
        return;
    };
    let (ok, changed) = remove_wsl_portproxy_with(wsl_port, sup);
    if changed {
        append_svc_log(
            svc_log,
            "INFO",
            &format!("[PORTPROXY_CLEANUP] listenPort={wsl_port} ok={ok}"),
        );
    }
}

fn main() {
    let _ = maint_core::sync::sweep_stale_sync_artifacts();
    let args = Args::parse_cli();
    let main_dir = resolve_main_dir(args.main_dir);
    let initial_snap = global_policy_pool().snapshot_for(&main_dir).ok();
    let mut policy = initial_snap
        .as_ref()
        .map_or_else(|| Arc::new(Policy::default()), |s| Arc::clone(&s.policy));
    let mut cfg_generation = initial_snap.as_ref().map_or(0, |s| s.generation);
    let mut hot_reload_lkg = false;
    let root = resolve_proxy_root(args.root_dir.clone(), &policy);
    let setup_dir = if args.root_dir.is_some() || policy.network_ssot_path.trim().is_empty() {
        root.join("setup")
    } else {
        policy.resolved_proxy_setup_dir()
    };
    let archive_dir = setup_dir.join("archive");
    let svc_log = root.join("service.log");

    if args.bg_doh_nudge {
        let wake_name = policy.network_profile.resolved_sys_wake_event();
        let signaled = NamedEvent::signal_existing(wake_name);
        if !signaled && is_current_process_admin() && policy.network_profile.enabled {
            let _ = ensure_doh_tick_with(
                &setup_dir,
                &archive_dir,
                &policy.network_profile,
                true,
                true,
            );
        }
        return;
    }

    #[cfg(feature = "testing")]
    let allow_run = verify_admin_or_exit(args.self_test);
    #[cfg(not(feature = "testing"))]
    let allow_run = verify_admin_or_exit();
    if !allow_run {
        append_svc_log(
            &svc_log,
            "ERROR",
            "maintd-sys started without Administrator token; exit=2",
        );
        std::process::exit(2);
    }

    #[cfg(feature = "testing")]
    if args.self_test {
        let sup_pol = &policy.network_profile.supervisor_policy;
        let ports_ok = maint_core::cached_ports_config(
            &setup_dir.join(maint_core::config::catalog::FILE_PORTS_JSON),
        )
        .is_ok();
        let exe_ok = resolve_bridge_exe(&root, &setup_dir, sup_pol).is_some();
        let prof_ok = resolve_bridge_profile(&root, &setup_dir, sup_pol).is_some();
        let drv = sup_pol.packet_driver_service.trim();
        let wd = if drv.is_empty() {
            "NotConfigured".to_owned()
        } else {
            format!("{:?}", query_service_state(drv))
        };
        let res = SelfTestResult {
            ok: ports_ok && exe_ok && prof_ok,
            is_admin: is_current_process_admin(),
            root_dir: root.display().to_string(),
            ports_valid: ports_ok,
            bridge_exe_present: exe_ok,
            bridge_profile_present: prof_ok,
            windivert_state: wd,
            supervisor_mutex_held: NamedMutex::is_existing(
                policy.network_profile.resolved_supervisor_mutex(),
            ),
        };
        if let Ok(js) = serde_json::to_string(&res) {
            let mut line = js;
            line.push('\n');
            let _ = std::io::stdout().write_all(line.as_bytes());
        }
        return;
    }

    let sup_mutex_name = policy.network_profile.resolved_supervisor_mutex();
    let wake_ev_name = policy.network_profile.resolved_sys_wake_event();
    let stop_ev_name = policy.network_profile.resolved_sys_stop_event();

    let Ok(Some(_sup_mtx)) = NamedMutex::acquire_single_instance(sup_mutex_name) else {
        append_svc_log(
            &svc_log,
            "INFO",
            "Supervisor mutex already held; exiting cleanly.",
        );
        return;
    };

    enable_ctrl_c_handler();
    let stop_ev = create_named_event_or_exit(
        stop_ev_name,
        maint_core::config::catalog::EVENT_SYS_STOP_FALLBACK,
        false,
    );
    let doh_wake_ev = create_named_event_or_exit(
        wake_ev_name,
        maint_core::config::catalog::EVENT_SYS_DOH_FALLBACK,
        false,
    );
    let power_wake_name = format!(r"Local\MaintSysPowerWake_{}", std::process::id());
    let wake_ev = create_named_event_or_exit(
        &power_wake_name,
        maint_core::config::catalog::EVENT_SYS_DOH_FALLBACK,
        false,
    );
    let reload_ev_name = policy.hot_reload.resolved_sys_reload_event().to_owned();
    let reload_ev = create_named_event_or_exit(
        &reload_ev_name,
        maint_core::config::catalog::EVENT_SYS_RELOAD_FALLBACK,
        true,
    );
    let mem_rescue_ev_name = policy
        .runtime_monitoring
        .resolved_sys_mem_rescue_event()
        .to_owned();
    let mem_rescue_ev = create_named_event_or_exit(
        &mem_rescue_ev_name,
        maint_core::config::catalog::EVENT_SYS_MEM_RESCUE_FALLBACK,
        true,
    );
    let tz_sync_ev_name = policy
        .network_profile
        .resolved_sys_tz_sync_event()
        .to_owned();
    let tz_sync_ev = create_named_event_or_exit(
        &tz_sync_ev_name,
        maint_core::config::catalog::EVENT_SYS_TZ_SYNC_FALLBACK,
        true,
    );
    let doh_wait_ms_cfg = Arc::new(AtomicU32::new(
        policy.daemon_schedule.resolved_doh_guard_wait_ms(),
    ));
    const DEFAULT_BRIDGE_FALLBACK: &[&str] = &["proxybridge_cli", "proxybridge_cli.exe"];

    if args.once {
        if policy.network_profile.enabled {
            let _ = ensure_doh_tick_with(
                &setup_dir,
                &archive_dir,
                &policy.network_profile,
                true,
                true,
            );
        }
        return;
    }

    install_lifecycle_message_pump(Arc::clone(&stop_ev), Some(Arc::clone(&wake_ev)));

    if policy.network_profile.enabled {
        let _ = apply_proxy_hardening_with(&policy.network_profile);
        optimize_tcp_stack_once(&policy.network_profile.supervisor_policy, &svc_log);
    } else {
        cleanup_wsl_portproxy_for_setup(
            &setup_dir,
            &policy.network_profile.supervisor_policy,
            &svc_log,
        );
    }
    let doh_thread = if !args.skip_doh {
        Some(spawn_doh_guard_thread(
            main_dir.clone(),
            setup_dir.clone(),
            archive_dir.clone(),
            Arc::clone(&doh_wake_ev),
            Arc::clone(&doh_wait_ms_cfg),
        ))
    } else {
        None
    };

    let op_id = new_op_id("sysd");
    let _ = write_maint_event(MaintEvent {
        out_dir: None,
        main_dir: &main_dir,
        component: "maintd-sys",
        event: "daemon_start",
        message: "Elevated ProxyBridge + DoH Guard supervisor online",
        level: LogLevel::Info,
        op_id: &op_id,
        data: None,
    });
    append_svc_log(&svc_log, "INFO", "maintd-sys supervisor online");

    let mut ports_sig = ports_file_sig(&setup_dir);
    let mut ports_cfg_opt = maint_core::cached_ports_config(
        &setup_dir.join(maint_core::config::catalog::FILE_PORTS_JSON),
    )
    .ok();
    let (mut upstream_port, mut bridge_port) = ports_cfg_opt.as_ref().map_or((0, 0), |c| {
        c.resolve_proxy_ports(
            &policy.network_profile.upstream_role,
            &policy.network_profile.bridge_role,
        )
    });
    let mut bridge_enabled = policy.network_profile.enabled && upstream_port > 0 && bridge_port > 0;
    if !bridge_enabled {
        append_svc_log(
            &svc_log,
            "INFO",
            "ProxyBridge supervision disabled (network_profile disabled or ports.json missing)",
        );
    }

    let mut backoff_sched: Vec<u64> = policy.daemon_schedule.resolved_backoff_schedule();
    let mut stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
    let mut cb_after = policy.daemon_schedule.resolved_circuit_break_after();
    let mut hb_sec = policy.daemon_schedule.resolved_sys_heartbeat_sec();
    let mut base_poll_ms = policy.daemon_schedule.resolved_poll_sleep_ms();
    let mut stable_poll_ms = policy.daemon_schedule.resolved_stable_poll_sleep_ms();
    let mut snap_interval_sec = policy
        .daemon_schedule
        .resolved_state_snapshot_interval_sec();
    set_winhttp_session_pool_max_entries(policy.runtime_pools.http_session_pool_max_entries);
    maint_core::global_io_buffer_pool()
        .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);

    let bridge_log = root.join("bridge.log");
    let bridge_err = root.join("bridge-error.log");
    let mut err_offset = fs::metadata(&bridge_err).map(|m| m.len()).unwrap_or(0);
    let mut child: Option<Child> = None;
    let mut rapid_fails = 0u32;
    let mut fault_notified = false;
    let mut port_down_streak = 0u32;
    let mut stable_hits = 0u32;
    let mut bridge_retry_not_before: Option<Instant> = None;
    let mut last_port_ready: Option<bool> = None;
    let mut last_hb = Instant::now();
    let mut last_snap = Instant::now();
    let mut last_cfg_poll = Instant::now();
    let mut reload_requested = false;
    let mut mem_rescue_requested = false;
    let mut tz_sync_requested = false;
    let out_dir = resolve_out_dir_from_home(&main_dir, None);
    let mut last_mem_rescue_at: Option<Instant> = None;
    let mut last_mem_rescue_utc: Option<String> = None;
    let mut mem_rescue_count = 0u32;
    let mut last_reload_err: Option<String> = None;
    let started_at = Instant::now();
    let state_path = out_dir.join(maint_core::config::catalog::REL_DAEMON_SYS_STATE);
    let (boot_dt, _, _) = query_os_boot_and_uptime();
    let boot_time_utc = boot_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let prev_sys = read_prev_daemon_meta(&state_path);
    let last_clean_shutdown_utc = prev_sys.last_clean_shutdown_utc;
    if prev_sys.clean_shutdown == Some(false) {
        append_svc_log(
            &svc_log,
            "WARN",
            &format!(
                "daemon_unclean_restart prevBoot={} prevTs={} curBoot={boot_time_utc}",
                prev_sys.boot_time_utc, prev_sys.ts
            ),
        );
    }
    let mut last_wake_utc: Option<String> = None;
    let mut usn_tracker = UsnDirtyTracker::new();
    let mut last_usn_micro = Instant::now();
    const USN_MICRO_POLL_SEC: u64 = 20;
    let init_telem = usn_tracker.collect(&policy.resolved_system_drive());

    write_sys_state_snapshot(
        &state_path,
        &SysStateSnap {
            uptime_sec: 0,
            status: if bridge_enabled {
                "online"
            } else {
                "idle_disabled"
            },
            bridge_enabled,
            bridge_port,
            upstream_port,
            port_ready: None,
            rapid_fails: 0,
            fault_notified: false,
            boot_time_utc: &boot_time_utc,
            clean_shutdown: false,
            last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
            last_wake_utc: None,
            last_mem_rescue_utc: None,
            mem_rescue_count: 0,
            config_generation: cfg_generation,
            hot_reload_lkg,
            telemetry: &init_telem,
        },
    );

    while !stop_requested() {
        let mut state_changed = false;
        let explicit_reload = std::mem::take(&mut reload_requested);
        let reload_iv = policy.hot_reload.resolved_check_interval_sec();
        if explicit_reload
            || (policy.hot_reload.enabled && last_cfg_poll.elapsed().as_secs() >= reload_iv)
        {
            last_cfg_poll = Instant::now();
            let snap_res = if explicit_reload {
                global_policy_pool().force_reload(&main_dir)
            } else {
                global_policy_pool().snapshot_for(&main_dir)
            };
            let cur_ports_sig = if policy.hot_reload.watch_ports_json {
                ports_file_sig(&setup_dir)
            } else {
                ports_sig
            };
            if let Ok(snap) = snap_res {
                hot_reload_lkg = snap.loaded_from_lkg;
                if let Some(ref err_s) = snap.last_error {
                    if last_reload_err.as_deref() != Some(err_s.as_str()) {
                        append_svc_log(
                            &svc_log,
                            "WARN",
                            &format!("[HOT_RELOAD_LKG] gen={} err={err_s}", snap.generation),
                        );
                        last_reload_err = Some(err_s.clone());
                    }
                } else {
                    last_reload_err = None;
                }
                if snap.generation != cfg_generation || cur_ports_sig != ports_sig {
                    let prev_up = upstream_port;
                    let prev_br = bridge_port;
                    let prev_en = bridge_enabled;
                    policy = snap.policy;
                    cfg_generation = snap.generation;
                    if cur_ports_sig != ports_sig {
                        ports_cfg_opt = maint_core::cached_ports_config(
                            &setup_dir.join(maint_core::config::catalog::FILE_PORTS_JSON),
                        )
                        .ok();
                        ports_sig = cur_ports_sig;
                    }
                    (upstream_port, bridge_port) = ports_cfg_opt.as_ref().map_or((0, 0), |c| {
                        c.resolve_proxy_ports(
                            &policy.network_profile.upstream_role,
                            &policy.network_profile.bridge_role,
                        )
                    });
                    bridge_enabled =
                        policy.network_profile.enabled && upstream_port > 0 && bridge_port > 0;
                    backoff_sched = policy.daemon_schedule.resolved_backoff_schedule();
                    stable_req = policy.daemon_schedule.resolved_stable_polls_after_start();
                    cb_after = policy.daemon_schedule.resolved_circuit_break_after();
                    hb_sec = policy.daemon_schedule.resolved_sys_heartbeat_sec();
                    base_poll_ms = policy.daemon_schedule.resolved_poll_sleep_ms();
                    stable_poll_ms = policy.daemon_schedule.resolved_stable_poll_sleep_ms();
                    snap_interval_sec = policy
                        .daemon_schedule
                        .resolved_state_snapshot_interval_sec();
                    doh_wait_ms_cfg.store(
                        policy.daemon_schedule.resolved_doh_guard_wait_ms(),
                        Ordering::Relaxed,
                    );
                    set_winhttp_session_pool_max_entries(
                        policy.runtime_pools.http_session_pool_max_entries,
                    );
                    maint_core::global_io_buffer_pool()
                        .set_max_slots(policy.runtime_pools.io_buffer_pool_max_slots);
                    if prev_up != upstream_port
                        || prev_br != bridge_port
                        || (prev_en && !bridge_enabled)
                    {
                        let cur_pids = find_matching_process_pids_ci(
                            &policy.network_profile.bridge_process_names,
                            DEFAULT_BRIDGE_FALLBACK,
                        );
                        stop_all_bridges(&mut child, &cur_pids);
                        bridge_retry_not_before = None;
                        if prev_en && !bridge_enabled {
                            cleanup_wsl_portproxy_for_setup(
                                &setup_dir,
                                &policy.network_profile.supervisor_policy,
                                &svc_log,
                            );
                        }
                        last_port_ready = None;
                        port_down_streak = 0;
                        stable_hits = 0;
                    }
                    state_changed = true;
                    usn_tracker.record_event(
                        maint_win32::KernelEventKind::ConfigHotReload,
                        cfg_generation.min(u32::MAX as u64) as u32,
                    );
                    append_svc_log(
                        &svc_log,
                        "INFO",
                        &format!(
                            "[HOT_RELOAD] gen={cfg_generation} enabled={bridge_enabled} upstream={upstream_port} bridge={bridge_port}"
                        ),
                    );
                }
            }
        }
        if take_wake_requested() {
            let w_iso = now_iso_utc();
            last_wake_utc = Some(w_iso.clone());
            append_svc_log(&svc_log, "INFO", &format!("power_resume wake_ts={w_iso}"));
        }
        if std::mem::take(&mut mem_rescue_requested)
            && maybe_handle_standby_rescue(
                &policy,
                &main_dir,
                &svc_log,
                &mut last_mem_rescue_at,
                &mut last_mem_rescue_utc,
                &mut mem_rescue_count,
            )
        {
            state_changed = true;
        }
        if std::mem::take(&mut tz_sync_requested)
            && maybe_handle_sys_tz_sync(&main_dir, &out_dir, &svc_log)
        {
            state_changed = true;
        }
        if !bridge_enabled {
            let idle_usn_sec = snap_interval_sec.max(USN_MICRO_POLL_SEC);
            let need_micro_usn = last_usn_micro.elapsed().as_secs() >= idle_usn_sec;
            if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec || need_micro_usn
            {
                let (telem, dirty_hit) =
                    usn_tracker.collect_with_delta(&policy.resolved_system_drive());
                last_usn_micro = Instant::now();
                if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec || dirty_hit
                {
                    write_sys_state_snapshot(
                        &state_path,
                        &SysStateSnap {
                            uptime_sec: started_at.elapsed().as_secs(),
                            status: "idle_disabled",
                            bridge_enabled: false,
                            bridge_port,
                            upstream_port,
                            port_ready: None,
                            rapid_fails: 0,
                            fault_notified: false,
                            boot_time_utc: &boot_time_utc,
                            clean_shutdown: false,
                            last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
                            last_wake_utc: last_wake_utc.as_deref(),
                            last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
                            mem_rescue_count,
                            config_generation: cfg_generation,
                            hot_reload_lkg,
                            telemetry: &telem,
                        },
                    );
                    last_snap = Instant::now();
                }
            }
            if last_hb.elapsed().as_secs() >= hb_sec {
                append_svc_log(
                    &svc_log,
                    "INFO",
                    &format!(
                        "event=heartbeat uptime_min={} proxy_supervision=SKIPPED",
                        started_at.elapsed().as_secs() / 60,
                    ),
                );
                last_hb = Instant::now();
            }
            let idle_wait_ms =
                stable_poll_ms.min(idle_usn_sec.saturating_mul(1000).min(u32::MAX as u64) as u32);
            (reload_requested, mem_rescue_requested, tz_sync_requested) = wait_sys_events(
                &stop_ev,
                &wake_ev,
                &reload_ev,
                &mem_rescue_ev,
                &tz_sync_ev,
                idle_wait_ms,
            );
            continue;
        }
        let generic_upstream_fallbacks = generic_upstream_fallbacks_cached();
        let (upstream_gui_running, bridge_pids) =
            maint_win32::memory_pdh::match_process_names_dual_ci(
                &policy.network_profile.upstream_process_names,
                generic_upstream_fallbacks,
                &policy.network_profile.bridge_process_names,
                DEFAULT_BRIDGE_FALLBACK,
            );

        if !upstream_gui_running {
            if !bridge_pids.is_empty() || child.is_some() {
                append_svc_log(
                    &svc_log,
                    "INFO",
                    "Upstream proxy GUI exited; waiting grace before stopping bridge",
                );
                let _ = stop_ev.wait(policy.daemon_schedule.resolved_clash_exit_grace_ms());
                let (still_up, cur_pids) = maint_win32::memory_pdh::match_process_names_dual_ci(
                    &policy.network_profile.upstream_process_names,
                    generic_upstream_fallbacks,
                    &policy.network_profile.bridge_process_names,
                    DEFAULT_BRIDGE_FALLBACK,
                );
                if !still_up {
                    stop_all_bridges(&mut child, &cur_pids);
                    last_port_ready = Some(false);
                    port_down_streak = 0;
                    stable_hits = 0;
                    state_changed = true;
                    append_svc_log(
                        &svc_log,
                        "INFO",
                        "ProxyBridge stopped after upstream proxy exit",
                    );
                }
            }
            if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec {
                let telem = usn_tracker.collect(&policy.resolved_system_drive());
                write_sys_state_snapshot(
                    &state_path,
                    &SysStateSnap {
                        uptime_sec: started_at.elapsed().as_secs(),
                        status: "online",
                        bridge_enabled,
                        bridge_port,
                        upstream_port,
                        port_ready: last_port_ready,
                        rapid_fails,
                        fault_notified,
                        boot_time_utc: &boot_time_utc,
                        clean_shutdown: false,
                        last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
                        last_wake_utc: last_wake_utc.as_deref(),
                        last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
                        mem_rescue_count,
                        config_generation: cfg_generation,
                        hot_reload_lkg,
                        telemetry: &telem,
                    },
                );
                last_snap = Instant::now();
            }
            if last_hb.elapsed().as_secs() >= hb_sec {
                append_svc_log(
                    &svc_log,
                    "INFO",
                    &format!(
                        "event=heartbeat uptime_min={} bridge_port={bridge_port} upstream_gui_running=false",
                        started_at.elapsed().as_secs() / 60,
                    ),
                );
                last_hb = Instant::now();
            }
            (reload_requested, mem_rescue_requested, tz_sync_requested) = wait_sys_events(
                &stop_ev,
                &wake_ev,
                &reload_ev,
                &mem_rescue_ev,
                &tz_sync_ev,
                stable_poll_ms,
            );
            continue;
        }

        if let Some(ref mut ch) = child {
            match ch.try_wait() {
                Ok(Some(st)) => {
                    let c_disp = st
                        .code()
                        .map_or_else(|| "none".to_owned(), |c| c.to_string());
                    append_svc_log(
                        &svc_log,
                        "WARN",
                        &format!("ProxyBridge_CLI exited code={c_disp}"),
                    );
                    child = None;
                    rapid_fails = rapid_fails.saturating_add(1);
                }
                Ok(None) => {}
                Err(_) => {
                    child = None;
                }
            }
        }

        forward_engine_errors(
            &bridge_err,
            &mut err_offset,
            &svc_log,
            policy.daemon_schedule.resolved_engine_error_chunk_bytes(),
        );
        let probe_timeout = policy.network_profile.resolved_probe_timeout_ms();
        let (port_ready, probe_ms) = tcp_connect_probe("127.0.0.1", bridge_port, probe_timeout);
        if last_port_ready != Some(port_ready) {
            append_svc_log(
                &svc_log,
                if port_ready { "INFO" } else { "WARN" },
                &format!(
                    "[STATE] port={bridge_port} ready={port_ready} probe_ms={probe_ms} inst={} pids={bridge_pids:?}",
                    bridge_pids.len()
                ),
            );
            last_port_ready = Some(port_ready);
            state_changed = true;
        }

        let mut next_wait_ms = base_poll_ms;
        if port_ready {
            port_down_streak = 0;
            bridge_retry_not_before = None;
            stable_hits = stable_hits.saturating_add(1);
            if stable_hits >= stable_req && (rapid_fails > 0 || fault_notified) {
                append_svc_log(
                    &svc_log,
                    "INFO",
                    &format!("ProxyBridge stabilized after {stable_hits} polls; reset backoff"),
                );
                rapid_fails = 0;
                fault_notified = false;
            }
            if stable_hits >= stable_req && rapid_fails == 0 && !state_changed {
                next_wait_ms = stable_poll_ms;
            }
            if bridge_pids.len() > 1 {
                let keep_pid = child
                    .as_ref()
                    .map(Child::id)
                    .unwrap_or_else(|| *bridge_pids.last().unwrap_or(&0));
                for &pid in &bridge_pids {
                    if pid != keep_pid {
                        let _ = terminate_process_pid(pid);
                    }
                }
                append_svc_log(
                    &svc_log,
                    "WARN",
                    &format!("Terminated extra ProxyBridge_CLI instances; kept pid={keep_pid}"),
                );
            }
        } else {
            stable_hits = 0;
            port_down_streak = port_down_streak.saturating_add(1);
            if bridge_pids.is_empty()
                || port_down_streak >= policy.daemon_schedule.resolved_port_down_grace_polls()
            {
                if !bridge_pids.is_empty() {
                    rapid_fails = rapid_fails.saturating_add(1);
                    stop_all_bridges(&mut child, &bridge_pids);
                    std::thread::sleep(Duration::from_millis(1000));
                }
                let backoff_ready = bridge_retry_not_before.is_none_or(|t| Instant::now() >= t);
                if backoff_ready && test_socks5_upstream("127.0.0.1", upstream_port, probe_timeout)
                {
                    if let (Some(exe), Some(prof)) = (
                        verify_bridge_integrity(
                            &root,
                            &setup_dir,
                            &policy.network_profile.supervisor_policy,
                            &svc_log,
                        ),
                        resolve_bridge_profile(
                            &root,
                            &setup_dir,
                            &policy.network_profile.supervisor_policy,
                        ),
                    ) {
                        ensure_packet_driver_running(
                            &exe,
                            &policy.network_profile.supervisor_policy,
                            &svc_log,
                        );
                        optimize_tcp_stack_once(
                            &policy.network_profile.supervisor_policy,
                            &svc_log,
                        );
                        err_offset = 0;
                        let start_ts = Instant::now();
                        child = spawn_proxybridge(&exe, &prof, &root, &bridge_log, &bridge_err);
                        let mut bound = false;
                        if child.is_some() {
                            let bind_attempts =
                                policy.daemon_schedule.resolved_bridge_bind_probe_attempts();
                            let bind_ms = policy.daemon_schedule.resolved_bridge_bind_probe_ms();
                            for _ in 0..bind_attempts {
                                std::thread::sleep(Duration::from_millis(bind_ms));
                                if tcp_connect_probe("127.0.0.1", bridge_port, 400).0 {
                                    bound = true;
                                    break;
                                }
                            }
                        }
                        append_svc_log(
                            &svc_log,
                            if bound { "INFO" } else { "WARN" },
                            &format!(
                                "ProxyBridge_CLI start profile={} port={bridge_port} upstream={upstream_port} bound={bound} elapsed_ms={}",
                                prof.display(),
                                start_ts.elapsed().as_millis()
                            ),
                        );
                        if bound {
                            port_down_streak = 0;
                            bridge_retry_not_before = None;
                            last_port_ready = Some(true);
                            let bridge_pid = child.as_ref().map_or(0, std::process::Child::id);
                            usn_tracker.record_event(
                                maint_win32::KernelEventKind::BridgeRestart,
                                bridge_pid,
                            );
                        } else {
                            rapid_fails = rapid_fails.saturating_add(1);
                            let idx = (rapid_fails.saturating_sub(1) as usize)
                                .min(backoff_sched.len() - 1);
                            let wait_sec = backoff_sched[idx];
                            if rapid_fails >= cb_after && !fault_notified {
                                fault_notified = true;
                                let hr = detect_huorong_active();
                                append_svc_log(
                                    &svc_log,
                                    "WARN",
                                    &format!(
                                        "Circuit-break after {rapid_fails} failures (huorong={hr}). Check WFP driver exception: WinDivert64.sys"
                                    ),
                                );
                            }
                            next_wait_ms = (wait_sec * 1000) as u32;
                            bridge_retry_not_before =
                                Some(Instant::now() + Duration::from_secs(wait_sec));
                        }
                    } else {
                        append_svc_log(
                            &svc_log,
                            "ERROR",
                            "Missing ProxyBridge_CLI.exe or antigravity.pbprofile",
                        );
                        next_wait_ms = 30_000;
                        bridge_retry_not_before = Some(Instant::now() + Duration::from_secs(30));
                    }
                }
            }
        }

        let need_micro_usn = last_usn_micro.elapsed().as_secs() >= USN_MICRO_POLL_SEC;
        if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec || need_micro_usn {
            let (telem, dirty_hit) =
                usn_tracker.collect_with_delta(&policy.resolved_system_drive());
            last_usn_micro = Instant::now();
            if state_changed || last_snap.elapsed().as_secs() >= snap_interval_sec || dirty_hit {
                write_sys_state_snapshot(
                    &state_path,
                    &SysStateSnap {
                        uptime_sec: started_at.elapsed().as_secs(),
                        status: "online",
                        bridge_enabled,
                        bridge_port,
                        upstream_port,
                        port_ready: last_port_ready,
                        rapid_fails,
                        fault_notified,
                        boot_time_utc: &boot_time_utc,
                        clean_shutdown: false,
                        last_clean_shutdown_utc: last_clean_shutdown_utc.as_deref(),
                        last_wake_utc: last_wake_utc.as_deref(),
                        last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
                        mem_rescue_count,
                        config_generation: cfg_generation,
                        hot_reload_lkg,
                        telemetry: &telem,
                    },
                );
                last_snap = Instant::now();
            }
        }
        if last_hb.elapsed().as_secs() >= hb_sec {
            let up_ok = test_socks5_upstream("127.0.0.1", upstream_port, 400);
            append_svc_log(
                &svc_log,
                "INFO",
                &format!(
                    "event=heartbeat uptime_min={} bridge_port={bridge_port} bridge_ready={port_ready} upstream_port={upstream_port} upstream_ok={up_ok} inst={} rapid_fails={rapid_fails}",
                    started_at.elapsed().as_secs() / 60,
                    bridge_pids.len()
                ),
            );
            last_hb = Instant::now();
        }

        (reload_requested, mem_rescue_requested, tz_sync_requested) = wait_sys_events(
            &stop_ev,
            &wake_ev,
            &reload_ev,
            &mem_rescue_ev,
            &tz_sync_ev,
            next_wait_ms.min((USN_MICRO_POLL_SEC * 1000) as u32),
        );
    }

    let _ = doh_wake_ev.signal();
    let _ = wake_ev.signal();
    if let Some(jh) = doh_thread {
        let _ = jh.join();
    }
    let final_pids = find_matching_process_pids_ci(
        &policy.network_profile.bridge_process_names,
        DEFAULT_BRIDGE_FALLBACK,
    );
    stop_all_bridges(&mut child, &final_pids);
    if !bridge_enabled {
        cleanup_wsl_portproxy_for_setup(
            &setup_dir,
            &policy.network_profile.supervisor_policy,
            &svc_log,
        );
    }
    let clean_ts = now_iso_utc();
    let telem = usn_tracker.collect(&policy.resolved_system_drive());
    write_sys_state_snapshot(
        &state_path,
        &SysStateSnap {
            uptime_sec: started_at.elapsed().as_secs(),
            status: "stopped",
            bridge_enabled,
            bridge_port,
            upstream_port,
            port_ready: Some(false),
            rapid_fails,
            fault_notified,
            boot_time_utc: &boot_time_utc,
            clean_shutdown: true,
            last_clean_shutdown_utc: Some(&clean_ts),
            last_wake_utc: last_wake_utc.as_deref(),
            last_mem_rescue_utc: last_mem_rescue_utc.as_deref(),
            mem_rescue_count,
            config_generation: cfg_generation,
            hot_reload_lkg,
            telemetry: &telem,
        },
    );
    append_svc_log(&svc_log, "INFO", "maintd-sys shutdown complete");
    mark_shutdown_flushed();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "testing")]
    #[test]
    fn non_admin_guard_contract_blocks_unprivileged_daemon_unless_self_test() {
        assert!(verify_admin_or_exit(true));
        assert_eq!(verify_admin_or_exit(false), is_current_process_admin());
    }

    #[cfg(not(feature = "testing"))]
    #[test]
    fn non_admin_guard_contract_requires_admin_without_testing_feature() {
        assert_eq!(verify_admin_or_exit(), is_current_process_admin());
    }

    #[test]
    fn cli_parser_contract_gates_self_test_flag() {
        let parsed = Args::try_parse_from(["maintd-sys", "--self-test"]);
        #[cfg(feature = "testing")]
        assert!(parsed.is_ok());
        #[cfg(not(feature = "testing"))]
        assert!(parsed.is_err());
    }

    #[test]
    fn cli_parser_accepts_bg_doh_nudge_flag() {
        let parsed = Args::try_parse_from(["maintd-sys", "--bg-doh-nudge"]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.bg_doh_nudge);
        }
    }

    #[test]
    fn sha256_integrity_helper_rejects_tampered_or_empty_manifest_fail_closed() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let root = dir.path();
            let setup = root.join("setup");
            let arch = setup.join("archive");
            let _ = fs::create_dir_all(&arch);
            let exe = setup.join("ProxyBridge_CLI.exe");
            let log = root.join("service.log");
            let _ = write_atomic_utf8(&exe, "good-binary-bytes");
            let sup = maint_core::config::SupervisorPolicyCfg {
                bridge_exe_candidates: vec![exe.display().to_string()],
                bridge_hash_rel_path: r"archive\proxybridge-cli.sha256".to_owned(),
                ..Default::default()
            };

            let hash_file = arch.join("proxybridge-cli.sha256");
            // Mismatched hash rejects
            let _ = write_atomic_utf8(&hash_file, "deadbeef\n");
            assert!(verify_bridge_integrity(root, &setup, &sup, &log).is_none());

            // Empty manifest must Fail-Closed rather than bypass verification
            let _ = write_atomic_utf8(&hash_file, "   \n");
            assert!(verify_bridge_integrity(root, &setup, &sup, &log).is_none());

            // Exact matching SHA-256 passes
            let actual = sha256_hex_file(&exe).map(|(h, _)| h).unwrap_or_default();
            let _ = write_atomic_utf8(&hash_file, &format!("{actual}\n"));
            assert_eq!(verify_bridge_integrity(root, &setup, &sup, &log), Some(exe));
        }
    }

    #[test]
    fn usn_tracker_ring_records_and_drains_lifecycle_events() {
        let mut tracker = UsnDirtyTracker::new();
        tracker.record_event(maint_win32::KernelEventKind::ConfigHotReload, 42);
        tracker.record_event(maint_win32::KernelEventKind::BridgeRestart, 9001);
        let (drained, last_kind, last_qpc) = tracker.drain_telemetry();
        assert_eq!(drained, 2);
        assert_eq!(last_kind, Some("BridgeRestart"));
        assert!(last_qpc > 0);
        let (drained2, last_kind2, last_qpc2) = tracker.drain_telemetry();
        assert_eq!(drained2, 0);
        assert_eq!(last_kind2, None);
        assert_eq!(last_qpc2, 0);
    }

    #[test]
    fn medium_signallable_named_event_accepts_signal_and_wakes_wait_sys_events() {
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let mk = |tag: &str| {
            NamedEvent::create_auto_reset_medium_signallable(&format!(
                r"Local\MaintSysTest_{tag}_{suffix}"
            ))
        };
        let r_stop = mk("stop");
        let r_wake = mk("wake");
        let r_reload = mk("reload");
        let r_rescue = mk("rescue");
        let r_tz = mk("tz");
        assert!(
            r_stop.is_ok()
                && r_wake.is_ok()
                && r_reload.is_ok()
                && r_rescue.is_ok()
                && r_tz.is_ok()
        );
        if let (Ok(stop_ev), Ok(wake_ev), Ok(reload_ev), Ok(mem_rescue_ev), Ok(tz_sync_ev)) =
            (r_stop, r_wake, r_reload, r_rescue, r_tz)
        {
            assert!(NamedEvent::signal_existing(&format!(
                r"Local\MaintSysTest_rescue_{suffix}"
            )));
            assert_eq!(
                wait_sys_events(
                    &stop_ev,
                    &wake_ev,
                    &reload_ev,
                    &mem_rescue_ev,
                    &tz_sync_ev,
                    50
                ),
                (false, true, false)
            );
            assert!(NamedEvent::signal_existing(&format!(
                r"Local\MaintSysTest_tz_{suffix}"
            )));
            assert_eq!(
                wait_sys_events(
                    &stop_ev,
                    &wake_ev,
                    &reload_ev,
                    &mem_rescue_ev,
                    &tz_sync_ev,
                    50
                ),
                (false, false, true)
            );
        }
    }
}
