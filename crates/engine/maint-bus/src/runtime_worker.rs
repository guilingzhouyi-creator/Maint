//! Background worker loop, TCP/IPC acceptors, and periodic digest refresh for `PushBusRuntime`.

use crate::http_router::handle_http_conn;
use crate::outbound_push::{emit_lifecycle_cloud_event, emit_telemetry_push_event};
use crate::pipe_control::{
    PipeClientSession, handle_pipe_inbound_command, read_stream_file_sig, send_page,
};
use crate::{MAX_HTTP_CONNS, PushBusRuntime, PushRuntimeState, try_acquire_slot};
use maint_core::config::TelemetryDigestCfg;
use maint_core::{FastHashMap, OutPaths, open_bus::TELEMETRY_PAGE_SIZE};
use maint_observe::telemetry_digest::{
    DigestWindowQuery, build_telemetry_digest_report, digest_inputs_stat_sig, read_latest_push_seq,
};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

impl PushBusRuntime {
    /// Refresh the telemetry digest synchronously and push a CloudEvents/OTLP frame if enabled.
    pub fn maybe_refresh_digest(&self, force: bool, reason: &str) {
        let cfg = self
            .shared
            .cfg
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();
        Self::refresh_digest_shared(&self.shared, &cfg, force, reason);
    }

    /// Non-blocking digest refresh for daemon main loops: checks freshness in O(1) stat, then spawns at most one worker thread.
    pub fn maybe_refresh_digest_async(&self, reason: &'static str) {
        let cfg = self
            .shared
            .cfg
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();
        if !cfg.enabled || Self::is_digest_fresh(&self.shared, &cfg) {
            return;
        }
        if self
            .shared
            .digest_refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let shared = Arc::clone(&self.shared);
        if std::thread::Builder::new()
            .name("maint-digest-bg".to_owned())
            .stack_size(512 * 1024)
            .spawn(move || {
                Self::refresh_digest_shared(&shared, &cfg, false, reason);
                shared
                    .digest_refresh_in_flight
                    .store(false, Ordering::Release);
            })
            .is_err()
        {
            self.shared
                .digest_refresh_in_flight
                .store(false, Ordering::Release);
        }
    }

    fn is_digest_fresh(shared: &PushRuntimeState, cfg: &TelemetryDigestCfg) -> bool {
        let min_interval = cfg.refresh_interval_sec.max(60);
        if let Ok(guard) = shared.last_digest_refresh.lock()
            && let Some(last) = *guard
            && last.elapsed().as_secs() < min_interval
        {
            return true;
        }
        let out_paths = OutPaths::new(&shared.out_dir);
        let path_is_fresh = |p: &std::path::Path| {
            p.metadata()
                .and_then(|m| m.modified())
                .and_then(|t| t.elapsed().map_err(std::io::Error::other))
                .is_ok_and(|age| age.as_secs() < min_interval)
        };
        // Check both the snapshot JSON and `push-stream.jsonl` so daemon restarts do not
        // unconditionally re-scan multi-megabyte trend logs when a recent digest event exists.
        if path_is_fresh(&out_paths.telemetry_digest_latest_json())
            || (cfg.push.jsonl_stream_enabled
                && path_is_fresh(&out_paths.telemetry_push_stream_jsonl()))
        {
            if let Ok(mut guard) = shared.last_digest_refresh.lock()
                && guard.is_none()
            {
                *guard = Some(std::time::Instant::now());
            }
            return true;
        }
        false
    }

    fn refresh_digest_shared(
        shared: &PushRuntimeState,
        cfg: &TelemetryDigestCfg,
        force: bool,
        reason: &str,
    ) {
        if !cfg.enabled || (!force && Self::is_digest_fresh(shared, cfg)) {
            return;
        }
        let cur_sig = digest_inputs_stat_sig(&shared.out_dir, &shared.main_dir);
        if !force
            && let Ok(sig_g) = shared.last_digest_stat_sig.lock()
            && *sig_g == Some(cur_sig)
        {
            if let Ok(mut guard) = shared.last_digest_refresh.lock() {
                *guard = Some(std::time::Instant::now());
            }
            return;
        }
        if let Ok(mut guard) = shared.last_digest_refresh.lock() {
            *guard = Some(std::time::Instant::now());
        }
        if let Ok(built) = build_telemetry_digest_report(
            &shared.out_dir,
            &shared.main_dir,
            &DigestWindowQuery::default(),
            None,
            force,
        ) && let Ok(outcome) = emit_telemetry_push_event(
            &shared.out_dir,
            &shared.main_dir,
            reason,
            &built.digest,
            cfg,
        ) && outcome.emitted
        {
            if let Ok(mut sig_g) = shared.last_digest_stat_sig.lock() {
                *sig_g = Some(cur_sig);
            }
            shared.latest_seq.fetch_max(outcome.seq, Ordering::AcqRel);
            if let Ok(mut wake_gen) = shared.push_wake.0.lock() {
                *wake_gen = wake_gen.wrapping_add(1);
                shared.push_wake.1.notify_all();
            }
        }
    }

    /// Emit a lifecycle CloudEvent via this runtime and wake connected SSE/IPC subscribers.
    pub fn emit_lifecycle_event(&self, event_type: &str, subject: &str, highlights: Vec<String>) {
        let cfg = self
            .shared
            .cfg
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();
        if let Ok(outcome) = emit_lifecycle_cloud_event(
            &self.shared.out_dir,
            &self.shared.main_dir,
            event_type,
            subject,
            highlights,
            &cfg,
        ) && outcome.emitted
        {
            self.shared
                .latest_seq
                .fetch_max(outcome.seq, Ordering::AcqRel);
            if let Ok(mut wake_gen) = self.shared.push_wake.0.lock() {
                *wake_gen = wake_gen.wrapping_add(1);
                self.shared.push_wake.1.notify_all();
            }
        }
    }
}

pub(crate) fn run_push_bus_loop(shared: Arc<PushRuntimeState>, stop: Arc<AtomicBool>) {
    let cfg = shared.cfg.read().map(|c| c.clone()).unwrap_or_default();
    let mut accept_thread: Option<std::thread::JoinHandle<()>> = None;
    if cfg.push.sse_enabled {
        let bind_addr = format!("{}:{}", cfg.push.resolved_bind_addr(), cfg.push.sse_port);
        match TcpListener::bind(&bind_addr) {
            Ok(l) => {
                if let Ok(addr) = l.local_addr()
                    && let Ok(mut ep) = shared.live_endpoint.write()
                {
                    *ep = Some(format!("http://{}", addr));
                }
                let sh_acc = Arc::clone(&shared);
                let st_acc = Arc::clone(&stop);
                accept_thread = std::thread::Builder::new()
                    .name("maint-sse-accept".to_owned())
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        while !st_acc.load(Ordering::Acquire) {
                            match l.accept() {
                                Ok((stream, _)) => {
                                    if st_acc.load(Ordering::Acquire) {
                                        drop(stream);
                                        break;
                                    }
                                    if !try_acquire_slot(&sh_acc.active_http_conns, MAX_HTTP_CONNS)
                                    {
                                        drop(stream);
                                        continue;
                                    }
                                    let sh = Arc::clone(&sh_acc);
                                    let st = Arc::clone(&st_acc);
                                    if std::thread::Builder::new()
                                        .name("maint-sse-conn".to_owned())
                                        .stack_size(256 * 1024)
                                        .spawn(move || handle_http_conn(stream, sh, st))
                                        .is_err()
                                    {
                                        sh_acc.active_http_conns.fetch_sub(1, Ordering::AcqRel);
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    std::thread::sleep(Duration::from_millis(50));
                                }
                                Err(_) => break,
                            }
                        }
                    })
                    .ok();
            }
            Err(e) => {
                let msg = format!("SSE TcpListener bind {bind_addr} failed: {e}");
                maint_core::logging::append_rotating_component_lines(
                    &OutPaths::new(&shared.out_dir).maintenance_log(),
                    "telemetry_push",
                    "WARN",
                    [msg.as_str()],
                    2 * 1024 * 1024,
                    3,
                );
            }
        }
    }

    let mut pipe_srv = if cfg.push.named_pipe_enabled {
        let pn = cfg.push.resolved_pipe_name();
        match maint_core::platform_ports().ipc_bus.bind(pn) {
            Ok(srv) => {
                if let Ok(mut p) = shared.live_pipe.write() {
                    *p = Some(pn.to_owned());
                }
                Some(srv)
            }
            Err(e) => {
                let msg = format!("IpcBusListenerPort bind {pn} failed: {e}");
                maint_core::logging::append_rotating_component_lines(
                    &OutPaths::new(&shared.out_dir).maintenance_log(),
                    "telemetry_push",
                    "WARN",
                    [msg.as_str()],
                    2 * 1024 * 1024,
                    3,
                );
                None
            }
        }
    } else {
        None
    };

    // Recheck the disk after binding: a producer may have written during startup.
    let mut last_stream_sig = None;
    let mut sessions: FastHashMap<u64, Subscription> = FastHashMap::default();
    while !stop.load(Ordering::Acquire) {
        let seen = shared.push_wake.0.lock().map_or(0, |g| *g);
        let cur_sig = read_stream_file_sig(&shared.out_dir);
        let changed = cur_sig != last_stream_sig;
        if changed {
            last_stream_sig = cur_sig;
            shared
                .latest_seq
                .fetch_max(read_latest_push_seq(&shared.out_dir), Ordering::AcqRel);
            if let Ok(mut wake_gen) = shared.push_wake.0.lock() {
                *wake_gen = wake_gen.wrapping_add(1);
                shared.push_wake.1.notify_all();
            }
        }
        let backlog = pipe_srv.as_deref_mut().is_some_and(|ps| {
            poll_subscriptions(
                ps,
                &mut sessions,
                &shared,
                changed,
                &stop,
                cfg.push.rate_limit_rps,
            )
        });
        let has_sse = shared.active_sse_clients.load(Ordering::Relaxed) > 0;
        let has_pipe_client = pipe_srv
            .as_ref()
            .is_some_and(|srv| srv.is_client_connected());
        let wait_dur = if backlog {
            Duration::from_millis(10)
        } else if has_pipe_client {
            Duration::from_millis(500)
        } else if has_sse {
            Duration::from_millis(1500)
        } else if pipe_srv.is_some() {
            Duration::from_millis(500)
        } else {
            Duration::from_secs(15)
        };
        if let Ok(guard) = shared.push_wake.0.lock() {
            if !stop.load(Ordering::Acquire) && *guard == seen {
                let _ = shared.push_wake.1.wait_timeout(guard, wait_dur);
            }
        } else {
            std::thread::sleep(wait_dur);
        }
    }
    if let Some(ah) = accept_thread {
        let _ = ah.join();
    }
}

struct Subscription {
    session: PipeClientSession,
    pending: bool,
    budget: crate::TokenBucketLimiter,
}

fn poll_subscriptions(
    ps: &mut dyn maint_core::IpcBusListener,
    sessions: &mut FastHashMap<u64, Subscription>,
    shared: &PushRuntimeState,
    changed: bool,
    stop: &AtomicBool,
    rps: u32,
) -> bool {
    let latest = shared.latest_seq.load(Ordering::Acquire);
    let _ = ps.poll_accept_all();
    let commands = ps.poll_inbound_client_lines();
    let ids = ps.client_ids();
    sessions.retain(|id, _| ids.contains(id));
    for id in ids {
        sessions.entry(id).or_insert_with(|| Subscription {
            session: PipeClientSession {
                last_seq: latest,
                filter_types: Vec::new(),
            },
            pending: false,
            budget: crate::TokenBucketLimiter::new(rps),
        });
    }
    let mut send = |id, line: &str| {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let ok = ps.try_push_to_client(id, line);
        if !ok {
            shared.ipc_write_failures.fetch_add(1, Ordering::Relaxed);
        }
        ok
    };
    let now = std::time::Instant::now();
    let mut busy = None;
    for (id, line) in commands {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        let Some(sub) = sessions.get_mut(&id) else {
            continue;
        };
        if !sub.budget.try_consume(rps, now) {
            shared.ipc_rate_limited.fetch_add(1, Ordering::Relaxed);
            let err = busy.get_or_insert_with(|| {
                crate::pipe_control::pipe_error_frame("E_RATE_LIMITED", "IPC control rate exceeded")
            });
            send(id, err);
            continue;
        }
        let mut candidate = sub.session.clone();
        let replies = handle_pipe_inbound_command(
            &line,
            &mut candidate,
            Some((&shared.main_dir, &shared.out_dir)),
            latest,
        );
        if replies.iter().all(|r| send(id, r)) {
            sub.pending |= candidate.last_seq < sub.session.last_seq;
            sub.session = candidate;
        }
    }
    let mut more = false;
    for (&id, sub) in sessions {
        let s = &mut sub.session;
        if stop.load(Ordering::Acquire) {
            break;
        }
        if !(changed || sub.pending) || s.last_seq >= latest {
            continue;
        }
        let start = s.last_seq;
        let delivered = send_page(
            &shared.out_dir,
            &s.filter_types,
            &mut s.last_seq,
            TELEMETRY_PAGE_SIZE,
            |line| send(id, &line),
        );
        let full =
            delivered == Some(TELEMETRY_PAGE_SIZE) && s.last_seq > start && s.last_seq < latest;
        sub.pending = full || delivered.is_none();
        more |= full;
    }
    more
}
