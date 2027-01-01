//! Non-overlapping WinHTTP explicit-proxy HTTPS health probe state machine.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use maint_core::config::{HttpsProbeCfg, HttpsProbeMode};
use maint_core::error::MaintError;
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpsProbeTargetState {
    id: String,
    #[doc(hidden)]
    pub last_sample: Option<Sample>,
    #[doc(hidden)]
    pub consecutive_failures: u32,
    consecutive_slow: u32,
    consecutive_reachable: u32,
    consecutive_fast: u32,
    failure_alert: bool,
    slow_alert: bool,
    #[doc(hidden)]
    pub last_recovery_utc: Option<String>,
    last_fast_recovery_utc: Option<String>,
}

impl HttpsProbeTargetState {
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn log_sample(&self) -> Option<String> {
        let sample = self.last_sample.as_ref()?;
        Some(format!(
            "event=https_probe_sample target={} at={} proxy={} elapsed_ms={} http_status={} error={} winhttp_code={} consecutive_failures={} consecutive_slow={}",
            self.id,
            sample.sampled_at_utc,
            sample.proxy_path,
            sample.elapsed_ms,
            sample.http_status.unwrap_or_default(),
            sample.error.unwrap_or("none"),
            sample.win_http_code.unwrap_or_default(),
            self.consecutive_failures,
            self.consecutive_slow,
        ))
    }

    #[doc(hidden)]
    pub fn new(id: String) -> Self {
        Self {
            id,
            last_sample: None,
            consecutive_failures: 0,
            consecutive_slow: 0,
            consecutive_reachable: 0,
            consecutive_fast: 0,
            failure_alert: false,
            slow_alert: false,
            last_recovery_utc: None,
            last_fast_recovery_utc: None,
        }
    }

    #[doc(hidden)]
    pub fn record(
        &mut self,
        sample: Sample,
        cfg: &HttpsProbeCfg,
    ) -> [Option<HttpsProbeTransition>; 2] {
        let mut failure_event = None;
        let mut slow_event = None;
        if sample.error.is_some() {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            self.consecutive_reachable = 0;
            self.consecutive_slow = 0;
            self.consecutive_fast = 0;
            if !self.failure_alert && self.consecutive_failures >= cfg.failure_threshold {
                self.failure_alert = true;
                failure_event = Some(HttpsProbeTransition::Failed);
            }
        } else {
            self.consecutive_failures = 0;
            self.consecutive_reachable = self.consecutive_reachable.saturating_add(1);
            if self.failure_alert && self.consecutive_reachable >= cfg.recovery_threshold {
                self.failure_alert = false;
                self.last_recovery_utc = Some(sample.sampled_at_utc.clone());
                failure_event = Some(HttpsProbeTransition::Recovered);
            }
            if cfg
                .slow_threshold_ms
                .is_some_and(|limit| sample.elapsed_ms > u128::from(limit))
            {
                self.consecutive_slow = self.consecutive_slow.saturating_add(1);
                self.consecutive_fast = 0;
                if !self.slow_alert && self.consecutive_slow >= cfg.failure_threshold {
                    self.slow_alert = true;
                    slow_event = Some(HttpsProbeTransition::Slow);
                }
            } else {
                self.consecutive_slow = 0;
                self.consecutive_fast = self.consecutive_fast.saturating_add(1);
                if self.slow_alert && self.consecutive_fast >= cfg.recovery_threshold {
                    self.slow_alert = false;
                    self.last_fast_recovery_utc = Some(sample.sampled_at_utc.clone());
                    slow_event = Some(HttpsProbeTransition::FastAgain);
                }
            }
        }
        self.last_sample = Some(sample);
        [failure_event, slow_event]
    }
}

#[doc(hidden)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    sampled_at_utc: String,
    proxy_path: &'static str,
    elapsed_ms: u128,
    http_status: Option<u16>,
    error: Option<&'static str>,
    win_http_code: Option<u32>,
}

impl Sample {
    #[must_use]
    pub fn elapsed_ms(&self) -> u128 {
        self.elapsed_ms
    }

    #[must_use]
    pub fn http_status(&self) -> Option<u16> {
        self.http_status
    }

    #[must_use]
    pub fn error(&self) -> Option<&'static str> {
        self.error
    }

    #[must_use]
    pub fn sampled_at_utc(&self) -> &str {
        &self.sampled_at_utc
    }

    #[doc(hidden)]
    pub fn from_result_with_mode(
        mode: HttpsProbeMode,
        elapsed_ms: u128,
        result: maint_core::error::Result<u16>,
    ) -> Self {
        let mut s = Self::from_result(elapsed_ms, result);
        s.proxy_path = match mode {
            HttpsProbeMode::HttpProxy => "explicit_http_proxy",
            HttpsProbeMode::Socks5 => "explicit_socks5_proxy",
            HttpsProbeMode::Direct => "direct_egress",
        };
        s
    }

    #[doc(hidden)]
    pub fn from_result(elapsed_ms: u128, result: maint_core::error::Result<u16>) -> Self {
        let (http_status, error, win_http_code) = match result {
            Ok(crate::constants::HTTP_STATUS_PROXY_AUTH_REQUIRED) => (
                Some(crate::constants::HTTP_STATUS_PROXY_AUTH_REQUIRED),
                Some("proxy_authentication"),
                None,
            ),
            Ok(status) => (Some(status), None, None),
            Err(MaintError::Win32 { code, .. }) => {
                let category = match code {
                    crate::constants::WINHTTP_ERROR_TIMEOUT_U32 => "timeout",
                    crate::constants::WINHTTP_ERROR_NAME_NOT_RESOLVED_U32 => "name_resolution",
                    crate::constants::WINHTTP_ERROR_CANNOT_CONNECT_U32
                        ..=crate::constants::WINHTTP_ERROR_CONNECTION_RESET_U32 => "connection",
                    12037 | 12038 | 12044 | 12045 | 12057 | 12157 | 12169 | 12170 | 12175
                    | 12179 => "tls",
                    crate::constants::WINHTTP_ERROR_LOGIN_FAILURE_U32 => "authentication",
                    crate::constants::WINHTTP_ERROR_INVALID_SERVER_RESPONSE_U32 => {
                        "invalid_http_response"
                    }
                    _ => "winhttp",
                };
                (None, Some(category), Some(code))
            }
            Err(_) => (None, Some("probe_error"), None),
        };
        Self {
            sampled_at_utc: maint_core::now_iso_utc(),
            proxy_path: "explicit_http_proxy",
            elapsed_ms,
            http_status,
            error,
            win_http_code,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpsProbeTransition {
    Failed,
    Recovered,
    Slow,
    FastAgain,
}

impl HttpsProbeTransition {
    #[must_use]
    pub fn event(self) -> &'static str {
        match self {
            Self::Failed => "https_probe_failure",
            Self::Recovered => "https_probe_recovery",
            Self::Slow => "https_probe_slow",
            Self::FastAgain => "https_probe_latency_recovery",
        }
    }

    #[must_use]
    pub fn level(self) -> maint_core::logging::LogLevel {
        use maint_core::logging::LogLevel;
        match self {
            Self::Failed | Self::Slow => LogLevel::Warn,
            Self::Recovered | Self::FastAgain => LogLevel::Info,
        }
    }
}

#[doc(hidden)]
pub struct Batch {
    pub cancelled: Arc<AtomicBool>,
    pub handle: JoinHandle<Vec<Sample>>,
}

struct ProbeWorkerJob {
    cfg: HttpsProbeCfg,
    timeout_ms: u64,
    user_agent: String,
    cancelled: Arc<AtomicBool>,
}

#[derive(Default)]
struct ProbeWorkerState {
    pending: Option<ProbeWorkerJob>,
    in_flight: bool,
    completed: Option<(Arc<AtomicBool>, Vec<Sample>)>,
    stop: bool,
}

#[doc(hidden)]
pub struct ProbeWorkerHandle {
    shared: Arc<(Mutex<ProbeWorkerState>, Condvar)>,
    join: Option<JoinHandle<()>>,
}

impl ProbeWorkerHandle {
    fn spawn() -> std::io::Result<Self> {
        let shared = Arc::new((Mutex::new(ProbeWorkerState::default()), Condvar::new()));
        let bg = Arc::clone(&shared);
        let join = thread::Builder::new()
            .name("https-probe".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let (lock, cv) = &*bg;
                loop {
                    let job = {
                        let Ok(mut st) = lock.lock() else {
                            return;
                        };
                        while st.pending.is_none() && !st.stop {
                            st = match cv.wait(st) {
                                Ok(g) => g,
                                Err(_) => return,
                            };
                        }
                        if st.stop {
                            return;
                        }
                        st.in_flight = true;
                        st.pending.take()
                    };
                    let Some(job) = job else {
                        continue;
                    };
                    let mut samples = Vec::with_capacity(job.cfg.targets.len());
                    for target in &job.cfg.targets {
                        if job.cancelled.load(Ordering::Acquire) {
                            break;
                        }
                        let start = Instant::now();
                        let result = match job.cfg.mode {
                            HttpsProbeMode::HttpProxy => {
                                crate::network_win::probe_https_headers_with_cfg(
                                    &job.cfg.proxy,
                                    &target.url,
                                    job.timeout_ms,
                                    &job.user_agent,
                                )
                            }
                            HttpsProbeMode::Direct => {
                                let hdr = format!("User-Agent: {}\r\n", job.user_agent);
                                crate::network_win::winhttp_request(
                                    "HEAD",
                                    &target.url,
                                    None,
                                    Some(&hdr),
                                    i32::try_from(job.timeout_ms).unwrap_or(5_000),
                                )
                                .map(|resp| u16::try_from(resp.status).unwrap_or(0))
                            }
                            HttpsProbeMode::Socks5 => {
                                match job.cfg.proxy.parse::<std::net::SocketAddr>() {
                                    Ok(addr) => {
                                        let host_str = addr.ip().to_string();
                                        let ok = crate::network_win::test_socks5_upstream(
                                            &host_str,
                                            addr.port(),
                                            job.timeout_ms,
                                        );
                                        if ok {
                                            Ok(200u16)
                                        } else {
                                            Err(MaintError::Win32 {
                                                api: "socks5_probe",
                                                code: crate::constants::WINHTTP_ERROR_CANNOT_CONNECT_U32,
                                                detail: "socks5 proxy probe failed".to_owned(),
                                            })
                                        }
                                    }
                                    Err(_) => Err(MaintError::InvalidConfig(
                                        "invalid socks5 proxy address".to_owned(),
                                    )),
                                }
                            }
                        };
                        samples.push(Sample::from_result_with_mode(
                            job.cfg.mode,
                            start.elapsed().as_millis(),
                            result,
                        ));
                    }
                    if let Ok(mut st) = lock.lock() {
                        st.in_flight = false;
                        if !st.stop {
                            st.completed = Some((job.cancelled, samples));
                        }
                    }
                }
            })?;
        Ok(Self {
            shared,
            join: Some(join),
        })
    }

    fn is_busy(&self) -> bool {
        let Ok(st) = self.shared.0.lock() else {
            return false;
        };
        st.in_flight || st.pending.is_some()
    }

    fn submit(&self, job: ProbeWorkerJob) {
        if let Ok(mut st) = self.shared.0.lock() {
            st.pending = Some(job);
            self.shared.1.notify_one();
        }
    }

    fn cancel_current(&self) {
        if let Ok(mut st) = self.shared.0.lock() {
            if let Some(ref p) = st.pending {
                p.cancelled.store(true, Ordering::Release);
            }
            if let Some((ref c, _)) = st.completed {
                c.store(true, Ordering::Release);
            }
            st.completed = None;
        }
    }

    fn take_completed(&self) -> Option<Vec<Sample>> {
        let (cancelled, samples) = self.shared.0.lock().ok()?.completed.take()?;
        (!cancelled.load(Ordering::Acquire)).then_some(samples)
    }

    #[doc(hidden)]
    pub fn thread_id(&self) -> Option<thread::ThreadId> {
        self.join.as_ref().map(|j| j.thread().id())
    }

    fn shutdown(&mut self) {
        if let Ok(mut st) = self.shared.0.lock() {
            st.stop = true;
            if let Some(ref p) = st.pending {
                p.cancelled.store(true, Ordering::Release);
            }
            self.shared.1.notify_one();
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[derive(Default)]
pub struct HttpsProbeRuntime {
    #[doc(hidden)]
    pub cfg: Option<HttpsProbeCfg>,
    #[doc(hidden)]
    pub generation: u64,
    #[doc(hidden)]
    pub targets: Vec<HttpsProbeTargetState>,
    #[doc(hidden)]
    pub next_sample: Option<Instant>,
    #[doc(hidden)]
    pub batch: Option<Batch>,
    #[doc(hidden)]
    pub worker: Option<ProbeWorkerHandle>,
    #[doc(hidden)]
    pub current_cancelled: Option<Arc<AtomicBool>>,
}

impl HttpsProbeRuntime {
    #[must_use]
    pub fn snapshot(&self) -> Option<&[HttpsProbeTargetState]> {
        self.cfg.as_ref().map(|_| self.targets.as_slice())
    }

    pub fn tick(
        &mut self,
        cfg: Option<&HttpsProbeCfg>,
        generation: u64,
        resumed: bool,
        on_sample: impl FnMut([Option<HttpsProbeTransition>; 2], &HttpsProbeTargetState),
    ) -> bool {
        self.tick_with_http_policy(
            cfg,
            generation,
            resumed,
            maint_core::config::catalog::DEFAULT_HTTPS_PROBE_TIMEOUT_MS,
            maint_core::config::catalog::DEFAULT_HTTPS_PROBE_UA,
            on_sample,
        )
    }

    pub fn tick_with_http_policy(
        &mut self,
        cfg: Option<&HttpsProbeCfg>,
        generation: u64,
        resumed: bool,
        probe_timeout_ms: u64,
        user_agent: &str,
        mut on_sample: impl FnMut([Option<HttpsProbeTransition>; 2], &HttpsProbeTargetState),
    ) -> bool {
        let now = Instant::now();
        let config_changed = self.cfg.as_ref() != cfg;
        let invalidated = config_changed || self.generation != generation || resumed;
        if invalidated {
            self.generation = generation;
            if let Some(batch) = &self.batch {
                batch.cancelled.store(true, Ordering::Release);
            }
            if let Some(ref cancel) = self.current_cancelled {
                cancel.store(true, Ordering::Release);
            }
            if let Some(ref worker) = self.worker {
                worker.cancel_current();
            }
            self.next_sample = cfg.map(|cfg| {
                if resumed {
                    now + Duration::from_secs(cfg.interval_secs)
                } else {
                    now
                }
            });
        }
        if config_changed {
            self.cfg = cfg.cloned();
            self.targets = cfg.map_or_else(Vec::new, |cfg| {
                cfg.targets
                    .iter()
                    .map(|target| HttpsProbeTargetState::new(target.id.clone()))
                    .collect()
            });
        }
        let mut changed = config_changed;
        if let (Some(samples), Some(cfg)) = (self.take_samples(), cfg) {
            for (state, sample) in self.targets.iter_mut().zip(samples) {
                let was_first = state.last_sample.is_none();
                let err_changed = state.last_sample.as_ref().and_then(|s| s.error) != sample.error;
                let transitions = state.record(sample, cfg);
                let has_transition = transitions.iter().any(Option::is_some);
                on_sample(transitions, state);
                if was_first || has_transition || err_changed {
                    changed = true;
                }
            }
        }
        if self.next_sample.is_none_or(|next| now < next) {
            return changed;
        }
        if let Some(cfg) = cfg {
            self.next_sample = Some(now + Duration::from_secs(cfg.interval_secs));
            if self.batch.is_some() || self.worker.as_ref().is_some_and(ProbeWorkerHandle::is_busy)
            {
                return changed;
            }
            if self.worker.is_none() {
                match ProbeWorkerHandle::spawn() {
                    Ok(worker) => self.worker = Some(worker),
                    Err(_) => {
                        for state in &mut self.targets {
                            let sample = Sample::from_result(
                                0,
                                Err(MaintError::InvalidConfig("probe thread unavailable".into())),
                            );
                            let transitions = state.record(sample, cfg);
                            on_sample(transitions, state);
                        }
                        return true;
                    }
                }
            }
            let timeout_ms = probe_timeout_ms.max(500);
            let ua = if user_agent.trim().is_empty() {
                maint_core::config::catalog::DEFAULT_HTTPS_PROBE_UA.to_owned()
            } else {
                user_agent.trim().to_owned()
            };
            let cancelled = Arc::new(AtomicBool::new(false));
            self.current_cancelled = Some(Arc::clone(&cancelled));
            if let Some(ref worker) = self.worker {
                worker.submit(ProbeWorkerJob {
                    cfg: cfg.clone(),
                    timeout_ms,
                    user_agent: ua,
                    cancelled,
                });
            }
        }
        changed
    }

    fn take_samples(&mut self) -> Option<Vec<Sample>> {
        if let Some(ref batch) = self.batch
            && batch.handle.is_finished()
            && let Some(batch) = self.batch.take()
            && let Ok(samples) = batch.handle.join()
        {
            return (!batch.cancelled.load(Ordering::Acquire)).then_some(samples);
        }
        self.worker.as_ref()?.take_completed()
    }

    #[must_use]
    pub fn clamp_wait(&self, existing_ms: u32) -> u32 {
        if self.batch.is_some() || self.worker.as_ref().is_some_and(ProbeWorkerHandle::is_busy) {
            return existing_ms.min(1000);
        }
        self.next_sample.map_or(existing_ms, |deadline| {
            let millis = deadline
                .saturating_duration_since(Instant::now())
                .as_millis();
            existing_ms.min(u32::try_from(millis).unwrap_or(u32::MAX).max(1))
        })
    }

    pub fn shutdown(&mut self) {
        if let Some(batch) = self.batch.take() {
            batch.cancelled.store(true, Ordering::Release);
        }
        if let Some(cancel) = self.current_cancelled.take() {
            cancel.store(true, Ordering::Release);
        }
        if let Some(mut worker) = self.worker.take() {
            worker.shutdown();
        }
    }
}
