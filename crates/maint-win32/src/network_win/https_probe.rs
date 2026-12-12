//! Non-overlapping WinHTTP explicit-proxy HTTPS health probe state machine.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use maint_core::config::HttpsProbeCfg;
use maint_core::error::MaintError;
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpsProbeTargetState {
    id: String,
    last_sample: Option<Sample>,
    consecutive_failures: u32,
    consecutive_slow: u32,
    consecutive_reachable: u32,
    consecutive_fast: u32,
    failure_alert: bool,
    slow_alert: bool,
    last_recovery_utc: Option<String>,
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

    fn new(id: String) -> Self {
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

    fn record(&mut self, sample: Sample, cfg: &HttpsProbeCfg) -> [Option<HttpsProbeTransition>; 2] {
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Sample {
    sampled_at_utc: String,
    proxy_path: &'static str,
    elapsed_ms: u128,
    http_status: Option<u16>,
    error: Option<&'static str>,
    win_http_code: Option<u32>,
}

impl Sample {
    fn from_result(elapsed_ms: u128, result: maint_core::error::Result<u16>) -> Self {
        let (http_status, error, win_http_code) = match result {
            Ok(407) => (Some(407), Some("proxy_authentication"), None),
            Ok(status) => (Some(status), None, None),
            Err(MaintError::Win32 { code, .. }) => {
                let category = match code {
                    12002 => "timeout",
                    12007 => "name_resolution",
                    12029..=12031 => "connection",
                    12037 | 12038 | 12044 | 12045 | 12057 | 12157 | 12169 | 12170 | 12175
                    | 12179 => "tls",
                    12015 => "authentication",
                    12152 => "invalid_http_response",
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

struct Batch {
    cancelled: Arc<AtomicBool>,
    handle: JoinHandle<Vec<Sample>>,
}

#[derive(Default)]
pub struct HttpsProbeRuntime {
    cfg: Option<HttpsProbeCfg>,
    generation: u64,
    targets: Vec<HttpsProbeTargetState>,
    next_sample: Option<Instant>,
    batch: Option<Batch>,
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
                let transitions = state.record(sample, cfg);
                on_sample(transitions, state);
                changed = true;
            }
        }
        if self.next_sample.is_none_or(|next| now < next) {
            return changed;
        }
        if let Some(cfg) = cfg {
            self.next_sample = Some(now + Duration::from_secs(cfg.interval_secs));
            if self.batch.is_some() {
                return changed;
            }
            let worker_cfg = cfg.clone();
            let timeout_ms = probe_timeout_ms.max(500);
            let ua = if user_agent.trim().is_empty() {
                maint_core::config::catalog::DEFAULT_HTTPS_PROBE_UA.to_owned()
            } else {
                user_agent.trim().to_owned()
            };
            let cancelled = Arc::new(AtomicBool::new(false));
            let worker_cancelled = Arc::clone(&cancelled);
            let handle = thread::Builder::new()
                .name("https-probe".into())
                .spawn(move || {
                    let mut samples = Vec::with_capacity(worker_cfg.targets.len());
                    for target in &worker_cfg.targets {
                        if worker_cancelled.load(Ordering::Acquire) {
                            break;
                        }
                        let start = Instant::now();
                        let result = crate::network_win::probe_https_headers_with_cfg(
                            &worker_cfg.proxy,
                            &target.url,
                            timeout_ms,
                            &ua,
                        );
                        samples.push(Sample::from_result(start.elapsed().as_millis(), result));
                    }
                    samples
                });
            match handle {
                Ok(handle) => self.batch = Some(Batch { cancelled, handle }),
                Err(_) => {
                    for state in &mut self.targets {
                        let sample = Sample::from_result(
                            0,
                            Err(MaintError::InvalidConfig("probe thread unavailable".into())),
                        );
                        let transitions = state.record(sample, cfg);
                        on_sample(transitions, state);
                    }
                    changed = true;
                }
            }
        }
        changed
    }

    fn take_samples(&mut self) -> Option<Vec<Sample>> {
        if !self.batch.as_ref()?.handle.is_finished() {
            return None;
        }
        let batch = self.batch.take()?;
        let samples = batch.handle.join().ok()?;
        (!batch.cancelled.load(Ordering::Acquire)).then_some(samples)
    }

    #[must_use]
    pub fn clamp_wait(&self, existing_ms: u32) -> u32 {
        if self.batch.is_some() {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed() -> Sample {
        Sample::from_result(200, Ok(407))
    }

    #[test]
    fn consecutive_failures_and_recovery_emit_one_transition_per_target() {
        let cfg = HttpsProbeCfg::default();
        let mut target = HttpsProbeTargetState::new("first".into());
        let mut other = HttpsProbeTargetState::new("other".into());
        assert_eq!(target.record(failed(), &cfg), [None, None]);
        assert_eq!(target.record(failed(), &cfg), [None, None]);
        assert_eq!(
            target.record(failed(), &cfg),
            [Some(HttpsProbeTransition::Failed), None]
        );
        assert_eq!(target.record(failed(), &cfg), [None, None]);
        assert_eq!(
            other.record(Sample::from_result(20, Ok(404)), &cfg),
            [None, None]
        );
        assert_eq!(other.consecutive_failures, 0);
        assert_eq!(
            target.record(Sample::from_result(20, Ok(404)), &cfg),
            [None, None]
        );
        assert_eq!(target.record(failed(), &cfg), [None, None]);
        assert_eq!(
            target.record(Sample::from_result(20, Ok(429)), &cfg),
            [None, None]
        );
        assert_eq!(
            target.record(Sample::from_result(20, Ok(503)), &cfg),
            [Some(HttpsProbeTransition::Recovered), None]
        );
        assert!(target.last_recovery_utc.is_some());
    }

    #[test]
    fn latency_warning_has_its_own_recovery_streak() {
        let cfg = HttpsProbeCfg {
            slow_threshold_ms: Some(100),
            ..HttpsProbeCfg::default()
        };
        let mut target = HttpsProbeTargetState::new("slow".into());
        assert_eq!(
            target.record(Sample::from_result(101, Ok(200)), &cfg),
            [None, None]
        );
        assert_eq!(
            target.record(Sample::from_result(101, Ok(200)), &cfg),
            [None, None]
        );
        assert_eq!(
            target.record(Sample::from_result(101, Ok(200)), &cfg),
            [None, Some(HttpsProbeTransition::Slow)]
        );
        assert_eq!(
            target.record(Sample::from_result(100, Ok(200)), &cfg),
            [None, None]
        );
        assert_eq!(target.record(failed(), &cfg), [None, None]);
        assert_eq!(
            target.record(Sample::from_result(100, Ok(200)), &cfg),
            [None, None]
        );
        assert_eq!(
            target.record(Sample::from_result(100, Ok(200)), &cfg),
            [None, Some(HttpsProbeTransition::FastAgain)]
        );
    }

    #[test]
    fn changed_generation_discards_completed_results_and_resume_delays_next_batch() {
        let cfg = HttpsProbeCfg::default();
        let mut runtime = HttpsProbeRuntime {
            cfg: Some(cfg.clone()),
            generation: 1,
            targets: vec![HttpsProbeTargetState::new("old".into())],
            batch: Some(Batch {
                cancelled: Arc::new(AtomicBool::new(false)),
                handle: thread::spawn(|| vec![failed()]),
            }),
            ..HttpsProbeRuntime::default()
        };
        let mut alarm_count = 0;
        assert!(
            !runtime.tick(Some(&cfg), 2, true, |transitions, _| alarm_count +=
                transitions.into_iter().flatten().count())
        );
        assert_eq!(alarm_count, 0);
        assert!(runtime.targets[0].last_sample.is_none());
        assert!(runtime
            .next_sample
            .is_some_and(|next| next > Instant::now()));
        assert!(runtime.tick(None, 3, false, |transitions, _| alarm_count +=
            transitions.into_iter().flatten().count()));
        assert!(runtime.snapshot().is_none());
        assert!(runtime.next_sample.is_none());
        assert_eq!(alarm_count, 0);
        runtime.shutdown();
    }
}
