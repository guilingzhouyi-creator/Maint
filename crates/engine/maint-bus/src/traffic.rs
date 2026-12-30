//! Per-runtime traffic sampling. One completed observation, no timers or background polls.
use maint_core::config::TrafficProbeCfg;
use maint_core::platform_dto::TrafficChange;
use maint_core::{NetworkTrafficCounters, PortOutcome, UtcTimestamp};
use std::fmt::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(crate) struct Sample {
    pub bytes: NetworkTrafficCounters,
    pub captured: UtcTimestamp,
    pub duration: Duration,
    pub change: TrafficChange,
    completed: Instant,
    generation: u64,
}

pub(crate) enum ProbeError {
    Busy,
    Unavailable,
    Unsupported,
}

#[derive(Default)]
pub(crate) struct TrafficMonitor {
    last: Mutex<Option<Sample>>,
    generation: AtomicU64,
    reads: AtomicU64,
    failures: AtomicU64,
    reused: AtomicU64,
    decreases: AtomicU64,
}

impl TrafficMonitor {
    pub(crate) fn invalidate(&self) {
        // Policy publication must not wait for a native driver. Samples from
        // earlier generations are ineligible for reuse and delta computation.
        self.generation.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn read(&self) -> Result<NetworkTrafficCounters, ProbeError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let result = match maint_core::platform_ports()
            .network_probe
            .query_network_traffic()
        {
            PortOutcome::Ok(value) => Ok(value),
            PortOutcome::Unsupported(_) => Err(ProbeError::Unsupported),
            PortOutcome::Err(_) => Err(ProbeError::Unavailable),
        };
        if result.is_err() {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    pub(crate) fn sample(
        &self,
        cfg: TrafficProbeCfg,
        generation: u64,
    ) -> Result<(Sample, Option<Duration>), ProbeError> {
        // Never queue other HTTP workers behind a blocked native call. The lock
        // is released before serialization, logging or socket writes.
        let mut last = self.last.try_lock().map_err(|_| ProbeError::Busy)?;
        if self.generation() != generation {
            return Err(ProbeError::Unavailable);
        }
        let start = Instant::now();
        let previous = last.filter(|sample| sample.generation == generation);
        if let Some(prev) = previous {
            let age = start.saturating_duration_since(prev.completed);
            if age < Duration::from_millis(cfg.max_age_ms.into()) {
                self.reused.fetch_add(1, Ordering::Relaxed);
                return Ok((prev, Some(age)));
            }
        }
        // A failed read breaks continuity and can never return a stale success.
        *last = None;
        let bytes = self.read()?;
        let completed = Instant::now();
        let captured = UtcTimestamp::now();
        let change = previous.map_or(TrafficChange::Baseline, |prev| {
            bytes.change_since(
                prev.bytes,
                completed.saturating_duration_since(prev.completed),
                cfg.max_interval_ms,
            )
        });
        if change == TrafficChange::CounterDecrease {
            self.decreases.fetch_add(1, Ordering::Relaxed);
        }
        let sample = Sample {
            bytes,
            captured,
            duration: completed.saturating_duration_since(start),
            change,
            completed,
            generation,
        };
        *last = Some(sample);
        Ok((sample, None))
    }

    pub(crate) fn append_metrics(&self, body: &mut String) {
        for (name, count) in [
            ("reads", &self.reads),
            ("failures", &self.failures),
            ("reused", &self.reused),
            ("decreases", &self.decreases),
        ] {
            let value = count.load(Ordering::Relaxed);
            let _ = writeln!(
                body,
                "# TYPE maint_network_traffic_{name} counter\nmaint_network_traffic_{name}_total {value}"
            );
        }
    }
}
