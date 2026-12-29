//! Monotonic token bucket shared by transport policies. Each caller owns its budget.
use std::time::Instant;

pub(crate) struct TokenBucketLimiter {
    tokens_milli: u64,
    last_refill: Instant,
}

impl TokenBucketLimiter {
    pub(crate) fn new(rps: u32) -> Self {
        let burst_milli = (u64::from(rps.max(1))).saturating_mul(2_000);
        Self {
            tokens_milli: burst_milli,
            last_refill: Instant::now(),
        }
    }

    pub(crate) fn try_consume(&mut self, rps: u32, now: Instant) -> bool {
        let rate = u64::from(rps.max(1));
        let burst_milli = rate.saturating_mul(2_000);
        let elapsed_ms = u64::try_from(now.saturating_duration_since(self.last_refill).as_millis())
            .unwrap_or(u64::MAX);
        if elapsed_ms > 0 {
            let refill = elapsed_ms.saturating_mul(rate);
            self.tokens_milli = self.tokens_milli.saturating_add(refill).min(burst_milli);
            self.last_refill = now;
        }
        if self.tokens_milli >= 1_000 {
            self.tokens_milli -= 1_000;
            true
        } else {
            false
        }
    }
}
