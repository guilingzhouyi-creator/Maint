//! Fixed-bucket integer log-linear latency histogram (`0` heap growth, explicit overflow counter).

/// 64-bucket log-linear integer histogram (`0..=u64::MAX`, O(1) update, exact p50/p95/p99 estimates).
#[derive(Debug, Clone)]
pub struct LatencyHistogram {
    buckets: [u64; 64],
    pub count: u64,
    pub sum: u128,
    pub min: u64,
    pub max: u64,
    pub overflow_count: u64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [0; 64],
            count: 0,
            sum: 0,
            min: u64::MAX,
            max: 0,
            overflow_count: 0,
        }
    }

    pub fn record(&mut self, value: u64) {
        self.count = self.count.saturating_add(1);
        self.sum = self.sum.saturating_add(u128::from(value));
        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }
        let idx = if value == 0 {
            0usize
        } else {
            (63usize - value.leading_zeros() as usize) + 1
        };
        if idx < self.buckets.len() {
            self.buckets[idx] = self.buckets[idx].saturating_add(1);
        } else {
            self.overflow_count = self.overflow_count.saturating_add(1);
        }
    }

    /// Estimate percentile upper bound (`pct` in `0..=100`, e.g. `50`, `95`, `99`).
    #[must_use]
    pub fn percentile_upper(&self, pct: u8) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let target = ((u128::from(self.count) * u128::from(pct.min(100))).div_ceil(100)) as u64;
        let mut acc = 0u64;
        for (i, &c) in self.buckets.iter().enumerate() {
            acc = acc.saturating_add(c);
            if acc >= target {
                if i == 0 {
                    return 0;
                }
                let hi = if i >= 64 {
                    u64::MAX
                } else {
                    (1u64 << i).saturating_sub(1)
                };
                return hi.min(self.max);
            }
        }
        self.max
    }

    #[must_use]
    pub fn mean(&self) -> u64 {
        if self.count == 0 {
            0
        } else {
            (self.sum / u128::from(self.count)) as u64
        }
    }
}
