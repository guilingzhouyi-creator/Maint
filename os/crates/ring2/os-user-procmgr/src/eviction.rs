//! Exact oldest-`finished_tick` inactive slot eviction tracker (`#![no_std]`, zero heap).
//!
//! Combines a monotonic power-of-2 FIFO ring with a formally exact 2-minimum bound
//! (`min_slot`, `min_tick`, `min_other_tick`) so BOTH monotonic clocks AND post-reset /
//! low-tick workloads run in O(1) with zero scans while guaranteeing exact oldest-tick eviction.

const STATE_UNKNOWN: u8 = 0;
const STATE_MIN_KNOWN: u8 = 1;
const STATE_EVICTED_MIN: u8 = 2;

#[derive(Debug, Clone, Copy)]
pub(crate) enum EvictSource {
    Fifo,
    MinCache,
    Scanned(u64),
}

#[derive(Debug, Clone)]
pub(crate) struct InactiveEvictionTracker<const JOBS: usize> {
    finished_ticks: [u64; JOBS],
    fifo: [u8; 64],
    fifo_head: u8,
    fifo_tail: u8,
    fifo_monotonic: bool,
    min_state: u8,
    min_slot: u8,
    last_finish_tick: u64,
    min_tick: u64,
    min_other_tick: u64,
}

impl<const JOBS: usize> InactiveEvictionTracker<JOBS> {
    /// All-zero initializer for `.bss` (`SHT_NOBITS`) placement; call `UserProcessManager::reset()`.
    pub(crate) const ZERO: Self = Self {
        finished_ticks: [0u64; JOBS],
        fifo: [0u8; 64],
        fifo_head: 0,
        fifo_tail: 0,
        fifo_monotonic: false,
        min_state: 0,
        min_slot: 0,
        last_finish_tick: 0,
        min_tick: 0,
        min_other_tick: 0,
    };

    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            finished_ticks: [0u64; JOBS],
            fifo: [0u8; 64],
            fifo_head: 0,
            fifo_tail: 0,
            fifo_monotonic: true,
            min_state: STATE_UNKNOWN,
            min_slot: 0,
            last_finish_tick: 0,
            min_tick: 0,
            min_other_tick: u64::MAX,
        }
    }

    #[inline(always)]
    pub(crate) fn record_inactive(&mut self, slot: usize, now_tick: u64) {
        self.finished_ticks[slot] = now_tick;
        if self.fifo_monotonic {
            if now_tick >= self.last_finish_tick {
                self.last_finish_tick = now_tick;
                self.fifo[usize::from(self.fifo_tail & 63)] = slot as u8;
                self.fifo_tail = self.fifo_tail.wrapping_add(1);
                return;
            }
            self.fifo_monotonic = false;
        }
        match self.min_state {
            STATE_MIN_KNOWN => {
                if now_tick < self.min_tick {
                    self.min_other_tick = self.min_tick;
                    self.min_tick = now_tick;
                    self.min_slot = slot as u8;
                } else if now_tick < self.min_other_tick {
                    self.min_other_tick = now_tick;
                }
            }
            STATE_EVICTED_MIN => {
                if now_tick <= self.min_other_tick {
                    self.min_slot = slot as u8;
                    self.min_tick = now_tick;
                    self.min_state = STATE_MIN_KNOWN;
                } else {
                    self.min_state = STATE_UNKNOWN;
                }
            }
            _ => {}
        }
    }

    #[inline(always)]
    pub(crate) fn pick_evict_slot(&self, inactive: u64) -> (usize, EvictSource) {
        if self.fifo_monotonic && self.fifo_head != self.fifo_tail {
            return (
                usize::from(self.fifo[usize::from(self.fifo_head & 63)]),
                EvictSource::Fifo,
            );
        }
        if self.min_state == STATE_MIN_KNOWN {
            return (usize::from(self.min_slot), EvictSource::MinCache);
        }
        let (slot, second_min) = self.scan_oldest_and_second(inactive);
        (slot, EvictSource::Scanned(second_min))
    }

    #[inline(always)]
    pub(crate) fn commit_evict(&mut self, src: EvictSource, rem_inactive: u64) {
        match src {
            EvictSource::Fifo => {
                self.fifo_head = self.fifo_head.wrapping_add(1);
            }
            EvictSource::MinCache => {
                self.min_state = STATE_EVICTED_MIN;
            }
            EvictSource::Scanned(second_min) => {
                if rem_inactive == 0 {
                    self.fifo_head = 0;
                    self.fifo_tail = 0;
                    self.fifo_monotonic = true;
                    self.last_finish_tick = 0;
                    self.min_state = STATE_UNKNOWN;
                } else {
                    self.min_other_tick = second_min;
                    self.min_state = STATE_EVICTED_MIN;
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn scan_oldest_and_second(&self, mut inactive: u64) -> (usize, u64) {
        let mut oldest_slot = inactive.trailing_zeros() as usize;
        let mut oldest_tick = self.finished_ticks[oldest_slot];
        let mut second_tick = u64::MAX;
        inactive &= inactive - 1;
        while inactive != 0 {
            let cand = inactive.trailing_zeros() as usize;
            inactive &= inactive - 1;
            let ft = self.finished_ticks[cand];
            if ft < oldest_tick {
                second_tick = oldest_tick;
                oldest_tick = ft;
                oldest_slot = cand;
            } else if ft < second_tick {
                second_tick = ft;
            }
        }
        (oldest_slot, second_tick)
    }
}
