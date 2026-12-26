//! Ring 0 lock-free asynchronous memory monitor ring (`KernelMemMonitorRing`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Directly reuses local SSOT [`SeqLockWords`] (`os-abi/src/sync/lockfree.rs`) paired with
//! Linux `kernel/sched/psi.c`-style `2^11 = 2048` zero-float fixed-point EWMA pressure tracking
//! (`EXP_10S = 1677`, `EXP_60S = 1981`) and seL4-style explicit zero-heap page accounting.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::constants::KERN_CONSOLE_SHM_MEM_MONITOR_OFF;
use crate::lockfree::{CachePadded, SeqLockWords};
use crate::ports::{MemMonitorSourcePort, MemoryPressureLevel};

/// Number of lock-free `SeqLockWords<4>` sample slots in `KernelMemMonitorRing`.
pub const MEM_MONITOR_RING_SLOTS: usize = 16;
/// Fixed-point 1.0 unity scaling matching Linux `psi.c` (`2^11 = 2048`, 0 FPU).
pub const PSI_FIXED_ONE: u32 = 2_048;
/// Short-window exponential decay factor (`2048 * exp(-2/10) ≈ 1677`).
pub const PSI_EXP_10S: u32 = 1_677;
/// Medium-window exponential decay factor (`2048 * exp(-2/60) ≈ 1981`).
pub const PSI_EXP_60S: u32 = 1_981;
/// Long-window exponential decay factor (`2048 * exp(-2/300) ≈ 2034`).
pub const PSI_EXP_300S: u32 = 2_034;

/// Event trigger recorded with each `KernelMemSample`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KernelMemEventKind {
    #[default]
    Periodic = 0,
    Spawn = 1,
    Reap = 2,
    DemandFault = 3,
    GcReclaim = 4,
}

impl KernelMemEventKind {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Spawn,
            2 => Self::Reap,
            3 => Self::DemandFault,
            4 => Self::GcReclaim,
            _ => Self::Periodic,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Periodic => "tick",
            Self::Spawn => "spawn",
            Self::Reap => "reap",
            Self::DemandFault => "pf",
            Self::GcReclaim => "gc",
        }
    }
}

/// Zero-float Linux `psi.c`-style fixed-point EWMA update scaled by `2^11 = 2048`.
#[must_use]
pub const fn psi_ewma_step_2048(prev: u16, sample: u16, exp: u32) -> u16 {
    let e = if exp > PSI_FIXED_ONE {
        PSI_FIXED_ONE
    } else {
        exp
    };
    let p = if (prev as u32) > PSI_FIXED_ONE {
        PSI_FIXED_ONE
    } else {
        prev as u32
    };
    let s = if (sample as u32) > PSI_FIXED_ONE {
        PSI_FIXED_ONE
    } else {
        sample as u32
    };
    ((p * e + s * (PSI_FIXED_ONE - e) + (PSI_FIXED_ONE / 2)) >> 11) as u16
}

/// Classify memory pressure level from `committed / total` scaled to `0..=2048`.
#[inline(always)]
#[must_use]
pub const fn classify_pressure_2048(ratio_2048: u16) -> MemoryPressureLevel {
    if ratio_2048 >= 1_740 {
        // >= 85%
        MemoryPressureLevel::Critical
    } else if ratio_2048 >= 1_331 {
        // >= 65%
        MemoryPressureLevel::Elevated
    } else {
        MemoryPressureLevel::Normal
    }
}

/// One immutable 32-byte Ring 0 memory monitoring sample (4 × `u64` wire words).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelMemSample {
    pub tick: u64,
    pub committed_pages: u32,
    pub dynamic_used_pages: u16,
    pub surface_buffer_pages: u16,
    pub demand_fault_pages: u16,
    pub scrubbed_gc_pages: u16,
    pub peak_pages: u32,
    pub delta_pages_signed: i16,
    pub ewma_short_2048: u16,
    pub ewma_long_2048: u16,
    pub event_kind: u8,
    pub pressure_level: u8,
}

const _: () = assert!(core::mem::size_of::<KernelMemSample>() == 32);

impl KernelMemSample {
    pub const ZERO: Self = Self {
        tick: 0,
        committed_pages: 0,
        dynamic_used_pages: 0,
        surface_buffer_pages: 0,
        demand_fault_pages: 0,
        scrubbed_gc_pages: 0,
        peak_pages: 0,
        delta_pages_signed: 0,
        ewma_short_2048: 0,
        ewma_long_2048: 0,
        event_kind: 0,
        pressure_level: 0,
    };

    #[inline(always)]
    #[must_use]
    pub const fn pack_words(&self) -> [u64; 4] {
        let w1 = (self.committed_pages as u64)
            | ((self.dynamic_used_pages as u64) << 32)
            | ((self.surface_buffer_pages as u64) << 48);
        let w2 = (self.demand_fault_pages as u64)
            | ((self.scrubbed_gc_pages as u64) << 16)
            | ((self.peak_pages as u64) << 32);
        let w3 = ((self.delta_pages_signed as u16) as u64)
            | ((self.ewma_short_2048 as u64) << 16)
            | ((self.ewma_long_2048 as u64) << 32)
            | ((self.event_kind as u64) << 48)
            | ((self.pressure_level as u64) << 56);
        [self.tick, w1, w2, w3]
    }

    #[inline(always)]
    #[must_use]
    pub const fn unpack_words(w: [u64; 4]) -> Self {
        Self {
            tick: w[0],
            committed_pages: (w[1] & 0xFFFF_FFFF) as u32,
            dynamic_used_pages: ((w[1] >> 32) & 0xFFFF) as u16,
            surface_buffer_pages: ((w[1] >> 48) & 0xFFFF) as u16,
            demand_fault_pages: (w[2] & 0xFFFF) as u16,
            scrubbed_gc_pages: ((w[2] >> 16) & 0xFFFF) as u16,
            peak_pages: ((w[2] >> 32) & 0xFFFF_FFFF) as u32,
            delta_pages_signed: (w[3] & 0xFFFF) as u16 as i16,
            ewma_short_2048: ((w[3] >> 16) & 0xFFFF) as u16,
            ewma_long_2048: ((w[3] >> 32) & 0xFFFF) as u16,
            event_kind: ((w[3] >> 48) & 0xFF) as u8,
            pressure_level: ((w[3] >> 56) & 0xFF) as u8,
        }
    }
}

/// Summary header unpacked from `KernelMemMonitorRing::summary`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KernelMemMonitorSummary {
    pub sample_seq: u64,
    pub total_pages: u32,
    pub peak_pages: u32,
    pub total_scrubbed_gc_pages: u32,
    pub total_spawn_events: u16,
    pub total_reap_events: u16,
    pub ewma_short_2048: u16,
    pub ewma_long_2048: u16,
    pub last_committed_pages: u32,
}

impl KernelMemMonitorSummary {
    pub const ZERO: Self = Self {
        sample_seq: 0,
        total_pages: 0,
        peak_pages: 0,
        total_scrubbed_gc_pages: 0,
        total_spawn_events: 0,
        total_reap_events: 0,
        ewma_short_2048: 0,
        ewma_long_2048: 0,
        last_committed_pages: 0,
    };
}

/// Domain B (`R0:RW | R1:RW | R2:UNMAPPED`) lock-free 16-slot memory telemetry ring (`1,088 B`,
/// `align(64)`, zero heap, backed exclusively by local SSOT [`CachePadded`] + [`SeqLockWords<4>`]).
#[repr(C, align(64))]
pub struct KernelMemMonitorRing {
    sample_seq: CachePadded<AtomicU64>,
    slots: [SeqLockWords<4>; MEM_MONITOR_RING_SLOTS],
}

const _: () = {
    assert!(core::mem::size_of::<KernelMemMonitorRing>() == 1_088);
    assert!(core::mem::align_of::<KernelMemMonitorRing>() == 64);
    assert!(
        KERN_CONSOLE_SHM_MEM_MONITOR_OFF + core::mem::size_of::<KernelMemMonitorRing>() <= 8_192
    );
};

impl Default for KernelMemMonitorRing {
    fn default() -> Self {
        Self::new_zeroed()
    }
}

impl KernelMemMonitorRing {
    /// All-zero `.bss` initializer (`0 B` ELF `.data`).
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            sample_seq: CachePadded::new(AtomicU64::new(0)),
            slots: [const { SeqLockWords::new([0; 4]) }; MEM_MONITOR_RING_SLOTS],
        }
    }

    /// Ultra-compact Ring 0 single-writer raw mechanism publish (0 divisions, 0 EWMA math in Ring 0).
    /// Writes factual counters into one `SeqLockWords<4>` slot and releases `sample_seq`.
    pub fn record_raw_sample(
        &self,
        tick: u64,
        packed_used_surf: u64,
        packed_pf_gc_peak: u64,
        total_and_kind: u64,
    ) {
        let next_seq = self.sample_seq.0.load(Ordering::Relaxed).wrapping_add(1);
        let slot_idx = ((next_seq - 1) as usize) & (MEM_MONITOR_RING_SLOTS - 1);
        self.slots[slot_idx].write(&[tick, packed_used_surf, packed_pf_gc_peak, total_and_kind]);
        self.sample_seq.0.store(next_seq, Ordering::Release);
    }

    /// High-level single-writer publish returning the fully derived `KernelMemSample`.
    // ALLOW_REASON: zero-heap bare-metal sampler takes scalar kernel counters directly.
    #[allow(clippy::too_many_arguments)]
    pub fn record_sample(
        &self,
        tick: u64,
        committed_pages: u32,
        total_pages: u32,
        dynamic_used_pages: u16,
        surface_buffer_pages: u16,
        demand_fault_pages: u16,
        scrubbed_gc_pages: u16,
        event_kind: KernelMemEventKind,
    ) -> KernelMemSample {
        let prev = self.read_summary().unwrap_or_default();
        let peak_pages = prev.peak_pages.max(committed_pages);
        let w1 = u64::from(committed_pages)
            | (u64::from(dynamic_used_pages) << 32)
            | (u64::from(surface_buffer_pages) << 48);
        let w2 = u64::from(demand_fault_pages)
            | (u64::from(scrubbed_gc_pages) << 16)
            | (u64::from(peak_pages) << 32);
        let w3 = u64::from(total_pages) | (u64::from(event_kind as u8) << 32);
        self.record_raw_sample(tick, w1, w2, w3);
        self.read_latest_sample().unwrap_or(KernelMemSample::ZERO)
    }

    /// Lock-free single-pass read populating both recent derived samples and summary.
    #[inline(never)]
    pub fn read_recent_and_summary(
        &self,
        out: &mut [KernelMemSample],
    ) -> (usize, Option<KernelMemMonitorSummary>) {
        let sample_seq = self.sample_seq.0.load(Ordering::Acquire);
        if sample_seq == 0 {
            return (0, Some(KernelMemMonitorSummary::default()));
        }
        let available = (sample_seq as usize).min(MEM_MONITOR_RING_SLOTS);
        let first_seq = sample_seq.saturating_sub((available as u64).saturating_sub(1));
        let (mut count, mut prev_committed, mut peak) = (0usize, 0u32, 0u32);
        let (mut ewma_s, mut ewma_l, mut spawns, mut reaps) = (0u16, 0u16, 0u16, 0u16);
        let mut last_total = 0u32;
        let mut last_sample = KernelMemSample::ZERO;
        let mut out_len = 0usize;
        let out_cap = out.len();
        let keep_from = available.saturating_sub(out_cap);
        for i in 0..available {
            let slot =
                ((first_seq.wrapping_add(i as u64) - 1) as usize) & (MEM_MONITOR_RING_SLOTS - 1);
            let Some((w, _)) = self.slots[slot].read_bounded(4) else {
                continue;
            };
            let committed = w[1] as u32;
            last_total = w[3] as u32;
            peak = peak.max((w[2] >> 32) as u32).max(committed);
            let delta = if count == 0 {
                0i16
            } else {
                (committed.wrapping_sub(prev_committed) as i32)
                    .clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
            };
            let ratio = ((u64::from(committed) << 11) / u64::from(last_total.max(1)))
                .min(u64::from(PSI_FIXED_ONE)) as u16;
            if count == 0 {
                ewma_s = ratio;
                ewma_l = ratio;
            } else {
                ewma_s = psi_ewma_step_2048(ewma_s, ratio, PSI_EXP_10S);
                ewma_l = psi_ewma_step_2048(ewma_l, ratio, PSI_EXP_60S);
            }
            let ev_kind = ((w[3] >> 32) & 0xFF) as u8;
            if ev_kind == KernelMemEventKind::Spawn as u8 {
                spawns = spawns.saturating_add(1);
            } else if ev_kind == KernelMemEventKind::Reap as u8 {
                reaps = reaps.saturating_add(1);
            }
            prev_committed = committed;
            let sample = KernelMemSample {
                tick: w[0],
                committed_pages: committed,
                dynamic_used_pages: (w[1] >> 32) as u16,
                surface_buffer_pages: (w[1] >> 48) as u16,
                demand_fault_pages: w[2] as u16,
                scrubbed_gc_pages: (w[2] >> 16) as u16,
                peak_pages: peak,
                delta_pages_signed: delta,
                ewma_short_2048: ewma_s,
                ewma_long_2048: ewma_l,
                event_kind: ev_kind,
                pressure_level: classify_pressure_2048(ratio) as u8,
            };
            last_sample = sample;
            if out_cap > 0 && i >= keep_from && out_len < out_cap {
                out[out_len] = sample;
                out_len += 1;
            }
            count += 1;
        }
        if count == 0 {
            return (0, None);
        }
        (
            out_len,
            Some(KernelMemMonitorSummary {
                sample_seq,
                total_pages: last_total,
                peak_pages: peak,
                total_scrubbed_gc_pages: u32::from(last_sample.scrubbed_gc_pages),
                total_spawn_events: spawns,
                total_reap_events: reaps,
                ewma_short_2048: ewma_s,
                ewma_long_2048: ewma_l,
                last_committed_pages: last_sample.committed_pages,
            }),
        )
    }

    /// Compact lock-free recent-sample reader (avoids summary aggregation overhead when only rows are needed).
    #[inline(never)]
    pub fn read_recent_into(&self, out: &mut [KernelMemSample]) -> usize {
        let sample_seq = self.sample_seq.0.load(Ordering::Acquire);
        if sample_seq == 0 || out.is_empty() {
            return 0;
        }
        let available = (sample_seq as usize).min(MEM_MONITOR_RING_SLOTS);
        let first_seq = sample_seq.saturating_sub((available as u64).saturating_sub(1));
        let keep_from = available.saturating_sub(out.len());
        let (mut prev, mut peak, mut ewma_s, mut ewma_l) = (0u32, 0u32, 0u16, 0u16);
        let (mut count, mut out_len) = (0usize, 0usize);
        for i in 0..available {
            let slot =
                ((first_seq.wrapping_add(i as u64) - 1) as usize) & (MEM_MONITOR_RING_SLOTS - 1);
            let Some((w, _)) = self.slots[slot].read_bounded(4) else {
                continue;
            };
            let committed = w[1] as u32;
            let total = (w[3] as u32).max(1);
            peak = peak.max((w[2] >> 32) as u32).max(committed);
            let delta = if count == 0 {
                0i16
            } else {
                (committed.wrapping_sub(prev) as i32)
                    .clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
            };
            let ratio = ((u64::from(committed) << 11) / u64::from(total))
                .min(u64::from(PSI_FIXED_ONE)) as u16;
            ewma_s = if count == 0 {
                ratio
            } else {
                psi_ewma_step_2048(ewma_s, ratio, PSI_EXP_10S)
            };
            ewma_l = if count == 0 {
                ratio
            } else {
                psi_ewma_step_2048(ewma_l, ratio, PSI_EXP_60S)
            };
            prev = committed;
            if i >= keep_from && out_len < out.len() {
                out[out_len] = KernelMemSample {
                    tick: w[0],
                    committed_pages: committed,
                    dynamic_used_pages: (w[1] >> 32) as u16,
                    surface_buffer_pages: (w[1] >> 48) as u16,
                    demand_fault_pages: w[2] as u16,
                    scrubbed_gc_pages: (w[2] >> 16) as u16,
                    peak_pages: peak,
                    delta_pages_signed: delta,
                    ewma_short_2048: ewma_s,
                    ewma_long_2048: ewma_l,
                    event_kind: ((w[3] >> 32) & 0xFF) as u8,
                    pressure_level: classify_pressure_2048(ratio) as u8,
                };
                out_len += 1;
            }
            count += 1;
        }
        out_len
    }

    /// Lock-free bounded summary snapshot read (derives PSI EWMA across retained ring samples).
    #[must_use]
    pub fn read_summary(&self) -> Option<KernelMemMonitorSummary> {
        self.read_recent_and_summary(&mut []).1
    }
}

impl MemMonitorSourcePort for KernelMemMonitorRing {
    fn read_latest_sample(&self) -> Option<KernelMemSample> {
        let mut one = [KernelMemSample::ZERO; 1];
        (self.read_recent_samples(&mut one) == 1).then_some(one[0])
    }

    fn read_recent_samples(&self, out: &mut [KernelMemSample]) -> usize {
        self.read_recent_and_summary(out).0
    }

    fn pressure_ewma_2048(&self) -> (u16, u16) {
        self.read_latest_sample()
            .map_or((0, 0), |s| (s.ewma_short_2048, s.ewma_long_2048))
    }
}
