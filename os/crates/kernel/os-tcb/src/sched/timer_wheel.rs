//! O(1) 4-level bitmap hierarchical timer wheel (`#![no_std]`, `#![forbid(unsafe_code)]`,
//! zero heap, zero ABA cancellation, monotonic tick advancement, bounded worst-case work).

use os_abi::async_abi::{
    KERN_TIMER_WHEEL_LEVELS, KERN_TIMER_WHEEL_MAX_SPAN_TICKS, KERN_TIMER_WHEEL_SLOTS_PER_LEVEL,
};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

const SLOT_NONE: u16 = u16::MAX;
const L0_SPAN: u64 = 64;
const L1_SPAN: u64 = 64 * 64;
const L2_SPAN: u64 = 64 * 64 * 64;

/// Generational zero-ABA timer handle returned by [`HierarchicalTimerWheel::arm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimerHandle {
    pub slot: u16,
    pub generation: u32,
}

impl TimerHandle {
    pub const INVALID: Self = Self {
        slot: SLOT_NONE,
        generation: 0,
    };

    #[inline]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.slot != SLOT_NONE && self.generation != 0
    }
}

/// Expired timer record emitted by [`HierarchicalTimerWheel::advance_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExpiredTimer {
    pub handle: TimerHandle,
    pub owner_domain_id: u32,
    pub deadline_tick: u64,
    pub notif_token: u64,
}

/// 4-level × 64-slot bitmap DOD SoA hierarchical timer wheel (`1 <= MAX_TIMERS <= 64`).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct HierarchicalTimerWheel<const MAX_TIMERS: usize = 64> {
    now_tick: u64,
    active_mask: u64,
    level_bitmaps: [u64; KERN_TIMER_WHEEL_LEVELS],
    bucket_masks: [[u64; KERN_TIMER_WHEEL_SLOTS_PER_LEVEL]; KERN_TIMER_WHEEL_LEVELS],
    deadlines: [u64; MAX_TIMERS],
    notif_tokens: [u64; MAX_TIMERS],
    owner_domains: [u32; MAX_TIMERS],
    generations: [u32; MAX_TIMERS],
    // Packs `(level << 8) | slot` for O(1) cancel removal.
    bucket_loc: [u16; MAX_TIMERS],
}

impl<const MAX_TIMERS: usize> Default for HierarchicalTimerWheel<MAX_TIMERS> {
    fn default() -> Self {
        Self::new(0)
    }
}

impl<const MAX_TIMERS: usize> HierarchicalTimerWheel<MAX_TIMERS> {
    #[must_use]
    pub const fn new(initial_tick: u64) -> Self {
        assert!(MAX_TIMERS > 0 && MAX_TIMERS <= 64);
        Self {
            now_tick: initial_tick,
            active_mask: 0,
            level_bitmaps: [0u64; KERN_TIMER_WHEEL_LEVELS],
            bucket_masks: [[0u64; KERN_TIMER_WHEEL_SLOTS_PER_LEVEL]; KERN_TIMER_WHEEL_LEVELS],
            deadlines: [0u64; MAX_TIMERS],
            notif_tokens: [0u64; MAX_TIMERS],
            owner_domains: [0u32; MAX_TIMERS],
            generations: [0u32; MAX_TIMERS],
            bucket_loc: [SLOT_NONE; MAX_TIMERS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn now_tick(&self) -> u64 {
        self.now_tick
    }

    #[inline(always)]
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_mask.count_ones() as usize
    }

    /// O(1) bitmap query returning the exact earliest armed deadline tick across all 4 wheel levels
    /// (scans at most 4 `u64` level bitmaps, enabling exact Ring 0 Tickless / TSC-Deadline sleeps).
    #[must_use]
    pub fn next_expiry_tick(&self) -> Option<u64> {
        if self.active_mask == 0 {
            return None;
        }
        let mut best: Option<u64> = None;
        for level in 0..KERN_TIMER_WHEEL_LEVELS {
            let lmap = self.level_bitmaps[level];
            if lmap == 0 {
                continue;
            }
            let cur_slot = ((self.now_tick >> (level * 6)) & 63) as u32;
            let dist = lmap.rotate_right(cur_slot).trailing_zeros();
            let slot = ((cur_slot + dist) & 63) as usize;
            let mut bmask = self.bucket_masks[level][slot];
            while bmask != 0 {
                let idx = bmask.trailing_zeros() as usize;
                bmask &= bmask - 1;
                let dl = self.deadlines[idx];
                best = Some(match best {
                    Some(cur) if cur <= dl => cur,
                    _ => dl,
                });
            }
        }
        best
    }

    #[inline]
    const fn compute_bucket(now: u64, deadline: u64) -> Result<(usize, usize), KernelErrorCode> {
        if deadline <= now {
            return Ok((0, (now & 63) as usize));
        }
        let delta = deadline - now;
        if delta < L0_SPAN {
            Ok((0, (deadline & 63) as usize))
        } else if delta < L1_SPAN {
            Ok((1, ((deadline >> 6) & 63) as usize))
        } else if delta < L2_SPAN {
            Ok((2, ((deadline >> 12) & 63) as usize))
        } else if delta < KERN_TIMER_WHEEL_MAX_SPAN_TICKS {
            Ok((3, ((deadline >> 18) & 63) as usize))
        } else {
            Err(KernelErrorCode::InvalidField)
        }
    }

    #[inline]
    fn insert_into_bucket(&mut self, idx: usize, level: usize, slot: usize) {
        let bit = 1u64 << idx;
        self.bucket_masks[level][slot] |= bit;
        self.level_bitmaps[level] |= 1u64 << slot;
        self.bucket_loc[idx] = ((level as u16) << 8) | (slot as u16);
    }

    #[inline]
    fn unlink_from_bucket(&mut self, idx: usize) {
        let loc = self.bucket_loc[idx];
        if loc == SLOT_NONE {
            return;
        }
        let level = (loc >> 8) as usize;
        let slot = (loc & 0xFF) as usize;
        let bit = 1u64 << idx;
        self.bucket_masks[level][slot] &= !bit;
        if self.bucket_masks[level][slot] == 0 {
            self.level_bitmaps[level] &= !(1u64 << slot);
        }
        self.bucket_loc[idx] = SLOT_NONE;
    }

    /// Arm a new timer in O(1) time. Rejects zero domain/token, capacity exhaustion, or span overflow.
    pub fn arm(
        &mut self,
        owner_domain_id: u32,
        deadline_tick: u64,
        notif_token: u64,
    ) -> Result<TimerHandle, KernelErrorCode> {
        if owner_domain_id == 0 || notif_token == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let (level, slot) = Self::compute_bucket(self.now_tick, deadline_tick)?;
        let free = (!self.active_mask) & valid_mask_u64(MAX_TIMERS);
        if free == 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let idx = free.trailing_zeros() as usize;
        let next_gen = self.generations[idx].wrapping_add(1);
        let gen_val = if next_gen == 0 { 1 } else { next_gen };
        self.generations[idx] = gen_val;
        self.deadlines[idx] = deadline_tick;
        self.notif_tokens[idx] = notif_token;
        self.owner_domains[idx] = owner_domain_id;
        self.active_mask |= 1u64 << idx;
        self.insert_into_bucket(idx, level, slot);
        Ok(TimerHandle {
            slot: idx as u16,
            generation: gen_val,
        })
    }

    /// Cancel an armed timer in O(1) time with strict generation & owner-domain verification.
    pub fn cancel(
        &mut self,
        handle: TimerHandle,
        caller_domain_id: u32,
    ) -> Result<(), KernelErrorCode> {
        let idx = usize::from(handle.slot);
        if idx >= MAX_TIMERS || handle.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        if (self.active_mask & bit) == 0 || self.generations[idx] != handle.generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if self.owner_domains[idx] != caller_domain_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        self.unlink_from_bucket(idx);
        self.active_mask &= !bit;
        self.owner_domains[idx] = 0;
        self.notif_tokens[idx] = 0;
        Ok(())
    }

    /// Cascade-cancel every armed timer owned by `domain_id` during domain teardown.
    pub fn cancel_by_domain(&mut self, domain_id: u32) -> usize {
        if domain_id == 0 {
            return 0;
        }
        let mut mask = self.active_mask;
        let mut removed = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.owner_domains[idx] == domain_id {
                self.unlink_from_bucket(idx);
                self.active_mask &= !(1u64 << idx);
                self.owner_domains[idx] = 0;
                self.notif_tokens[idx] = 0;
                removed += 1;
            }
        }
        removed
    }

    fn cascade_level(&mut self, level: usize, slot: usize, cur_tick: u64) {
        let mut mask = self.bucket_masks[level][slot];
        if mask == 0 {
            return;
        }
        self.bucket_masks[level][slot] = 0;
        self.level_bitmaps[level] &= !(1u64 << slot);
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            self.bucket_loc[idx] = SLOT_NONE;
            let dl = self.deadlines[idx];
            if let Ok((new_lvl, new_slot)) = Self::compute_bucket(cur_tick, dl) {
                self.insert_into_bucket(idx, new_lvl, new_slot);
            }
        }
    }

    fn fire_index(&mut self, idx: usize) -> ExpiredTimer {
        self.unlink_from_bucket(idx);
        self.active_mask &= !(1u64 << idx);
        let expired = ExpiredTimer {
            handle: TimerHandle {
                slot: idx as u16,
                generation: self.generations[idx],
            },
            owner_domain_id: self.owner_domains[idx],
            deadline_tick: self.deadlines[idx],
            notif_token: self.notif_tokens[idx],
        };
        self.owner_domains[idx] = 0;
        self.notif_tokens[idx] = 0;
        expired
    }

    /// Advance the wheel monotonically to `target_tick`, emitting due timers (up to `out.len()`).
    /// When `out` reaches capacity before all due timers are drained, remaining due timers stay
    /// armed and reachable on the next call (never dropped or stranded behind `now_tick`).
    pub fn advance_to(&mut self, target_tick: u64, out: &mut [ExpiredTimer]) -> usize {
        if target_tick < self.now_tick {
            return 0;
        }
        if self.active_mask == 0 {
            self.now_tick = target_tick;
            return 0;
        }
        if out.is_empty() {
            return 0;
        }
        let delta = target_tick - self.now_tick;
        let mut emitted = 0usize;

        if delta <= L0_SPAN {
            let mut t = self.now_tick;
            loop {
                let s0 = (t & 63) as usize;
                if s0 == 0 {
                    let s1 = ((t >> 6) & 63) as usize;
                    self.cascade_level(1, s1, t);
                    if s1 == 0 {
                        let s2 = ((t >> 12) & 63) as usize;
                        self.cascade_level(2, s2, t);
                        if s2 == 0 {
                            let s3 = ((t >> 18) & 63) as usize;
                            self.cascade_level(3, s3, t);
                        }
                    }
                }
                if (self.level_bitmaps[0] & (1u64 << s0)) != 0 {
                    let mut mask = self.bucket_masks[0][s0];
                    while mask != 0 {
                        let idx = mask.trailing_zeros() as usize;
                        mask &= mask - 1;
                        if self.deadlines[idx] <= target_tick {
                            if emitted >= out.len() {
                                self.now_tick = t;
                                return emitted;
                            }
                            out[emitted] = self.fire_index(idx);
                            emitted += 1;
                        }
                    }
                }
                if t == target_tick {
                    break;
                }
                t += 1;
            }
            self.now_tick = target_tick;
            return emitted;
        }

        // Large jump (> 64 ticks): bounded O(active_timers <= 64) fire + exact re-bucket.
        // Any due timer exceeding `out.len()` is re-bucketed into current L0 slot `target_tick & 63`
        // so the subsequent `advance_to(target_tick, ...)` drains it immediately with zero loss.
        self.now_tick = target_tick;
        let due_slot = (target_tick & 63) as usize;
        let mut mask = self.active_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let dl = self.deadlines[idx];
            if dl <= target_tick {
                if emitted < out.len() {
                    out[emitted] = self.fire_index(idx);
                    emitted += 1;
                } else {
                    self.unlink_from_bucket(idx);
                    self.insert_into_bucket(idx, 0, due_slot);
                }
            } else {
                self.unlink_from_bucket(idx);
                if let Ok((lvl, slot)) = Self::compute_bucket(target_tick, dl) {
                    self.insert_into_bucket(idx, lvl, slot);
                }
            }
        }
        emitted
    }
}
