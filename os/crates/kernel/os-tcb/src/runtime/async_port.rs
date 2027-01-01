//! Ring 0 zero-syscall asynchronous event port (`KernelAsyncPort`).
//!
//! Strictly mechanism-only (zero coroutines/futures, zero heap, zero unsafe): ingests batched
//! `AsyncSqe` entries from Ring 1/Ring 2 shared rings, routes timers to `HierarchicalTimerWheel`,
//! tracks pending completions per domain, coalesces doorbells, and cleans up on domain teardown.

use os_abi::async_abi::{
    ASYNC_CQE_FLAG_CANCELLED, ASYNC_SLOT_HINT_NONE, ASYNC_SQE_FLAG_CANCEL_ON_EPOCH,
    ASYNC_SQE_FLAG_DOORBELL_COALESCE, AsyncCqe, AsyncEventKind, AsyncSqe,
};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::{ABI_ASYNC_CQE_MAGIC, ABI_VERSION};
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;

use crate::sched::timer_wheel::{ExpiredTimer, HierarchicalTimerWheel, TimerHandle};

/// Batch submission summary returned by [`KernelAsyncPort::submit_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AsyncBatchOutcome {
    pub accepted: usize,
    pub rejected: usize,
    pub completed_inline: usize,
    pub cancelled_inline: usize,
    pub doorbell_coalesced: bool,
}

const NO_PENDING_SLOT: u8 = u8::MAX;

/// Bounded DOD SoA Ring 0 asynchronous event multiplexer (`1 <= N <= 64`, zero heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct KernelAsyncPort<const N: usize = 64> {
    pending_mask: u64,
    domains: [u32; N],
    cancel_epochs: [u32; N],
    task_tokens: [u64; N],
    event_kinds: [u16; N],
    user_slot_hints: [u32; N],
    timer_handles: [TimerHandle; N],
    timer_slot_to_pending: [u8; N],
    cqe_ring: FixedRing<AsyncCqe, N>,
    doorbell_armed: bool,
    total_submitted: u64,
    total_completed: u64,
    total_cancelled: u64,
}

impl<const N: usize> Default for KernelAsyncPort<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> KernelAsyncPort<N> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(N > 0 && N <= 64);
        Self {
            pending_mask: 0,
            domains: [0u32; N],
            cancel_epochs: [0u32; N],
            task_tokens: [0u64; N],
            event_kinds: [0u16; N],
            user_slot_hints: [ASYNC_SLOT_HINT_NONE; N],
            timer_handles: [TimerHandle::INVALID; N],
            timer_slot_to_pending: [NO_PENDING_SLOT; N],
            cqe_ring: FixedRing::new_filled(AsyncCqe::EMPTY),
            doorbell_armed: false,
            total_submitted: 0,
            total_completed: 0,
            total_cancelled: 0,
        }
    }

    #[must_use]
    pub const fn pending_count(&self) -> usize {
        self.pending_mask.count_ones() as usize
    }
    #[must_use]
    pub const fn ready_cqe_count(&self) -> usize {
        self.cqe_ring.len()
    }
    #[must_use]
    pub const fn total_submitted(&self) -> u64 {
        self.total_submitted
    }
    #[must_use]
    pub const fn total_completed(&self) -> u64 {
        self.total_completed
    }
    #[must_use]
    pub const fn total_cancelled(&self) -> u64 {
        self.total_cancelled
    }
    pub fn arm_doorbell_if_empty(&mut self) -> bool {
        self.doorbell_armed = self.cqe_ring.is_empty();
        self.doorbell_armed
    }
    #[must_use]
    pub const fn doorbell_armed(&self) -> bool {
        self.doorbell_armed
    }

    #[inline]
    fn push_cqe_in_place(
        &mut self,
        kind_status_flags: (u16, u16, u16),
        dom_epoch_tick: (u32, u32, u64),
        tok_res_hint: (u64, u64, u32),
    ) -> bool {
        let Ok(slot) = self.cqe_ring.push_slot_mut() else {
            return false;
        };
        *slot = AsyncCqe {
            magic: ABI_ASYNC_CQE_MAGIC,
            abi_version: ABI_VERSION,
            event_kind: kind_status_flags.0,
            status_code: kind_status_flags.1,
            flags: kind_status_flags.2,
            domain_id: dom_epoch_tick.0,
            cancel_epoch: dom_epoch_tick.1,
            completed_tick_low: dom_epoch_tick.2 as u32,
            task_token: tok_res_hint.0,
            result_value: tok_res_hint.1,
            user_slot_hint: tok_res_hint.2,
            crc32c: 0,
        };
        slot.seal_in_place();
        self.total_completed = self.total_completed.saturating_add(1);
        true
    }

    #[inline]
    fn clear_pending_slot(&mut self, idx: usize) {
        let th = self.timer_handles[idx];
        if th.is_valid() {
            let tslot = usize::from(th.slot);
            if tslot < N && usize::from(self.timer_slot_to_pending[tslot]) == idx {
                self.timer_slot_to_pending[tslot] = NO_PENDING_SLOT;
            }
            self.timer_handles[idx] = TimerHandle::INVALID;
        }
        self.pending_mask &= !(1u64 << idx);
    }

    /// Cancel inflight Ring 0 operations in `domain_id` matching `cancel_epoch <= max_epoch`
    /// (and optionally matching `only_token`), emitting sealed `Cancelled` CQEs while ring space allows.
    pub fn cancel_by_epoch(
        &mut self,
        domain_id: u32,
        max_epoch: u32,
        only_token: Option<u64>,
        wheel: &mut HierarchicalTimerWheel<N>,
        now_tick: u64,
    ) -> usize {
        if domain_id == 0 {
            return 0;
        }
        let mut mask = self.pending_mask;
        let mut cancelled = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.domains[idx] != domain_id || self.cancel_epochs[idx] > max_epoch {
                continue;
            }
            if only_token.is_some_and(|tok| self.task_tokens[idx] != tok) {
                continue;
            }
            let th = self.timer_handles[idx];
            if th.is_valid() {
                let _ = wheel.cancel(th, domain_id);
            }
            let (ek, ep, tok, hint) = (
                self.event_kinds[idx],
                self.cancel_epochs[idx],
                self.task_tokens[idx],
                self.user_slot_hints[idx],
            );
            self.clear_pending_slot(idx);
            let _ = self.push_cqe_in_place(
                (
                    ek,
                    KernelErrorCode::Cancelled.as_u16(),
                    ASYNC_CQE_FLAG_CANCELLED,
                ),
                (domain_id, ep, now_tick),
                (tok, 0, hint),
            );
            cancelled += 1;
        }
        self.total_cancelled = self.total_cancelled.saturating_add(cancelled as u64);
        if cancelled > 0 {
            self.doorbell_armed = false;
        }
        cancelled
    }

    /// Submit a batch of `AsyncSqe` entries into Ring 0 in a single ring transition.
    pub fn submit_batch(
        &mut self,
        sqes: &[AsyncSqe],
        wheel: &mut HierarchicalTimerWheel<N>,
        now_tick: u64,
    ) -> AsyncBatchOutcome {
        let mut out = AsyncBatchOutcome::default();
        let mut coalesce = false;
        let valid_mask = valid_mask_u64(N);
        let mut added_sub = 0u64;
        for sqe in sqes {
            if sqe.validate().is_err() {
                out.rejected += 1;
                continue;
            }
            if (sqe.flags & ASYNC_SQE_FLAG_DOORBELL_COALESCE) != 0 {
                coalesce = true;
            }
            if (sqe.flags & ASYNC_SQE_FLAG_CANCEL_ON_EPOCH) != 0 {
                let only_tok = (sqe.arg2 != 0).then_some(sqe.task_token);
                out.cancelled_inline += self.cancel_by_epoch(
                    sqe.domain_id,
                    sqe.cancel_epoch,
                    only_tok,
                    wheel,
                    now_tick,
                );
                out.accepted += 1;
                continue;
            }
            let kind = AsyncEventKind(sqe.event_kind);
            let hint = sqe.arg1 as u32;
            // Immediate completion path for already-expired timers avoids table pressure.
            if kind == AsyncEventKind::TIMER_ARM && sqe.deadline_or_arg0 <= now_tick {
                if self.push_cqe_in_place(
                    (sqe.event_kind, 0, 0),
                    (sqe.domain_id, sqe.cancel_epoch, now_tick),
                    (sqe.task_token, now_tick, hint),
                ) {
                    added_sub += 1;
                    out.accepted += 1;
                    out.completed_inline += 1;
                } else {
                    out.rejected += 1;
                }
                continue;
            }
            let free = (!self.pending_mask) & valid_mask;
            if free == 0 {
                out.rejected += 1;
                continue;
            }
            let idx = free.trailing_zeros() as usize;
            let timer_handle = if kind == AsyncEventKind::TIMER_ARM {
                match wheel.arm(sqe.domain_id, sqe.deadline_or_arg0, sqe.task_token) {
                    Ok(h) => h,
                    Err(_) => {
                        out.rejected += 1;
                        continue;
                    }
                }
            } else {
                TimerHandle::INVALID
            };
            self.pending_mask |= 1u64 << idx;
            self.domains[idx] = sqe.domain_id;
            self.cancel_epochs[idx] = sqe.cancel_epoch;
            self.task_tokens[idx] = sqe.task_token;
            self.event_kinds[idx] = sqe.event_kind;
            self.user_slot_hints[idx] = hint;
            self.timer_handles[idx] = timer_handle;
            if timer_handle.is_valid() {
                let tslot = usize::from(timer_handle.slot);
                if tslot < N {
                    self.timer_slot_to_pending[tslot] = idx as u8;
                }
            }
            added_sub += 1;
            out.accepted += 1;
        }
        self.total_submitted = self.total_submitted.saturating_add(added_sub);
        out.doorbell_coalesced = coalesce && !self.cqe_ring.is_empty() && self.doorbell_armed;
        if out.doorbell_coalesced {
            self.doorbell_armed = false;
        }
        out
    }

    /// Advance the attached timer wheel and materialize expired timer entries into sealed CQEs.
    /// Bounded strictly by available CQE ring headroom so full CQE rings NEVER drop due timers;
    /// uses O(1) `timer_slot_to_pending` reverse mapping.
    pub fn poll_timer_completions(
        &mut self,
        wheel: &mut HierarchicalTimerWheel<N>,
        now_tick: u64,
    ) -> usize {
        let free_cqes = N.saturating_sub(self.cqe_ring.len()).min(16);
        if free_cqes == 0 {
            return 0;
        }
        let mut expired = [ExpiredTimer::default(); 16];
        let count = wheel.advance_to(now_tick, &mut expired[..free_cqes]);
        let mut emitted = 0usize;
        for item in expired.iter().take(count) {
            let (mut epoch, mut hint) = (0u32, ASYNC_SLOT_HINT_NONE);
            let tslot = usize::from(item.handle.slot);
            if let Some(&mapped) = self.timer_slot_to_pending.get(tslot)
                && mapped != NO_PENDING_SLOT
            {
                let idx = usize::from(mapped);
                if idx < N
                    && (self.pending_mask & (1u64 << idx)) != 0
                    && self.domains[idx] == item.owner_domain_id
                    && self.task_tokens[idx] == item.notif_token
                    && self.timer_handles[idx] == item.handle
                {
                    epoch = self.cancel_epochs[idx];
                    hint = self.user_slot_hints[idx];
                    self.clear_pending_slot(idx);
                }
            }
            if self.push_cqe_in_place(
                (AsyncEventKind::TIMER_ARM.0, 0, 0),
                (item.owner_domain_id, epoch, now_tick),
                (item.notif_token, item.deadline_tick, hint),
            ) {
                emitted += 1;
            }
        }
        if emitted > 0 {
            self.doorbell_armed = false;
        }
        emitted
    }

    fn complete_slot_checked(
        &mut self,
        idx: usize,
        dom_tok: (u32, u64),
        res_st_tick: (u64, u16, u64),
    ) -> Result<(), KernelErrorCode> {
        if self.domains[idx] != dom_tok.0 {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if self.cqe_ring.is_full() {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let (ek, ep, hint) = (
            self.event_kinds[idx],
            self.cancel_epochs[idx],
            self.user_slot_hints[idx],
        );
        self.clear_pending_slot(idx);
        let _ = self.push_cqe_in_place(
            (ek, res_st_tick.1, 0),
            (dom_tok.0, ep, res_st_tick.2),
            (dom_tok.1, res_st_tick.0, hint),
        );
        self.doorbell_armed = false;
        Ok(())
    }

    /// Complete a pending non-timer async operation for `(domain_id, task_token)`.
    pub fn complete_by_token(
        &mut self,
        domain_id: u32,
        task_token: u64,
        result_value: u64,
        status_code: u16,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if domain_id == 0 || task_token == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut mask = self.pending_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.task_tokens[idx] == task_token {
                return self.complete_slot_checked(
                    idx,
                    (domain_id, task_token),
                    (result_value, status_code, now_tick),
                );
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// O(1) slot-hinted completion verifying `(slot_hint, domain_id, task_token)` with fallback.
    pub fn complete_by_slot_hint(
        &mut self,
        domain_id: u32,
        slot_hint: u32,
        task_token: u64,
        result_value: u64,
        status_code: u16,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if domain_id == 0 || task_token == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let idx = slot_hint as usize;
        if idx < N
            && (self.pending_mask & (1u64 << idx)) != 0
            && self.task_tokens[idx] == task_token
        {
            return self.complete_slot_checked(
                idx,
                (domain_id, task_token),
                (result_value, status_code, now_tick),
            );
        }
        self.complete_by_token(domain_id, task_token, result_value, status_code, now_tick)
    }

    pub fn drain_cqes(&mut self, out: &mut [AsyncCqe]) -> usize {
        self.cqe_ring.drain_into(out)
    }

    pub fn teardown_domain(
        &mut self,
        domain_id: u32,
        wheel: &mut HierarchicalTimerWheel<N>,
    ) -> usize {
        if domain_id == 0 {
            return 0;
        }
        let mut mask = self.pending_mask;
        let mut removed = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.domains[idx] == domain_id {
                if self.timer_handles[idx].is_valid() {
                    let _ = wheel.cancel(self.timer_handles[idx], domain_id);
                }
                self.clear_pending_slot(idx);
                removed += 1;
            }
        }
        let extra = wheel.cancel_by_domain(domain_id);
        self.total_cancelled = self
            .total_cancelled
            .saturating_add((removed + extra) as u64);
        removed + extra
    }
}

// ── Consolidated Submodule: `waitset` ─────────────────────────────────────
/// Unified Ring 0 event waitset (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, DOD SoA).
///
/// Replaces legacy fixed-spin idle loops and modulo polling counters with an O(1) bitmap-driven
/// wait/wake multiplexer across `INPUT`, `IPC`, `UPCALL`, `TIMER`, `DRIVER_IRQ`, and `STORAGE_WATCH`.
pub mod waitset {
    use os_abi::async_abi::{WaitInterestMask, WaitWakeOutcome, WaitWakeReason};

    /// Compact SoA waitset table supporting up to `N` (<= 64) CPL3 process slots in `.bss`.
    #[derive(Debug, Clone, Copy)]
    pub struct KernelWaitsetTable<const N: usize = 8> {
        armed_mask: [u32; N],
        pending_mask: [u32; N],
        deadline_tick: [u64; N],
        waiting_bitmap: u64,
        wake_count: u64,
    }

    impl<const N: usize> Default for KernelWaitsetTable<N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> KernelWaitsetTable<N> {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                armed_mask: [0u32; N],
                pending_mask: [0u32; N],
                deadline_tick: [0u64; N],
                waiting_bitmap: 0,
                wake_count: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn waiting_bitmap(&self) -> u64 {
            self.waiting_bitmap
        }

        #[inline(always)]
        #[must_use]
        pub const fn wake_count(&self) -> u64 {
            self.wake_count
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_waiting(&self, slot: usize) -> bool {
            slot < N && slot < 64 && (self.waiting_bitmap & (1u64 << slot)) != 0
        }

        #[inline(never)]
        fn finish_wake(&mut self, slot: usize, ready: u32) -> WaitWakeOutcome {
            let s = slot & (N - 1);
            self.pending_mask[s] &= !ready;
            self.armed_mask[s] = 0;
            self.deadline_tick[s] = 0;
            self.waiting_bitmap &= !(1u64 << s);
            let rm = WaitInterestMask(ready);
            WaitWakeOutcome {
                reason: WaitWakeReason::from_ready_mask(rm),
                ready_mask: rm,
            }
        }

        /// Arm a process slot to wait for `interest` events up to `deadline_tick` (`0` = no deadline).
        ///
        /// If any requested interest bit is already pending, returns `Some(WaitWakeOutcome)`
        /// immediately without sleeping (zero lost wakeups).
        pub fn arm_wait(
            &mut self,
            slot: usize,
            interest: WaitInterestMask,
            deadline_tick: u64,
        ) -> Option<WaitWakeOutcome> {
            if slot >= N || slot >= 64 {
                return None;
            }
            let wanted = interest.sanitized().0;
            let ready = self.pending_mask[slot] & wanted;
            if ready != 0 {
                self.wake_count = self.wake_count.wrapping_add(1);
                return Some(self.finish_wake(slot, ready));
            }
            self.armed_mask[slot] = wanted;
            self.deadline_tick[slot] = deadline_tick;
            self.waiting_bitmap |= 1u64 << slot;
            None
        }

        /// Signal one or more event bits to a specific process slot. Returns `true` if the slot woke.
        pub fn signal_interest(&mut self, slot: usize, events: WaitInterestMask) -> bool {
            if slot >= N || slot >= 64 {
                return false;
            }
            let bits = events.sanitized().0;
            if bits == 0 {
                return false;
            }
            self.pending_mask[slot] |= bits;
            let bit = 1u64 << slot;
            if (self.waiting_bitmap & bit) != 0 && (self.armed_mask[slot] & bits) != 0 {
                self.waiting_bitmap &= !bit;
                self.wake_count = self.wake_count.wrapping_add(1);
                true
            } else {
                false
            }
        }

        /// Broadcast events to all currently waiting slots interested in `events`.
        /// Returns the bitmask of slots transitioned from waiting -> ready.
        pub fn broadcast_interest(&mut self, events: WaitInterestMask) -> u64 {
            let bits = events.sanitized().0;
            if bits == 0 {
                return 0;
            }
            let mut scan = self.waiting_bitmap;
            let mut woken = 0u64;
            while scan != 0 {
                let slot = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                if slot < N && (self.armed_mask[slot] & bits) != 0 {
                    self.pending_mask[slot] |= bits;
                    let bit = 1u64 << slot;
                    self.waiting_bitmap &= !bit;
                    woken |= bit;
                    self.wake_count = self.wake_count.wrapping_add(1);
                }
            }
            woken
        }

        /// Expire all waiting slots whose non-zero `deadline_tick <= now_tick`.
        /// Returns the bitmask of slots woken with `WaitInterestMask::TIMER`.
        pub fn expire_deadlines(&mut self, now_tick: u64) -> u64 {
            let mut scan = self.waiting_bitmap;
            let mut woken = 0u64;
            while scan != 0 {
                let slot = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                if slot < N {
                    let dl = self.deadline_tick[slot];
                    if dl != 0 && now_tick >= dl {
                        self.pending_mask[slot] |= WaitInterestMask::TIMER.0;
                        let bit = 1u64 << slot;
                        self.waiting_bitmap &= !bit;
                        woken |= bit;
                        self.wake_count = self.wake_count.wrapping_add(1);
                    }
                }
            }
            woken
        }

        /// Consume ready events for `slot` (either armed-matched or any pending event).
        pub fn take_ready(&mut self, slot: usize) -> WaitWakeOutcome {
            if slot >= N || slot >= 64 {
                return WaitWakeOutcome::default();
            }
            let mask = if self.armed_mask[slot] != 0 {
                self.armed_mask[slot] | WaitInterestMask::TIMER.0
            } else {
                WaitInterestMask::ALL.0
            };
            let ready = self.pending_mask[slot] & mask;
            self.finish_wake(slot, ready)
        }

        /// Clear armed & pending wait state for a torn-down or reset slot.
        pub fn clear_slot(&mut self, slot: usize) {
            if slot < N && slot < 64 {
                self.armed_mask[slot] = 0;
                self.pending_mask[slot] = 0;
                self.deadline_tick[slot] = 0;
                self.waiting_bitmap &= !(1u64 << slot);
            }
        }
    }
}
