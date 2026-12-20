//! Ring 0 zero-syscall asynchronous event port (`KernelAsyncPort`).
//!
//! Strictly mechanism-only (zero coroutines/futures, zero heap, zero unsafe): ingests batched
//! `AsyncSqeV2` entries from Ring 1/Ring 2 shared rings, routes timers to `HierarchicalTimerWheel`,
//! tracks pending completions per domain, coalesces doorbells, and cleans up on domain teardown.

use os_abi::async_abi::{
    ASYNC_CQE_FLAG_CANCELLED, ASYNC_SLOT_HINT_NONE, ASYNC_SQE_FLAG_CANCEL_ON_EPOCH,
    ASYNC_SQE_FLAG_DOORBELL_COALESCE, AsyncCqeV2, AsyncEventKind, AsyncSqeV2,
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
    cqe_ring: FixedRing<AsyncCqeV2, N>,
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
            cqe_ring: FixedRing::new_filled(AsyncCqeV2::EMPTY),
            doorbell_armed: false,
            total_submitted: 0,
            total_completed: 0,
            total_cancelled: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn pending_count(&self) -> usize {
        self.pending_mask.count_ones() as usize
    }
    #[inline(always)]
    #[must_use]
    pub const fn ready_cqe_count(&self) -> usize {
        self.cqe_ring.len()
    }
    #[inline(always)]
    #[must_use]
    pub const fn total_submitted(&self) -> u64 {
        self.total_submitted
    }
    #[inline(always)]
    #[must_use]
    pub const fn total_completed(&self) -> u64 {
        self.total_completed
    }
    #[inline(always)]
    #[must_use]
    pub const fn total_cancelled(&self) -> u64 {
        self.total_cancelled
    }
    #[inline]
    pub fn arm_doorbell_if_empty(&mut self) -> bool {
        self.doorbell_armed = self.cqe_ring.is_empty();
        self.doorbell_armed
    }
    #[inline]
    #[must_use]
    pub const fn doorbell_armed(&self) -> bool {
        self.doorbell_armed
    }

    fn push_cqe(&mut self, cqe: AsyncCqeV2) -> bool {
        if self.cqe_ring.push(cqe).is_err() {
            return false;
        }
        self.total_completed = self.total_completed.saturating_add(1);
        true
    }

    #[inline]
    fn seal_cqe(
        kind_status_flags: (u16, u16, u16),
        dom_epoch_tick: (u32, u32, u64),
        tok_res_hint: (u64, u64, u32),
    ) -> AsyncCqeV2 {
        AsyncCqeV2 {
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
        }
        .seal()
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
            if let Some(tok) = only_token
                && self.task_tokens[idx] != tok
            {
                continue;
            }
            let th = self.timer_handles[idx];
            if th.is_valid() {
                let _ = wheel.cancel(th, domain_id);
            }
            let cqe = Self::seal_cqe(
                (
                    self.event_kinds[idx],
                    KernelErrorCode::Cancelled.as_u16(),
                    ASYNC_CQE_FLAG_CANCELLED,
                ),
                (domain_id, self.cancel_epochs[idx], now_tick),
                (self.task_tokens[idx], 0, self.user_slot_hints[idx]),
            );
            self.clear_pending_slot(idx);
            let _ = self.push_cqe(cqe);
            cancelled += 1;
        }
        self.total_cancelled = self.total_cancelled.saturating_add(cancelled as u64);
        if cancelled > 0 {
            self.doorbell_armed = false;
        }
        cancelled
    }

    /// Submit a batch of `AsyncSqeV2` entries into Ring 0 in a single ring transition.
    pub fn submit_batch(
        &mut self,
        sqes: &[AsyncSqeV2],
        wheel: &mut HierarchicalTimerWheel<N>,
        now_tick: u64,
    ) -> AsyncBatchOutcome {
        let mut out = AsyncBatchOutcome::default();
        let mut coalesce = false;
        let valid_mask = valid_mask_u64(N);
        let mut added_sub = 0u64;
        let mut added_comp = 0u64;
        for sqe in sqes {
            if sqe.validate().is_err() {
                out.rejected += 1;
                continue;
            }
            if (sqe.flags & ASYNC_SQE_FLAG_DOORBELL_COALESCE) != 0 {
                coalesce = true;
            }
            if (sqe.flags & ASYNC_SQE_FLAG_CANCEL_ON_EPOCH) != 0 {
                let only_tok = if sqe.arg2 != 0 {
                    Some(sqe.task_token)
                } else {
                    None
                };
                let n = self.cancel_by_epoch(
                    sqe.domain_id,
                    sqe.cancel_epoch,
                    only_tok,
                    wheel,
                    now_tick,
                );
                out.accepted += 1;
                out.cancelled_inline += n;
                continue;
            }
            let kind = AsyncEventKind(sqe.event_kind);
            let hint = sqe.arg1 as u32;
            // Immediate completion path for already-expired timers avoids table pressure.
            if kind == AsyncEventKind::TIMER_ARM && sqe.deadline_or_arg0 <= now_tick {
                if let Ok(slot) = self.cqe_ring.push_slot_mut() {
                    *slot = AsyncCqeV2 {
                        magic: ABI_ASYNC_CQE_MAGIC,
                        abi_version: ABI_VERSION,
                        event_kind: sqe.event_kind,
                        status_code: 0,
                        flags: 0,
                        domain_id: sqe.domain_id,
                        cancel_epoch: sqe.cancel_epoch,
                        completed_tick_low: now_tick as u32,
                        task_token: sqe.task_token,
                        result_value: now_tick,
                        user_slot_hint: hint,
                        crc32c: 0,
                    };
                    slot.seal_in_place();
                    added_sub += 1;
                    added_comp += 1;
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
        self.total_completed = self.total_completed.saturating_add(added_comp);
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
            let mut epoch = 0u32;
            let mut hint = ASYNC_SLOT_HINT_NONE;
            let tslot = usize::from(item.handle.slot);
            if tslot < N {
                let mapped = self.timer_slot_to_pending[tslot];
                if mapped != NO_PENDING_SLOT {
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
            }
            let cqe = Self::seal_cqe(
                (AsyncEventKind::TIMER_ARM.0, 0, 0),
                (item.owner_domain_id, epoch, now_tick),
                (item.notif_token, item.deadline_tick, hint),
            );
            if self.push_cqe(cqe) {
                emitted += 1;
            }
        }
        if emitted > 0 {
            self.doorbell_armed = false;
        }
        emitted
    }

    /// Complete a pending non-timer async operation for `(domain_id, task_token)`.
    /// Checks CQE ring headroom BEFORE clearing the pending slot so backpressure never drops state.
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
                if self.domains[idx] != domain_id {
                    return Err(KernelErrorCode::OwnerMismatch);
                }
                if self.cqe_ring.is_full() {
                    return Err(KernelErrorCode::BackpressureFull);
                }
                let cqe = Self::seal_cqe(
                    (self.event_kinds[idx], status_code, 0),
                    (domain_id, self.cancel_epochs[idx], now_tick),
                    (task_token, result_value, self.user_slot_hints[idx]),
                );
                self.clear_pending_slot(idx);
                let _ = self.push_cqe(cqe);
                self.doorbell_armed = false;
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Drain sealed completions into `out` in FIFO order (batch zero-syscall consumer read).
    #[inline]
    pub fn drain_cqes(&mut self, out: &mut [AsyncCqeV2]) -> usize {
        self.cqe_ring.drain_into(out)
    }

    /// Cascade-cancel every pending async submission and armed timer owned by `domain_id`.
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
                let h = self.timer_handles[idx];
                if h.is_valid() {
                    let _ = wheel.cancel(h, domain_id);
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
