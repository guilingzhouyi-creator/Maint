//! Ring 1 Asynchronous Deferrable T2 Approval Queue (`PendingAsyncApprovalQueue<8>`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, `.data == 0 B`, zero heap).
//!
//! Complements synchronous blocking Layer 2 modals (`ApprovalCardOverlay`):
//! - Background, scheduled, or Agent-initiated reversible T2 operations enqueue here without
//!   stealing human keyboard/display focus.
//! - Every entry binds a [`StateObjectRef`] (`object_id`, `expected_version`, `policy_epoch`)
//!   so any state drift between enqueue and human approval fails closed with `Conflict` (anti-TOCTOU).

use os_abi::error::KernelErrorCode;

/// Maximum concurrently queued asynchronous T2 approval intents.
pub const ASYNC_APPROVAL_QUEUE_CAP: usize = 8;

/// Immutable target-state version anchor bound at enqueue time to defeat TOCTOU drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StateObjectRef {
    pub object_id: u64,
    pub expected_version: u64,
    pub policy_epoch: u64,
}

impl StateObjectRef {
    pub const ZERO: Self = Self {
        object_id: 0,
        expected_version: 0,
        policy_epoch: 0,
    };
}

/// Lifecycle state of one asynchronous T2 approval ticket.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsyncApprovalState {
    Empty = 0,
    Pending = 1,
    Approved = 2,
    Denied = 3,
    StaleConflict = 4,
    Expired = 5,
}

impl AsyncApprovalState {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::StaleConflict => "stale-conflict",
            Self::Expired => "expired",
        }
    }
}

/// Single fixed-size `.bss`-safe asynchronous T2 approval ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsyncApprovalEntry {
    pub id: u64,
    pub domain_id: u16,
    pub operation_id: u32,
    pub caller_pid: u16,
    pub state: AsyncApprovalState,
    pub object_ref: StateObjectRef,
    pub enqueued_tick: u64,
    pub deadline_tick: u64,
    pub decided_tick: u64,
    pub summary_len: u8,
    pub summary: [u8; 40],
}

impl AsyncApprovalEntry {
    pub const EMPTY: Self = Self {
        id: 0,
        domain_id: 0,
        operation_id: 0,
        caller_pid: 0,
        state: AsyncApprovalState::Empty,
        object_ref: StateObjectRef::ZERO,
        enqueued_tick: 0,
        deadline_tick: 0,
        decided_tick: 0,
        summary_len: 0,
        summary: [0; 40],
    };

    #[must_use]
    pub fn summary_str(&self) -> &str {
        let n = usize::from(self.summary_len).min(self.summary.len());
        core::str::from_utf8(&self.summary[..n]).unwrap_or("")
    }
}

/// Verified outcome returned by [`PendingAsyncApprovalQueue::decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsyncApprovalDecision {
    pub id: u64,
    pub domain_id: u16,
    pub operation_id: u32,
    pub approved: bool,
    pub object_ref: StateObjectRef,
}

/// Zero-heap `.bss` queue for non-focus-stealing asynchronous T2 approvals.
#[derive(Debug, Clone)]
pub struct PendingAsyncApprovalQueue<const N: usize = ASYNC_APPROVAL_QUEUE_CAP> {
    next_id: u64,
    entries: [AsyncApprovalEntry; N],
    enqueued_total: u64,
    approved_total: u64,
    denied_total: u64,
    stale_rejected_total: u64,
}

impl<const N: usize> Default for PendingAsyncApprovalQueue<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> PendingAsyncApprovalQueue<N> {
    pub const ZERO: Self = Self {
        next_id: 0,
        entries: [AsyncApprovalEntry::EMPTY; N],
        enqueued_total: 0,
        approved_total: 0,
        denied_total: 0,
        stale_rejected_total: 0,
    };

    #[inline]
    #[must_use]
    pub fn entries(&self) -> &[AsyncApprovalEntry] {
        &self.entries
    }

    /// Number of currently `Pending` tickets.
    #[must_use]
    pub fn pending_count(&self) -> u16 {
        let mut n = 0u16;
        for e in &self.entries {
            if e.state == AsyncApprovalState::Pending {
                n = n.saturating_add(1);
            }
        }
        n
    }

    /// Expire any pending ticket whose `deadline_tick` has passed.
    pub fn sweep_expired(&mut self, now_tick: u64) -> usize {
        let mut count = 0usize;
        for e in &mut self.entries {
            if e.state == AsyncApprovalState::Pending
                && e.deadline_tick != u64::MAX
                && now_tick >= e.deadline_tick
            {
                e.state = AsyncApprovalState::Expired;
                e.decided_tick = now_tick;
                count += 1;
            }
        }
        count
    }

    /// Enqueue a deferrable T2 approval ticket bound to `object_ref`.
    // ALLOW_REASON: zero-heap bare-metal queue enqueue takes scalar fields directly.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &mut self,
        domain_id: u16,
        operation_id: u32,
        caller_pid: u16,
        object_ref: StateObjectRef,
        summary: &[u8],
        now_tick: u64,
        ttl_ticks: u64,
    ) -> Result<u64, KernelErrorCode> {
        let _ = self.sweep_expired(now_tick);
        let slot = self
            .entries
            .iter()
            .position(|e| e.state == AsyncApprovalState::Empty)
            .or_else(|| {
                self.entries
                    .iter()
                    .position(|e| e.state != AsyncApprovalState::Pending)
            })
            .ok_or(KernelErrorCode::ApprovalQueueFull)?;

        self.next_id = self.next_id.saturating_add(1).max(1);
        let id = self.next_id;
        let mut buf = [0u8; 40];
        let slen = summary.len().min(buf.len());
        let mut i = 0usize;
        while i < slen {
            buf[i] = os_abi::color_abi::sanitize_display_byte(summary[i]);
            i += 1;
        }
        self.entries[slot] = AsyncApprovalEntry {
            id,
            domain_id,
            operation_id,
            caller_pid,
            state: AsyncApprovalState::Pending,
            object_ref,
            enqueued_tick: now_tick,
            deadline_tick: if ttl_ticks == 0 {
                u64::MAX
            } else {
                now_tick.saturating_add(ttl_ticks)
            },
            decided_tick: 0,
            summary_len: slen as u8,
            summary: buf,
        };
        self.enqueued_total = self.enqueued_total.saturating_add(1);
        Ok(id)
    }

    /// Decide on a pending ticket with strict anti-TOCTOU version & policy-epoch revalidation.
    pub fn decide(
        &mut self,
        id: u64,
        approve: bool,
        live_object_version: u64,
        live_policy_epoch: u64,
        now_tick: u64,
    ) -> Result<AsyncApprovalDecision, KernelErrorCode> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id && e.state == AsyncApprovalState::Pending)
            .ok_or(KernelErrorCode::ResourceNotFound)?;

        if entry.deadline_tick != u64::MAX && now_tick >= entry.deadline_tick {
            entry.state = AsyncApprovalState::Expired;
            entry.decided_tick = now_tick;
            return Err(KernelErrorCode::ApprovalExpired);
        }
        if approve {
            let policy_drifted = entry.object_ref.policy_epoch != 0
                && live_policy_epoch != entry.object_ref.policy_epoch;
            let obj_drifted = entry.object_ref.object_id != 0
                && live_object_version != entry.object_ref.expected_version;
            if policy_drifted || obj_drifted {
                entry.state = AsyncApprovalState::StaleConflict;
                entry.decided_tick = now_tick;
                self.stale_rejected_total = self.stale_rejected_total.saturating_add(1);
                return Err(KernelErrorCode::ApprovalConflict);
            }
            entry.state = AsyncApprovalState::Approved;
            self.approved_total = self.approved_total.saturating_add(1);
        } else {
            entry.state = AsyncApprovalState::Denied;
            self.denied_total = self.denied_total.saturating_add(1);
        }
        entry.decided_tick = now_tick;
        Ok(AsyncApprovalDecision {
            id: entry.id,
            domain_id: entry.domain_id,
            operation_id: entry.operation_id,
            approved: approve,
            object_ref: entry.object_ref,
        })
    }

    #[inline]
    #[must_use]
    pub const fn counters(&self) -> (u64, u64, u64, u64) {
        (
            self.enqueued_total,
            self.approved_total,
            self.denied_total,
            self.stale_rejected_total,
        )
    }
}
