//! Scoped idempotency, authoritative `PLAN_LIFECYCLE_FSM` phase tracking, and disconnect
//! receipt reconciliation ledger (`OperationReceiptLedger<32>`, `#![no_std]`, 0 heap).
//!
//! Enforces `CONSOLE_ARCHITECTURE.md` §4.2:
//! - Scoped strictly by `(principal_id, domain_id, operation_id, idempotency_key)`.
//! - Same key + same canonical `plan_digest` shares one execution and returns the existing receipt.
//! - Same key + different `plan_digest` fails closed (`InvalidRequest`).
//! - Receipt IDs NEVER confer authorization; lookup checks caller `principal_id`.

use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{PLAN_LIFECYCLE_FSM, PlanLifecyclePhase};

pub use crate::target_receipt::{
    MAX_RECEIPT_TARGETS, TargetOutcome, TargetReceiptMask, TargetTransition,
};

/// Scoped idempotency key isolating retries by principal and operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IdempotencyScopeKey {
    pub principal_id: u32,
    pub domain_id: u16,
    pub operation_id: u32,
    pub idempotency_key: u64,
}

/// Authoritative structured execution receipt (never acts as a capability token).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub receipt_id: u64,
    pub key: IdempotencyScopeKey,
    pub req_seq: u32,
    pub plan_digest: [u8; 32],
    pub phase: PlanLifecyclePhase,
    pub target_new_generation: u32,
    pub consumed_budget: u64,
    pub failure_stage: u16,
    pub last_update_tick: u64,
    pub dedup_expires_tick: u64,
    pub targets: TargetReceiptMask,
}

impl ExecutionReceipt {
    const fn empty() -> Self {
        Self {
            receipt_id: 0,
            key: IdempotencyScopeKey {
                principal_id: 0,
                domain_id: 0,
                operation_id: 0,
                idempotency_key: 0,
            },
            req_seq: 0,
            plan_digest: [0; 32],
            phase: PlanLifecyclePhase::Draft,
            target_new_generation: 0,
            consumed_budget: 0,
            failure_stage: 0,
            last_update_tick: 0,
            dedup_expires_tick: 0,
            targets: TargetReceiptMask::empty(),
        }
    }
}

/// Outcome of attempting to register an idempotent execution intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerRegisterOutcome {
    /// Newly registered intent (`receipt_id`, initial phase).
    Created(ExecutionReceipt),
    /// Existing active/completed intent with identical `(scope, plan_digest)` — share execution.
    ReplayedExisting(ExecutionReceipt),
}

/// Fixed-capacity zero-heap operation receipt & idempotency ledger (`CAP <= 64`).
#[derive(Debug, Clone)]
pub struct OperationReceiptLedger<const CAP: usize = 32> {
    occupied_mask: u64,
    next_receipt_id: u64,
    entries: [ExecutionReceipt; CAP],
}

impl<const CAP: usize> Default for OperationReceiptLedger<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> OperationReceiptLedger<CAP> {
    pub const ZERO: Self = Self {
        occupied_mask: 0,
        next_receipt_id: 0,
        entries: [const { ExecutionReceipt::empty() }; CAP],
    };

    pub fn init_zeroed(&mut self) {
        self.next_receipt_id = 1;
    }

    #[must_use]
    pub const fn new() -> Self {
        assert!(CAP > 0 && CAP <= 64);
        Self {
            occupied_mask: 0,
            next_receipt_id: 1,
            entries: [const { ExecutionReceipt::empty() }; CAP],
        }
    }

    #[must_use]
    pub const fn count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    /// Zero-alloc visitor over active receipts in ascending slot order (`audit.tail`).
    pub fn for_each_active<F: FnMut(&ExecutionReceipt) -> bool>(&self, mut f: F) {
        let mut m = self.occupied_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if !f(&self.entries[idx]) {
                break;
            }
        }
    }

    fn find_by_key(&self, key: IdempotencyScopeKey) -> Option<usize> {
        let mut m = self.occupied_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.entries[idx].key == key {
                return Some(idx);
            }
        }
        None
    }

    fn find_by_id(&self, receipt_id: u64) -> Option<usize> {
        let mut m = self.occupied_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.entries[idx].receipt_id == receipt_id {
                return Some(idx);
            }
        }
        None
    }

    /// Compact zero-copy registration returning `(receipt_id, is_replayed)` without copying 112 B `ExecutionReceipt`.
    pub fn register_or_dedup_id(
        &mut self,
        key: IdempotencyScopeKey,
        req_seq: u32,
        plan_digest: [u8; 32],
        initial_phase: PlanLifecyclePhase,
        now_tick: u64,
        dedup_window_ticks: u64,
    ) -> Result<(u64, bool), KernelErrorCode> {
        let (idx, replayed) = self.register_or_dedup_slot(
            key,
            req_seq,
            plan_digest,
            initial_phase,
            now_tick,
            dedup_window_ticks,
        )?;
        Ok((self.entries[idx].receipt_id, replayed))
    }

    /// Atomically register or deduplicate a canonical plan intent.
    ///
    /// Rejects conflicting `plan_digest` under the same `(principal, domain, op, idempotency_key)`.
    pub fn register_or_dedup(
        &mut self,
        key: IdempotencyScopeKey,
        req_seq: u32,
        plan_digest: [u8; 32],
        initial_phase: PlanLifecyclePhase,
        now_tick: u64,
        dedup_window_ticks: u64,
    ) -> Result<LedgerRegisterOutcome, KernelErrorCode> {
        let (idx, replayed) = self.register_or_dedup_slot(
            key,
            req_seq,
            plan_digest,
            initial_phase,
            now_tick,
            dedup_window_ticks,
        )?;
        let rec = self.entries[idx];
        Ok(if replayed {
            LedgerRegisterOutcome::ReplayedExisting(rec)
        } else {
            LedgerRegisterOutcome::Created(rec)
        })
    }

    fn register_or_dedup_slot(
        &mut self,
        key: IdempotencyScopeKey,
        req_seq: u32,
        plan_digest: [u8; 32],
        initial_phase: PlanLifecyclePhase,
        now_tick: u64,
        dedup_window_ticks: u64,
    ) -> Result<(usize, bool), KernelErrorCode> {
        if key.principal_id == 0
            || key.domain_id == 0
            || key.operation_id == 0
            || key.idempotency_key == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if let Some(idx) = self.find_by_key(key) {
            let ex = &self.entries[idx];
            if now_tick <= ex.dedup_expires_tick {
                if ex.plan_digest != plan_digest {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                return Ok((idx, true));
            }
            // Expired dedup window: recycle slot only if terminal.
            if !PLAN_LIFECYCLE_FSM.is_terminal(ex.phase as u8) {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.occupied_mask &= !(1u64 << idx);
        }
        let valid_mask = os_abi::bitset_pool::valid_mask_u64(CAP);
        let free_bits = (!self.occupied_mask) & valid_mask;
        if free_bits == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free_bits.trailing_zeros() as usize;
        let rid = self.next_receipt_id;
        self.next_receipt_id = self.next_receipt_id.wrapping_add(1);
        let rec = ExecutionReceipt {
            receipt_id: rid,
            key,
            req_seq,
            plan_digest,
            phase: initial_phase,
            target_new_generation: 0,
            consumed_budget: 0,
            failure_stage: 0,
            last_update_tick: now_tick,
            dedup_expires_tick: now_tick.saturating_add(dedup_window_ticks.max(1)),
            targets: TargetReceiptMask::empty(),
        };
        self.entries[slot] = rec;
        self.occupied_mask |= 1u64 << slot;
        Ok((slot, false))
    }

    /// Advance a receipt's phase strictly through `PLAN_LIFECYCLE_FSM`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn transition(
        &mut self,
        receipt_id: u64,
        next_phase: PlanLifecyclePhase,
        target_new_generation: u32,
        consumed_budget: u64,
        failure_stage: u16,
        now_tick: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let cur = self.entries[idx].phase;
        let _ = PLAN_LIFECYCLE_FSM.transition(cur as u8, next_phase as u8)?;
        let e = &mut self.entries[idx];
        e.phase = next_phase;
        if target_new_generation != 0 {
            e.target_new_generation = target_new_generation;
        }
        e.consumed_budget = e.consumed_budget.saturating_add(consumed_budget);
        e.failure_stage = failure_stage;
        e.last_update_tick = now_tick;
        Ok(*e)
    }

    /// Initialize bounded per-target tracking (`1..=16`) once before fanout dispatch begins.
    pub fn init_targets(
        &mut self,
        receipt_id: u64,
        target_count: u8,
        now_tick: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let e = &mut self.entries[idx];
        if e.targets.target_count != 0 || target_count == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        e.targets = TargetReceiptMask::with_targets(target_count)?;
        e.last_update_tick = now_tick;
        Ok(*e)
    }

    /// Apply a monotonic per-target state transition (`VisibleCommitted` is strictly irreversible).
    pub fn record_target_transition(
        &mut self,
        receipt_id: u64,
        target_idx: u8,
        tr: TargetTransition,
        now_tick: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let e = &mut self.entries[idx];
        e.targets.apply(target_idx, tr)?;
        e.last_update_tick = now_tick;
        Ok(*e)
    }

    /// Reconcile an `UnknownIndeterminate` target into its settled outcome during recovery.
    pub fn reconcile_unknown_target(
        &mut self,
        receipt_id: u64,
        target_idx: u8,
        outcome: TargetOutcome,
        now_tick: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let e = &mut self.entries[idx];
        e.targets.reconcile_unknown(target_idx, outcome)?;
        e.last_update_tick = now_tick;
        Ok(*e)
    }

    /// Request cooperative cancellation strictly scoped to `caller_principal_id`.
    /// Never overwrites any target already in `visible_committed_mask`.
    pub fn request_cancel_for_principal(
        &mut self,
        caller_principal_id: u32,
        receipt_id: u64,
        now_tick: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.entries[idx].key.principal_id != caller_principal_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let cur = self.entries[idx].phase;
        let _ =
            PLAN_LIFECYCLE_FSM.transition(cur as u8, PlanLifecyclePhase::CancelRequested as u8)?;
        let e = &mut self.entries[idx];
        e.phase = PlanLifecyclePhase::CancelRequested;
        e.last_update_tick = now_tick;
        Ok(*e)
    }

    /// Reconcile a receipt strictly scoped to `caller_principal_id` (receipt ID grants NO access).
    pub fn query_for_principal(
        &self,
        caller_principal_id: u32,
        receipt_id: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let e = self.entries[idx];
        if e.key.principal_id != caller_principal_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(e)
    }

    /// Cancel all in-flight `AwaitApproval` / `Preview` entries for a terminated session principal.
    pub fn expire_pending_for_principal(&mut self, principal_id: u32, now_tick: u64) -> usize {
        let mut m = self.occupied_mask;
        let mut count = 0usize;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            let e = &mut self.entries[idx];
            if e.key.principal_id != principal_id {
                continue;
            }
            if matches!(
                e.phase,
                PlanLifecyclePhase::Preview | PlanLifecyclePhase::AwaitApproval
            ) {
                e.phase = PlanLifecyclePhase::Expired;
                e.last_update_tick = now_tick;
                count += 1;
            }
        }
        count
    }
}
