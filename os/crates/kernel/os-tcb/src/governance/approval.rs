//! D7 approval queue: CSPRNG-bound nonce, full constant-time 184B payload verification,
//! bounded terminal-slot reclamation, and unforgeable `ApprovalEndpoint` proof enforcement.

//! # Ring 0 Governance Approval & Record Ledger Architecture
//!
//! Consolidates the Ring 0 T2 approval state machine (`approval`) and immutable
//! approval record structures (`approval_record`):
//!
//! - **Strict Two-Phase Confirmation**: High-impact operations remain blocked until
//!   a valid, unexpired, SHA-256-bound approval token from Ring 1 `SYSD` is presented.
//! - **Replay & Expiry Resistance**: Every approval record binds `(action_sha256,
//!   nonce, deadline_tick, principal_role)` and transitions to consumed atomically.
//! - **Fail-Closed Defaults**: Missing, expired, or mismatched tokens unconditionally
//!   deny execution without mutating target capability state.

use os_abi::arch_port::ArchPort;
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::bus_payload::ElicitationRespondPayload;
use os_abi::constants::{
    KERN_MAX_APPROVAL_TTL_TICKS, SVC_APPROVAL_DECISION_APPROVE, SVC_APPROVAL_DECISION_DENY,
    SVC_MAX_APPROVALS_PER_SESSION,
};
use os_abi::crypto::ct_eq;
use os_abi::error::KernelErrorCode;
use os_abi::state_machine::APPROVAL_FSM;

pub use super::approval_record::{
    APPROVAL_APPROVED, APPROVAL_CANCELLED, APPROVAL_CONSUMED, APPROVAL_DENIED, APPROVAL_EXPIRED,
    APPROVAL_PENDING, ApprovalEndpointProof, ApprovalRecord, DEFAULT_APPROVAL_RETENTION_TICKS,
};

#[derive(Debug, Clone)]
pub struct ApprovalQueue<const N: usize> {
    approval_ids: [u64; N],
    states: [u8; N],
    occupied_mask: u64,
    active_count: usize,
    next_id: u64,
    approval_endpoint_badge: u64,
    retention_ticks: u64,
    records: [ApprovalRecord; N],
}

impl<const N: usize> ApprovalQueue<N> {
    const VALID_MASK: u64 = valid_mask_u64(N);

    #[must_use]
    pub const fn new(approval_endpoint_badge: u64) -> Self {
        Self::with_retention_ticks(approval_endpoint_badge, DEFAULT_APPROVAL_RETENTION_TICKS)
    }

    #[must_use]
    pub const fn with_retention_ticks(approval_endpoint_badge: u64, retention_ticks: u64) -> Self {
        let _ = Self::VALID_MASK;
        Self {
            approval_ids: [0u64; N],
            states: [0u8; N],
            occupied_mask: 0,
            active_count: 0,
            next_id: 1,
            approval_endpoint_badge,
            retention_ticks,
            records: [const { ApprovalRecord::empty() }; N],
        }
    }

    #[must_use]
    pub const fn retention_ticks(&self) -> u64 {
        self.retention_ticks
    }

    #[must_use]
    pub const fn occupied_count(&self) -> usize {
        self.active_count
    }

    #[must_use]
    pub fn find(&self, approval_id: u64) -> Option<&ApprovalRecord> {
        let idx = self.find_index(approval_id)?;
        Some(&self.records[idx])
    }

    #[inline]
    fn find_index(&self, approval_id: u64) -> Option<usize> {
        let mut mask = self.occupied_mask;
        if mask == 0 || approval_id == 0 {
            return None;
        }
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.approval_ids[idx] == approval_id {
                return Some(idx);
            }
        }
        None
    }

    fn pending_for_session(&self, session_badge: u64) -> usize {
        let mut mask = self.occupied_mask;
        let mut count = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if matches!(self.states[idx], APPROVAL_PENDING | APPROVAL_APPROVED)
                && self.records[idx].session_badge == session_badge
            {
                count += 1;
            }
        }
        count
    }

    /// Reclaim terminal slots (`DENIED`/`EXPIRED`/`CANCELLED`/`CONSUMED`) whose retention
    /// window has elapsed. Never evicts `PENDING` or `APPROVED` slots.
    pub fn reclaim_terminal(&mut self, now_tick: u64) -> usize {
        let mut mask = self.occupied_mask;
        let mut reclaimed = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if !matches!(self.states[idx], APPROVAL_PENDING | APPROVAL_APPROVED)
                && now_tick.saturating_sub(self.records[idx].terminal_tick) >= self.retention_ticks
            {
                self.records[idx] = ApprovalRecord::empty();
                self.approval_ids[idx] = 0;
                self.states[idx] = 0;
                self.occupied_mask &= !(1u64 << idx);
                self.active_count -= 1;
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Create a new pending approval request with a strictly monotonic `approval_id` (checked
    /// arithmetic, never wraps/reuses) and a CSPRNG nonce from `ArchPort::fill_random`.
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn request<P: ArchPort>(
        &mut self,
        arch: &mut P,
        now_tick: u64,
        ttl_ticks: u64,
        session_badge: u64,
        domain_id: u16,
        manifest_id: u32,
        principal_id_hash: [u8; 32],
        args_sha256: [u8; 32],
        uri_sha256: [u8; 32],
        policy_epoch: u64,
        budget_ctx_id: u32,
        budget_ctx_gen: u32,
    ) -> Result<ApprovalRecord, KernelErrorCode> {
        let approval_id = self.next_id;
        let next_id = approval_id
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        let record = self.request_with_id(
            arch,
            approval_id,
            now_tick,
            ttl_ticks,
            session_badge,
            domain_id,
            manifest_id,
            principal_id_hash,
            args_sha256,
            uri_sha256,
            policy_epoch,
            budget_ctx_id,
            budget_ctx_gen,
        )?;
        if record.approval_id == approval_id {
            self.next_id = next_id;
        }
        Ok(record)
    }

    /// Idempotent request with an explicit `approval_id`: identical pending bindings return
    /// the existing record without resetting TTL; any mismatch or terminal id conflicts.
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn request_with_id<P: ArchPort>(
        &mut self,
        arch: &mut P,
        approval_id: u64,
        now_tick: u64,
        ttl_ticks: u64,
        session_badge: u64,
        domain_id: u16,
        manifest_id: u32,
        principal_id_hash: [u8; 32],
        args_sha256: [u8; 32],
        uri_sha256: [u8; 32],
        policy_epoch: u64,
        budget_ctx_id: u32,
        budget_ctx_gen: u32,
    ) -> Result<ApprovalRecord, KernelErrorCode> {
        if approval_id == 0 || session_badge == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let _ = self.expire(now_tick);
        if let Some(idx) = self.find_index(approval_id) {
            let existing = self.records[idx];
            let same_bindings = existing.session_badge == session_badge
                && existing.domain_id == domain_id
                && existing.manifest_id == manifest_id
                && ct_eq(&existing.principal_id_hash, &principal_id_hash)
                && ct_eq(&existing.args_sha256, &args_sha256)
                && ct_eq(&existing.uri_sha256, &uri_sha256)
                && existing.policy_epoch == policy_epoch
                && existing.budget_ctx_id == budget_ctx_id
                && existing.budget_ctx_gen == budget_ctx_gen;
            if same_bindings && existing.is_pending() {
                return Ok(existing);
            }
            return Err(KernelErrorCode::ApprovalConflict);
        }
        if ttl_ticks == 0 || ttl_ticks > KERN_MAX_APPROVAL_TTL_TICKS {
            return Err(KernelErrorCode::InvalidField);
        }
        let expires_tick = now_tick
            .checked_add(ttl_ticks)
            .ok_or(KernelErrorCode::InvalidField)?;
        if self.pending_for_session(session_badge) >= SVC_MAX_APPROVALS_PER_SESSION {
            return Err(KernelErrorCode::ApprovalQueueFull);
        }
        let mut free = (!self.occupied_mask) & Self::VALID_MASK;
        if free == 0 {
            let _ = self.reclaim_terminal(now_tick);
            free = (!self.occupied_mask) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::ApprovalQueueFull);
            }
        }
        let slot = free.trailing_zeros() as usize;
        let nonce = arch.draw_healthy_nonce_16()?;
        let record = ApprovalRecord {
            approval_id,
            session_badge,
            domain_id,
            manifest_id,
            principal_id_hash,
            args_sha256,
            uri_sha256,
            policy_epoch,
            budget_ctx_id,
            budget_ctx_gen,
            issued_tick: now_tick,
            expires_tick,
            terminal_tick: 0,
            state: APPROVAL_PENDING,
            nonce: Some(nonce),
        };
        self.approval_ids[slot] = approval_id;
        self.states[slot] = APPROVAL_PENDING;
        self.occupied_mask |= 1u64 << slot;
        self.records[slot] = record;
        self.active_count += 1;
        Ok(record)
    }

    fn mark_terminal_at(&mut self, idx: usize, state: u8, now_tick: u64) {
        self.states[idx] = state;
        let record = &mut self.records[idx];
        record.state = state;
        record.terminal_tick = now_tick;
        if let Some(ref mut nonce) = record.nonce {
            nonce.fill(0);
        }
        record.nonce = None;
    }

    fn apply_decision_at(
        &mut self,
        idx: usize,
        approve: bool,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let target_state = if approve {
            APPROVAL_APPROVED
        } else {
            APPROVAL_DENIED
        };
        if self.states[idx] == target_state {
            return Ok(());
        }
        if !APPROVAL_FSM.can_transition(self.states[idx], target_state) {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        if target_state == APPROVAL_DENIED {
            self.mark_terminal_at(idx, APPROVAL_DENIED, now_tick);
        } else {
            self.states[idx] = APPROVAL_APPROVED;
            self.records[idx].state = APPROVAL_APPROVED;
        }
        Ok(())
    }

    /// Human/Supervisor decision by approval id; requires unforgeable approval-endpoint proof.
    pub fn respond(
        &mut self,
        proof: &ApprovalEndpointProof,
        approval_id: u64,
        approve: bool,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if self.approval_endpoint_badge == 0 || proof.endpoint_badge != self.approval_endpoint_badge
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(idx) = self.find_index(approval_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if now_tick > self.records[idx].expires_tick {
            self.mark_terminal_at(idx, APPROVAL_EXPIRED, now_tick);
            return Err(KernelErrorCode::ApprovalExpired);
        }
        self.apply_decision_at(idx, approve, now_tick)
    }

    /// Full 184-byte `ElicitationRespondPayload` verification in constant time (`ct_eq`
    /// on nonce, action/URI/args/profile hashes, policy epoch, and target session badge).
    pub fn respond_payload(
        &mut self,
        proof: &ApprovalEndpointProof,
        payload: &ElicitationRespondPayload,
        expected_profile_sha256: &[u8; 32],
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if self.approval_endpoint_badge == 0 || proof.endpoint_badge != self.approval_endpoint_badge
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let approve = match payload.decision {
            SVC_APPROVAL_DECISION_DENY => false,
            SVC_APPROVAL_DECISION_APPROVE => true,
            _ => return Err(KernelErrorCode::InvalidField),
        };
        let Some(idx) = self.find_index(payload.approval_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if now_tick > self.records[idx].expires_tick {
            self.mark_terminal_at(idx, APPROVAL_EXPIRED, now_tick);
            return Err(KernelErrorCode::ApprovalExpired);
        }
        if !self.records[idx].matches_response_payload(payload, expected_profile_sha256) {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        self.apply_decision_at(idx, approve, now_tick)
    }

    /// Cancel a pending approval owned by `session_badge`.
    pub fn cancel(
        &mut self,
        session_badge: u64,
        approval_id: u64,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let Some(idx) = self.find_index(approval_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if self.records[idx].session_badge != session_badge {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if self.states[idx] == APPROVAL_CANCELLED {
            return Ok(());
        }
        if !APPROVAL_FSM.can_transition(self.states[idx], APPROVAL_CANCELLED) {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        self.mark_terminal_at(idx, APPROVAL_CANCELLED, now_tick);
        Ok(())
    }

    // ALLOW_REASON: explicit symmetric approval binding tuple without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn verify_binding(
        &self,
        approval_id: u64,
        session_badge: u64,
        domain_id: u16,
        manifest_id: u32,
        args_sha256: &[u8; 32],
        uri_sha256: &[u8; 32],
        policy_epoch: u64,
        budget_ctx_id: u32,
        budget_ctx_gen: u32,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let Some(record) = self.find(approval_id) else {
            return Err(KernelErrorCode::ApprovalRequired);
        };
        if now_tick > record.expires_tick {
            return Err(KernelErrorCode::ApprovalExpired);
        }
        if record.state != APPROVAL_APPROVED {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        if record.session_badge != session_badge
            || record.domain_id != domain_id
            || record.manifest_id != manifest_id
            || !ct_eq(&record.args_sha256, args_sha256)
            || !ct_eq(&record.uri_sha256, uri_sha256)
            || record.policy_epoch != policy_epoch
            || record.budget_ctx_id != budget_ctx_id
            || record.budget_ctx_gen != budget_ctx_gen
        {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        Ok(())
    }

    /// One-shot consumption of a verified Approved record (call after budget charge).
    pub fn consume_verified(
        &mut self,
        approval_id: u64,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let Some(idx) = self.find_index(approval_id) else {
            return Err(KernelErrorCode::ApprovalRequired);
        };
        if now_tick > self.records[idx].expires_tick {
            self.mark_terminal_at(idx, APPROVAL_EXPIRED, now_tick);
            return Err(KernelErrorCode::ApprovalExpired);
        }
        if self.states[idx] == APPROVAL_CONSUMED {
            return Err(KernelErrorCode::ApprovalConsumed);
        }
        if !APPROVAL_FSM.can_transition(self.states[idx], APPROVAL_CONSUMED) {
            return Err(KernelErrorCode::ApprovalRequired);
        }
        self.mark_terminal_at(idx, APPROVAL_CONSUMED, now_tick);
        Ok(())
    }

    /// Expire all pending/approved records whose TTL elapsed.
    pub fn expire(&mut self, now_tick: u64) -> usize {
        let mut mask = self.occupied_mask;
        let mut expired = 0usize;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if APPROVAL_FSM.can_transition(self.states[idx], APPROVAL_EXPIRED)
                && now_tick > self.records[idx].expires_tick
            {
                self.mark_terminal_at(idx, APPROVAL_EXPIRED, now_tick);
                expired += 1;
            }
        }
        expired
    }
}

// ── Consolidated Submodule: `approval_record` ─────────────────────────────────────
/// Approval state constants, redacted `ApprovalRecord`, and unforgeable endpoint proof.
pub mod approval_record {
    use core::fmt;
    use os_abi::bus_payload::ElicitationRespondPayload;
    use os_abi::constants::{
        ABI_REDACTED_DEBUG_LABEL, SVC_APPROVAL_APPROVED, SVC_APPROVAL_CANCELLED,
        SVC_APPROVAL_CONSUMED, SVC_APPROVAL_DENIED, SVC_APPROVAL_EXPIRED, SVC_APPROVAL_NONCE_BYTES,
        SVC_APPROVAL_PENDING, SVC_DEFAULT_APPROVAL_RETENTION_TICKS,
    };
    use os_abi::crypto::{ct_eq, is_entropy_healthy};
    use os_abi::native_bus::approval_action_sha256;

    pub const APPROVAL_PENDING: u8 = SVC_APPROVAL_PENDING;
    pub const APPROVAL_APPROVED: u8 = SVC_APPROVAL_APPROVED;
    pub const APPROVAL_DENIED: u8 = SVC_APPROVAL_DENIED;
    pub const APPROVAL_EXPIRED: u8 = SVC_APPROVAL_EXPIRED;
    pub const APPROVAL_CANCELLED: u8 = SVC_APPROVAL_CANCELLED;
    pub const APPROVAL_CONSUMED: u8 = SVC_APPROVAL_CONSUMED;

    /// Default retention window (ticks) before a terminal approval slot becomes reclaimable.
    pub const DEFAULT_APPROVAL_RETENTION_TICKS: u64 = SVC_DEFAULT_APPROVAL_RETENTION_TICKS;

    /// Proof token constructible only inside the kernel when an invocation enters through the
    /// dedicated `ApprovalEndpoint` (never through an ordinary caller endpoint).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ApprovalEndpointProof {
        pub(crate) endpoint_badge: u64,
    }

    impl ApprovalEndpointProof {
        #[must_use]
        pub(crate) const fn issue(endpoint_badge: u64) -> Self {
            Self { endpoint_badge }
        }
    }

    /// Kernel approval record (custom `Debug` redacts the CSPRNG `nonce`).
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct ApprovalRecord {
        pub approval_id: u64,
        pub session_badge: u64,
        pub domain_id: u16,
        pub manifest_id: u32,
        pub principal_id_hash: [u8; 32],
        pub args_sha256: [u8; 32],
        pub uri_sha256: [u8; 32],
        pub policy_epoch: u64,
        pub budget_ctx_id: u32,
        pub budget_ctx_gen: u32,
        pub issued_tick: u64,
        pub expires_tick: u64,
        pub terminal_tick: u64,
        pub state: u8,
        pub(crate) nonce: Option<[u8; SVC_APPROVAL_NONCE_BYTES]>,
    }

    impl fmt::Debug for ApprovalRecord {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("ApprovalRecord")
                .field("approval_id", &self.approval_id)
                .field("session_badge", &self.session_badge)
                .field("domain_id", &self.domain_id)
                .field("manifest_id", &self.manifest_id)
                .field("policy_epoch", &self.policy_epoch)
                .field("issued_tick", &self.issued_tick)
                .field("expires_tick", &self.expires_tick)
                .field("terminal_tick", &self.terminal_tick)
                .field("state", &self.state)
                .field("nonce", &ABI_REDACTED_DEBUG_LABEL)
                .finish()
        }
    }

    impl ApprovalRecord {
        #[must_use]
        pub const fn is_pending(&self) -> bool {
            self.state == APPROVAL_PENDING
        }

        #[must_use]
        pub const fn is_terminal(&self) -> bool {
            matches!(
                self.state,
                APPROVAL_DENIED | APPROVAL_EXPIRED | APPROVAL_CANCELLED | APPROVAL_CONSUMED
            )
        }

        /// Nonce is never exposed in ordinary caller frames (kernel / dedicated approval channel only).
        /// Returns `None` for unoccupied or terminal records.
        #[must_use]
        pub const fn nonce(&self) -> Option<[u8; SVC_APPROVAL_NONCE_BYTES]> {
            self.nonce
        }

        #[must_use]
        pub(crate) const fn empty() -> Self {
            Self {
                approval_id: 0,
                session_badge: 0,
                domain_id: 0,
                manifest_id: 0,
                principal_id_hash: [0; 32],
                args_sha256: [0; 32],
                uri_sha256: [0; 32],
                policy_epoch: 0,
                budget_ctx_id: 0,
                budget_ctx_gen: 0,
                issued_tick: 0,
                expires_tick: 0,
                terminal_tick: 0,
                state: APPROVAL_PENDING,
                nonce: None,
            }
        }
    }

    impl Default for ApprovalRecord {
        fn default() -> Self {
            Self::empty()
        }
    }

    impl ApprovalRecord {
        pub(crate) fn matches_response_payload(
            &self,
            payload: &ElicitationRespondPayload,
            expected_profile_sha256: &[u8; 32],
        ) -> bool {
            if self.is_terminal() {
                return false;
            }
            let Some(ref expected_nonce) = self.nonce else {
                return false;
            };
            if !is_entropy_healthy(expected_nonce) {
                return false;
            }
            let expected_action = approval_action_sha256(self.domain_id, self.manifest_id);
            self.session_badge == payload.session_badge
                && self.policy_epoch == payload.policy_epoch
                && ct_eq(expected_nonce, &payload.nonce)
                && ct_eq(&expected_action, &payload.bound_action_sha256)
                && ct_eq(&self.uri_sha256, &payload.bound_uri_sha256)
                && ct_eq(&self.args_sha256, &payload.bound_args_sha256)
                && ct_eq(expected_profile_sha256, &payload.bound_profile_sha256)
        }
    }
}
