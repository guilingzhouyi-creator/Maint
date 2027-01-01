//! Ring 1 Governance isolated T2 approval channel & exact one-shot permit verification
//! (`Ring1ApprovalChannel<N>`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Enforces:
//! - Hardware entropy nonce health (`is_entropy_healthy`) and non-zero SHA-256 plan hashes.
//! - Constant-time verification (`ct_eq`) of `(action, uri, args, profile, nonce, policy_epoch)`.
//! - Single-use consumption (replay returns `ApprovalConsumed`).
//! - Exact `power.halt` binding (`DOMAIN_CONSOLE` + `OP_CONSOLE_POWER_HALT` + Ring 1 realm):
//!   approving any non-halt T2 action can NEVER trigger machine power-halt.

use os_abi::bus_payload::ElicitationRespondPayload;
use os_abi::codec::is_all_zero;
use os_abi::constants::SVC_APPROVAL_DECISION_APPROVE;
use os_abi::crypto::{ct_eq, is_entropy_healthy};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::approval_action_sha256;
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};

/// Staged T2 approval intent anchored to a kernel-verified caller & session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedApprovalIntent {
    pub active: bool,
    pub consumed: bool,
    pub approval_id: u64,
    pub policy_epoch: u64,
    pub session_id: u32,
    pub caller_pid: u16,
    pub domain_id: u16,
    pub operation_id: u32,
    pub expires_tick: u64,
    pub bound_uri_sha256: [u8; 32],
    pub bound_args_sha256: [u8; 32],
    pub bound_profile_sha256: [u8; 32],
    pub nonce: [u8; 16],
}

impl StagedApprovalIntent {
    const fn empty() -> Self {
        Self {
            active: false,
            consumed: false,
            approval_id: 0,
            policy_epoch: 0,
            session_id: 0,
            caller_pid: 0,
            domain_id: 0,
            operation_id: 0,
            expires_tick: 0,
            bound_uri_sha256: [0; 32],
            bound_args_sha256: [0; 32],
            bound_profile_sha256: [0; 32],
            nonce: [0; 16],
        }
    }
}

/// Request specification for staging a Ring 1 T2 approval challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageApprovalSpec {
    pub peer: AuthenticatedPeer,
    pub domain_id: u16,
    pub operation_id: u32,
    pub policy_epoch: u64,
    pub bound_uri_sha256: [u8; 32],
    pub bound_args_sha256: [u8; 32],
    pub bound_profile_sha256: [u8; 32],
    pub hw_nonce: [u8; 16],
    pub now_tick: u64,
    pub ttl_ticks: u64,
}

/// One-shot verified approval permit bound to a single `(domain_id, operation_id, session_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsumedApprovalPermit {
    pub approval_id: u64,
    pub session_id: u32,
    pub domain_id: u16,
    pub operation_id: u32,
    pub policy_epoch: u64,
}

/// Fixed-capacity Ring 1 governance approval verification channel (`0` heap).
#[derive(Debug, Clone)]
pub struct Ring1ApprovalChannel<const N: usize = 8> {
    next_approval_id: u64,
    slots: [StagedApprovalIntent; N],
}

impl<const N: usize> Default for Ring1ApprovalChannel<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Ring1ApprovalChannel<N> {
    pub const ZERO: Self = Self {
        next_approval_id: 0,
        slots: [const { StagedApprovalIntent::empty() }; N],
    };

    pub fn init_zeroed(&mut self) {
        self.next_approval_id = 1;
    }

    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_approval_id: 1,
            slots: [const { StagedApprovalIntent::empty() }; N],
        }
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.active && !s.consumed)
            .count()
    }

    /// Returns `true` when an unconsumed approval challenge is pending for `(session, domain, op)`.
    #[must_use]
    pub fn has_pending_for(&self, session_id: u32, domain_id: u16, operation_id: u32) -> bool {
        self.slots.iter().any(|s| {
            s.active
                && !s.consumed
                && s.session_id == session_id
                && (domain_id == 0 || s.domain_id == domain_id)
                && (operation_id == 0 || s.operation_id == operation_id)
        })
    }

    /// Returns `true` iff `approval_id` was independently verified & consumed by Ring 1 for the exact
    /// `(session_id, domain_id, operation_id, current_policy_epoch, bound_args_sha256)` binding.
    #[must_use]
    pub fn has_consumed_permit(
        &self,
        approval_id: u64,
        session_id: u32,
        domain_id: u16,
        operation_id: u32,
        current_policy_epoch: u64,
        expected_args_sha256: &[u8; 32],
    ) -> bool {
        approval_id != 0
            && self.slots.iter().any(|s| {
                s.active
                    && s.consumed
                    && s.approval_id == approval_id
                    && s.session_id == session_id
                    && s.domain_id == domain_id
                    && s.operation_id == operation_id
                    && s.policy_epoch == current_policy_epoch
                    && ct_eq(&s.bound_args_sha256, expected_args_sha256)
            })
    }

    /// Stage a new T2 approval intent; rejects weak entropy or zeroed plan digests.
    pub fn stage_t2_plan(
        &mut self,
        spec: StageApprovalSpec,
    ) -> Result<StagedApprovalIntent, KernelErrorCode> {
        if spec.peer.session_id == 0
            || spec.peer.caller_pid == 0
            || spec.domain_id == 0
            || spec.operation_id == 0
            || spec.ttl_ticks == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if !is_entropy_healthy(&spec.hw_nonce) {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        if is_all_zero(&spec.bound_uri_sha256)
            || is_all_zero(&spec.bound_args_sha256)
            || is_all_zero(&spec.bound_profile_sha256)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(slot) = self.slots.iter_mut().find(|s| !s.active) else {
            return Err(KernelErrorCode::ApprovalQueueFull);
        };
        let aid = self.next_approval_id;
        self.next_approval_id = self
            .next_approval_id
            .checked_add(1)
            .ok_or(KernelErrorCode::CapRetired)?;
        let intent = StagedApprovalIntent {
            active: true,
            consumed: false,
            approval_id: aid,
            policy_epoch: spec.policy_epoch,
            session_id: spec.peer.session_id,
            caller_pid: spec.peer.caller_pid,
            domain_id: spec.domain_id,
            operation_id: spec.operation_id,
            expires_tick: spec.now_tick.saturating_add(spec.ttl_ticks),
            bound_uri_sha256: spec.bound_uri_sha256,
            bound_args_sha256: spec.bound_args_sha256,
            bound_profile_sha256: spec.bound_profile_sha256,
            nonce: spec.hw_nonce,
        };
        *slot = intent;
        Ok(intent)
    }

    /// Constant-time verification and one-shot consumption of a signed Ring 1 approval response.
    pub fn verify_and_consume(
        &mut self,
        resp: &ElicitationRespondPayload,
        expected_domain_id: u16,
        expected_operation_id: u32,
        current_policy_epoch: u64,
        now_tick: u64,
    ) -> Result<ConsumedApprovalPermit, KernelErrorCode> {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.approval_id == resp.approval_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if slot.consumed {
            return Err(KernelErrorCode::ApprovalConsumed);
        }
        if now_tick > slot.expires_tick {
            slot.consumed = true;
            return Err(KernelErrorCode::ApprovalExpired);
        }
        if slot.policy_epoch != current_policy_epoch || resp.policy_epoch != current_policy_epoch {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        if slot.domain_id != expected_domain_id || slot.operation_id != expected_operation_id {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        let expected_action = approval_action_sha256(expected_domain_id, expected_operation_id);
        let hashes_ok = ct_eq(&resp.bound_action_sha256, &expected_action)
            & ct_eq(&resp.bound_uri_sha256, &slot.bound_uri_sha256)
            & ct_eq(&resp.bound_args_sha256, &slot.bound_args_sha256)
            & ct_eq(&resp.bound_profile_sha256, &slot.bound_profile_sha256)
            & ct_eq(&resp.nonce, &slot.nonce);
        if !hashes_ok {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        slot.consumed = true;
        if resp.decision != SVC_APPROVAL_DECISION_APPROVE {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(ConsumedApprovalPermit {
            approval_id: slot.approval_id,
            session_id: slot.session_id,
            domain_id: slot.domain_id,
            operation_id: slot.operation_id,
            policy_epoch: slot.policy_epoch,
        })
    }

    /// Generic constant-time binding verification for a consumed T2 permit against an expected
    /// `(domain_id, operation_id)` and Ring 1 privileged caller realm (zero op-specific hardcoding).
    pub const fn verify_permit_binding(
        permit: &ConsumedApprovalPermit,
        caller_realm: ProcessRealm,
        expected_domain_id: u16,
        expected_operation_id: u32,
    ) -> Result<(), KernelErrorCode> {
        if !matches!(
            caller_realm,
            ProcessRealm::GovernanceControl | ProcessRealm::SystemDaemon
        ) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if permit.domain_id != expected_domain_id || permit.operation_id != expected_operation_id {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        Ok(())
    }

    /// Revoke all pending staged approvals bound to a terminating Ring 2 terminal session.
    pub fn expire_for_session(&mut self, session_id: u32) -> usize {
        let mut count = 0usize;
        for slot in &mut self.slots {
            if slot.active && slot.session_id == session_id {
                *slot = StagedApprovalIntent::empty();
                count += 1;
            }
        }
        count
    }
}
