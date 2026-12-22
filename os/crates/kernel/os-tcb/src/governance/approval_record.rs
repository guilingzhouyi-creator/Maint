//! Approval state constants, redacted `ApprovalRecord`, and unforgeable endpoint proof.

use core::fmt;
use os_abi::bus_payload::ElicitationRespondPayload;
use os_abi::constants::{
    ABI_REDACTED_DEBUG_LABEL, SVC_APPROVAL_APPROVED, SVC_APPROVAL_CANCELLED, SVC_APPROVAL_CONSUMED,
    SVC_APPROVAL_DENIED, SVC_APPROVAL_EXPIRED, SVC_APPROVAL_NONCE_BYTES, SVC_APPROVAL_PENDING,
    SVC_DEFAULT_APPROVAL_RETENTION_TICKS,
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
