//! Ring 1 Trusted Human Attention & T2 Approval Card Overlay (`os-svc-compositor`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Migrated strictly OUT of untrusted Ring 2 `os-console` into Ring 1 `os-svc-compositor`:
//! - Enforces anti-focus-stealing monotonic `focus_generation` and arming delay ticks.
//! - Forbids raw `Enter` from approving destructive T2 actions; requires explicit `[A]`/`[D]`/`Esc`.
//! - Rejects weak/hardcoded zero nonces via `os_abi::crypto::is_entropy_healthy`.

use core::fmt;

use os_abi::bus_payload::ElicitationRespondPayloadV2;
use os_abi::constants::{
    KEY_ENTER, KEY_ESC, SVC_APPROVAL_ARM_DELAY_TICKS, SVC_APPROVAL_DECISION_APPROVE,
    SVC_APPROVAL_DECISION_DENY,
};
use os_abi::crypto::is_entropy_healthy;
use os_abi::error::KernelErrorCode;
use os_abi::input_abi::{KeyActionV2, KeyEventV2};
use os_abi::native_bus::{ApprovalAuthority, approval_action_sha256};

/// Redacted structured prompt delivered exclusively to Ring 1 trusted supervisor attention UI.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ApprovalPromptView {
    pub approval_id: u64,
    pub policy_epoch: u64,
    pub session_badge: u64,
    pub domain_id: u16,
    pub operation_id: u32,
    pub bound_uri_sha256: [u8; 32],
    pub bound_args_sha256: [u8; 32],
    pub bound_profile_sha256: [u8; 32],
    nonce: [u8; 16],
}

impl fmt::Debug for ApprovalPromptView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalPromptView")
            .field("approval_id", &self.approval_id)
            .field("policy_epoch", &self.policy_epoch)
            .field("session_badge", &self.session_badge)
            .field("domain_id", &self.domain_id)
            .field("operation_id", &self.operation_id)
            .field("nonce", &"<redacted>")
            .finish()
    }
}

/// Input specification for constructing a redacted Ring 1 [`ApprovalPromptView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalPromptSpec {
    pub approval_id: u64,
    pub policy_epoch: u64,
    pub session_badge: u64,
    pub domain_id: u16,
    pub operation_id: u32,
    pub bound_uri_sha256: [u8; 32],
    pub bound_args_sha256: [u8; 32],
    pub bound_profile_sha256: [u8; 32],
    pub nonce: [u8; 16],
}

impl ApprovalPromptView {
    pub(crate) const ZERO: Self = Self {
        approval_id: 0,
        policy_epoch: 0,
        session_badge: 0,
        domain_id: 0,
        operation_id: 0,
        bound_uri_sha256: [0; 32],
        bound_args_sha256: [0; 32],
        bound_profile_sha256: [0; 32],
        nonce: [0; 16],
    };

    /// Construct a redacted prompt; fails closed if hardware entropy nonce is unhealthy.
    pub fn try_from_spec(spec: ApprovalPromptSpec) -> Result<Self, KernelErrorCode> {
        if spec.approval_id == 0 || spec.session_badge == 0 || spec.domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if !is_entropy_healthy(&spec.nonce) {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        Ok(Self {
            approval_id: spec.approval_id,
            policy_epoch: spec.policy_epoch,
            session_badge: spec.session_badge,
            domain_id: spec.domain_id,
            operation_id: spec.operation_id,
            bound_uri_sha256: spec.bound_uri_sha256,
            bound_args_sha256: spec.bound_args_sha256,
            bound_profile_sha256: spec.bound_profile_sha256,
            nonce: spec.nonce,
        })
    }

    #[must_use]
    pub const fn from_spec(spec: ApprovalPromptSpec) -> Self {
        Self {
            approval_id: spec.approval_id,
            policy_epoch: spec.policy_epoch,
            session_badge: spec.session_badge,
            domain_id: spec.domain_id,
            operation_id: spec.operation_id,
            bound_uri_sha256: spec.bound_uri_sha256,
            bound_args_sha256: spec.bound_args_sha256,
            bound_profile_sha256: spec.bound_profile_sha256,
            nonce: spec.nonce,
        }
    }

    /// Build a CRC32C-sealed 184-byte `ElicitationRespondPayloadV2` for Ring 0/1 governance.
    pub fn build_response(
        &self,
        authority: ApprovalAuthority,
        approve: bool,
    ) -> Result<ElicitationRespondPayloadV2, KernelErrorCode> {
        if authority == ApprovalAuthority::None {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.approval_id == 0 || self.session_badge == 0 || self.domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if !is_entropy_healthy(&self.nonce) {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        let raw = ElicitationRespondPayloadV2 {
            approval_id: self.approval_id,
            policy_epoch: self.policy_epoch,
            session_badge: self.session_badge,
            decision: if approve {
                SVC_APPROVAL_DECISION_APPROVE
            } else {
                SVC_APPROVAL_DECISION_DENY
            },
            reserved0: [0; 7],
            bound_action_sha256: approval_action_sha256(self.domain_id, self.operation_id),
            bound_uri_sha256: self.bound_uri_sha256,
            bound_args_sha256: self.bound_args_sha256,
            bound_profile_sha256: self.bound_profile_sha256,
            nonce: self.nonce,
            crc32c: 0,
            reserved1: 0,
        };
        raw.seal()
    }
}

/// Bounded Ring 1 queue staging pending approval prompts for the human supervisor endpoint.
#[derive(Debug, Clone)]
pub struct ApprovalProxyQueue<const N: usize> {
    slots: [Option<ApprovalPromptView>; N],
}

impl<const N: usize> Default for ApprovalProxyQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ApprovalProxyQueue<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; N],
        }
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn enqueue(&mut self, prompt: ApprovalPromptView) -> Result<(), KernelErrorCode> {
        if prompt.approval_id == 0 || prompt.session_badge == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self
            .slots
            .iter()
            .any(|s| s.is_some_and(|p| p.approval_id == prompt.approval_id))
        {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) else {
            return Err(KernelErrorCode::ApprovalQueueFull);
        };
        *slot = Some(prompt);
        Ok(())
    }

    /// Consume a staged prompt and produce a sealed 184-byte response for the supervisor.
    pub fn decide(
        &mut self,
        authority: ApprovalAuthority,
        approval_id: u64,
        approve: bool,
    ) -> Result<ElicitationRespondPayloadV2, KernelErrorCode> {
        if authority == ApprovalAuthority::None {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.is_some_and(|p| p.approval_id == approval_id))
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let Some(prompt) = slot.as_ref() else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let response = prompt.build_response(authority, approve)?;
        *slot = None;
        Ok(response)
    }
}

/// Result of routing a hardware keyboard event into Ring 1 [`ApprovalCardOverlay`].
// ALLOW_REASON: `#![no_std]` zero-alloc Ring 1 return enum cannot `Box` the 184B `ElicitationRespondPayloadV2` payload.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKeyOutcome {
    Inactive,
    RejectedStaleFocus,
    IgnoredArmingDelay,
    IgnoredEnterForbidden,
    IgnoredNonDecisionKey,
    Decided(ElicitationRespondPayloadV2),
    AuthorityDenied(KernelErrorCode),
}

/// Ring 1 isolated modal state for a single active Layer 2 trusted human T2 approval card.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalCardOverlay {
    has_active: bool,
    active_prompt: ApprovalPromptView,
    armed_focus_gen: u64,
    armed_after_tick: u64,
    stale_focus_rejections: u64,
    enter_rejections: u64,
}

impl Default for ApprovalCardOverlay {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalCardOverlay {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            has_active: false,
            active_prompt: ApprovalPromptView::ZERO,
            armed_focus_gen: 0,
            armed_after_tick: 0,
            stale_focus_rejections: 0,
            enter_rejections: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.has_active
    }

    #[must_use]
    pub const fn active_prompt(&self) -> Option<&ApprovalPromptView> {
        if self.has_active {
            Some(&self.active_prompt)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn armed_focus_gen(&self) -> u64 {
        self.armed_focus_gen
    }

    #[must_use]
    pub const fn stale_focus_rejections(&self) -> u64 {
        self.stale_focus_rejections
    }

    #[must_use]
    pub const fn enter_rejections(&self) -> u64 {
        self.enter_rejections
    }

    /// Open (or replace) the Layer 2 trusted approval overlay bound to a strictly higher `focus_gen`.
    pub fn open(
        &mut self,
        prompt: ApprovalPromptView,
        new_focus_gen: u64,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if new_focus_gen <= self.armed_focus_gen {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.active_prompt = prompt;
        self.has_active = true;
        self.armed_focus_gen = new_focus_gen;
        self.armed_after_tick = now_tick.saturating_add(SVC_APPROVAL_ARM_DELAY_TICKS);
        Ok(())
    }

    pub fn dismiss(&mut self) {
        self.has_active = false;
    }

    /// Process one focus-tagged keyboard event exclusively inside Ring 1 (`SYSD.ELF`).
    pub fn handle_key_event(
        &mut self,
        ev: KeyEventV2,
        now_tick: u64,
        authority: ApprovalAuthority,
    ) -> ApprovalKeyOutcome {
        if !self.has_active {
            return ApprovalKeyOutcome::Inactive;
        }
        if ev.action != KeyActionV2::Press as u8 {
            return ApprovalKeyOutcome::IgnoredNonDecisionKey;
        }
        if ev.focus_generation != self.armed_focus_gen {
            self.stale_focus_rejections = self.stale_focus_rejections.saturating_add(1);
            return ApprovalKeyOutcome::RejectedStaleFocus;
        }
        if now_tick < self.armed_after_tick {
            return ApprovalKeyOutcome::IgnoredArmingDelay;
        }
        if ev.keycode == KEY_ENTER || ev.utf8_scalar == u32::from(b'\n') {
            self.enter_rejections = self.enter_rejections.saturating_add(1);
            return ApprovalKeyOutcome::IgnoredEnterForbidden;
        }
        let decision = if ev.utf8_scalar == u32::from(b'a') || ev.utf8_scalar == u32::from(b'A') {
            Some(true)
        } else if ev.keycode == KEY_ESC
            || ev.utf8_scalar == u32::from(b'd')
            || ev.utf8_scalar == u32::from(b'D')
        {
            Some(false)
        } else {
            None
        };
        let Some(approve) = decision else {
            return ApprovalKeyOutcome::IgnoredNonDecisionKey;
        };
        match self.active_prompt.build_response(authority, approve) {
            Ok(resp) => {
                self.has_active = false;
                ApprovalKeyOutcome::Decided(resp)
            }
            Err(err) => ApprovalKeyOutcome::AuthorityDenied(err),
        }
    }
}
