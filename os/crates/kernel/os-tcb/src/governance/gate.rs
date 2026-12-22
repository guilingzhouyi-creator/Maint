//! Authorization gate: policy ceiling + namespace + approval + budget + linear permit mint.

use core::sync::atomic::{AtomicU64, Ordering};

use os_abi::constants::{SVC_MIN_PERMIT_TTL_SECS, SVC_TIER_T0_READ_ONLY, SVC_TIER_T2_ELEVATED};
use os_abi::crypto::ct_eq;
use os_abi::error::KernelErrorCode;
use os_abi::uri::CanonicalUri;

use super::approval::ApprovalQueue;
use super::static_policy::PolicyState;
use crate::objects::budget::BudgetContext;

static UNCONSUMED_PERMIT_DROPS: AtomicU64 = AtomicU64::new(0);

/// Cumulative count of linear permits dropped without consumption (zero panic, always on).
#[must_use]
pub fn unconsumed_permit_drops() -> u64 {
    UNCONSUMED_PERMIT_DROPS.load(Ordering::Relaxed)
}

/// Authoritative charge vector computed by the kernel (never taken from Ring 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChargeVector {
    pub targets: u64,
    pub bytes: u64,
    pub deletes: u64,
    pub subprocesses: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermitPurpose {
    Execute,
    PlanOnly,
}

/// Gate input bound to a canonical URI and manifest metadata.
#[derive(Debug, Clone)]
pub struct GateRequest<'a> {
    pub session_badge: u64,
    pub domain_id: u16,
    pub manifest_id: u32,
    pub principal_kind: u8,
    pub required_tier: u8,
    pub destructive: bool,
    pub requires_elicitation: bool,
    pub target_uri: &'a CanonicalUri,
    pub args_sha256: [u8; 32],
    pub charge: ChargeVector,
    pub cap_live: bool,
    pub dry_run: bool,
    pub approval_id: Option<u64>,
}

/// Linear (non-Clone) kernel permit bound to policy epoch, domain, manifest, args, and URI hash
/// (stores 32B `target_uri_sha256` instead of 258B `CanonicalUri` -> -224 B Ring 0 stack).
#[derive(Debug)]
#[must_use = "KernelPermit must be consumed via consume_for_execution_checked() before side effects"]
pub struct KernelPermit {
    pub permit_id: u64,
    pub session_badge: u64,
    pub domain_id: u16,
    pub manifest_id: u32,
    pub principal_kind: u8,
    pub args_sha256: [u8; 32],
    pub target_uri_sha256: [u8; 32],
    pub policy_epoch: u64,
    pub issued_tick: u64,
    pub expires_tick: u64,
    pub purpose: PermitPurpose,
    pub approved: bool,
    consumed: bool,
}

/// Receipt returned exactly once when a permit is consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PermitReceipt {
    pub permit_id: u64,
    pub manifest_id: u32,
    pub domain_id: u16,
    pub policy_epoch: u64,
    pub consumed_tick: u64,
}

impl Drop for KernelPermit {
    fn drop(&mut self) {
        if !self.consumed {
            UNCONSUMED_PERMIT_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl KernelPermit {
    #[must_use]
    pub const fn is_dry_run(&self) -> bool {
        matches!(self.purpose, PermitPurpose::PlanOnly)
    }

    #[must_use]
    pub const fn is_expired_at(&self, now_tick: u64) -> bool {
        now_tick < self.issued_tick || now_tick > self.expires_tick
    }

    /// Consume the linear permit for execution after re-verifying every binding.
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn consume_for_execution_checked(
        self,
        expected_domain_id: u16,
        expected_manifest_id: u32,
        expected_args_sha256: &[u8; 32],
        expected_uri: &CanonicalUri,
        expected_policy_epoch: u64,
        now_tick: u64,
        cap_live: bool,
    ) -> Result<PermitReceipt, KernelErrorCode> {
        let uri_hash = expected_uri.sha256();
        self.consume_for_execution_checked_hash(
            expected_domain_id,
            expected_manifest_id,
            expected_args_sha256,
            &uri_hash,
            expected_policy_epoch,
            now_tick,
            cap_live,
        )
    }

    /// Zero-rehash variant using precomputed domain-separated URI SHA-256.
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn consume_for_execution_checked_hash(
        mut self,
        expected_domain_id: u16,
        expected_manifest_id: u32,
        expected_args_sha256: &[u8; 32],
        expected_uri_sha256: &[u8; 32],
        expected_policy_epoch: u64,
        now_tick: u64,
        cap_live: bool,
    ) -> Result<PermitReceipt, KernelErrorCode> {
        if self.consumed {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if matches!(self.purpose, PermitPurpose::PlanOnly) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.domain_id != expected_domain_id {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        if self.manifest_id != expected_manifest_id {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        if !ct_eq(&self.args_sha256, expected_args_sha256) {
            return Err(KernelErrorCode::InvalidField);
        }
        if !ct_eq(&self.target_uri_sha256, expected_uri_sha256) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.policy_epoch != expected_policy_epoch {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        if !cap_live {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.is_expired_at(now_tick) {
            return Err(KernelErrorCode::ApprovalExpired);
        }
        self.consumed = true;
        Ok(PermitReceipt {
            permit_id: self.permit_id,
            manifest_id: self.manifest_id,
            domain_id: self.domain_id,
            policy_epoch: self.policy_epoch,
            consumed_tick: now_tick,
        })
    }
}

/// Evaluate policy + ceiling + approval + budget and mint a bound linear permit.
pub fn evaluate_and_mint<const A: usize>(
    policy: &PolicyState,
    approvals: &mut ApprovalQueue<A>,
    budget: &mut BudgetContext,
    now_tick: u64,
    next_permit_id: &mut u64,
    req: &GateRequest<'_>,
) -> Result<KernelPermit, KernelErrorCode> {
    let uri_sha256 = req.target_uri.sha256();
    evaluate_and_mint_with_uri_hash(
        policy,
        approvals,
        budget,
        now_tick,
        next_permit_id,
        req,
        uri_sha256,
    )
}

/// Zero-rehash gate evaluator accepting caller-precomputed `uri_sha256`.
pub fn evaluate_and_mint_with_uri_hash<const A: usize>(
    policy: &PolicyState,
    approvals: &mut ApprovalQueue<A>,
    budget: &mut BudgetContext,
    now_tick: u64,
    next_permit_id: &mut u64,
    req: &GateRequest<'_>,
    uri_sha256: [u8; 32],
) -> Result<KernelPermit, KernelErrorCode> {
    if req.session_badge == 0 || req.manifest_id == 0 || req.domain_id == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let ceiling = policy.ceiling_for(req.principal_kind)?;
    if req.required_tier > ceiling.max_tier {
        return Err(KernelErrorCode::TierDenied);
    }
    if req.charge.subprocesses > 0 {
        return Err(KernelErrorCode::PermissionDenied);
    }
    if req.charge.targets > ceiling.max_targets
        || req.charge.bytes > ceiling.max_bytes
        || req.charge.deletes > ceiling.max_deletes
    {
        return Err(KernelErrorCode::BudgetExhausted);
    }
    // Namespace: protected targets cannot be mutated; mutations must be in allowed prefixes.
    let mutating = req.required_tier != SVC_TIER_T0_READ_ONLY || req.destructive;
    if mutating && (policy.is_protected(req.target_uri) || !policy.mutation_allowed(req.target_uri))
    {
        return Err(KernelErrorCode::NamespaceDenied);
    }
    if let Some(binding) = policy.binding_for(req.target_uri)
        && mutating
        && binding.read_only != 0
    {
        return Err(KernelErrorCode::NamespaceDenied);
    }
    let needs_approval = req.requires_elicitation
        || (req.required_tier >= SVC_TIER_T2_ELEVATED && ceiling.require_elicitation_for_t2 != 0);
    if req.dry_run {
        // Read-only plan permit: never charges budget, never consumes approval, non-executable.
        let permit_id = *next_permit_id;
        *next_permit_id = next_permit_id
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        return Ok(KernelPermit {
            permit_id,
            session_badge: req.session_badge,
            domain_id: req.domain_id,
            manifest_id: req.manifest_id,
            principal_kind: req.principal_kind,
            args_sha256: req.args_sha256,
            target_uri_sha256: uri_sha256,
            policy_epoch: policy.epoch(),
            issued_tick: now_tick,
            expires_tick: now_tick,
            purpose: PermitPurpose::PlanOnly,
            approved: false,
            consumed: false,
        });
    }
    if !req.cap_live && req.required_tier != SVC_TIER_T0_READ_ONLY {
        return Err(KernelErrorCode::PermissionDenied);
    }
    let mut approved = false;
    if needs_approval {
        let Some(approval_id) = req.approval_id else {
            return Err(KernelErrorCode::ApprovalRequired);
        };
        approvals.verify_binding(
            approval_id,
            req.session_badge,
            req.domain_id,
            req.manifest_id,
            &req.args_sha256,
            &uri_sha256,
            policy.epoch(),
            budget.id,
            budget.generation,
            now_tick,
        )?;
        approved = true;
    }
    // Pre-validate all arithmetic & budget bounds before mutating approval or budget state.
    let permit_id = *next_permit_id;
    let next_pid = permit_id
        .checked_add(1)
        .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
    let ttl = u64::from(policy.desc().default_permit_ttl_secs).max(SVC_MIN_PERMIT_TTL_SECS);
    let expires_tick = now_tick
        .checked_add(ttl)
        .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
    budget.can_charge(
        req.charge.targets,
        req.charge.bytes,
        req.charge.deletes,
        req.charge.subprocesses,
    )?;

    if approved && let Some(approval_id) = req.approval_id {
        approvals.consume_verified(approval_id, now_tick)?;
    }
    budget.charge(
        req.charge.targets,
        req.charge.bytes,
        req.charge.deletes,
        req.charge.subprocesses,
    )?;
    *next_permit_id = next_pid;
    Ok(KernelPermit {
        permit_id,
        session_badge: req.session_badge,
        domain_id: req.domain_id,
        manifest_id: req.manifest_id,
        principal_kind: req.principal_kind,
        args_sha256: req.args_sha256,
        target_uri_sha256: uri_sha256,
        policy_epoch: policy.epoch(),
        issued_tick: now_tick,
        expires_tick,
        purpose: PermitPurpose::Execute,
        approved,
        consumed: false,
    })
}
