//! Zero-heap-allocation numeric PDP fast path (`KernelGovernancePdp::authorize_numeric`)
//! semantically isomorphic to [`super::KernelGovernancePdp::authorize`] for binary TCB gates.

use maint_primitives::AccessTier;

use super::evaluate::KernelGovernancePdp;
use super::ledger::{NumericLedgerPort, NumericReceiptRecord};
use super::types::{
    ApprovalFlags, BlastRadiusBudget, CapBinding, CapRevocationCheckPort,
    DEFAULT_KERNEL_PERMIT_TTL_SEC, GovernanceErrorCode, KernelPolicyPort, MonotonicClockPort,
    PolicyEffect, PrincipalKind, check_dry_run_plan_gate, check_mutation_approval_gate,
    check_precondition_etag_hash_matches,
};

/// Stack-only zero-allocation request mirror of [`super::KernelRequest`] for binary TCB gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumericKernelRequest<'a> {
    pub seq: u64,
    pub domain_id: u32,
    pub op_code: u16,
    pub required_tier: AccessTier,
    pub session_max_tier: AccessTier,
    pub req_flags: ApprovalFlags,
    pub session_flags: ApprovalFlags,
    pub target_uri: Option<&'a str>,
    pub target_uri_hash: u64,
    pub target_count: usize,
    pub destructive: bool,
    pub requires_safelist: bool,
}

/// Stack-only zero-allocation OCap metadata mirror of [`super::OcapRequestMeta`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumericOcapMeta {
    pub principal_id_hash: u64,
    pub principal_kind: PrincipalKind,
    pub budget: BlastRadiusBudget,
    pub args_sha256: [u8; 32],
    pub precondition_etag_hash: u64,
    pub actual_etag_hash: u64,
    pub estimated_bytes: u64,
    pub estimated_deletes: usize,
    pub requested_subprocesses: u32,
    pub deny_agent_subprocesses: bool,
    pub allow_empty_targets: bool,
    pub cap_binding: Option<CapBinding>,
    pub permit_ttl_secs: Option<i64>,
    pub policy_epoch: u64,
    pub manifest_id: u64,
}

/// Zero-allocation linear (non-`Clone`) capability permit minted by [`KernelGovernancePdp::authorize_numeric`].
#[derive(Debug)]
#[must_use = "NumericKernelPermit MUST be consumed via consume_checked() before execution"]
pub struct NumericKernelPermit {
    seq: u64,
    domain_id: u32,
    op_code: u16,
    tier: AccessTier,
    issued_epoch_secs: i64,
    expires_at_epoch_secs: i64,
    args_sha256: [u8; 32],
    target_uri_hash: u64,
    cap_binding: Option<CapBinding>,
    receipt_hash_head: [u8; 16],
    allow_empty_targets: bool,
    policy_epoch: u64,
    manifest_id: u64,
    dry_run: bool,
    _sealed: (),
}

impl NumericKernelPermit {
    #[inline]
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.seq
    }

    #[inline]
    #[must_use]
    pub const fn domain_id(&self) -> u32 {
        self.domain_id
    }

    #[inline]
    #[must_use]
    pub const fn op_code(&self) -> u16 {
        self.op_code
    }

    #[inline]
    #[must_use]
    pub const fn tier(&self) -> AccessTier {
        self.tier
    }

    #[inline]
    #[must_use]
    pub const fn expires_at_epoch_secs(&self) -> i64 {
        self.expires_at_epoch_secs
    }

    #[inline]
    #[must_use]
    pub const fn receipt_hash_head(&self) -> [u8; 16] {
        self.receipt_hash_head
    }

    #[inline]
    #[must_use]
    pub const fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    #[inline]
    #[must_use]
    pub const fn manifest_id(&self) -> u64 {
        self.manifest_id
    }

    #[inline]
    #[must_use]
    pub const fn is_dry_run(&self) -> bool {
        self.dry_run
    }

    #[inline]
    #[must_use]
    pub const fn is_expired_at(&self, now_epoch_secs: i64) -> bool {
        now_epoch_secs < self.issued_epoch_secs || now_epoch_secs > self.expires_at_epoch_secs
    }

    /// Consume this linear permit by value with zero heap allocations, checking op_code,
    /// TOCTOU `args_sha256`, domain/policy-epoch/manifest binding, target URI hash,
    /// Kernel capability liveness, dry-run non-executability, and expiry.
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn consume_checked(
        self,
        expected_op_code: u16,
        expected_args_sha256: &[u8; 32],
        expected_uri_hash: u64,
        expected_domain_id: u32,
        expected_policy_epoch: u64,
        expected_manifest_id: u64,
        clock: &dyn MonotonicClockPort,
        cap_check: Option<&dyn CapRevocationCheckPort>,
    ) -> Result<[u8; 16], GovernanceErrorCode> {
        if self.dry_run {
            return Err(GovernanceErrorCode::DryRunNotExecutable);
        }
        if self.op_code != expected_op_code {
            return Err(GovernanceErrorCode::PermitActionMismatch);
        }
        if !maint_primitives::ct_eq_bytes(&self.args_sha256, expected_args_sha256) {
            return Err(GovernanceErrorCode::PermitArgsToctouMismatch);
        }
        if self.domain_id != expected_domain_id {
            return Err(GovernanceErrorCode::PermitDomainMismatch);
        }
        if self.policy_epoch != expected_policy_epoch {
            return Err(GovernanceErrorCode::StalePolicyEpoch);
        }
        if self.manifest_id != expected_manifest_id {
            return Err(GovernanceErrorCode::PermitManifestMismatch);
        }
        if let Some(binding) = self.cap_binding {
            let Some(checker) = cap_check else {
                return Err(GovernanceErrorCode::PermitCapCheckRequired);
            };
            if !checker.verify_cap_live(binding.cap_id, binding.generation, binding.rights_mask) {
                return Err(GovernanceErrorCode::PermitCapRevoked);
            }
        }
        if expected_uri_hash == 0 {
            if self.target_uri_hash != 0 || !self.allow_empty_targets {
                return Err(GovernanceErrorCode::PermitUriRequired);
            }
        } else if self.target_uri_hash == 0 {
            if !self.allow_empty_targets {
                return Err(GovernanceErrorCode::EmptyTargetScope);
            }
        } else if self.target_uri_hash != expected_uri_hash {
            return Err(GovernanceErrorCode::PermitTargetOutOfScope);
        }
        if self.is_expired_at(clock.now_epoch_secs()) {
            return Err(GovernanceErrorCode::PermitExpired);
        }
        Ok(self.receipt_hash_head)
    }
}

impl KernelGovernancePdp {
    /// Zero-heap-allocation numeric fast path enforcing the exact Kleene lattice, tier, approval,
    /// CAS ETag hash, agent subprocess denial, blast-radius ceiling, safelist, target URI check,
    /// and fail-closed numeric audit ledger as [`Self::authorize`].
    pub fn authorize_numeric<P, L, C>(
        policy: &P,
        ledger: &mut L,
        clock: &C,
        req: &NumericKernelRequest<'_>,
        meta: &NumericOcapMeta,
    ) -> Result<NumericKernelPermit, GovernanceErrorCode>
    where
        P: KernelPolicyPort + ?Sized,
        L: NumericLedgerPort + ?Sized,
        C: MonotonicClockPort + ?Sized,
    {
        let now = clock.now_epoch_secs();
        let mut effect = PolicyEffect::Allow;
        let mut first_code: Option<GovernanceErrorCode> = None;
        let mut deny = |code: GovernanceErrorCode| {
            effect = effect.combine_forbid_overrides(PolicyEffect::Deny);
            if first_code.is_none() {
                first_code = Some(code);
            }
        };

        if req.required_tier > req.session_max_tier {
            deny(GovernanceErrorCode::TierDenied);
        }
        let dry_run = check_dry_run_plan_gate(req.required_tier, req.req_flags, req.session_flags);
        if !dry_run
            && !check_mutation_approval_gate(req.required_tier, req.req_flags, req.session_flags)
        {
            deny(GovernanceErrorCode::ApprovalRequired);
        }
        if !check_precondition_etag_hash_matches(meta.precondition_etag_hash, meta.actual_etag_hash)
        {
            deny(GovernanceErrorCode::PreconditionMismatch);
        }
        if meta.requested_subprocesses > 0
            && ((meta.deny_agent_subprocesses && meta.principal_kind == PrincipalKind::AiAgentMcp)
                || meta.requested_subprocesses > meta.budget.max_subprocesses)
        {
            deny(GovernanceErrorCode::AgentSubprocessDenied);
        }
        if !meta.budget.allows_detailed(
            req.target_count,
            meta.estimated_bytes,
            meta.estimated_deletes,
            meta.requested_subprocesses,
        ) {
            deny(GovernanceErrorCode::BudgetExceeded);
        }
        if req.destructive && req.target_count == 0 && !meta.allow_empty_targets {
            deny(GovernanceErrorCode::EmptyTargetScope);
        }
        if req.requires_safelist
            && let Err(d) = policy.require_mutation_safelist()
        {
            let code = super::errors::KernelGovernanceError::PolicyDenied(d).error_code();
            deny(code);
        }
        if let Some(uri) = req.target_uri
            && !uri.is_empty()
            && let Err(d) = policy.check_target_allowed(uri, req.destructive)
        {
            let code = super::errors::KernelGovernanceError::PolicyDenied(d).error_code();
            deny(code);
        }

        if !effect.is_explicit_allow() {
            let code = first_code.unwrap_or(GovernanceErrorCode::InvalidPolicy);
            let _ = ledger.append_numeric_receipt(NumericReceiptRecord {
                seq: req.seq,
                epoch_secs: now,
                domain_id: req.domain_id,
                op_code: req.op_code,
                error_code: code,
                principal_id_hash: meta.principal_id_hash,
                target_uri_hash: req.target_uri_hash,
                policy_epoch: meta.policy_epoch,
            });
            return Err(code);
        }

        // Strict fail-closed auditability: ALLOW receipt MUST succeed before minting permit.
        let receipt_hash_head = ledger.append_numeric_receipt(NumericReceiptRecord {
            seq: req.seq,
            epoch_secs: now,
            domain_id: req.domain_id,
            op_code: req.op_code,
            error_code: GovernanceErrorCode::Ok,
            principal_id_hash: meta.principal_id_hash,
            target_uri_hash: req.target_uri_hash,
            policy_epoch: meta.policy_epoch,
        })?;

        let ttl = meta
            .permit_ttl_secs
            .unwrap_or(DEFAULT_KERNEL_PERMIT_TTL_SEC)
            .max(1);
        Ok(NumericKernelPermit {
            seq: req.seq,
            domain_id: req.domain_id,
            op_code: req.op_code,
            tier: req.required_tier,
            issued_epoch_secs: now,
            expires_at_epoch_secs: now.saturating_add(ttl),
            args_sha256: meta.args_sha256,
            target_uri_hash: req.target_uri_hash,
            cap_binding: meta.cap_binding,
            receipt_hash_head,
            allow_empty_targets: meta.allow_empty_targets,
            policy_epoch: meta.policy_epoch,
            manifest_id: meta.manifest_id,
            dry_run,
            _sealed: (),
        })
    }
}
