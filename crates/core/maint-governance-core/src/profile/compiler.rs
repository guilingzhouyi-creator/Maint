//! Governance profile compiler and domain-separated SHA-256 fingerprint computation (`DOM_TAG_GOV_PROFILE_V5`).

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use maint_primitives::{KleenePrefixPolicy, PathStyle, format_hex_lower_32, limits, strings};
use sha2::{Digest, Sha256};

use super::{
    CompiledGovernancePolicy, GovernanceCompileViolation, SecurityGovernanceProfile,
    principal_kind_tag,
};
use crate::pdp::{GovernanceErrorCode, MAX_DELEGATION_DEPTH, PrincipalKind};

/// Pure `#![no_std]` compiler validating invariants, detecting Kleene shadowing conflicts,
/// and freezing a [`SecurityGovernanceProfile`] into a deterministic [`CompiledGovernancePolicy`].
pub struct GovernancePolicyCompiler;

impl GovernancePolicyCompiler {
    /// Compile `profile` into an immutable [`CompiledGovernancePolicy`] at `next_epoch`.
    /// Fails closed on any invariant error while surfacing shadowing warnings cleanly.
    pub fn compile(
        profile: &SecurityGovernanceProfile,
        next_epoch: u64,
    ) -> Result<CompiledGovernancePolicy, Vec<GovernanceCompileViolation>> {
        let mut errors: Vec<GovernanceCompileViolation> = Vec::new();
        let mut warnings: Vec<GovernanceCompileViolation> = Vec::new();

        validate_scalar_fields(profile, &mut errors);
        validate_principal_ceilings(profile, &mut errors);
        validate_protected_prefixes(profile, &mut errors, &mut warnings);

        let prefix_policy = KleenePrefixPolicy::compile(
            &profile.protected_uri_prefixes,
            &profile.allowed_mutation_uri_prefixes,
            PathStyle::POSIX,
        );

        validate_allowed_prefixes(profile, &prefix_policy, &mut errors, &mut warnings);

        if !errors.is_empty() {
            return Err(errors);
        }

        let policy_sha256 = compute_profile_fingerprint(profile);
        Ok(CompiledGovernancePolicy {
            policy_epoch: next_epoch,
            policy_sha256,
            profile: profile.clone(),
            prefix_policy,
            warnings,
        })
    }
}

fn validate_scalar_fields(
    profile: &SecurityGovernanceProfile,
    errors: &mut Vec<GovernanceCompileViolation>,
) {
    if profile.schema_version != limits::GOV_PROFILE_SCHEMA_VERSION {
        errors.push(GovernanceCompileViolation {
            error_code: GovernanceErrorCode::InvalidPolicy,
            severity: strings::RULE_SEVERITY_ERROR.to_owned(),
            pointer: "/schemaVersion".to_owned(),
            message: format!(
                "unsupported governance profile schemaVersion `{}` (expected {})",
                profile.schema_version,
                limits::GOV_PROFILE_SCHEMA_VERSION
            ),
            remediation: format!(
                "Set `schemaVersion` to `{}`.",
                limits::GOV_PROFILE_SCHEMA_VERSION
            ),
        });
    }

    if profile.profile_id.trim().is_empty()
        || profile.profile_id.len() > limits::GOV_PROFILE_ID_MAX_LEN
    {
        errors.push(GovernanceCompileViolation {
            error_code: GovernanceErrorCode::InvalidPolicy,
            severity: strings::RULE_SEVERITY_ERROR.to_owned(),
            pointer: "/profileId".to_owned(),
            message: format!(
                "profileId must be 1..={} non-empty characters",
                limits::GOV_PROFILE_ID_MAX_LEN
            ),
            remediation: "Provide a concise identifier such as `strict_noninteractive`.".to_owned(),
        });
    }

    if !(1..=limits::MAX_KERNEL_PERMIT_TTL_SEC).contains(&profile.default_permit_ttl_secs) {
        errors.push(GovernanceCompileViolation {
            error_code: GovernanceErrorCode::InvalidPolicy,
            severity: strings::RULE_SEVERITY_ERROR.to_owned(),
            pointer: "/defaultPermitTtlSecs".to_owned(),
            message: format!(
                "defaultPermitTtlSecs `{}` outside allowed range 1..={}",
                profile.default_permit_ttl_secs,
                limits::MAX_KERNEL_PERMIT_TTL_SEC
            ),
            remediation: format!(
                "Set `defaultPermitTtlSecs` between 1 and {} seconds.",
                limits::MAX_KERNEL_PERMIT_TTL_SEC
            ),
        });
    }

    if profile.max_delegation_depth > MAX_DELEGATION_DEPTH {
        errors.push(GovernanceCompileViolation {
            error_code: GovernanceErrorCode::PermitDelegationDepthExceeded,
            severity: strings::RULE_SEVERITY_ERROR.to_owned(),
            pointer: "/maxDelegationDepth".to_owned(),
            message: format!(
                "maxDelegationDepth `{}` exceeds kernel hard ceiling `{MAX_DELEGATION_DEPTH}`",
                profile.max_delegation_depth
            ),
            remediation: format!("Set `maxDelegationDepth` to at most {MAX_DELEGATION_DEPTH}."),
        });
    }

    if !profile.fail_closed_ledger {
        errors.push(GovernanceCompileViolation {
            error_code: GovernanceErrorCode::LedgerFailClosed,
            severity: strings::RULE_SEVERITY_ERROR.to_owned(),
            pointer: "/failClosedLedger".to_owned(),
            message: "governance kernel forbids disabling failClosedLedger".to_owned(),
            remediation: "Set `failClosedLedger` to `true`.".to_owned(),
        });
    }

    if !profile.deny_agent_subprocesses {
        errors.push(GovernanceCompileViolation {
            error_code: GovernanceErrorCode::AgentSubprocessDenied,
            severity: strings::RULE_SEVERITY_ERROR.to_owned(),
            pointer: "/denyAgentSubprocesses".to_owned(),
            message: "governance kernel forbids disabling denyAgentSubprocesses".to_owned(),
            remediation: "Set `denyAgentSubprocesses` to `true`.".to_owned(),
        });
    }
}

fn validate_principal_ceilings(
    profile: &SecurityGovernanceProfile,
    errors: &mut Vec<GovernanceCompileViolation>,
) {
    if profile.principal_ceilings.is_empty() {
        errors.push(GovernanceCompileViolation {
            error_code: GovernanceErrorCode::TierDenied,
            severity: strings::RULE_SEVERITY_ERROR.to_owned(),
            pointer: "/principalCeilings".to_owned(),
            message: "principalCeilings must declare at least the AiAgentMcp ceiling".to_owned(),
            remediation: "Provide explicit per-principal ceilings; missing kinds fail closed."
                .to_owned(),
        });
        return;
    }

    if !profile
        .principal_ceilings
        .iter()
        .any(|rule| rule.kind == PrincipalKind::AiAgentMcp)
    {
        errors.push(GovernanceCompileViolation {
            error_code: GovernanceErrorCode::TierDenied,
            severity: strings::RULE_SEVERITY_ERROR.to_owned(),
            pointer: "/principalCeilings".to_owned(),
            message: "principalCeilings must include an explicit AiAgentMcp ceiling".to_owned(),
            remediation: "Add an `ai_agent_mcp` PrincipalCeilingRuleV1 (never fall back to self-reported values)."
                .to_owned(),
        });
    }

    let mut seen_principals = BTreeSet::new();
    for (idx, rule) in profile.principal_ceilings.iter().enumerate() {
        let tag = principal_kind_tag(rule.kind);
        if !seen_principals.insert(tag) {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::InvalidPolicy,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: format!("/principalCeilings/{idx}/kind"),
                message: format!("duplicate principal ceiling for `{tag}`"),
                remediation: "Keep at most one ceiling rule per principal kind.".to_owned(),
            });
        }
        if profile.deny_agent_subprocesses
            && rule.kind == PrincipalKind::AiAgentMcp
            && (rule.allow_subprocesses || rule.max_budget.max_subprocesses > 0)
        {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::AgentSubprocessDenied,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: format!("/principalCeilings/{idx}"),
                message: "denyAgentSubprocesses forbids subprocesses for `ai_agent_mcp`".to_owned(),
                remediation: "Set `allowSubprocesses: false` and `maxBudget.maxSubprocesses: 0`."
                    .to_owned(),
            });
        }
        if rule.kind == PrincipalKind::AiAgentMcp
            && rule.max_tier.is_elevated()
            && !rule.require_elicitation_for_t2
        {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::ElicitationRequired,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: format!("/principalCeilings/{idx}/requireElicitationForT2"),
                message: "`ai_agent_mcp` with elevated maxTier must enforce elicitation".to_owned(),
                remediation:
                    "Set `requireElicitationForT2: true` or lower `maxTier` to `reversible_local`."
                        .to_owned(),
            });
        }
    }
}

fn validate_protected_prefixes(
    profile: &SecurityGovernanceProfile,
    errors: &mut Vec<GovernanceCompileViolation>,
    warnings: &mut Vec<GovernanceCompileViolation>,
) {
    if profile.protected_uri_prefixes.is_empty() {
        errors.push(GovernanceCompileViolation {
            error_code: GovernanceErrorCode::SafelistMissing,
            severity: strings::RULE_SEVERITY_ERROR.to_owned(),
            pointer: "/protectedUriPrefixes".to_owned(),
            message: "protectedUriPrefixes must contain at least one protected root".to_owned(),
            remediation:
                "Declare protected URI prefixes (e.g. `kern.vfs://boot`, `kern.gov://cap`, `kern.ns://`)."
                    .to_owned(),
        });
        return;
    }

    let mut seen_protected = BTreeSet::new();
    for (idx, p) in profile.protected_uri_prefixes.iter().enumerate() {
        let trimmed = p.trim();
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::InvalidPolicy,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: format!("/protectedUriPrefixes/{idx}"),
                message: format!("invalid protected URI prefix `{p}`"),
                remediation: "Use canonical forward-slash URIs without `..` or backslashes."
                    .to_owned(),
            });
            continue;
        }
        if !seen_protected.insert(trimmed.to_owned()) {
            warnings.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::InvalidPolicy,
                severity: strings::RULE_SEVERITY_WARN.to_owned(),
                pointer: format!("/protectedUriPrefixes/{idx}"),
                message: format!("duplicate protected URI prefix `{trimmed}`"),
                remediation: "Deduplicate `protectedUriPrefixes`.".to_owned(),
            });
        }
    }
}

fn validate_allowed_prefixes(
    profile: &SecurityGovernanceProfile,
    prefix_policy: &KleenePrefixPolicy,
    errors: &mut Vec<GovernanceCompileViolation>,
    warnings: &mut Vec<GovernanceCompileViolation>,
) {
    for (idx, allow_uri) in profile.allowed_mutation_uri_prefixes.iter().enumerate() {
        let trimmed = allow_uri.trim();
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            errors.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::InvalidPolicy,
                severity: strings::RULE_SEVERITY_ERROR.to_owned(),
                pointer: format!("/allowedMutationUriPrefixes/{idx}"),
                message: format!("invalid allowed mutation URI prefix `{allow_uri}`"),
                remediation: "Use canonical forward-slash URIs without `..` or backslashes."
                    .to_owned(),
            });
            continue;
        }
        if prefix_policy.is_protected(trimmed) {
            warnings.push(GovernanceCompileViolation {
                error_code: GovernanceErrorCode::ProtectedTarget,
                severity: strings::RULE_SEVERITY_WARN.to_owned(),
                pointer: format!("/allowedMutationUriPrefixes/{idx}"),
                message: format!(
                    "allowed prefix `{trimmed}` is shadowed by protectedUriPrefixes (Deny overrides Allow)"
                ),
                remediation:
                    "Remove shadowed prefix or narrow allowed scope outside protected roots."
                        .to_owned(),
            });
        }
    }
}

/// Deterministic domain-separated SHA-256 fingerprint of a [`SecurityGovernanceProfile`].
#[must_use]
pub fn compute_profile_fingerprint(profile: &SecurityGovernanceProfile) -> String {
    let mut h = Sha256::new();
    let update_str = |hasher: &mut Sha256, s: &str| {
        let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
        hasher.update(len.to_le_bytes());
        hasher.update(s.as_bytes());
    };
    h.update(strings::DOM_TAG_GOV_PROFILE_V5);
    h.update(profile.schema_version.to_le_bytes());
    update_str(&mut h, &profile.profile_id);
    h.update([
        u8::from(profile.deny_agent_subprocesses),
        u8::from(profile.fail_closed_ledger),
    ]);
    h.update(profile.default_permit_ttl_secs.to_le_bytes());
    h.update([profile.max_delegation_depth]);
    h.update(
        u32::try_from(profile.principal_ceilings.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for rule in &profile.principal_ceilings {
        update_str(&mut h, principal_kind_tag(rule.kind));
        h.update([
            rule.max_tier as u8,
            u8::from(rule.require_elicitation_for_t2),
            u8::from(rule.allow_subprocesses),
        ]);
        h.update((rule.max_budget.max_targets as u64).to_le_bytes());
        h.update(rule.max_budget.max_bytes.to_le_bytes());
        h.update((rule.max_budget.max_deletes as u64).to_le_bytes());
        h.update(rule.max_budget.max_subprocesses.to_le_bytes());
    }
    h.update(
        u32::try_from(profile.protected_uri_prefixes.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for p in &profile.protected_uri_prefixes {
        update_str(&mut h, p);
    }
    h.update(
        u32::try_from(profile.allowed_mutation_uri_prefixes.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for a in &profile.allowed_mutation_uri_prefixes {
        update_str(&mut h, a);
    }
    h.update(
        u32::try_from(profile.namespace_bindings.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for ns in &profile.namespace_bindings {
        update_str(&mut h, &ns.mount_prefix);
        update_str(&mut h, &ns.provider_domain);
        h.update([u8::from(ns.read_only)]);
    }
    let digest: [u8; 32] = h.finalize().into();
    format_hex_lower_32(&digest)
}
