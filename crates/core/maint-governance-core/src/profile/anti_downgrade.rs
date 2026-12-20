//! Pure strict-monotonic anti-downgrade ordering check for governance policy updates.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use maint_primitives::strings;

use super::{
    CompiledGovernancePolicy, GovernanceCompileViolation, GovernancePolicyCompiler,
    SecurityGovernanceProfile, principal_kind_tag,
};
use crate::pdp::{GovernanceErrorCode, uri_within_prefix};

/// Result of the pure strict-monotonic anti-downgrade check for policy submissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyChangeVerdict {
    /// Candidate is tighter on at least one security-relevant dimension and never looser.
    Tightened,
    /// Candidate is semantically identical to the active profile.
    Equal,
}

fn downgrade_violation(pointer: &str, message: String) -> GovernanceCompileViolation {
    GovernanceCompileViolation {
        error_code: GovernanceErrorCode::PolicyDowngradeDenied,
        severity: strings::RULE_SEVERITY_ERROR.to_owned(),
        pointer: pointer.to_owned(),
        message,
        remediation: "Only monotonically tightening policy changes are accepted from AI agents."
            .to_owned(),
    }
}

fn profiles_semantically_equal(
    a: &SecurityGovernanceProfile,
    b: &SecurityGovernanceProfile,
) -> bool {
    a.schema_version == b.schema_version
        && a.deny_agent_subprocesses == b.deny_agent_subprocesses
        && a.fail_closed_ledger == b.fail_closed_ledger
        && a.default_permit_ttl_secs == b.default_permit_ttl_secs
        && a.max_delegation_depth == b.max_delegation_depth
        && a.principal_ceilings == b.principal_ceilings
        && a.protected_uri_prefixes == b.protected_uri_prefixes
        && a.allowed_mutation_uri_prefixes == b.allowed_mutation_uri_prefixes
        && a.namespace_bindings == b.namespace_bindings
}

/// Pure anti-downgrade partial-order check over an already-compiled candidate policy
/// (avoids duplicate `GovernancePolicyCompiler::compile` and SHA-256 passes).
pub fn check_anti_downgrade_compiled(
    active: &CompiledGovernancePolicy,
    compiled_candidate: &CompiledGovernancePolicy,
) -> Result<PolicyChangeVerdict, Vec<GovernanceCompileViolation>> {
    let candidate = &compiled_candidate.profile;
    let mut violations: Vec<GovernanceCompileViolation> = Vec::new();
    if candidate.default_permit_ttl_secs > active.profile.default_permit_ttl_secs {
        violations.push(downgrade_violation(
            "/defaultPermitTtlSecs",
            format!(
                "candidate TTL {} exceeds active TTL {}",
                candidate.default_permit_ttl_secs, active.profile.default_permit_ttl_secs
            ),
        ));
    }
    if candidate.max_delegation_depth > active.profile.max_delegation_depth {
        violations.push(downgrade_violation(
            "/maxDelegationDepth",
            format!(
                "candidate delegation depth {} exceeds active {}",
                candidate.max_delegation_depth, active.profile.max_delegation_depth
            ),
        ));
    }
    for active_prefix in &active.profile.protected_uri_prefixes {
        if !candidate
            .protected_uri_prefixes
            .iter()
            .any(|c| uri_within_prefix(c, active_prefix))
        {
            violations.push(downgrade_violation(
                "/protectedUriPrefixes",
                format!("candidate removed or narrowed protected prefix `{active_prefix}`"),
            ));
        }
    }
    for candidate_prefix in &candidate.allowed_mutation_uri_prefixes {
        if !active
            .profile
            .allowed_mutation_uri_prefixes
            .iter()
            .any(|a| uri_within_prefix(a, candidate_prefix))
        {
            violations.push(downgrade_violation(
                "/allowedMutationUriPrefixes",
                format!("candidate widens mutation prefix `{candidate_prefix}`"),
            ));
        }
    }
    for active_rule in &active.profile.principal_ceilings {
        let Some(candidate_rule) = candidate
            .principal_ceilings
            .iter()
            .find(|rule| rule.kind == active_rule.kind)
        else {
            violations.push(downgrade_violation(
                "/principalCeilings",
                format!(
                    "candidate dropped ceiling for `{}` (missing kinds fail closed)",
                    principal_kind_tag(active_rule.kind)
                ),
            ));
            continue;
        };
        let pointer = format!(
            "/principalCeilings/{}",
            principal_kind_tag(active_rule.kind)
        );
        if candidate_rule.max_tier > active_rule.max_tier {
            violations.push(downgrade_violation(
                &pointer,
                format!(
                    "candidate maxTier {:?} exceeds active {:?}",
                    candidate_rule.max_tier, active_rule.max_tier
                ),
            ));
        }
        if !candidate_rule
            .max_budget
            .is_subsumed_by(&active_rule.max_budget)
        {
            violations.push(downgrade_violation(
                &format!("{pointer}/maxBudget"),
                "candidate budget ceiling exceeds active ceiling".to_owned(),
            ));
        }
        if active_rule.require_elicitation_for_t2 && !candidate_rule.require_elicitation_for_t2 {
            violations.push(downgrade_violation(
                &format!("{pointer}/requireElicitationForT2"),
                "candidate disables required elevated-tier elicitation".to_owned(),
            ));
        }
        if candidate_rule.allow_subprocesses && !active_rule.allow_subprocesses {
            violations.push(downgrade_violation(
                &format!("{pointer}/allowSubprocesses"),
                "candidate enables subprocesses for a non-interactive ceiling".to_owned(),
            ));
        }
    }
    for candidate_binding in &candidate.namespace_bindings {
        if candidate_binding.read_only {
            continue;
        }
        let covered = active
            .profile
            .namespace_bindings
            .iter()
            .any(|active_binding| {
                !active_binding.read_only
                    && active_binding.provider_domain == candidate_binding.provider_domain
                    && uri_within_prefix(
                        &active_binding.mount_prefix,
                        &candidate_binding.mount_prefix,
                    )
            });
        if !covered {
            violations.push(downgrade_violation(
                "/namespaceBindings",
                format!(
                    "candidate makes `{}` writable outside active writable mounts",
                    candidate_binding.mount_prefix
                ),
            ));
        }
    }
    if !violations.is_empty() {
        return Err(violations);
    }
    if profiles_semantically_equal(&active.profile, candidate) {
        Ok(PolicyChangeVerdict::Equal)
    } else {
        Ok(PolicyChangeVerdict::Tightened)
    }
}

/// Pure anti-downgrade partial-order check: compiles `candidate` once and verifies it never relaxes
/// any security-relevant field of `active`.
pub fn check_anti_downgrade(
    active: &CompiledGovernancePolicy,
    candidate: &SecurityGovernanceProfile,
) -> Result<PolicyChangeVerdict, Vec<GovernanceCompileViolation>> {
    let compiled =
        GovernancePolicyCompiler::compile(candidate, active.policy_epoch.saturating_add(1))?;
    check_anti_downgrade_compiled(active, &compiled)
}
