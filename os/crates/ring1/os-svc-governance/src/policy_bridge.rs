//! Policy compilation and monotonic anti-downgrade lowering from `maint-governance-core`
//! (`SecurityGovernanceProfileV4`) to fixed-width sealed Ring 0 `StaticPolicyDescV2`.

use alloc::format;
use alloc::vec::Vec;

use maint_governance_core::{
    AccessTier, CompiledGovernancePolicy, GovernanceCompileViolation, GovernancePolicyCompiler,
    PolicyChangeVerdict, PrincipalKind, SecurityGovernanceProfileV4, check_anti_downgrade,
};
use os_abi::constants::{
    KERN_MAX_BUDGET_DEPTH, SVC_MAX_POLICY_BINDINGS, SVC_MAX_POLICY_CEILINGS,
    SVC_MAX_POLICY_PREFIXES, SVC_POLICY_ID_BYTES, SVC_PRINCIPAL_AI_AGENT, SVC_PRINCIPAL_DAEMON_SYS,
    SVC_PRINCIPAL_DAEMON_USER, SVC_PRINCIPAL_HUMAN_CLI, SVC_PRINCIPAL_KERNEL_SERVICE,
    SVC_TIER_T0_READ_ONLY, SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;
use os_abi::policy::{PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2};
use os_abi::policy_desc::StaticPolicyDescV2;
use os_abi::uri::CanonicalUriV2;

/// Centralized schema field labels reported in `GovernanceBridgeError::CapacityExceeded`.
pub const POLICY_FIELD_PROTECTED_URI_PREFIXES: &str = "protected_uri_prefixes";
pub const POLICY_FIELD_ALLOWED_MUTATION_URI_PREFIXES: &str = "allowed_mutation_uri_prefixes";
pub const POLICY_FIELD_PRINCIPAL_CEILINGS: &str = "principal_ceilings";
pub const POLICY_FIELD_NAMESPACE_BINDINGS: &str = "namespace_bindings";

/// Typed errors emitted when lowering a Ring 1 governance profile into a Ring 0 descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernanceBridgeError {
    CompileViolations(Vec<GovernanceCompileViolation>),
    CapacityExceeded(&'static str),
    InvalidField(KernelErrorCode),
}

const fn map_principal_kind(kind: PrincipalKind) -> u8 {
    match kind {
        PrincipalKind::HumanCli => SVC_PRINCIPAL_HUMAN_CLI,
        PrincipalKind::DaemonUser => SVC_PRINCIPAL_DAEMON_USER,
        PrincipalKind::DaemonSys => SVC_PRINCIPAL_DAEMON_SYS,
        PrincipalKind::KernelService => SVC_PRINCIPAL_KERNEL_SERVICE,
        _ => SVC_PRINCIPAL_AI_AGENT,
    }
}

const fn map_access_tier(tier: AccessTier) -> u8 {
    match tier {
        AccessTier::ReadOnly => SVC_TIER_T0_READ_ONLY,
        AccessTier::ReversibleLocal => SVC_TIER_T1_REVERSIBLE,
        AccessTier::ElevatedSystem | AccessTier::ElevatedBatch => SVC_TIER_T2_ELEVATED,
    }
}

fn to_static_prefix(raw: &str) -> Result<StaticUriPrefixV2, GovernanceBridgeError> {
    let canonical = CanonicalUriV2::from_raw(raw).map_err(GovernanceBridgeError::InvalidField)?;
    StaticUriPrefixV2::from_canonical(&canonical).map_err(GovernanceBridgeError::InvalidField)
}

fn to_provider_scheme(raw_domain: &str) -> Result<StaticUriPrefixV2, GovernanceBridgeError> {
    let trimmed = raw_domain.trim();
    if trimmed.ends_with("://") {
        to_static_prefix(trimmed)
    } else {
        let formatted = format!("{trimmed}://");
        to_static_prefix(&formatted)
    }
}

fn lower_profile_to_desc(
    profile: &SecurityGovernanceProfileV4,
) -> Result<StaticPolicyDescV2, GovernanceBridgeError> {
    if profile.protected_uri_prefixes.len() > SVC_MAX_POLICY_PREFIXES {
        return Err(GovernanceBridgeError::CapacityExceeded(
            POLICY_FIELD_PROTECTED_URI_PREFIXES,
        ));
    }
    if profile.allowed_mutation_uri_prefixes.len() > SVC_MAX_POLICY_PREFIXES {
        return Err(GovernanceBridgeError::CapacityExceeded(
            POLICY_FIELD_ALLOWED_MUTATION_URI_PREFIXES,
        ));
    }
    if profile.principal_ceilings.len() > SVC_MAX_POLICY_CEILINGS {
        return Err(GovernanceBridgeError::CapacityExceeded(
            POLICY_FIELD_PRINCIPAL_CEILINGS,
        ));
    }
    if profile.namespace_bindings.len() > SVC_MAX_POLICY_BINDINGS {
        return Err(GovernanceBridgeError::CapacityExceeded(
            POLICY_FIELD_NAMESPACE_BINDINGS,
        ));
    }
    let pid_bytes = profile.profile_id.as_bytes();
    if pid_bytes.is_empty() || pid_bytes.len() > SVC_POLICY_ID_BYTES {
        return Err(GovernanceBridgeError::InvalidField(
            KernelErrorCode::InvalidPolicy,
        ));
    }
    let Ok(ttl_u32) = u32::try_from(profile.default_permit_ttl_secs) else {
        return Err(GovernanceBridgeError::InvalidField(
            KernelErrorCode::InvalidPolicy,
        ));
    };

    let mut desc = StaticPolicyDescV2::zeroed();
    desc.deny_agent_subprocesses = u8::from(profile.deny_agent_subprocesses);
    desc.fail_closed_ledger = u8::from(profile.fail_closed_ledger);
    desc.default_permit_ttl_secs = ttl_u32;
    desc.max_delegation_depth = profile.max_delegation_depth;
    desc.max_budget_depth = profile.max_delegation_depth.min(KERN_MAX_BUDGET_DEPTH);
    desc.profile_id_len = pid_bytes.len() as u16;
    desc.profile_id[..pid_bytes.len()].copy_from_slice(pid_bytes);

    for (idx, p) in profile.protected_uri_prefixes.iter().enumerate() {
        desc.protected_uri_prefixes[idx] = to_static_prefix(p)?;
    }
    desc.protected_count = profile.protected_uri_prefixes.len() as u16;

    for (idx, a) in profile.allowed_mutation_uri_prefixes.iter().enumerate() {
        desc.allowed_mutation_prefixes[idx] = to_static_prefix(a)?;
    }
    desc.allowed_count = profile.allowed_mutation_uri_prefixes.len() as u16;

    for (idx, c) in profile.principal_ceilings.iter().enumerate() {
        desc.ceilings[idx] = PrincipalCeilingV2 {
            kind: map_principal_kind(c.kind),
            max_tier: map_access_tier(c.max_tier),
            require_elicitation_for_t2: u8::from(c.require_elicitation_for_t2),
            allow_subprocesses: u8::from(c.allow_subprocesses),
            max_targets: c.max_budget.max_targets as u64,
            max_bytes: c.max_budget.max_bytes,
            max_deletes: c.max_budget.max_deletes as u64,
            max_subprocesses: c.max_budget.max_subprocesses,
            reserved: 0,
        };
    }
    desc.ceiling_count = profile.principal_ceilings.len() as u16;

    for (idx, b) in profile.namespace_bindings.iter().enumerate() {
        let mount_prefix = to_static_prefix(&b.mount_prefix)?;
        let provider_scheme = to_provider_scheme(&b.provider_domain)?;
        desc.bindings[idx] = StaticNamespaceBindingV2 {
            mount_prefix,
            provider_scheme,
            target_root: mount_prefix,
            read_only: u8::from(b.read_only),
            flags: 0,
            reserved: 0,
        };
    }
    desc.binding_count = profile.namespace_bindings.len() as u16;

    desc.seal();
    desc.validate()
        .map_err(GovernanceBridgeError::InvalidField)?;
    Ok(desc)
}

/// Compile a Ring 1 `SecurityGovernanceProfileV4` via `maint-governance-core` and lower it into
/// a cryptographically sealed fixed-width Ring 0 `StaticPolicyDescV2`.
pub fn compile_profile_to_ring0(
    profile: &SecurityGovernanceProfileV4,
    next_epoch: u64,
) -> Result<(CompiledGovernancePolicy, StaticPolicyDescV2), GovernanceBridgeError> {
    let compiled = GovernancePolicyCompiler::compile(profile, next_epoch)
        .map_err(GovernanceBridgeError::CompileViolations)?;
    let desc = lower_profile_to_desc(&compiled.profile)?;
    Ok((compiled, desc))
}

/// Verify monotonic tightening in `maint-governance-core` BEFORE lowering to a sealed Ring 0
/// `StaticPolicyDescV2`, ensuring Ring 1 and Ring 0 enforce the exact same anti-downgrade order.
pub fn verify_anti_downgrade_dual(
    active: &CompiledGovernancePolicy,
    candidate: &SecurityGovernanceProfileV4,
) -> Result<(PolicyChangeVerdict, StaticPolicyDescV2), GovernanceBridgeError> {
    let verdict = check_anti_downgrade(active, candidate)
        .map_err(GovernanceBridgeError::CompileViolations)?;
    let desc = lower_profile_to_desc(candidate)?;
    Ok((verdict, desc))
}
