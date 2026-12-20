//! `#![no_std]` + `alloc` declarative Governance Kernel configuration profile, built-in presets,
//! Kleene conflict checker, and deterministic [`GovernancePolicyCompiler`] producing an immutable
//! `O(L)` [`CompiledGovernancePolicy`] backed by [`maint_primitives::KleenePrefixPolicy`].

mod anti_downgrade;
mod compiler;

pub use anti_downgrade::{
    PolicyChangeVerdict, check_anti_downgrade, check_anti_downgrade_compiled,
};
pub use compiler::{GovernancePolicyCompiler, compute_profile_fingerprint};

use alloc::borrow::{Cow, ToOwned};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::str::FromStr;
use maint_primitives::{AccessTier, KleenePrefixPolicy, KleeneVerdict, PathStyle, limits, strings};
use serde::{Deserialize, Serialize};

use crate::pdp::{
    BlastRadiusBudget, GovernanceErrorCode, KernelPolicyDenial, KernelPolicyPort, PrincipalKind,
};

pub const PRESET_ID_STRICT_NONINTERACTIVE: &str = strings::PRESET_ID_STRICT_NONINTERACTIVE;
pub const PRESET_ID_AGENT_SANDBOX: &str = strings::PRESET_ID_AGENT_SANDBOX;
pub const PRESET_ID_HEADLESS_SERVER: &str = strings::PRESET_ID_HEADLESS_SERVER;
pub const PRESET_ID_MICROKERNEL_MINIMAL: &str = strings::PRESET_ID_MICROKERNEL_MINIMAL;
pub const PROFILE_ID_FAIL_CLOSED_MINIMAL: &str = strings::PROFILE_ID_FAIL_CLOSED_MINIMAL;

/// Built-in verified Governance Kernel security profiles for 1-round-trip AI Agent selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernancePresetId {
    StrictNonInteractive,
    AgentSandbox,
    HeadlessServer,
    MicrokernelMinimal,
}

impl GovernancePresetId {
    pub const ALL: [Self; 4] = [
        Self::StrictNonInteractive,
        Self::AgentSandbox,
        Self::HeadlessServer,
        Self::MicrokernelMinimal,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictNonInteractive => PRESET_ID_STRICT_NONINTERACTIVE,
            Self::AgentSandbox => PRESET_ID_AGENT_SANDBOX,
            Self::HeadlessServer => PRESET_ID_HEADLESS_SERVER,
            Self::MicrokernelMinimal => PRESET_ID_MICROKERNEL_MINIMAL,
        }
    }

    /// Strict canonical `snake_case` preset identifier parser (zero aliases, zero allocation).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            PRESET_ID_STRICT_NONINTERACTIVE => Some(Self::StrictNonInteractive),
            PRESET_ID_AGENT_SANDBOX => Some(Self::AgentSandbox),
            PRESET_ID_HEADLESS_SERVER => Some(Self::HeadlessServer),
            PRESET_ID_MICROKERNEL_MINIMAL => Some(Self::MicrokernelMinimal),
            _ => None,
        }
    }
}

impl FromStr for GovernancePresetId {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(())
    }
}

/// Per-principal-class authorization ceiling enforced by [`CompiledGovernancePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrincipalCeilingRuleV1 {
    pub kind: PrincipalKind,
    pub max_tier: AccessTier,
    pub max_budget: BlastRadiusBudget,
    pub require_elicitation_for_t2: bool,
    pub allow_subprocesses: bool,
}

/// Declarative namespace default mount rule embedded in a governance profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NamespacePolicyRuleV1 {
    pub mount_prefix: String,
    pub provider_domain: String,
    pub read_only: bool,
}

/// Strictly-typed, OS-agnostic declarative configuration manifest for the Host Governance Engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityGovernanceProfile {
    pub schema_version: u32,
    pub profile_id: String,
    pub deny_agent_subprocesses: bool,
    pub fail_closed_ledger: bool,
    pub default_permit_ttl_secs: i64,
    pub max_delegation_depth: u8,
    pub principal_ceilings: Vec<PrincipalCeilingRuleV1>,
    pub protected_uri_prefixes: Vec<String>,
    pub allowed_mutation_uri_prefixes: Vec<String>,
    #[serde(default)]
    pub namespace_bindings: Vec<NamespacePolicyRuleV1>,
}

impl SecurityGovernanceProfile {
    /// Materialize a verified built-in governance profile preset with zero OS-specific literals.
    #[must_use]
    pub fn from_preset(preset: GovernancePresetId) -> Self {
        match preset {
            GovernancePresetId::StrictNonInteractive => Self {
                schema_version: limits::GOV_PROFILE_SCHEMA_VERSION,
                profile_id: preset.as_str().to_owned(),
                deny_agent_subprocesses: true,
                fail_closed_ledger: true,
                default_permit_ttl_secs: 60,
                max_delegation_depth: 3,
                principal_ceilings: vec![
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::AiAgentMcp,
                        max_tier: AccessTier::ReversibleLocal,
                        max_budget: BlastRadiusBudget::bounded(32, 32 * 1024 * 1024, 16),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::HumanCli,
                        max_tier: AccessTier::ElevatedSystem,
                        max_budget: BlastRadiusBudget::bounded(128, 256 * 1024 * 1024, 64),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                ],
                protected_uri_prefixes: vec![
                    strings::URI_KERN_VFS_BOOT.to_owned(),
                    strings::URI_KERN_GOV_CAP.to_owned(),
                    strings::URI_KERN_VFS_SYSTEM.to_owned(),
                    strings::URI_KERN_VFS_CREDENTIALS.to_owned(),
                    strings::URI_MAINT_HOME_CONFIG.to_owned(),
                ],
                allowed_mutation_uri_prefixes: vec![
                    strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                    strings::URI_KERN_VFS_CACHE.to_owned(),
                    strings::URI_MAINT_QUARANTINE.to_owned(),
                ],
                namespace_bindings: vec![
                    NamespacePolicyRuleV1 {
                        mount_prefix: strings::URI_MAINT_OBSERVE_ROOT.to_owned(),
                        provider_domain: strings::DOMAIN_MAINT_OBSERVE.to_owned(),
                        read_only: true,
                    },
                    NamespacePolicyRuleV1 {
                        mount_prefix: strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                        provider_domain: strings::DOMAIN_KERN_VFS.to_owned(),
                        read_only: false,
                    },
                ],
            },
            GovernancePresetId::AgentSandbox => Self {
                schema_version: limits::GOV_PROFILE_SCHEMA_VERSION,
                profile_id: preset.as_str().to_owned(),
                deny_agent_subprocesses: true,
                fail_closed_ledger: true,
                default_permit_ttl_secs: 90,
                max_delegation_depth: 4,
                principal_ceilings: vec![PrincipalCeilingRuleV1 {
                    kind: PrincipalKind::AiAgentMcp,
                    max_tier: AccessTier::ReversibleLocal,
                    max_budget: BlastRadiusBudget::bounded(64, 128 * 1024 * 1024, 32),
                    require_elicitation_for_t2: true,
                    allow_subprocesses: false,
                }],
                protected_uri_prefixes: vec![
                    strings::URI_KERN_GOV_ROOT.to_owned(),
                    strings::URI_KERN_VFS_SYSTEM.to_owned(),
                    strings::URI_KERN_VFS_CREDENTIALS.to_owned(),
                ],
                allowed_mutation_uri_prefixes: vec![
                    strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                    strings::URI_KERN_VFS_TMP.to_owned(),
                ],
                namespace_bindings: vec![NamespacePolicyRuleV1 {
                    mount_prefix: strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                    provider_domain: strings::DOMAIN_KERN_VFS.to_owned(),
                    read_only: false,
                }],
            },
            GovernancePresetId::HeadlessServer => Self {
                schema_version: limits::GOV_PROFILE_SCHEMA_VERSION,
                profile_id: preset.as_str().to_owned(),
                deny_agent_subprocesses: true,
                fail_closed_ledger: true,
                default_permit_ttl_secs: 120,
                max_delegation_depth: 4,
                principal_ceilings: vec![
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::AiAgentMcp,
                        max_tier: AccessTier::ReversibleLocal,
                        max_budget: BlastRadiusBudget::bounded(128, 512 * 1024 * 1024, 64),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::DaemonUser,
                        max_tier: AccessTier::ReversibleLocal,
                        max_budget: BlastRadiusBudget::bounded(256, 1024 * 1024 * 1024, 128),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                ],
                protected_uri_prefixes: vec![
                    strings::URI_KERN_VFS_BOOT.to_owned(),
                    strings::URI_KERN_VFS_SYSTEM.to_owned(),
                    strings::URI_KERN_VFS_ETC.to_owned(),
                    strings::URI_KERN_VFS_CREDENTIALS.to_owned(),
                ],
                allowed_mutation_uri_prefixes: vec![
                    strings::URI_KERN_VFS_CACHE.to_owned(),
                    strings::URI_KERN_VFS_VAR_TMP.to_owned(),
                    strings::URI_MAINT_QUARANTINE.to_owned(),
                ],
                namespace_bindings: Vec::new(),
            },
            GovernancePresetId::MicrokernelMinimal => Self {
                schema_version: limits::GOV_PROFILE_SCHEMA_VERSION,
                profile_id: preset.as_str().to_owned(),
                deny_agent_subprocesses: true,
                fail_closed_ledger: true,
                default_permit_ttl_secs: 30,
                max_delegation_depth: 2,
                principal_ceilings: vec![
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::AiAgentMcp,
                        max_tier: AccessTier::ReversibleLocal,
                        max_budget: BlastRadiusBudget::bounded(16, 16 * 1024 * 1024, 8),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                    PrincipalCeilingRuleV1 {
                        kind: PrincipalKind::KernelService,
                        max_tier: AccessTier::ReversibleLocal,
                        max_budget: BlastRadiusBudget::bounded(32, 64 * 1024 * 1024, 16),
                        require_elicitation_for_t2: true,
                        allow_subprocesses: false,
                    },
                ],
                protected_uri_prefixes: vec![
                    strings::URI_KERN_VFS_BOOT.to_owned(),
                    strings::URI_KERN_GOV_CAP.to_owned(),
                    strings::URI_KERN_MM.to_owned(),
                    strings::URI_KERN_IOMMU.to_owned(),
                ],
                allowed_mutation_uri_prefixes: vec![
                    strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                    strings::URI_KERN_GOV_POLICY_CTL.to_owned(),
                ],
                namespace_bindings: vec![
                    NamespacePolicyRuleV1 {
                        mount_prefix: strings::URI_KERN_GOV_POLICY_CTL.to_owned(),
                        provider_domain: strings::DOMAIN_KERN_GOV.to_owned(),
                        read_only: false,
                    },
                    NamespacePolicyRuleV1 {
                        mount_prefix: strings::URI_KERN_GOV_POLICY.to_owned(),
                        provider_domain: strings::DOMAIN_KERN_GOV.to_owned(),
                        read_only: true,
                    },
                    NamespacePolicyRuleV1 {
                        mount_prefix: strings::URI_KERN_VFS_WORKSPACE.to_owned(),
                        provider_domain: strings::DOMAIN_KERN_VFS.to_owned(),
                        read_only: false,
                    },
                ],
            },
        }
    }
}

/// Deterministic compilation/validation diagnostic emitted by [`GovernancePolicyCompiler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceCompileViolation {
    pub error_code: GovernanceErrorCode,
    pub severity: String,
    pub pointer: String,
    pub message: String,
    pub remediation: String,
}

/// Immutable compiled governance policy backed by an `O(L)` [`KleenePrefixPolicy`] trie.
#[derive(Debug, Clone)]
pub struct CompiledGovernancePolicy {
    pub policy_epoch: u64,
    pub policy_sha256: String,
    pub profile: SecurityGovernanceProfile,
    prefix_policy: KleenePrefixPolicy,
    pub warnings: Vec<GovernanceCompileViolation>,
}

impl CompiledGovernancePolicy {
    /// Construct a guaranteed panic-free, loop-free fail-closed minimal policy.
    ///
    /// Denies all mutations (empty allow-list + empty safelist) and blocks agent subprocess spawns.
    #[must_use]
    pub fn fail_closed_minimal() -> Self {
        let profile = SecurityGovernanceProfile {
            schema_version: limits::GOV_PROFILE_SCHEMA_VERSION,
            profile_id: PROFILE_ID_FAIL_CLOSED_MINIMAL.to_owned(),
            deny_agent_subprocesses: true,
            fail_closed_ledger: true,
            default_permit_ttl_secs: 60,
            max_delegation_depth: 1,
            principal_ceilings: Vec::new(),
            protected_uri_prefixes: Vec::new(),
            allowed_mutation_uri_prefixes: Vec::new(),
            namespace_bindings: Vec::new(),
        };
        let policy_sha256 = compute_profile_fingerprint(&profile);
        let empty: [&str; 0] = [];
        Self {
            policy_epoch: 0,
            policy_sha256,
            profile,
            prefix_policy: KleenePrefixPolicy::compile(&empty, &empty, PathStyle::POSIX),
            warnings: Vec::new(),
        }
    }

    #[must_use]
    pub fn principal_ceiling(&self, kind: PrincipalKind) -> Option<&PrincipalCeilingRuleV1> {
        self.profile
            .principal_ceilings
            .iter()
            .find(|r| r.kind == kind)
    }

    /// Evaluate `uri` in O(L) time against the compiled Kleene Forbid-Overrides-Permit radix trie.
    #[must_use]
    pub fn evaluate_uri(&self, uri: &str) -> KleeneVerdict {
        self.prefix_policy.evaluate(uri)
    }
}

impl KernelPolicyPort for CompiledGovernancePolicy {
    fn policy_fingerprint(&self) -> String {
        self.policy_sha256.clone()
    }

    fn policy_fingerprint_cow(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.policy_sha256)
    }

    fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    fn require_mutation_safelist(&self) -> Result<(), KernelPolicyDenial> {
        if self.prefix_policy.protected_count() == 0 {
            return Err(KernelPolicyDenial::SafelistMissing(
                "compiled governance policy has empty protected_uri_prefixes".to_owned(),
            ));
        }
        Ok(())
    }

    fn check_target_allowed(&self, uri: &str, destructive: bool) -> Result<(), KernelPolicyDenial> {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            return Err(KernelPolicyDenial::InvalidPolicy(
                "target URI must not be empty".to_owned(),
            ));
        }
        match self.prefix_policy.evaluate(trimmed) {
            KleeneVerdict::Deny => Err(KernelPolicyDenial::ProtectedTarget {
                uri: trimmed.to_owned(),
            }),
            KleeneVerdict::Allow => Ok(()),
            KleeneVerdict::Unmatched => {
                if destructive && self.prefix_policy.allowed_count() > 0 {
                    Err(KernelPolicyDenial::ProtectedTarget {
                        uri: trimmed.to_owned(),
                    })
                } else {
                    Ok(())
                }
            }
        }
    }
}

pub(crate) fn principal_kind_tag(kind: PrincipalKind) -> &'static str {
    match kind {
        PrincipalKind::HumanCli => strings::PRINCIPAL_TAG_HUMAN_CLI,
        PrincipalKind::AiAgentMcp => strings::PRINCIPAL_TAG_AI_AGENT_MCP,
        PrincipalKind::DaemonUser => strings::PRINCIPAL_TAG_DAEMON_USER,
        PrincipalKind::DaemonSys => strings::PRINCIPAL_TAG_DAEMON_SYS,
        PrincipalKind::KernelService => strings::PRINCIPAL_TAG_KERNEL_SERVICE,
    }
}
