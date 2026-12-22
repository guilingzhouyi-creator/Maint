//! Zero-alloc static policy state (`StaticPolicyDesc`) with strict partial-order checking.

use os_abi::error::KernelErrorCode;
use os_abi::policy::{PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix};
use os_abi::policy_desc::StaticPolicyDesc;
use os_abi::uri::CanonicalUri;
pub use os_abi::uri::{bytes_eq, prefix_bytes_match as prefix_contains};

/// Strict monotonic result of comparing a candidate policy against the active one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDelta {
    Equal,
    Tightened,
}

/// Validated, epoch-stamped active static policy with O(1) principal-kind LUT.
#[derive(Debug, Clone)]
pub struct PolicyState {
    desc: StaticPolicyDesc,
    policy_sha256: [u8; 32],
    epoch: u64,
    ceiling_lut: [u8; 8],
}

impl PolicyState {
    /// Validate and install a policy descriptor at `epoch` (Zero-PTY + fail-closed ledger
    /// and non-empty ceilings are hard invariants; any violation fails closed).
    pub fn from_desc(mut desc: StaticPolicyDesc, epoch: u64) -> Result<Self, KernelErrorCode> {
        desc.seal();
        desc.validate()?;
        if desc.deny_agent_subprocesses != 1 || desc.fail_closed_ledger != 1 {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        if desc.ceiling_count == 0 {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        let ceiling_count = usize::from(desc.ceiling_count.min(8));
        // The agent principal MUST have an explicit ceiling (never fall back to defaults).
        let mut ceiling_lut = [u8::MAX; 8];
        let mut has_agent = false;
        let mut idx = 0usize;
        while idx < ceiling_count {
            let kind = desc.ceilings[idx].kind;
            if kind == os_abi::constants::SVC_PRINCIPAL_AI_AGENT {
                has_agent = true;
            }
            let kind_idx = usize::from(kind);
            if kind_idx < ceiling_lut.len() && ceiling_lut[kind_idx] == u8::MAX {
                ceiling_lut[kind_idx] = idx as u8;
            }
            idx += 1;
        }
        if !has_agent {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        let policy_sha256 = desc.compute_policy_sha256();
        Ok(Self {
            desc,
            policy_sha256,
            epoch,
            ceiling_lut,
        })
    }

    #[must_use]
    pub const fn desc(&self) -> &StaticPolicyDesc {
        &self.desc
    }

    #[must_use]
    pub const fn sha256(&self) -> [u8; 32] {
        self.policy_sha256
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// O(1) lookup of the explicit ceiling for `principal_kind`; missing => `PrincipalDenied`.
    #[inline]
    pub fn ceiling_for(&self, principal_kind: u8) -> Result<&PrincipalCeiling, KernelErrorCode> {
        let kind_idx = usize::from(principal_kind);
        let count = usize::from(self.desc.ceiling_count.min(8));
        if kind_idx < self.ceiling_lut.len() {
            let slot = usize::from(self.ceiling_lut[kind_idx]);
            if slot < count {
                return Ok(&self.desc.ceilings[slot]);
            }
            return Err(KernelErrorCode::PrincipalDenied);
        }
        self.desc
            .ceilings
            .iter()
            .take(count)
            .find(|c| c.kind == principal_kind)
            .ok_or(KernelErrorCode::PrincipalDenied)
    }

    #[must_use]
    pub fn is_protected(&self, uri: &CanonicalUri) -> bool {
        let count = usize::from(self.desc.protected_count.min(8));
        let bytes = uri.as_bytes();
        let mut i = 0usize;
        while i < 8 {
            if i >= count {
                break;
            }
            if prefix_contains(self.desc.protected_uri_prefixes[i].as_bytes(), bytes) {
                return true;
            }
            i += 1;
        }
        false
    }

    #[must_use]
    pub fn mutation_allowed(&self, uri: &CanonicalUri) -> bool {
        let count = usize::from(self.desc.allowed_count.min(8));
        let bytes = uri.as_bytes();
        let mut i = 0usize;
        while i < 8 {
            if i >= count {
                break;
            }
            if prefix_contains(self.desc.allowed_mutation_prefixes[i].as_bytes(), bytes) {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Find the tightest namespace binding covering `uri` (longest matching prefix).
    #[must_use]
    pub fn binding_for(&self, uri: &CanonicalUri) -> Option<&StaticNamespaceBinding> {
        let count = usize::from(self.desc.binding_count.min(6));
        let bytes = uri.as_bytes();
        let mut best: Option<(usize, &StaticNamespaceBinding)> = None;
        let mut i = 0usize;
        while i < 6 {
            if i >= count {
                break;
            }
            let binding = &self.desc.bindings[i];
            let prefix = binding.mount_prefix.as_bytes();
            if prefix_contains(prefix, bytes) && best.is_none_or(|(len, _)| prefix.len() > len) {
                best = Some((prefix.len(), binding));
            }
            i += 1;
        }
        best.map(|(_, b)| b)
    }
}

fn prefix_fits(child: &StaticUriPrefix, parent: &StaticUriPrefix) -> bool {
    prefix_contains(parent.as_bytes(), child.as_bytes())
}

/// Pure anti-downgrade partial-order check: `candidate` must never relax `active`.
/// Returns `PolicyDelta::Equal` / `PolicyDelta::Tightened` or `PolicyDowngradeDenied`.
pub fn check_anti_downgrade(
    active: &PolicyState,
    candidate: &StaticPolicyDesc,
) -> Result<PolicyDelta, KernelErrorCode> {
    let mut sealed = *candidate;
    sealed.seal();
    sealed.validate()?;
    if sealed.deny_agent_subprocesses != 1 || sealed.fail_closed_ledger != 1 {
        return Err(KernelErrorCode::PolicyDowngradeDenied);
    }
    let a = &active.desc;
    if sealed.default_permit_ttl_secs == 0
        || sealed.default_permit_ttl_secs > a.default_permit_ttl_secs
    {
        return Err(KernelErrorCode::PolicyDowngradeDenied);
    }
    if sealed.max_delegation_depth > a.max_delegation_depth
        || sealed.max_budget_depth > a.max_budget_depth
    {
        return Err(KernelErrorCode::PolicyDowngradeDenied);
    }
    // Protected prefixes: every active protected prefix must remain covered.
    let active_protected = usize::from(a.protected_count.min(8));
    let candidate_protected = usize::from(sealed.protected_count.min(8));
    let mut i = 0usize;
    while i < 8 {
        if i >= active_protected {
            break;
        }
        let active_prefix = &a.protected_uri_prefixes[i];
        let mut covered = false;
        let mut j = 0usize;
        while j < 8 {
            if j >= candidate_protected {
                break;
            }
            if prefix_fits(active_prefix, &sealed.protected_uri_prefixes[j]) {
                covered = true;
                break;
            }
            j += 1;
        }
        if !covered {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        i += 1;
    }
    // Allowed mutation prefixes: candidate can only narrow.
    let active_allowed = usize::from(a.allowed_count.min(8));
    let candidate_allowed = usize::from(sealed.allowed_count.min(8));
    let mut i = 0usize;
    while i < 8 {
        if i >= candidate_allowed {
            break;
        }
        let candidate_prefix = &sealed.allowed_mutation_prefixes[i];
        let mut covered = false;
        let mut j = 0usize;
        while j < 8 {
            if j >= active_allowed {
                break;
            }
            if prefix_fits(candidate_prefix, &a.allowed_mutation_prefixes[j]) {
                covered = true;
                break;
            }
            j += 1;
        }
        if !covered {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        i += 1;
    }
    // Principal ceilings: existing ceiling kinds cannot be dropped or widened.
    let active_ceilings = usize::from(a.ceiling_count.min(8));
    let candidate_ceilings = usize::from(sealed.ceiling_count.min(8));
    let mut i = 0usize;
    while i < 8 {
        if i >= active_ceilings {
            break;
        }
        let parent = &a.ceilings[i];
        let mut matched: Option<&PrincipalCeiling> = None;
        let mut j = 0usize;
        while j < 8 {
            if j >= candidate_ceilings {
                break;
            }
            if sealed.ceilings[j].kind == parent.kind {
                matched = Some(&sealed.ceilings[j]);
                break;
            }
            j += 1;
        }
        let Some(child) = matched else {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        };
        if !child.is_fit_for_parent(parent) {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        i += 1;
    }
    // Writable namespace bindings must remain inside an active writable binding.
    let active_bindings = usize::from(a.binding_count.min(6));
    let candidate_bindings = usize::from(sealed.binding_count.min(6));
    let mut i = 0usize;
    while i < 6 {
        if i >= candidate_bindings {
            break;
        }
        let child = &sealed.bindings[i];
        if child.read_only != 0 {
            i += 1;
            continue;
        }
        let mut covered = false;
        let mut j = 0usize;
        while j < 6 {
            if j >= active_bindings {
                break;
            }
            let parent = &a.bindings[j];
            if parent.read_only == 0
                && bytes_eq(
                    parent.provider_scheme.as_bytes(),
                    child.provider_scheme.as_bytes(),
                )
                && prefix_fits(&child.mount_prefix, &parent.mount_prefix)
            {
                covered = true;
                break;
            }
            j += 1;
        }
        if !covered {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        i += 1;
    }
    if os_abi::crypto::ct_eq(&sealed.compute_policy_sha256(), &active.policy_sha256) {
        Ok(PolicyDelta::Equal)
    } else {
        Ok(PolicyDelta::Tightened)
    }
}
