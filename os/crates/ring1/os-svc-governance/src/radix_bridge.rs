//! Whitelisted Ring 1 `alloc-bridge` integration reusing host `maint-primitives` and
//! `maint-governance-core` (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, strictly gated behind
//! `feature = "alloc-bridge"` so bare-metal `--no-default-features` stays dependency-free).
//!
//! - `CompiledUriPrefixPolicy` — `maint_primitives::KleenePrefixPolicy` (`CompactUriRadixTrie`)
//!   with Forbid-Overrides-Permit semantics and monotonic lowering to Ring 0 `StaticPolicyDescV2`.
//! - `RevocationPrefilter` — `maint_primitives::BinaryFuse8` O(1) revoked-ID / denylist prefilter.
//! - `AuditInclusionSlab` — `maint_governance_core::FlatMerkleTree` O(log N) RFC 6962 inclusion proofs.

use alloc::vec::Vec;

use maint_governance_core::{
    FlatMerkleTree, Hash32, MerkleInclusionProof, hash_leaf, verify_inclusion_proof,
};
use maint_primitives::{BinaryFuse8, KleenePrefixPolicy, KleeneVerdict, PathStyle};
use os_abi::error::KernelErrorCode;
use os_abi::policy_desc::StaticPolicyDescV2;

use crate::policy_bridge::{GovernanceBridgeError, compile_profile_to_ring0};
use maint_governance_core::SecurityGovernanceProfileV4;

/// Compiled O(L) Kleene 3-valued URI prefix policy paired with its sealed Ring 0 `StaticPolicyDescV2`.
#[derive(Debug, Clone)]
pub struct CompiledUriPrefixPolicy {
    policy: KleenePrefixPolicy,
}

impl CompiledUriPrefixPolicy {
    #[must_use]
    pub fn compile<S: AsRef<str>>(protected_prefixes: &[S], allowed_prefixes: &[S]) -> Self {
        let style = PathStyle::for_separator('/');
        Self {
            policy: KleenePrefixPolicy::compile(protected_prefixes, allowed_prefixes, style),
        }
    }

    /// Compile both a Ring 1 `CompiledUriPrefixPolicy` (`CompactUriRadixTrie`) and a sealed Ring 0
    /// `StaticPolicyDescV2` from a single `SecurityGovernanceProfileV4` source of truth.
    pub fn compile_and_lower(
        profile: &SecurityGovernanceProfileV4,
        next_epoch: u64,
    ) -> Result<(Self, StaticPolicyDescV2), GovernanceBridgeError> {
        let (compiled, desc) = compile_profile_to_ring0(profile, next_epoch)?;
        let radix = Self::compile(
            &compiled.profile.protected_uri_prefixes,
            &compiled.profile.allowed_mutation_uri_prefixes,
        );
        Ok((radix, desc))
    }

    #[inline]
    #[must_use]
    pub fn evaluate(&self, uri: &str) -> KleeneVerdict {
        self.policy.evaluate(uri)
    }

    #[inline]
    #[must_use]
    pub fn is_protected(&self, uri: &str) -> bool {
        self.policy.is_protected(uri)
    }
}

/// Compact `BinaryFuse8` revocation/denylist prefilter (`~9 bits/entry`, zero false negatives).
#[derive(Debug, Clone)]
pub struct RevocationPrefilter {
    filter: Option<BinaryFuse8>,
}

impl RevocationPrefilter {
    pub fn build(revoked_ids: &[u64]) -> Result<Self, KernelErrorCode> {
        if revoked_ids.is_empty() {
            return Ok(Self { filter: None });
        }
        let mut keys = revoked_ids.to_vec();
        keys.sort_unstable();
        keys.dedup();
        let filter = BinaryFuse8::build_from_unique(&keys).ok_or(KernelErrorCode::QuotaExceeded)?;
        Ok(Self {
            filter: Some(filter),
        })
    }

    #[inline]
    #[must_use]
    pub fn may_be_revoked(&self, id: u64) -> bool {
        self.filter.as_ref().is_some_and(|f| f.contains(id))
    }
}

/// RFC 6962 `FlatMerkleTree` slab generating and verifying `O(log N)` audit inclusion proofs.
#[derive(Debug, Clone)]
pub struct AuditInclusionSlab {
    tree: FlatMerkleTree,
}

impl AuditInclusionSlab {
    #[must_use]
    pub fn from_raw_entries(entries: &[&[u8]]) -> Self {
        let leaves: Vec<Hash32> = entries.iter().map(|b| hash_leaf(b)).collect();
        Self {
            tree: FlatMerkleTree::from_leaves(&leaves),
        }
    }

    #[must_use]
    pub const fn root(&self) -> Hash32 {
        self.tree.root()
    }

    #[must_use]
    pub const fn leaf_count(&self) -> usize {
        self.tree.leaf_count()
    }

    #[must_use]
    pub fn prove(&self, leaf_index: usize) -> Option<MerkleInclusionProof> {
        self.tree.generate_inclusion_proof(leaf_index)
    }

    #[must_use]
    pub fn verify(raw_entry: &[u8], proof: &MerkleInclusionProof) -> bool {
        verify_inclusion_proof(raw_entry, proof)
    }
}
