//! Bare-metal `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` OCap Governance Kernel.
//!
//! Designed for both userspace hosts (`maint-governance`) and isolated microkernel
//! Global-MCP runtimes (`x86_64-unknown-none`) with zero filesystem, OS, or PTY dependencies.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod merkle;
pub mod pdp;
pub mod profile;

pub use maint_primitives::{AccessTier, Severity};
pub use merkle::{
    FlatMerkleTree, Hash32, IncrementalMerkleAcc, MerkleInclusionProof, MerkleProofStep,
    MerkleTreeHead, generate_inclusion_proof, generate_inclusion_proofs_batch, hash_leaf,
    hash_node, hash32_to_hex, largest_pow2_lt, merkle_root_from_leaves, verify_inclusion_proof,
};
pub use pdp::{
    ApprovalFlags, BlastRadiusBudget, CapBinding, CapRevocationCheckPort, FixedRingNumericLedger,
    GENESIS_HASH, GovernanceErrorCode, GovernanceLedgerPort, IdempotencyLedger, IdempotencyLookup,
    IdempotencyLookupRef, KernelConsumedReceipt, KernelDecisionReceipt, KernelGovernanceError,
    KernelGovernancePdp, KernelPermit, KernelPolicyDenial, KernelPolicyPort,
    KernelReceiptHashFields, KernelRequest, MAX_DELEGATION_DEPTH, MemoryGovernanceLedger,
    MonotonicClockPort, NumericKernelPermit, NumericKernelRequest, NumericLedgerPort,
    NumericOcapMeta, NumericReceiptRecord, OcapRequestMeta, PolicyEffect, PrincipalContext,
    PrincipalKind, StaticClock, canonical_args_sha256, check_dry_run_plan_gate,
    check_mutation_approval_gate, check_precondition_etag_hash_matches,
    check_precondition_etag_matches, compute_kernel_receipt_digest, compute_kernel_receipt_hash,
    permit::unconsumed_dropped_count, scoped_idempotency_key, uri_within_prefix,
};
pub use profile::{
    CompiledGovernancePolicy, GovernanceCompileViolation, GovernancePolicyCompiler,
    GovernancePresetId, NamespacePolicyRuleV1, PolicyChangeVerdict, PrincipalCeilingRuleV1,
    SecurityGovernanceProfile, check_anti_downgrade, check_anti_downgrade_compiled,
    compute_profile_fingerprint,
};

/// Temporary cross-workspace alias preserved strictly for the isolated `os/` workspace
/// (`os-svc-governance`) until its parallel branch adopts [`SecurityGovernanceProfile`].
pub type SecurityGovernanceProfileV4 = SecurityGovernanceProfile;
