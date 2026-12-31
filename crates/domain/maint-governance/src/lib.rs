//! OS-agnostic Strict Governance Kernel for Maint (Layer 1B).
//!
//! Enforces compile-time non-bypassable Policy Decision Point (PDP) authorization via sealed
//! [`GovernancePermit`] capability tokens and records every allow/deny decision into a
//! tamper-evident SHA-256 hash-chained ledger (`<out_dir>/logs/governance-decisions.jsonl`).
//! Zero OS-specific FFI dependencies — verified natively on Linux CI, Miri, and Kani.

#![forbid(unsafe_code)]

pub mod analyzer;
pub mod cedar_export;
pub mod ledger_io;
pub mod merkle;
pub mod permit;
pub mod profile_store;

/// Re-export bare-metal `#![no_std]` + `alloc` OCap Governance Kernel primitives for OS-level consumers.
pub use maint_governance_core as kernel_core;

pub use analyzer::{
    PolicyConflictFinding, PolicyConflictReport, PolicyEffect, analyze_policy_conflicts,
};
pub use cedar_export::export_cedar_policy_text;
pub use ledger_io::{
    FILE_GOVERNANCE_DECISIONS_JSONL, GovernanceChainAudit, GovernanceDecisionReceipt,
    GovernanceLedgerRepairReport, GovernanceLedgerSummary, audit_governance_ledger_and_merkle,
    compute_governance_merkle_head, flush_governance_ledger_for, governance_decisions_path,
    receipt_hash_computations_total, repair_rotate_governance_ledger,
    repair_rotate_governance_ledger_governed, shrink_governance_caches, verify_chain_only,
    verify_chain_only_with_max_rows, verify_chain_with_merkle,
    verify_chain_with_merkle_and_max_rows, verify_governance_ledger_chain,
};
pub use maint_governance_core::{
    AccessTier, CompiledGovernancePolicy, GovernanceCompileViolation, GovernanceErrorCode,
    GovernancePolicyCompiler, GovernancePresetId, IdempotencyLedger, IdempotencyLookup,
    IdempotencyLookupRef, KernelConsumedReceipt, SecurityGovernanceProfile, Severity,
    check_anti_downgrade, check_anti_downgrade_compiled, compute_profile_fingerprint,
    scoped_idempotency_key,
};
pub use merkle::{
    FlatMerkleTree, Hash32, IncrementalMerkleAcc, MerkleInclusionProof, MerkleProofStep,
    MerkleTreeHead, generate_inclusion_proof, generate_inclusion_proofs_batch, hash_leaf,
    hash_node, hash32_to_hex, merkle_root_from_leaves, verify_inclusion_proof,
};
pub use permit::{
    ApprovalFlags, BlastRadiusBudget, ConsumedPermitReceipt, GENESIS_HASH, GovernanceKernel,
    GovernancePermit, GovernanceRequest, MAX_DELEGATION_DEPTH, OcapAuthorizationMeta,
    PrincipalContext, PrincipalKind, canonical_args_sha256, check_precondition_etag_matches,
    unconsumed_dropped_count,
};
pub use profile_store::{
    GovernanceProfileApplyOutcome, GovernanceProfileInspectView, GovernanceProfileStore,
    StoredGovernanceProfileSnapshot, clear_compiled_profile_cache,
};
