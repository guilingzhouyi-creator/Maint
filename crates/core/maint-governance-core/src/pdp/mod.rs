//! `#![no_std]` + `alloc` OCap Governance Kernel Policy Decision Point (PDP),
//! modularized into high-cohesion submodules (`<= 415` lines each) for AI-agent auditability.

pub mod errors;
pub mod evaluate;
pub mod idempotency;
pub mod ledger;
pub mod numeric_pdp;
pub mod permit;
pub mod types;

pub use errors::{GovernanceErrorCode, KernelGovernanceError, KernelPolicyDenial};
pub use evaluate::{KernelGovernancePdp, KernelRequest, OcapRequestMeta};
pub use idempotency::{IdempotencyLedger, IdempotencyLookup, IdempotencyLookupRef};
pub use ledger::{
    DEFAULT_MEMORY_LEDGER_CAPACITY, FixedRingNumericLedger, GovernanceLedgerPort,
    KernelConsumedReceipt, KernelDecisionReceipt, KernelReceiptHashFields, MemoryGovernanceLedger,
    NumericLedgerPort, NumericReceiptRecord, compute_kernel_receipt_digest,
    compute_kernel_receipt_hash,
};
pub use maint_primitives::AccessTier;
pub use numeric_pdp::{NumericKernelPermit, NumericKernelRequest, NumericOcapMeta};
pub use permit::KernelPermit;
pub use types::{
    ApprovalFlags, BlastRadiusBudget, CapBinding, CapRevocationCheckPort,
    DEFAULT_KERNEL_PERMIT_TTL_SEC, GENESIS_HASH, KernelPolicyPort, MAX_DELEGATION_DEPTH,
    MonotonicClockPort, PolicyEffect, PrincipalContext, PrincipalKind, StaticClock,
    canonical_args_sha256, check_dry_run_plan_gate, check_mutation_approval_gate,
    check_precondition_etag_hash_matches, check_precondition_etag_matches, scoped_idempotency_key,
    uri_within_prefix,
};
