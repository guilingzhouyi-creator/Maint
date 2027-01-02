//! `os-svc-governance`: CPL3 Ring 1 Governance Kernel service (`#![no_std]` + `alloc`,
//! `#![forbid(unsafe_code)]`, strictly architecture-neutral).
//!
//! Reuses the production OS-agnostic governance core crates (`maint-primitives`,
//! `maint-data-core`, `maint-governance-core`) strictly one-way and read-only as the new OS's
//! Ring 1 Governance Kernel:
//! - Policy compilation & monotonic anti-downgrade lowering (`SecurityGovernanceProfileV4` ->
//!   sealed `os_abi::StaticPolicyDesc`)
//! - Content-addressed object metadata bridge (`maint_data_core::ObjectMetaV1` <->
//!   `os_abi::ZnsObjectZoneHint`)
//! - 7-step durable-commit-before-ACK RFC 6962 Merkle audit sealer backed by
//!   `maint_governance_core::merkle::IncrementalMerkleAcc`

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

#[cfg(feature = "alloc-bridge")]
extern crate alloc;

pub use audit_seal::audit_merkle;
pub use policy_bridge::async_approval;
pub use radix_bridge::approval_channel;
pub mod audit_seal;
pub use audit_seal::dev_policy;
pub use policy_bridge::client_watchdog;
pub use policy_bridge::loop_engine;
#[cfg(feature = "alloc-bridge")]
pub use radix_bridge::meta_bridge;
pub mod policy_bridge;
pub mod radix_bridge;
pub use radix_bridge::render_watchdog;

pub use approval_channel::{
    ConsumedApprovalPermit, Ring1ApprovalChannel, StageApprovalSpec, StagedApprovalIntent,
};
pub use async_approval::{
    ASYNC_APPROVAL_QUEUE_CAP, AsyncApprovalDecision, AsyncApprovalEntry, AsyncApprovalState,
    PendingAsyncApprovalQueue, StateObjectRef,
};
pub use audit_merkle::{
    AuditAckReceipt, AuditCommitOutcome, DurableAuditSinkPort, Ring1AuditMerkleBridge,
};
pub use client_watchdog::ClientWatchdogTable;
pub use dev_policy::{
    DENY_REASON_ACS_REQUIRED, DENY_REASON_DMA_BUDGET_EXCEEDED, DENY_REASON_IMAGE_HASH_DENIED,
    DENY_REASON_NO_POLICY_RULE, DENY_REASON_NONE, DENY_REASON_PASID_DENIED,
    DENY_REASON_STALE_POLICY_EPOCH, DeviceClassPolicyRule, DevicePolicyAdmission,
    default_fw_platform_policy_rule,
};
pub use loop_engine::{GovAuditLoop, GovAuditTickReport};
#[cfg(feature = "alloc-bridge")]
pub use meta_bridge::{
    apply_zns_hint_to_meta, object_meta_to_zns_hint, verify_meta_hint_consistency,
};
pub use os_abi::{
    AbSlotTrack, AbTrackPhase, AbUpgradeFsm, BootCheckOutcome, OsVersionDesc, SemVerPacked,
    SignedUpgradeManifest, TerminalVersionDesc, UPGRADE_DEFAULT_BOOT_BUDGET,
    UPGRADE_REQUIRED_HEALTH_MASK, UPGRADE_STATE_VAULT_OBJ_ID, UpgradeKeyRing, UpgradeKeySlot,
    UpgradeTargetKind, VersionCompatReason, VersionCompatVerdict, negotiate_os_terminal_compat,
};
#[cfg(feature = "alloc-bridge")]
pub use policy_bridge::{
    GovernanceBridgeError, compile_profile_to_ring0, verify_anti_downgrade_dual,
};
#[cfg(feature = "alloc-bridge")]
pub use radix_bridge::{AuditInclusionSlab, CompiledUriPrefixPolicy, RevocationPrefilter};
pub use render_watchdog::{
    RenderLivenessWatchdog, RenderWatchdogConfig, RenderWatchdogDirective, RenderWatchdogStats,
};
