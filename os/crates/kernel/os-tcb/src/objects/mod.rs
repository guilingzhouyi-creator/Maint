//! Kernel object models: VSpace/ArchPort, IOMMU, IRQ, MCS budget/scheduling contexts,
//! caller grant regions, affine hardware tokens, and SHM rings.

pub use driver_port::affine_tokens;
pub use driver_port::atomic_guard;
pub use passthrough::accel_port;
pub mod budget;
pub use budget::display_input;
pub use vspace::caller_grant;
pub use vspace::device_inventory;
pub mod driver_port;
pub use iommu::firmware_inventory;
pub use iommu::fixed_buf;
pub mod iommu;
pub use passthrough::irq;
pub mod passthrough;
pub use budget::shm;
pub mod vspace;

pub use accel_port::{AccelAuthorityTable, AccelQuarantineReport};
pub use affine_tokens::{
    DmaGrantToken, IrqToken, PassthroughDoorbellToken, ReplyToken, SurfaceLeaseToken,
    unacked_irq_drops, unconsumed_reply_drops, unreleased_dma_drops, unreleased_doorbell_drops,
    unreleased_surface_lease_drops,
};
pub use atomic_guard::{
    AtomicContextGuard, TlbShootdownLease, assert_may_block, atomic_block_violations,
    atomic_context_depth, is_in_atomic_context, quarantined_tlb_leases, unacked_tlb_lease_drops,
};
pub use budget::{BudgetContext, MAX_IPC_DONATION_DEPTH, SchedulingContext};
pub use caller_grant::{CallerGrantEntry, CallerGrantRegion};
pub use device_inventory::DeviceInventoryTable;
pub use display_input::{DisplaySurfaceTable, InputFocusRouter};
pub use driver_port::{DriverAuthorityTable, DriverQuarantineReport, IrqForwardOutcome};
pub use firmware_inventory::FirmwareInventoryTable;
pub use fixed_buf::FixedBufTable;
pub use iommu::{DmaQuarantineReason, DmaRevoke5StepFsm, DmaRevokeStep, IommuDomain};
pub use irq::IrqCapability;
pub use passthrough::DriverPassthroughTable;
pub use shm::ShmRingBinding;
pub use vspace::{BatchUnmapReport, MapEntry, MapState, VSpace};
