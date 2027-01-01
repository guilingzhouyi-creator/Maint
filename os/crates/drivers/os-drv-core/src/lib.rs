//! Zero-heap, `#![forbid(unsafe_code)]` Driver Adapter SDK for isolated Tier 1 drivers.
//!
//! Provides portable MMIO/DMA/IRQ trait ports, adaptive NAPI poll/IRQ moderation,
//! bounded IOMMU IOVA grant validation, and the generic [`DriverAdapterHost`] engine
//! integrating `os_abi::DriverHostPort` with `os_abi::circuit_breaker::CircuitBreakerCell`.

#![no_std]
#![forbid(unsafe_code)]

pub use host_engine::dma_guard;
pub mod host_engine;
pub use host_engine::moderation_sub as moderation;
pub use host_engine::traits;

pub use dma_guard::DmaWindowGuard;
pub use host_engine::{DriverAdapterHost, DriverTelemetrySnapshot};
pub use moderation::InterruptModerationController;
pub use os_abi::passthrough_abi::DmaWindowTable;
pub use traits::{
    DmaCoherencyPolicy, DmaTransferPort, DriverCapabilityManifest, HardwareDriverAdapter,
    IrqDispatcherPort, MmioRegisterPort, virtio_modern,
};
