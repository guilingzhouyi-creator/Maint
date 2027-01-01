//! `os-drv-accel`: Isolated CPL3 Ring 1 Accelerator/GPU PASID Driver Domain (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, depends strictly on `os-abi`).
//!
//! Uses strictly PCI-SIG standard class codes (`PCI_SPEC_CLASS_PROCESSING_ACCEL`,
//! `PCI_SPEC_CLASS_DISPLAY`) and executes zero-syscall CPL3 doorbell submissions guarded by
//! `DriverPassthroughGrant` + `TimelineFence` + `ActiveOnly` TDR hang poison.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod class_mgr;
pub mod gpu_sched;
pub mod host_loop;
mod virtio_gpu_cursor;
pub mod virtio_gpu_modern;
mod virtio_gpu_regs;

pub use class_mgr::{AccelClassManager, default_accel_match_rules};
pub use gpu_sched::{GpuContextSlot, MultiEngineGpuScheduler, VirtioGpu2dEncoder};
pub use host_loop::{AccelDriverHost, AccelJobReq};
pub use virtio_gpu_modern::{
    VIRTIO_GPU_DMA_BYTES, VirtioGpuBarLayout, VirtioGpuDisplayInfo, VirtioGpuModernTransport,
};

/// Declarative capability manifest for the Tier 1 isolated GPU/accelerator driver domain.
pub const ACCEL_DRIVER_MANIFEST: os_drv_core::DriverCapabilityManifest =
    os_drv_core::DriverCapabilityManifest {
        class_id: os_abi::device_abi::DriverClassId::ACCEL,
        bus_kind: os_abi::device_abi::BusKind::PCIE_ECAM,
        abi_version: os_abi::constants::ABI_VERSION,
        max_queue_depth: 32,
        max_dma_windows: 16,
        required_grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_HAS_MMIO
            | os_abi::driver_grant::DRIVER_GRANT_FLAG_HAS_DMA,
        coherency: os_drv_core::DmaCoherencyPolicy::HardwareCoherent,
        supports_polling: true,
        supports_irq: true,
        poll_spins_budget: 8,
        driver_name: "os-drv-accel",
    };
