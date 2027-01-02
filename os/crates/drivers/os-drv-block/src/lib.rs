//! `os-drv-block`: Isolated CPL3 Ring 1 Block Storage Driver Domain (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, depends strictly on `os-abi`).
//!
//! Provides:
//! - `IsolatedBlockDomain`: zero-heap SoA `DmaWindowTable<16>` IOMMU DMA enforcement + P0/P1 passthrough binding
//! - `BlockClassManager`: open `DriverClassManagerPort` (`DriverClassId::BLOCK`) backed by `BoundDeviceTable`
//! - `BlockDriverHost`: hybrid adaptive short-poll -> IRQ `DriverHostPort` backed by `FixedRing`

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub use nvme::host_loop;
pub use nvme_async::class_mgr;
pub use nvme_async::io_request;
pub use virtio_blk::block_domain;
pub mod nvme;
mod nvme_async;
pub use virtio_blk::nvme_spec;
pub mod virtio_blk;
pub use nvme::virtio_spec;

pub use block_domain::{DriverBlockIoReq, IsolatedBlockDomain};
pub use class_mgr::{BlockClassManager, default_block_match_rules};
pub use host_loop::BlockDriverHost;
pub use io_request::{IoRequestSlot, IoRequestTable};
pub use nvme::NvmePciTransport;
pub use nvme_spec::{
    NVME_MIN_BAR_BYTES, NVME_MIN_DMA_BYTES, NVME_PCI_CLASS_CODE, NVME_QUEUE_DEPTH,
};
pub use virtio_blk::VirtioBlkModernTransport;
pub use virtio_spec::{
    VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_DEVICE_BLK_MODERN, VIRTIO_PCI_DEVICE_BLK_TRANSITIONAL,
    VIRTIO_PCI_VENDOR_ID, VIRTQ_MIN_DMA_BYTES, VIRTQ_QUEUE_SIZE, VirtioBlkBarLayout,
};

/// Declarative capability manifest for the Tier 1 isolated block driver domain.
pub const BLOCK_DRIVER_MANIFEST: os_drv_core::DriverCapabilityManifest =
    os_drv_core::DriverCapabilityManifest {
        class_id: os_abi::device_abi::DriverClassId::BLOCK,
        bus_kind: os_abi::device_abi::BusKind::PCIE_ECAM,
        abi_version: os_abi::constants::ABI_VERSION,
        max_queue_depth: 32,
        max_dma_windows: 16,
        required_grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_HAS_MMIO
            | os_abi::driver_grant::DRIVER_GRANT_FLAG_HAS_DMA,
        coherency: os_drv_core::DmaCoherencyPolicy::HardwareCoherent,
        supports_polling: true,
        supports_irq: true,
        poll_spins_budget: os_abi::constants::DRV_BLOCK_POLL_SPINS,
        driver_name: "os-drv-block",
    };
