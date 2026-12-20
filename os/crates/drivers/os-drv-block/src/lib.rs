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

pub mod block_domain;
pub mod class_mgr;
pub mod host_loop;
pub mod io_request;
pub mod virtio_blk;
pub mod virtio_spec;

pub use block_domain::{DriverBlockIoReq, IsolatedBlockDomain};
pub use class_mgr::{BlockClassManager, default_block_match_rules};
pub use host_loop::BlockDriverHost;
pub use io_request::{IoRequestSlot, IoRequestTable};
pub use virtio_blk::VirtioBlkModernTransport;
pub use virtio_spec::{
    VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_DEVICE_BLK_MODERN, VIRTIO_PCI_DEVICE_BLK_TRANSITIONAL,
    VIRTIO_PCI_VENDOR_ID, VIRTQ_MIN_DMA_BYTES, VIRTQ_QUEUE_SIZE, VirtioBlkBarLayout,
};
