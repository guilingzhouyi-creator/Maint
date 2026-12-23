//! `os-drv-display`: Isolated CPL3 Display Scanout Driver Domain (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, zero font/glyph logic, depends strictly on `os-abi`).

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod class_mgr;
pub mod dirty_rect;
pub mod host_loop;
pub mod surface;

pub use class_mgr::{DisplayClassManager, default_display_match_rules};
pub use dirty_rect::DamageCoalescer;
pub use host_loop::{DisplayDamageReq, DisplayDriverHost};
pub use surface::{ScanoutBlitPort, ShadowFramebuffer};

/// Declarative capability manifest for the Tier 1 isolated display scanout driver domain.
pub const DISPLAY_DRIVER_MANIFEST: os_drv_core::DriverCapabilityManifest =
    os_drv_core::DriverCapabilityManifest {
        class_id: os_abi::device_abi::DriverClassId::DISPLAY,
        bus_kind: os_abi::device_abi::BusKind::VIRTIO_MMIO,
        abi_version: os_abi::constants::ABI_VERSION,
        max_queue_depth: 32,
        max_dma_windows: 4,
        required_grant_flags: os_abi::driver_grant::DRIVER_GRANT_FLAG_HAS_MMIO,
        coherency: os_drv_core::DmaCoherencyPolicy::HardwareCoherent,
        supports_polling: true,
        supports_irq: false,
        poll_spins_budget: 4,
        driver_name: "os-drv-display",
    };
