//! `os-drv-platform`: Isolated CPL3 Ring 1 Non-TCB Firmware & Platform Driver Domain
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, depends strictly on `os-abi`).
//!
//! Reference Open Driver Class Manager #3 (`DriverClassId::FIRMWARE_PLATFORM`), managing
//! non-TCB platform firmware nodes exported read-only by Ring 0 via `FirmwareNodeDesc`:
//! ACPI Thermal/Power telemetry, SMBIOS inventory, TPM2 attestation proxy, and UEFI Capsule
//! staging — strictly in `PassthroughMode::KernelMediated` / `PreAuthBatch` with ZERO Ring 0
//! privilege and ZERO direct register writes.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod class_mgr;
pub mod host_loop;

pub use class_mgr::{PlatformClassManager, default_fw_platform_match_rules};
pub use host_loop::{FirmwarePlatformReq, PlatformDriverHost, PlatformOpId};

/// Declarative capability manifest for the Tier 1 non-TCB firmware & platform driver domain.
pub const PLATFORM_DRIVER_MANIFEST: os_drv_core::DriverCapabilityManifest =
    os_drv_core::DriverCapabilityManifest {
        class_id: os_abi::device_abi::DriverClassId::FIRMWARE_PLATFORM,
        bus_kind: os_abi::device_abi::BusKind::ACPI_PLATFORM,
        abi_version: os_abi::constants::ABI_VERSION,
        max_queue_depth: 16,
        max_dma_windows: 0,
        required_grant_flags: 0,
        coherency: os_drv_core::DmaCoherencyPolicy::HardwareCoherent,
        supports_polling: true,
        supports_irq: false,
        poll_spins_budget: 2,
        driver_name: "os-drv-platform",
    };
