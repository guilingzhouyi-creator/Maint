//! `os-drv-platform`: Isolated CPL3 Ring 1 Non-TCB Firmware & Platform Driver Domain
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, depends strictly on `os-abi`).
//!
//! Reference Open Driver Class Manager #3 (`DriverClassId::FIRMWARE_PLATFORM`), managing
//! non-TCB platform firmware nodes exported read-only by Ring 0 via `FirmwareNodeDescV2`:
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
