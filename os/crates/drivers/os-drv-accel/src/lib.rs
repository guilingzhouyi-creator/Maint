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

pub use class_mgr::{AccelClassManager, default_accel_match_rules};
pub use gpu_sched::{GpuContextSlot, MultiEngineGpuScheduler, VirtioGpu2dEncoder};
pub use host_loop::{AccelDriverHost, AccelJobReq};
