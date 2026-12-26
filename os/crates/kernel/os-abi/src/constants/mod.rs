//! Canonical clustered `RING0_*` / `PCI_SPEC_*` SSOT constants for ABI v2.
//!
//! All cross-ring magics, boot handoff addresses, telemetry tags, domain/operation IDs,
//! open bus/driver-class IDs, loop quanta, and PCI-SIG specification constants live here.

pub mod boot;
pub mod console;
pub mod crypto_domains;
pub mod device;
pub mod display;
pub mod domains;
pub mod firmware;
pub mod idl;
pub mod input;
pub mod kernel;
pub mod magic;
pub mod memory;
pub mod pci_spec;
pub mod pipeline;
pub mod slots;
pub mod telemetry;
pub mod timing;

/// Strict ABI version (single canonical wire version, no legacy aliases).
pub const ABI_VERSION: u16 = 2;

pub use boot::*;
pub use console::*;
pub use crypto_domains::*;
pub use device::*;
pub use display::*;
pub use domains::*;
pub use firmware::*;
pub use idl::*;
pub use input::*;
pub use kernel::*;
pub use magic::*;
pub use memory::*;
pub use pci_spec::*;
pub use pipeline::*;
pub use slots::*;
pub use telemetry::*;
pub use timing::*;
