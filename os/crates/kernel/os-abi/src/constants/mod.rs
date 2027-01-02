//! Canonical clustered `RING0_*` / `PCI_SPEC_*` SSOT constants for ABI v2.
//!
//! All cross-ring magics, boot handoff addresses, telemetry tags, domain/operation IDs,
//! open bus/driver-class IDs, loop quanta, and PCI-SIG specification constants live here.

pub mod boot;
pub use boot::console;
pub use boot::crypto_domains;
pub use boot::device;
pub use boot::display;
pub use boot::input;
pub use memory::domains;
pub use memory::firmware;
pub use memory::idl;
pub use memory::kernel;
pub use memory::magic;
pub mod memory;
pub use boot::pci_spec;
pub use boot::telemetry;
pub use memory::pipeline;
pub use memory::slots;
pub use memory::timing;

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
