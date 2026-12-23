//! PCIe ECAM configuration discovery & restricted Command-register control (`#![no_std]`).

pub mod ecam;
pub mod ecam_ctrl;
pub mod enumerator;

pub use ecam::{
    EcamReadWindow, McfgBusScanner, PciEcamReadPort, PcieExtCaps, PcieParsedFunction,
    decode_msix_cap, decode_pcie_acs_cap, encode_bdf, parse_pcie_config_function,
    scan_mcfg_segment_readonly, walk_pcie_ecaps_port,
};
pub use ecam_ctrl::{EcamControlWindow, PciVendorCapInfo, read_bar64_phys, scan_pci_vendor_caps};
pub use enumerator::{EcamTopologyEnumerator, scan_mcfg_segment_with_dmar};
