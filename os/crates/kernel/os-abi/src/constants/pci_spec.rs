//! Pure PCI-SIG standard configuration-space offsets, class codes, and capability IDs.
//!
//! Strictly specification-level constants ONLY — NEVER product-specific vendor/device IDs.

pub const PCI_SPEC_VENDOR_INVALID: u16 = 0xFFFF;
pub const PCI_SPEC_ECAM_FUNC_BYTES: usize = 4096;
pub const PCI_SPEC_STD_HEADER_BYTES: usize = 256;

// Standard Type 0 / Type 1 PCI configuration header offsets.
pub const PCI_SPEC_CFG_VENDOR_ID: usize = 0x00;
pub const PCI_SPEC_CFG_DEVICE_ID: usize = 0x02;
pub const PCI_SPEC_CFG_COMMAND: usize = 0x04;
pub const PCI_SPEC_CFG_STATUS: usize = 0x06;
pub const PCI_SPEC_CFG_REV_CLASS: usize = 0x08;
pub const PCI_SPEC_CFG_HEADER_TYPE: usize = 0x0E;
pub const PCI_SPEC_CFG_BAR0: usize = 0x10;
pub const PCI_SPEC_CFG_BRIDGE_BUS_NUMS: usize = 0x18;
pub const PCI_SPEC_CFG_CAP_PTR: usize = 0x34;
pub const PCI_SPEC_CFG_IRQ_LINE: usize = 0x3C;

pub const PCI_SPEC_CMD_MEM_SPACE: u16 = 1 << 1;
pub const PCI_SPEC_CMD_BUS_MASTER: u16 = 1 << 2;
pub const PCI_SPEC_CMD_INTX_DISABLE: u16 = 1 << 10;
pub const PCI_SPEC_STATUS_CAP_LIST: u16 = 1 << 4;
pub const PCI_SPEC_HEADER_TYPE_MASK: u8 = 0x7F;
pub const PCI_SPEC_HEADER_TYPE_BRIDGE: u8 = 0x01;
pub const PCI_SPEC_HEADER_MULTIFUNC: u8 = 1 << 7;
pub const PCI_SPEC_BAR_IS_IO: u32 = 1 << 0;
pub const PCI_SPEC_BAR_TYPE_64BIT: u32 = 0x04;
pub const PCI_SPEC_BAR_MEM_ADDR_MASK: u32 = 0xFFFF_FFF0;
pub const PCI_SPEC_MAX_CAP_HOPS: u8 = 48;

// PCI-SIG standard capability & extended capability IDs.
pub const PCI_SPEC_CAP_ID_VENDOR: u8 = 0x09;
pub const PCI_SPEC_CAP_ID_PCIE: u8 = 0x10;
pub const PCI_SPEC_CAP_ID_MSIX: u8 = 0x11;
pub const PCI_SPEC_ECAP_BASE: usize = 0x100;
pub const PCI_SPEC_ECAP_ID_ACS: u16 = 0x000D;
pub const PCI_SPEC_ECAP_ID_SRIOV: u16 = 0x0010;
pub const PCI_SPEC_ECAP_ID_PASID: u16 = 0x001B;

// PCI-SIG standard base class / subclass / prog-if codes.
pub const PCI_SPEC_CLASS_MASS_STORAGE: u8 = 0x01;
pub const PCI_SPEC_SUBCLASS_NVME: u8 = 0x08;
pub const PCI_SPEC_PROGIF_NVME: u8 = 0x02;
pub const PCI_SPEC_CLASS_NETWORK: u8 = 0x02;
pub const PCI_SPEC_CLASS_DISPLAY: u8 = 0x03;
pub const PCI_SPEC_CLASS_INPUT: u8 = 0x09;
pub const PCI_SPEC_CLASS_PROCESSING_ACCEL: u8 = 0x12;
