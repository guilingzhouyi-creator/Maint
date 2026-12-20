//! Centralized firmware table signatures, node kinds, and standard declarative compat hashes.
//!
//! Strictly specification-level ACPI/SMBIOS/TPM2/VirtIO identifiers — zero product hardcoding.

pub const ACPI_SDT_HEADER_BYTES: usize = 36;
pub const ACPI_SIG_XSDT: &[u8; 4] = b"XSDT";
pub const ACPI_SIG_MADT: &[u8; 4] = b"APIC";
pub const ACPI_SIG_MCFG: &[u8; 4] = b"MCFG";
pub const ACPI_SIG_DMAR: &[u8; 4] = b"DMAR";
pub const ACPI_SIG_SRAT: &[u8; 4] = b"SRAT";
pub const ACPI_SIG_FADT: &[u8; 4] = b"FACP";
pub const ACPI_SIG_HPET: &[u8; 4] = b"HPET";
pub const ACPI_SIG_TPM2: &[u8; 4] = b"TPM2";

/// Open firmware node kind identifiers (`0x8000..=0xFFFF` reserved for external firmware classes).
pub const SVC_FW_NODE_ACPI_THERMAL: u16 = 1;
pub const SVC_FW_NODE_ACPI_POWER: u16 = 2;
pub const SVC_FW_NODE_SMBIOS_SYS: u16 = 3;
pub const SVC_FW_NODE_TPM2_TIS: u16 = 4;
pub const SVC_FW_NODE_UEFI_CAPSULE: u16 = 5;
pub const SVC_FW_NODE_HPET_TIMER: u16 = 6;
pub const SVC_FW_NODE_EXT_BASE: u16 = 0x8000;

/// Firmware node descriptor flags (`FirmwareNodeDescV2::flags`).
pub const SVC_FW_FLAG_READ_ONLY: u16 = 1 << 0;
pub const SVC_FW_FLAG_REQUIRES_ATTEST: u16 = 1 << 1;
pub const SVC_FW_FLAG_NON_TCB_DELEGABLE: u16 = 1 << 2;
pub const SVC_FW_FLAG_ALL: u16 = 0x0007;

/// Standard declarative compatibility hashes (`DriverMatchRuleV2::compat_hash`, data not enum).
pub const SVC_COMPAT_VIRTIO_BLK: u64 = 0x7669_7274_696F_626C;
pub const SVC_COMPAT_ACPI_THERMAL: u64 = 0x6163_7069_7468_726D;
pub const SVC_COMPAT_ACPI_POWER: u64 = 0x6163_7069_706F_7772;
pub const SVC_COMPAT_SMBIOS_SYS: u64 = 0x736D_6269_6F73_7379;
pub const SVC_COMPAT_TPM2_TIS: u64 = 0x7470_6D32_7469_7330;
pub const SVC_COMPAT_UEFI_CAPSULE: u64 = 0x7565_6669_6361_7073;
