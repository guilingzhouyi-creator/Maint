//! Cold boot-time ACPI firmware snapshot publication into Domain A Page 0 (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::constants::{
    ABI_FW_NODE_MAGIC, ABI_VERSION, KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES, SVC_FW_FLAG_READ_ONLY,
};
use os_abi::firmware_abi::{FirmwareNodeDesc, FirmwareNodeKind, KernelFirmwareSnapshot};
use os_abi::runtime_telemetry::{
    RT_ACPI_FLAG_DMAR, RT_ACPI_FLAG_MADT, RT_ACPI_FLAG_MCFG, RT_ACPI_FLAG_RSDP, RT_ACPI_FLAG_SRAT,
    RT_ACPI_FLAG_XSDT,
};
use os_arch_x86_64::acpi::AcpiDiscoveryReport;

#[cold]
#[inline(never)]
fn push_fw_node(
    dst: *mut KernelFirmwareSnapshot<KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES>,
    flags: &mut u8,
    bit_uid_kind: u32,
    sig: u32,
    base: u64,
    aux: u64,
) {
    *flags |= (bit_uid_kind & 0xFF) as u8;
    if dst.is_null() {
        return;
    }
    // SAFETY: `dst` is non-null validated Domain A HHDM WB-RAM owned by BSP at boot.
    let Some(n) = (unsafe { (*dst).alloc_boot_slot() }) else {
        return;
    };
    n.magic = ABI_FW_NODE_MAGIC;
    n.abi_version = ABI_VERSION;
    n.flags = SVC_FW_FLAG_READ_ONLY;
    n.node_uid = (bit_uid_kind >> 8) & 0xFF;
    n.node_kind = (bit_uid_kind >> 16) as u16;
    n.acpi_sig = sig.to_le_bytes();
    n.reg_base_phys = base;
    n.aux_meta = aux;
    // SAFETY: `FirmwareNodeDesc` is `#[repr(C)]` 64 B with no padding and `crc32c` at offset 60.
    n.crc32c = unsafe {
        crate::ipc::shm_io::crc32c_raw_prefix(
            core::ptr::from_ref(n).cast::<u8>(),
            core::mem::offset_of!(FirmwareNodeDesc, crc32c),
        )
    };
}

/// Populate Domain A `KernelFirmwareSnapshot<8>` from verified live ACPI 2.0 discovery tables
/// and return the bitmask `acpi_flags` (`RT_ACPI_FLAG_*`).
#[cold]
#[inline(never)]
pub fn populate_firmware_snapshot(
    acpi: &AcpiDiscoveryReport,
    fw_out: *mut KernelFirmwareSnapshot<KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES>,
) -> u8 {
    const fn pk(bit: u8, uid: u8, kind: FirmwareNodeKind) -> u32 {
        (bit as u32) | ((uid as u32) << 8) | ((kind.0 as u32) << 16)
    }
    let mut flags = u8::from(acpi.rsdp_valid) * RT_ACPI_FLAG_RSDP
        | u8::from(acpi.xsdt_valid) * RT_ACPI_FLAG_XSDT;
    if acpi.lapic_phys_base != 0 || acpi.lapic_count > 0 {
        push_fw_node(
            fw_out,
            &mut flags,
            pk(RT_ACPI_FLAG_MADT, 1, FirmwareNodeKind::SMBIOS_SYS),
            u32::from_le_bytes(*b"APIC"),
            acpi.lapic_phys_base,
            u64::from(acpi.lapic_count),
        );
    }
    if acpi.mcfg_count > 0 {
        push_fw_node(
            fw_out,
            &mut flags,
            pk(RT_ACPI_FLAG_MCFG, 2, FirmwareNodeKind::UEFI_CAPSULE),
            u32::from_le_bytes(*b"MCFG"),
            acpi.mcfg_segments[0].ecam_base_phys,
            acpi.mcfg_count as u64,
        );
    }
    if let Some(d) = acpi.dmar_info {
        let base = if d.unit_count > 0 {
            d.units[0].register_base_phys
        } else {
            0
        };
        push_fw_node(
            fw_out,
            &mut flags,
            pk(RT_ACPI_FLAG_DMAR, 3, FirmwareNodeKind::TPM2_TIS),
            u32::from_le_bytes(*b"DMAR"),
            base,
            d.unit_count as u64,
        );
    }
    if acpi.srat_present {
        push_fw_node(
            fw_out,
            &mut flags,
            pk(RT_ACPI_FLAG_SRAT, 4, FirmwareNodeKind::ACPI_THERMAL),
            u32::from_le_bytes(*b"SRAT"),
            0,
            1,
        );
    }
    if !fw_out.is_null() {
        // SAFETY: `fw_out` is non-null validated Domain A HHDM WB-RAM owned by BSP at boot.
        unsafe { (*fw_out).seal_boot_nodes(u32::from(flags)) };
    }
    flags
}
