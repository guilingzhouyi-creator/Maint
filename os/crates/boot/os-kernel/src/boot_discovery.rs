//! Boot-time usable RAM zone selection and live ACPI MCFG PCIe ECAM inventory discovery
//! (`#![cfg(target_os = "none")]`, cold path).

#![cfg(target_os = "none")]

use os_abi::boot::MemoryMapEntryV2;
use os_abi::boot_info::KernelBootInfoV2;
use os_abi::constants::{
    ABI_PAGE_BYTES, BUS_KIND_ACPI_PLATFORM, BUS_KIND_FIRMWARE_TABLE, KERN_MEM_TYPE_USABLE,
};
use os_abi::device_abi::DeviceDescV2;
use os_abi::display_abi::BootFramebufferDescV2;
use os_arch_x86_64::acpi::AcpiDiscoveryReport;
use os_arch_x86_64::pci::{EcamReadWindow, scan_mcfg_segment_readonly};

pub const HHDM_MAPPED_PHYS_LIMIT: u64 = 4u64 << 30;

/// Scan validated UEFI `MemoryMapEntryV2` entries to total usable RAM pages and select a
/// safe physical frame range above 16 MiB (falling back to 2 MiB) for Ring 0 page/VT-d tables.
#[cold]
#[inline(never)]
pub fn scan_usable_mem(boot_info: &KernelBootInfoV2) -> (u64, u64, u64) {
    let count = (boot_info.mem_map_entries as usize).min(64);
    let ptr = boot_info
        .hhdm_offset
        .wrapping_add(boot_info.mem_map_phys_addr) as *const MemoryMapEntryV2;
    let (mut total, mut z_base, mut z_end, mut fb_base, mut fb_end) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let page = ABI_PAGE_BYTES as u64;
    for i in 0..count {
        // SAFETY: `os-boot-uefi` copied `count <= 64` validated entries into HHDM `mem_map_phys_addr`.
        let entry = unsafe { core::ptr::read_volatile(ptr.add(i)) };
        if entry.validate().is_ok() && entry.mem_type == KERN_MEM_TYPE_USABLE {
            total = total.saturating_add(entry.len_bytes / page);
            let Some(raw_end) = entry.base_phys.checked_add(entry.len_bytes) else {
                continue;
            };
            let end = raw_end.min(HHDM_MAPPED_PHYS_LIMIT) & !(page - 1);
            let s16 = (entry.base_phys.max(16 << 20).saturating_add(page - 1)) & !(page - 1);
            if z_base == 0 && end >= s16.saturating_add(64 * page) {
                (z_base, z_end) = (s16, end);
            }
            let s2 = (entry.base_phys.max(2 << 20).saturating_add(page - 1)) & !(page - 1);
            if fb_base == 0 && end >= s2.saturating_add(64 * page) {
                (fb_base, fb_end) = (s2, end);
            }
        }
    }
    if z_base != 0 {
        (total, z_base, z_end)
    } else {
        (total, fb_base, fb_end)
    }
}

/// Populate Ring 0 read-only hardware inventory from platform devices and live ACPI MCFG PCIe scan.
#[cold]
#[inline(never)]
pub fn discover_platform_and_pcie(
    boot_info: &KernelBootInfoV2,
    fb_desc: Option<BootFramebufferDescV2>,
    acpi: &AcpiDiscoveryReport,
    out: &mut [DeviceDescV2; 16],
) -> (usize, u16, usize) {
    let mut dev_count = 0usize;
    let mut online_count = 0u16;
    out[dev_count] = DeviceDescV2 {
        device_uid: 1,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        bus_addr_bdf: 1,
        class_code: 0x07,
        subclass: 0x00,
        bar0_phys: 0x3F8,
        bar0_len: 8,
        ..DeviceDescV2::empty()
    }
    .seal();
    dev_count += 1;
    online_count += 1;
    if let Some(fb) = fb_desc {
        out[dev_count] = DeviceDescV2 {
            device_uid: 2,
            bus_kind: BUS_KIND_FIRMWARE_TABLE,
            bus_addr_bdf: 2,
            class_code: 0x03,
            subclass: 0x00,
            bar0_phys: fb.phys_base,
            bar0_len: fb.size_bytes.min(u64::from(u32::MAX)) as u32,
            ..DeviceDescV2::empty()
        }
        .seal();
        dev_count += 1;
        online_count += 1;
    }
    let mut pcie_found = 0usize;
    for seg in acpi.mcfg_segments.iter().take(acpi.mcfg_count) {
        let bus_span = u64::from(seg.end_bus.saturating_sub(seg.start_bus)) + 1;
        let ecam_bytes = bus_span << 20;
        let Some(ecam_end) = seg.ecam_base_phys.checked_add(ecam_bytes) else {
            continue;
        };
        if ecam_end > HHDM_MAPPED_PHYS_LIMIT || dev_count >= out.len() {
            continue;
        }
        let Ok(win) = EcamReadWindow::new(boot_info.hhdm_offset, *seg) else {
            continue;
        };
        let start_uid = (dev_count as u32) + 1;
        if let Ok(n) = scan_mcfg_segment_readonly(
            &win,
            *seg,
            0,
            acpi.dmar_present,
            start_uid,
            &mut out[dev_count..],
        ) {
            dev_count = dev_count.saturating_add(n);
            pcie_found = pcie_found.saturating_add(n);
        }
    }
    (dev_count, online_count, pcie_found)
}
