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
use os_arch_x86_64::pci::{
    EcamReadWindow, PciVendorCapInfo, scan_mcfg_segment_readonly, scan_pci_vendor_caps,
};

pub const HHDM_MAPPED_PHYS_LIMIT: u64 = 4u64 << 30;

#[cold]
#[inline(never)]
fn pick_range(base: u64, end: u64, min: u64, need: u64) -> Option<u64> {
    let p = ABI_PAGE_BYTES as u64;
    let s = (base.max(min).saturating_add(p - 1)) & !(p - 1);
    (end >= s.saturating_add(need)).then_some(s)
}

/// Scan validated UEFI `MemoryMapEntryV2` entries in one pass to total usable RAM pages, select
/// a Ring 0 frame range above 16 MiB (fallback 2 MiB), and dynamically pick a `< 1 MiB` AP page.
#[cold]
#[inline(never)]
pub fn scan_usable_mem(boot_info: &KernelBootInfoV2) -> (u64, u64, u64, u64) {
    let count = (boot_info.mem_map_entries as usize).min(64);
    let ptr = boot_info
        .hhdm_offset
        .wrapping_add(boot_info.mem_map_phys_addr) as *const MemoryMapEntryV2;
    let (mut total, mut z_base, mut z_end, mut fb_base, mut fb_end) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut tramp_pref, mut tramp_fb) = (0u64, 0u64);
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
            let low_end = raw_end.min(0x0009_0000) & !(page - 1);
            if tramp_pref == 0
                && let Some(s) = pick_range(entry.base_phys, low_end, 0x10000, page)
            {
                tramp_pref = s;
            }
            if tramp_fb == 0
                && let Some(s) = pick_range(entry.base_phys, low_end, 0x8000, page)
            {
                tramp_fb = s;
            }
            if z_base == 0
                && let Some(s) = pick_range(entry.base_phys, end, 16 << 20, 64 * page)
            {
                (z_base, z_end) = (s, end);
            }
            if fb_base == 0
                && let Some(s) = pick_range(entry.base_phys, end, 2 << 20, 64 * page)
            {
                (fb_base, fb_end) = (s, end);
            }
        }
    }
    let tramp = if tramp_pref != 0 {
        tramp_pref
    } else {
        tramp_fb
    };
    if z_base != 0 {
        (total, z_base, z_end, tramp)
    } else {
        (total, fb_base, fb_end, tramp)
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

/// Extract Modern VirtIO 1.2 PCI capability offsets (`common`, `notify`, `notify_mult`, `device`)
/// sharing a single BAR aperture on `(bus, slot, func)`.
#[cold]
#[inline(never)]
pub fn find_virtio_blk_caps(
    ecam: &EcamReadWindow,
    bus: u8,
    slot: u8,
    func: u8,
) -> Option<(u8, u32, u32, u32, u32)> {
    let mut caps = [PciVendorCapInfo::default(); 8];
    let n = scan_pci_vendor_caps(ecam, bus, slot, func, &mut caps).ok()?;
    let (mut bar_idx, mut c_off, mut n_off, mut n_mult, mut d_off) =
        (0xFFu8, 0u32, 0u32, 0u32, 0u32);
    let mut mask = 0u8;
    for cap in &caps[..n] {
        match cap.cfg_type {
            1 => {
                bar_idx = cap.bar;
                c_off = cap.bar_offset;
                mask |= 1;
            }
            2 if bar_idx == 0xFF || cap.bar == bar_idx => {
                n_off = cap.bar_offset;
                n_mult = cap.extra_u32;
                mask |= 2;
            }
            4 if bar_idx == 0xFF || cap.bar == bar_idx => {
                d_off = cap.bar_offset;
                mask |= 4;
            }
            _ => {}
        }
    }
    if mask == 0x7 && bar_idx < 6 {
        Some((bar_idx, c_off, n_off, n_mult, d_off))
    } else {
        None
    }
}
