//! Boot-time usable RAM zone selection and live ACPI MCFG PCIe ECAM inventory discovery
//! (`#![cfg(target_os = "none")]`, cold path).

#![cfg(target_os = "none")]

use os_abi::boot::MemoryMapEntry;
use os_abi::boot_info::KernelBootInfo;
use os_abi::constants::{
    ABI_PAGE_BYTES, BOOT_AP_TRAMPOLINE_FALLBACK_PHYS, BOOT_AP_TRAMPOLINE_PREF_PHYS,
    BOOT_FALLBACK_ZONE_MIN_PHYS, BOOT_HHDM_MAPPED_PHYS_LIMIT, BOOT_LOW_MEM_TRAMPOLINE_LIMIT,
    BOOT_MIN_USABLE_ZONE_PAGES, BOOT_PRIMARY_ZONE_MIN_PHYS, KERN_MEM_TYPE_USABLE,
    PCI_SPEC_HEADER_MULTIFUNC, PCI_SPEC_HEADER_TYPE_BRIDGE, PCI_SPEC_VENDOR_INVALID,
    VIRTIO_SPEC_DEV_BLK_MODERN, VIRTIO_SPEC_DEV_BLK_TRANSITIONAL, VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::hw_inventory_snapshot::HW_INVENTORY_DEFAULT_MAX_DEVS;
use os_arch_x86_64::acpi::AcpiDiscoveryReport;
use os_arch_x86_64::pci::{
    EcamReadWindow, PciEcamReadPort, PciVendorCapInfo, scan_pci_vendor_caps,
};

pub const HHDM_MAPPED_PHYS_LIMIT: u64 = BOOT_HHDM_MAPPED_PHYS_LIMIT;

#[cold]
fn pick_range(base: u64, end: u64, min: u64, need: u64) -> Option<u64> {
    let p = ABI_PAGE_BYTES as u64;
    let s = (base.max(min).saturating_add(p - 1)) & !(p - 1);
    (end >= s.saturating_add(need)).then_some(s)
}

#[cold]
#[inline(never)]
fn pick_into(dst: &mut u64, base: u64, end: u64, min: u64, need: u64) -> bool {
    if *dst == 0
        && let Some(s) = pick_range(base, end, min, need)
    {
        *dst = s;
        return true;
    }
    false
}

/// Scan validated UEFI `MemoryMapEntry` entries in one pass to total usable RAM pages, select
/// a Ring 0 frame range above 16 MiB (fallback 2 MiB), and dynamically pick a `< 1 MiB` AP page.
#[cold]
#[inline(never)]
pub fn scan_usable_mem(boot_info: &KernelBootInfo) -> (u64, u64, u64, u64) {
    let count = (boot_info.mem_map_entries as usize).min(64);
    let ptr = boot_info
        .hhdm_offset
        .wrapping_add(boot_info.mem_map_phys_addr) as *const MemoryMapEntry;
    let (mut total, mut z_base, mut z_end, mut fb_base, mut fb_end) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut tramp_pref, mut tramp_fb) = (0u64, 0u64);
    let page = ABI_PAGE_BYTES as u64;
    for i in 0..count {
        // SAFETY: `os-boot-uefi` copied `count <= 64` validated entries into HHDM `mem_map_phys_addr`.
        let entry = unsafe { core::ptr::read_volatile(ptr.add(i)) };
        if entry.mem_type == KERN_MEM_TYPE_USABLE && entry.validate().is_ok() {
            total = total.saturating_add(entry.len_bytes / page);
            let Some(raw_end) = entry.base_phys.checked_add(entry.len_bytes) else {
                continue;
            };
            let end = raw_end.min(HHDM_MAPPED_PHYS_LIMIT) & !(page - 1);
            let low_end = raw_end.min(BOOT_LOW_MEM_TRAMPOLINE_LIMIT) & !(page - 1);
            let _ = pick_into(
                &mut tramp_pref,
                entry.base_phys,
                low_end,
                BOOT_AP_TRAMPOLINE_PREF_PHYS,
                page,
            );
            let _ = pick_into(
                &mut tramp_fb,
                entry.base_phys,
                low_end,
                BOOT_AP_TRAMPOLINE_FALLBACK_PHYS,
                page,
            );
            if pick_into(
                &mut z_base,
                entry.base_phys,
                end,
                BOOT_PRIMARY_ZONE_MIN_PHYS,
                BOOT_MIN_USABLE_ZONE_PAGES * page,
            ) {
                z_end = end;
            }
            if pick_into(
                &mut fb_base,
                entry.base_phys,
                end,
                BOOT_FALLBACK_ZONE_MIN_PHYS,
                BOOT_MIN_USABLE_ZONE_PAGES * page,
            ) {
                fb_end = end;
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

#[cold]
#[inline(never)]
fn ecam_u32(win: &EcamReadWindow, bus: u8, dev: u8, func: u8, off: u16) -> u32 {
    win.read_u32(bus, dev, func, off).unwrap_or(0)
}

/// Scan platform devices + live ACPI MCFG PCIe ECAM inventory without 1 KiB `DeviceDesc` staging.
/// Returns `(total_devices, online_platform_devices, pcie_devices_found, virtio_blk_bdf)`.
#[cold]
#[inline(never)]
pub fn discover_platform_and_pcie(
    hhdm: u64,
    has_fb: bool,
    acpi: &AcpiDiscoveryReport,
) -> (u16, u16, usize, Option<u16>) {
    let base_devs = 1u16 + u16::from(has_fb);
    let mut dev_count = usize::from(base_devs);
    let mut pcie_found = 0usize;
    let mut virtio_blk_bdf = None;
    for seg in acpi.mcfg_segments.iter().take(acpi.mcfg_count) {
        let bus_span = u64::from(seg.end_bus.saturating_sub(seg.start_bus)) + 1;
        let Some(ecam_end) = seg.ecam_base_phys.checked_add(bus_span << 20) else {
            continue;
        };
        if ecam_end > HHDM_MAPPED_PHYS_LIMIT || dev_count >= HW_INVENTORY_DEFAULT_MAX_DEVS {
            continue;
        }
        let Ok(win) = EcamReadWindow::new(hhdm, *seg) else {
            continue;
        };
        let mut active_buses = [0u64; 4];
        active_buses[usize::from(seg.start_bus >> 6)] |= 1u64 << (seg.start_bus & 63);
        let mut bus = seg.start_bus;
        loop {
            if ((active_buses[usize::from(bus >> 6)] >> (bus & 63)) & 1) != 0 {
                for dev in 0u8..32 {
                    let mut max_fn = 1u8;
                    for func in 0u8..8 {
                        if func >= max_fn || dev_count >= HW_INVENTORY_DEFAULT_MAX_DEVS {
                            break;
                        }
                        let id = ecam_u32(&win, bus, dev, func, 0);
                        let vendor_id = (id & 0xFFFF) as u16;
                        if vendor_id == PCI_SPEC_VENDOR_INVALID || vendor_id == 0 {
                            if func == 0 {
                                break;
                            }
                            continue;
                        }
                        let device_id = (id >> 16) as u16;
                        let bdf = (u16::from(bus) << 8) | (u16::from(dev) << 3) | u16::from(func);
                        if virtio_blk_bdf.is_none()
                            && vendor_id == VIRTIO_SPEC_PCI_VENDOR_ID
                            && (device_id == VIRTIO_SPEC_DEV_BLK_MODERN
                                || device_id == VIRTIO_SPEC_DEV_BLK_TRANSITIONAL)
                        {
                            virtio_blk_bdf = Some(bdf);
                        }
                        let hdr_raw = ((ecam_u32(&win, bus, dev, func, 0x0C) >> 16) & 0xFF) as u8;
                        if func == 0 && (hdr_raw & PCI_SPEC_HEADER_MULTIFUNC) != 0 {
                            max_fn = 8;
                        }
                        if (hdr_raw & 0x7F) == PCI_SPEC_HEADER_TYPE_BRIDGE {
                            let bn = ecam_u32(&win, bus, dev, func, 0x18);
                            let sec = ((bn >> 8) & 0xFF) as u8;
                            let sub = ((bn >> 16) & 0xFF) as u8;
                            if sec > bus && sec <= sub {
                                let mut b = sec.max(seg.start_bus);
                                let hi = sub.min(seg.end_bus);
                                while b <= hi {
                                    active_buses[usize::from(b >> 6)] |= 1u64 << (b & 63);
                                    if b == u8::MAX {
                                        break;
                                    }
                                    b += 1;
                                }
                            }
                        }
                        dev_count += 1;
                        pcie_found += 1;
                    }
                }
            }
            if bus == seg.end_bus || dev_count >= HW_INVENTORY_DEFAULT_MAX_DEVS {
                break;
            }
            bus = bus.wrapping_add(1);
        }
    }
    (dev_count as u16, base_devs, pcie_found, virtio_blk_bdf)
}

/// Extract Modern VirtIO 1.2 PCI capability offsets (`common`, `notify`, `notify_mult`, `device`)
/// sharing a single BAR aperture on `(bus, slot, func)`.
#[cold]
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
