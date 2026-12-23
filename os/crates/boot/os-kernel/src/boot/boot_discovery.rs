//! Boot-time usable RAM zone selection and live ACPI MCFG PCIe ECAM inventory discovery
//! (`#![cfg(target_os = "none")]`, cold path).

#![cfg(target_os = "none")]

use os_abi::boot::MemoryMapEntry;
use os_abi::boot_info::KernelBootInfo;
use os_abi::constants::{
    ABI_DEVICE_DESC_MAGIC, ABI_PAGE_BYTES, ABI_VERSION, BOOT_AP_TRAMPOLINE_FALLBACK_PHYS,
    BOOT_AP_TRAMPOLINE_PREF_PHYS, BOOT_FALLBACK_ZONE_MIN_PHYS, BOOT_HHDM_MAPPED_PHYS_LIMIT,
    BOOT_LOW_MEM_TRAMPOLINE_LIMIT, BOOT_MIN_USABLE_ZONE_PAGES, BOOT_PRIMARY_ZONE_MIN_PHYS,
    BUS_KIND_ACPI_PLATFORM, BUS_KIND_PCIE_ECAM, KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS,
    KERN_MEM_TYPE_USABLE, PCI_SPEC_HEADER_MULTIFUNC, PCI_SPEC_HEADER_TYPE_BRIDGE,
    PCI_SPEC_VENDOR_INVALID, SVC_DEV_FLAG_ACS_ISOLATED, SVC_DEV_FLAG_IOMMU_PROTECTED,
    VIRTIO_SPEC_DEV_BLK_MODERN, VIRTIO_SPEC_DEV_BLK_TRANSITIONAL, VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::display_abi::BootFramebufferDesc;
use os_abi::hw_inventory_snapshot::{
    HW_INVENTORY_DEFAULT_MAX_DEVS, HardwareInventorySnapshot, stable_device_uid,
};
use os_arch_x86_64::acpi::AcpiDiscoveryReport;
use os_arch_x86_64::pci::{EcamReadWindow, PciEcamReadPort};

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
    let (mut total_pages, mut primary_base, mut primary_end, mut fallback_base, mut fallback_end) =
        (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut tramp_preferred, mut tramp_fallback) = (0u64, 0u64);
    let page_bytes = ABI_PAGE_BYTES as u64;
    for i in 0..count {
        // SAFETY: `os-boot-uefi` copied `count <= 64` validated entries into HHDM `mem_map_phys_addr`;
        // `MemoryMapEntry` is `#[repr(C)]` 48 B with `entry_crc32c` at offset 20.
        let (entry, crc) = unsafe {
            let e = core::ptr::read_volatile(ptr.add(i));
            let c = crate::ipc::shm_io::crc32c_raw_prefix(
                core::ptr::from_ref(&e).cast::<u8>(),
                core::mem::offset_of!(MemoryMapEntry, entry_crc32c),
            );
            (e, c)
        };
        if entry.mem_type == KERN_MEM_TYPE_USABLE
            && entry.base_phys != 0
            && entry.len_bytes != 0
            && entry.flags == 0
            && entry.reserved0 == 0
            && os_abi::codec::is_all_zero(&entry.reserved1)
            && crc == entry.entry_crc32c
        {
            total_pages = total_pages.saturating_add(entry.len_bytes / page_bytes);
            let Some(raw_end) = entry.base_phys.checked_add(entry.len_bytes) else {
                continue;
            };
            let aligned_end = raw_end.min(HHDM_MAPPED_PHYS_LIMIT) & !(page_bytes - 1);
            let low_mem_end = raw_end.min(BOOT_LOW_MEM_TRAMPOLINE_LIMIT) & !(page_bytes - 1);
            let _ = pick_into(
                &mut tramp_preferred,
                entry.base_phys,
                low_mem_end,
                BOOT_AP_TRAMPOLINE_PREF_PHYS,
                page_bytes,
            );
            let _ = pick_into(
                &mut tramp_fallback,
                entry.base_phys,
                low_mem_end,
                BOOT_AP_TRAMPOLINE_FALLBACK_PHYS,
                page_bytes,
            );
            if pick_into(
                &mut primary_base,
                entry.base_phys,
                aligned_end,
                BOOT_PRIMARY_ZONE_MIN_PHYS,
                BOOT_MIN_USABLE_ZONE_PAGES * page_bytes,
            ) {
                primary_end = aligned_end;
            }
            if pick_into(
                &mut fallback_base,
                entry.base_phys,
                aligned_end,
                BOOT_FALLBACK_ZONE_MIN_PHYS,
                BOOT_MIN_USABLE_ZONE_PAGES * page_bytes,
            ) {
                fallback_end = aligned_end;
            }
        }
    }
    let trampoline_phys = if tramp_preferred != 0 {
        tramp_preferred
    } else {
        tramp_fallback
    };
    if primary_base != 0 {
        (total_pages, primary_base, primary_end, trampoline_phys)
    } else {
        (total_pages, fallback_base, fallback_end, trampoline_phys)
    }
}

#[cold]
#[inline(never)]
fn ecam_u32(win: &EcamReadWindow, bus: u8, dev: u8, func: u8, off: u16) -> u32 {
    win.read_u32(bus, dev, func, off).unwrap_or(0)
}

/// Compact 6-register-only helper (`0` stack args across all 3 call sites) that constructs,
/// CRC32C-seals, and appends a `DeviceDesc` into Domain A `HardwareInventorySnapshot<24>`.
#[cold]
#[inline(never)]
fn emit_hw_desc(
    inv: *mut HardwareInventorySnapshot<KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS>,
    bus_seg_irq_flags: u64,
    bdf_barlen: u64,
    vid_did: u32,
    cls_rev: u32,
    bar0: u64,
) {
    if inv.is_null() {
        return;
    }
    // SAFETY: `inv` is non-null validated Domain A HHDM WB-RAM owned exclusively by BSP at boot.
    let Some(d) = (unsafe { (*inv).alloc_boot_slot() }) else {
        return;
    };
    let bus = (bus_seg_irq_flags & 0xFFFF) as u16;
    let seg = ((bus_seg_irq_flags >> 16) & 0xFFFF) as u16;
    let irq = ((bus_seg_irq_flags >> 32) & 0xFFFF) as u16;
    let bdf = (bdf_barlen & 0xFFFF_FFFF) as u32;
    let (vid, did, rev) = (
        (vid_did & 0xFFFF) as u16,
        (vid_did >> 16) as u16,
        (cls_rev & 0xFF) as u8,
    );
    d.magic = ABI_DEVICE_DESC_MAGIC;
    d.abi_version = ABI_VERSION;
    d.flags = ((bus_seg_irq_flags >> 48) & 0xFFFF) as u16;
    d.device_uid = stable_device_uid(bus, seg, bdf, vid, did, rev);
    (
        d.bus_kind,
        d.segment,
        d.bus_addr_bdf,
        d.vendor_id,
        d.device_id,
    ) = (bus, seg, bdf, vid, did);
    (d.class_code, d.subclass, d.prog_if, d.revision) = (
        ((cls_rev >> 24) & 0xFF) as u8,
        ((cls_rev >> 16) & 0xFF) as u8,
        ((cls_rev >> 8) & 0xFF) as u8,
        rev,
    );
    d.bar_count = u8::from(bar0 != 0);
    d.irq_hint = if irq == 0xFF { 0 } else { irq };
    d.acs_group_id = if bus == BUS_KIND_PCIE_ECAM {
        bdf.max(1)
    } else {
        0
    };
    (d.bar0_phys, d.bar0_len) = (bar0, (bdf_barlen >> 32) as u32);
    // SAFETY: `DeviceDesc` is `#[repr(C)]` 64 B with no padding and `crc32c` at offset 60.
    d.crc32c = unsafe {
        crate::ipc::shm_io::crc32c_raw_prefix(
            core::ptr::from_ref(d).cast::<u8>(),
            core::mem::offset_of!(DeviceDesc, crc32c),
        )
    };
}

#[inline(always)]
const fn pack_hw_meta(bus: u16, seg: u16, irq: u16, flags: u16) -> u64 {
    (bus as u64) | ((seg as u64) << 16) | ((irq as u64) << 32) | ((flags as u64) << 48)
}

/// Scan platform devices + live ACPI MCFG PCIe ECAM inventory, optionally populating Domain A
/// `HardwareInventorySnapshot<24>` directly in one pass (`+0 B` RAM, zero duplicate walk).
/// Returns `(total_devices, online_platform_devices, pcie_devices_found, virtio_blk_bdf, hw_epoch)`.
#[cold]
#[inline(never)]
pub fn discover_platform_and_pcie(
    hhdm: u64,
    fb_desc: Option<BootFramebufferDesc>,
    acpi: &AcpiDiscoveryReport,
    hw_out: *mut HardwareInventorySnapshot<KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS>,
) -> (u16, u16, usize, Option<u16>, u32) {
    let base_devs = 1u16 + u16::from(fb_desc.is_some());
    let mut dev_count = usize::from(base_devs);
    let mut pcie_found = 0usize;
    let mut virtio_blk_bdf = None;
    let iommu_units = acpi.dmar_info.map_or(0u8, |d| d.unit_count as u8);
    emit_hw_desc(
        hw_out,
        pack_hw_meta(BUS_KIND_ACPI_PLATFORM, 0, 4, 0),
        0x03F8 | (8u64 << 32),
        0x0001_1655,
        0x0700_0000,
        0x03F8,
    );
    if let Some(fb) = fb_desc {
        let fb_len = fb.size_bytes.min(u64::from(u32::MAX));
        emit_hw_desc(
            hw_out,
            pack_hw_meta(BUS_KIND_ACPI_PLATFORM, 0, 0, 0),
            u64::from(fb.phys_base as u32) | (fb_len << 32),
            0x1111_1234,
            0x0300_0000,
            fb.phys_base,
        );
    }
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
                        let is_vblk = vendor_id == VIRTIO_SPEC_PCI_VENDOR_ID
                            && (device_id == VIRTIO_SPEC_DEV_BLK_MODERN
                                || device_id == VIRTIO_SPEC_DEV_BLK_TRANSITIONAL);
                        if virtio_blk_bdf.is_none() && is_vblk {
                            virtio_blk_bdf = Some(bdf);
                        }
                        if !hw_out.is_null() {
                            let dflags = if acpi.dmar_present {
                                SVC_DEV_FLAG_IOMMU_PROTECTED
                                    | if is_vblk {
                                        SVC_DEV_FLAG_ACS_ISOLATED
                                    } else {
                                        0
                                    }
                            } else {
                                0
                            };
                            let irq = (ecam_u32(&win, bus, dev, func, 0x3C) & 0xFF) as u16;
                            emit_hw_desc(
                                hw_out,
                                pack_hw_meta(BUS_KIND_PCIE_ECAM, seg.segment_group, irq, dflags),
                                u64::from(bdf),
                                id,
                                ecam_u32(&win, bus, dev, func, 0x08),
                                u64::from(ecam_u32(&win, bus, dev, func, 0x10) & !0xF),
                            );
                        }
                        let hdr_raw = ((ecam_u32(&win, bus, dev, func, 0x0C) >> 16) & 0xFF) as u8;
                        if func == 0 && (hdr_raw & PCI_SPEC_HEADER_MULTIFUNC) != 0 {
                            max_fn = 8;
                        }
                        if (hdr_raw & 0x7F) == PCI_SPEC_HEADER_TYPE_BRIDGE {
                            let bus_numbers = ecam_u32(&win, bus, dev, func, 0x18);
                            let sec = ((bus_numbers >> 8) & 0xFF) as u8;
                            let sub = ((bus_numbers >> 16) & 0xFF) as u8;
                            if sec > bus && sec <= sub {
                                let mut b = sec.max(seg.start_bus);
                                let end = sub.min(seg.end_bus);
                                while b <= end {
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
    let hw_epoch = if hw_out.is_null() {
        0
    } else {
        // SAFETY: `hw_out` is non-null validated Domain A HHDM WB-RAM owned by BSP at boot.
        unsafe { (*hw_out).seal_boot_epoch(iommu_units) }
    };
    (
        dev_count as u16,
        base_devs,
        pcie_found,
        virtio_blk_bdf,
        hw_epoch,
    )
}

/// Extract Modern VirtIO 1.2 PCI capability offsets (`common`, `notify`, `notify_mult`, `device`)
/// sharing a single BAR aperture on `(bus, slot, func)` directly via `ecam_u32` (0 intermediate buffer).
#[cold]
pub fn find_virtio_blk_caps(
    ecam: &EcamReadWindow,
    bus: u8,
    slot: u8,
    func: u8,
) -> Option<(u8, u32, u32, u32, u32)> {
    let status = (ecam_u32(ecam, bus, slot, func, 0x04) >> 16) as u16;
    if (status & os_abi::constants::PCI_SPEC_STATUS_CAP_LIST) == 0 {
        return None;
    }
    let mut ptr = (ecam_u32(ecam, bus, slot, func, 0x34) & 0xFC) as u16;
    let (mut bar_idx, mut c_off, mut n_off, mut n_mult, mut d_off) =
        (0xFFu8, 0u32, 0u32, 0u32, 0u32);
    let (mut mask, mut hops) = (0u8, 0u8);
    while ptr >= 0x40 && ptr <= 0xF0 && hops < 48 {
        let w0 = ecam_u32(ecam, bus, slot, func, ptr);
        let cap_id = (w0 & 0xFF) as u8;
        let next = ((w0 >> 8) & 0xFC) as u16;
        let cap_len = ((w0 >> 16) & 0xFF) as u8;
        let cfg_type = (w0 >> 24) as u8;
        if cap_id == os_abi::constants::PCI_SPEC_CAP_ID_VENDOR && cap_len >= 16 {
            let bar = (ecam_u32(ecam, bus, slot, func, ptr + 4) & 0xFF) as u8;
            let bar_off = ecam_u32(ecam, bus, slot, func, ptr + 8);
            match cfg_type {
                1 => {
                    bar_idx = bar;
                    c_off = bar_off;
                    mask |= 1;
                }
                2 if (bar_idx == 0xFF || bar == bar_idx) && cap_len >= 20 && ptr <= 0xEC => {
                    n_off = bar_off;
                    n_mult = ecam_u32(ecam, bus, slot, func, ptr + 16);
                    mask |= 2;
                }
                4 if bar_idx == 0xFF || bar == bar_idx => {
                    d_off = bar_off;
                    mask |= 4;
                }
                _ => {}
            }
        }
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
        hops += 1;
    }
    (mask == 0x7 && bar_idx < 6).then_some((bar_idx, c_off, n_off, n_mult, d_off))
}
