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
    VIRTIO_SPEC_DEV_BLK_MODERN, VIRTIO_SPEC_DEV_BLK_TRANSITIONAL, VIRTIO_SPEC_DEV_GPU,
    VIRTIO_SPEC_DEV_INPUT, VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::display_abi::BootFramebufferDesc;
use os_abi::hw_inventory_snapshot::{
    HW_INVENTORY_DEFAULT_MAX_DEVS, HardwareInventorySnapshot, stable_device_uid,
};
use os_arch_x86_64::acpi::BootAcpiSummary;

pub const HHDM_MAPPED_PHYS_LIMIT: u64 = BOOT_HHDM_MAPPED_PHYS_LIMIT;

/// Validate aligned physical range `[base.max(min) aligned up, end)` has at least `need` bytes.
#[cold]
#[inline(never)]
fn align_zone(base: u64, end: u64, min: u64, need: u64) -> u64 {
    let s = os_abi::constants::align_up_page(base.max(min));
    if end >= s.saturating_add(need) { s } else { 0 }
}

/// Hardware-probed multi-zone usable physical RAM map discovered from UEFI `MemoryMapEntry`.
#[derive(Debug, Clone, Copy)]
pub struct UsableZoneTable {
    pub count: usize,
    pub zones: [(u64, u64); os_tcb::mm::MAX_PHYS_ZONES],
}

impl UsableZoneTable {
    pub const EMPTY: Self = Self {
        count: 0,
        zones: [(0, 0); os_tcb::mm::MAX_PHYS_ZONES],
    };
}

/// Scan validated UEFI `MemoryMapEntry` entries in one pass to total usable RAM pages, populate
/// `out_zones` with up to `MAX_PHYS_ZONES` usable Ring 0 zones above 16 MiB (fallback 2 MiB), and
/// dynamically pick a `< 1 MiB` AP trampoline page.
#[cold]
#[inline(never)]
pub fn scan_usable_mem(boot_info: &KernelBootInfo, out_zones: &mut UsableZoneTable) -> (u64, u64) {
    let count = (boot_info.mem_map_entries as usize).min(127);
    let ptr = boot_info
        .hhdm_offset
        .wrapping_add(boot_info.mem_map_phys_addr) as *const MemoryMapEntry;
    let (mut tramp0, mut tramp1) = (0u64, 0u64);
    let (mut total_pages, mut fb_start, mut fb_end) = (0u64, 0u64, 0u64);
    let page_bytes = ABI_PAGE_BYTES as u64;
    let min_zone = BOOT_MIN_USABLE_ZONE_PAGES * page_bytes;
    let (mut ext_phys, mut ext_end, mut ext_pages) = (0u64, 0u64, 0u8);
    if let Some((ep, mp, pv, fl)) = boot_info.ext_catalog_desc()
        && (u16::from(pv ^ 1) | fl) == 0
        && ep != 0
        && (ep & 0xFFF) == 0
        && mp > 0
        && mp <= 4
        && ep <= HHDM_MAPPED_PHYS_LIMIT - ((u64::from(mp)) << 12)
    {
        (ext_phys, ext_end, ext_pages) = (ep, ep + ((u64::from(mp)) << 12), mp);
    }
    let mut ext_ok = 0u8;
    let mut i = 0usize;
    while i < count {
        // SAFETY: `os-boot-uefi` copied `count <= 127` immutable validated entries into HHDM `mem_map_phys_addr`;
        // `MemoryMapEntry` is `#[repr(C)]` 48 B with `entry_crc32c` at offset 20.
        let (entry, crc) = unsafe {
            let e = &*ptr.add(i);
            let c = crate::ipc::shm_io::crc32c_raw_prefix(
                (e as *const MemoryMapEntry).cast::<u8>(),
                core::mem::offset_of!(MemoryMapEntry, entry_crc32c),
            );
            (e, c)
        };
        i += 1;
        let Some(raw_end) = entry.base_phys.checked_add(entry.len_bytes) else {
            continue;
        };
        if ext_phys != 0 && entry.len_bytes != 0 && entry.base_phys < ext_end && raw_end > ext_phys
        {
            let is_res = crc == entry.entry_crc32c
                && (entry.mem_type == os_abi::constants::KERN_MEM_TYPE_RESERVED
                    || entry.mem_type == os_abi::constants::KERN_MEM_TYPE_FW_RESERVED)
                && entry.base_phys <= ext_phys
                && raw_end >= ext_end;
            ext_ok |= if is_res { 1 } else { 2 };
        }
        if entry.mem_type == KERN_MEM_TYPE_USABLE
            && entry.base_phys != 0
            && entry.len_bytes != 0
            && crc == entry.entry_crc32c
        {
            total_pages = total_pages.wrapping_add(entry.len_bytes >> 12);
            let aligned_end = raw_end.min(HHDM_MAPPED_PHYS_LIMIT) & !(page_bytes - 1);
            let low_end = raw_end.min(BOOT_LOW_MEM_TRAMPOLINE_LIMIT) & !(page_bytes - 1);
            if tramp0 == 0 {
                tramp0 = align_zone(
                    entry.base_phys,
                    low_end,
                    BOOT_AP_TRAMPOLINE_PREF_PHYS,
                    page_bytes,
                );
            }
            if tramp1 == 0 {
                tramp1 = align_zone(
                    entry.base_phys,
                    low_end,
                    BOOT_AP_TRAMPOLINE_FALLBACK_PHYS,
                    page_bytes,
                );
            }
            let s = align_zone(
                entry.base_phys,
                aligned_end,
                BOOT_PRIMARY_ZONE_MIN_PHYS,
                min_zone,
            );
            if s != 0 && out_zones.count < out_zones.zones.len() {
                out_zones.zones[out_zones.count] = (s, aligned_end);
                out_zones.count += 1;
            }
            if fb_start == 0 {
                let fs = align_zone(
                    entry.base_phys,
                    aligned_end,
                    BOOT_FALLBACK_ZONE_MIN_PHYS,
                    min_zone,
                );
                if fs != 0 {
                    (fb_start, fb_end) = (fs, aligned_end);
                }
            }
        }
    }
    if out_zones.count == 0 && fb_start != 0 {
        out_zones.zones[0] = (fb_start, fb_end);
        out_zones.count = 1;
    }
    crate::proc::proc_lifecycle::init_boot_image_catalog(
        boot_info,
        if ext_ok == 1 { ext_phys } else { 0 },
        ext_pages,
    );
    (total_pages, if tramp0 != 0 { tramp0 } else { tramp1 })
}

#[inline(always)]
fn ecam_cfg_u32(cfg_va: u64, off: u16) -> u32 {
    // SAFETY: Caller guarantees `cfg_va` is a validated 4 KiB-aligned HHDM PCIe ECAM window.
    unsafe { core::ptr::read_volatile((cfg_va + u64::from(off)) as *const u32) }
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
    if let Some(d) = unsafe { (*inv).alloc_boot_slot() } {
        let bus = (bus_seg_irq_flags & 0xFFFF) as u16;
        let seg = ((bus_seg_irq_flags >> 16) & 0xFFFF) as u16;
        let irq = ((bus_seg_irq_flags >> 32) & 0xFFFF) as u16;
        let bdf = bdf_barlen as u32;
        let (vid, did, rev) = (vid_did as u16, (vid_did >> 16) as u16, cls_rev as u8);
        (d.magic, d.abi_version, d.flags) = (
            ABI_DEVICE_DESC_MAGIC,
            ABI_VERSION,
            (bus_seg_irq_flags >> 48) as u16,
        );
        (d.bus_kind, d.segment, d.bus_addr_bdf) = (bus, seg, bdf);
        (d.vendor_id, d.device_id) = (vid, did);
        (d.class_code, d.subclass, d.prog_if, d.revision) = (
            (cls_rev >> 24) as u8,
            (cls_rev >> 16) as u8,
            (cls_rev >> 8) as u8,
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
        d.device_uid = stable_device_uid(bus, seg, bdf, vid, did, rev);
        // SAFETY: `DeviceDesc` is `#[repr(C)]` 64 B with no padding and `crc32c` at offset 60.
        d.crc32c = unsafe {
            crate::ipc::shm_io::crc32c_raw_prefix(
                core::ptr::from_ref(d).cast::<u8>(),
                core::mem::offset_of!(DeviceDesc, crc32c),
            )
        };
    }
}

#[inline(always)]
const fn pack_hw_meta(bus: u16, seg: u16, irq: u16, flags: u16) -> u64 {
    (bus as u64) | ((seg as u64) << 16) | ((irq as u64) << 32) | ((flags as u64) << 48)
}

/// Scan platform devices + live ACPI MCFG PCIe ECAM inventory, optionally populating Domain A
/// `HardwareInventorySnapshot<24>` directly in one pass (`+0 B` RAM, zero duplicate walk).
/// Returns `(total_devices, online_platform_devices, pcie_devices_found, hw_epoch)`.
#[cold]
#[inline(never)]
pub fn discover_platform_and_pcie(
    hhdm: u64,
    fb_desc: Option<&BootFramebufferDesc>,
    acpi: &BootAcpiSummary,
    hw_out: *mut HardwareInventorySnapshot<KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS>,
) -> (u16, u16, usize, u32) {
    let base_devs = 1u16 + u16::from(fb_desc.is_some());
    let mut dev_count = usize::from(base_devs);
    let iommu_units = acpi.dmar_unit_count;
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
    for seg in acpi.mcfg_segments.iter().take(usize::from(acpi.mcfg_count)) {
        if dev_count >= HW_INVENTORY_DEFAULT_MAX_DEVS
            || seg.ecam_base_phys == 0
            || seg.end_bus < seg.start_bus
        {
            continue;
        }
        let bus_span = u64::from(seg.end_bus - seg.start_bus) + 1;
        if seg.ecam_base_phys.saturating_add(bus_span << 20) > HHDM_MAPPED_PHYS_LIMIT {
            continue;
        }
        let ecam_va = hhdm.wrapping_add(seg.ecam_base_phys);
        let mut active_buses = 1u64 << (seg.start_bus & 63);
        let mut bus = seg.start_bus;
        loop {
            if bus < 64 && ((active_buses >> bus) & 1) != 0 {
                let bus_va = ecam_va.wrapping_add(u64::from(bus - seg.start_bus) << 20);
                let mut df = 0u16;
                while df < 256 && dev_count < HW_INVENTORY_DEFAULT_MAX_DEVS {
                    let bdf = (u16::from(bus) << 8) | df;
                    let cfg_va = bus_va.wrapping_add(u64::from(df) << 12);
                    let func = (df & 7) as u8;
                    let id = ecam_cfg_u32(cfg_va, 0);
                    let vendor_id = (id & 0xFFFF) as u16;
                    if vendor_id == PCI_SPEC_VENDOR_INVALID || vendor_id == 0 {
                        df += if func == 0 { 8 } else { 1 };
                        continue;
                    }
                    const VBLK_MOD: u32 = (VIRTIO_SPEC_PCI_VENDOR_ID as u32)
                        | ((VIRTIO_SPEC_DEV_BLK_MODERN as u32) << 16);
                    const VBLK_TRN: u32 = (VIRTIO_SPEC_PCI_VENDOR_ID as u32)
                        | ((VIRTIO_SPEC_DEV_BLK_TRANSITIONAL as u32) << 16);
                    const VINP_MOD: u32 =
                        (VIRTIO_SPEC_PCI_VENDOR_ID as u32) | ((VIRTIO_SPEC_DEV_INPUT as u32) << 16);
                    const VGPU_MOD: u32 =
                        (VIRTIO_SPEC_PCI_VENDOR_ID as u32) | ((VIRTIO_SPEC_DEV_GPU as u32) << 16);
                    let class_rev = ecam_cfg_u32(cfg_va, 0x08);
                    let is_blk = id == VBLK_MOD || id == VBLK_TRN || (class_rev >> 8) == 0x01_0802;
                    let is_inp = id == VINP_MOD;
                    let is_gpu = id == VGPU_MOD;
                    if is_blk || is_inp {
                        crate::drivers::vtd_blk::record_pcie_dev(is_inp, bdf, cfg_va);
                    } else if is_gpu {
                        let is_primary_vga = ((class_rev >> 16) & 0xFFFF) == 0x0300;
                        crate::drivers::vtd_gpu::record_gpu_pcie_dev(bdf, cfg_va, is_primary_vga);
                    }
                    let dflags = if acpi.dmar_present {
                        SVC_DEV_FLAG_IOMMU_PROTECTED
                            | (u16::from(is_blk | is_inp | is_gpu) * SVC_DEV_FLAG_ACS_ISOLATED)
                    } else {
                        0
                    };
                    let irq = (ecam_cfg_u32(cfg_va, 0x3C) & 0xFF) as u16;
                    emit_hw_desc(
                        hw_out,
                        pack_hw_meta(BUS_KIND_PCIE_ECAM, seg.segment_group, irq, dflags),
                        u64::from(bdf),
                        id,
                        class_rev,
                        u64::from(ecam_cfg_u32(cfg_va, 0x10) & !0xF),
                    );
                    let hdr_raw = ((ecam_cfg_u32(cfg_va, 0x0C) >> 16) & 0xFF) as u8;
                    if (hdr_raw & 0x7F) == PCI_SPEC_HEADER_TYPE_BRIDGE {
                        let bus_numbers = ecam_cfg_u32(cfg_va, 0x18);
                        let sec = ((bus_numbers >> 8) & 0xFF) as u8;
                        let sub = ((bus_numbers >> 16) & 0xFF) as u8;
                        let b = sec.max(seg.start_bus);
                        let end = sub.min(seg.end_bus).min(63);
                        if sec > bus && b <= end {
                            active_buses |= (!0u64 >> (63 - (end - b))) << b;
                        }
                    }
                    dev_count += 1;
                    df += if func == 0 && (hdr_raw & PCI_SPEC_HEADER_MULTIFUNC) == 0 {
                        8
                    } else {
                        1
                    };
                }
            }
            if bus == seg.end_bus || bus >= 63 || dev_count >= HW_INVENTORY_DEFAULT_MAX_DEVS {
                break;
            }
            bus += 1;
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
        dev_count.saturating_sub(usize::from(base_devs)),
        hw_epoch,
    )
}

#[cold]
#[inline(never)]
fn first_pci_cap(cfg_va: u64) -> u16 {
    if ((ecam_cfg_u32(cfg_va, 0x04) >> 16) as u16 & os_abi::constants::PCI_SPEC_STATUS_CAP_LIST)
        == 0
    {
        return 0;
    }
    (ecam_cfg_u32(cfg_va, 0x34) & 0xFC) as u16
}

#[cold]
#[inline(never)]
fn read_pci_bar_phys(cfg_va: u64, bar_idx: u8) -> u64 {
    if bar_idx >= 6 {
        return 0;
    }
    let bar_reg = 0x10u16 + u16::from(bar_idx) * 4;
    let lo = ecam_cfg_u32(cfg_va, bar_reg);
    if (lo & 1) != 0 || ((lo & 6) == 4 && bar_idx >= 5) {
        return 0;
    }
    let hi = if (lo & 6) == 4 {
        ecam_cfg_u32(cfg_va, bar_reg + 4)
    } else {
        0
    };
    (u64::from(hi) << 32) | u64::from(lo & !0xF)
}

/// Extract Modern VirtIO 1.2 or NVMe PCIe BAR physical base and optional VirtIO capability
/// offsets `[common, notify, notify_mult, device]` directly from validated ECAM `cfg_va`.
/// Returns packed `bar_phys | bar_pages (1..=16) | (is_nvme << 5)`, or `0` on failure.
#[cold]
#[inline(never)]
pub fn find_blk_device_bar(cfg_va: u64, out: &mut [u32; 4]) -> u64 {
    let rd = |off: u16| -> u32 { ecam_cfg_u32(cfg_va, off) };
    let is_nvme = (rd(0x08) >> 8) == 0x01_0802;
    let (mut bar_idx, mut mask, mut hops) = (0xFFu8, 0u8, 0u8);
    if is_nvme {
        bar_idx = 0;
    } else {
        let mut ptr = first_pci_cap(cfg_va);
        while ptr >= 0x40 && ptr <= 0xF0 && hops < 48 {
            let w0 = rd(ptr);
            let next = ((w0 >> 8) & 0xFC) as u16;
            let cap_len = ((w0 >> 16) & 0xFF) as u8;
            let cfg_type = (w0 >> 24) as u8;
            if (w0 & 0xFF) == u32::from(os_abi::constants::PCI_SPEC_CAP_ID_VENDOR) && cap_len >= 16
            {
                let bar = (rd(ptr + 4) & 0xFF) as u8;
                let bar_off = rd(ptr + 8);
                if cfg_type == 1 {
                    bar_idx = bar;
                    out[0] = bar_off;
                    mask |= 1;
                } else if bar_idx == 0xFF || bar == bar_idx {
                    if cfg_type == 2 && cap_len >= 20 && ptr <= 0xEC {
                        out[1] = bar_off;
                        out[2] = rd(ptr + 16);
                        mask |= 2;
                    } else if cfg_type == 4 {
                        out[3] = bar_off;
                        mask |= 4;
                    }
                }
            }
            if next == 0 || next == ptr {
                break;
            }
            ptr = next;
            hops += 1;
        }
        if mask != 0x7 {
            return 0;
        }
    }
    let bar_phys = read_pci_bar_phys(cfg_va, bar_idx);
    if bar_phys == 0 || (bar_phys & 0xFFF) != 0 {
        return 0;
    }
    let bar_pages = if is_nvme {
        4u64
    } else {
        let [c, n, _, d] = *out;
        (((c.max(n).max(d) as u64) + 0x1FFF) >> 12).clamp(1, 16)
    };
    bar_phys | bar_pages | if is_nvme { 32 } else { 0 }
}

/// Program PCIe MSI-X Table Entry 0 (`Cap ID 0x11`) for edge-triggered delivery to BSP (`APIC ID 0`).
#[cold]
#[inline(never)]
pub fn arm_pci_msix(cfg_va: u64, vector: u8) -> bool {
    let hhdm = crate::mm::mem_domain::hhdm_offset();
    if cfg_va == 0 || hhdm == 0 {
        return false;
    }
    let Ok((msg_addr, msg_data)) = os_arch_x86_64::apic::encode_x86_msi_msg(0, vector) else {
        return false;
    };
    let mut ptr = first_pci_cap(cfg_va);
    let mut hops = 0u8;
    while ptr >= 0x40 && ptr <= 0xF4 && hops < 48 {
        let w0 = ecam_cfg_u32(cfg_va, ptr);
        if (w0 & 0xFF) == 0x11 {
            let tbl_info = ecam_cfg_u32(cfg_va, ptr + 4);
            let tbl_off = u64::from(tbl_info & !7);
            let bar_phys = read_pci_bar_phys(cfg_va, (tbl_info & 7) as u8);
            if bar_phys == 0
                || bar_phys
                    .checked_add(tbl_off + 16)
                    .is_none_or(|e| e > HHDM_MAPPED_PHYS_LIMIT)
            {
                return false;
            }
            let entry_va = hhdm.wrapping_add(bar_phys).wrapping_add(tbl_off);
            let ctrl_ptr = (cfg_va + u64::from(ptr) + 2) as *mut u16;
            // SAFETY: PCIe §7.7.2.2 ordering: mask function & Entry 0 before writing MSI-X address/data,
            // flush posted MMIO writes via readback, then unmask Entry 0 and clear Function Mask.
            unsafe {
                let ctrl = core::ptr::read_volatile(ctrl_ptr);
                core::ptr::write_volatile(ctrl_ptr, ctrl | (1 << 14) | (1 << 15));
                core::ptr::write_volatile((entry_va + 12) as *mut u32, 1u32);
                core::ptr::write_volatile(entry_va as *mut u32, msg_addr as u32);
                core::ptr::write_volatile((entry_va + 4) as *mut u32, (msg_addr >> 32) as u32);
                core::ptr::write_volatile((entry_va + 8) as *mut u32, msg_data);
                core::ptr::write_volatile((entry_va + 12) as *mut u32, 0u32);
                let _ = core::ptr::read_volatile((entry_va + 12) as *const u32);
                core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
                core::ptr::write_volatile(ctrl_ptr, (ctrl & !(1 << 14)) | (1 << 15));
            }
            return true;
        }
        let next = ((w0 >> 8) & 0xFC) as u16;
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
        hops += 1;
    }
    false
}

// ── Consolidated Submodule: `fw_snapshot` ─────────────────────────────────────
/// Cold boot-time ACPI firmware snapshot publication into Domain A Page 0 (`#![cfg(target_os = "none")]`).
pub mod fw_snapshot {
    #![cfg(target_os = "none")]

    use os_abi::constants::{
        ABI_FW_NODE_MAGIC, ABI_VERSION, KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES,
        SVC_FW_FLAG_READ_ONLY,
    };
    use os_abi::firmware_abi::{FirmwareNodeDesc, FirmwareNodeKind, KernelFirmwareSnapshot};
    use os_abi::runtime_telemetry::{
        RT_ACPI_FLAG_DMAR, RT_ACPI_FLAG_MADT, RT_ACPI_FLAG_MCFG, RT_ACPI_FLAG_RSDP,
        RT_ACPI_FLAG_SRAT, RT_ACPI_FLAG_XSDT,
    };
    use os_arch_x86_64::acpi::BootAcpiSummary;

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
        acpi: &BootAcpiSummary,
        fw_out: *mut KernelFirmwareSnapshot<KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES>,
    ) -> u8 {
        const fn pk(bit: u8, uid: u8, kind: FirmwareNodeKind) -> u32 {
            (bit as u32) | ((uid as u32) << 8) | ((kind.0 as u32) << 16)
        }
        let mut flags = (u8::from(acpi.rsdp_valid) * RT_ACPI_FLAG_RSDP)
            | (u8::from(acpi.xsdt_valid) * RT_ACPI_FLAG_XSDT);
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
                u64::from(acpi.mcfg_count),
            );
        }
        if acpi.dmar_present {
            push_fw_node(
                fw_out,
                &mut flags,
                pk(RT_ACPI_FLAG_DMAR, 3, FirmwareNodeKind::TPM2_TIS),
                u32::from_le_bytes(*b"DMAR"),
                acpi.dmar_unit0_base(),
                u64::from(acpi.dmar_unit_count),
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
}
