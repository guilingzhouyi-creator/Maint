//! Real hardware Intel VT-d DMA Remapping (`GCMD.TE`) + Modern VirtIO 1.2 PCI MMIO block bridge
//! (`#![cfg(target_os = "none")]`, all state in `.bss`, zero heap, SMAP-safe HHDM bounce).

#![cfg(target_os = "none")]

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::block_abi::{
    BLK_DMA_SUBOP_FLUSH, BLK_DMA_SUBOP_LOG_PERSIST_MARKER, BLK_DMA_SUBOP_QUERY_SECTORS,
    BLK_DMA_SUBOP_READ_SECTORS, BLK_DMA_SUBOP_WRITE_SECTORS,
};
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, BUS_KIND_PCIE_ECAM, KERN_CONSOLE_SHM_SURFACE_OFF, KERN_MMIO_MAP_BASE_VA,
    KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
    KERN_TAG_BLK_PERSIST_RECOVER_OK, KERN_TAG_BLK_PERSIST_WRITE_OK, KERN_TAG_KERNEL_VTD_DENY_OK,
    KERN_TAG_KERNEL_VTD_DMA_ENFORCED_OK, PCI_SPEC_CMD_BUS_MASTER, PCI_SPEC_CMD_INTX_DISABLE,
    PCI_SPEC_CMD_MEM_SPACE,
};
use os_abi::device_abi::DeviceDescV2;
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::acpi::AcpiDiscoveryReport;
use os_arch_x86_64::iommu::VtdHwController;
use os_arch_x86_64::paging::{map_page_4k_alloc, phys_to_hhdm, zero_frame};
use os_arch_x86_64::pci::{
    EcamControlWindow, EcamReadWindow, PciVendorCapInfo, read_bar64_phys, scan_pci_vendor_caps,
};
use os_arch_x86_64::{CheckedMmioWindow, Uart16550};

use crate::virtio_mmio::{
    BLK_T_FLUSH, BLK_T_IN, BLK_T_OUT, IOVA_DATA_PAGE, IOVA_QUEUE_PAGE, init_virtio_queue0,
    submit_blk_op,
};

const VIRTIO_PCI_VENDOR: u16 = 0x1AF4;
const VIRTIO_PCI_DEV_BLK_MODERN: u16 = 0x1042;
const VIRTIO_PCI_DEV_BLK_TRANS: u16 = 0x1001;
const VTD_BLK_DOMAIN_ID: u16 = 1;
const MAX_BAR_MAP_PAGES: usize = 16;

struct VtdVirtioBlkState {
    ready: bool,
    supports_flush: bool,
    total_sectors: u64,
    notify_va: u64,
    dma0_hhdm: u64,
    dma1_hhdm: u64,
    portal_surface_hhdm: u64,
    avail_idx: u16,
    last_used_idx: u16,
}

impl VtdVirtioBlkState {
    const ZERO: Self = Self {
        ready: false,
        supports_flush: false,
        total_sectors: 0,
        notify_va: 0,
        dma0_hhdm: 0,
        dma1_hhdm: 0,
        portal_surface_hhdm: 0,
        avail_idx: 0,
        last_used_idx: 0,
    };
}

static mut FRAME_CUR_PHYS: u64 = 0;
static mut FRAME_END_PHYS: u64 = 0;
static mut BLK_STATE: VtdVirtioBlkState = VtdVirtioBlkState::ZERO;

#[inline(never)]
fn alloc_kernel_frame() -> Result<FrameId, KernelErrorCode> {
    // SAFETY: Single-BSP Ring 0 monotonic 4 KiB frame allocation from validated usable RAM.
    unsafe {
        let cur = FRAME_CUR_PHYS;
        let next = cur
            .checked_add(ABI_PAGE_BYTES_U64)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        if cur == 0 || next > FRAME_END_PHYS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        FRAME_CUR_PHYS = next;
        Ok(FrameId(cur))
    }
}

fn sync_mmio_pml4_entry(hhdm_offset: u64, src_pml4: u64, dst_pml4: u64) {
    if dst_pml4 == 0 || dst_pml4 == src_pml4 {
        return;
    }
    let off = ((KERN_MMIO_MAP_BASE_VA >> 39) & 0x1FF) * 8;
    let src_va = hhdm_offset.wrapping_add(src_pml4).wrapping_add(off);
    let dst_va = hhdm_offset.wrapping_add(dst_pml4).wrapping_add(off);
    // SAFETY: Both PML4 roots are 4 KiB-aligned HHDM tables; slot 368 is supervisor-only (`PTE_USER=0`).
    unsafe {
        core::ptr::write_volatile(
            dst_va as *mut u64,
            core::ptr::read_volatile(src_va as *const u64),
        );
    }
}

/// Discover Intel VT-d `DMAR`, enforce hardware `GCMD.TE` default-deny DMA, map non-identity IOVAs
/// for PCIe Modern VirtIO-blk, and sync the UC+NX MMIO PML4E across kernel/SYSD/CONSOLE page tables.
// ALLOW_REASON: Boot-only VT-d + VirtIO-blk initialization receives validated boot/PML4/ACPI facts without heap struct.
#[allow(clippy::too_many_arguments)]
#[cold]
#[inline(never)]
pub fn init_vtd_and_virtio_blk(
    hhdm: u64,
    frame_base: u64,
    frame_end: u64,
    kernel_pml4: u64,
    sysd_pml4: u64,
    console_pml4: u64,
    acpi: &AcpiDiscoveryReport,
    devs: &[DeviceDescV2],
    portal_hhdm_va: u64,
) -> u16 {
    let Some(dmar) = acpi.dmar_info else {
        return 0;
    };
    if dmar.unit_count == 0 || frame_base == 0 || frame_end <= frame_base {
        return 0;
    }
    // SAFETY: Single-BSP initialization prior to CPL3 entry; seeds physical frame cursor from usable RAM.
    unsafe {
        FRAME_CUR_PHYS = frame_base;
        FRAME_END_PHYS = frame_end;
    }
    let Ok(mut vtd) = VtdHwController::init_from_drhd(
        hhdm,
        dmar.units[0].register_base_phys,
        &mut alloc_kernel_frame,
    ) else {
        return 0;
    };
    if vtd.enable_translation().is_err()
        || vtd
            .map_domain_4k(
                0,
                IOVA_QUEUE_PAGE,
                0x0100_0000,
                true,
                &mut alloc_kernel_frame,
            )
            .is_ok()
        || vtd
            .map_domain_4k(
                VTD_BLK_DOMAIN_ID,
                0,
                0x0100_0000,
                true,
                &mut alloc_kernel_frame,
            )
            .is_ok()
    {
        return 0;
    }
    let serial = Uart16550::com1();
    serial.write_str(KERN_TAG_KERNEL_VTD_DENY_OK);
    serial.write_str(KERN_TAG_KERNEL_VTD_DMA_ENFORCED_OK);

    let Some(blk_dev) = devs.iter().find(|d| {
        d.bus_kind == BUS_KIND_PCIE_ECAM
            && d.vendor_id == VIRTIO_PCI_VENDOR
            && (d.device_id == VIRTIO_PCI_DEV_BLK_MODERN || d.device_id == VIRTIO_PCI_DEV_BLK_TRANS)
    }) else {
        return 0;
    };
    let bdf = blk_dev.bus_addr_bdf as u16;
    let (bus, slot, func) = ((bdf >> 8) as u8, ((bdf >> 3) & 0x1F) as u8, (bdf & 7) as u8);
    let Some(seg) = acpi.mcfg_segments[..acpi.mcfg_count]
        .iter()
        .find(|s| s.segment_group == blk_dev.segment && bus >= s.start_bus && bus <= s.end_bus)
    else {
        return 0;
    };
    let Ok(ecam_read) = EcamReadWindow::new(hhdm, *seg) else {
        return 0;
    };
    let mut caps = [PciVendorCapInfo::default(); 8];
    let Ok(cap_n) = scan_pci_vendor_caps(&ecam_read, bus, slot, func, &mut caps) else {
        return 0;
    };
    let (mut found_mask, mut bar_idx, mut span_end) = (0u8, 0xFFu8, 0usize);
    let (mut c_off, mut n_off, mut n_mult, mut d_off) = (0usize, 0usize, 0u32, 0usize);
    for &c in &caps[..cap_n] {
        let bit = match c.cfg_type {
            1..=4 => 1u8 << (c.cfg_type - 1),
            _ => continue,
        };
        if (found_mask & bit) != 0 {
            continue;
        }
        if bar_idx == 0xFF {
            bar_idx = c.bar;
        } else if c.bar != bar_idx {
            return 0;
        }
        found_mask |= bit;
        let off = c.bar_offset as usize;
        let end = off.saturating_add((c.length as usize).clamp(64, 4096));
        if end > span_end {
            span_end = end;
        }
        if c.cfg_type == 1 {
            c_off = off;
        } else if c.cfg_type == 2 {
            n_off = off;
            n_mult = c.extra_u32;
        } else if c.cfg_type == 4 {
            d_off = off;
        }
    }
    if found_mask != 0b1111 {
        return 0;
    }
    let Ok(bar_phys) = read_bar64_phys(&ecam_read, bus, slot, func, bar_idx) else {
        return 0;
    };
    if bar_phys == 0 || !bar_phys.is_multiple_of(ABI_PAGE_BYTES_U64) {
        return 0;
    }
    let map_pages = span_end.div_ceil(4096).clamp(1, MAX_BAR_MAP_PAGES);
    let perms = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_DEVICE);
    for p in 0..map_pages {
        let delta = (p as u64) * ABI_PAGE_BYTES_U64;
        if map_page_4k_alloc(
            hhdm,
            kernel_pml4,
            KERN_MMIO_MAP_BASE_VA + delta,
            FrameId(bar_phys + delta),
            perms,
            false,
            &mut alloc_kernel_frame,
        )
        .is_err()
        {
            return 0;
        }
    }
    for dst_pml4 in [sysd_pml4, console_pml4] {
        sync_mmio_pml4_entry(hhdm, kernel_pml4, dst_pml4);
    }

    let cmd_bits = PCI_SPEC_CMD_MEM_SPACE | PCI_SPEC_CMD_BUS_MASTER | PCI_SPEC_CMD_INTX_DISABLE;
    if EcamControlWindow::new(ecam_read)
        .set_command_bits(bus, slot, func, cmd_bits, 0)
        .is_err()
    {
        return 0;
    }
    let (Ok(dma0), Ok(dma1)) = (alloc_kernel_frame(), alloc_kernel_frame()) else {
        return 0;
    };
    if vtd
        .attach_bdf_domain(bdf, VTD_BLK_DOMAIN_ID, &mut alloc_kernel_frame)
        .is_err()
    {
        return 0;
    }
    for (iova, frame) in [(IOVA_QUEUE_PAGE, dma0), (IOVA_DATA_PAGE, dma1)] {
        if frame.0 == iova
            || zero_frame(hhdm, frame).is_err()
            || vtd
                .map_domain_4k(
                    VTD_BLK_DOMAIN_ID,
                    iova,
                    frame.0,
                    true,
                    &mut alloc_kernel_frame,
                )
                .is_err()
        {
            return 0;
        }
    }
    let Ok(mmio) = CheckedMmioWindow::new_checked(KERN_MMIO_MAP_BASE_VA, map_pages * 4096) else {
        return 0;
    };
    let Some((total_sectors, supports_flush, notify_va)) =
        init_virtio_queue0(&mmio, c_off, n_off, n_mult, d_off)
    else {
        return 0;
    };
    let (Ok(dma0_hhdm), Ok(dma1_hhdm)) = (phys_to_hhdm(hhdm, dma0.0), phys_to_hhdm(hhdm, dma1.0))
    else {
        return 0;
    };
    // SAFETY: Single-BSP initialization prior to entering CPL3; persists block state in `.bss`.
    unsafe {
        BLK_STATE = VtdVirtioBlkState {
            ready: true,
            supports_flush,
            total_sectors,
            notify_va,
            dma0_hhdm,
            dma1_hhdm,
            portal_surface_hhdm: portal_hhdm_va
                .wrapping_add(u64::from(KERN_CONSOLE_SHM_SURFACE_OFF)),
            avail_idx: 0,
            last_used_idx: 0,
        };
    }
    1
}

/// Dispatch Ring 1 authorized `ClosedSyscallOp::DriverDmaControl` block I/O over VT-d + VirtIO-blk.
pub fn handle_driver_dma_control(subop: u64, lba: u64, shm_off: u64, byte_len: u64) -> u64 {
    let ptr = &raw mut BLK_STATE;
    // SAFETY: Single-BSP Ring 0 syscall handler owns `BLK_STATE` exclusively while at CPL0.
    let st = unsafe { &mut *ptr };
    if subop == BLK_DMA_SUBOP_QUERY_SECTORS {
        return if st.ready { st.total_sectors } else { 0 };
    }
    if !st.ready {
        return u64::MAX;
    }
    match subop {
        BLK_DMA_SUBOP_LOG_PERSIST_MARKER => {
            let tag = match lba {
                1 => KERN_TAG_BLK_PERSIST_WRITE_OK,
                2 => KERN_TAG_BLK_PERSIST_RECOVER_OK,
                _ => return u64::MAX,
            };
            Uart16550::com1().write_str(tag);
            0
        }
        BLK_DMA_SUBOP_FLUSH => {
            let ok = !st.supports_flush
                || submit_blk_op(
                    st.notify_va,
                    st.dma0_hhdm,
                    &mut st.avail_idx,
                    &mut st.last_used_idx,
                    BLK_T_FLUSH,
                    0,
                    0,
                );
            if ok { 0 } else { u64::MAX }
        }
        BLK_DMA_SUBOP_READ_SECTORS | BLK_DMA_SUBOP_WRITE_SECTORS => {
            if byte_len == 0
                || byte_len > 4096
                || !byte_len.is_multiple_of(512)
                || shm_off.checked_add(byte_len).is_none_or(|e| e > 4096)
                || lba
                    .checked_add(byte_len / 512)
                    .is_none_or(|e| e > st.total_sectors)
            {
                return u64::MAX;
            }
            let len = byte_len as usize;
            let shm_va = st.portal_surface_hhdm.wrapping_add(shm_off);
            let is_write = subop == BLK_DMA_SUBOP_WRITE_SECTORS;
            if is_write {
                // SAFETY: Supervisor HHDM `portal_surface_hhdm` (`<= 4096 B`) and `dma1` (`4096 B`)
                // are disjoint, valid, SMAP-safe buffers for `len <= 4096`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        shm_va as *const u8,
                        st.dma1_hhdm as *mut u8,
                        len,
                    );
                }
            }
            if !submit_blk_op(
                st.notify_va,
                st.dma0_hhdm,
                &mut st.avail_idx,
                &mut st.last_used_idx,
                if is_write { BLK_T_OUT } else { BLK_T_IN },
                lba,
                len,
            ) {
                return u64::MAX;
            }
            if !is_write {
                // SAFETY: `dma1` (`4096 B`) and supervisor HHDM `portal_surface_hhdm` (`<= 4096 B`)
                // are disjoint, valid, SMAP-safe buffers for `len <= 4096`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        st.dma1_hhdm as *const u8,
                        shm_va as *mut u8,
                        len,
                    );
                }
            }
            0
        }
        _ => u64::MAX,
    }
}
