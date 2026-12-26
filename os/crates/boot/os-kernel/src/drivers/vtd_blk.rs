//! Ring 0 Intel VT-d DMA Remapping (`GCMD.TE`), PCIe Bus Master authority, and isolated
//! CPL3 block driver (`BLKDRV.ELF`, `CR3 #3`) BAR/DMA grant & §8.2 fault-quiesce manager
//! (`#![cfg(target_os = "none")]`, ZERO VirtIO register logic in Ring 0!).

#![cfg(target_os = "none")]

use core::sync::atomic::Ordering;

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::blkdrv_shm::{
    BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
    BLKDRV_PORTAL_MAGIC, BLKDRV_STATE_FAULTED, BLKDRV_STATE_QUARANTINED, BLKDRV_STATE_UNBOUND,
    BlkDrvPortal, MAX_DRIVER_RESTARTS,
};
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, ABI_VERSION, DOMAIN_STORAGE, KERN_DRV_BLK_BAR_VA, KERN_DRV_BLK_DMA_VA,
    KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
    KERN_TAG_BLK_PERSIST_RECOVER_OK, KERN_TAG_BLK_PERSIST_WRITE_OK, KERN_TAG_KERNEL_BLKDRV_BOUND,
    KERN_TAG_KERNEL_VTD_DENY_OK, KERN_TAG_KERNEL_VTD_DMA_ENFORCED_OK,
    KERN_TAG_SYSD_DRIVER_RESTART_OK, PCI_SPEC_CMD_BUS_MASTER, PCI_SPEC_CMD_INTX_DISABLE,
    PCI_SPEC_CMD_MEM_SPACE,
};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::acpi::BootAcpiSummary;
use os_arch_x86_64::iommu::VtdHwController;
use os_arch_x86_64::paging::{map_page_4k_dyn, unmap_page_4k};
use os_arch_x86_64::pci::EcamReadWindow;

use crate::boot::arch_bringup::log_com1;

use crate::boot::boot_discovery::find_virtio_blk_caps;
use crate::mm::mem_domain::{
    alloc_contiguous_zeroed_frames_for, alloc_zeroed_frame_for, free_and_scrub_frame_for,
};

const VTD_BLK_DOMAIN_ID: u16 = 1;
const MAX_BAR_MAP_PAGES: usize = 16;
const IOVA_QUEUE_PAGE: u64 = 0x0000_0000_1000_0000;
const IOVA_DATA_PAGE: u64 = 0x0000_0000_1000_1000;

struct VtdBlkAuthorityState {
    bound: bool,
    quarantined: bool,
    hhdm: u64,
    blkdrv_pml4: u64,
    blkdrv_shm_hhdm: u64,
    pci_cmd_va: u64,
    bar_phys: u64,
    bar_pages: usize,
    common_off: u32,
    notify_off: u32,
    notify_mult: u32,
    device_off: u32,
    dma: [FrameId; 2],
    grant_epoch: u32,
    restart_count: u32,
    vtd_ready: bool,
    vtd: VtdHwController,
}

impl VtdBlkAuthorityState {
    const ZERO: Self = Self {
        bound: false,
        quarantined: false,
        hhdm: 0,
        blkdrv_pml4: 0,
        blkdrv_shm_hhdm: 0,
        pci_cmd_va: 0,
        bar_phys: 0,
        bar_pages: 0,
        common_off: 0,
        notify_off: 0,
        notify_mult: 0,
        device_off: 0,
        dma: [FrameId(0); 2],
        grant_epoch: 0,
        restart_count: 0,
        vtd_ready: false,
        vtd: VtdHwController::new_zeroed(),
    };
}

static mut AUTH_STATE: VtdBlkAuthorityState = VtdBlkAuthorityState::ZERO;

#[cold]
#[inline(never)]
fn vtd_map_4k_rw(
    vtd: &mut VtdHwController,
    dom: u16,
    iova: u64,
    pa: u64,
) -> Result<(), KernelErrorCode> {
    vtd.map_domain_4k(dom, iova, pa, true, &mut alloc_kernel_frame)
}

#[inline(never)]
pub fn alloc_kernel_frame() -> Result<FrameId, KernelErrorCode> {
    alloc_zeroed_frame_for(DOMAIN_STORAGE)
}

/// Discover Intel VT-d `DMAR`, enforce hardware `GCMD.TE` default-deny DMA, locate PCIe Modern
/// VirtIO-blk BAR/caps, and stage Ring 0 authority state (WITHOUT enabling Bus Master yet!).
#[cold]
#[inline(never)]
pub fn init_vtd_blk_authority(
    hhdm: u64,
    blkdrv_pml4: u64,
    blkdrv_shm_hhdm: u64,
    acpi: &BootAcpiSummary,
    virtio_blk_bdf: Option<u16>,
) -> u16 {
    if !acpi.dmar_present
        || acpi.dmar_unit_count == 0
        || blkdrv_pml4 == 0
        || blkdrv_shm_hhdm == 0
        || acpi.mcfg_count == 0
    {
        return 0;
    }
    // SAFETY: Single-BSP initialization prior to CPL3 entry; mutates `.bss` `AUTH_STATE` directly.
    let st = unsafe { &mut *(&raw mut AUTH_STATE) };
    if st
        .vtd
        .init_from_drhd_in_place(hhdm, acpi.dmar_unit0_base, &mut alloc_kernel_frame)
        .is_err()
        || st.vtd.enable_translation().is_err()
    {
        return 0;
    }
    if vtd_map_4k_rw(&mut st.vtd, 0, IOVA_QUEUE_PAGE, 0x0100_0000).is_ok()
        || vtd_map_4k_rw(&mut st.vtd, VTD_BLK_DOMAIN_ID, 0x123, 0x0100_0000).is_ok()
    {
        return 0;
    }
    log_com1(KERN_TAG_KERNEL_VTD_DENY_OK);
    log_com1(KERN_TAG_KERNEL_VTD_DMA_ENFORCED_OK);

    let seg = acpi.mcfg_segments[0];
    let Ok(ecam) = EcamReadWindow::new(hhdm, seg) else {
        return 0;
    };
    let Some(bdf) = virtio_blk_bdf else {
        return 0;
    };
    let bus = (bdf >> 8) as u8;
    let Some((bar_phys, common_off, notify_off, notify_mult, device_off)) =
        find_virtio_blk_caps(&ecam, bdf)
    else {
        return 0;
    };
    let max_off = common_off
        .max(notify_off)
        .max(device_off)
        .saturating_add(0x1000) as usize;
    let bar_pages = max_off.div_ceil(4096).clamp(1, MAX_BAR_MAP_PAGES);

    if st
        .vtd
        .attach_bdf_domain(bdf, VTD_BLK_DOMAIN_ID, &mut alloc_kernel_frame)
        .is_err()
    {
        return 0;
    }

    st.hhdm = hhdm;
    st.blkdrv_pml4 = blkdrv_pml4;
    st.blkdrv_shm_hhdm = blkdrv_shm_hhdm;
    st.pci_cmd_va = hhdm.wrapping_add(seg.ecam_base_phys).wrapping_add(
        (u64::from(bus.wrapping_sub(seg.start_bus)) << 20) | (u64::from(bdf & 0xFF) << 12) | 4,
    );
    st.bar_phys = bar_phys;
    st.bar_pages = bar_pages;
    st.common_off = common_off;
    st.notify_off = notify_off;
    st.notify_mult = notify_mult;
    st.device_off = device_off;
    st.vtd_ready = true;
    1
}

/// Returns `true` iff VT-d + PCIe Modern VirtIO-blk + staged `BLKDRV.ELF` are ready for Ring 1 bind.
pub fn is_blkdrv_available() -> bool {
    let p = &raw const AUTH_STATE;
    // SAFETY: Single-BSP CPL0 read of `.bss` authority state.
    unsafe { (*p).vtd_ready && !(*p).quarantined }
}

#[cold]
#[inline(never)]
pub fn map_4k_with_alloc(
    hhdm: u64,
    pml4: u64,
    va: u64,
    frame: FrameId,
    perms: PagePerms,
    allow_mmio: bool,
) -> Result<(), KernelErrorCode> {
    map_page_4k_dyn(
        hhdm,
        pml4,
        va,
        frame,
        perms,
        allow_mmio,
        &mut alloc_kernel_frame,
    )
}

#[cold]
#[inline(never)]
pub fn unmap_4k_page(hhdm: u64, pml4: u64, va: u64) -> bool {
    unmap_page_4k(hhdm, pml4, va).is_ok()
}

#[cold]
fn free_dma_frames(frames: &mut [FrameId; 2]) {
    for f in frames.iter_mut() {
        if f.0 != 0 {
            let _ = free_and_scrub_frame_for(DOMAIN_STORAGE, *f);
            *f = FrameId(0);
        }
    }
}

#[cold]
#[inline(never)]
fn set_pci_cmd(st: &VtdBlkAuthorityState, set: u16, clear: u16) -> Result<u16, KernelErrorCode> {
    if st.pci_cmd_va == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let ptr = st.pci_cmd_va as *mut u16;
    // SAFETY: `pci_cmd_va` points to the validated PCI Command register (offset +4) in HHDM ECAM.
    let next = unsafe { (core::ptr::read_volatile(ptr) & !clear) | set };
    // SAFETY: Writing validated PCI Command register (`MEM_SPACE`/`BUS_MASTER`/`INTX_DISABLE`).
    unsafe { core::ptr::write_volatile(ptr, next) };
    Ok(next)
}

/// Ring 1 `ClosedSyscallOp::DriverGrantBind(BIND)`: scrub DMA, bind VT-d IOVAs, map UC+NX BAR &
/// RW+NX DMA into `BLKDRV.ELF` `PML4 #3`, enable PCI Bus Master, and stamp `BlkDrvPortal`.
#[cold]
pub fn bind_driver_grant() -> Result<u32, KernelErrorCode> {
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP CPL0 syscall handler has exclusive access to `AUTH_STATE`.
    let st = unsafe { &mut *p };
    if !st.vtd_ready || st.quarantined || st.bound {
        return Err(KernelErrorCode::PermissionDenied);
    }
    let Some(base_phys) = (match st.grant_epoch {
        e if e > MAX_DRIVER_RESTARTS => {
            st.quarantined = true;
            write_portal_state(st, BLKDRV_STATE_QUARANTINED);
            return Err(KernelErrorCode::PermissionDenied);
        }
        _ => alloc_contiguous_zeroed_frames_for(DOMAIN_STORAGE, 2).ok(),
    }) else {
        return Err(KernelErrorCode::QuotaExceeded);
    };
    st.dma = [base_phys, FrameId(base_phys.0 + ABI_PAGE_BYTES_U64)];
    if st.dma[0].0 == IOVA_QUEUE_PAGE {
        free_dma_frames(&mut st.dma);
        return Err(KernelErrorCode::InvalidField);
    }
    vtd_map_4k_rw(&mut st.vtd, VTD_BLK_DOMAIN_ID, IOVA_QUEUE_PAGE, st.dma[0].0)?;
    vtd_map_4k_rw(&mut st.vtd, VTD_BLK_DOMAIN_ID, IOVA_DATA_PAGE, st.dma[1].0)?;

    let bar_pp = (st.bar_pages as u32)
        | (u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_DEVICE) << 16);
    let dma_pp = 2u32 | (u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE) << 16);
    let blk_dst = [st.hhdm, st.blkdrv_pml4];
    os_arch_x86_64::user_vspace::map_run(
        &blk_dst,
        KERN_DRV_BLK_BAR_VA,
        st.bar_phys,
        bar_pp,
        &mut alloc_kernel_frame,
    )?;
    os_arch_x86_64::user_vspace::map_run(
        &blk_dst,
        KERN_DRV_BLK_DMA_VA,
        base_phys.0,
        dma_pp,
        &mut alloc_kernel_frame,
    )?;

    let cmd_bits = PCI_SPEC_CMD_MEM_SPACE | PCI_SPEC_CMD_BUS_MASTER | PCI_SPEC_CMD_INTX_DISABLE;
    set_pci_cmd(st, cmd_bits, 0)?;

    if st.grant_epoch > 0 {
        st.restart_count = st.restart_count.saturating_add(1);
    }
    st.grant_epoch = st.grant_epoch.saturating_add(1);
    st.bound = true;

    // SAFETY: `blkdrv_shm_hhdm` is a validated 8 KiB HHDM WB-RAM alias owned by Ring 0 during grant setup.
    unsafe {
        let portal = st.blkdrv_shm_hhdm as *mut BlkDrvPortal;
        core::ptr::write_bytes(portal, 0, 1);
        (*portal).magic = BLKDRV_PORTAL_MAGIC;
        (*portal).abi_version = ABI_VERSION;
        (*portal).state = BLKDRV_STATE_UNBOUND;
        (*portal).grant_epoch = st.grant_epoch;
        (*portal).restart_count = st.restart_count;
        (*portal).bar_user_va = KERN_DRV_BLK_BAR_VA;
        (*portal).bar_len_bytes = (st.bar_pages * 4096) as u32;
        (*portal).common_off = st.common_off;
        (*portal).notify_off = st.notify_off;
        (*portal).notify_mult = st.notify_mult;
        (*portal).device_off = st.device_off;
        (*portal).dma_user_va = KERN_DRV_BLK_DMA_VA;
        (*portal).dma_iova_base = IOVA_QUEUE_PAGE;
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    if st.grant_epoch == 1 {
        log_com1(KERN_TAG_KERNEL_BLKDRV_BOUND);
    }
    Ok(st.grant_epoch)
}

/// Strict `SYSTEM_ARCHITECTURE.md §8.2` hardware quiesce & revocation on `BLKDRV.ELF` fault or revoke.
/// Quarantines DMA frames and blocks rebind whenever PCI Bus Master stop or VT-d unmap/IOTLB fails.
#[cold]
#[inline(never)]
pub fn quiesce_and_revoke_driver_grant() {
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP CPL0 trap/syscall handler owns `AUTH_STATE` exclusively.
    let st = unsafe { &mut *p };
    if !st.vtd_ready || !st.bound {
        return;
    }
    let revoke_ok = set_pci_cmd(st, 0, PCI_SPEC_CMD_BUS_MASTER).is_ok()
        & st.vtd
            .unmap_domain_4k(VTD_BLK_DOMAIN_ID, IOVA_QUEUE_PAGE)
            .is_ok()
        & st.vtd
            .unmap_domain_4k(VTD_BLK_DOMAIN_ID, IOVA_DATA_PAGE)
            .is_ok();
    os_arch_x86_64::user_vspace::unmap_ring1_client_portal(
        st.hhdm,
        st.blkdrv_pml4,
        KERN_DRV_BLK_BAR_VA,
        st.bar_pages,
    );
    os_arch_x86_64::user_vspace::unmap_ring1_client_portal(
        st.hhdm,
        st.blkdrv_pml4,
        KERN_DRV_BLK_DMA_VA,
        2,
    );
    st.bound = false;
    if revoke_ok {
        // Hardware Bus Master disabled & VT-d IOTLB flushed: safe to scrub & reclaim DMA frames.
        free_dma_frames(&mut st.dma);
        write_portal_state(st, BLKDRV_STATE_FAULTED);
    } else {
        // Revocation unverified: permanently quarantine DMA frames and forbid driver rebind!
        st.quarantined = true;
        crate::mm::mem_domain::record_quarantined_frame();
        crate::mm::mem_domain::record_quarantined_frame();
        write_portal_state(st, BLKDRV_STATE_QUARANTINED);
    }
}

#[cold]
#[inline(never)]
fn write_portal_state(st: &VtdBlkAuthorityState, state: u16) {
    if st.blkdrv_shm_hhdm == 0 {
        return;
    }
    let ptr = st.blkdrv_shm_hhdm as *mut BlkDrvPortal;
    // SAFETY: `blkdrv_shm_hhdm` is a validated 8 KiB HHDM WB-RAM alias for `BlkDrvPortal`.
    unsafe {
        (*ptr).state = state;
        (*ptr).driver_ready = 0;
        (*ptr).grant_epoch = st.grant_epoch;
        (*ptr).restart_count = st.restart_count;
    }
    core::sync::atomic::fence(Ordering::Release);
}

/// Live VT-d & isolated block driver authority counters `(vtd_enforced, grant_epoch, restart_count)`.
#[inline]
pub fn telemetry() -> (u8, u32, u32) {
    let ptr = &raw const AUTH_STATE;
    // SAFETY: Single-BSP Ring 0 read of `.bss` VT-d authority state.
    unsafe {
        let st = &*ptr;
        (u8::from(st.vtd_ready), st.grant_epoch, st.restart_count)
    }
}

/// Emit Ring 1 authorized block persistence / driver restart telemetry marker.
pub fn log_blkdrv_marker(code: u64) -> u64 {
    let tag = match code {
        BLKDRV_MARKER_PERSIST_WRITE => KERN_TAG_BLK_PERSIST_WRITE_OK,
        BLKDRV_MARKER_PERSIST_RECOVER => KERN_TAG_BLK_PERSIST_RECOVER_OK,
        BLKDRV_MARKER_DRIVER_RESTART => KERN_TAG_SYSD_DRIVER_RESTART_OK,
        _ => return u64::MAX,
    };
    log_com1(tag);
    0
}
