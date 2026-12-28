//! Ring 0 Intel VT-d DMA Remapping (`GCMD.TE`), PCIe Bus Master authority, and isolated
//! CPL3 block driver (`BLKDRV.ELF`, `CR3 #3`) BAR/DMA grant & §8.2 fault-quiesce manager
//! (`#![cfg(target_os = "none")]`, ZERO VirtIO register logic in Ring 0!).

#![cfg(target_os = "none")]

use core::sync::atomic::Ordering;

use os_abi::arch_port::FrameId;
use os_abi::blkdrv_shm::{
    BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
    BLKDRV_PORTAL_MAGIC, BLKDRV_STATE_FAULTED, BLKDRV_STATE_QUARANTINED,
    BLKDRV_TRANSPORT_NVME_PCIE, BLKDRV_TRANSPORT_VIRTIO_MODERN, BlkDrvPortal, MAX_DRIVER_RESTARTS,
};
use os_abi::constants::{
    ABI_VERSION, DOMAIN_STORAGE, KERN_DRV_BLK_BAR_VA, KERN_DRV_BLK_DMA_VA, KERN_DRV_BLK_SHM_VA,
    KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
    KERN_TAG_BLK_PERSIST_RECOVER_OK, KERN_TAG_BLK_PERSIST_WRITE_OK, KERN_TAG_KERNEL_BLKDRV_BOUND,
    KERN_TAG_KERNEL_VTD_DENY_OK, KERN_TAG_KERNEL_VTD_DMA_ENFORCED_OK,
    KERN_TAG_SYSD_DRIVER_RESTART_OK, PCI_SPEC_CMD_BUS_MASTER, PCI_SPEC_CMD_INTX_DISABLE,
    PCI_SPEC_CMD_MEM_SPACE,
};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::acpi::BootAcpiSummary;
use os_arch_x86_64::iommu::VtdHwController;
use os_arch_x86_64::paging::unmap_page_4k;

use crate::boot::arch_bringup::log_com1;

use crate::boot::boot_discovery::find_blk_device_bar;
use crate::mm::mem_domain::{
    alloc_contiguous_zeroed_frames_for, alloc_zeroed_frame_for, free_and_scrub_frame_for,
};

const VTD_BLK_DOMAIN_ID: u16 = 1;
const MAX_BAR_MAP_PAGES: usize = 16;
const IOVA_QUEUE_PAGE: u64 = 0x0000_0000_1000_0000;

struct VtdBlkAuthorityState {
    registered: bool,
    bound: bool,
    crashed: bool,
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
    transport_kind: u32,
    dma_base: FrameId,
    grant_epoch: u32,
    restart_count: u32,
    owner_slot: u16,
    owner_gen: u32,
    vtd_ready: bool,
    vtd: VtdHwController,
}

impl VtdBlkAuthorityState {
    const ZERO: Self = Self {
        registered: false,
        bound: false,
        crashed: false,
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
        transport_kind: BLKDRV_TRANSPORT_VIRTIO_MODERN,
        dma_base: FrameId(0),
        grant_epoch: 0,
        restart_count: 0,
        owner_slot: 0,
        owner_gen: 0,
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
    if blkdrv_pml4 == 0 || blkdrv_shm_hhdm == 0 || acpi.mcfg_count == 0 {
        return 0;
    }
    // SAFETY: Single-BSP initialization prior to CPL3 entry; mutates `.bss` `AUTH_STATE` directly.
    let st = unsafe { &mut *(&raw mut AUTH_STATE) };
    st.hhdm = hhdm;
    st.blkdrv_pml4 = blkdrv_pml4;
    st.blkdrv_shm_hhdm = blkdrv_shm_hhdm;
    let seg = acpi.mcfg_segments[0];
    let drhd_base = acpi.resolve_dmar_base_for_segment(seg.segment_group);
    if drhd_base == 0
        || st
            .vtd
            .init_from_drhd_in_place(hhdm, drhd_base, &mut alloc_kernel_frame)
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

    let Some(bdf) = virtio_blk_bdf else {
        return 0;
    };
    let bus = (bdf >> 8) as u8;
    if bus < seg.start_bus || bus > seg.end_bus || seg.ecam_base_phys == 0 {
        return 0;
    }
    let cfg_va = hhdm.wrapping_add(seg.ecam_base_phys).wrapping_add(
        (u64::from(bus.wrapping_sub(seg.start_bus)) << 20) | (u64::from(bdf & 0xFF) << 12),
    );
    st.pci_cmd_va = cfg_va | 4;
    let mut caps = [0u32; 4];
    let Some((bar_phys, is_nvme)) = find_blk_device_bar(cfg_va, &mut caps) else {
        return 0;
    };
    st.bar_phys = bar_phys;
    if is_nvme {
        st.bar_pages = 4;
        st.transport_kind = BLKDRV_TRANSPORT_NVME_PCIE;
    } else {
        let [c, n, nm, d] = caps;
        let pages = ((c.max(n).max(d) as usize + 0x1FFF) >> 12).clamp(1, MAX_BAR_MAP_PAGES);
        st.bar_pages = pages;
        (st.common_off, st.notify_off, st.notify_mult, st.device_off) = (c, n, nm, d);
    }

    if st
        .vtd
        .attach_bdf_domain(bdf, VTD_BLK_DOMAIN_ID, &mut alloc_kernel_frame)
        .is_err()
    {
        return 0;
    }
    st.vtd_ready = true;
    1
}

/// Record whether an isolated `BLKDRV.ELF` slot was installed at boot.
#[cold]
pub fn set_blkdrv_registered(reg: bool) {
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP Ring 0 boot/teardown mutation of `.bss` `AUTH_STATE`.
    unsafe { (*p).registered = reg };
}

/// Record a `BLKDRV.ELF` crash fault, quiescing hardware DMA and quarantining on budget exhaustion.
#[cold]
#[inline(never)]
pub fn record_blkdrv_fault() -> bool {
    quiesce_and_revoke_driver_grant();
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP Ring 0 fault handler (`IF=0`).
    unsafe {
        let st = &mut *p;
        st.crashed = true;
        if st.restart_count >= MAX_DRIVER_RESTARTS {
            st.quarantined = true;
            write_portal_state(st, BLKDRV_STATE_QUARANTINED);
        }
        st.quarantined
    }
}

/// Returns `true` iff VT-d + PCIe Modern VirtIO-blk + staged `BLKDRV.ELF` are ready for Ring 1 bind.
pub fn is_blkdrv_available() -> bool {
    let p = &raw const AUTH_STATE;
    // SAFETY: Single-BSP CPL0 read of `.bss` authority state.
    unsafe { (*p).vtd_ready && !(*p).quarantined }
}

/// Current exclusive `BLKDRV` owner slot index (`0` = `SLOT_SYSD`, `u16::MAX` = quarantined/revoked).
#[inline]
pub fn blk_owner_slot() -> usize {
    let p = &raw const AUTH_STATE;
    // SAFETY: Single-BSP CPL0 read of `.bss` authority state.
    unsafe { usize::from((*p).owner_slot) }
}

/// Returns `true` iff `(slot, gen)` is the sole active physical owner of `BLKDRV` + `KERN_DRV_BLK_SHM_VA`.
#[inline]
pub fn is_blk_owner(slot: usize, slot_gen: u32) -> bool {
    let p = &raw const AUTH_STATE;
    // SAFETY: Single-BSP CPL0 read of `.bss` authority state.
    unsafe { usize::from((*p).owner_slot) == slot && (*p).owner_gen == slot_gen }
}

/// Atomically quiesce `BLKDRV`, unmap `KERN_DRV_BLK_SHM_VA` from `sysd_pml4`, and map it RW+NX
/// exclusively into `target_pml4` (`STORAGED.ELF`). Forward-only (`owner_slot: 0 -> target_slot`).
#[cold]
pub fn transfer_blk_owner(
    sysd_pml4: u64,
    target_slot: usize,
    target_gen: u32,
    target_pml4: u64,
) -> Result<(), KernelErrorCode> {
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP CPL0 syscall handler owns `AUTH_STATE` exclusively (`IF=0`).
    let st = unsafe { &mut *p };
    if !st.vtd_ready || st.quarantined || st.owner_slot != 0 {
        return Err(KernelErrorCode::PermissionDenied);
    }
    quiesce_and_revoke_driver_grant();
    if st.quarantined {
        return Err(KernelErrorCode::PermissionDenied);
    }
    unmap_pages_kernel(sysd_pml4, KERN_DRV_BLK_SHM_VA, 2);
    let shm_phys = st.blkdrv_shm_hhdm.wrapping_sub(st.hhdm);
    let rw_pp = 2u32 | (u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE) << 16);
    if map_run_kernel(target_pml4, KERN_DRV_BLK_SHM_VA, shm_phys, rw_pp).is_err() {
        st.owner_slot = u16::MAX;
        st.owner_gen = 0;
        return Err(KernelErrorCode::QuotaExceeded);
    }
    st.owner_slot = target_slot as u16;
    st.owner_gen = target_gen;
    Ok(())
}

/// Fail-closed ForwardRecovery hook when an owning `STORAGED` slot faults, exits, or is reaped:
/// quiesces `BLKDRV` DMA, unmaps `KERN_DRV_BLK_SHM_VA` from `pml4`, and never returns ownership to `SYSD`.
#[cold]
#[inline(never)]
pub fn revoke_blk_owner_slot(slot: usize, pml4: u64) {
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP CPL0 trap/syscall handler owns `AUTH_STATE` exclusively (`IF=0`).
    let st = unsafe { &mut *p };
    if slot == 0 || usize::from(st.owner_slot) != slot {
        return;
    }
    quiesce_and_revoke_driver_grant();
    if pml4 != 0 {
        unmap_pages_kernel(pml4, KERN_DRV_BLK_SHM_VA, 2);
    }
    st.owner_slot = u16::MAX;
    st.owner_gen = 0;
}

/// Shared Ring 0 `map_run` wrapper eliminating repeated `hhdm` / `&mut alloc_kernel_frame` setup.
#[cold]
#[inline(never)]
pub fn map_run_kernel(
    pml4: u64,
    va: u64,
    phys: u64,
    pages_and_perms: u32,
) -> Result<(), KernelErrorCode> {
    os_arch_x86_64::user_vspace::map_run(
        &[crate::mm::mem_domain::hhdm_offset(), pml4],
        va,
        phys,
        pages_and_perms,
        &mut alloc_kernel_frame,
    )
}

#[cold]
#[inline(never)]
pub fn unmap_pages_kernel(pml4: u64, va: u64, pages: usize) {
    os_arch_x86_64::user_vspace::unmap_ring1_client_portal(
        crate::mm::mem_domain::hhdm_offset(),
        pml4,
        va,
        pages,
    );
}

#[cold]
#[inline(never)]
pub fn unmap_4k_page(hhdm: u64, pml4: u64, va: u64) -> bool {
    unmap_page_4k(hhdm, pml4, va).is_ok()
}

#[inline(always)]
const fn dma_page_count(st: &VtdBlkAuthorityState) -> usize {
    if st.transport_kind != 0 { 5 } else { 2 }
}

/// Shared `0..dma_pages` loop (`op`: `0` = VT-d map, `1` = VT-d unmap, `2` = scrub+free frames).
#[cold]
#[inline(never)]
fn dma_pages_op(st: &mut VtdBlkAuthorityState, base_phys: u64, op: u8) -> bool {
    let mut ok = true;
    let mut i = 0u64;
    let n = dma_page_count(st) as u64;
    while i < n {
        let off = i << 12;
        if op == 2 {
            if base_phys != 0 {
                let _ = free_and_scrub_frame_for(DOMAIN_STORAGE, FrameId(base_phys + off));
            }
        } else {
            let iova = IOVA_QUEUE_PAGE + off;
            ok &= if op == 0 {
                vtd_map_4k_rw(&mut st.vtd, VTD_BLK_DOMAIN_ID, iova, base_phys + off).is_ok()
            } else {
                st.vtd.unmap_domain_4k(VTD_BLK_DOMAIN_ID, iova).is_ok()
            };
        }
        i += 1;
    }
    ok
}

#[cold]
#[inline(never)]
fn set_pci_cmd(st: &VtdBlkAuthorityState, set: u16, clear: u16) -> bool {
    if st.pci_cmd_va == 0 {
        return false;
    }
    let ptr = st.pci_cmd_va as *mut u16;
    // SAFETY: `pci_cmd_va` points to the validated PCI Command register (offset +4) in HHDM ECAM.
    let next = unsafe { (core::ptr::read_volatile(ptr) & !clear) | set };
    // SAFETY: Writing validated PCI Command register (`MEM_SPACE`/`BUS_MASTER`/`INTX_DISABLE`).
    unsafe { core::ptr::write_volatile(ptr, next) };
    true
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
    if st.crashed {
        if st.restart_count >= MAX_DRIVER_RESTARTS {
            st.quarantined = true;
            write_portal_state(st, BLKDRV_STATE_QUARANTINED);
            return Err(KernelErrorCode::PermissionDenied);
        }
        st.restart_count = st.restart_count.wrapping_add(1);
        st.crashed = false;
    }
    let dma_pages = dma_page_count(st);
    let base_phys = alloc_contiguous_zeroed_frames_for(DOMAIN_STORAGE, dma_pages)?;
    st.dma_base = base_phys;
    if base_phys.0 == IOVA_QUEUE_PAGE || !dma_pages_op(st, base_phys.0, 0) {
        st.dma_base = FrameId(0);
        let _ = dma_pages_op(st, base_phys.0, 2);
        return Err(KernelErrorCode::InvalidField);
    }

    let bar_pp = (st.bar_pages as u32)
        | (u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_DEVICE) << 16);
    let dma_pp = (dma_pages as u32) | (u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE) << 16);
    let (bar_va, dma_va) = (KERN_DRV_BLK_BAR_VA, KERN_DRV_BLK_DMA_VA);
    map_run_kernel(st.blkdrv_pml4, bar_va, st.bar_phys, bar_pp)?;
    map_run_kernel(st.blkdrv_pml4, dma_va, base_phys.0, dma_pp)?;

    let cmd_bits = PCI_SPEC_CMD_MEM_SPACE | PCI_SPEC_CMD_BUS_MASTER | PCI_SPEC_CMD_INTX_DISABLE;
    if !set_pci_cmd(st, cmd_bits, 0) {
        return Err(KernelErrorCode::InvalidField);
    }

    st.grant_epoch = st.grant_epoch.wrapping_add(1);
    st.bound = true;

    // SAFETY: `blkdrv_shm_hhdm` is a validated 8 KiB HHDM WB-RAM alias owned by Ring 0 during grant setup.
    unsafe {
        let p = &mut *(st.blkdrv_shm_hhdm as *mut BlkDrvPortal);
        core::ptr::write_bytes(p as *mut BlkDrvPortal, 0, 1);
        (p.magic, p.abi_version, p.grant_epoch, p.restart_count) = (
            BLKDRV_PORTAL_MAGIC,
            ABI_VERSION,
            st.grant_epoch,
            st.restart_count,
        );
        (p.bar_user_va, p.bar_len_bytes) = (bar_va, (st.bar_pages << 12) as u32);
        (
            p.common_off,
            p.notify_off,
            p.notify_mult,
            p.device_off,
            p.transport_kind,
        ) = (
            st.common_off,
            st.notify_off,
            st.notify_mult,
            st.device_off,
            st.transport_kind,
        );
        (p.dma_user_va, p.dma_iova_base) = (dma_va, IOVA_QUEUE_PAGE);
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
    let dma_pages = dma_page_count(st);
    let revoke_ok = set_pci_cmd(st, 0, PCI_SPEC_CMD_BUS_MASTER) & dma_pages_op(st, 0, 1);
    unmap_pages_kernel(st.blkdrv_pml4, KERN_DRV_BLK_BAR_VA, st.bar_pages);
    unmap_pages_kernel(st.blkdrv_pml4, KERN_DRV_BLK_DMA_VA, dma_pages);
    st.bound = false;
    let base = st.dma_base.0;
    st.dma_base = FrameId(0);
    if revoke_ok {
        let _ = dma_pages_op(st, base, 2);
        write_portal_state(st, BLKDRV_STATE_FAULTED);
    } else {
        st.quarantined = true;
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

/// Live VT-d & isolated block driver telemetry `(vtd_enforced, reg, bound, quar, grant_epoch, restarts)`.
#[inline]
pub fn telemetry() -> (u8, u8, u8, u8, u32, u32) {
    let ptr = &raw const AUTH_STATE;
    // SAFETY: Single-BSP Ring 0 read of `.bss` VT-d authority state.
    unsafe {
        let st = &*ptr;
        (
            u8::from(st.vtd_ready),
            u8::from(st.registered),
            u8::from(st.bound),
            u8::from(st.quarantined),
            st.grant_epoch,
            st.restart_count,
        )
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
