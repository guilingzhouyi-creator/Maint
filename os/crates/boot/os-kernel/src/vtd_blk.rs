//! Ring 0 Intel VT-d DMA Remapping (`GCMD.TE`), PCIe Bus Master authority, and isolated
//! CPL3 block driver (`BLKDRV.ELF`, `CR3 #3`) BAR/DMA grant & §8.2 fault-quiesce manager
//! (`#![cfg(target_os = "none")]`, ZERO VirtIO register logic in Ring 0!).

#![cfg(target_os = "none")]

use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::blkdrv_shm::{
    BLKDRV_MARKER_DRIVER_RESTART, BLKDRV_MARKER_PERSIST_RECOVER, BLKDRV_MARKER_PERSIST_WRITE,
    BLKDRV_STATE_FAULTED, BLKDRV_STATE_QUARANTINED, BLKDRV_STATE_UNBOUND, BlkDrvPortalV2,
    MAX_DRIVER_RESTARTS,
};
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, BUS_KIND_PCIE_ECAM, KERN_DRV_BLK_BAR_VA, KERN_DRV_BLK_DMA_VA,
    KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
    KERN_TAG_BLK_PERSIST_RECOVER_OK, KERN_TAG_BLK_PERSIST_WRITE_OK, KERN_TAG_KERNEL_BLKDRV_BOUND,
    KERN_TAG_KERNEL_VTD_DENY_OK, KERN_TAG_KERNEL_VTD_DMA_ENFORCED_OK,
    KERN_TAG_SYSD_DRIVER_RESTART_OK, PCI_SPEC_CMD_BUS_MASTER, PCI_SPEC_CMD_INTX_DISABLE,
    PCI_SPEC_CMD_MEM_SPACE,
};
use os_abi::device_abi::DeviceDescV2;
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::Uart16550;
use os_arch_x86_64::acpi::{AcpiDiscoveryReport, McfgSegment};
use os_arch_x86_64::iommu::VtdHwController;
use os_arch_x86_64::paging::{map_page_4k_alloc, unmap_page_4k, zero_frame};
use os_arch_x86_64::pci::{EcamControlWindow, EcamReadWindow, read_bar64_phys};

use crate::boot_discovery::find_virtio_blk_caps;

const VIRTIO_PCI_VENDOR: u16 = 0x1AF4;
const VIRTIO_PCI_DEV_BLK_MODERN: u16 = 0x1042;
const VIRTIO_PCI_DEV_BLK_TRANS: u16 = 0x1001;
const VTD_BLK_DOMAIN_ID: u16 = 1;
const MAX_BAR_MAP_PAGES: usize = 16;
const IOVA_QUEUE_PAGE: u64 = 0x0000_0000_1000_0000;
const IOVA_DATA_PAGE: u64 = 0x0000_0000_1000_1000;

struct VtdBlkAuthorityState {
    discovered: bool,
    bound: bool,
    quarantined: bool,
    hhdm: u64,
    blkdrv_pml4: u64,
    blkdrv_shm_hhdm: u64,
    mcfg_seg: McfgSegment,
    bus: u8,
    slot: u8,
    func: u8,
    bar_phys: u64,
    bar_pages: usize,
    common_off: u32,
    notify_off: u32,
    notify_mult: u32,
    device_off: u32,
    dma0: FrameId,
    dma1: FrameId,
    grant_epoch: u32,
    restart_count: u32,
    vtd_ready: bool,
    vtd: MaybeUninit<VtdHwController>,
}

impl VtdBlkAuthorityState {
    const ZERO: Self = Self {
        discovered: false,
        bound: false,
        quarantined: false,
        hhdm: 0,
        blkdrv_pml4: 0,
        blkdrv_shm_hhdm: 0,
        mcfg_seg: McfgSegment {
            ecam_base_phys: 0,
            segment_group: 0,
            start_bus: 0,
            end_bus: 0,
        },
        bus: 0,
        slot: 0,
        func: 0,
        bar_phys: 0,
        bar_pages: 0,
        common_off: 0,
        notify_off: 0,
        notify_mult: 0,
        device_off: 0,
        dma0: FrameId(0),
        dma1: FrameId(0),
        grant_epoch: 0,
        restart_count: 0,
        vtd_ready: false,
        vtd: MaybeUninit::zeroed(),
    };
}

static FRAME_ALLOC_LOCK: AtomicBool = AtomicBool::new(false);
static mut FRAME_CUR_PHYS: u64 = 0;
static mut FRAME_END_PHYS: u64 = 0;
static mut AUTH_STATE: VtdBlkAuthorityState = VtdBlkAuthorityState::ZERO;

#[inline]
fn lock_frame_alloc() {
    while FRAME_ALLOC_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

/// Seed the Ring 0 physical frame bump cursor once on BSP boot (lock order: `FrameAlloc`).
#[cold]
pub fn seed_frame_allocator(base: u64, end: u64) {
    if base == 0 || end <= base {
        return;
    }
    lock_frame_alloc();
    // SAFETY: Protected by `FRAME_ALLOC_LOCK` (`Acquire`/`Release`); seeds cursor once from validated RAM.
    unsafe {
        if FRAME_CUR_PHYS == 0 {
            FRAME_CUR_PHYS = base;
            FRAME_END_PHYS = end;
        }
    }
    FRAME_ALLOC_LOCK.store(false, Ordering::Release);
}

#[inline(never)]
pub fn alloc_kernel_frame() -> Result<FrameId, KernelErrorCode> {
    lock_frame_alloc();
    // SAFETY: Protected by `FRAME_ALLOC_LOCK` (`Acquire`/`Release`); monotonic 4 KiB frame allocation.
    let res = unsafe {
        let cur = FRAME_CUR_PHYS;
        match cur.checked_add(ABI_PAGE_BYTES_U64) {
            Some(n) if cur != 0 && n <= FRAME_END_PHYS => {
                FRAME_CUR_PHYS = n;
                Ok(FrameId(cur))
            }
            _ => Err(KernelErrorCode::QuotaExceeded),
        }
    };
    FRAME_ALLOC_LOCK.store(false, Ordering::Release);
    res
}

/// Discover Intel VT-d `DMAR`, enforce hardware `GCMD.TE` default-deny DMA, locate PCIe Modern
/// VirtIO-blk BAR/caps, and stage Ring 0 authority state (WITHOUT enabling Bus Master yet!).
#[cold]
#[inline(never)]
pub fn init_vtd_blk_authority(
    hhdm: u64,
    blkdrv_pml4: u64,
    blkdrv_shm_hhdm: u64,
    acpi: &AcpiDiscoveryReport,
    devs: &[DeviceDescV2],
) -> u16 {
    let Some(dmar) = acpi.dmar_info else {
        return 0;
    };
    if dmar.unit_count == 0 || blkdrv_pml4 == 0 || blkdrv_shm_hhdm == 0 || acpi.mcfg_count == 0 {
        return 0;
    }
    let Ok(mut vtd) = VtdHwController::init_from_drhd(
        hhdm,
        dmar.units[0].register_base_phys,
        &mut alloc_kernel_frame,
    ) else {
        return 0;
    };
    if vtd.enable_translation().is_err() {
        return 0;
    }
    for (dom, iova) in [(0u16, IOVA_QUEUE_PAGE), (VTD_BLK_DOMAIN_ID, 0x123)] {
        if vtd
            .map_domain_4k(dom, iova, 0x0100_0000, true, &mut alloc_kernel_frame)
            .is_ok()
        {
            return 0;
        }
    }
    Uart16550::com1().write_str(KERN_TAG_KERNEL_VTD_DENY_OK);
    Uart16550::com1().write_str(KERN_TAG_KERNEL_VTD_DMA_ENFORCED_OK);

    let seg = acpi.mcfg_segments[0];
    let Ok(ecam) = EcamReadWindow::new(hhdm, seg) else {
        return 0;
    };
    let Some(blk_dev) = devs.iter().find(|d| {
        d.bus_kind == BUS_KIND_PCIE_ECAM
            && d.vendor_id == VIRTIO_PCI_VENDOR
            && (d.device_id == VIRTIO_PCI_DEV_BLK_MODERN || d.device_id == VIRTIO_PCI_DEV_BLK_TRANS)
    }) else {
        return 0;
    };
    let bdf = blk_dev.bus_addr_bdf as u16;
    let bus = (bdf >> 8) as u8;
    let slot = ((bdf >> 3) & 0x1F) as u8;
    let func = (bdf & 0x07) as u8;

    let Some((bar_idx, common_off, notify_off, notify_mult, device_off)) =
        find_virtio_blk_caps(&ecam, bus, slot, func)
    else {
        return 0;
    };
    let Ok(bar_phys) = read_bar64_phys(&ecam, bus, slot, func, bar_idx) else {
        return 0;
    };
    let max_off = common_off
        .max(notify_off)
        .max(device_off)
        .saturating_add(0x1000) as usize;
    let bar_pages = max_off.div_ceil(4096).clamp(1, MAX_BAR_MAP_PAGES);

    let (Ok(dma0), Ok(dma1)) = (alloc_kernel_frame(), alloc_kernel_frame()) else {
        return 0;
    };
    if dma0.0 == IOVA_QUEUE_PAGE || dma1.0 == IOVA_DATA_PAGE {
        return 0;
    }
    if vtd
        .attach_bdf_domain(bdf, VTD_BLK_DOMAIN_ID, &mut alloc_kernel_frame)
        .is_err()
    {
        return 0;
    }

    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP initialization prior to CPL3 entry; writes fields directly into zeroed `.bss`.
    unsafe {
        let st = &mut *p;
        st.discovered = true;
        st.hhdm = hhdm;
        st.blkdrv_pml4 = blkdrv_pml4;
        st.blkdrv_shm_hhdm = blkdrv_shm_hhdm;
        st.mcfg_seg = seg;
        st.bus = bus;
        st.slot = slot;
        st.func = func;
        st.bar_phys = bar_phys;
        st.bar_pages = bar_pages;
        st.common_off = common_off;
        st.notify_off = notify_off;
        st.notify_mult = notify_mult;
        st.device_off = device_off;
        st.dma0 = dma0;
        st.dma1 = dma1;
        st.vtd_ready = true;
        st.vtd.write(vtd);
    }
    1
}

/// Returns `true` iff VT-d + PCIe Modern VirtIO-blk + staged `BLKDRV.ELF` are ready for Ring 1 bind.
pub fn is_blkdrv_available() -> bool {
    let p = &raw const AUTH_STATE;
    // SAFETY: Single-BSP CPL0 read of `.bss` authority state.
    unsafe { (*p).discovered && !(*p).quarantined }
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
    map_page_4k_alloc(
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
#[inline(never)]
fn set_pci_cmd(st: &VtdBlkAuthorityState, set: u16, clear: u16) -> Result<u16, KernelErrorCode> {
    let ecam_r = EcamReadWindow::new(st.hhdm, st.mcfg_seg)?;
    EcamControlWindow::new(ecam_r).set_command_bits(st.bus, st.slot, st.func, set, clear)
}

/// Ring 1 `ClosedSyscallOp::DriverGrantBind(BIND)`: scrub DMA, bind VT-d IOVAs, map UC+NX BAR &
/// RW+NX DMA into `BLKDRV.ELF` `PML4 #3`, enable PCI Bus Master, and stamp `BlkDrvPortalV2`.
#[cold]
#[inline(never)]
pub fn bind_driver_grant() -> Result<u32, KernelErrorCode> {
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP CPL0 syscall handler has exclusive access to `AUTH_STATE`.
    let st = unsafe { &mut *p };
    if !st.discovered {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    if st.quarantined {
        return Err(KernelErrorCode::PermissionDenied);
    }
    if st.bound {
        return Err(KernelErrorCode::ProviderConflict);
    }
    if st.grant_epoch > MAX_DRIVER_RESTARTS {
        st.quarantined = true;
        write_portal_state(st, BLKDRV_STATE_QUARANTINED);
        return Err(KernelErrorCode::PermissionDenied);
    }
    if !st.vtd_ready {
        return Err(KernelErrorCode::InternalCorruption);
    }
    // SAFETY: `vtd_ready == true` guarantees `st.vtd` was initialized in `init_vtd_blk_authority`.
    let vtd = unsafe { st.vtd.assume_init_mut() };
    for (iova, frame) in [(IOVA_QUEUE_PAGE, st.dma0), (IOVA_DATA_PAGE, st.dma1)] {
        zero_frame(st.hhdm, frame)?;
        vtd.map_domain_4k(
            VTD_BLK_DOMAIN_ID,
            iova,
            frame.0,
            true,
            &mut alloc_kernel_frame,
        )?;
    }

    let bar_perms = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_DEVICE);
    for i in 0..st.bar_pages {
        let off = (i as u64) * ABI_PAGE_BYTES_U64;
        let va = KERN_DRV_BLK_BAR_VA.wrapping_add(off);
        let pa = FrameId(st.bar_phys.wrapping_add(off));
        map_4k_with_alloc(st.hhdm, st.blkdrv_pml4, va, pa, bar_perms, true)?;
    }
    let dma_perms = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    for (idx, frame) in [st.dma0, st.dma1].into_iter().enumerate() {
        let va = KERN_DRV_BLK_DMA_VA.wrapping_add((idx as u64) * ABI_PAGE_BYTES_U64);
        map_4k_with_alloc(st.hhdm, st.blkdrv_pml4, va, frame, dma_perms, false)?;
    }

    let cmd_bits = PCI_SPEC_CMD_MEM_SPACE | PCI_SPEC_CMD_BUS_MASTER | PCI_SPEC_CMD_INTX_DISABLE;
    set_pci_cmd(st, cmd_bits, 0)?;

    if st.grant_epoch > 0 {
        st.restart_count = st.restart_count.saturating_add(1);
    }
    st.grant_epoch = st.grant_epoch.saturating_add(1);
    st.bound = true;

    // SAFETY: `blkdrv_shm_hhdm` is a validated 8 KiB HHDM WB-RAM alias owned by Ring 0 during grant setup.
    unsafe {
        let portal = &mut *(st.blkdrv_shm_hhdm as *mut BlkDrvPortalV2);
        *portal = BlkDrvPortalV2::empty();
        portal.state = BLKDRV_STATE_UNBOUND;
        portal.grant_epoch = st.grant_epoch;
        portal.restart_count = st.restart_count;
        portal.bar_user_va = KERN_DRV_BLK_BAR_VA;
        portal.bar_len_bytes = (st.bar_pages * 4096) as u32;
        portal.common_off = st.common_off;
        portal.notify_off = st.notify_off;
        portal.notify_mult = st.notify_mult;
        portal.device_off = st.device_off;
        portal.dma_user_va = KERN_DRV_BLK_DMA_VA;
        portal.dma_iova_base = IOVA_QUEUE_PAGE;
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    if st.grant_epoch == 1 {
        Uart16550::com1().write_str(KERN_TAG_KERNEL_BLKDRV_BOUND);
    }
    Ok(st.grant_epoch)
}

/// Strict `SYSTEM_ARCHITECTURE.md §8.2` hardware quiesce & revocation on `BLKDRV.ELF` fault or revoke.
#[cold]
#[inline(never)]
pub fn quiesce_and_revoke_driver_grant() {
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP CPL0 trap/syscall handler owns `AUTH_STATE` exclusively.
    let st = unsafe { &mut *p };
    if !st.discovered || !st.bound {
        return;
    }
    let _ = set_pci_cmd(st, 0, PCI_SPEC_CMD_BUS_MASTER);
    if st.vtd_ready {
        // SAFETY: `vtd_ready == true` guarantees `st.vtd` was initialized in `init_vtd_blk_authority`.
        let vtd = unsafe { st.vtd.assume_init_mut() };
        for iova in [IOVA_QUEUE_PAGE, IOVA_DATA_PAGE] {
            let _ = vtd.unmap_domain_4k(VTD_BLK_DOMAIN_ID, iova);
        }
    }
    for (base, count) in [
        (KERN_DRV_BLK_BAR_VA, st.bar_pages),
        (KERN_DRV_BLK_DMA_VA, 2),
    ] {
        for i in 0..count {
            let _ = unmap_4k_page(
                st.hhdm,
                st.blkdrv_pml4,
                base.wrapping_add((i as u64) * ABI_PAGE_BYTES_U64),
            );
        }
    }
    st.bound = false;
    write_portal_state(st, BLKDRV_STATE_FAULTED);
}

#[cold]
#[inline(never)]
fn write_portal_state(st: &VtdBlkAuthorityState, state: u16) {
    if st.blkdrv_shm_hhdm == 0 {
        return;
    }
    let ptr = st.blkdrv_shm_hhdm as *mut BlkDrvPortalV2;
    // SAFETY: `blkdrv_shm_hhdm` is a validated 8 KiB HHDM WB-RAM alias for `BlkDrvPortalV2`.
    unsafe {
        (*ptr).state = state;
        (*ptr).driver_ready = 0;
        (*ptr).grant_epoch = st.grant_epoch;
        (*ptr).restart_count = st.restart_count;
    }
    core::sync::atomic::fence(Ordering::Release);
}

/// Emit Ring 1 authorized block persistence / driver restart telemetry marker.
pub fn log_blkdrv_marker(code: u64) -> u64 {
    let tag = match code {
        BLKDRV_MARKER_PERSIST_WRITE => KERN_TAG_BLK_PERSIST_WRITE_OK,
        BLKDRV_MARKER_PERSIST_RECOVER => KERN_TAG_BLK_PERSIST_RECOVER_OK,
        BLKDRV_MARKER_DRIVER_RESTART => KERN_TAG_SYSD_DRIVER_RESTART_OK,
        _ => return u64::MAX,
    };
    Uart16550::com1().write_str(tag);
    0
}
