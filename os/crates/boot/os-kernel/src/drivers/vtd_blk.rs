//! Ring 0 Intel VT-d DMA Remapping (`GCMD.TE`), PCIe Bus Master authority, and isolated
//! CPL3 block driver (`BLKDRV.ELF`, `CR3 #3`) BAR/DMA grant & §8.2 fault-quiesce manager
//! (`#![cfg(target_os = "none")]`, ZERO VirtIO register logic in Ring 0!).

#![cfg(target_os = "none")]

use core::sync::atomic::Ordering;

use os_abi::arch_port::FrameId;
use os_abi::blkdrv_shm::{
    BLKDRV_PORTAL_MAGIC, BLKDRV_STATE_FAULTED, BLKDRV_STATE_QUARANTINED,
    BLKDRV_TRANSPORT_NVME_PCIE, BLKDRV_TRANSPORT_VIRTIO_MODERN, BlkDrvPortal, MAX_DRIVER_RESTARTS,
};
use os_abi::constants::{
    ABI_VERSION, DOMAIN_INPUT, DOMAIN_STORAGE, KERN_DRV_BLK_BAR_VA, KERN_DRV_BLK_DMA_VA,
    KERN_DRV_BLK_SHM_VA, KERN_DRV_INPUT_BAR_STRIDE, KERN_DRV_INPUT_BAR_VA, KERN_DRV_INPUT_DMA_VA,
    KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE, KERN_TAG_KERNEL_BLKDRV_BOUND,
    PCI_SPEC_CMD_BUS_MASTER, PCI_SPEC_CMD_INTX_DISABLE, PCI_SPEC_CMD_MEM_SPACE,
};
use os_abi::error::KernelErrorCode;
use os_abi::inputdrv_shm::{
    INPUT_DEV_UID_FLAG_IOMMU, INPUTDRV_MAX_DEVICES, INPUTDRV_PORTAL_MAGIC,
    INPUTDRV_STATE_QUARANTINED, INPUTDRV_TRANSPORT_VIRTIO_INPUT, InputDrvPortal,
};
use os_arch_x86_64::acpi::BootAcpiSummary;
use os_arch_x86_64::apic::{LAPIC_MSI_BLK_VECTOR, LAPIC_MSI_INPUT_VECTOR};
use os_arch_x86_64::iommu::VtdHwController;
use os_arch_x86_64::paging::unmap_page_4k;

use crate::boot::arch_bringup::log_com1;

use crate::boot::boot_discovery::{arm_pci_msix, find_blk_device_bar};
use crate::mm::mem_domain::{
    alloc_contiguous_zeroed_frames_phys, alloc_zeroed_frame_for, free_and_scrub_frame_for,
};

const VTD_BLK_DOMAIN_ID: u16 = 1;
const VTD_INPUT_DOMAIN_ID: u16 = 2;
const IOVA_QUEUE_PAGE: u64 = 0x0000_0000_1000_0000;
const INPUT_SLOT_CAP: usize = 4;

struct DrvGrantSlot {
    dev_count: u8,
    bound: bool,
    quarantined: bool,
    bar_pages: [u8; INPUT_SLOT_CAP],
    bdfs: [u16; INPUT_SLOT_CAP],
    pml4: u64,
    shm_hhdm: u64,
    dma_base: u64,
    cfg_addrs: [u64; INPUT_SLOT_CAP],
}

impl DrvGrantSlot {
    const ZERO: Self = Self {
        dev_count: 0,
        bound: false,
        quarantined: false,
        bar_pages: [0; INPUT_SLOT_CAP],
        bdfs: [0; INPUT_SLOT_CAP],
        pml4: 0,
        shm_hhdm: 0,
        dma_base: 0,
        cfg_addrs: [0; INPUT_SLOT_CAP],
    };
}

struct VtdBlkAuthorityState {
    registered: bool,
    crashed: bool,
    vtd_ready: bool,
    owner_slot: u16,
    transport_kind: u32,
    grant_epoch: u32,
    restart_count: u32,
    owner_gen: u32,
    hhdm: u64,
    bar_phys: u64,
    virtio_caps: [u32; 4],
    drv: [DrvGrantSlot; 2],
    gpu_auth: crate::drivers::vtd_gpu::VtdGpuAuthorityState,
    vtd: VtdHwController,
}

impl VtdBlkAuthorityState {
    const ZERO: Self = Self {
        registered: false,
        crashed: false,
        vtd_ready: false,
        owner_slot: 0,
        transport_kind: BLKDRV_TRANSPORT_VIRTIO_MODERN,
        grant_epoch: 0,
        restart_count: 0,
        owner_gen: 0,
        hhdm: 0,
        bar_phys: 0,
        virtio_caps: [0; 4],
        drv: [DrvGrantSlot::ZERO; 2],
        gpu_auth: crate::drivers::vtd_gpu::VtdGpuAuthorityState::ZERO,
        vtd: VtdHwController::new_zeroed(),
    };
}

static mut AUTH_STATE: VtdBlkAuthorityState = VtdBlkAuthorityState::ZERO;

#[cold]
fn vtd_attach(vtd: &mut VtdHwController, bdf: u16, dom: u16) -> bool {
    vtd.attach_bdf_domain_fn(bdf, dom, alloc_kernel_frame)
        .is_ok()
}

#[cold]
fn vtd_map_4k_rw(vtd: &mut VtdHwController, dom: u16, iova: u64, pa: u64) -> bool {
    vtd.map_domain_4k_fn(dom, iova, pa, true, alloc_kernel_frame)
        .is_ok()
}

#[inline(never)]
pub fn alloc_kernel_frame() -> Result<FrameId, KernelErrorCode> {
    alloc_zeroed_frame_for(DOMAIN_STORAGE)
}

/// Record one discovered PCIe block (`is_input == false`) or Modern VirtIO-Input (`is_input == true`)
/// `(bdf, cfg_va)` during the early ECAM scan.
#[cold]
pub fn record_pcie_dev(is_input: bool, bdf: u16, cfg_va: u64) {
    // SAFETY: Single-BSP early PCIe boot scan before CPL3 launch.
    let s = unsafe { &mut (*(&raw mut AUTH_STATE)).drv[usize::from(is_input)] };
    let cap = if is_input { INPUTDRV_MAX_DEVICES } else { 1 };
    let n = usize::from(s.dev_count);
    if n < cap {
        s.bdfs[n & 3] = bdf;
        s.cfg_addrs[n & 3] = cfg_va;
        s.dev_count = (n + 1) as u8;
    }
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
) -> u16 {
    if acpi.mcfg_count == 0 || blkdrv_pml4 == 0 || blkdrv_shm_hhdm == 0 {
        return 0;
    }
    // SAFETY: Single-BSP initialization prior to CPL3 entry; mutates `.bss` `AUTH_STATE` directly.
    let st = unsafe { &mut *(&raw mut AUTH_STATE) };
    st.hhdm = hhdm;
    st.drv[0].pml4 = blkdrv_pml4;
    st.drv[0].shm_hhdm = blkdrv_shm_hhdm;
    let drhd_base = acpi.resolve_dmar_base_for_segment(acpi.mcfg_segments[0].segment_group);
    if drhd_base == 0
        || st
            .vtd
            .init_from_drhd_in_place_fn(hhdm, drhd_base, alloc_kernel_frame)
            .is_err()
        || st.vtd.enable_translation().is_err()
    {
        return 0;
    }
    if vtd_map_4k_rw(&mut st.vtd, 0, IOVA_QUEUE_PAGE, 0x0100_0000)
        || vtd_map_4k_rw(&mut st.vtd, VTD_BLK_DOMAIN_ID, 0x123, 0x0100_0000)
    {
        return 0;
    }
    log_com1(concat!(
        "OS_KERNEL_VTD_DENY_OK\n",
        "OS_KERNEL_VTD_DMA_ENFORCED_OK\n"
    ));

    let cfg_va = st.drv[0].cfg_addrs[0];
    if cfg_va == 0 {
        return 0;
    }
    let bar_packed = find_blk_device_bar(cfg_va, &mut st.virtio_caps);
    if bar_packed == 0 {
        return 0;
    }
    st.bar_phys = bar_packed & !0xFFF;
    st.drv[0].bar_pages[0] = (bar_packed & 31) as u8;
    if (bar_packed & 32) != 0 {
        st.transport_kind = BLKDRV_TRANSPORT_NVME_PCIE;
    }
    st.vtd_ready = vtd_attach(&mut st.vtd, st.drv[0].bdfs[0], VTD_BLK_DOMAIN_ID);
    u16::from(st.vtd_ready)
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
    quiesce_driver_grant(false, false);
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP Ring 0 fault handler (`IF=0`).
    unsafe {
        let st = &mut *p;
        st.crashed = true;
        if st.restart_count >= MAX_DRIVER_RESTARTS {
            st.drv[0].quarantined = true;
            write_portal_state(st, BLKDRV_STATE_QUARANTINED);
        }
        st.drv[0].quarantined
    }
}

/// Returns `true` iff VT-d + PCIe Modern VirtIO-blk + staged `BLKDRV.ELF` are ready for Ring 1 bind.
pub fn is_blkdrv_available() -> bool {
    // SAFETY: Single-BSP CPL0 read of `.bss` authority state.
    unsafe {
        let s = &*(&raw const AUTH_STATE);
        s.vtd_ready && !s.drv[0].quarantined
    }
}

/// Current exclusive `BLKDRV` owner slot index (`0` = `SLOT_SYSD`, `u16::MAX` = quarantined/revoked).
#[inline]
pub fn blk_owner_slot() -> usize {
    // SAFETY: Single-BSP CPL0 read of `.bss` authority state.
    unsafe { usize::from((*(&raw const AUTH_STATE)).owner_slot) }
}

/// Returns `true` iff `(slot, gen)` is the sole active physical owner of `BLKDRV` + `KERN_DRV_BLK_SHM_VA`.
#[inline]
pub fn is_blk_owner(slot: usize, slot_gen: u32) -> bool {
    // SAFETY: Single-BSP CPL0 read of `.bss` authority state.
    unsafe {
        let s = &*(&raw const AUTH_STATE);
        usize::from(s.owner_slot) == slot && s.owner_gen == slot_gen
    }
}

/// Atomically quiesce `BLKDRV`, unmap `KERN_DRV_BLK_SHM_VA` from `sysd_pml4`, and map it RW+NX
/// exclusively into `target_pml4` (`STORAGED.ELF`). Forward-only (`owner_slot: 0 -> target_slot`).
#[cold]
pub fn transfer_blk_owner(
    sysd_pml4: u64,
    target_slot: usize,
    target_gen: u32,
    target_pml4: u64,
) -> bool {
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP CPL0 syscall handler owns `AUTH_STATE` exclusively (`IF=0`).
    let st = unsafe { &mut *p };
    if !st.vtd_ready || st.drv[0].quarantined || st.owner_slot != 0 {
        return false;
    }
    quiesce_driver_grant(false, false);
    if st.drv[0].quarantined {
        return false;
    }
    unmap_pages_kernel(sysd_pml4, KERN_DRV_BLK_SHM_VA, 2);
    let shm_phys = st.drv[0].shm_hhdm.wrapping_sub(st.hhdm);
    let rw_pp = 2u32 | (u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE) << 16);
    if !map_run_kernel(target_pml4, KERN_DRV_BLK_SHM_VA, shm_phys, rw_pp) {
        st.owner_slot = u16::MAX;
        st.owner_gen = 0;
        return false;
    }
    st.owner_slot = target_slot as u16;
    st.owner_gen = target_gen;
    true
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
    quiesce_driver_grant(false, false);
    if pml4 != 0 {
        unmap_pages_kernel(pml4, KERN_DRV_BLK_SHM_VA, 2);
    }
    st.owner_slot = u16::MAX;
    st.owner_gen = 0;
}

/// Pack a single 32-bit `id` + 16-bit `off` or use a direct `map_run_fn` without fat-pointer setup.
#[cold]
#[inline(never)]
pub fn map_run_kernel(pml4: u64, va: u64, phys: u64, pages_and_perms: u32) -> bool {
    os_arch_x86_64::user_vspace::map_run_fn(
        &[crate::mm::mem_domain::hhdm_offset(), pml4],
        va,
        phys,
        pages_and_perms,
        alloc_kernel_frame,
    )
}

#[cold]
#[inline(never)]
pub fn unmap_pages_kernel(pml4: u64, va: u64, pages: usize) {
    let hhdm = crate::mm::mem_domain::hhdm_offset();
    if hhdm == 0 || pml4 == 0 || va == 0 {
        return;
    }
    let mut pg = 0usize;
    while pg < pages {
        let _ = unmap_page_4k(hhdm, pml4, va + ((pg as u64) << 12));
        pg += 1;
    }
}

#[cold]
pub fn unmap_4k_page(hhdm: u64, pml4: u64, va: u64) -> bool {
    unmap_page_4k(hhdm, pml4, va).is_ok()
}

#[inline(always)]
const fn dma_page_count(st: &VtdBlkAuthorityState) -> usize {
    if st.transport_kind != 0 { 5 } else { 2 }
}

/// Shared `0..n` DMA page loop (`op`: `0` = VT-d map, `1` = VT-d unmap, `2` = scrub+free frames).
#[cold]
#[inline(never)]
fn dma_pages_op(is_input: bool, base_phys: u64, n: u64, op: u8) -> bool {
    // SAFETY: Single-BSP Ring 0 grant setup/teardown owns `AUTH_STATE` exclusively (`IF=0`).
    let st = unsafe { &mut *(&raw mut AUTH_STATE) };
    let dom_pair = DRV_CFG[usize::from(is_input)].0;
    let vtd_dom = dom_pair as u16;
    let mem_dom = (dom_pair >> 16) as u16;
    let mut ok = true;
    let mut i = 0u64;
    while i < n {
        let off = i << 12;
        if op == 2 {
            if base_phys != 0 {
                let _ = free_and_scrub_frame_for(mem_dom, FrameId(base_phys + off));
            }
        } else {
            let iova = IOVA_QUEUE_PAGE + off;
            ok &= if op == 0 {
                vtd_map_4k_rw(&mut st.vtd, vtd_dom, iova, base_phys + off)
            } else {
                st.vtd.unmap_domain_4k(vtd_dom, iova).is_ok()
            };
        }
        i += 1;
    }
    ok
}

const BLK_DOM_PAIR: u32 = (VTD_BLK_DOMAIN_ID as u32) | ((DOMAIN_STORAGE as u32) << 16);
const INPUT_DOM_PAIR: u32 = (VTD_INPUT_DOMAIN_ID as u32) | ((DOMAIN_INPUT as u32) << 16);
static DRV_CFG: [(u32, u64, u64); 2] = [
    (BLK_DOM_PAIR, KERN_DRV_BLK_DMA_VA, KERN_DRV_BLK_BAR_VA),
    (INPUT_DOM_PAIR, KERN_DRV_INPUT_DMA_VA, KERN_DRV_INPUT_BAR_VA),
];

#[cold]
pub(crate) fn set_pci_cmd_va(pci_cmd_va: u64, set: u16, clear: u16) -> bool {
    if pci_cmd_va == 0 {
        return false;
    }
    let ptr = pci_cmd_va as *mut u16;
    // SAFETY: `pci_cmd_va` points to the validated PCI Command register (offset +4) in HHDM ECAM.
    let next = unsafe { (core::ptr::read_volatile(ptr) & !clear) | set };
    // SAFETY: Writing validated PCI Command register (`MEM_SPACE`/`BUS_MASTER`/`INTX_DISABLE`).
    unsafe { core::ptr::write_volatile(ptr, next) };
    true
}

pub(crate) fn auth_vtd_and_gpu() -> (
    Option<&'static mut VtdHwController>,
    &'static mut crate::drivers::vtd_gpu::VtdGpuAuthorityState,
) {
    // SAFETY: Single-BSP Ring 0 driver grant/syscall path (`IF=0`).
    let st = unsafe { &mut *(&raw mut AUTH_STATE) };
    (st.vtd_ready.then_some(&mut st.vtd), &mut st.gpu_auth)
}

#[cold]
#[inline(never)]
pub(crate) fn map_bar_and_enable_pci(
    pml4: u64,
    bar_va: u64,
    bar_phys: u64,
    bar_pgs: u32,
    cfg_va: u64,
) -> bool {
    let perm = u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_DEVICE) << 16;
    let cmd = PCI_SPEC_CMD_MEM_SPACE | PCI_SPEC_CMD_BUS_MASTER | PCI_SPEC_CMD_INTX_DISABLE;
    map_run_kernel(pml4, bar_va, bar_phys, bar_pgs | perm) && set_pci_cmd_va(cfg_va | 4, cmd, 0)
}

/// Shared `is_input`-parameterized helper for `set_pci_cmd` + `unmap_bar` + `teardown_dma_grant`.
#[cold]
fn setup_dma_grant(is_input: bool, pml4: u64, pages: usize) -> u64 {
    let (dom_pair, dma_va, _) = DRV_CFG[usize::from(is_input)];
    let mem_dom = (dom_pair >> 16) as u16;
    let base = alloc_contiguous_zeroed_frames_phys(mem_dom, pages);
    if base == 0 {
        return 0;
    }
    // SAFETY: Single-BSP Ring 0 read of `vtd_ready`.
    let vtd = unsafe { (*(&raw const AUTH_STATE)).vtd_ready };
    let dma_pp = (pages as u32) | (u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE) << 16);
    if (vtd && (base == IOVA_QUEUE_PAGE || !dma_pages_op(is_input, base, pages as u64, 0)))
        || !map_run_kernel(pml4, dma_va, base, dma_pp)
    {
        let _ = teardown_dma_grant(is_input, pml4, base, (pages as u32) | (1 << 16));
        return 0;
    }
    base
}

/// Ring 1 `ClosedSyscallOp::DriverGrantBind(BIND)`: scrub DMA, bind VT-d IOVAs, map UC+NX BAR &
/// RW+NX DMA into `BLKDRV.ELF` `PML4 #3`, enable PCI Bus Master, and stamp `BlkDrvPortal`.
/// Returns new non-zero `grant_epoch` on success, or `0` on failure.
#[cold]
pub fn bind_driver_grant() -> u32 {
    let p = &raw mut AUTH_STATE;
    // SAFETY: Single-BSP CPL0 syscall handler has exclusive access to `AUTH_STATE`.
    let st = unsafe { &mut *p };
    if !st.vtd_ready || st.drv[0].quarantined || st.drv[0].bound {
        return 0;
    }
    if st.crashed {
        if st.restart_count >= MAX_DRIVER_RESTARTS {
            st.drv[0].quarantined = true;
            write_portal_state(st, BLKDRV_STATE_QUARANTINED);
            return 0;
        }
        st.restart_count = st.restart_count.wrapping_add(1);
        st.crashed = false;
    }
    let dma_pages = dma_page_count(st);
    let (_, dma_va, bar_va) = DRV_CFG[0];
    let pml4 = st.drv[0].pml4;
    let base_phys = setup_dma_grant(false, pml4, dma_pages);
    if base_phys == 0 {
        return 0;
    }
    st.drv[0].dma_base = base_phys;

    let bar_pgs = st.drv[0].bar_pages[0];
    if !map_bar_and_enable_pci(
        pml4,
        bar_va,
        st.bar_phys,
        u32::from(bar_pgs),
        st.drv[0].cfg_addrs[0],
    ) {
        return 0;
    }
    let _ = arm_pci_msix(st.drv[0].cfg_addrs[0], st.hhdm, LAPIC_MSI_BLK_VECTOR, 0);

    st.grant_epoch = st.grant_epoch.wrapping_add(1);
    st.drv[0].bound = true;

    // SAFETY: `drv[0].shm_hhdm` is a validated 8 KiB HHDM WB-RAM alias owned by Ring 0 during grant setup.
    unsafe {
        let p = &mut *(st.drv[0].shm_hhdm as *mut BlkDrvPortal);
        core::ptr::write_bytes(p as *mut BlkDrvPortal, 0, 1);
        (p.magic, p.abi_version, p.grant_epoch, p.restart_count) = (
            BLKDRV_PORTAL_MAGIC,
            ABI_VERSION,
            st.grant_epoch,
            st.restart_count,
        );
        (p.bar_user_va, p.bar_len_bytes) = (bar_va, u32::from(bar_pgs) << 12);
        (
            p.common_off,
            p.notify_off,
            p.notify_mult,
            p.device_off,
            p.transport_kind,
        ) = (
            st.virtio_caps[0],
            st.virtio_caps[1],
            st.virtio_caps[2],
            st.virtio_caps[3],
            st.transport_kind,
        );
        (p.dma_user_va, p.dma_iova_base) = (dma_va, IOVA_QUEUE_PAGE);
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    if st.grant_epoch == 1 {
        log_com1(KERN_TAG_KERNEL_BLKDRV_BOUND);
    }
    st.grant_epoch
}

#[cold]
fn teardown_dma_grant(is_input: bool, pml4: u64, dma_base: u64, pages_and_ok: u32) -> bool {
    let dma_va = DRV_CFG[usize::from(is_input)].1;
    let pages = (pages_and_ok & 0xFFFF) as usize;
    let mut revoke_ok = (pages_and_ok >> 16) != 0;
    // SAFETY: Single-BSP Ring 0 read of `vtd_ready`.
    if unsafe { (*(&raw const AUTH_STATE)).vtd_ready } {
        revoke_ok &= dma_pages_op(is_input, 0, pages as u64, 1);
    }
    unmap_pages_kernel(pml4, dma_va, pages);
    if revoke_ok {
        let _ = dma_pages_op(is_input, dma_base, pages as u64, 2);
    } else {
        crate::mm::mem_domain::record_quarantined_frame();
    }
    revoke_ok
}

/// Strict `SYSTEM_ARCHITECTURE.md §8.2` fail-closed hardware quiesce & VT-d revocation
/// for isolated `BLKDRV.ELF` (`is_input == false`) or `INPUTDRV.ELF` (`is_input == true`).
#[cold]
#[inline(never)]
pub fn quiesce_driver_grant(is_input: bool, quarantine: bool) {
    // SAFETY: Single-BSP CPL0 trap/syscall handler owns `AUTH_STATE` exclusively (`IF=0`).
    let st = unsafe { &mut *(&raw mut AUTH_STATE) };
    let idx = usize::from(is_input);
    if !st.drv[idx].bound || (!is_input && !st.vtd_ready) {
        return;
    }
    let dev_n = usize::from(st.drv[idx].dev_count);
    let pml4 = st.drv[idx].pml4;
    let mut bar_va = DRV_CFG[idx].2;
    let dma_pages = if is_input { dev_n } else { dma_page_count(st) };
    let mut revoke_ok = true;
    let mut i = 0usize;
    while i < dev_n {
        revoke_ok &= set_pci_cmd_va(st.drv[idx].cfg_addrs[i & 3] | 4, 0, PCI_SPEC_CMD_BUS_MASTER);
        let pgs = usize::from(st.drv[idx].bar_pages[i & 3]);
        if pgs != 0 {
            unmap_pages_kernel(pml4, bar_va, pgs);
        }
        bar_va += KERN_DRV_INPUT_BAR_STRIDE;
        i += 1;
    }
    st.drv[idx].bound = false;
    let dma_base = core::mem::replace(&mut st.drv[idx].dma_base, 0);
    revoke_ok = teardown_dma_grant(
        is_input,
        pml4,
        dma_base,
        (dma_pages as u32) | (u32::from(revoke_ok) << 16),
    );
    st.drv[idx].quarantined |= quarantine || !revoke_ok;
    if is_input {
        crate::proc::waitset::set_input_msi_armed(false);
        if st.drv[1].shm_hhdm != 0 {
            // SAFETY: `shm_hhdm` is the validated 4 KiB HHDM alias of `InputDrvPortal`.
            unsafe {
                let p = &mut *(st.drv[1].shm_hhdm as *mut InputDrvPortal);
                p.driver_ready = 0;
                p.state = INPUTDRV_STATE_QUARANTINED;
            }
            core::sync::atomic::fence(Ordering::Release);
        }
    } else {
        write_portal_state(
            st,
            if revoke_ok {
                BLKDRV_STATE_FAULTED
            } else {
                BLKDRV_STATE_QUARANTINED
            },
        );
    }
}

#[cold]
fn write_portal_state(st: &VtdBlkAuthorityState, state: u16) {
    if st.drv[0].shm_hhdm == 0 {
        return;
    }
    let ptr = st.drv[0].shm_hhdm as *mut BlkDrvPortal;
    // SAFETY: `drv[0].shm_hhdm` is a validated 8 KiB HHDM WB-RAM alias for `BlkDrvPortal`.
    unsafe {
        (*ptr).state = state;
        (*ptr).driver_ready = 0;
        (*ptr).grant_epoch = st.grant_epoch;
        (*ptr).restart_count = st.restart_count;
    }
    core::sync::atomic::fence(Ordering::Release);
}

/// Live VT-d & isolated block driver telemetry `(packed_flags_u32, grant_epoch, restarts)`.
#[inline]
pub fn telemetry() -> (u32, u32, u32) {
    let ptr = &raw const AUTH_STATE;
    // SAFETY: Single-BSP Ring 0 read of `.bss` VT-d authority state.
    unsafe {
        let st = &*ptr;
        let flags = u32::from(st.registered)
            | (u32::from(st.drv[0].bound) << 8)
            | (u32::from(st.drv[0].quarantined) << 16)
            | (u32::from(st.vtd_ready) << 24);
        (flags, st.grant_epoch, st.restart_count)
    }
}

#[inline]
pub fn is_inputdrv_bound() -> bool {
    // SAFETY: Single-BSP Ring 0 read of `.bss` input driver bound flag.
    unsafe { (*(&raw const AUTH_STATE)).drv[1].bound }
}

#[inline]
pub fn inputdrv_shm_hhdm() -> u64 {
    // SAFETY: Single-BSP Ring 0 read of `.bss` input driver HHDM portal VA.
    unsafe {
        let inp = &(*(&raw const AUTH_STATE)).drv[1];
        if inp.bound { inp.shm_hhdm } else { 0 }
    }
}

/// Bind up to `INPUTDRV_MAX_DEVICES` discovered PCIe Modern VirtIO-Input devices into isolated
/// CPL3 `INPUTDRV.ELF` (`ASID=5`), isolating contiguous DMA in VT-d Domain `2` when `DMAR` is active.
/// Returns bound device count (`0` when no VirtIO-Input devices are present).
#[cold]
#[inline(never)]
pub fn bind_inputdrv_grant(input_pml4: u64, input_shm_hhdm: u64) -> u8 {
    // SAFETY: Single-BSP Ring 0 spawn/bind path (`IF=0`); caller guarantees non-zero `input_pml4`/`input_shm_hhdm`.
    let st = unsafe { &mut *(&raw mut AUTH_STATE) };
    let bdf_n = usize::from(st.drv[1].dev_count);
    if st.drv[1].bound || st.drv[1].quarantined || bdf_n == 0 {
        return 0;
    }
    let dma_base = setup_dma_grant(true, input_pml4, bdf_n);
    if dma_base == 0 {
        return 0;
    }
    let (_, dma_va_base, mut bar_va) = DRV_CFG[1];
    let vtd = st.vtd_ready;
    // SAFETY: `input_shm_hhdm` points to zeroed 4 KiB HHDM `InputDrvPortal`.
    let p = unsafe { &mut *(input_shm_hhdm as *mut InputDrvPortal) };
    let iova_base = if vtd { IOVA_QUEUE_PAGE } else { dma_base };
    let uid_base = 0x0105_2001u32 | if vtd { INPUT_DEV_UID_FLAG_IOMMU } else { 0 };
    let (mut bound_n, mut i, mut all_msi_ok) = (0usize, 0usize, true);
    while i < bdf_n {
        let bdf = st.drv[1].bdfs[i & 3];
        let cfg_va = st.drv[1].cfg_addrs[i & 3];
        i += 1;
        let mut caps = [0u32; 4];
        let bar_packed = find_blk_device_bar(cfg_va, &mut caps);
        if bar_packed == 0 {
            continue;
        }
        let bar_pgs = (bar_packed & 31) as u32;
        if (vtd && !vtd_attach(&mut st.vtd, bdf, VTD_INPUT_DOMAIN_ID))
            || !map_bar_and_enable_pci(input_pml4, bar_va, bar_packed & !0xFFF, bar_pgs, cfg_va)
        {
            continue;
        }
        all_msi_ok &= arm_pci_msix(cfg_va, st.hhdm, LAPIC_MSI_INPUT_VECTOR, 0);
        st.drv[1].bar_pages[bound_n & 3] = bar_pgs as u8;
        let off = (bound_n as u64) << 12;
        if let Some(g) = p.device_grants.get_mut(bound_n) {
            (
                g.bar_user_va,
                g.dma_user_va,
                g.dma_iova_base,
                g.bar_len_bytes,
            ) = (bar_va, dma_va_base + off, iova_base + off, bar_pgs << 12);
            (g.common_off, g.notify_off, g.notify_mult, g.device_off) =
                (caps[0], caps[1], caps[2], caps[3]);
            g.device_uid = uid_base + bound_n as u32;
        }
        bar_va += KERN_DRV_INPUT_BAR_STRIDE;
        bound_n += 1;
    }
    if bound_n == 0 {
        let _ = teardown_dma_grant(true, input_pml4, dma_base, (bdf_n as u32) | (1u32 << 16));
        return 0;
    }
    let inp = &mut st.drv[1];
    (inp.pml4, inp.shm_hhdm, inp.dma_base, inp.bound) =
        (input_pml4, input_shm_hhdm, dma_base, true);
    crate::proc::waitset::set_input_msi_armed(bound_n > 0 && all_msi_ok);
    (p.magic, p.abi_version, p.grant_epoch) = (INPUTDRV_PORTAL_MAGIC, ABI_VERSION, 1);
    (p.transport_kind, p.device_count, p.focus_generation) =
        (INPUTDRV_TRANSPORT_VIRTIO_INPUT, bound_n as u8, 1);
    core::sync::atomic::fence(Ordering::Release);
    bound_n as u8
}
