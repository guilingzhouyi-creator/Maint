//! Ring 0 Intel VT-d Domain 3 PCIe BAR/DMA authority and `GpuDrvPortal` dispatch bridge
//! for isolated CPL3 `GPUDRV.ELF` (`SLOT_GPUDRV = 8`, `ASID = 9`, ZERO VirtIO logic in Ring 0!).

#![cfg(target_os = "none")]

use core::sync::atomic::{Ordering, fence};

use os_abi::arch_port::FrameId;
use os_abi::constants::{
    ABI_PAGE_BYTES, ABI_VERSION, DOMAIN_COMPOSITOR, KERN_DRV_GPU_BAR_VA, KERN_DRV_GPU_CURSOR_VA,
    KERN_DRV_GPU_DMA_VA, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE, PCI_SPEC_CMD_BUS_MASTER,
};
use os_abi::display_abi::DirtyRect;
use os_abi::gpudrv_shm::{
    GPUDRV_BACKEND_VIRTIO_GPU_2D, GPUDRV_CMD_FLAG_FLUSH_ONLY, GPUDRV_CMD_FLAG_FULL_FLIP,
    GPUDRV_CMD_FLAG_HIDE_CURSOR, GPUDRV_CMD_FLAG_NO_FLUSH, GPUDRV_CMD_FLAG_REBAKE_CURSOR,
    GPUDRV_CMD_RING_SLOTS, GPUDRV_HW_FLAG_HW_CURSOR, GPUDRV_HW_FLAG_IOMMU_REQUIRED,
    GPUDRV_PORTAL_MAGIC, GPUDRV_STATE_QUARANTINED, GPUHW_GRANT_BYTES, GPUHW_OFF_COMMON_OFF,
    GPUHW_OFF_FLAGS, GPUPORTAL_OFF_ABI_VER, GPUPORTAL_OFF_BACKEND_KIND,
    GPUPORTAL_OFF_CMD_CONS_TAIL, GPUPORTAL_OFF_CMD_PROD_HEAD, GPUPORTAL_OFF_CMD_RING,
    GPUPORTAL_OFF_CURSOR_SPEC, GPUPORTAL_OFF_DRIVER_READY, GPUPORTAL_OFF_HW_GRANT,
    GPUPORTAL_OFF_MAGIC, GPUPORTAL_OFF_STATE, VIRTIO_GPU_CMD_MOVE_CURSOR,
    VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
    VIRTIO_GPU_CMD_UPDATE_CURSOR,
};

use crate::boot::boot_discovery::find_blk_device_bar;
use crate::drivers::vtd_blk::{
    alloc_kernel_frame, auth_vtd_and_gpu, map_bar_and_enable_pci, map_run_kernel, set_pci_cmd_va,
    unmap_pages_kernel,
};
use crate::mm::mem_domain::{alloc_contiguous_zeroed_frames_phys, free_and_scrub_frame_for};

const VTD_GPU_DOMAIN_ID: u16 = 3;
const GPU_CTRL_DMA_PAGES: usize = 2;
const GPU_CURSOR_DMA_PAGES: usize = 4;
const IOVA_GPU_CTRL_RING: u64 = 0x0000_0000_1000_0000;
const IOVA_GPU_CURSOR: u64 = 0x0000_0000_1001_0000;
const IOVA_GPU_SCANOUT: u64 = 0x0000_0000_2000_0000;

pub(crate) struct VtdGpuAuthorityState {
    bdf: u16,
    bar_pages: u8,
    bound: bool,
    primary_vga: bool,
    quarantined: bool,
    pending_work: bool,
    cfg_va: u64,
    pml4: u64,
    shm_hhdm: u64,
    ctrl_dma_phys: u64,
    cursor_dma_phys: u64,
    scanout_pages: usize,
}

impl VtdGpuAuthorityState {
    pub(crate) const ZERO: Self = Self {
        bdf: 0,
        bar_pages: 0,
        bound: false,
        primary_vga: false,
        quarantined: false,
        pending_work: false,
        cfg_va: 0,
        pml4: 0,
        shm_hhdm: 0,
        ctrl_dma_phys: 0,
        cursor_dma_phys: 0,
        scanout_pages: 0,
    };
}

#[inline(always)]
fn write_u16(base: u64, off: usize, v: u16) {
    // SAFETY: Caller guarantees `base + off` is within Ring 0 HHDM `GpuDrvPortal` page.
    unsafe { core::ptr::write_volatile((base as usize + off) as *mut u16, v) };
}

#[inline(always)]
fn write_u32(base: u64, off: usize, v: u32) {
    // SAFETY: Caller guarantees `base + off` is within Ring 0 HHDM `GpuDrvPortal` page.
    unsafe { core::ptr::write_volatile((base as usize + off) as *mut u32, v) };
}

#[inline(always)]
fn write_u64(base: u64, off: usize, v: u64) {
    // SAFETY: Caller guarantees `base + off` is within Ring 0 HHDM `GpuDrvPortal` page.
    unsafe { core::ptr::write_volatile((base as usize + off) as *mut u64, v) };
}

/// Record the first discovered PCIe Modern VirtIO-GPU (`0x1AF4:0x1050`, `virtio-vga` or `virtio-gpu-pci`).
#[cold]
pub fn record_gpu_pcie_dev(bdf: u16, cfg_va: u64, is_primary_vga: bool) {
    let (_, st) = auth_vtd_and_gpu();
    if st.cfg_va == 0 || (is_primary_vga && !st.primary_vga) {
        st.bdf = bdf;
        st.cfg_va = cfg_va;
        st.primary_vga = is_primary_vga;
    }
}

/// Returns `true` when `GPUDRV.ELF` is active with a live VirtIO-GPU 2D backend.
#[inline]
pub fn is_gpudrv_ready() -> bool {
    let (_, st) = auth_vtd_and_gpu();
    if !st.bound || st.shm_hhdm == 0 {
        return false;
    }
    fence(Ordering::Acquire);
    // SAFETY: `st.shm_hhdm` is a validated 4 KiB HHDM `GpuDrvPortal` page.
    let (ready, backend) = unsafe {
        (
            core::ptr::read_volatile(
                (st.shm_hhdm as usize + GPUPORTAL_OFF_DRIVER_READY) as *const u8,
            ),
            core::ptr::read_volatile(
                (st.shm_hhdm as usize + GPUPORTAL_OFF_BACKEND_KIND) as *const u8,
            ),
        )
    };
    ready != 0 && backend == GPUDRV_BACKEND_VIRTIO_GPU_2D
}

/// Returns `true` when `GPUDRV.ELF` owns the primary VGA scanout (`virtio-vga`, PCI class `0x0300`),
/// allowing `ShadowScanout` to skip redundant PAT-WC GOP MMIO copies while retaining zero-downtime fallback.
#[inline]
pub fn is_primary_vga_ready() -> bool {
    let (_, st) = auth_vtd_and_gpu();
    st.primary_vga && is_gpudrv_ready()
}

#[cold]
fn free_scrub_run(base_phys: u64, pages: usize) {
    if base_phys == 0 {
        return;
    }
    let mut i = 0usize;
    while i < pages {
        let _ =
            free_and_scrub_frame_for(DOMAIN_COMPOSITOR, FrameId(base_phys + ((i as u64) << 12)));
        i += 1;
    }
}

#[cold]
#[inline(never)]
fn teardown_gpu_mappings(
    cfg_va: u64,
    pml4: u64,
    bar_pages: usize,
    scanout_pages: usize,
    vtd_opt: &mut Option<&mut os_arch_x86_64::iommu::VtdHwController>,
) -> bool {
    let mut revoke_ok = set_pci_cmd_va(cfg_va | 4, 0, PCI_SPEC_CMD_BUS_MASTER);
    if bar_pages != 0 {
        unmap_pages_kernel(pml4, KERN_DRV_GPU_BAR_VA, bar_pages);
    }
    unmap_pages_kernel(pml4, KERN_DRV_GPU_DMA_VA, GPU_CTRL_DMA_PAGES);
    unmap_pages_kernel(pml4, KERN_DRV_GPU_CURSOR_VA, GPU_CURSOR_DMA_PAGES);
    if let Some(vtd_hw) = vtd_opt.as_deref_mut() {
        revoke_ok &= unmap_vtd_gpu(vtd_hw, IOVA_GPU_CTRL_RING, GPU_CTRL_DMA_PAGES);
        revoke_ok &= unmap_vtd_gpu(vtd_hw, IOVA_GPU_CURSOR, GPU_CURSOR_DMA_PAGES);
        if scanout_pages > 0 {
            revoke_ok &= unmap_vtd_gpu(vtd_hw, IOVA_GPU_SCANOUT, scanout_pages);
        }
    }
    revoke_ok
}

#[cold]
#[inline(never)]
fn free_gpu_dma_rings(ctrl_phys: u64, cur_phys: u64) {
    free_scrub_run(ctrl_phys, GPU_CTRL_DMA_PAGES);
    free_scrub_run(cur_phys, GPU_CURSOR_DMA_PAGES);
}

#[cold]
#[inline(never)]
fn map_vtd_gpu(
    vtd_hw: &mut os_arch_x86_64::iommu::VtdHwController,
    iova: u64,
    phys: u64,
    pages: usize,
    rw: bool,
) -> bool {
    vtd_hw
        .map_domain_range_4k_fn(VTD_GPU_DOMAIN_ID, iova, phys, pages, rw, alloc_kernel_frame)
        .is_ok()
}

#[cold]
#[inline(never)]
fn unmap_vtd_gpu(
    vtd_hw: &mut os_arch_x86_64::iommu::VtdHwController,
    iova: u64,
    pages: usize,
) -> bool {
    vtd_hw
        .unmap_domain_range_4k(VTD_GPU_DOMAIN_ID, iova, pages)
        .is_ok()
}

/// Bind discovered PCIe VirtIO-GPU hardware into isolated CPL3 `GPUDRV.ELF` (`ASID=9`),
/// isolating DMA rings + read-only `ShadowScanout` inside VT-d Domain `3` when `DMAR` is active.
#[cold]
#[inline(never)]
pub fn bind_gpudrv_grant(gpu_pml4: u64, gpu_shm_hhdm: u64) -> bool {
    let (mut vtd_opt, st) = auth_vtd_and_gpu();
    if st.bound || st.quarantined || st.cfg_va == 0 || gpu_pml4 == 0 || gpu_shm_hhdm == 0 {
        return false;
    }
    let mut caps = [0u32; 4];
    let bar_packed = find_blk_device_bar(st.cfg_va, &mut caps);
    if bar_packed == 0 {
        return false;
    }
    let bar_phys = bar_packed & !0xFFF;
    let bar_pgs = (bar_packed & 31) as u32;
    let vtd = vtd_opt.is_some();

    let ctrl_phys = alloc_contiguous_zeroed_frames_phys(DOMAIN_COMPOSITOR, GPU_CTRL_DMA_PAGES);
    let cur_phys = alloc_contiguous_zeroed_frames_phys(DOMAIN_COMPOSITOR, GPU_CURSOR_DMA_PAGES);
    if ctrl_phys == 0 || cur_phys == 0 {
        free_gpu_dma_rings(ctrl_phys, cur_phys);
        return false;
    }

    let rw_perm = u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE) << 16;
    let (scan_phys, scan_bytes, scan_stride, scan_w, scan_h, pixel_fmt) =
        crate::ipc::shadow_scanout::shadow_backing_ref()
            .map_or((0, 0, 0, 0, 0, 0), |s| s.backing_geom());
    let scan_pages = (scan_bytes as usize).div_ceil(ABI_PAGE_BYTES);

    let mut mapped_ok = map_run_kernel(
        gpu_pml4,
        KERN_DRV_GPU_DMA_VA,
        ctrl_phys,
        (GPU_CTRL_DMA_PAGES as u32) | rw_perm,
    ) && map_run_kernel(
        gpu_pml4,
        KERN_DRV_GPU_CURSOR_VA,
        cur_phys,
        (GPU_CURSOR_DMA_PAGES as u32) | rw_perm,
    );
    if mapped_ok && let Some(vtd_hw) = vtd_opt.as_deref_mut() {
        mapped_ok = vtd_hw
            .attach_bdf_domain_fn(st.bdf, VTD_GPU_DOMAIN_ID, alloc_kernel_frame)
            .is_ok()
            && map_vtd_gpu(
                vtd_hw,
                IOVA_GPU_CTRL_RING,
                ctrl_phys,
                GPU_CTRL_DMA_PAGES,
                true,
            )
            && map_vtd_gpu(
                vtd_hw,
                IOVA_GPU_CURSOR,
                cur_phys,
                GPU_CURSOR_DMA_PAGES,
                true,
            )
            && (scan_pages == 0
                || map_vtd_gpu(vtd_hw, IOVA_GPU_SCANOUT, scan_phys, scan_pages, false));
    }
    if mapped_ok {
        mapped_ok =
            map_bar_and_enable_pci(gpu_pml4, KERN_DRV_GPU_BAR_VA, bar_phys, bar_pgs, st.cfg_va);
        if mapped_ok {
            let _ = crate::boot::boot_discovery::arm_pci_msix(
                st.cfg_va,
                crate::mm::mem_domain::hhdm_offset(),
                os_arch_x86_64::apic::LAPIC_MSI_GPU_VECTOR,
                0,
            );
        }
    }
    if !mapped_ok {
        let _ = teardown_gpu_mappings(
            st.cfg_va,
            gpu_pml4,
            bar_pgs as usize,
            scan_pages,
            &mut vtd_opt,
        );
        free_gpu_dma_rings(ctrl_phys, cur_phys);
        return false;
    }

    st.bar_pages = bar_pgs as u8;
    st.pml4 = gpu_pml4;
    st.shm_hhdm = gpu_shm_hhdm;
    st.ctrl_dma_phys = ctrl_phys;
    st.cursor_dma_phys = cur_phys;
    st.scanout_pages = scan_pages;
    st.bound = true;
    st.pending_work = false;

    let ctrl_iova = if vtd { IOVA_GPU_CTRL_RING } else { ctrl_phys };
    let cursor_iova = if vtd { IOVA_GPU_CURSOR } else { cur_phys };
    let scanout_iova = if scan_pages == 0 {
        0
    } else if vtd {
        IOVA_GPU_SCANOUT
    } else {
        scan_phys
    };
    let hw_flags = GPUDRV_HW_FLAG_HW_CURSOR
        | if vtd {
            GPUDRV_HW_FLAG_IOMMU_REQUIRED
        } else {
            0
        };
    let g = GPUPORTAL_OFF_HW_GRANT;
    // `gpu_shm_hhdm` is a validated zeroed 4 KiB HHDM WB-RAM page for `GpuDrvPortal`.
    #[repr(C)]
    struct GpuHwGrantBlock {
        bar_va: u64,
        ctrl_dma_va: u64,
        ctrl_dma_iova: u64,
        scanout_iova: u64,
        cursor_dma_va: u64,
        cursor_dma_iova: u64,
        bar_len: u32,
        caps: [u32; 4],
        scanout_bytes: u32,
        scanout_w: u16,
        scanout_h: u16,
        scanout_stride_px: u16,
        pixel_fmt: u16,
        flags: u32,
    }
    const _: () = {
        assert!(core::mem::size_of::<GpuHwGrantBlock>() <= GPUHW_GRANT_BYTES);
        assert!(GPUPORTAL_OFF_HW_GRANT.is_multiple_of(core::mem::align_of::<GpuHwGrantBlock>()));
        assert!(core::mem::offset_of!(GpuHwGrantBlock, flags) == GPUHW_OFF_FLAGS);
        assert!(core::mem::offset_of!(GpuHwGrantBlock, caps) == GPUHW_OFF_COMMON_OFF);
    };
    write_u32(gpu_shm_hhdm, GPUPORTAL_OFF_MAGIC, GPUDRV_PORTAL_MAGIC);
    write_u16(gpu_shm_hhdm, GPUPORTAL_OFF_ABI_VER, ABI_VERSION);
    let blk = GpuHwGrantBlock {
        bar_va: KERN_DRV_GPU_BAR_VA,
        ctrl_dma_va: KERN_DRV_GPU_DMA_VA,
        ctrl_dma_iova: ctrl_iova,
        scanout_iova,
        cursor_dma_va: KERN_DRV_GPU_CURSOR_VA,
        cursor_dma_iova: cursor_iova,
        bar_len: bar_pgs << 12,
        caps,
        scanout_bytes: scan_bytes,
        scanout_w: scan_w,
        scanout_h: scan_h,
        scanout_stride_px: scan_stride,
        pixel_fmt,
        flags: hw_flags,
    };
    // SAFETY: `gpu_shm_hhdm + GPUPORTAL_OFF_HW_GRANT` is 8-byte aligned WB-RAM inside 4 KiB portal.
    unsafe {
        core::ptr::write((gpu_shm_hhdm as usize + g) as *mut GpuHwGrantBlock, blk);
    }
    fence(Ordering::Release);
    true
}

#[inline(never)]
fn write_gpu_cmd_slot(
    shm: u64,
    head: u32,
    opcode: u32,
    rect: DirtyRect,
    flags: u8,
    fence_seq: u64,
) {
    let slot_off = GPUPORTAL_OFF_CMD_RING + ((head as usize) & (GPUDRV_CMD_RING_SLOTS - 1)) * 64;
    write_u32(shm, slot_off, opcode);
    write_u16(shm, slot_off + 16, rect.x);
    write_u16(shm, slot_off + 18, rect.y);
    write_u16(shm, slot_off + 20, rect.width);
    write_u16(shm, slot_off + 22, rect.height);
    write_u16(shm, slot_off + 24, u16::from(flags) << 8);
    write_u64(shm, slot_off + 40, fence_seq);
}

#[inline(never)]
fn reserve_gpudrv_ring(need: usize) -> Option<(u64, u32)> {
    let (_, st) = auth_vtd_and_gpu();
    if !st.bound || st.shm_hhdm == 0 || need == 0 {
        return None;
    }
    let shm = st.shm_hhdm;
    fence(Ordering::Acquire);
    // SAFETY: `shm` is validated 4 KiB HHDM `GpuDrvPortal`.
    let (ready, backend, head, tail) = unsafe {
        (
            core::ptr::read_volatile((shm as usize + GPUPORTAL_OFF_DRIVER_READY) as *const u8),
            core::ptr::read_volatile((shm as usize + GPUPORTAL_OFF_BACKEND_KIND) as *const u8),
            core::ptr::read_volatile((shm as usize + GPUPORTAL_OFF_CMD_PROD_HEAD) as *const u32),
            core::ptr::read_volatile((shm as usize + GPUPORTAL_OFF_CMD_CONS_TAIL) as *const u32),
        )
    };
    let used = head.wrapping_sub(tail) as usize;
    if ready == 0 || backend != GPUDRV_BACKEND_VIRTIO_GPU_2D {
        return None;
    }
    if used.saturating_add(need) > GPUDRV_CMD_RING_SLOTS {
        crate::boot::arch_bringup::KERNEL_TELEM_ATOMICS[2].fetch_add(1, Ordering::Relaxed);
        return None;
    }
    Some((shm, head))
}

#[inline(never)]
fn commit_gpudrv_ring(shm: u64, head: u32) {
    fence(Ordering::Release);
    write_u32(shm, GPUPORTAL_OFF_CMD_PROD_HEAD, head);
    auth_vtd_and_gpu().1.pending_work = true;
}

/// Enqueue a batch of `1..=4` disjoint dirty rects onto `GPUDRV.ELF`:
/// single-rect/full-flip uses 1 combined command; multi-rect uses `N` `TRANSFER_TO_HOST_2D`
/// (`NO_FLUSH`) commands + `1` merged `RESOURCE_FLUSH` (`FLUSH_ONLY`) atomically.
#[inline(never)]
pub fn submit_gpudrv_present_batch(
    rects: &[DirtyRect],
    outer: DirtyRect,
    full_flip: bool,
    fence_seq: u64,
) -> bool {
    if rects.is_empty() || outer.is_empty() {
        return false;
    }
    let n = rects.len().min(4);
    let single = full_flip || n == 1;
    let need = if single { 1 } else { n + 1 };
    let Some((shm, mut head)) = reserve_gpudrv_ring(need) else {
        return false;
    };
    if !single {
        let mut i = 0usize;
        while i < n {
            write_gpu_cmd_slot(
                shm,
                head,
                VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
                rects[i],
                GPUDRV_CMD_FLAG_NO_FLUSH,
                0,
            );
            head = head.wrapping_add(1);
            i += 1;
        }
    }
    let (r, fl) = if full_flip {
        (outer, GPUDRV_CMD_FLAG_FULL_FLIP)
    } else if single {
        (rects[0], 0)
    } else {
        (outer, GPUDRV_CMD_FLAG_FLUSH_ONLY)
    };
    write_gpu_cmd_slot(shm, head, VIRTIO_GPU_CMD_RESOURCE_FLUSH, r, fl, fence_seq);
    commit_gpudrv_ring(shm, head.wrapping_add(1));
    true
}

/// Mirror the 6 contiguous cursor spec words directly from Domain B `CursorRuntimeSyncSlot`
/// (`+16..+40`) into `GpuDrvPortal` (`GPUPORTAL_OFF_CURSOR_SPEC`).
#[inline(never)]
pub(crate) fn sync_gpudrv_cursor_words(portal_hhdm_va: u64) {
    let (_, st) = auth_vtd_and_gpu();
    if !st.bound || st.shm_hhdm == 0 || portal_hhdm_va == 0 {
        return;
    }
    let src = portal_hhdm_va.wrapping_add(
        (os_abi::constants::KERN_CONSOLE_SHM_CURSOR_SYNC_OFF
            + os_abi::cursor_config::CursorRuntimeSyncSlot::GPU_SPEC_WORDS_OFF) as u64,
    ) as *const u32;
    let dst = st.shm_hhdm.wrapping_add(GPUPORTAL_OFF_CURSOR_SPEC as u64) as *mut u32;
    // SAFETY: Both `src` (Domain B `CursorRuntimeSyncSlot`) and `dst` (`GpuDrvPortal`) are validated 4 KiB HHDM pages.
    unsafe {
        let mut i = 0usize;
        while i < 6 {
            core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i)));
            i += 1;
        }
    }
}

/// Enqueue a Tier 6 hardware cursor upload/move/hide/rebake command onto `GPUDRV.ELF` (`cursorq #1`).
// ALLOW_REASON: bare-metal GPU cursor submission passes flat scalar coordinates & flags directly.
#[allow(clippy::too_many_arguments)]
#[inline]
pub fn submit_gpudrv_cursor(
    is_update: bool,
    hide: bool,
    rebake: bool,
    x: u16,
    y: u16,
    hot_x: u16,
    hot_y: u16,
    fence_seq: u64,
) -> bool {
    let Some((shm, head)) = reserve_gpudrv_ring(1) else {
        return false;
    };
    let opcode = if is_update || hide || rebake {
        VIRTIO_GPU_CMD_UPDATE_CURSOR
    } else {
        VIRTIO_GPU_CMD_MOVE_CURSOR
    };
    let flags = (u8::from(hide) * GPUDRV_CMD_FLAG_HIDE_CURSOR)
        | (u8::from(rebake) * GPUDRV_CMD_FLAG_REBAKE_CURSOR);
    write_gpu_cmd_slot(
        shm,
        head,
        opcode,
        DirtyRect {
            x,
            y,
            width: hot_x,
            height: hot_y,
        },
        flags,
        fence_seq,
    );
    commit_gpudrv_ring(shm, head.wrapping_add(1));
    true
}

/// Returns `true` if `GPUDRV.ELF` has unstepped queued work (non-consuming).
#[inline]
pub fn has_pending_gpu_work() -> bool {
    auth_vtd_and_gpu().1.pending_work
}

/// Consume the pending-work latch so `syscall_entry` cooperatively steps `SLOT_GPUDRV`.
#[inline]
pub fn take_pending_gpu_work() -> bool {
    let (_, st) = auth_vtd_and_gpu();
    let was = st.pending_work;
    st.pending_work = false;
    was
}

/// Fail-closed hardware quiesce & VT-d Domain 3 revocation on `GPUDRV.ELF` fault or shutdown.
/// Preserves Ring 0 `ShadowScanout` backing for instantaneous zero-downtime GOP fallback.
#[cold]
#[inline(never)]
pub fn quiesce_gpudrv_grant(quarantine: bool) {
    let (mut vtd_opt, st) = auth_vtd_and_gpu();
    if !st.bound {
        return;
    }
    let revoke_ok = teardown_gpu_mappings(
        st.cfg_va,
        st.pml4,
        usize::from(st.bar_pages),
        st.scanout_pages,
        &mut vtd_opt,
    );
    st.bound = false;
    st.pending_work = false;
    let ctrl_phys = core::mem::replace(&mut st.ctrl_dma_phys, 0);
    let cur_phys = core::mem::replace(&mut st.cursor_dma_phys, 0);
    st.scanout_pages = 0;
    if revoke_ok {
        free_gpu_dma_rings(ctrl_phys, cur_phys);
    } else {
        crate::mm::mem_domain::record_quarantined_frame();
    }
    st.quarantined |= quarantine || !revoke_ok;
    if st.shm_hhdm != 0 {
        // SAFETY: `st.shm_hhdm` is validated 4 KiB HHDM `GpuDrvPortal`.
        unsafe {
            core::ptr::write_volatile(
                (st.shm_hhdm as usize + GPUPORTAL_OFF_DRIVER_READY) as *mut u8,
                0,
            );
        }
        write_u16(st.shm_hhdm, GPUPORTAL_OFF_STATE, GPUDRV_STATE_QUARANTINED);
        fence(Ordering::Release);
    }
}
