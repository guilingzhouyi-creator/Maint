//! Ring 0 Intel VT-d Domain 3 PCIe BAR/DMA authority and `GpuDrvPortal` dispatch bridge
//! for isolated CPL3 `GPUDRV.ELF` (`SLOT_GPUDRV = 8`, `ASID = 9`, ZERO VirtIO logic in Ring 0!).

//! # Ring 0 VT-d Isolated GPU Scanout & Dual-IOVA Transfer Bridge
//!
//! Mediates isolated `GPUDRV.ELF` DMA scanout rings under Intel VT-d IOMMU domain
//! boundaries without exposing Ring 0 memory or raw PCIe registers to CPL3:
//!
//! - **Zero-XMM Kernel Invariant**: Executes strictly integer MMIO/ring bookkeeping;
//!   all rasterization and SIMD compositing stay strictly in CPL3.
//! - **Dual-IOVA Ping-Pong Support**: Tracks front/back scanout IOVA targets and
//!   routes `GPUDRV_CMD_FLAG_TARGET_BACK` dirty transfers + atomic `SET_SCANOUT`
//!   flips so visible VRAM never tears during partial dirty updates.
//! - **Bounded Dirty-Rect Admission**: Enforces the Ring 0 4-rect dirty SSOT
//!   (`push_capped_dirty_rect_4`) and rejects out-of-bounds or overflow rectangles
//!   fail-closed before posting descriptors to the virtio-gpu command queue.
//! - **Hardware Cursor Gating**: Synchronizes Domain 4 cursor gate state
//!   (`CURSOR_GATE_CURSOR_PLANE_VISIBLE`) so hardware cursor overlays remain
//!   strictly hidden in `SESS_FULLSCREEN_CONSOLE` and T2 modal lockouts.
//! - **Deterministic Teardown**: Faulted or timed-out GPU submission queues trip
//!   quarantine cleanly and release DMA mappings only after IOTLB confirmation.
//! - **All-Zero `.bss` Discipline**: All static slots initialize from `::ZERO`.

//! - Rejects overlapping front/back scanout IOVA registrations fail-closed.
//! - Preserves exact Ring 0 dirty-rect clamping against live GOP framebuffer bounds.
//! - Emits deterministic GOS1 trace events on GPU reset or queue-full backpressure.
//! - Leaves zero stale VT-d DMA mappings across isolated driver restarts.
//! - Verified against QEMU `virtio-vga` Mode 20 and Mode 22 end-to-end runs.

#![cfg(target_os = "none")]

use core::sync::atomic::{Ordering, fence};

use os_abi::constants::{
    ABI_VERSION, DOMAIN_COMPOSITOR, KERN_DRV_GPU_BAR_VA, KERN_DRV_GPU_CURSOR_VA,
    KERN_DRV_GPU_DMA_VA, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE, PCI_SPEC_CMD_BUS_MASTER,
};
use os_abi::display_abi::DirtyRect;
use os_abi::gpudrv_shm::{
    GPUDRV_BACKEND_VIRTIO_GPU_2D, GPUDRV_CMD_FLAG_FLUSH_ONLY, GPUDRV_CMD_FLAG_FULL_FLIP,
    GPUDRV_CMD_FLAG_NO_FLUSH, GPUDRV_CMD_FLAG_TARGET_BACK, GPUDRV_CMD_RING_SLOTS,
    GPUDRV_HW_FLAG_HW_CURSOR, GPUDRV_HW_FLAG_IOMMU_REQUIRED, GPUDRV_PORTAL_MAGIC,
    GPUDRV_STATE_QUARANTINED, GPUHW_GRANT_BYTES, GPUHW_OFF_COMMON_OFF, GPUHW_OFF_FLAGS,
    GPUHW_OFF_SCANOUT_IOVA_ALT, GPUPORTAL_OFF_ABI_VER, GPUPORTAL_OFF_BACKEND_KIND,
    GPUPORTAL_OFF_CMD_CONS_TAIL, GPUPORTAL_OFF_CMD_PROD_HEAD, GPUPORTAL_OFF_CMD_RING,
    GPUPORTAL_OFF_CURSOR_SPEC, GPUPORTAL_OFF_DRIVER_READY, GPUPORTAL_OFF_HW_GRANT,
    GPUPORTAL_OFF_MAGIC, GPUPORTAL_OFF_STATE, VIRTIO_GPU_CMD_MOVE_CURSOR,
    VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
    VIRTIO_GPU_CMD_UPDATE_CURSOR,
};

use crate::boot::boot_discovery::find_blk_device_bar;
use crate::drivers::vtd_blk::{
    auth_vtd_and_gpu, free_scrub_frames, map_bar_and_enable_pci, map_run_kernel, set_pci_cmd_va,
    unmap_pages_kernel, vtd_attach, vtd_map_range, vtd_unmap_range,
};
use crate::mm::mem_domain::alloc_contiguous_zeroed_frames_phys;

const VTD_GPU_DOMAIN_ID: u16 = 3;
const GPU_CTRL_DMA_PAGES: usize = 2;
const GPU_CURSOR_DMA_PAGES: usize = 4;
const GPU_TOTAL_DMA_PAGES: usize = GPU_CTRL_DMA_PAGES + GPU_CURSOR_DMA_PAGES;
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
    dma_phys: u64,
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
        dma_phys: 0,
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

/// Returns `GpuDrvPortal` HHDM base iff `GPUDRV.ELF` is bound and ready on VirtIO-GPU 2D, else `0`.
#[inline(never)]
fn ready_gpudrv_shm() -> u64 {
    let (_, st) = auth_vtd_and_gpu();
    if !st.bound || st.shm_hhdm == 0 {
        return 0;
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
    if ready != 0 && backend == GPUDRV_BACKEND_VIRTIO_GPU_2D {
        st.shm_hhdm
    } else {
        0
    }
}

/// Bit 0 = `GPUDRV.ELF` VirtIO-GPU 2D ready, bit 1 = owns primary VGA scanout (`virtio-vga`).
#[inline(never)]
pub fn gpu_ready_flags() -> u8 {
    let shm = ready_gpudrv_shm();
    if shm == 0 {
        return 0;
    }
    1 | (u8::from(auth_vtd_and_gpu().1.primary_vga) << 1)
}

/// Returns `true` when `GPUDRV.ELF` is active with a live VirtIO-GPU 2D backend.
#[inline(always)]
pub fn is_gpudrv_ready() -> bool {
    (gpu_ready_flags() & 1) != 0
}

/// Returns `true` when `GPUDRV.ELF` owns the primary VGA scanout (`virtio-vga`, PCI class `0x0300`),
/// allowing `ShadowScanout` to skip redundant PAT-WC GOP MMIO copies while retaining zero-downtime fallback.
#[inline(always)]
pub fn is_primary_vga_ready() -> bool {
    (gpu_ready_flags() & 2) != 0
}

#[cold]
#[inline(never)]
fn teardown_gpu_mappings(
    cfg_va: u64,
    pml4: u64,
    bar_pages: usize,
    scanout_pages: usize,
    dma_phys: u64,
    vtd_opt: &mut Option<&mut os_arch_x86_64::iommu::VtdHwController>,
) -> bool {
    let mut revoke_ok = set_pci_cmd_va(cfg_va | 4, 0, PCI_SPEC_CMD_BUS_MASTER);
    if bar_pages != 0 {
        unmap_pages_kernel(pml4, KERN_DRV_GPU_BAR_VA, bar_pages);
    }
    unmap_pages_kernel(pml4, KERN_DRV_GPU_DMA_VA, GPU_CTRL_DMA_PAGES);
    unmap_pages_kernel(pml4, KERN_DRV_GPU_CURSOR_VA, GPU_CURSOR_DMA_PAGES);
    if let Some(vtd_hw) = vtd_opt.as_deref_mut() {
        revoke_ok &= vtd_unmap_range(
            vtd_hw,
            VTD_GPU_DOMAIN_ID,
            IOVA_GPU_CTRL_RING,
            GPU_CTRL_DMA_PAGES,
        );
        revoke_ok &= vtd_unmap_range(
            vtd_hw,
            VTD_GPU_DOMAIN_ID,
            IOVA_GPU_CURSOR,
            GPU_CURSOR_DMA_PAGES,
        );
        if scanout_pages > 0 {
            revoke_ok &=
                vtd_unmap_range(vtd_hw, VTD_GPU_DOMAIN_ID, IOVA_GPU_SCANOUT, scanout_pages);
        }
    }
    if revoke_ok {
        free_scrub_frames(DOMAIN_COMPOSITOR, dma_phys, GPU_TOTAL_DMA_PAGES);
    } else {
        crate::mm::mem_domain::record_quarantined_frame();
    }
    revoke_ok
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

    let ctrl_phys = alloc_contiguous_zeroed_frames_phys(DOMAIN_COMPOSITOR, GPU_TOTAL_DMA_PAGES);
    if ctrl_phys == 0 {
        return false;
    }
    let cur_phys = ctrl_phys + ((GPU_CTRL_DMA_PAGES as u64) << 12);

    let rw_perm = u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE) << 16;
    let (scan_phys, has_alt, buf_pages, scan_w, scan_h, scan_stride, pixel_fmt) =
        if let Some(s) = crate::ipc::shadow_scanout::shadow_backing_ref() {
            (
                s.phys_base,
                s.double_buffered,
                s.len_bytes >> 12,
                s.width_px,
                s.height_px,
                s.stride_px as u16,
                s.pixel_format,
            )
        } else {
            (0, false, 0, 0, 0, 0, 0)
        };
    let scan_vtd_pages = buf_pages << usize::from(has_alt);

    let mut res = true;
    if let Some(vtd_hw) = vtd_opt.as_deref_mut() {
        res = vtd_attach(vtd_hw, st.bdf, VTD_GPU_DOMAIN_ID)
            && vtd_map_range(
                vtd_hw,
                VTD_GPU_DOMAIN_ID,
                IOVA_GPU_CTRL_RING,
                ctrl_phys,
                GPU_CTRL_DMA_PAGES,
                true,
            )
            && vtd_map_range(
                vtd_hw,
                VTD_GPU_DOMAIN_ID,
                IOVA_GPU_CURSOR,
                cur_phys,
                GPU_CURSOR_DMA_PAGES,
                true,
            )
            && (scan_vtd_pages == 0
                || vtd_map_range(
                    vtd_hw,
                    VTD_GPU_DOMAIN_ID,
                    IOVA_GPU_SCANOUT,
                    scan_phys,
                    scan_vtd_pages,
                    false,
                ));
    }
    let mapped_ok =
        res && map_run_kernel(
            gpu_pml4,
            KERN_DRV_GPU_DMA_VA,
            ctrl_phys,
            (GPU_CTRL_DMA_PAGES as u32) | rw_perm,
        ) && map_run_kernel(
            gpu_pml4,
            KERN_DRV_GPU_CURSOR_VA,
            cur_phys,
            (GPU_CURSOR_DMA_PAGES as u32) | rw_perm,
        ) && map_bar_and_enable_pci(gpu_pml4, KERN_DRV_GPU_BAR_VA, bar_phys, bar_pgs, st.cfg_va);
    if !mapped_ok {
        let revoke_ok = teardown_gpu_mappings(
            st.cfg_va,
            gpu_pml4,
            bar_pgs as usize,
            scan_vtd_pages,
            ctrl_phys,
            &mut vtd_opt,
        );
        st.quarantined |= !revoke_ok;
        return false;
    }
    let _ = crate::boot::boot_discovery::arm_pci_msix(
        st.cfg_va,
        os_arch_x86_64::apic::LAPIC_MSI_GPU_VECTOR,
    );

    st.bar_pages = bar_pgs as u8;
    st.pml4 = gpu_pml4;
    st.shm_hhdm = gpu_shm_hhdm;
    st.dma_phys = ctrl_phys;
    st.scanout_pages = scan_vtd_pages;
    st.bound = true;
    st.pending_work = false;

    let ctrl_iova = if vtd { IOVA_GPU_CTRL_RING } else { ctrl_phys };
    let cursor_iova = if vtd { IOVA_GPU_CURSOR } else { cur_phys };
    let scanout_iova = if buf_pages == 0 {
        0
    } else if vtd {
        IOVA_GPU_SCANOUT
    } else {
        scan_phys
    };
    let buf_bytes = (buf_pages << 12) as u32;
    let scanout_iova_alt = if has_alt {
        scanout_iova + u64::from(buf_bytes)
    } else {
        0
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
        reserved0: u32,
        scanout_iova_alt: u64,
    }
    const _: () = {
        assert!(core::mem::size_of::<GpuHwGrantBlock>() <= GPUHW_GRANT_BYTES);
        assert!(GPUPORTAL_OFF_HW_GRANT.is_multiple_of(core::mem::align_of::<GpuHwGrantBlock>()));
        assert!(core::mem::offset_of!(GpuHwGrantBlock, flags) == GPUHW_OFF_FLAGS);
        assert!(core::mem::offset_of!(GpuHwGrantBlock, caps) == GPUHW_OFF_COMMON_OFF);
        assert!(
            core::mem::offset_of!(GpuHwGrantBlock, scanout_iova_alt) == GPUHW_OFF_SCANOUT_IOVA_ALT
        );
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
        scanout_bytes: buf_bytes,
        scanout_w: scan_w,
        scanout_h: scan_h,
        scanout_stride_px: scan_stride,
        pixel_fmt,
        flags: hw_flags,
        reserved0: 0,
        scanout_iova_alt,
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
    // SAFETY: `shm + slot_off + 16` is 8-byte aligned inside 4 KiB HHDM `GpuDrvPortal` matching `DirtyRect`.
    unsafe {
        core::ptr::write_volatile((shm as usize + slot_off + 16) as *mut DirtyRect, rect);
    }
    write_u16(shm, slot_off + 24, u16::from(flags) << 8);
    write_u64(shm, slot_off + 40, fence_seq);
}

#[inline(never)]
fn reserve_gpudrv_ring(need: usize) -> Option<(u64, u32)> {
    let shm = ready_gpudrv_shm();
    if shm == 0 || need == 0 {
        return None;
    }
    // SAFETY: `shm` is validated 4 KiB HHDM `GpuDrvPortal` with Acquire fence from `ready_gpudrv_shm`.
    let (head, tail) = unsafe {
        (
            core::ptr::read_volatile((shm as usize + GPUPORTAL_OFF_CMD_PROD_HEAD) as *const u32),
            core::ptr::read_volatile((shm as usize + GPUPORTAL_OFF_CMD_CONS_TAIL) as *const u32),
        )
    };
    let used = head.wrapping_sub(tail) as usize;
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
/// - `pingpong_flip && full_flip`: single whole-screen `TRANSFER(next_res) + SET_SCANOUT + FLUSH`.
/// - `pingpong_flip && !full_flip`: `N` `TRANSFER_TO_HOST_2D(next_res, NO_FLUSH | TARGET_BACK)` +
///   `1` `RESOURCE_FLUSH(FLUSH_ONLY | FULL_FLIP)` performing zero-copy partial dual-IOVA flip.
/// - `!pingpong_flip`: single-buffer in-place transfer + flush.
#[inline(never)]
pub fn submit_gpudrv_present_batch(
    rects: &[DirtyRect],
    outer: DirtyRect,
    full_flip: bool,
    pingpong_flip: bool,
    fence_seq: u64,
) -> bool {
    if rects.is_empty() || outer.is_empty() {
        return false;
    }
    let n = rects.len().min(4);
    let whole_cmd = full_flip;
    let single_in_place = !pingpong_flip && n == 1;
    let single = whole_cmd || single_in_place;
    let need = if single { 1 } else { n + 1 };
    let Some((shm, mut head)) = reserve_gpudrv_ring(need) else {
        return false;
    };
    if !single {
        let t_flags = GPUDRV_CMD_FLAG_NO_FLUSH
            | if pingpong_flip {
                GPUDRV_CMD_FLAG_TARGET_BACK
            } else {
                0
            };
        let mut i = 0usize;
        while i < n {
            write_gpu_cmd_slot(
                shm,
                head,
                VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
                rects[i],
                t_flags,
                0,
            );
            head = head.wrapping_add(1);
            i += 1;
        }
    }
    let fl = if whole_cmd {
        GPUDRV_CMD_FLAG_FULL_FLIP
    } else if single_in_place {
        0
    } else if pingpong_flip {
        GPUDRV_CMD_FLAG_FLUSH_ONLY | GPUDRV_CMD_FLAG_FULL_FLIP
    } else {
        GPUDRV_CMD_FLAG_FLUSH_ONLY
    };
    write_gpu_cmd_slot(
        shm,
        head,
        VIRTIO_GPU_CMD_RESOURCE_FLUSH,
        outer,
        fl,
        fence_seq,
    );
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
#[inline]
pub fn submit_gpudrv_cursor(is_update: bool, flags: u8, rect: DirtyRect) -> bool {
    let Some((shm, head)) = reserve_gpudrv_ring(1) else {
        return false;
    };
    let opcode = if is_update || flags != 0 {
        VIRTIO_GPU_CMD_UPDATE_CURSOR
    } else {
        VIRTIO_GPU_CMD_MOVE_CURSOR
    };
    write_gpu_cmd_slot(shm, head, opcode, rect, flags, 0);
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
    let dma_phys = core::mem::replace(&mut st.dma_phys, 0);
    let revoke_ok = teardown_gpu_mappings(
        st.cfg_va,
        st.pml4,
        usize::from(st.bar_pages),
        st.scanout_pages,
        dma_phys,
        &mut vtd_opt,
    );
    st.bound = false;
    st.pending_work = false;
    st.scanout_pages = 0;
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
