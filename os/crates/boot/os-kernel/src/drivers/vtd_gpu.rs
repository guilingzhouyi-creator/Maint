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
    GPUDRV_CMD_FLAG_HIDE_CURSOR, GPUDRV_CMD_FLAG_NO_FLUSH, GPUDRV_CMD_RING_SLOTS,
    GPUDRV_HW_FLAG_HW_CURSOR, GPUDRV_HW_FLAG_IOMMU_REQUIRED, GPUDRV_PORTAL_MAGIC,
    GPUDRV_STATE_QUARANTINED, GPUHW_OFF_BAR_LEN_BYTES, GPUHW_OFF_BAR_VA, GPUHW_OFF_COMMON_OFF,
    GPUHW_OFF_CTRL_DMA_IOVA, GPUHW_OFF_CTRL_DMA_VA, GPUHW_OFF_CURSOR_DMA_IOVA,
    GPUHW_OFF_CURSOR_DMA_VA, GPUHW_OFF_DEVICE_OFF, GPUHW_OFF_FLAGS, GPUHW_OFF_NOTIFY_MULT,
    GPUHW_OFF_NOTIFY_OFF, GPUHW_OFF_PIXEL_FMT, GPUHW_OFF_SCANOUT_BYTES, GPUHW_OFF_SCANOUT_H,
    GPUHW_OFF_SCANOUT_IOVA, GPUHW_OFF_SCANOUT_STRIDE_PX, GPUHW_OFF_SCANOUT_W,
    GPUPORTAL_OFF_ABI_VER, GPUPORTAL_OFF_BACKEND_KIND, GPUPORTAL_OFF_CMD_CONS_TAIL,
    GPUPORTAL_OFF_CMD_PROD_HEAD, GPUPORTAL_OFF_CMD_RING, GPUPORTAL_OFF_DRIVER_READY,
    GPUPORTAL_OFF_HW_GRANT, GPUPORTAL_OFF_MAGIC, GPUPORTAL_OFF_STATE, VIRTIO_GPU_CMD_MOVE_CURSOR,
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
        free_scrub_run(ctrl_phys, GPU_CTRL_DMA_PAGES);
        free_scrub_run(cur_phys, GPU_CURSOR_DMA_PAGES);
        return false;
    }

    let rw_perm = u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE) << 16;
    let shadow = crate::ipc::shadow_scanout::shadow_backing_info();
    let (scan_phys, scan_bytes, scan_stride, scan_w, scan_h, pixel_fmt, scan_pages) =
        if let Some((sp, _, sb, sstr, sw, sh, fmt)) = shadow {
            (sp, sb, sstr, sw, sh, fmt, sb.div_ceil(ABI_PAGE_BYTES))
        } else {
            (0, 0, 0, 0, 0, 0, 0)
        };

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
            && vtd_hw
                .map_domain_range_4k_fn(
                    VTD_GPU_DOMAIN_ID,
                    IOVA_GPU_CTRL_RING,
                    ctrl_phys,
                    GPU_CTRL_DMA_PAGES,
                    true,
                    alloc_kernel_frame,
                )
                .is_ok()
            && vtd_hw
                .map_domain_range_4k_fn(
                    VTD_GPU_DOMAIN_ID,
                    IOVA_GPU_CURSOR,
                    cur_phys,
                    GPU_CURSOR_DMA_PAGES,
                    true,
                    alloc_kernel_frame,
                )
                .is_ok()
            && (scan_pages == 0
                || vtd_hw
                    .map_domain_range_4k_fn(
                        VTD_GPU_DOMAIN_ID,
                        IOVA_GPU_SCANOUT,
                        scan_phys,
                        scan_pages,
                        false,
                        alloc_kernel_frame,
                    )
                    .is_ok());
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
        let _ = set_pci_cmd_va(st.cfg_va | 4, 0, PCI_SPEC_CMD_BUS_MASTER);
        unmap_pages_kernel(gpu_pml4, KERN_DRV_GPU_BAR_VA, bar_pgs as usize);
        unmap_pages_kernel(gpu_pml4, KERN_DRV_GPU_DMA_VA, GPU_CTRL_DMA_PAGES);
        unmap_pages_kernel(gpu_pml4, KERN_DRV_GPU_CURSOR_VA, GPU_CURSOR_DMA_PAGES);
        if let Some(vtd_hw) = vtd_opt.as_deref_mut() {
            let _ = vtd_hw.unmap_domain_range_4k(
                VTD_GPU_DOMAIN_ID,
                IOVA_GPU_CTRL_RING,
                GPU_CTRL_DMA_PAGES,
            );
            let _ = vtd_hw.unmap_domain_range_4k(
                VTD_GPU_DOMAIN_ID,
                IOVA_GPU_CURSOR,
                GPU_CURSOR_DMA_PAGES,
            );
            if scan_pages > 0 {
                let _ =
                    vtd_hw.unmap_domain_range_4k(VTD_GPU_DOMAIN_ID, IOVA_GPU_SCANOUT, scan_pages);
            }
        }
        free_scrub_run(ctrl_phys, GPU_CTRL_DMA_PAGES);
        free_scrub_run(cur_phys, GPU_CURSOR_DMA_PAGES);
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
    write_u32(gpu_shm_hhdm, GPUPORTAL_OFF_MAGIC, GPUDRV_PORTAL_MAGIC);
    write_u16(gpu_shm_hhdm, GPUPORTAL_OFF_ABI_VER, ABI_VERSION);
    write_u64(gpu_shm_hhdm, g + GPUHW_OFF_BAR_VA, KERN_DRV_GPU_BAR_VA);
    write_u64(gpu_shm_hhdm, g + GPUHW_OFF_CTRL_DMA_VA, KERN_DRV_GPU_DMA_VA);
    write_u64(gpu_shm_hhdm, g + GPUHW_OFF_CTRL_DMA_IOVA, ctrl_iova);
    write_u64(gpu_shm_hhdm, g + GPUHW_OFF_SCANOUT_IOVA, scanout_iova);
    write_u64(
        gpu_shm_hhdm,
        g + GPUHW_OFF_CURSOR_DMA_VA,
        KERN_DRV_GPU_CURSOR_VA,
    );
    write_u64(gpu_shm_hhdm, g + GPUHW_OFF_CURSOR_DMA_IOVA, cursor_iova);
    write_u32(gpu_shm_hhdm, g + GPUHW_OFF_BAR_LEN_BYTES, bar_pgs << 12);
    write_u32(gpu_shm_hhdm, g + GPUHW_OFF_COMMON_OFF, caps[0]);
    write_u32(gpu_shm_hhdm, g + GPUHW_OFF_NOTIFY_OFF, caps[1]);
    write_u32(gpu_shm_hhdm, g + GPUHW_OFF_NOTIFY_MULT, caps[2]);
    write_u32(gpu_shm_hhdm, g + GPUHW_OFF_DEVICE_OFF, caps[3]);
    write_u32(gpu_shm_hhdm, g + GPUHW_OFF_SCANOUT_BYTES, scan_bytes as u32);
    write_u16(gpu_shm_hhdm, g + GPUHW_OFF_SCANOUT_W, scan_w);
    write_u16(gpu_shm_hhdm, g + GPUHW_OFF_SCANOUT_H, scan_h);
    write_u16(
        gpu_shm_hhdm,
        g + GPUHW_OFF_SCANOUT_STRIDE_PX,
        scan_stride as u16,
    );
    write_u16(gpu_shm_hhdm, g + GPUHW_OFF_PIXEL_FMT, pixel_fmt);
    write_u32(gpu_shm_hhdm, g + GPUHW_OFF_FLAGS, hw_flags);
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
    if ready == 0
        || backend != GPUDRV_BACKEND_VIRTIO_GPU_2D
        || used.saturating_add(need) > GPUDRV_CMD_RING_SLOTS
    {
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
    if single {
        let r = if full_flip { outer } else { rects[0] };
        let fl = if full_flip {
            GPUDRV_CMD_FLAG_FULL_FLIP
        } else {
            0
        };
        write_gpu_cmd_slot(shm, head, VIRTIO_GPU_CMD_RESOURCE_FLUSH, r, fl, fence_seq);
        head = head.wrapping_add(1);
    } else {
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
        write_gpu_cmd_slot(
            shm,
            head,
            VIRTIO_GPU_CMD_RESOURCE_FLUSH,
            outer,
            GPUDRV_CMD_FLAG_FLUSH_ONLY,
            fence_seq,
        );
        head = head.wrapping_add(1);
    }
    commit_gpudrv_ring(shm, head);
    true
}

/// Enqueue a Tier 6 hardware cursor upload/move/hide command onto `GPUDRV.ELF` (`cursorq #1`).
#[inline]
pub fn submit_gpudrv_cursor(
    is_update: bool,
    hide: bool,
    x: u16,
    y: u16,
    hot_x: u16,
    hot_y: u16,
    fence_seq: u64,
) -> bool {
    let Some((shm, head)) = reserve_gpudrv_ring(1) else {
        return false;
    };
    let opcode = if is_update || hide {
        VIRTIO_GPU_CMD_UPDATE_CURSOR
    } else {
        VIRTIO_GPU_CMD_MOVE_CURSOR
    };
    let flags = if hide { GPUDRV_CMD_FLAG_HIDE_CURSOR } else { 0 };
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
    let mut revoke_ok = set_pci_cmd_va(st.cfg_va | 4, 0, PCI_SPEC_CMD_BUS_MASTER);
    let pml4 = st.pml4;
    if st.bar_pages != 0 {
        unmap_pages_kernel(pml4, KERN_DRV_GPU_BAR_VA, usize::from(st.bar_pages));
    }
    unmap_pages_kernel(pml4, KERN_DRV_GPU_DMA_VA, GPU_CTRL_DMA_PAGES);
    unmap_pages_kernel(pml4, KERN_DRV_GPU_CURSOR_VA, GPU_CURSOR_DMA_PAGES);
    if let Some(vtd_hw) = vtd_opt.as_deref_mut() {
        revoke_ok &= vtd_hw
            .unmap_domain_range_4k(VTD_GPU_DOMAIN_ID, IOVA_GPU_CTRL_RING, GPU_CTRL_DMA_PAGES)
            .is_ok();
        revoke_ok &= vtd_hw
            .unmap_domain_range_4k(VTD_GPU_DOMAIN_ID, IOVA_GPU_CURSOR, GPU_CURSOR_DMA_PAGES)
            .is_ok();
        if st.scanout_pages > 0 {
            revoke_ok &= vtd_hw
                .unmap_domain_range_4k(VTD_GPU_DOMAIN_ID, IOVA_GPU_SCANOUT, st.scanout_pages)
                .is_ok();
        }
    }
    st.bound = false;
    st.pending_work = false;
    let ctrl_phys = core::mem::replace(&mut st.ctrl_dma_phys, 0);
    let cur_phys = core::mem::replace(&mut st.cursor_dma_phys, 0);
    st.scanout_pages = 0;
    if revoke_ok {
        free_scrub_run(ctrl_phys, GPU_CTRL_DMA_PAGES);
        free_scrub_run(cur_phys, GPU_CURSOR_DMA_PAGES);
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
