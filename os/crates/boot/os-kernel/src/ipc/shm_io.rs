//! Bare-metal HHDM SHM data-plane helpers for batched dirty-rect PAT-WC blits and lock-free
//! SPSC Ring 0 -> Ring 1 upcall publication (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

pub use crate::ipc::status_pub::{FastStatusDyn, publish_fast_status};
use os_abi::compositor_abi::{ConsoleShmPortalHeader, SurfaceLease, clip_rect_against_lease};
use os_abi::console_shm::{
    ConsoleDirtyBatch, SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_PROD_HEAD_OFF,
    SHM_UPCALL_RING_SLOTS_OFF,
};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_INPUT, DOMAIN_MEMORY, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED,
    DOMAIN_STORAGE, DOMAIN_TIME, KERN_CONSOLE_SHM_DIRTY_BATCH_OFF,
    KERN_CONSOLE_SHM_MAX_DIRTY_RECTS, KERN_CONSOLE_SHM_UPCALL_RING_OFF,
    KERN_CONSOLE_SHM_UPCALL_SLOTS,
};
use os_abi::display_abi::BootFramebufferDesc;
use os_abi::upcall_abi::KernelUpcallEvent;
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc_nofence, flush_wc_write_buffers};

/// Live kernel facts passed into `init_bridge` (zero hardcoded numbers).
#[derive(Clone, Copy)]
pub struct BridgeInitFacts {
    pub fb_desc: Option<&'static BootFramebufferDesc>,
    pub portal_hhdm_va: u64,
    pub multi_cpl3_active: bool,
    pub active_procs: u16,
    pub devices_discovered: u16,
    pub devices_online: u16,
    pub fw_nodes_verified: u16,
    pub disks_online: u16,
    pub pcie_devices_found: u16,
    pub online_cpus: u8,
    pub iommu_units: u8,
    pub acpi_flags: u8,
    pub cpu_sec_flags: u8,
    pub hw_topology_epoch: u32,
    pub mem_committed_pages: u64,
    pub mem_total_pages: u64,
}

/// Compact bare-metal 32-bit CRC32C over raw struct bytes (`#[repr(C)]` no-padding descriptors)
/// using GPR-only hardware `crc32q`/`crc32b` (`0` XMM instructions in Ring 0).
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment, clippy::missing_safety_doc)]
#[cold]
#[inline(never)]
// SAFETY: Caller guarantees `ptr` points to a readable `T` with `prefix_len <= size_of::<T>()`.
pub unsafe fn crc32c_raw_prefix(ptr: *const u8, prefix_len: usize) -> u32 {
    // SAFETY: Caller guarantees `[ptr, ptr + prefix_len)` is valid initialized memory.
    os_arch_x86_64::crc32c_gpr_compact(unsafe { core::slice::from_raw_parts(ptr, prefix_len) })
}

/// Verify canonical `#[repr(C)]` ABI header (`magic: u32 @ +0`, `abi_version: u16 @ +4`, `crc32c: u32 @ +crc_off`).
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment, clippy::missing_safety_doc)]
#[cold]
#[inline(never)]
// SAFETY: Caller guarantees `[ptr, ptr + crc_off + 4)` is valid initialized header memory.
pub unsafe fn verify_magic_ver_crc(ptr: *const u8, expected_magic: u32, crc_off: usize) -> bool {
    // SAFETY: Header prefix holds `magic: u32` at +0, `abi_version: u16` at +4, and `crc32c: u32` at +crc_off.
    unsafe {
        let magic = core::ptr::read_unaligned(ptr.cast::<u32>());
        let ver = core::ptr::read_unaligned(ptr.add(4).cast::<u16>());
        let stored = core::ptr::read_unaligned(ptr.add(crc_off).cast::<u32>());
        magic == expected_magic
            && ver == os_abi::constants::ABI_VERSION
            && crc32c_raw_prefix(ptr, crc_off) == stored
    }
}

#[inline]
pub const fn compute_attached_domains_mask(f: &BridgeInitFacts) -> u32 {
    let mut m = (1u32 << DOMAIN_CONSOLE)
        | (1u32 << DOMAIN_GOV)
        | (1u32 << DOMAIN_IDL_REGISTRY)
        | (1u32 << DOMAIN_INPUT)
        | (1u32 << DOMAIN_MEMORY)
        | (1u32 << DOMAIN_SCHED)
        | (1u32 << DOMAIN_RESCUE)
        | (1u32 << DOMAIN_TIME);
    if f.active_procs > 0 {
        m |= 1u32 << DOMAIN_PROCMGR;
    }
    if (f.devices_discovered | f.devices_online) > 0 {
        m |= 1u32 << DOMAIN_DEVMGR;
    }
    if f.fw_nodes_verified > 0 {
        m |= 1u32 << DOMAIN_FIRMWARE;
    }
    if f.disks_online > 0 {
        m |= 1u32 << DOMAIN_STORAGE;
    }
    if f.fb_desc.is_some() {
        m |= 1u32 << DOMAIN_COMPOSITOR;
    }
    m
}

/// Blit up to `KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` rects staged at `KERN_CONSOLE_SHM_DIRTY_BATCH_OFF`
/// in ONE Ring 0 entry (zero VRAM reads, PAT-WC writes, hardware multi-lease Z-order clipping).
// ALLOW_REASON: bare-metal Ring 0 blit helper passes scalar lease slice and identity without heap wrappers.
#[allow(clippy::too_many_arguments)]
pub fn blit_dirty_batch_from_shm(
    portal_hhdm_va: u64,
    trusted_overlay_va: u64,
    hdr: &ConsoleShmPortalHeader,
    fb: &BootFramebufferDesc,
    leases: &[SurfaceLease; 8],
    lease_n: usize,
    caller_pid: u16,
    caller_gen: u32,
    requested_count: u64,
    modal_active: bool,
) -> u64 {
    let (batch_va, src_va, src_len_u32) = if trusted_overlay_va != 0 {
        (
            trusted_overlay_va,
            trusted_overlay_va
                .wrapping_add(os_abi::constants::KERN_RING1_TRUSTED_OVERLAY_PIXELS_OFF as u64),
            os_abi::constants::KERN_RING1_TRUSTED_OVERLAY_PIXELS_BYTES / 4,
        )
    } else {
        (
            portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_DIRTY_BATCH_OFF as u64),
            portal_hhdm_va.wrapping_add(u64::from(hdr.surface_offset)),
            (hdr.surface_bytes as usize) / 4,
        )
    };
    let batch_ptr = batch_va as *mut ConsoleDirtyBatch;
    // SAFETY: `batch_va` lies inside validated 4 KiB HHDM SHM/overlay control page (`PTE_USER = 0`).
    let (staged_count, band_y_origin) = unsafe {
        (
            core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).count)),
            core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).band_y_origin)),
        )
    };
    let n = ((requested_count & os_abi::constants::SURFACE_COMMIT_COUNT_MASK) as usize)
        .min(usize::from(staged_count))
        .min(KERN_CONSOLE_SHM_MAX_DIRTY_RECTS);
    if n == 0 {
        return 0;
    }
    // SAFETY: HHDM WB-RAM surface validated by `hdr.validate()` or Ring 1 overlay; PAT-WC `fb` validated at boot.
    let src_pixels = unsafe { core::slice::from_raw_parts(src_va as *const u32, src_len_u32) };
    let (mut pid_has_lease, mut matched_mask) = (false, 0u8);
    let max_l = lease_n.min(8);
    let mut li = 0usize;
    while li < max_l {
        let l = &leases[li & 7];
        if l.is_active() && l.owner_pid == caller_pid {
            pid_has_lease = true;
            if l.owner_gen == 0 || caller_gen == 0 || l.owner_gen == caller_gen {
                matched_mask |= 1u8 << li;
            }
        }
        li += 1;
    }
    // Stale generation reuse: PID has active leases owned by a newer generation -> fail closed.
    if pid_has_lease && matched_mask == 0 {
        return 0;
    }
    let mut target = WcBlitTarget {
        dst_fb_va: fb.virt_base,
        dst_len_bytes: fb.size_bytes as usize,
        dst_stride_px: fb.stride_pixels as usize,
        width_px: fb.width as usize,
        height_px: fb.height as usize,
        band_y_origin: usize::from(band_y_origin),
        src_origin_x: 0,
        src_origin_y: 0,
    };
    let mut total_px = 0u64;
    let mut err = false;
    let mut used_shadow = false;
    let mut strips = [os_abi::display_abi::DirtyRect::default(); 8];
    let stage_only = (requested_count & os_abi::constants::SURFACE_COMMIT_FLAG_STAGE_ONLY) != 0;
    let atomic_present =
        (requested_count & os_abi::constants::SURFACE_COMMIT_FLAG_ATOMIC_PRESENT) != 0;
    let mut i = 0usize;
    while i < n && !err {
        // SAFETY: `i < n <= KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` is in-bounds of `batch_ptr.rects`.
        let raw_rect =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).rects[i])) };
        let mut m = matched_mask.max(1);
        while m != 0 && !err {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            let strip_n = if matched_mask == 0 {
                strips[0] = raw_rect;
                1
            } else {
                let l = &leases[idx & 7];
                let (ox, oy) = if l.is_window_local() {
                    (l.clip_rect.x, l.clip_rect.y)
                } else {
                    (0u16, 0u16)
                };
                target.src_origin_x = usize::from(ox);
                target.src_origin_y = usize::from(oy);
                let mut rect = raw_rect;
                rect.x = rect.x.saturating_add(ox);
                rect.y = rect.y.saturating_add(oy);
                clip_rect_against_lease(l, fb.width as u16, fb.height as u16, rect, &mut strips)
                    .min(strips.len())
            };
            let mut si = 0usize;
            while si < strip_n {
                let res = if let Some(sres) = crate::ipc::shadow_scanout::stage_rect_into_shadow(
                    src_pixels,
                    hdr.fb_stride_pixels as usize,
                    target.band_y_origin,
                    target.src_origin_x,
                    target.src_origin_y,
                    strips[si & 7],
                ) {
                    used_shadow = true;
                    sres
                } else {
                    // SAFETY: `target` and `src_pixels` are validated disjoint WB-RAM -> PAT-WC VRAM mappings.
                    unsafe {
                        blit_dirty_rect_wc_nofence(
                            &target,
                            src_pixels,
                            hdr.fb_stride_pixels as usize,
                            strips[si & 7],
                        )
                    }
                };
                match res {
                    Ok(px) => total_px = total_px.wrapping_add(px as u64),
                    Err(_) => {
                        err = true;
                        break;
                    }
                }
                si += 1;
            }
        }
        i += 1;
    }
    if !err {
        // SAFETY: Domain C2 Page 3 holds validated `ConsoleDirtyBatch` under HHDM; clear count post-blit.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*batch_ptr).count), 0);
        }
    }
    if used_shadow || (!stage_only && atomic_present) {
        if !err && !stage_only {
            let _ = crate::ipc::shadow_scanout::present_shadow_dirty_to_fb(
                fb,
                atomic_present,
                modal_active || trusted_overlay_va != 0,
            );
        }
    } else if err || total_px > 0 {
        flush_wc_write_buffers();
    }
    if err { u64::MAX } else { total_px }
}

/// Returns `true` iff Ring 1's lock-free `UpcallRing` in Domain B has unconsumed events.
#[inline]
pub fn has_pending_upcalls(portal_hhdm_va: u64) -> bool {
    let base = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_UPCALL_RING_OFF as u64) as usize;
    // SAFETY: Domain B Page 1 (`4224..`) holds initialized SPSC `UpcallRing` atomics under HHDM.
    unsafe {
        let prod = &*((base + SHM_UPCALL_RING_PROD_HEAD_OFF) as *const AtomicU32);
        let cons = &*((base + SHM_UPCALL_RING_CONS_TAIL_OFF) as *const AtomicU32);
        prod.load(Ordering::Acquire) != cons.load(Ordering::Relaxed)
    }
}

/// Lock-free SPSC producer push into SHM `UpcallRing` at `KERN_CONSOLE_SHM_UPCALL_RING_OFF`
/// (`Acquire` on consumer tail, volatile slot write, `Release` on producer head).
#[cold]
pub fn push_shm_upcall_event(
    portal_hhdm_va: u64,
    seq: u64,
    kind: u16,
    source_domain_id: u32,
    subject_id: u32,
    detail_code: u32,
    tick: u64,
) -> bool {
    let base = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_UPCALL_RING_OFF as u64) as usize;
    let cap = KERN_CONSOLE_SHM_UPCALL_SLOTS as u32;
    // SAFETY: `KERN_CONSOLE_SHM_UPCALL_RING_OFF + SHM_UPCALL_RING_BYTES <= 8192` (Domain B Page 1)
    // verified at compile time inside `os_abi::console_shm`; `KernelUpcallEvent` is 8 B aligned.
    unsafe {
        let hdr = base as *const AtomicU32;
        let head = (*hdr).load(Ordering::Relaxed);
        if head.wrapping_sub((*hdr.add(1)).load(Ordering::Acquire)) >= cap {
            (*hdr.add(2)).fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let dst = ((base + SHM_UPCALL_RING_SLOTS_OFF) as *mut KernelUpcallEvent)
            .add((head & (cap - 1)) as usize);
        core::ptr::write_bytes(dst, 0, 1);
        (*dst).magic = os_abi::constants::ABI_UPCALL_EVENT_MAGIC;
        (*dst).abi_version = os_abi::constants::ABI_VERSION;
        (*dst).seq = seq;
        (*dst).kind = kind;
        (*dst).severity = 3;
        (*dst).target_domain_id = u32::from(DOMAIN_GOV);
        (*dst).source_domain_id = source_domain_id;
        (*dst).subject_id = subject_id;
        (*dst).detail_code = detail_code;
        (*dst).tick = tick;
        (*dst).crc32c = crc32c_raw_prefix(
            dst.cast::<u8>(),
            core::mem::offset_of!(KernelUpcallEvent, crc32c),
        );
        (*hdr).store(head.wrapping_add(1), Ordering::Release);
        true
    }
}
