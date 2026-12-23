//! Bare-metal HHDM SHM data-plane helpers for batched dirty-rect PAT-WC blits and lock-free
//! SPSC Ring 0 -> Ring 1 upcall publication (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::compositor_abi::{ConsoleShmPortalHeader, SurfaceLease, clip_rect_against_lease};
use os_abi::console_shm::{
    ConsoleDirtyBatch, SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_DROPPED_OFF,
    SHM_UPCALL_RING_PROD_HEAD_OFF, SHM_UPCALL_RING_SLOTS_OFF,
};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_MEMORY, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED,
    DOMAIN_STORAGE, KERN_CONSOLE_SHM_DIRTY_BATCH_OFF, KERN_CONSOLE_SHM_FAST_STATUS_OFF,
    KERN_CONSOLE_SHM_MAX_DIRTY_RECTS, KERN_CONSOLE_SHM_PROC_TABLE_OFF,
    KERN_CONSOLE_SHM_UPCALL_RING_OFF, KERN_CONSOLE_SHM_UPCALL_SLOTS,
};
use os_abi::display_abi::BootFramebufferDesc;
use os_abi::fast_status::{KernelFastStatus, KernelFastStatusSnapshot};
use os_abi::operation_abi::DataFreshness;
use os_abi::proc_snapshot::KernelProcessTableSnapshot;
use os_abi::upcall_abi::KernelUpcallEvent;
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc_nofence, flush_wc_write_buffers};

use crate::ipc::portal_bridge::BridgeInitFacts;

/// Compact bare-metal 32-bit CRC32C over raw struct bytes (`#[repr(C)]` no-padding descriptors).
///
/// # Safety
/// Caller guarantees `ptr` points to a readable `T` with `prefix_len <= core::mem::size_of::<T>()`.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
#[inline(never)]
// SAFETY: Caller guarantees `ptr` points to a readable `T` with `prefix_len <= size_of::<T>()`.
pub unsafe fn crc32c_raw_prefix(ptr: *const u8, prefix_len: usize) -> u32 {
    // SAFETY: Caller guarantees `[ptr, ptr + prefix_len)` is valid initialized memory.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, prefix_len) };
    os_abi::codec::crc32c_abi(bytes)
}

#[inline]
pub const fn compute_attached_domains_mask(f: &BridgeInitFacts) -> u32 {
    (1u32 << DOMAIN_CONSOLE)
        | (1u32 << DOMAIN_GOV)
        | (1u32 << DOMAIN_IDL_REGISTRY)
        | (1u32 << DOMAIN_MEMORY)
        | (1u32 << DOMAIN_SCHED)
        | (1u32 << DOMAIN_RESCUE)
        | (if f.active_procs > 0 {
            1u32 << DOMAIN_PROCMGR
        } else {
            0
        })
        | (if (f.devices_discovered | f.devices_online) > 0 {
            1u32 << DOMAIN_DEVMGR
        } else {
            0
        })
        | (if f.fw_nodes_verified > 0 {
            1u32 << DOMAIN_FIRMWARE
        } else {
            0
        })
        | (if f.disks_online > 0 {
            1u32 << DOMAIN_STORAGE
        } else {
            0
        })
        | (if f.fb_desc.is_some() {
            1u32 << DOMAIN_COMPOSITOR
        } else {
            0
        })
}

/// Blit up to `KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` rects staged at `KERN_CONSOLE_SHM_DIRTY_BATCH_OFF`
/// in ONE Ring 0 entry (zero VRAM reads, PAT-WC writes, hardware `SurfaceLease` occluder clipping).
#[inline(never)]
pub fn blit_dirty_batch_from_shm(
    portal_hhdm_va: u64,
    hdr: &ConsoleShmPortalHeader,
    fb: &BootFramebufferDesc,
    lease: Option<&SurfaceLease>,
    requested_count: u64,
) -> u64 {
    let batch_ptr = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_DIRTY_BATCH_OFF as u64)
        as *mut ConsoleDirtyBatch;
    // SAFETY: `KERN_CONSOLE_SHM_DIRTY_BATCH_OFF + sizeof(ConsoleDirtyBatch)` lies inside the
    // validated 4 KiB SHM control page mapped RW+NX under supervisor HHDM (`PTE_USER = 0`).
    let (staged_count, band_y_origin) = unsafe {
        (
            core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).count)),
            core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).band_y_origin)),
        )
    };
    let n = (requested_count as usize)
        .min(usize::from(staged_count))
        .min(KERN_CONSOLE_SHM_MAX_DIRTY_RECTS);
    if n == 0 {
        return 0;
    }
    let src_va = portal_hhdm_va.wrapping_add(u64::from(hdr.surface_offset));
    let src_len_u32 = (hdr.surface_bytes as usize) / 4;
    // SAFETY: HHDM WB-RAM surface validated by `hdr.validate()`; PAT-WC `fb` validated at boot.
    let src_pixels = unsafe { core::slice::from_raw_parts(src_va as *const u32, src_len_u32) };
    let target = WcBlitTarget {
        dst_fb_va: fb.virt_base,
        dst_len_bytes: fb.size_bytes as usize,
        dst_stride_px: fb.stride_pixels as usize,
        width_px: fb.width as usize,
        height_px: fb.height as usize,
        band_y_origin: usize::from(band_y_origin),
    };
    let mut total_px = 0u64;
    let mut err = false;
    let mut strips = [os_abi::display_abi::DirtyRect::default(); 8];
    let mut i = 0usize;
    while i < n {
        // SAFETY: `i < n <= KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` is in-bounds of `batch_ptr.rects`.
        let rect = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).rects[i])) };
        let strip_n = if let Some(l) = lease {
            clip_rect_against_lease(l, fb.width as u16, fb.height as u16, rect, &mut strips)
        } else {
            strips[0] = rect;
            1
        };
        let mut j = 0usize;
        while j < strip_n {
            // SAFETY: `target` and `src_pixels` are validated disjoint WB-RAM -> PAT-WC VRAM mappings.
            match unsafe {
                blit_dirty_rect_wc_nofence(
                    target,
                    src_pixels,
                    hdr.fb_stride_pixels as usize,
                    strips[j],
                )
            } {
                Ok(px) => total_px = total_px.saturating_add(px as u64),
                Err(_) => {
                    err = true;
                    break;
                }
            }
            j += 1;
        }
        if err {
            break;
        }
        i += 1;
    }
    if !err {
        // SAFETY: Domain C2 Page 3 holds validated `ConsoleDirtyBatch` under HHDM; clear count post-blit.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*batch_ptr).count), 0);
        }
    }
    if err || total_px > 0 {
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
    let mask = cap - 1;
    // SAFETY: `KERN_CONSOLE_SHM_UPCALL_RING_OFF + SHM_UPCALL_RING_BYTES <= 8192` (Domain B Page 1)
    // verified at compile time inside `os_abi::console_shm`; `KernelUpcallEvent` is 8 B aligned.
    unsafe {
        let prod = &*((base + SHM_UPCALL_RING_PROD_HEAD_OFF) as *const AtomicU32);
        let cons = &*((base + SHM_UPCALL_RING_CONS_TAIL_OFF) as *const AtomicU32);
        let dropped = &*((base + SHM_UPCALL_RING_DROPPED_OFF) as *const AtomicU32);
        let head = prod.load(Ordering::Relaxed);
        let tail = cons.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= cap {
            dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let sealed = KernelUpcallEvent {
            seq,
            kind,
            severity: 3,
            target_domain_id: u32::from(DOMAIN_GOV),
            source_domain_id,
            subject_id,
            detail_code,
            tick,
            ..KernelUpcallEvent::empty()
        }
        .seal();
        let slot_idx = (head & mask) as usize;
        let dst = ((base + SHM_UPCALL_RING_SLOTS_OFF) as *mut KernelUpcallEvent).add(slot_idx);
        core::ptr::write(dst, sealed);
        prod.store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

#[inline(always)]
fn live_committed_pages(f: &BridgeInitFacts) -> u64 {
    f.mem_committed_pages
        .saturating_add(crate::mm::mem_domain::live_used_pages())
}

/// Dynamic counters passed by reference into [`publish_fast_status`] (single authoritative
/// Domain A 128 B Seqlock publication, zero CRC32C overhead).
pub struct FastStatusDyn {
    pub tick_seq: u64,
    pub ipc_switch_count: u64,
    pub async_completed_count: u64,
    pub snapshot_seq: u32,
    pub op_id: u32,
    pub req_seq: u32,
    pub attached_domains_mask: u32,
}

/// Publish the single authoritative Domain A 128 B `KernelFastStatus` seqlock + live
/// `KernelProcessTableSnapshot` (zero CRC32C overhead).
#[inline(never)]
pub fn publish_fast_status(
    facts: &BridgeInitFacts,
    hdr: &ConsoleShmPortalHeader,
    dyn_vals: &FastStatusDyn,
) {
    let total_committed = live_committed_pages(facts);
    let (fb_w, fb_h) = facts
        .fb_desc
        .map_or((0u16, 0u16), |desc| (desc.width as u16, desc.height as u16));
    let freshness = if facts.multi_cpl3_active {
        DataFreshness::Live as u8
    } else {
        DataFreshness::BootSnapshot as u8
    };
    let fast_va = facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_FAST_STATUS_OFF as u64);
    // SAFETY: Domain A Page 0 (`128..256`) holds initialized 128 B `KernelFastStatus` under HHDM.
    let fast = unsafe { &*(fast_va as *const KernelFastStatus) };
    fast.publish(&KernelFastStatusSnapshot {
        policy_epoch: facts.policy_epoch,
        mem_committed_pages: total_committed,
        mem_total_pages: facts.mem_total_pages,
        mem_free_pages: facts.mem_total_pages.saturating_sub(total_committed),
        ipc_switches: dyn_vals.ipc_switch_count,
        ticks_executed: dyn_vals.tick_seq,
        async_completed: dyn_vals.async_completed_count,
        attached_domains_mask: dyn_vals.attached_domains_mask,
        snapshot_seq: dyn_vals.snapshot_seq,
        req_seq: dyn_vals.req_seq,
        last_op_id: dyn_vals.op_id,
        active_procs: facts.active_procs,
        active_timers: facts.active_timers,
        devices_discovered: facts.devices_discovered,
        devices_online: facts.devices_online,
        fw_nodes_verified: facts.fw_nodes_verified,
        runnable_rt: facts.runnable_rt,
        runnable_fair: facts.active_procs,
        async_pending: 0,
        fb_width: fb_w,
        fb_height: fb_h,
        theme_preset_id: hdr.theme_preset_id,
        online_cpus: facts.online_cpus,
        disks_online: facts.disks_online as u8,
        storage_epoch: 0,
        freshness,
        provider_ready_flags: u8::from(facts.multi_cpl3_active),
        locale_ready: false,
    });
    let pt_va = facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_PROC_TABLE_OFF as u64);
    // SAFETY: Domain A Page 0 (`512..1088`) holds `KernelProcessTableSnapshot` under HHDM RW.
    let pt = unsafe { &*(pt_va as *const KernelProcessTableSnapshot) };
    crate::proc::context_switch::publish_process_table_snapshot(dyn_vals.tick_seq, pt);
}
