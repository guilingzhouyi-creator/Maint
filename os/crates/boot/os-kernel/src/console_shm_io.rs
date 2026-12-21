//! Bare-metal HHDM SHM data-plane helpers for batched dirty-rect PAT-WC blits and lock-free
//! SPSC Ring 0 -> Ring 1 upcall publication (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::compositor_abi::ConsoleShmPortalHeaderV2;
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_NEEDS_TELEMETRY, ConsoleDirtyBatchV2, ConsoleIpcRequestV2,
    ConsoleLiveTelemetryV2, SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_DROPPED_OFF,
    SHM_UPCALL_RING_PROD_HEAD_OFF, SHM_UPCALL_RING_SLOTS_OFF,
};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_PROCMGR, DOMAIN_STORAGE, KERN_CONSOLE_SHM_DIRTY_BATCH_OFF,
    KERN_CONSOLE_SHM_FAST_STATUS_OFF, KERN_CONSOLE_SHM_IDL_REQ_OFF,
    KERN_CONSOLE_SHM_LIVE_TELEM_OFF, KERN_CONSOLE_SHM_MAX_DIRTY_RECTS,
    KERN_CONSOLE_SHM_UPCALL_RING_OFF, KERN_CONSOLE_SHM_UPCALL_SLOTS,
};
use os_abi::display_abi::BootFramebufferDescV2;
use os_abi::fast_status::{KernelFastStatusSnapshot, KernelFastStatusV2};
use os_abi::operation_abi::DataFreshness;
use os_abi::upcall_abi::KernelUpcallEventV2;
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc_nofence, flush_wc_write_buffers};

use crate::console_bridge::BridgeInitFacts;

/// Inspect Ring 2's SHM `ConsoleIpcRequestV2::request_flags` to determine whether the callee
/// consumes a freshly sealed 128 B `ConsoleLiveTelemetryV2` snapshot (zero Ring 1 op hardcoding).
#[inline]
pub fn request_needs_live_telemetry(portal_hhdm_va: u64) -> bool {
    let req_ptr = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_IDL_REQ_OFF as u64)
        as *const ConsoleIpcRequestV2;
    // SAFETY: `KERN_CONSOLE_SHM_IDL_REQ_OFF + sizeof(ConsoleIpcRequestV2)` lies inside the
    // validated HHDM SHM portal mapped RW+NX (`PTE_USER = 0`).
    let flags = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*req_ptr).request_flags)) };
    (flags & CONSOLE_IPC_FLAG_NEEDS_TELEMETRY) != 0
}

#[inline]
const fn compute_attached_domains_mask(f: &BridgeInitFacts) -> u32 {
    let mut mask = (1u32 << DOMAIN_CONSOLE) | (1u32 << DOMAIN_GOV) | (1u32 << DOMAIN_IDL_REGISTRY);
    if f.active_procs > 0 {
        mask |= 1u32 << DOMAIN_PROCMGR;
    }
    if f.devices_discovered > 0 || f.devices_online > 0 {
        mask |= 1u32 << DOMAIN_DEVMGR;
    }
    if f.fw_nodes_verified > 0 {
        mask |= 1u32 << DOMAIN_FIRMWARE;
    }
    if f.disks_online > 0 || f.pool_total_blocks > 0 {
        mask |= 1u32 << DOMAIN_STORAGE;
    }
    if f.fb_desc.is_some() {
        mask |= 1u32 << DOMAIN_COMPOSITOR;
    }
    mask
}

/// Blit up to `KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` rects staged at `KERN_CONSOLE_SHM_DIRTY_BATCH_OFF`
/// in ONE Ring 0 entry (zero VRAM reads, zero 400 B batch stack copy, PAT-WC writes).
pub fn blit_dirty_batch_from_shm(
    portal_hhdm_va: u64,
    hdr: &ConsoleShmPortalHeaderV2,
    fb: &BootFramebufferDescV2,
    requested_count: u64,
) -> u64 {
    let batch_ptr = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_DIRTY_BATCH_OFF as u64)
        as *mut ConsoleDirtyBatchV2;
    // SAFETY: `KERN_CONSOLE_SHM_DIRTY_BATCH_OFF + sizeof(ConsoleDirtyBatchV2)` lies inside the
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
    let mut i = 0usize;
    while i < n {
        // SAFETY: `i < n <= KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` is in-bounds of `batch_ptr.rects`.
        let rect = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).rects[i])) };
        // SAFETY: `target` and `src_pixels` are validated disjoint WB-RAM -> PAT-WC VRAM mappings.
        match unsafe {
            blit_dirty_rect_wc_nofence(target, src_pixels, hdr.fb_stride_pixels as usize, rect)
        } {
            Ok(px) => total_px = total_px.saturating_add(px as u64),
            Err(_) => {
                flush_wc_write_buffers();
                return u64::MAX;
            }
        }
        i += 1;
    }
    // SAFETY: Domain C2 Page 3 holds validated `ConsoleDirtyBatchV2` under HHDM; clear count post-blit.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*batch_ptr).count), 0);
    }
    if total_px > 0 {
        flush_wc_write_buffers();
    }
    total_px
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
pub fn push_shm_upcall_event(portal_hhdm_va: u64, seq: u64, mut ev: KernelUpcallEventV2) -> bool {
    let base = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_UPCALL_RING_OFF as u64) as usize;
    let cap = KERN_CONSOLE_SHM_UPCALL_SLOTS as u32;
    let mask = cap - 1;
    // SAFETY: `KERN_CONSOLE_SHM_UPCALL_RING_OFF + SHM_UPCALL_RING_BYTES <= 8192` (Domain B Page 1)
    // verified at compile time inside `os_abi::console_shm`; `KernelUpcallEventV2` is 8 B aligned.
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
        ev.seq = seq;
        let sealed = ev.seal();
        let slot_idx = (head & mask) as usize;
        let dst = ((base + SHM_UPCALL_RING_SLOTS_OFF) as *mut KernelUpcallEventV2).add(slot_idx);
        core::ptr::write(dst, sealed);
        prod.store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

#[inline(always)]
fn live_committed_pages(f: &BridgeInitFacts) -> u64 {
    f.mem_committed_pages
        .saturating_add(crate::mem_domain::live_used_pages())
}

/// Seal and publish a 128-byte `ConsoleLiveTelemetryV2` snapshot into HHDM SHM `idl_rep_offset`.
// ALLOW_REASON: Flat primitive snapshot arguments avoid extra wrapper types on the kernel syscall path.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn write_live_telemetry(
    f: &BridgeInitFacts,
    hdr: &ConsoleShmPortalHeaderV2,
    tick_seq: u64,
    ipc_switch_count: u64,
    async_completed_count: u64,
    snapshot_seq: u32,
    domain_id: u16,
    op_id: u32,
    req_seq: u32,
) {
    let (fb_w, fb_h) = f.fb_desc.map_or((0, 0), |d| (d.width, d.height));
    let freshness = if f.dual_cpl3_active {
        DataFreshness::Live as u8
    } else {
        DataFreshness::BootSnapshot as u8
    };
    let total_committed = live_committed_pages(f);
    let telem = ConsoleLiveTelemetryV2 {
        magic: 0,
        abi_version: 0,
        active_procs: f.active_procs,
        ticks_executed: tick_seq,
        runnable_rt: f.runnable_rt,
        runnable_fair: f.active_procs,
        active_timers: f.active_timers,
        async_pending: 0,
        direct_ipc_switches: ipc_switch_count,
        async_completed: async_completed_count,
        devices_discovered: f.devices_discovered,
        devices_online: f.devices_online,
        fw_nodes_verified: f.fw_nodes_verified,
        disks_online: f.disks_online,
        mem_committed_pages: total_committed,
        mem_total_pages: f.mem_total_pages,
        fb_width: fb_w,
        fb_height: fb_h,
        policy_epoch: f.policy_epoch,
        pool_used_blocks: f.pool_used_blocks,
        pool_total_blocks: f.pool_total_blocks,
        last_op_id: op_id,
        last_status: 0,
        theme_preset_id: hdr.theme_preset_id,
        req_seq,
        response_domain_id: domain_id,
        freshness,
        provider_ready_flags: u8::from(f.dual_cpl3_active),
        snapshot_seq,
        attached_domains_mask: compute_attached_domains_mask(f),
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let rep_va = f
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_LIVE_TELEM_OFF as u64);
    // SAFETY: Domain A Page 0 (`256..384`) holds `ConsoleLiveTelemetryV2` under HHDM RW (`PTE_USER = 0`).
    unsafe {
        core::ptr::write(rep_va as *mut ConsoleLiveTelemetryV2, telem);
    }
    publish_fast_status(f, tick_seq, ipc_switch_count);
    core::sync::atomic::fence(Ordering::Release);
}

/// Publish lightweight Domain A seqlock status update without recomputing full 128 B CRC32C.
#[inline(never)]
pub fn publish_fast_status(f: &BridgeInitFacts, tick_seq: u64, ipc_switch_count: u64) {
    let total_committed = live_committed_pages(f);
    let fast_va = f
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_FAST_STATUS_OFF as u64);
    // SAFETY: Domain A Page 0 (`128..192`) holds initialized `KernelFastStatusV2` under HHDM.
    let fast = unsafe { &*(fast_va as *const KernelFastStatusV2) };
    fast.publish(&KernelFastStatusSnapshot {
        policy_epoch: f.policy_epoch,
        mem_committed_pages: total_committed,
        mem_total_pages: f.mem_total_pages,
        mem_free_pages: f.mem_total_pages.saturating_sub(total_committed),
        ipc_switches: ipc_switch_count,
        ticks_executed: tick_seq,
        active_procs: f.active_procs,
        active_timers: f.active_timers,
        devices_discovered: f.devices_discovered,
        devices_online: f.devices_online,
        online_cpus: f.online_cpus,
        disks_online: f.disks_online as u8,
        locale_ready: false,
    });
}
