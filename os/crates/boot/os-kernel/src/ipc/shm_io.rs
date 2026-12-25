//! Bare-metal HHDM SHM data-plane helpers for batched dirty-rect PAT-WC blits and lock-free
//! SPSC Ring 0 -> Ring 1 upcall publication (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::compositor_abi::{
    ConsoleShmPortalHeader, SurfaceLease, SurfaceLeaseSyncSlot, clip_rect_against_lease,
};
use os_abi::console_shm::{
    ConsoleDirtyBatch, SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_DROPPED_OFF,
    SHM_UPCALL_RING_PROD_HEAD_OFF, SHM_UPCALL_RING_SLOTS_OFF,
};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_INPUT, DOMAIN_MEMORY, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED,
    DOMAIN_STORAGE, KERN_CONSOLE_SHM_DIRTY_BATCH_OFF, KERN_CONSOLE_SHM_FAST_STATUS_OFF,
    KERN_CONSOLE_SHM_MAX_DIRTY_RECTS, KERN_CONSOLE_SHM_PROC_TABLE_OFF,
    KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF, KERN_CONSOLE_SHM_SURFACE_LEASES_OFF,
    KERN_CONSOLE_SHM_UPCALL_RING_OFF, KERN_CONSOLE_SHM_UPCALL_SLOTS,
};
use os_abi::display_abi::BootFramebufferDesc;
use os_abi::fast_status::KernelFastStatus;
use os_abi::operation_abi::DataFreshness;
use os_abi::proc_snapshot::KernelProcessTableSnapshot;
use os_abi::runtime_telemetry::KernelRuntimeTelemetry;
use os_abi::upcall_abi::KernelUpcallEvent;
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc_nofence, flush_wc_write_buffers};

/// Live kernel facts passed into `init_bridge` (zero hardcoded numbers).
#[derive(Clone, Copy)]
pub struct BridgeInitFacts {
    pub fb_desc: Option<BootFramebufferDesc>,
    pub portal_hhdm_va: u64,
    pub multi_cpl3_active: bool,
    pub ticks_executed: u64,
    pub active_procs: u16,
    pub active_timers: u16,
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
    pub policy_epoch: u64,
}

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
    let mut m = (1u32 << DOMAIN_CONSOLE)
        | (1u32 << DOMAIN_GOV)
        | (1u32 << DOMAIN_IDL_REGISTRY)
        | (1u32 << DOMAIN_INPUT)
        | (1u32 << DOMAIN_MEMORY)
        | (1u32 << DOMAIN_SCHED)
        | (1u32 << DOMAIN_RESCUE);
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
/// in ONE Ring 0 entry (zero VRAM reads, PAT-WC writes, hardware `SurfaceLease` occluder clipping).
pub fn blit_dirty_batch_from_shm(
    portal_hhdm_va: u64,
    trusted_overlay_va: u64,
    hdr: &ConsoleShmPortalHeader,
    fb: &BootFramebufferDesc,
    lease: Option<&SurfaceLease>,
    requested_count: u64,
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
    let n = (requested_count as usize)
        .min(usize::from(staged_count))
        .min(KERN_CONSOLE_SHM_MAX_DIRTY_RECTS);
    if n == 0 {
        return 0;
    }
    // SAFETY: HHDM WB-RAM surface validated by `hdr.validate()` or Ring 1 overlay; PAT-WC `fb` validated at boot.
    let src_pixels = unsafe { core::slice::from_raw_parts(src_va as *const u32, src_len_u32) };
    let (win_local, ox, oy) = match lease {
        Some(l) if l.is_window_local() => (true, l.clip_rect.x, l.clip_rect.y),
        _ => (false, 0u16, 0u16),
    };
    let target = WcBlitTarget {
        dst_fb_va: fb.virt_base,
        dst_len_bytes: fb.size_bytes as usize,
        dst_stride_px: fb.stride_pixels as usize,
        width_px: fb.width as usize,
        height_px: fb.height as usize,
        band_y_origin: usize::from(band_y_origin),
        src_origin_x: usize::from(ox),
        src_origin_y: usize::from(oy),
    };
    let mut total_px = 0u64;
    let mut err = false;
    let mut strips = [os_abi::display_abi::DirtyRect::default(); 8];
    let mut i = 0usize;
    while i < n {
        // SAFETY: `i < n <= KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` is in-bounds of `batch_ptr.rects`.
        let mut rect =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).rects[i])) };
        if win_local {
            rect.x = rect.x.saturating_add(ox);
            rect.y = rect.y.saturating_add(oy);
        }
        let strip_n = if let Some(l) = lease {
            clip_rect_against_lease(l, fb.width as u16, fb.height as u16, rect, &mut strips)
                .min(strips.len())
        } else {
            strips[0] = rect;
            1
        };
        for &srect in &strips[..strip_n] {
            // SAFETY: `target` and `src_pixels` are validated disjoint WB-RAM -> PAT-WC VRAM mappings.
            match unsafe {
                blit_dirty_rect_wc_nofence(target, src_pixels, hdr.fb_stride_pixels as usize, srect)
            } {
                Ok(px) => total_px = total_px.saturating_add(px as u64),
                Err(_) => {
                    err = true;
                    break;
                }
            }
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
    // SAFETY: `KERN_CONSOLE_SHM_UPCALL_RING_OFF + SHM_UPCALL_RING_BYTES <= 8192` (Domain B Page 1)
    // verified at compile time inside `os_abi::console_shm`; `KernelUpcallEvent` is 8 B aligned.
    unsafe {
        let hdr = base as *const AtomicU32;
        let head = (*hdr).load(Ordering::Relaxed);
        if head.wrapping_sub((*hdr.add(1)).load(Ordering::Acquire)) >= cap {
            (*hdr.add(2)).fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let mut sealed = KernelUpcallEvent {
            magic: os_abi::constants::ABI_UPCALL_EVENT_MAGIC,
            abi_version: os_abi::constants::ABI_VERSION,
            seq,
            kind,
            severity: 3,
            target_domain_id: u32::from(DOMAIN_GOV),
            source_domain_id,
            subject_id,
            detail_code,
            tick,
            ..KernelUpcallEvent::empty()
        };
        sealed.crc32c = crc32c_raw_prefix(
            core::ptr::from_ref(&sealed).cast::<u8>(),
            core::mem::offset_of!(KernelUpcallEvent, crc32c),
        );
        core::ptr::write(
            ((base + SHM_UPCALL_RING_SLOTS_OFF) as *mut KernelUpcallEvent)
                .add((head & (cap - 1)) as usize),
            sealed,
        );
        (*hdr).store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

#[inline(always)]
fn live_committed_pages(f: &BridgeInitFacts) -> u64 {
    f.mem_committed_pages
        .saturating_add(crate::mm::mem_domain::live_used_pages())
}

/// Dynamic counters passed by reference into [`publish_fast_status`] (single authoritative
/// Domain A 128 B Seqlock + 256 B runtime telemetry publication, zero CRC32C overhead).
pub struct FastStatusDyn {
    pub tick_seq: u64,
    pub ipc_switch_count: u64,
    pub async_completed_count: u64,
    pub snapshot_seq: u32,
    pub op_id: u32,
    pub req_seq: u32,
    pub attached_domains_mask: u32,
    pub security_violations: u32,
    pub upcalls_published: u32,
    pub input_events_total: u32,
    pub hotkey_hits: u16,
    pub input_transport_flags: u16,
    pub mem_event_kind: u8,
    pub surface_pages: u16,
}

#[inline]
fn upcall_dropped_count(portal_hhdm_va: u64) -> u32 {
    let base = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_UPCALL_RING_OFF as u64) as usize;
    // SAFETY: Domain B Page 1 holds initialized SPSC `UpcallRing` atomics under HHDM.
    unsafe { (*((base + SHM_UPCALL_RING_DROPPED_OFF) as *const AtomicU32)).load(Ordering::Relaxed) }
}

/// Publish Domain A 128 B `KernelFastStatus`, 256 B `KernelRuntimeTelemetry`, and 576 B
/// `KernelProcessTableSnapshot` strictly from live Ring 0 subsystem state (zero mocks).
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
    let blocked_mask = crate::proc::waitset::waiting_bitmap();
    let rt_va = facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF as u64);
    let pt_va = facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_PROC_TABLE_OFF as u64);
    // SAFETY: Domain A Page 0 (`256..1088`) holds `KernelRuntimeTelemetry` + `KernelProcessTableSnapshot`.
    let (rt, pt) = unsafe {
        (
            &*(rt_va as *const KernelRuntimeTelemetry),
            &*(pt_va as *const KernelProcessTableSnapshot),
        )
    };
    let rt_odd = rt.begin_publish();
    let (counts, slot_meta) = crate::proc::context_switch::publish_process_table_snapshot(
        dyn_vals.tick_seq,
        blocked_mask,
        pt,
        rt,
    )
    .unwrap_or((u64::from(facts.active_procs), 0));
    let active_procs = (counts & 0xFF) as u16;
    let runnable_rt = ((counts >> 8) & 0xFF) as u16;
    let runnable_fair = ((counts >> 16) & 0xFF) as u16;
    let waiters_pending = ((counts >> 24) & 0xFF) as u16;
    let slots_quar = ((counts >> 32) & 0xFF) as u8;
    let (vtd_enforced, blk_grant_epoch, vtd_restarts) = crate::drivers::vtd_blk::telemetry();

    let fast_va = facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_FAST_STATUS_OFF as u64);
    let sync_va = facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_SURFACE_LEASES_OFF as u64);
    // SAFETY: Domain A Page 0 (`128..256`) holds `KernelFastStatus`, Domain B Page 1 (`6144..6400`) holds `SurfaceLeaseSyncSlot`.
    let (fast, sync_slot) = unsafe {
        (
            &*(fast_va as *const KernelFastStatus),
            &*(sync_va as *const SurfaceLeaseSyncSlot),
        )
    };
    let (_hk, sess_lo, sess_pids, sc_lo, sc_hi) = sync_slot.read_session_mirror();
    let flags = ((u32::from(freshness) & 0x07) << 1)
        | ((u32::from(facts.multi_cpl3_active) & 0x0F) << 4)
        | (u32::from(facts.online_cpus) << 8)
        | (u32::from(facts.disks_online as u8) << 16)
        | (u32::from(blk_grant_epoch.min(255) as u8) << 24);
    let pt_w = u32::from(active_procs)
        | (u32::from(facts.active_timers.saturating_add(waiters_pending)) << 16);
    let dv_w = u32::from(facts.devices_discovered) | (u32::from(facts.devices_online) << 16);
    let q = [
        facts.policy_epoch,
        total_committed,
        facts.mem_total_pages,
        facts.mem_total_pages.saturating_sub(total_committed),
        dyn_vals.ipc_switch_count,
        dyn_vals.tick_seq,
        u64::from(facts.fw_nodes_verified)
            | (u64::from(runnable_rt) << 16)
            | (u64::from(runnable_fair) << 32)
            | (u64::from(waiters_pending) << 48),
        u64::from(fb_w) | (u64::from(fb_h) << 16) | (u64::from(hdr.theme_preset_id) << 32),
        u64::from(dyn_vals.attached_domains_mask) | (u64::from(dyn_vals.snapshot_seq) << 32),
        u64::from(dyn_vals.req_seq) | (u64::from(dyn_vals.op_id) << 32),
        dyn_vals.async_completed_count,
        u64::from(sess_lo) | (u64::from(sess_pids) << 32),
        u64::from(sc_lo) | (u64::from(sc_hi) << 32),
    ];
    fast.publish_raw_words(flags, pt_w, dv_w, &q);

    crate::boot::smp::store_smp_telemetry(rt);
    rt.store_word(6, blocked_mask);
    let (demand_mapped, demand_resolved, demand_rejected) = crate::mm::demand_paging::telemetry();
    crate::mm::mem_domain::store_pool_telemetry(
        rt,
        facts.iommu_units,
        facts.portal_hhdm_va,
        facts.mem_committed_pages,
        facts.mem_total_pages,
        dyn_vals.surface_pages,
        demand_mapped as u16,
        dyn_vals.tick_seq,
        dyn_vals.mem_event_kind,
    );
    let (drv_reg, drv_bound, drv_quar, slot_restarts) = crate::drivers::driver_slots::telemetry();
    rt.store_word(
        15,
        u64::from(demand_mapped) | (u64::from(demand_resolved) << 32),
    );
    rt.store_word(
        16,
        u64::from(demand_rejected) | (u64::from(dyn_vals.security_violations) << 32),
    );
    rt.store_word(
        17,
        u64::from(waiters_pending as u8)
            | (u64::from(slots_quar) << 8)
            | (u64::from(drv_reg) << 16)
            | (u64::from(drv_bound) << 24)
            | (u64::from(drv_quar) << 32)
            | (u64::from(facts.acpi_flags) << 40)
            | (u64::from(vtd_enforced) << 48)
            | (u64::from(facts.cpu_sec_flags) << 56),
    );
    rt.store_word(
        18,
        u64::from(dyn_vals.upcalls_published)
            | (u64::from(upcall_dropped_count(facts.portal_hhdm_va)) << 32),
    );
    rt.store_word(
        19,
        u64::from(facts.hw_topology_epoch)
            | (u64::from(facts.fw_nodes_verified) << 32)
            | (u64::from(facts.pcie_devices_found) << 48),
    );
    rt.store_word(
        20,
        u64::from(slot_restarts.max(vtd_restarts)) | (u64::from(blk_grant_epoch) << 32),
    );
    rt.store_word(
        21,
        u64::from(dyn_vals.input_events_total)
            | (u64::from(dyn_vals.hotkey_hits) << 32)
            | (u64::from(dyn_vals.input_transport_flags) << 48),
    );
    rt.finish_publish(rt_odd, slot_meta);
}
