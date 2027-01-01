//! Ring 0 Domain A lock-free telemetry snapshot publisher (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::compositor_abi::{ConsoleShmPortalHeader, SurfaceLeaseSyncSlot};
use os_abi::console_shm::SHM_UPCALL_RING_DROPPED_OFF;
use os_abi::constants::{
    KERN_CONSOLE_SHM_FAST_STATUS_OFF, KERN_CONSOLE_SHM_PROC_TABLE_EXT_OFF,
    KERN_CONSOLE_SHM_PROC_TABLE_OFF, KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF,
    KERN_CONSOLE_SHM_SURFACE_LEASES_OFF, KERN_CONSOLE_SHM_UPCALL_RING_OFF,
};
use os_abi::fast_status::KernelFastStatus;
use os_abi::operation_abi::DataFreshness;
use os_abi::proc_snapshot::KernelProcessTableSnapshot;
use os_abi::proc_snapshot_ext::KernelProcessTableExtSlots;
use os_abi::runtime_telemetry::KernelRuntimeTelemetry;

use crate::ipc::shm_io::BridgeInitFacts;

#[inline(always)]
fn live_committed_pages(f: &BridgeInitFacts) -> u64 {
    f.mem_committed_pages
        .wrapping_add(crate::mm::mem_domain::live_used_pages())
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

#[inline(always)]
fn read_portal_u32(portal_hhdm_va: u64, off: usize) -> u32 {
    // SAFETY: Caller passes validated Domain B Page 1 atomic offset under HHDM.
    unsafe { (*((portal_hhdm_va as usize + off) as *const AtomicU32)).load(Ordering::Relaxed) }
}

/// Publish Domain A 128 B `KernelFastStatus`, 256 B `KernelRuntimeTelemetry`, and 576 B
/// `KernelProcessTableSnapshot` strictly from live Ring 0 subsystem state (zero mocks).
pub fn publish_fast_status(
    facts: &BridgeInitFacts,
    hdr: &ConsoleShmPortalHeader,
    dyn_vals: &FastStatusDyn,
    shadow_telem_w24: u64,
) {
    let blocked_mask = crate::proc::waitset::waiting_bitmap();
    let base = facts.portal_hhdm_va;
    let rt_va = base.wrapping_add(KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF as u64);
    let pt_va = base.wrapping_add(KERN_CONSOLE_SHM_PROC_TABLE_OFF as u64);
    let pt_ext_va = base.wrapping_add(KERN_CONSOLE_SHM_PROC_TABLE_EXT_OFF as u64);
    // SAFETY: Domain A (`256..1088`) holds `KernelRuntimeTelemetry` + `KernelProcessTableSnapshot`
    // and Domain B (`5312..5824`) holds `KernelProcessTableExtSlots` (entries `8..16`).
    let (rt, pt, pt_ext) = unsafe {
        (
            &*(rt_va as *const KernelRuntimeTelemetry),
            &*(pt_va as *const KernelProcessTableSnapshot),
            &*(pt_ext_va as *const KernelProcessTableExtSlots),
        )
    };
    let rt_odd = rt.begin_publish();
    let (raw_counts, slot_meta) = crate::proc::context_switch::publish_process_table_snapshot(
        dyn_vals.tick_seq,
        blocked_mask,
        pt,
        Some(pt_ext),
        rt,
    );
    let counts = if raw_counts != 0 {
        raw_counts
    } else {
        u64::from(facts.active_procs)
    };
    let (drv_flags, blk_grant_epoch, vtd_restarts) = crate::drivers::vtd_blk::telemetry();

    crate::boot::smp::store_smp_telemetry(rt);
    rt.store_word(6, blocked_mask);
    let (demand_mapped, demand_resolved, demand_rejected) = crate::mm::demand_paging::telemetry();
    crate::mm::mem_domain::store_pool_telemetry(
        rt,
        facts,
        dyn_vals.tick_seq,
        u64::from(dyn_vals.surface_pages)
            | (u64::from(demand_mapped as u16) << 16)
            | (u64::from(dyn_vals.mem_event_kind) << 32),
    );
    let d = dyn_vals;
    let f = facts;
    let ta = &crate::boot::arch_bringup::KERNEL_TELEM_ATOMICS;
    let w17 = ((counts >> 24) & 0xFFFF)
        | (u64::from(drv_flags & 0x00FF_FFFF) << 16)
        | (u64::from(f.acpi_flags) << 40)
        | (u64::from(drv_flags >> 24) << 48)
        | (u64::from(f.cpu_sec_flags) << 56);
    rt.store_word(
        15,
        u64::from(demand_mapped) | (u64::from(demand_resolved) << 32),
    );
    rt.store_word(
        16,
        u64::from(demand_rejected) | (u64::from(d.security_violations) << 32),
    );
    rt.store_word(17, w17);
    rt.store_word(
        18,
        u64::from(d.upcalls_published)
            | (u64::from(read_portal_u32(
                base,
                KERN_CONSOLE_SHM_UPCALL_RING_OFF + SHM_UPCALL_RING_DROPPED_OFF,
            )) << 32),
    );
    rt.store_word(
        19,
        u64::from(f.hw_topology_epoch)
            | (u64::from(f.fw_nodes_verified) << 32)
            | (u64::from(f.pcie_devices_found) << 48),
    );
    rt.store_word(
        20,
        u64::from(vtd_restarts) | (u64::from(blk_grant_epoch) << 32),
    );
    rt.store_word(
        21,
        u64::from(d.input_events_total)
            | (u64::from(d.hotkey_hits) << 32)
            | (u64::from(d.input_transport_flags) << 48),
    );
    rt.store_word(
        23,
        u64::from(ta[2].load(Ordering::Relaxed)) | (u64::from(ta[3].load(Ordering::Relaxed)) << 32),
    );
    rt.store_word(24, shadow_telem_w24);
    rt.store_word(
        25,
        u64::from(ta[1].load(Ordering::Relaxed))
            | (u64::from(read_portal_u32(
                base,
                os_abi::constants::KERN_CONSOLE_SHM_DIAG_RING_OFF + 8,
            )) << 32),
    );
    rt.store_word(
        26,
        (shadow_telem_w24 & 0xFFFF_FFFF) | (u64::from(ta[0].load(Ordering::Relaxed) | 1) << 32),
    );
    rt.finish_publish(rt_odd, slot_meta);

    let total_committed = live_committed_pages(f);
    let (fb_w, fb_h) = f
        .fb_desc
        .map_or((0u16, 0u16), |desc| (desc.width as u16, desc.height as u16));
    let freshness = if f.multi_cpl3_active {
        DataFreshness::Live as u8
    } else {
        DataFreshness::BootSnapshot as u8
    };
    let [active_procs, runnable_rt, runnable_fair, waiters_pending] = [
        (counts & 0xFF) as u16,
        ((counts >> 8) & 0xFF) as u16,
        ((counts >> 16) & 0xFF) as u16,
        ((counts >> 24) & 0xFF) as u16,
    ];
    let fast_va = base.wrapping_add(KERN_CONSOLE_SHM_FAST_STATUS_OFF as u64);
    let sync_va = base.wrapping_add(KERN_CONSOLE_SHM_SURFACE_LEASES_OFF as u64);
    // SAFETY: Domain A Page 0 (`128..256`) holds `KernelFastStatus`, Domain B Page 1 (`6144..6400`) holds `SurfaceLeaseSyncSlot`.
    let (fast, sync_slot) = unsafe {
        (
            &*(fast_va as *const KernelFastStatus),
            &*(sync_va as *const SurfaceLeaseSyncSlot),
        )
    };
    let sess_lo = sync_slot.session_state_lo.load(Ordering::Acquire);
    let sess_pids = sync_slot.session_pids.load(Ordering::Acquire);
    let sc_lo = sync_slot.viewport_scale_lo.load(Ordering::Acquire);
    let sc_hi = sync_slot.viewport_scale_hi.load(Ordering::Acquire);
    let flags = ((u32::from(freshness) & 0x07) << 1)
        | ((u32::from(f.multi_cpl3_active) & 0x0F) << 4)
        | (u32::from(f.online_cpus) << 8)
        | (u32::from(f.disks_online as u8) << 16)
        | (u32::from(blk_grant_epoch.min(255) as u8) << 24);
    let pt_w = u32::from(active_procs) | (u32::from(1u16.wrapping_add(waiters_pending)) << 16);
    let dv_w = u32::from(f.devices_discovered) | (u32::from(f.devices_online) << 16);
    fast.publish_raw_words(
        flags,
        pt_w,
        dv_w,
        &[
            1,
            total_committed,
            f.mem_total_pages,
            f.mem_total_pages.saturating_sub(total_committed),
            d.ipc_switch_count,
            d.tick_seq,
            u64::from(f.fw_nodes_verified)
                | (u64::from(runnable_rt) << 16)
                | (u64::from(runnable_fair) << 32)
                | (u64::from(waiters_pending) << 48),
            u64::from(fb_w) | (u64::from(fb_h) << 16) | (u64::from(hdr.theme_preset_id) << 32),
            u64::from(d.attached_domains_mask) | (u64::from(d.snapshot_seq) << 32),
            u64::from(d.req_seq) | (u64::from(d.op_id) << 32),
            d.async_completed_count,
            u64::from(sess_lo) | (u64::from(sess_pids) << 32),
            u64::from(sc_lo) | (u64::from(sc_hi) << 32),
        ],
    );
}
