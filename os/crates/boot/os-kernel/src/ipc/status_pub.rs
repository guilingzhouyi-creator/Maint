//! Ring 0 Domain A lock-free telemetry snapshot publisher (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::compositor_abi::{ConsoleShmPortalHeader, SurfaceLeaseSyncSlot};
use os_abi::console_shm::SHM_UPCALL_RING_DROPPED_OFF;
use os_abi::constants::{
    KERN_CONSOLE_SHM_FAST_STATUS_OFF, KERN_CONSOLE_SHM_PROC_TABLE_OFF,
    KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF, KERN_CONSOLE_SHM_SURFACE_LEASES_OFF,
    KERN_CONSOLE_SHM_UPCALL_RING_OFF,
};
use os_abi::fast_status::KernelFastStatus;
use os_abi::operation_abi::DataFreshness;
use os_abi::proc_snapshot::KernelProcessTableSnapshot;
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
        .map_or((0u16, 0u16), |d| (d.width as u16, d.height as u16));
    let freshness = if facts.multi_cpl3_active {
        DataFreshness::Live as u8
    } else {
        DataFreshness::BootSnapshot as u8
    };
    let blocked_mask = crate::proc::waitset::waiting_bitmap();
    let base = facts.portal_hhdm_va;
    let rt_va = base.wrapping_add(KERN_CONSOLE_SHM_RUNTIME_TELEM_OFF as u64);
    let pt_va = base.wrapping_add(KERN_CONSOLE_SHM_PROC_TABLE_OFF as u64);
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
    let [active_procs, runnable_rt, runnable_fair, waiters_pending] = [
        (counts & 0xFF) as u16,
        ((counts >> 8) & 0xFF) as u16,
        ((counts >> 16) & 0xFF) as u16,
        ((counts >> 24) & 0xFF) as u16,
    ];
    let slots_quar = ((counts >> 32) & 0xFF) as u8;
    let (vtd_enforced, blk_grant_epoch, vtd_restarts) = crate::drivers::vtd_blk::telemetry();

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
        | ((u32::from(facts.multi_cpl3_active) & 0x0F) << 4)
        | (u32::from(facts.online_cpus) << 8)
        | (u32::from(facts.disks_online as u8) << 16)
        | (u32::from(blk_grant_epoch.min(255) as u8) << 24);
    let pt_w = u32::from(active_procs)
        | (u32::from(facts.active_timers.wrapping_add(waiters_pending)) << 16);
    let dv_w = u32::from(facts.devices_discovered) | (u32::from(facts.devices_online) << 16);
    let odd = fast.begin_raw_publish(flags, pt_w, dv_w);
    fast.store_word(0, facts.policy_epoch);
    fast.store_word(1, total_committed);
    fast.store_word(2, facts.mem_total_pages);
    fast.store_word(3, facts.mem_total_pages.saturating_sub(total_committed));
    fast.store_word(4, dyn_vals.ipc_switch_count);
    fast.store_word(5, dyn_vals.tick_seq);
    fast.store_word(
        6,
        u64::from(facts.fw_nodes_verified)
            | (u64::from(runnable_rt) << 16)
            | (u64::from(runnable_fair) << 32)
            | (u64::from(waiters_pending) << 48),
    );
    fast.store_word(
        7,
        u64::from(fb_w) | (u64::from(fb_h) << 16) | (u64::from(hdr.theme_preset_id) << 32),
    );
    fast.store_word(
        8,
        u64::from(dyn_vals.attached_domains_mask) | (u64::from(dyn_vals.snapshot_seq) << 32),
    );
    fast.store_word(
        9,
        u64::from(dyn_vals.req_seq) | (u64::from(dyn_vals.op_id) << 32),
    );
    fast.store_word(10, dyn_vals.async_completed_count);
    fast.store_word(11, u64::from(sess_lo) | (u64::from(sess_pids) << 32));
    fast.store_word(12, u64::from(sc_lo) | (u64::from(sc_hi) << 32));
    fast.finish_raw_publish(odd);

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
    let (drv_reg, drv_bound, drv_quar, slot_restarts) = crate::drivers::driver_slots::telemetry();
    let d = dyn_vals;
    let f = facts;
    let w17 = u64::from(waiters_pending as u8)
        | (u64::from(slots_quar) << 8)
        | (u64::from(drv_reg) << 16)
        | (u64::from(drv_bound) << 24)
        | (u64::from(drv_quar) << 32)
        | (u64::from(f.acpi_flags) << 40)
        | (u64::from(vtd_enforced) << 48)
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
        u64::from(d.upcalls_published) | (u64::from(upcall_dropped_count(base)) << 32),
    );
    rt.store_word(
        19,
        u64::from(f.hw_topology_epoch)
            | (u64::from(f.fw_nodes_verified) << 32)
            | (u64::from(f.pcie_devices_found) << 48),
    );
    rt.store_word(
        20,
        u64::from(slot_restarts.max(vtd_restarts)) | (u64::from(blk_grant_epoch) << 32),
    );
    rt.store_word(
        21,
        u64::from(d.input_events_total)
            | (u64::from(d.hotkey_hits) << 32)
            | (u64::from(d.input_transport_flags) << 48),
    );
    rt.finish_publish(rt_odd, slot_meta);
}
