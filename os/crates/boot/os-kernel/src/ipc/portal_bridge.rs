//! Bare-metal Ring 0 <-> Dual-CPL3 Console Shared-Memory Syscall Bridge (`#![cfg(target_os = "none")]`).
//! HHDM-only SMAP-safe SHM access, pinned channels, leases, PAT-WC blits, input pumping, live telemetry.

#![cfg(target_os = "none")]

use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};

use os_abi::batch_ipc::KERN_MAX_BATCH_OPS;
use os_abi::compositor_abi::{
    ConsoleShmPortalHeader, SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLease, SurfaceLeaseSyncSlot,
};
use os_abi::constants::{
    KERN_CONSOLE_SHM_CLOCK_STATE_OFF, KERN_CONSOLE_SHM_CURSOR_SYNC_OFF, KERN_CONSOLE_SHM_PEER_OFF,
    KERN_CONSOLE_SHM_SURFACE_LEASES_OFF,
};
use os_abi::cursor_config::CursorRuntimeSyncSlot;
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};
use os_abi::upcall_abi::KernelUpcallKind;
use os_tcb::ipc::PinnedChannelTable;

use crate::drivers::input_decode::InputDecoderState;
pub use crate::ipc::input_pump::{handle_input_focus_bump, pump_input_events};
pub use crate::ipc::rescue_io::{
    pack_r0_diag, read_and_validate_portal_header_into, record_kernel_diag,
    record_security_violation,
};
pub use crate::ipc::shm_io::BridgeInitFacts;
use crate::ipc::shm_io::{
    FastStatusDyn, blit_dirty_batch_from_shm, compute_attached_domains_mask, has_pending_upcalls,
    publish_fast_status, push_shm_upcall_event,
};

const MAX_BRIDGE_CLIENTS: usize = 16;

#[repr(C, align(64))]
pub(crate) struct ConsoleBridgeState {
    pub(crate) upcall_seq: u64,
    pub(crate) focus_generation: u64,
    pub(crate) trusted_overlay_hhdm_va: u64,
    pub(crate) next_proc_gen: u32,
    pub(crate) last_lease_epoch: u32,
    pub(crate) display_epoch: u32,
    pub(crate) pending_click_xy: u32,
    pub(crate) surface_lease_count: u8,
    pub(crate) ptr_left_down: bool,
    client_pids: [u16; MAX_BRIDGE_CLIENTS],
    client_priv_hhdm_addrs: [u64; MAX_BRIDGE_CLIENTS],
    batch_lane_gen: [u32; 8],
    batch_lane_done: [u32; 8],
    pub(crate) decoder: InputDecoderState,
    pub(crate) shadow: crate::ipc::shadow_scanout::ShadowScanoutState,
    pub(crate) stats: FastStatusDyn,
    pub(crate) facts: BridgeInitFacts,
    pub(crate) portal_hdr: ConsoleShmPortalHeader,
    channels: PinnedChannelTable<MAX_BRIDGE_CLIENTS>,
    surface_leases: [SurfaceLease; SURFACE_LEASE_SYNC_MAX_SLOTS],
}

static BRIDGE_READY: AtomicBool = AtomicBool::new(false);
static DESKTOP_PTR_PENDING: AtomicBool = AtomicBool::new(false);
static mut BRIDGE: MaybeUninit<ConsoleBridgeState> = MaybeUninit::zeroed();

#[inline(never)]
pub(crate) fn bridge_mut() -> Option<&'static mut ConsoleBridgeState> {
    if !BRIDGE_READY.load(Ordering::Acquire) {
        return None;
    }
    let p = (&raw mut BRIDGE).cast::<ConsoleBridgeState>();
    // SAFETY: Single-core BSP syscall/trap handler has exclusive access once `BRIDGE_READY` is `true`.
    Some(unsafe { &mut *p })
}
#[inline]
fn bridge_ref() -> Option<&'static ConsoleBridgeState> {
    bridge_mut().map(|r| &*r)
}

/// Direct mutable pointer to `BRIDGE.facts` for zero-copy BSP boot initialization.
#[cold]
pub fn init_facts_ptr() -> *mut BridgeInitFacts {
    let p = (&raw mut BRIDGE).cast::<ConsoleBridgeState>();
    // SAFETY: `addr_of_mut!` projects field pointer inside `.bss` `BRIDGE` without dereferencing.
    unsafe { core::ptr::addr_of_mut!((*p).facts) }
}

/// Initialize the single-BSP bare-metal console bridge before entering CPL3 (reads pre-filled `BRIDGE.facts`).
///
/// # Safety
/// Must be called once on BSP after populating [`init_facts_mut`] and before CPL3 launch.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller invokes once on BSP prior to CPL3 entry with valid HHDM-mapped `portal_hhdm_va`.
#[cold]
pub unsafe fn init_bridge() -> bool {
    let p = (&raw mut BRIDGE).cast::<ConsoleBridgeState>();
    // SAFETY: Single-BSP init prior to CPL3 entry; `.bss` is zeroed, `s.facts` already populated.
    unsafe {
        let s = &mut *p;
        if !read_and_validate_portal_header_into(s.facts.portal_hhdm_va, &mut s.portal_hdr) {
            return false;
        }
        s.stats.tick_seq = u64::from(os_abi::constants::KERN_SELFCHECK_LOOP_TICKS);
        s.stats.attached_domains_mask = compute_attached_domains_mask(&s.facts);
        (
            s.upcall_seq,
            s.focus_generation,
            s.next_proc_gen,
            s.display_epoch,
        ) = (1, 1, 1, 1);
        s.stats.input_transport_flags = os_abi::constants::INPUT_TRANSPORT_FLAG_PS2_TIER0
            | os_abi::constants::INPUT_TRANSPORT_FLAG_COM1_SERIAL;
        s.decoder.init_ps2_mouse();
        if let Some(fb) = s.facts.fb_desc {
            let _ = crate::ipc::shadow_scanout::init_shadow_scanout_in(&mut s.shadow, fb);
        }
        BRIDGE_READY.store(true, Ordering::Release);
        publish_bridge_status(
            s,
            0,
            0,
            os_abi::mem_monitor::KernelMemEventKind::Periodic as u8,
        );
    }
    true
}

#[inline(never)]
fn publish_bridge_status(
    st: &mut ConsoleBridgeState,
    op_id: u32,
    req_seq: u32,
    mem_event_kind: u8,
) {
    let n = (st.surface_lease_count as u16).max(1);
    st.stats.op_id = op_id;
    st.stats.req_seq = req_seq;
    st.stats.mem_event_kind = mem_event_kind;
    st.stats.surface_pages = ((st.portal_hdr.surface_bytes >> 12) as u16).wrapping_mul(n);
    publish_fast_status(
        &st.facts,
        &st.portal_hdr,
        &st.stats,
        st.shadow.telemetry_word(),
    );
}

#[inline(never)]
pub(crate) fn resolve_client_va(st: &ConsoleBridgeState, fallback: u64, pid: u16) -> u64 {
    if pid != 0 {
        let mut i = 0usize;
        while i < MAX_BRIDGE_CLIENTS {
            if st.client_pids[i] == pid && st.client_priv_hhdm_addrs[i] != 0 {
                return st.client_priv_hhdm_addrs[i]
                    .wrapping_sub(os_abi::constants::CLIENT_PORTAL_PRIV_BASE_OFFSET);
            }
            i += 1;
        }
    }
    fallback
}

#[cold]
pub fn register_trusted_overlay(overlay_hhdm_va: u64) {
    if let Some(st) = bridge_mut() {
        st.trusted_overlay_hhdm_va = overlay_hhdm_va;
    }
}

#[inline(never)]
pub fn handle_surface_commit(
    caller_pid: u16,
    caller_gen: u32,
    caller_realm: ProcessRealm,
    rect_count: u64,
) -> u64 {
    let Some(st) = bridge_mut() else {
        return u64::MAX;
    };
    let Some(fb) = st.facts.fb_desc else {
        return 0;
    };
    let portal_hhdm_va = st.facts.portal_hhdm_va;
    let is_gov = caller_realm == ProcessRealm::GovernanceControl;
    const _: () = assert!(os_abi::constants::SURFACE_COMMIT_FLAG_TRUSTED_OVERLAY == (1u64 << 63));
    let wants_ov = (rect_count as i64) < 0;
    if !is_gov && wants_ov {
        record_security_violation(
            u32::from(os_abi::constants::DOMAIN_COMPOSITOR),
            caller_pid,
            os_abi::syscall_abi::KERN_SYS_SURFACE_COMMIT_OP as u32,
        );
        return u64::MAX;
    }
    let slot = lease_sync_slot(portal_hhdm_va);
    let modal_active = slot.is_trusted_modal_active();
    if modal_active && !is_gov {
        record_kernel_diag(
            portal_hhdm_va,
            os_abi::kernel_diag::DIAG_SITE_SURFACE_MODAL_DROP,
            pack_r0_diag(os_abi::constants::DOMAIN_COMPOSITOR, 29, caller_pid, 0, 3),
            rect_count,
        );
        return 0;
    }
    let ov = if is_gov && wants_ov {
        st.trusted_overlay_hhdm_va
    } else {
        0
    };
    let cnt_and_flags = rect_count & !os_abi::constants::SURFACE_COMMIT_FLAG_TRUSTED_OVERLAY;
    let raw_cnt = cnt_and_flags & os_abi::constants::SURFACE_COMMIT_COUNT_MASK;
    if caller_realm == ProcessRealm::SystemDaemon && raw_cnt == 0 {
        st.display_epoch = st.display_epoch.wrapping_add(1).max(1);
        return u64::from(st.display_epoch);
    }
    let lease_n = if !is_gov {
        let ep = slot.lease_epoch.load(Ordering::Acquire);
        if (ep & 1) == 0 && ep != st.last_lease_epoch {
            let (snap_ep, n, _) = slot.read_snapshot(&mut st.surface_leases);
            if snap_ep != 0 {
                (st.surface_lease_count, st.last_lease_epoch) = (n as u8, snap_ep);
            }
        }
        usize::from(st.surface_lease_count).min(SURFACE_LEASE_SYNC_MAX_SLOTS)
    } else {
        0
    };
    let cva = resolve_client_va(st, portal_hhdm_va, caller_pid);
    blit_dirty_batch_from_shm(
        cva,
        ov,
        &st.portal_hdr,
        fb,
        &st.surface_leases,
        lease_n,
        caller_pid,
        caller_gen,
        cnt_and_flags,
        modal_active || ov != 0,
    )
}

#[cold]
pub fn handle_preauth_batch_submit(
    caller_realm: ProcessRealm,
    lane_slot: u32,
    lane_gen: u32,
    sqe_count: u32,
) -> u64 {
    if caller_realm.is_ring2_user()
        || lane_gen == 0
        || sqe_count == 0
        || (sqe_count as usize) > KERN_MAX_BATCH_OPS
        || lane_slot >= 8
    {
        return u64::MAX;
    }
    bridge_mut().map_or(u64::MAX, |st| {
        let idx = lane_slot as usize;
        if lane_gen < st.batch_lane_gen[idx] {
            return u64::MAX;
        }
        if lane_gen > st.batch_lane_gen[idx] {
            st.batch_lane_gen[idx] = lane_gen;
            st.batch_lane_done[idx] = 0;
        }
        st.batch_lane_done[idx] = st.batch_lane_done[idx].wrapping_add(sqe_count);
        st.stats.async_completed_count = st
            .stats
            .async_completed_count
            .wrapping_add(u64::from(sqe_count));
        u64::from(sqe_count) | (u64::from(st.batch_lane_done[idx]) << 32)
    })
}
#[cold]
pub fn handle_service_bind_channel(
    broker_realm: ProcessRealm,
    client_pid: u16,
    session_id: u32,
    rights_mask: u32,
    tier_and_realm: u16,
) -> u64 {
    let Some(st) = bridge_mut() else {
        return u64::MAX;
    };
    let pg = st.next_proc_gen;
    st.next_proc_gen = pg.wrapping_add(1).max(1);
    crate::ipc::rescue_io::pin_client_channel(
        &mut st.channels,
        st.portal_hdr.principal_kind,
        st.focus_generation,
        broker_realm,
        client_pid,
        pg,
        session_id,
        rights_mask,
        tier_and_realm,
    )
}

#[cold]
#[inline(never)]
pub(crate) fn push_domain_upcall(
    kind: KernelUpcallKind,
    source_domain_id: u32,
    subject_id: u16,
    detail_code: u32,
) {
    let Some(st) = bridge_mut() else {
        return;
    };
    let seq = st.upcall_seq;
    st.upcall_seq = st.upcall_seq.wrapping_add(1);
    if push_shm_upcall_event(
        st.facts.portal_hhdm_va,
        seq,
        kind as u16,
        source_domain_id,
        u32::from(subject_id),
        detail_code,
        st.stats.tick_seq,
    ) {
        st.stats.upcalls_published = st.stats.upcalls_published.wrapping_add(1);
    }
    if kind == KernelUpcallKind::SecurityViolation {
        st.stats.security_violations = st.stats.security_violations.wrapping_add(1);
    }
}

#[cold]
pub fn teardown_ring2_terminal(pid: u16) -> bool {
    let Some(st) = bridge_mut() else {
        return false;
    };
    let ok = st.channels.revoke_by_process(pid, 0) > 0;
    let mut i = 0usize;
    while i < MAX_BRIDGE_CLIENTS {
        let slot = i & (MAX_BRIDGE_CLIENTS - 1);
        if st.client_pids[slot] == pid {
            st.client_pids[slot] = 0;
            st.client_priv_hhdm_addrs[slot] = 0;
        }
        i += 1;
    }
    for l in &mut st.surface_leases {
        if l.owner_pid == pid {
            (l.active, l.owner_pid) = (0, 0);
        }
    }
    st.ptr_left_down = false;
    st.pending_click_xy = 0;
    ok
}

#[cold]
pub fn register_client_portal(pid: u16, priv_hhdm_va: u64) -> bool {
    let Some(st) = bridge_mut() else { return false };
    let mut i = 0usize;
    while i < MAX_BRIDGE_CLIENTS {
        let slot = i & (MAX_BRIDGE_CLIENTS - 1);
        if st.client_pids[slot] == 0 {
            st.client_pids[slot] = pid;
            st.client_priv_hhdm_addrs[slot] = priv_hhdm_va;
            return true;
        }
        i += 1;
    }
    false
}

#[inline(always)]
pub(crate) fn lease_sync_slot(portal_hhdm_va: u64) -> &'static SurfaceLeaseSyncSlot {
    let va = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_SURFACE_LEASES_OFF as u64);
    // SAFETY: Domain B Page 1 (`5824..6400`, R2 UNMAPPED) holds `SurfaceLeaseSyncSlot` under HHDM.
    unsafe { &*(va as *const SurfaceLeaseSyncSlot) }
}
#[inline(always)]
pub(crate) fn cursor_sync_slot(portal_hhdm_va: u64) -> &'static CursorRuntimeSyncSlot {
    let va = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_CURSOR_SYNC_OFF as u64);
    // SAFETY: Domain B Page 1 (`7488..7552`, R2 UNMAPPED) holds `CursorRuntimeSyncSlot` under HHDM.
    unsafe { &*(va as *const CursorRuntimeSyncSlot) }
}
#[inline(never)]
pub(crate) fn read_monotonic_ms(portal_hhdm_va: u64) -> u64 {
    if portal_hhdm_va == 0 {
        return 0;
    }
    let va = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_CLOCK_STATE_OFF as u64);
    // SAFETY: Domain A Page 0 (`3840..3904`) holds `AuthoritativeClockState` under HHDM; RDTSC is side-effect-free.
    unsafe {
        let clk = &*(va as *const os_abi::clock_abi::AuthoritativeClockState);
        clk.monotonic_ms_fast(core::arch::x86_64::_rdtsc())
    }
}
#[inline(always)]
pub(crate) fn cursor_gui_pointer_active(portal_hhdm_va: u64) -> bool {
    cursor_sync_slot(portal_hhdm_va).gui_pointer_active_fast()
}
#[inline(always)]
pub(crate) fn cursor_viewport_scroll_active(portal_hhdm_va: u64) -> bool {
    cursor_sync_slot(portal_hhdm_va).viewport_scroll_active_fast()
}
#[inline]
pub fn has_desktop_pointer_pending() -> bool {
    DESKTOP_PTR_PENDING.load(Ordering::Relaxed)
}
#[inline]
pub fn set_desktop_pointer_pending(v: bool) {
    DESKTOP_PTR_PENDING.store(v, Ordering::Relaxed);
}
pub fn has_pending_ring1_work(include_modal: bool) -> bool {
    let va = portal_hhdm_va();
    va != 0
        && (has_pending_upcalls(va)
            || (include_modal && lease_sync_slot(va).is_trusted_modal_active()))
}
pub fn is_watchdog_rerender_acked() -> bool {
    let va = portal_hhdm_va();
    va != 0 && lease_sync_slot(va).is_watchdog_rerender_acked()
}

/// Stamp kernel-verified `AuthenticatedPeer` and truthful live telemetry before Ring 2 -> Ring 1 handoff.
pub fn prepare_idl_handoff(
    _domain_id: u16,
    op_id: u32,
    req_seq: u32,
    caller_pid: u16,
    caller_realm: ProcessRealm,
) -> u64 {
    let Some(st) = bridge_mut() else {
        return u64::MAX;
    };
    st.stats.ipc_switch_count = st.stats.ipc_switch_count.wrapping_add(1);
    st.stats.snapshot_seq = st.stats.snapshot_seq.wrapping_add(1);

    let Ok((_, peer)) = st
        .channels
        .authenticate_client_call(caller_pid, caller_realm)
    else {
        return u64::MAX;
    };
    let peer_va = st
        .facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_PEER_OFF as u64);
    // SAFETY: `KERN_CONSOLE_SHM_PEER_OFF + 32` is within validated 64 KiB SHM control region.
    unsafe { core::ptr::write(peer_va as *mut AuthenticatedPeer, peer) };
    core::sync::atomic::fence(Ordering::Release);
    publish_bridge_status(st, op_id, req_seq, u8::MAX);
    0
}

#[inline(never)]
pub fn portal_hhdm_va() -> u64 {
    if !BRIDGE_READY.load(Ordering::Acquire) {
        return 0;
    }
    // SAFETY: `BRIDGE.facts.portal_hhdm_va` is immutable once `BRIDGE_READY` is `true`.
    unsafe {
        (*(&raw const BRIDGE).cast::<ConsoleBridgeState>())
            .facts
            .portal_hhdm_va
    }
}
pub fn boot_portal_geometry() -> (u64, u32, u32) {
    bridge_ref().map_or((0, 0, 0), |s| {
        let h = &s.portal_hdr;
        (h.portal_phys_base, h.surface_bytes, h.fb_stride_pixels)
    })
}
#[inline(never)]
pub fn record_mem_event(kind: os_abi::mem_monitor::KernelMemEventKind) {
    if let Some(st) = bridge_mut() {
        publish_bridge_status(st, 0, 0, kind as u8);
    }
}

// ── Consolidated Submodule: `status_pub` ─────────────────────────────────────
/// Ring 0 Domain A lock-free telemetry snapshot publisher (`#![cfg(target_os = "none")]`).
pub mod status_pub {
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
        let (demand_mapped, demand_resolved, demand_rejected) =
            crate::mm::demand_paging::telemetry();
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
            u64::from(ta[2].load(Ordering::Relaxed))
                | (u64::from(ta[3].load(Ordering::Relaxed)) << 32),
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
}

// ── Consolidated Submodule: `input_pump` ─────────────────────────────────────
/// Ring 0 COM1 + PS/2 input pumping & global hotkey upcall routing (`#![cfg(target_os = "none")]`).
pub mod input_pump {
    #![cfg(target_os = "none")]

    use core::sync::atomic::Ordering;

    use os_abi::upcall_abi::KernelUpcallKind;

    use crate::drivers::input_decode::pump_all_inputs;
    use crate::ipc::portal_bridge::{
        cursor_gui_pointer_active, cursor_viewport_scroll_active, lease_sync_slot,
        push_domain_upcall, resolve_client_va,
    };

    /// Bump the monotonic Ring 0 input focus generation counter.
    #[cold]
    pub fn handle_input_focus_bump(new_gen: u64) -> u64 {
        crate::ipc::portal_bridge::bridge_mut().map_or(u64::MAX, |st| {
            if new_gen > st.focus_generation {
                st.focus_generation = new_gen;
                // SAFETY: `key_base_va == 0` performs focus-gen publish + stale-key flush on Ring 0 HHDM SHM only.
                let _ = unsafe { crate::drivers::input_decode::drain_inputdrv_shm(st, 0, 0, 0, 0) };
            }
            st.ptr_left_down = false;
            st.pending_click_xy = 0;
            st.focus_generation
        })
    }

    /// Pump `drv.input` (`INPUTDRV.ELF`) + COM1 + PS/2 keys & global pointer events.
    #[inline(never)]
    pub fn pump_input_events() -> u64 {
        let Some(st) = crate::ipc::portal_bridge::bridge_mut() else {
            return u64::MAX;
        };
        st.stats.tick_seq = st.stats.tick_seq.wrapping_add(1);
        let portal = st.facts.portal_hhdm_va;
        let sync = lease_sync_slot(portal);
        let modal_active = sync.is_trusted_modal_active();
        let hk_mask = sync.global_hotkey_mask.load(Ordering::Acquire)
            & 0u32.wrapping_sub(u32::from(!modal_active));
        let pids = sync.session_pids.load(Ordering::Acquire);
        let focused_pid = (pids & 0xFFFF) as u16;
        let desktop_pid = (pids >> 16) as u16;
        let gui_ptr_on = !modal_active && cursor_gui_pointer_active(portal);
        let scroll_on = !modal_active && (gui_ptr_on || cursor_viewport_scroll_active(portal));
        let ptr_gate = u8::from(gui_ptr_on) | (u8::from(scroll_on) << 1);
        let key_base_va = resolve_client_va(st, portal, if modal_active { 0 } else { focused_pid });
        let desk_base_va = if !modal_active && desktop_pid != 0 && desktop_pid != focused_pid {
            resolve_client_va(st, portal, desktop_pid)
        } else {
            key_base_va
        };
        st.pending_click_xy = 0;
        // SAFETY: `key_base_va` and `desk_base_va` are validated HHDM portal bases owned by Ring 0.
        let (pushed, hotkey_hit, seen_transports) =
            unsafe { pump_all_inputs(st, key_base_va, desk_base_va, hk_mask, ptr_gate) };
        if let Some(fb) = st.facts.fb_desc {
            crate::ipc::shadow_scanout::sync_tier6_cursor(portal, &mut st.shadow, fb, modal_active);
        }
        st.stats.input_transport_flags |= seen_transports;
        st.stats.input_events_total = st.stats.input_events_total.wrapping_add(pushed as u32);
        let click_xy = core::mem::take(&mut st.pending_click_xy);
        let mut ret = pushed;
        let (up_kind, up_detail) = if hotkey_hit != 0 {
            st.stats.hotkey_hits = st.stats.hotkey_hits.wrapping_add(1);
            ret = pushed.wrapping_add(1);
            (Some(KernelUpcallKind::GlobalHotkey), hotkey_hit)
        } else if click_xy != 0 && desktop_pid != 0 && !modal_active {
            (Some(KernelUpcallKind::PointerClick), click_xy)
        } else {
            (None, 0)
        };
        if let Some(kind) = up_kind {
            push_domain_upcall(
                kind,
                u32::from(os_abi::constants::DOMAIN_INPUT),
                focused_pid,
                up_detail,
            );
        }
        ret
    }
}
