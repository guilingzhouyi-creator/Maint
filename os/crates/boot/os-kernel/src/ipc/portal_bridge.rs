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
