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
    DOMAIN_CONSOLE, KERN_CONSOLE_SHM_INPUT_CONS_OFF, KERN_CONSOLE_SHM_PEER_OFF,
    KERN_CONSOLE_SHM_SURFACE_LEASES_OFF,
};
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};
use os_abi::upcall_abi::KernelUpcallKind;
use os_tcb::ipc::{PinnedChannelTable, TerminalLifecycleAnchorTable};

use crate::drivers::input_decode::{InputDecoderState, pump_shm_input_events};
pub use crate::ipc::rescue_io::{
    pack_r0_diag, read_and_validate_portal_header, record_driver_fault, record_kernel_diag,
    record_proc_exited, record_security_violation,
};
pub use crate::ipc::shm_io::BridgeInitFacts;
use crate::ipc::shm_io::{
    FastStatusDyn, blit_dirty_batch_from_shm, compute_attached_domains_mask, has_pending_upcalls,
    publish_fast_status, push_shm_upcall_event,
};

struct ConsoleBridgeState {
    facts: BridgeInitFacts,
    portal_hdr: ConsoleShmPortalHeader,
    tick_seq: u64,
    ipc_switch_count: u64,
    async_completed_count: u64,
    upcall_seq: u64,
    upcalls_published: u32,
    security_violations: u32,
    snapshot_seq: u32,
    attached_domains_mask: u32,
    input_events_total: u32,
    hotkey_hits: u16,
    input_transport_flags: u16,
    focus_generation: u64,
    next_proc_gen: u32,
    decoder: InputDecoderState,
    channels: PinnedChannelTable<4>,
    anchors: TerminalLifecycleAnchorTable<4>,
    client_pids: [u16; 4],
    client_vaddrs: [u64; 4],
    trusted_overlay_hhdm_va: u64,
    surface_leases: [SurfaceLease; SURFACE_LEASE_SYNC_MAX_SLOTS],
    surface_lease_count: u8,
    last_lease_epoch: u32,
}

static BRIDGE_READY: AtomicBool = AtomicBool::new(false);
static mut BRIDGE: MaybeUninit<ConsoleBridgeState> = MaybeUninit::zeroed();

#[inline(never)]
fn bridge_mut() -> Option<&'static mut ConsoleBridgeState> {
    if !BRIDGE_READY.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: Single-core BSP syscall/trap handler has exclusive access once `BRIDGE_READY` is `true`.
    Some(unsafe { &mut *(&raw mut BRIDGE).cast::<ConsoleBridgeState>() })
}
#[inline]
fn bridge_ref() -> Option<&'static ConsoleBridgeState> {
    bridge_mut().map(|r| &*r)
}

/// Initialize the single-BSP bare-metal console bridge before entering CPL3.
///
/// # Safety
/// Must be called once on BSP before CPL3 launch, with `portal_hhdm_va` mapped RW+NX.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller invokes once on BSP prior to CPL3 entry with valid HHDM-mapped `portal_hhdm_va`.
#[cold]
#[inline(never)]
pub unsafe fn init_bridge(facts_in: &BridgeInitFacts) -> bool {
    // SAFETY: Caller guarantees `portal_hhdm_va` is HHDM-mapped WB-RAM holding a portal header.
    let Some(hdr) = (unsafe { read_and_validate_portal_header(facts_in.portal_hhdm_va) }) else {
        return false;
    };
    let p = (&raw mut BRIDGE).cast::<ConsoleBridgeState>();
    // SAFETY: Single-BSP init prior to CPL3 entry; `.bss` is zeroed, initialize non-zero fields only.
    unsafe {
        let s = &mut *p;
        s.facts = *facts_in;
        s.facts.policy_epoch = s.facts.policy_epoch.max(1);
        s.portal_hdr = hdr;
        s.tick_seq = facts_in.ticks_executed.max(1);
        s.attached_domains_mask = compute_attached_domains_mask(&s.facts);
        (s.upcall_seq, s.focus_generation, s.next_proc_gen) = (1, 1, 1);
        s.input_transport_flags = os_abi::constants::INPUT_TRANSPORT_FLAG_PS2_TIER0
            | os_abi::constants::INPUT_TRANSPORT_FLAG_COM1_SERIAL;
        (*p).decoder.init_ps2_mouse();
        BRIDGE_READY.store(true, Ordering::Release);
        let st = &*p;
        publish_bridge_status(
            st,
            0,
            0,
            os_abi::mem_monitor::KernelMemEventKind::Periodic as u8,
        );
    }
    true
}

#[inline(never)]
fn publish_bridge_status(st: &ConsoleBridgeState, op_id: u32, req_seq: u32, mem_event_kind: u8) {
    let n = (st.surface_lease_count as u16).max(1);
    let d = FastStatusDyn {
        tick_seq: st.tick_seq,
        ipc_switch_count: st.ipc_switch_count,
        async_completed_count: st.async_completed_count,
        snapshot_seq: st.snapshot_seq,
        op_id,
        req_seq,
        attached_domains_mask: st.attached_domains_mask,
        security_violations: st.security_violations,
        upcalls_published: st.upcalls_published,
        input_events_total: st.input_events_total,
        hotkey_hits: st.hotkey_hits,
        input_transport_flags: st.input_transport_flags,
        mem_event_kind,
        surface_pages: ((st.portal_hdr.surface_bytes >> 12) as u16).wrapping_mul(n),
    };
    publish_fast_status(&st.facts, &st.portal_hdr, &d);
}

#[inline(never)]
fn resolve_client_va(st: &ConsoleBridgeState, fallback: u64, pid: u16) -> u64 {
    if pid != 0 {
        for i in 0..4 {
            if st.client_pids[i] == pid && st.client_vaddrs[i] != 0 {
                return st.client_vaddrs[i];
            }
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
pub fn handle_surface_commit(caller_pid: u16, caller_realm: ProcessRealm, rect_count: u64) -> u64 {
    let Some(st) = bridge_mut() else {
        return u64::MAX;
    };
    let Some(fb) = st.facts.fb_desc.as_ref() else {
        return 0;
    };
    let portal_hhdm_va = st.facts.portal_hhdm_va;
    let is_gov = caller_realm == ProcessRealm::GovernanceControl;
    let slot = lease_sync_slot(portal_hhdm_va);
    if slot.is_trusted_modal_active() && !is_gov {
        record_kernel_diag(
            os_abi::kernel_diag::DIAG_SITE_SURFACE_MODAL_DROP,
            pack_r0_diag(os_abi::constants::DOMAIN_COMPOSITOR, 29, caller_pid, 0, 3),
            rect_count,
        );
        return 0;
    }
    let ov_flag = os_abi::constants::SURFACE_COMMIT_FLAG_TRUSTED_OVERLAY;
    let ov = if is_gov && (rect_count & ov_flag) != 0 {
        st.trusted_overlay_hhdm_va
    } else {
        0
    };
    let cnt = rect_count & !ov_flag;
    let mut active_lease = None;
    if !is_gov {
        if slot.lease_epoch.load(Ordering::Acquire) != st.last_lease_epoch {
            let (snap_ep, n, _) = slot.read_snapshot(&mut st.surface_leases);
            (st.surface_lease_count, st.last_lease_epoch) = (n as u8, snap_ep);
        }
        let lease_n = usize::from(st.surface_lease_count).min(SURFACE_LEASE_SYNC_MAX_SLOTS);
        let mut idx = 0usize;
        while idx < lease_n {
            if st.surface_leases[idx].is_active() && st.surface_leases[idx].owner_pid == caller_pid
            {
                active_lease = Some(&st.surface_leases[idx]);
                break;
            }
            idx += 1;
        }
    }
    let cva = resolve_client_va(st, portal_hhdm_va, caller_pid);
    blit_dirty_batch_from_shm(cva, ov, &st.portal_hdr, fb, active_lease, cnt)
}

#[cold]
#[inline(never)]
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
        || lane_slot >= 64
    {
        return u64::MAX;
    }
    bridge_mut().map_or(u64::MAX, |st| {
        st.async_completed_count = st
            .async_completed_count
            .saturating_add(u64::from(sqe_count));
        u64::from(sqe_count)
    })
}

pub fn handle_input_focus_bump(new_gen: u64) -> u64 {
    bridge_mut().map_or(u64::MAX, |st| {
        st.focus_generation = st.focus_generation.max(new_gen);
        st.focus_generation
    })
}
#[cold]
#[inline(never)]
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
    st.next_proc_gen = pg.saturating_add(1).max(1);
    crate::ipc::rescue_io::pin_client_channel_and_anchor(
        &mut st.channels,
        &mut st.anchors,
        &st.portal_hdr,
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
    st.upcall_seq = st.upcall_seq.saturating_add(1);
    if push_shm_upcall_event(
        st.facts.portal_hhdm_va,
        seq,
        kind as u16,
        source_domain_id,
        u32::from(subject_id),
        detail_code,
        st.tick_seq,
    ) {
        st.upcalls_published = st.upcalls_published.saturating_add(1);
    }
    if kind == KernelUpcallKind::SecurityViolation {
        st.security_violations = st.security_violations.saturating_add(1);
    }
}

#[cold]
pub fn teardown_ring2_terminal(pid: u16) -> bool {
    let Some(st) = bridge_mut() else {
        return false;
    };
    let ok = st.anchors.teardown_by_pid(pid, &mut st.channels);
    for i in 0..4 {
        if st.client_pids[i] == pid {
            (st.client_pids[i], st.client_vaddrs[i]) = (0, 0);
        }
        if st.surface_leases[i].owner_pid == pid {
            (st.surface_leases[i].active, st.surface_leases[i].owner_pid) = (0, 0);
        }
    }
    ok
}

#[cold]
pub fn register_client_portal(pid: u16, client_hhdm_va: u64) -> bool {
    let Some(st) = bridge_mut() else { return false };
    for i in 0..4 {
        if st.client_pids[i] == 0 {
            (st.client_pids[i], st.client_vaddrs[i]) = (pid, client_hhdm_va);
            return true;
        }
    }
    false
}

#[inline(always)]
fn lease_sync_slot(portal_hhdm_va: u64) -> &'static SurfaceLeaseSyncSlot {
    let va = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_SURFACE_LEASES_OFF as u64);
    // SAFETY: Domain B Page 1 (`6144..6400`, R2 UNMAPPED) holds `SurfaceLeaseSyncSlot` under HHDM.
    unsafe { &*(va as *const SurfaceLeaseSyncSlot) }
}
pub fn has_pending_ring1_upcall_or_modal() -> bool {
    bridge_ref().is_some_and(|st| {
        has_pending_upcalls(st.facts.portal_hhdm_va)
            || lease_sync_slot(st.facts.portal_hhdm_va).is_trusted_modal_active()
    })
}
pub fn is_watchdog_rerender_acked() -> bool {
    bridge_ref()
        .is_some_and(|st| lease_sync_slot(st.facts.portal_hhdm_va).is_watchdog_rerender_acked())
}

/// Stamp kernel-verified `AuthenticatedPeer` and truthful live telemetry before Ring 2 -> Ring 1 handoff.
#[inline(never)]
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
    st.ipc_switch_count = st.ipc_switch_count.saturating_add(1);
    st.snapshot_seq = st.snapshot_seq.saturating_add(1);

    let peer = if st.channels.active_count() > 0 {
        let Ok((_, p)) = st
            .channels
            .authenticate_client_call(caller_pid, caller_realm)
        else {
            return u64::MAX;
        };
        p
    } else {
        let h = &st.portal_hdr;
        AuthenticatedPeer {
            caller_pid,
            caller_domain_id: DOMAIN_CONSOLE,
            caller_realm: caller_realm as u8,
            principal_kind: h.principal_kind,
            session_max_tier: h.session_max_tier,
            reserved0: 0,
            caller_proc_gen: st.next_proc_gen,
            session_id: h.session_id.max(1),
            session_rights_mask: h.session_rights_mask,
            channel_id: 0,
            focus_generation: st.focus_generation,
        }
    };
    let peer_va = st
        .facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_PEER_OFF as u64);
    // SAFETY: `KERN_CONSOLE_SHM_PEER_OFF + 32` is within validated 64 KiB SHM control region.
    unsafe { core::ptr::write_volatile(peer_va as *mut AuthenticatedPeer, peer) };
    publish_bridge_status(st, op_id, req_seq, u8::MAX);
    0
}

pub fn portal_hhdm_va() -> u64 {
    bridge_mut().map_or(0, |st| st.facts.portal_hhdm_va)
}

pub fn boot_portal_geometry() -> (u64, u32, u32) {
    bridge_ref().map_or((0, 0, 0), |s| {
        let h = &s.portal_hdr;
        (h.portal_phys_base, h.surface_bytes, h.fb_stride_pixels)
    })
}

pub fn record_mem_event(kind: os_abi::mem_monitor::KernelMemEventKind) {
    if let Some(st) = bridge_ref() {
        publish_bridge_status(st, 0, 0, kind as u8);
    }
}

/// Pump COM1 + PS/2 Set 1 keys into focused client's `InputRing`, intercepting global hotkeys.
#[inline(never)]
pub fn pump_input_events() -> u64 {
    let Some(st) = bridge_mut() else {
        return u64::MAX;
    };
    st.tick_seq = st.tick_seq.saturating_add(1);
    let sync = lease_sync_slot(st.facts.portal_hhdm_va);
    let hk_mask = sync.global_hotkey_mask.load(Ordering::Acquire);
    let focused_pid = (sync.session_pids.load(Ordering::Acquire) & 0xFFFF) as u16;
    let base_va = if sync.is_trusted_modal_active() {
        st.facts.portal_hhdm_va
    } else {
        resolve_client_va(st, st.facts.portal_hhdm_va, focused_pid)
    };
    let ring_va = base_va.wrapping_add(u64::from(st.portal_hdr.input_ring_offset)) as usize;
    let cons_va = base_va.wrapping_add(KERN_CONSOLE_SHM_INPUT_CONS_OFF as u64) as usize;
    let slots = u32::from(st.portal_hdr.input_ring_slots);
    // SAFETY: `ring_va`, `cons_va`, and `input_ring_slots` were validated by `hdr.validate()` under HHDM.
    let (pushed, hotkey_hit, seen_transports) = unsafe {
        pump_shm_input_events(
            ring_va,
            cons_va,
            slots,
            st.focus_generation,
            st.tick_seq,
            hk_mask,
            &mut st.decoder,
        )
    };
    st.input_transport_flags |= seen_transports;
    st.input_events_total = st.input_events_total.saturating_add(pushed as u32);
    if hotkey_hit != 0 {
        st.hotkey_hits = st.hotkey_hits.saturating_add(1);
        push_domain_upcall(
            KernelUpcallKind::GlobalHotkey,
            u32::from(os_abi::constants::DOMAIN_INPUT),
            focused_pid,
            hotkey_hit,
        );
        return pushed.saturating_add(1);
    }
    pushed
}
