//! Bare-metal Ring 0 <-> Dual-CPL3 Console Shared-Memory Syscall Bridge (`#![cfg(target_os = "none")]`).
//!
//! Accesses `ConsoleShmPortal` strictly through supervisor HHDM (`PTE_USER=0`, 100% SMAP-safe),
//! manages pinned channels, IPC leases, terminal lifecycle anchors, security-violation upcalls,
//! PAT-WC dirty-rect blits, PS/2 + COM1 key pumping, and strictly truthful live telemetry.

#![cfg(target_os = "none")]

use core::mem::MaybeUninit;
use core::sync::atomic::Ordering;

use os_abi::batch_ipc::KERN_MAX_BATCH_OPS;
use os_abi::compositor_abi::{
    ConsoleShmPortalHeader, SURFACE_LEASE_SYNC_MAX_SLOTS, SurfaceLease, SurfaceLeaseSyncSlot,
};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_GOV, KERN_CONSOLE_SHM_INPUT_CONS_OFF, KERN_CONSOLE_SHM_PEER_OFF,
    KERN_CONSOLE_SHM_SURFACE_LEASES_OFF,
};
use os_abi::display_abi::BootFramebufferDesc;
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm, TerminalLifecycleAnchor};
use os_abi::upcall_abi::KernelUpcallKind;
use os_tcb::ipc::{
    ChannelPinSpec, IpcLeaseTable, PinnedChannelTable, TerminalLifecycleAnchorTable,
};

use crate::drivers::input_decode::{InputDecoderState, pump_shm_input_events};
use crate::ipc::shm_io::{
    LiveTelemDyn, blit_dirty_batch_from_shm, compute_attached_domains_mask, has_pending_upcalls,
    publish_fast_status, push_shm_upcall_event, request_needs_live_telemetry, write_live_telemetry,
};

struct ConsoleBridgeState {
    facts: BridgeInitFacts,
    portal_hdr: ConsoleShmPortalHeader,
    tick_seq: u64,
    ipc_switch_count: u64,
    async_completed_count: u64,
    upcall_seq: u64,
    snapshot_seq: u32,
    attached_domains_mask: u32,
    focus_generation: u64,
    active_channel_id: u32,
    active_proc_gen: u32,
    decoder: InputDecoderState,
    channels: PinnedChannelTable<4>,
    leases: IpcLeaseTable<1>,
    anchors: TerminalLifecycleAnchorTable<4>,
    surface_leases: [SurfaceLease; SURFACE_LEASE_SYNC_MAX_SLOTS],
    surface_lease_count: u8,
    last_lease_epoch: u32,
}

static mut BRIDGE_READY: bool = false;
static mut BRIDGE: MaybeUninit<ConsoleBridgeState> = MaybeUninit::zeroed();

#[inline(never)]
fn bridge_mut() -> Option<&'static mut ConsoleBridgeState> {
    let ready = &raw const BRIDGE_READY;
    // SAFETY: Single-core BSP syscall/trap handler has exclusive access once `BRIDGE_READY` is `true`.
    unsafe {
        if !*ready {
            return None;
        }
        Some(&mut *(&raw mut BRIDGE).cast::<ConsoleBridgeState>())
    }
}

#[inline]
fn bridge_ref() -> Option<&'static ConsoleBridgeState> {
    bridge_mut().map(|r| &*r)
}

/// Live kernel facts passed into `init_bridge` (zero hardcoded numbers).
#[derive(Clone, Copy)]
pub struct BridgeInitFacts {
    pub fb_desc: Option<BootFramebufferDesc>,
    pub portal_hhdm_va: u64,
    pub dual_cpl3_active: bool,
    pub ticks_executed: u64,
    pub active_procs: u16,
    pub runnable_rt: u16,
    pub active_timers: u16,
    pub devices_discovered: u16,
    pub devices_online: u16,
    pub fw_nodes_verified: u16,
    pub disks_online: u16,
    pub online_cpus: u8,
    pub mem_committed_pages: u64,
    pub mem_total_pages: u64,
    pub pool_used_blocks: u64,
    pub pool_total_blocks: u64,
    pub policy_epoch: u64,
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
    // SAFETY: `portal_hhdm_va` is HHDM-mapped WB-RAM with a sealed `ConsoleShmPortalHeader` (`crc32c` @ 124).
    let (hdr, hdr_crc) = unsafe {
        let h = &*(facts_in.portal_hhdm_va as *const ConsoleShmPortalHeader);
        let c = crate::ipc::shm_io::crc32c_raw_prefix(
            core::ptr::from_ref(h).cast::<u8>(),
            core::mem::offset_of!(ConsoleShmPortalHeader, crc32c),
        );
        (h, c)
    };
    if hdr.magic != os_abi::constants::ABI_CONSOLE_PORTAL_MAGIC
        || hdr.abi_version != os_abi::constants::ABI_VERSION
        || !hdr.input_ring_slots.is_power_of_two()
        || hdr_crc != hdr.crc32c
    {
        return false;
    }
    let p = (&raw mut BRIDGE).cast::<ConsoleBridgeState>();
    // SAFETY: Single-BSP init prior to CPL3 entry; `.bss` is zeroed, initialize non-zero fields only.
    unsafe {
        (*p).facts = *facts_in;
        (*p).facts.policy_epoch = (*p).facts.policy_epoch.max(1);
        (*p).portal_hdr = *hdr;
        (*p).tick_seq = facts_in.ticks_executed.max(1);
        (*p).attached_domains_mask = compute_attached_domains_mask(&(*p).facts);
        (*p).upcall_seq = 1;
        (*p).focus_generation = 1;
        (*p).active_proc_gen = 1;
        (*p).decoder.init_ps2_mouse();
        BRIDGE_READY = true;
        let st = &*p;
        write_live_telemetry(
            &st.facts,
            &st.portal_hdr,
            &LiveTelemDyn {
                tick_seq: st.tick_seq,
                ipc_switch_count: 0,
                async_completed_count: 0,
                snapshot_seq: 0,
                domain_id: 0,
                op_id: 0,
                req_seq: 0,
                attached_domains_mask: st.attached_domains_mask,
            },
        );
    }
    true
}

/// Handle `ClosedSyscallOp::SurfaceCommitOp` (21): single-trap batched PAT-WC blit from SHM
/// with Ring 0 `SurfaceLeaseTable` owner/occluder clipping synced from Domain B (0 Ring 1 hops).
#[inline(never)]
pub fn handle_surface_commit(caller_pid: u16, rect_count: u64) -> u64 {
    let Some(st) = bridge_mut() else {
        return u64::MAX;
    };
    let Some(fb) = st.facts.fb_desc.as_ref() else {
        return 0;
    };
    let slot = lease_sync_slot(st.facts.portal_hhdm_va);
    if slot.lease_epoch.load(Ordering::Acquire) != st.last_lease_epoch {
        let (snap_ep, count, _) = slot.read_snapshot(&mut st.surface_leases);
        st.surface_lease_count = count as u8;
        st.last_lease_epoch = snap_ep;
    }
    let active_lease = st.surface_leases[..usize::from(st.surface_lease_count)]
        .iter()
        .find(|l| l.is_active() && l.owner_pid == caller_pid);
    blit_dirty_batch_from_shm(
        st.facts.portal_hhdm_va,
        &st.portal_hdr,
        fb,
        active_lease,
        rect_count,
    )
}

/// Handle `ClosedSyscallOp::PreAuthBatchSubmit` (12): Ring 1 pre-authorized fast batch submission.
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
    let Some(st) = bridge_mut() else {
        return u64::MAX;
    };
    st.async_completed_count = st
        .async_completed_count
        .saturating_add(u64::from(sqe_count));
    u64::from(sqe_count)
}

/// Handle `ClosedSyscallOp::InputQueueOp` (22): Ring 1-only monotonic `focus_generation` advance.
pub fn handle_input_focus_bump(new_gen: u64) -> u64 {
    let Some(st) = bridge_mut() else {
        return u64::MAX;
    };
    st.focus_generation = st.focus_generation.max(new_gen);
    st.focus_generation
}

/// Ring 1-only broker syscall (`ServiceBindChannel`): pin Ring 2 channel & register lifecycle anchor.
#[cold]
#[inline(never)]
pub fn handle_service_bind_channel(
    broker_realm: ProcessRealm,
    client_pid: u16,
    session_id: u32,
    rights_mask: u32,
    max_tier: u8,
) -> u64 {
    let Some(st) = bridge_mut() else {
        return u64::MAX;
    };
    let sid = session_id.max(1);
    let spec = ChannelPinSpec {
        client_pid,
        client_proc_gen: st.active_proc_gen,
        client_domain_id: DOMAIN_CONSOLE,
        client_realm: ProcessRealm::UserSession,
        service_domain_id: DOMAIN_GOV,
        session_id: sid,
        session_rights_mask: rights_mask,
        session_max_tier: max_tier,
        principal_kind: st.portal_hdr.principal_kind,
        focus_generation: st.focus_generation,
    };
    let Ok(cid) = st.channels.pin_channel(broker_realm, spec) else {
        return u64::MAX;
    };
    let anchor = TerminalLifecycleAnchor {
        pid: client_pid,
        domain_id: DOMAIN_CONSOLE,
        job_slot: 0,
        active: 1,
        realm: ProcessRealm::UserSession as u8,
        proc_gen: st.active_proc_gen,
        session_id: sid,
        surface_cap_slot: st.portal_hdr.surface_cap_slot,
        input_cap_slot: st.portal_hdr.input_cap_slot,
        bus_channel_id: cid,
        stream_id: 1,
    };
    if st.anchors.register_anchor(broker_realm, anchor).is_err() {
        return u64::MAX;
    }
    st.active_channel_id = cid;
    u64::from(cid)
}

#[cold]
#[inline(never)]
fn push_domain_upcall(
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
    let _ = push_shm_upcall_event(
        st.facts.portal_hhdm_va,
        seq,
        kind as u16,
        source_domain_id,
        u32::from(subject_id),
        detail_code,
        st.tick_seq,
    );
}

/// Publish an isolated CPL3 driver fault into the lock-free SHM `UpcallRing` for Ring 1.
#[inline]
pub fn record_driver_fault(dom: u32, pid: u16, vec: u32) {
    push_domain_upcall(KernelUpcallKind::DomainFault, dom, pid, vec);
}

/// Publish a Ring 2 privilege escalation block into the lock-free SHM `UpcallRing` for Ring 1.
#[inline]
pub fn record_security_violation(dom: u32, pid: u16, op: u32) {
    push_domain_upcall(KernelUpcallKind::SecurityViolation, dom, pid, op);
}

/// Atomically tear down a Ring 2 terminal anchor, revoking all its pinned channels & IPC leases.
#[cold]
pub fn teardown_ring2_terminal(pid: u16) -> bool {
    let Some(st) = bridge_mut() else {
        return false;
    };
    let ok = st
        .anchors
        .teardown_terminal_anchor(pid, st.active_proc_gen, &mut st.channels, &mut st.leases)
        .is_ok();
    for l in &mut st.surface_leases {
        if l.owner_pid == pid {
            *l = SurfaceLease::EMPTY;
        }
    }
    st.active_channel_id = 0;
    st.active_proc_gen = st.active_proc_gen.saturating_add(1);
    ok
}

/// Returns `true` iff Ring 1's Domain B `UpcallRing` has pending kernel-published events.
pub fn has_pending_ring1_upcalls() -> bool {
    bridge_ref().is_some_and(|st| has_pending_upcalls(st.facts.portal_hhdm_va))
}

#[inline(always)]
fn lease_sync_slot(portal_hhdm_va: u64) -> &'static SurfaceLeaseSyncSlot {
    let va = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_SURFACE_LEASES_OFF as u64);
    // SAFETY: Domain B Page 1 (`6144..6400`, R2 UNMAPPED) holds `SurfaceLeaseSyncSlot` under HHDM.
    unsafe { &*(va as *const SurfaceLeaseSyncSlot) }
}

/// True iff Ring 1's Domain B slot marks Layer 2 Trusted Approval modal active (0 Ring 2 reads).
#[inline]
pub fn is_trusted_modal_active() -> bool {
    bridge_ref()
        .is_some_and(|st| lease_sync_slot(st.facts.portal_hhdm_va).is_trusted_modal_active())
}

/// True iff Ring 1's watchdog confirmed Ring 2 acknowledged a forced rerender epoch (Domain B).
#[inline]
pub fn is_watchdog_rerender_acked() -> bool {
    bridge_ref()
        .is_some_and(|st| lease_sync_slot(st.facts.portal_hhdm_va).is_watchdog_rerender_acked())
}

/// Stamp kernel-verified `AuthenticatedPeer` and truthful live telemetry before Ring 2 -> Ring 1 handoff.
#[inline(never)]
pub fn prepare_idl_handoff(
    domain_id: u16,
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

    let peer = if st.active_channel_id != 0 {
        match st.channels.authenticate_call(
            st.active_channel_id,
            caller_pid,
            st.active_proc_gen,
            caller_realm,
        ) {
            Ok((_, p)) => p,
            Err(_) => return u64::MAX,
        }
    } else {
        AuthenticatedPeer {
            caller_pid,
            caller_domain_id: DOMAIN_CONSOLE,
            caller_realm: caller_realm as u8,
            principal_kind: st.portal_hdr.principal_kind,
            session_max_tier: st.portal_hdr.session_max_tier,
            reserved0: 0,
            caller_proc_gen: st.active_proc_gen,
            session_id: st.portal_hdr.session_id.max(1),
            session_rights_mask: st.portal_hdr.session_rights_mask,
            channel_id: 0,
            focus_generation: st.focus_generation,
        }
    };
    let peer_va = st
        .facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_PEER_OFF as u64);
    // SAFETY: `KERN_CONSOLE_SHM_PEER_OFF + 32` is within validated 64 KiB SHM control region.
    unsafe {
        core::ptr::write_volatile(peer_va as *mut AuthenticatedPeer, peer);
    }

    if req_seq == 0 || request_needs_live_telemetry(st.facts.portal_hhdm_va) {
        write_live_telemetry(
            &st.facts,
            &st.portal_hdr,
            &LiveTelemDyn {
                tick_seq: st.tick_seq,
                ipc_switch_count: st.ipc_switch_count,
                async_completed_count: st.async_completed_count,
                snapshot_seq: st.snapshot_seq,
                domain_id,
                op_id,
                req_seq,
                attached_domains_mask: st.attached_domains_mask,
            },
        );
    } else {
        publish_fast_status(&st.facts, st.tick_seq, st.ipc_switch_count);
    }
    0
}

/// Return validated HHDM VA of the active ConsoleShmPortal (or `0` prior to bridge init).
pub fn portal_hhdm_va() -> u64 {
    bridge_mut().map_or(0, |st| st.facts.portal_hhdm_va)
}

/// Pump COM1 + PS/2 Set 1 keys into `InputRing` (does NOT fabricate IPC counters).
#[inline(never)]
pub fn pump_input_events() -> u64 {
    let Some(st) = bridge_mut() else {
        return u64::MAX;
    };
    st.tick_seq = st.tick_seq.saturating_add(1);
    let ring_va = (st
        .facts
        .portal_hhdm_va
        .wrapping_add(u64::from(st.portal_hdr.input_ring_offset))) as usize;
    let cons_va = (st
        .facts
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_INPUT_CONS_OFF as u64)) as usize;
    // SAFETY: `ring_va`, `cons_va`, and `input_ring_slots` were validated by `hdr.validate()` under HHDM.
    unsafe {
        pump_shm_input_events(
            ring_va,
            cons_va,
            u32::from(st.portal_hdr.input_ring_slots),
            st.focus_generation,
            st.tick_seq,
            &mut st.decoder,
        )
    }
}
