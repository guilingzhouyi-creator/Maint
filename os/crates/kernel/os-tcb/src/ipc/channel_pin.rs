//! Ring 0 brokered channel pinning, syscall realm gating, and terminal lifecycle anchors
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Enforces strict privilege boundaries between Ring 1 (`SYSD.ELF`) and Ring 2 (`CONSOLE.ELF`):
//! - Ring 2 processes NEVER create channels directly; only Ring 1 governance/daemons pin channels.
//! - Every channel call stamps a kernel-verified [`AuthenticatedPeer`] bound to `(pid, proc_gen)`.
//! - [`SyscallRealmPolicy`] blocks Ring 2 privilege escalation (`SwitchFocus`, `DriverGrantBind`,
//!   `SystemPowerHalt`, Ring 1 `ProcLifecycleOp`) and emits `KernelUpcallKind::SecurityViolation`.
//! - [`TerminalLifecycleAnchorTable`] binds session surfaces/channels/leases to a Ring 2 terminal's
//!   `(pid, proc_gen)` so terminal exit/crash atomically tears down all handles with zero ABA.

use os_abi::bitset_pool::SlotMask64;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};
use os_abi::syscall_abi::ClosedSyscallOp;
use os_abi::upcall_abi::{KernelUpcallEvent, KernelUpcallKind, UpcallRing};

pub use super::terminal_anchor::{TerminalLifecycleAnchorTable, TerminalTeardownReport};

/// Stateless Ring 0 hardware-caller syscall realm enforcement policy.
pub struct SyscallRealmPolicy;

impl SyscallRealmPolicy {
    /// Authorize a syscall strictly from kernel-tracked `caller_realm` (never payload fields).
    pub const fn authorize_syscall(
        caller_realm: ProcessRealm,
        op: ClosedSyscallOp,
        target_realm: Option<ProcessRealm>,
        is_focus_switch: bool,
    ) -> Result<(), KernelErrorCode> {
        const DRV_ALLOW: u32 = (1 << (ClosedSyscallOp::ClockRead as u32))
            | (1 << (ClosedSyscallOp::UserWaitNotify as u32))
            | (1 << (ClosedSyscallOp::IrqAckWait as u32));
        const DAEMON_ALLOW: u32 = (1 << (ClosedSyscallOp::ClockRead as u32))
            | (1 << (ClosedSyscallOp::UserWaitNotify as u32))
            | (1 << (ClosedSyscallOp::DriverGrantBind as u32))
            | (1 << (ClosedSyscallOp::SurfaceCommitOp as u32));
        const R2_DENY: u32 = (1 << (ClosedSyscallOp::DriverGrantBind as u32))
            | (1 << (ClosedSyscallOp::DriverDmaControl as u32))
            | (1 << (ClosedSyscallOp::DeviceInventoryQuery as u32))
            | (1 << (ClosedSyscallOp::FirmwareQuery as u32))
            | (1 << (ClosedSyscallOp::ServiceBindChannel as u32))
            | (1 << (ClosedSyscallOp::IrqAckWait as u32))
            | (1 << (ClosedSyscallOp::RescueProbe as u32))
            | (1 << (ClosedSyscallOp::AuditDrain as u32))
            | (1 << (ClosedSyscallOp::AuditAck as u32));
        const ALLOW_TABLE: [u32; 6] = [
            u32::MAX,     // KernelCore
            u32::MAX,     // GovernanceControl
            DAEMON_ALLOW, // SystemDaemon
            DRV_ALLOW,    // DriverHost
            !R2_DENY,     // UserSession
            !R2_DENY,     // UserApplication
        ];
        let bit = 1u32 << (op as u32);
        if (ALLOW_TABLE[caller_realm as usize] & bit) == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if caller_realm.is_ring2_user()
            && ((matches!(op, ClosedSyscallOp::InputQueueOp) && is_focus_switch)
                || (matches!(op, ClosedSyscallOp::ProcLifecycleOp)
                    && !matches!(target_realm, Some(r) if r.is_ring2_user())))
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(())
    }

    /// Enforce domain-scoped least privilege for isolated Ring 1 `SystemDaemon` syscalls:
    /// - `DriverGrantBind` is strictly limited to `DOMAIN_STORAGE`.
    /// - `SurfaceCommitOp` is strictly limited to `DOMAIN_COMPOSITOR`.
    pub const fn authorize_daemon_domain_op(
        caller_realm: ProcessRealm,
        caller_domain_id: u32,
        op: ClosedSyscallOp,
    ) -> Result<(), KernelErrorCode> {
        if !matches!(caller_realm, ProcessRealm::SystemDaemon) {
            return Ok(());
        }
        match op {
            ClosedSyscallOp::DriverGrantBind
                if caller_domain_id == os_abi::constants::DOMAIN_STORAGE as u32 =>
            {
                Ok(())
            }
            ClosedSyscallOp::SurfaceCommitOp
                if caller_domain_id == os_abi::constants::DOMAIN_COMPOSITOR as u32 =>
            {
                Ok(())
            }
            ClosedSyscallOp::DriverGrantBind | ClosedSyscallOp::SurfaceCommitOp => {
                Err(KernelErrorCode::PermissionDenied)
            }
            _ => Ok(()),
        }
    }

    /// Hardware power-halt is strictly restricted to Ring 0 and Ring 1 `GovernanceControl` (`sysd`).
    pub const fn authorize_power_halt(caller_realm: ProcessRealm) -> Result<(), KernelErrorCode> {
        match caller_realm {
            ProcessRealm::KernelCore | ProcessRealm::GovernanceControl => Ok(()),
            ProcessRealm::SystemDaemon
            | ProcessRealm::DriverHost
            | ProcessRealm::UserSession
            | ProcessRealm::UserApplication => Err(KernelErrorCode::PermissionDenied),
        }
    }

    /// Emit a Ring 0 -> Ring 1 `SecurityViolation` upcall whenever an escalation attempt is blocked.
    pub fn emit_violation_upcall<const CAP: usize>(
        upcalls: &mut UpcallRing<CAP>,
        gov_domain_id: u32,
        caller_domain_id: u32,
        caller_pid: u16,
        op_code: u32,
        tick: u64,
    ) -> Result<u64, KernelErrorCode> {
        upcalls.push(KernelUpcallEvent {
            kind: KernelUpcallKind::SecurityViolation as u16,
            severity: 3,
            target_domain_id: gov_domain_id,
            source_domain_id: caller_domain_id,
            subject_id: u32::from(caller_pid),
            detail_code: op_code,
            tick,
            ..KernelUpcallEvent::empty()
        })
    }
}

/// Specification passed by Ring 1 when requesting Ring 0 to pin an attenuated client channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelPinSpec {
    pub client_pid: u16,
    pub client_proc_gen: u32,
    pub client_domain_id: u16,
    pub client_realm: ProcessRealm,
    pub service_domain_id: u16,
    pub session_id: u32,
    pub session_rights_mask: u32,
    pub session_max_tier: u8,
    pub principal_kind: u8,
    pub focus_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PinnedChannelEntry {
    service_domain_id: u16,
    peer: AuthenticatedPeer,
}

impl PinnedChannelEntry {
    const fn empty() -> Self {
        Self {
            service_domain_id: 0,
            peer: AuthenticatedPeer {
                caller_pid: 0,
                caller_domain_id: 0,
                caller_realm: 0,
                principal_kind: 0,
                session_max_tier: 0,
                reserved0: 0,
                caller_proc_gen: 0,
                session_id: 0,
                session_rights_mask: 0,
                channel_id: 0,
                focus_generation: 0,
            },
        }
    }

    #[inline(always)]
    const fn to_peer(self) -> (u16, AuthenticatedPeer) {
        (self.service_domain_id, self.peer)
    }
}

/// Fixed-capacity Ring 0 pinned channel table (`CAP <= 64`, O(1) `(gen24, slot8)` indexing).
#[derive(Debug, Clone)]
pub struct PinnedChannelTable<const CAP: usize = 64> {
    active: SlotMask64<CAP>,
    next_gen: u32,
    slots: [PinnedChannelEntry; CAP],
}

impl<const CAP: usize> Default for PinnedChannelTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> PinnedChannelTable<CAP> {
    const MAX_GEN: u32 = 0x00FF_FFFF;

    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: SlotMask64::new(),
            next_gen: 1,
            slots: [const { PinnedChannelEntry::empty() }; CAP],
        }
    }

    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active.count()
    }

    /// Pin an attenuated channel on behalf of a Ring 1 broker (rejects Ring 2 direct creation).
    #[cold]
    pub fn pin_channel(
        &mut self,
        broker_realm: ProcessRealm,
        spec: ChannelPinSpec,
    ) -> Result<u32, KernelErrorCode> {
        if !matches!(
            broker_realm,
            ProcessRealm::KernelCore | ProcessRealm::GovernanceControl | ProcessRealm::SystemDaemon
        ) {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if spec.client_pid == 0
            || spec.client_proc_gen == 0
            || spec.service_domain_id == 0
            || spec.session_id == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.next_gen > Self::MAX_GEN {
            return Err(KernelErrorCode::CapRetired);
        }
        let Some(slot) = self.active.alloc() else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let gen_id = self.next_gen.max(1);
        self.next_gen = gen_id + 1;
        let cid = (gen_id << 8) | ((slot as u32) + 1);
        self.slots[slot] = PinnedChannelEntry {
            service_domain_id: spec.service_domain_id,
            peer: AuthenticatedPeer {
                caller_pid: spec.client_pid,
                caller_domain_id: spec.client_domain_id,
                caller_realm: spec.client_realm as u8,
                principal_kind: spec.principal_kind,
                session_max_tier: spec.session_max_tier,
                reserved0: 0,
                caller_proc_gen: spec.client_proc_gen,
                session_id: spec.session_id,
                session_rights_mask: spec.session_rights_mask,
                channel_id: cid,
                focus_generation: spec.focus_generation,
            },
        };
        Ok(cid)
    }

    /// Stamp a kernel-authenticated [`AuthenticatedPeer`] in `O(1)` via direct `(gen, slot)` index.
    #[inline]
    pub fn authenticate_call(
        &self,
        channel_id: u32,
        caller_pid: u16,
        caller_proc_gen: u32,
        caller_realm: ProcessRealm,
    ) -> Result<(u16, AuthenticatedPeer), KernelErrorCode> {
        let slot_1 = (channel_id & 0xFF) as usize;
        if slot_1 == 0 || slot_1 > CAP {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let i = slot_1 - 1;
        if !self.active.is_occupied(i) || self.slots[i].peer.channel_id != channel_id {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let e = &self.slots[i];
        if e.peer.caller_pid != caller_pid
            || e.peer.caller_proc_gen != caller_proc_gen
            || e.peer.caller_realm != caller_realm as u8
        {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        Ok(e.to_peer())
    }

    /// Authenticate a Ring 2 client call by `(caller_pid, caller_realm)` across multiple concurrent
    /// pinned clients without relying on a single global `active_channel_id`.
    #[inline]
    pub fn authenticate_client_call(
        &self,
        caller_pid: u16,
        caller_realm: ProcessRealm,
    ) -> Result<(u16, AuthenticatedPeer), KernelErrorCode> {
        for i in self.active.iter() {
            let e = &self.slots[i];
            if e.peer.caller_pid == caller_pid && e.peer.caller_realm == caller_realm as u8 {
                return Ok(e.to_peer());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Revoke all pinned channels owned by `(pid, proc_gen)`.
    #[cold]
    pub fn revoke_by_process(&mut self, pid: u16, proc_gen: u32) -> usize {
        let mut revoked = 0usize;
        for i in self.active.iter() {
            if self.slots[i].peer.caller_pid == pid
                && (proc_gen == 0 || self.slots[i].peer.caller_proc_gen == proc_gen)
            {
                self.active.clear(i);
                self.slots[i].peer.channel_id = 0;
                revoked += 1;
            }
        }
        revoked
    }
}

// ── Consolidated Submodule: `reply` ─────────────────────────────────────
/// Kernel-authoritative `ReplyTable`: global one-shot consumption keyed by `(slot, generation)`
/// so copied handles can never double-reply.
pub mod reply {
    use os_abi::bitset_pool::valid_mask_u64;
    use os_abi::error::KernelErrorCode;

    /// Copyable unprivileged reply handle referencing one kernel-owned slot in [`ReplyTable`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct ReplyHandle {
        pub slot: u16,
        pub generation: u32,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct ReplySlot {
        badge: u64,
        expires_tick: u64,
        generation: u32,
        owner_domain_id: u32,
    }

    impl ReplySlot {
        const fn empty() -> Self {
            Self {
                generation: 0,
                owner_domain_id: 0,
                badge: 0,
                expires_tick: 0,
            }
        }
    }

    /// Kernel-authoritative bounded reply capability table (`1 <= N <= 64`, O(1) bitmask alloc).
    /// Slot states (`Free` / `Live` / `Retired`) live in disjoint `live_mask`/`retired_mask` bitsets,
    /// packing `ReplySlot` to 24 B (eliminating 8 B/slot enum padding).
    #[derive(Debug, Clone)]
    pub struct ReplyTable<const N: usize> {
        live_mask: u64,
        retired_mask: u64,
        slots: [ReplySlot; N],
    }

    impl<const N: usize> Default for ReplyTable<N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> ReplyTable<N> {
        #[must_use]
        pub const fn new() -> Self {
            assert!(N > 0 && N <= 64);
            Self {
                live_mask: 0,
                retired_mask: 0,
                slots: [const { ReplySlot::empty() }; N],
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn live_count(&self) -> usize {
            self.live_mask.count_ones() as usize
        }

        /// Mint a fresh one-shot reply capability in the kernel table (`O(1)` `tzcnt` slot alloc).
        pub fn mint(
            &mut self,
            owner_domain_id: u32,
            badge: u64,
            expires_tick: u64,
        ) -> Result<ReplyHandle, KernelErrorCode> {
            if owner_domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut free = (!(self.live_mask | self.retired_mask)) & valid_mask_u64(N);
            while free != 0 {
                let idx = free.trailing_zeros() as usize;
                free &= free - 1;
                let slot = &mut self.slots[idx];
                let Some(next_gen) = slot.generation.checked_add(1) else {
                    self.retired_mask |= 1u64 << idx;
                    continue;
                };
                let Ok(slot_u16) = u16::try_from(idx + 1) else {
                    return Err(KernelErrorCode::QuotaExceeded);
                };
                slot.generation = next_gen;
                slot.owner_domain_id = owner_domain_id;
                slot.badge = badge;
                slot.expires_tick = expires_tick;
                self.live_mask |= 1u64 << idx;
                return Ok(ReplyHandle {
                    slot: slot_u16,
                    generation: next_gen,
                });
            }
            Err(KernelErrorCode::QuotaExceeded)
        }

        /// Globally consume a reply handle once (copies of `handle` fail closed after first call).
        pub fn reply_once(
            &mut self,
            handle: ReplyHandle,
            caller_domain_id: u32,
            now_tick: u64,
        ) -> Result<u64, KernelErrorCode> {
            if handle.slot == 0 || handle.generation == 0 || caller_domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let idx = usize::from(handle.slot - 1);
            let Some(slot) = self.slots.get_mut(idx) else {
                return Err(KernelErrorCode::SlotNotFound);
            };
            let bit = 1u64 << idx;
            if (self.retired_mask & bit) != 0 {
                return Err(KernelErrorCode::CapRetired);
            }
            if (self.live_mask & bit) == 0 {
                return if slot.generation == handle.generation {
                    Err(KernelErrorCode::ReplyConsumed)
                } else {
                    Err(KernelErrorCode::InvalidGeneration)
                };
            }
            if slot.generation != handle.generation {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            if slot.owner_domain_id != caller_domain_id {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            let expired = slot.expires_tick != 0 && now_tick > slot.expires_tick;
            let badge = slot.badge;
            self.live_mask &= !bit;
            if slot.generation == u32::MAX {
                self.retired_mask |= bit;
            }
            slot.owner_domain_id = 0;
            slot.badge = 0;
            slot.expires_tick = 0;
            if expired {
                return Err(KernelErrorCode::ApprovalExpired);
            }
            Ok(badge)
        }

        /// Reclaim all expired live reply slots (scans set bits in `live_mask` only).
        pub fn expire(&mut self, now_tick: u64) -> usize {
            let mut count = 0usize;
            let mut m = self.live_mask;
            while m != 0 {
                let idx = m.trailing_zeros() as usize;
                m &= m - 1;
                let slot = &mut self.slots[idx];
                if slot.expires_tick != 0 && now_tick > slot.expires_tick {
                    let bit = 1u64 << idx;
                    self.live_mask &= !bit;
                    if slot.generation == u32::MAX {
                        self.retired_mask |= bit;
                    }
                    slot.owner_domain_id = 0;
                    slot.badge = 0;
                    slot.expires_tick = 0;
                    count += 1;
                }
            }
            count
        }
    }
}

// ── Consolidated Submodule: `endpoint` ─────────────────────────────────────
/// Bounded kernel endpoint with kernel-stamped sender badges (never caller-supplied).
pub mod endpoint {
    use super::super::{KERN_IPC_MAX_CAPS, KERN_IPC_MAX_WORDS};
    use os_abi::error::KernelErrorCode;
    use os_abi::fixed_ring::FixedRing;
    use os_abi::ipc::{EndpointDesc, MsgTag};

    /// Fixed-size IPC message body (no heap; cap ids are kernel object references).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Message {
        pub tag: MsgTag,
        pub words: [u64; KERN_IPC_MAX_WORDS],
        pub cap_ids: [u32; KERN_IPC_MAX_CAPS],
        pub cap_generations: [u32; KERN_IPC_MAX_CAPS],
        pub cap_count: u8,
        pub sender_badge: u64,
    }

    impl Message {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                tag: MsgTag(0),
                words: [0; KERN_IPC_MAX_WORDS],
                cap_ids: [0; KERN_IPC_MAX_CAPS],
                cap_generations: [0; KERN_IPC_MAX_CAPS],
                cap_count: 0,
                sender_badge: 0,
            }
        }
    }

    impl Default for Message {
        fn default() -> Self {
            Self::empty()
        }
    }

    /// Fixed-depth power-of-two ring queue used by an [`Endpoint`] (zero runtime `%` division).
    #[derive(Debug, Clone)]
    pub struct EndpointQueue<const CAP: usize> {
        ring: FixedRing<Message, CAP>,
    }

    impl<const CAP: usize> Default for EndpointQueue<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> EndpointQueue<CAP> {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                ring: FixedRing::new_filled(Message::empty()),
            }
        }

        #[must_use]
        pub const fn len(&self) -> usize {
            self.ring.len()
        }

        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.ring.is_empty()
        }

        pub fn push(&mut self, msg: Message) -> Result<(), KernelErrorCode> {
            self.ring.push(msg)
        }

        pub fn pop(&mut self) -> Option<Message> {
            self.ring.pop_scrub(Message::empty())
        }
    }

    /// Endpoint object bound to a validated ABI descriptor.
    #[derive(Debug, Clone)]
    pub struct Endpoint<const CAP: usize> {
        pub cap_id: u32,
        pub generation: u32,
        pub owner_domain_id: u32,
        pub max_queue_depth: u16,
        pub service_badge: u64,
        queue: EndpointQueue<CAP>,
    }

    impl<const CAP: usize> Endpoint<CAP> {
        /// Construct from an ABI `EndpointDesc` (full structural + CRC validation).
        pub fn from_desc(desc: &EndpointDesc) -> Result<Self, KernelErrorCode> {
            desc.validate()?;
            if desc.max_queue_depth == 0 || usize::from(desc.max_queue_depth) > CAP {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                cap_id: desc.cap_id,
                generation: desc.generation,
                owner_domain_id: desc.owner_domain_id,
                max_queue_depth: desc.max_queue_depth,
                service_badge: desc.badge,
                queue: EndpointQueue::new(),
            })
        }

        /// Construct an endpoint object directly from kernel-owned metadata.
        pub fn new(
            cap_id: u32,
            generation: u32,
            owner_domain_id: u32,
            max_queue_depth: u16,
            service_badge: u64,
        ) -> Result<Self, KernelErrorCode> {
            if cap_id == 0
                || generation == 0
                || owner_domain_id == 0
                || max_queue_depth == 0
                || usize::from(max_queue_depth) > CAP
            {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                cap_id,
                generation,
                owner_domain_id,
                max_queue_depth,
                service_badge,
                queue: EndpointQueue::new(),
            })
        }

        /// Send a message; the kernel stamps `sender_badge` authoritatively (caller value ignored).
        pub fn send(&mut self, sender_badge: u64, mut msg: Message) -> Result<(), KernelErrorCode> {
            msg.tag.validate()?;
            if usize::from(msg.tag.caps_count()) != usize::from(msg.cap_count)
                || usize::from(msg.cap_count) > KERN_IPC_MAX_CAPS
                || usize::from(msg.tag.msg_words()) > KERN_IPC_MAX_WORDS
            {
                return Err(KernelErrorCode::InvalidTransfer);
            }
            if self.queue.len() >= usize::from(self.max_queue_depth) {
                return Err(KernelErrorCode::BackpressureFull);
            }
            msg.sender_badge = sender_badge;
            self.queue.push(msg)
        }

        pub fn recv(&mut self) -> Result<Message, KernelErrorCode> {
            self.queue.pop().ok_or(KernelErrorCode::ResourceNotFound)
        }

        #[must_use]
        pub const fn pending(&self) -> usize {
            self.queue.len()
        }
    }
}

// ── Consolidated Submodule: `notification` ─────────────────────────────────────
/// Notification object: monotonic signal bitmap with one-shot wait-clear semantics.
pub mod notification {
    use os_abi::error::KernelErrorCode;
    use os_abi::ipc::NotificationDesc;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Notification {
        pub cap_id: u32,
        pub generation: u32,
        pub owner_domain_id: u32,
        pub badge_word: u64,
        pub signal_bitmap: u64,
        pending: u64,
    }

    impl Notification {
        pub fn new(
            cap_id: u32,
            generation: u32,
            owner_domain_id: u32,
            badge_word: u64,
            signal_bitmap: u64,
        ) -> Result<Self, KernelErrorCode> {
            if cap_id == 0 || generation == 0 || owner_domain_id == 0 || signal_bitmap == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                cap_id,
                generation,
                owner_domain_id,
                badge_word,
                signal_bitmap,
                pending: 0,
            })
        }

        pub fn from_desc(desc: &NotificationDesc) -> Result<Self, KernelErrorCode> {
            desc.validate()?;
            Ok(Self {
                cap_id: desc.cap_id,
                generation: desc.generation,
                owner_domain_id: desc.owner_domain_id,
                badge_word: desc.badge_word,
                signal_bitmap: desc.signal_bitmap,
                pending: 0,
            })
        }

        pub fn signal(&mut self, mask: u64) -> Result<u64, KernelErrorCode> {
            if mask == 0 || (mask & !self.signal_bitmap) != 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.pending |= mask;
            Ok(self.pending)
        }

        #[must_use]
        pub const fn poll(&self) -> u64 {
            self.pending
        }

        /// Atomically observe and clear the requested bits (returns the observed subset).
        pub fn wait_clear(&mut self, mask: u64) -> Result<u64, KernelErrorCode> {
            if mask == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let observed = self.pending & mask;
            if observed == 0 {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            self.pending &= !mask;
            Ok(observed)
        }

        pub fn cancel(&mut self, mask: u64) -> Result<(), KernelErrorCode> {
            if mask == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.pending &= !mask;
            Ok(())
        }
    }
}
