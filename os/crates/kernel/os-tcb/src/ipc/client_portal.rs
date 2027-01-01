//! Zero-heap, `#![forbid(unsafe_code)]`, `.bss`-safe multi-client isolated Ring 2 portal table
//! (`ClientPortalTable<CAP>`).
//!
//! Replaces Ring 0's single global `portal_hhdm_va` with per-client isolated portal tracking so
//! `DESKTOP.ELF` (`UserSession`) and on-demand `CONSOLE.ELF` (`UserApplication`) never share
//! Domain C1/C2/C3/D/E state (`TERMINAL_LIFECYCLE.md §5`).

use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;

/// Maximum concurrent isolated Ring 2 client portals tracked by Ring 0.
pub const MAX_CLIENT_PORTALS: usize = 4;

/// Pending Ring 1 -> Ring 2 client control event bits delivered via isolated client notification.
pub const CLIENT_EVENT_EXPOSE_DAMAGE: u16 = 1 << 0;
pub const CLIENT_EVENT_TOGGLE_QUICK_MENU: u16 = 1 << 1;
pub const CLIENT_EVENT_CONFIG_SYNC: u16 = 1 << 2;
pub const CLIENT_EVENT_FOCUS_CHANGED: u16 = 1 << 3;

/// Per-client isolated portal binding (64 B cache-line-friendly DOD slot, `.bss` zero-init).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientPortalEntry {
    pub portal_hhdm_va: u64,
    pub portal_phys_base: u64,
    pub surface_offset: u32,
    pub surface_bytes: u32,
    pub fb_stride_pixels: u32,
    pub input_ring_offset: u32,
    pub generation: u32,
    pub owner_pid: u16,
    pub slot_idx: u16,
    pub input_ring_slots: u16,
    pub pending_events: u16,
    pub exposed_rect: DirtyRect,
    pub active: u8,
    pub realm: u8,
    pub reserved: [u8; 6],
}

const _: () = assert!(core::mem::size_of::<ClientPortalEntry>() == 64);

impl ClientPortalEntry {
    pub const EMPTY: Self = Self {
        portal_hhdm_va: 0,
        portal_phys_base: 0,
        surface_offset: 0,
        surface_bytes: 0,
        fb_stride_pixels: 0,
        input_ring_offset: 0,
        generation: 0,
        owner_pid: 0,
        slot_idx: 0,
        input_ring_slots: 0,
        pending_events: 0,
        exposed_rect: DirtyRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        },
        active: 0,
        realm: 0,
        reserved: [0; 6],
    };

    #[inline(always)]
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active != 0 && self.owner_pid != 0 && self.portal_hhdm_va != 0
    }
}

/// Fixed-capacity Ring 0 multi-client portal registry (`CAP <= 8`, zero heap, `.bss` safe).
#[derive(Debug, Clone)]
pub struct ClientPortalTable<const CAP: usize = MAX_CLIENT_PORTALS> {
    active_mask: u8,
    slots: [ClientPortalEntry; CAP],
}

impl<const CAP: usize> Default for ClientPortalTable<CAP> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const CAP: usize> ClientPortalTable<CAP> {
    const CHECK_CAP: () = assert!(CAP > 0 && CAP <= 8);

    #[must_use]
    pub const fn new_zero() -> Self {
        let () = Self::CHECK_CAP;
        Self {
            active_mask: 0,
            slots: [ClientPortalEntry::EMPTY; CAP],
        }
    }

    #[inline]
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_mask.count_ones() as usize
    }

    /// Register or replace a client portal for `(owner_pid, slot_idx)`.
    /// Enforces strict isolation: no two active entries may alias the same `portal_hhdm_va`.
    pub fn register(&mut self, mut entry: ClientPortalEntry) -> Result<usize, KernelErrorCode> {
        if entry.owner_pid == 0
            || entry.portal_hhdm_va == 0
            || !entry.input_ring_slots.is_power_of_two()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        entry.active = 1;
        let mut free_idx: Option<usize> = None;
        for idx in 0..CAP {
            if (self.active_mask & (1u8 << idx)) != 0 {
                let cur = &self.slots[idx];
                if cur.owner_pid == entry.owner_pid || cur.slot_idx == entry.slot_idx {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                if cur.portal_hhdm_va == entry.portal_hhdm_va {
                    return Err(KernelErrorCode::PermissionDenied);
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        let idx = free_idx.ok_or(KernelErrorCode::QuotaExceeded)?;
        self.slots[idx] = entry;
        self.active_mask |= 1u8 << idx;
        Ok(idx)
    }

    /// Lookup an active client portal by `owner_pid`.
    #[inline]
    #[must_use]
    pub fn find_by_pid(&self, owner_pid: u16) -> Option<&ClientPortalEntry> {
        if self.active_mask == 0 || owner_pid == 0 {
            return None;
        }
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[idx].owner_pid == owner_pid {
                return Some(&self.slots[idx]);
            }
        }
        None
    }

    /// Lookup an active client portal by CPL3 process `slot_idx`.
    #[inline]
    #[must_use]
    pub fn find_by_slot(&self, slot_idx: u16) -> Option<&ClientPortalEntry> {
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[idx].slot_idx == slot_idx {
                return Some(&self.slots[idx]);
            }
        }
        None
    }

    /// Queue a Ring 1 -> Ring 2 control notification (and optional exposed damage union) for `owner_pid`.
    pub fn notify_client_event(
        &mut self,
        owner_pid: u16,
        event_bits: u16,
        exposed: Option<DirtyRect>,
    ) -> bool {
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[idx].owner_pid == owner_pid {
                self.slots[idx].pending_events |= event_bits;
                if let Some(r) = exposed
                    && !r.is_empty()
                {
                    self.slots[idx].exposed_rect = self.slots[idx].exposed_rect.union(r);
                }
                return true;
            }
        }
        false
    }

    /// Atomically consume pending client control events & exposed damage rect for `owner_pid`.
    pub fn take_client_events(&mut self, owner_pid: u16) -> (u16, DirtyRect) {
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[idx].owner_pid == owner_pid {
                let ev = self.slots[idx].pending_events;
                let rect = self.slots[idx].exposed_rect;
                self.slots[idx].pending_events = 0;
                self.slots[idx].exposed_rect = DirtyRect::default();
                return (ev, rect);
            }
        }
        (0, DirtyRect::default())
    }

    /// Unregister and scrub the portal entry for `owner_pid` on process reap.
    pub fn remove_by_pid(&mut self, owner_pid: u16) -> Option<ClientPortalEntry> {
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.slots[idx].owner_pid == owner_pid {
                let removed = self.slots[idx];
                self.slots[idx] = ClientPortalEntry::EMPTY;
                self.active_mask &= !(1u8 << idx);
                return Some(removed);
            }
        }
        None
    }
}

// ── Consolidated Submodule: `lease_table` ─────────────────────────────────────
/// Hubris-inspired Ring 0 zero-copy call-scoped IPC lease table (`IpcLeaseTable<CAP>`,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
///
/// Allows Ring 1 servers to access bounded Ring 2 buffers for the duration of a single IPC call
/// with strict read/write exclusivity (no writable overlap), caller generation binding, and
/// automatic bulk revocation upon call return or process teardown.
pub mod lease_table {
    use os_abi::bitset_pool::SlotMask64;
    use os_abi::codec::ranges_overlap_u64;
    use os_abi::error::KernelErrorCode;
    use os_abi::lease::CallScopedLease;

    /// Typed access request against a live Ring 0 call-scoped lease.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LeaseAccessReq {
        pub lease_id: u64,
        pub borrower_domain_id: u16,
        pub caller_gen: u32,
        pub revocation_epoch: u64,
        pub offset: u32,
        pub sub_len: u32,
        pub write: bool,
    }

    /// One active Ring 0 tracked call-scoped lease slot.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ActiveIpcLease {
        pub active: bool,
        pub lease_id: u64,
        pub owner_pid: u16,
        pub borrower_domain_id: u16,
        pub desc: CallScopedLease,
    }

    impl ActiveIpcLease {
        const fn empty() -> Self {
            Self {
                active: false,
                lease_id: 0,
                owner_pid: 0,
                borrower_domain_id: 0,
                desc: CallScopedLease {
                    caller_domain_id: 0,
                    caller_generation: 0,
                    revocation_epoch: 0,
                    base_vaddr: 0,
                    len: 0,
                    flags: 0,
                    reserved: 0,
                    cap_slot: 0,
                    cap_generation: 0,
                },
            }
        }
    }

    /// Fixed-capacity (`CAP <= 64`) Ring 0 call-scoped IPC lease table (`O(1)` `(gen48, slot16)` index).
    #[derive(Debug, Clone)]
    pub struct IpcLeaseTable<const CAP: usize = 32> {
        active: SlotMask64<CAP>,
        next_gen: u64,
        slots: [ActiveIpcLease; CAP],
    }

    impl<const CAP: usize> Default for IpcLeaseTable<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> IpcLeaseTable<CAP> {
        const MAX_GEN: u64 = 0x0000_FFFF_FFFF_FFFF;

        #[must_use]
        pub const fn new() -> Self {
            Self {
                active: SlotMask64::new(),
                next_gen: 1,
                slots: [const { ActiveIpcLease::empty() }; CAP],
            }
        }

        #[must_use]
        pub const fn active_count(&self) -> usize {
            self.active.count()
        }

        /// Grant a call-scoped lease after validating descriptor bounds and non-aliasing write exclusivity.
        pub fn grant_lease(
            &mut self,
            owner_pid: u16,
            borrower_domain_id: u16,
            desc: CallScopedLease,
        ) -> Result<u64, KernelErrorCode> {
            if owner_pid == 0 || borrower_domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            desc.validate()?;

            // Enforce Rust aliasing discipline across active leases of the same caller:
            // a writable lease conflicts with ANY overlapping lease (read or write).
            for i in self.active.iter() {
                let ex = &self.slots[i];
                if ex.owner_pid == owner_pid
                    && ex.desc.caller_generation == desc.caller_generation
                    && ranges_overlap_u64(
                        desc.base_vaddr,
                        u64::from(desc.len),
                        ex.desc.base_vaddr,
                        u64::from(ex.desc.len),
                    )
                    && (desc.is_writable() || ex.desc.is_writable())
                {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }

            if self.next_gen > Self::MAX_GEN {
                return Err(KernelErrorCode::CapRetired);
            }
            let Some(slot) = self.active.alloc() else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let gen_id = self.next_gen.max(1);
            self.next_gen = gen_id.saturating_add(1);
            let lid = (gen_id << 16) | ((slot as u64) + 1);
            self.slots[slot] = ActiveIpcLease {
                active: true,
                lease_id: lid,
                owner_pid,
                borrower_domain_id,
                desc,
            };
            Ok(lid)
        }

        /// Validate borrower identity, liveness, rights, and `[offset, offset + sub_len)` in `O(1)`.
        #[inline]
        pub fn access_window(&self, req: &LeaseAccessReq) -> Result<u64, KernelErrorCode> {
            let slot_1 = (req.lease_id & 0xFFFF) as usize;
            if slot_1 == 0 || slot_1 > CAP {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            let i = slot_1 - 1;
            if !self.active.is_occupied(i) || self.slots[i].lease_id != req.lease_id {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            let entry = &self.slots[i];
            if entry.borrower_domain_id != req.borrower_domain_id {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if !entry.desc.is_live(req.caller_gen, req.revocation_epoch) {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            entry
                .desc
                .checked_window(req.offset, req.sub_len, req.write)
        }

        /// Explicitly revoke one lease upon synchronous call completion in `O(1)`.
        #[inline]
        pub fn revoke_lease(
            &mut self,
            lease_id: u64,
            owner_pid: u16,
            owner_proc_gen: u32,
        ) -> Result<(), KernelErrorCode> {
            let slot_1 = (lease_id & 0xFFFF) as usize;
            if slot_1 == 0 || slot_1 > CAP {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            let i = slot_1 - 1;
            if !self.active.is_occupied(i) || self.slots[i].lease_id != lease_id {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            let entry = &self.slots[i];
            if entry.owner_pid != owner_pid || entry.desc.caller_generation != owner_proc_gen {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            self.active.clear(i);
            self.slots[i] = ActiveIpcLease::empty();
            Ok(())
        }

        /// Bulk-revoke every active lease belonging to `(owner_pid, owner_proc_gen)` on process exit/fault.
        pub fn revoke_by_caller(&mut self, owner_pid: u16, owner_proc_gen: u32) -> usize {
            let mut revoked = 0usize;
            for i in self.active.iter() {
                if self.slots[i].owner_pid == owner_pid
                    && self.slots[i].desc.caller_generation == owner_proc_gen
                {
                    self.active.clear(i);
                    self.slots[i] = ActiveIpcLease::empty();
                    revoked += 1;
                }
            }
            revoked
        }
    }
}

// ── Consolidated Submodule: `terminal_anchor` ─────────────────────────────────────
/// Ring 0 zero-ABA terminal lifecycle anchor registry (`TerminalLifecycleAnchorTable<CAP>`,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
pub mod terminal_anchor {
    use os_abi::error::KernelErrorCode;
    use os_abi::operation_abi::{ProcessRealm, TerminalLifecycleAnchor};

    use super::super::channel_pin::PinnedChannelTable;
    use super::super::lease_table::IpcLeaseTable;

    /// Deterministic teardown summary emitted when a Ring 2 terminal anchor exits or faults.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct TerminalTeardownReport {
        pub pid: u16,
        pub proc_gen: u32,
        pub session_id: u32,
        pub surface_cap_slot: u32,
        pub input_cap_slot: u32,
        pub bus_channel_id: u32,
        pub stream_id: u32,
        pub channels_revoked: usize,
        pub leases_revoked: usize,
    }

    /// Ring 0 zero-ABA registry binding Ring 2 interactive terminals to their anchored resources.
    #[derive(Debug, Clone)]
    pub struct TerminalLifecycleAnchorTable<const CAP: usize = 16> {
        active_mask: u32,
        anchors: [TerminalLifecycleAnchor; CAP],
    }

    impl<const CAP: usize> Default for TerminalLifecycleAnchorTable<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> TerminalLifecycleAnchorTable<CAP> {
        const VALID_MASK: u32 = {
            assert!(CAP > 0 && CAP <= 32);
            if CAP == 32 {
                u32::MAX
            } else {
                (1u32 << CAP) - 1
            }
        };

        #[must_use]
        pub const fn new() -> Self {
            let _ = Self::VALID_MASK;
            Self {
                active_mask: 0,
                anchors: [const {
                    TerminalLifecycleAnchor {
                        pid: 0,
                        domain_id: 0,
                        job_slot: 0,
                        active: 0,
                        realm: 0,
                        proc_gen: 0,
                        session_id: 0,
                        surface_cap_slot: 0,
                        input_cap_slot: 0,
                        bus_channel_id: 0,
                        stream_id: 0,
                    }
                }; CAP],
            }
        }

        #[must_use]
        pub const fn active_count(&self) -> usize {
            self.active_mask.count_ones() as usize
        }

        /// Register a terminal anchor strictly on behalf of Ring 1 for a `UserSession` or
        /// `UserApplication` Ring 2 process (e.g. resident Desktop, standalone Console, or windowed Terminal).
        #[cold]
        pub fn register_anchor(
            &mut self,
            broker_realm: ProcessRealm,
            mut anchor: TerminalLifecycleAnchor,
        ) -> Result<usize, KernelErrorCode> {
            if !matches!(
                broker_realm,
                ProcessRealm::KernelCore
                    | ProcessRealm::GovernanceControl
                    | ProcessRealm::SystemDaemon
            ) {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if anchor.pid == 0
                || anchor.proc_gen == 0
                || anchor.session_id == 0
                || (anchor.realm != ProcessRealm::UserSession as u8
                    && anchor.realm != ProcessRealm::UserApplication as u8)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let free = (!self.active_mask) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let slot = (free.trailing_zeros() as usize).min(CAP - 1);
            anchor.active = 1;
            self.active_mask |= 1u32 << slot;
            self.anchors[slot] = anchor;
            Ok(slot)
        }

        /// Compact per-PID teardown for multi-client Ring 0 bridges (revokes ONLY `pid`'s anchor and
        /// pinned channels without touching sibling Ring 2 clients).
        #[cold]
        pub fn teardown_by_pid<const CH: usize>(
            &mut self,
            pid: u16,
            channels: &mut PinnedChannelTable<CH>,
        ) -> bool {
            let mut scan = self.active_mask;
            let mut found = false;
            while scan != 0 {
                let i = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                if let Some(a) = self.anchors.get_mut(i)
                    && a.pid == pid
                {
                    let proc_gen = a.proc_gen;
                    self.active_mask &= !(1u32 << i);
                    a.active = 0;
                    let _ = channels.revoke_by_process(pid, proc_gen);
                    found = true;
                }
            }
            found
        }

        /// Atomically tear down a Ring 2 terminal anchor, revoking all its pinned channels & IPC leases.
        #[cold]
        pub fn teardown_terminal_anchor<const CH: usize, const LS: usize>(
            &mut self,
            pid: u16,
            proc_gen: u32,
            channels: &mut PinnedChannelTable<CH>,
            leases: &mut IpcLeaseTable<LS>,
        ) -> Result<TerminalTeardownReport, KernelErrorCode> {
            let mut scan = self.active_mask;
            while scan != 0 {
                let i = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                let a = self.anchors[i];
                if a.pid == pid && a.proc_gen == proc_gen {
                    self.active_mask &= !(1u32 << i);
                    self.anchors[i].active = 0;
                    let channels_revoked = channels.revoke_by_process(pid, proc_gen);
                    let leases_revoked = leases.revoke_by_caller(pid, proc_gen);
                    return Ok(TerminalTeardownReport {
                        pid,
                        proc_gen,
                        session_id: a.session_id,
                        surface_cap_slot: a.surface_cap_slot,
                        input_cap_slot: a.input_cap_slot,
                        bus_channel_id: a.bus_channel_id,
                        stream_id: a.stream_id,
                        channels_revoked,
                        leases_revoked,
                    });
                }
            }
            Err(KernelErrorCode::ResourceNotFound)
        }
    }
}

// ── Consolidated Submodule: `buffer` ─────────────────────────────────────
/// Bounds-checked IPC buffer (`#![no_std]`, zero heap).
pub mod buffer {
    use super::super::KERN_IPC_MAX_WORDS;
    use os_abi::error::KernelErrorCode;
    use os_abi::ipc::IpcBufferDesc;

    /// Fixed word+cap buffer exposed to a TCB (bounded writes only).
    #[derive(Debug, Clone)]
    pub struct IpcBuffer<const WORDS: usize> {
        pub cap_id: u32,
        pub generation: u32,
        pub owner_domain_id: u32,
        pub buffer_bytes: u32,
        pub vaddr: u64,
        words: [u64; WORDS],
        len: usize,
    }

    impl<const WORDS: usize> IpcBuffer<WORDS> {
        pub fn new(
            cap_id: u32,
            generation: u32,
            owner_domain_id: u32,
            buffer_bytes: u32,
            vaddr: u64,
        ) -> Result<Self, KernelErrorCode> {
            if cap_id == 0 || generation == 0 || owner_domain_id == 0 || buffer_bytes == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                cap_id,
                generation,
                owner_domain_id,
                buffer_bytes,
                vaddr,
                words: [0; WORDS],
                len: 0,
            })
        }

        pub fn from_desc(desc: &IpcBufferDesc) -> Result<Self, KernelErrorCode> {
            desc.validate()?;
            if desc.buffer_bytes == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self {
                cap_id: desc.cap_id,
                generation: desc.generation,
                owner_domain_id: desc.owner_domain_id,
                buffer_bytes: desc.buffer_bytes,
                vaddr: desc.vaddr,
                words: [0; WORDS],
                len: 0,
            })
        }

        #[must_use]
        pub const fn len(&self) -> usize {
            self.len
        }

        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.len == 0
        }

        pub fn write_words(&mut self, words: &[u64]) -> Result<usize, KernelErrorCode> {
            if words.len() > KERN_IPC_MAX_WORDS {
                return Err(KernelErrorCode::InvalidTransfer);
            }
            let required = words
                .len()
                .checked_mul(8)
                .ok_or(KernelErrorCode::InvalidLength)?;
            if required > self.buffer_bytes as usize {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            if words.len() > WORDS {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            self.words[..words.len()].copy_from_slice(words);
            self.len = words.len();
            Ok(self.len)
        }

        pub fn read_words(&self) -> &[u64] {
            &self.words[..self.len]
        }
    }
}

// ── Consolidated Submodule: `fault` ─────────────────────────────────────
/// Fault endpoint: bounded ring of deterministic `FaultFrame` records (no panic paths).
pub mod fault {
    use os_abi::constants::{ABI_FAULT_MAGIC, ABI_VERSION};
    use os_abi::error::KernelErrorCode;
    use os_abi::fixed_ring::FixedRing;
    use os_abi::ipc::FaultFrame;

    const EMPTY_FAULT_FRAME: FaultFrame = FaultFrame {
        magic: ABI_FAULT_MAGIC,
        abi_version: ABI_VERSION,
        fault_code: 0,
        faulting_tcb_id: 0,
        reserved0: 0,
        flags: 0,
        faulting_badge: 0,
        addr_or_detail_hash: 0,
        policy_epoch: 0,
        reserved1: [0; 20],
        crc32c: 0,
    };

    #[derive(Debug, Clone)]
    pub struct FaultEndpoint<const CAP: usize> {
        ring: FixedRing<FaultFrame, CAP>,
        pub bound_tcb_id: u32,
    }

    impl<const CAP: usize> Default for FaultEndpoint<CAP> {
        fn default() -> Self {
            Self::new(0)
        }
    }

    impl<const CAP: usize> FaultEndpoint<CAP> {
        #[must_use]
        pub const fn new(bound_tcb_id: u32) -> Self {
            Self {
                ring: FixedRing::new_filled(EMPTY_FAULT_FRAME),
                bound_tcb_id,
            }
        }

        #[must_use]
        pub const fn pending(&self) -> usize {
            self.ring.len()
        }

        /// Queue a fault frame (bounded; returns `BackpressureFull` when saturated).
        pub fn report(&mut self, mut frame: FaultFrame) -> Result<(), KernelErrorCode> {
            if self.ring.is_full() {
                return Err(KernelErrorCode::BackpressureFull);
            }
            if frame.magic != ABI_FAULT_MAGIC || frame.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::InvalidMagic);
            }
            frame.faulting_tcb_id = if frame.faulting_tcb_id == 0 {
                self.bound_tcb_id
            } else {
                frame.faulting_tcb_id
            };
            self.ring.push(frame)
        }

        pub fn take(&mut self) -> Option<FaultFrame> {
            self.ring.pop()
        }
    }
}
