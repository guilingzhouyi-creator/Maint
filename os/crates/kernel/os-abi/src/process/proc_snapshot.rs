//! Zero-unsafe Domain A live kernel process table snapshot (`ProcessSnapshotEntry`,
//! `KernelProcessTableSnapshot`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Published lock-free by Ring 0 into Domain A Page 0 (`offset 512..1088`, 576 B, R0 RW | R1 RO | R2 RO)
//! so `proc.list` and offline rescue (`RescueOpcode::DumpProcessTable`) inspect real live per-process
//! PID, image name, ring, realm, state, committed pages, quota, and ticks with zero syscalls.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::constants::ABI_PAGE_BYTES;
use crate::operation_abi::ProcessRealm;
use crate::service_identity::{CanonicalUnitId, ServiceCluster, UNIT_HEALTH_MASK};
use crate::utf8::str_from_fixed;

pub const PROC_SNAPSHOT_MAX_ENTRIES: usize = 8;

/// Process scheduling/lifecycle state reported in [`ProcessSnapshotEntry`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcessSnapshotState {
    #[default]
    Empty = 0,
    Running = 1,
    Runnable = 2,
    Blocked = 3,
    Crashed = 4,
    Quarantined = 5,
}

impl ProcessSnapshotState {
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Running,
            2 => Self::Runnable,
            3 => Self::Blocked,
            4 => Self::Crashed,
            5 => Self::Quarantined,
            _ => Self::Empty,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Running => "running",
            Self::Runnable => "runnable",
            Self::Blocked => "blocked",
            Self::Crashed => "crashed",
            Self::Quarantined => "quarantined",
        }
    }
}

/// 64-byte cache-line-aligned per-process live kernel telemetry descriptor.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessSnapshotEntry {
    pub pid: u16,
    pub asid: u16,
    pub domain_id: u16,
    pub ring: u8,
    pub realm: u8,
    pub state: u8,
    pub sched_class: u8,
    pub slot_idx: u8,
    pub name_len: u8,
    pub fault_count: u16,
    pub reserved0: u16,
    pub committed_pages: u32,
    pub quota_pages: u32,
    pub vtime_ticks: u64,
    pub name: [u8; 24],
    pub reserved1: u64,
}

const _: () = {
    assert!(core::mem::size_of::<ProcessSnapshotEntry>() == 64);
    assert!(core::mem::align_of::<ProcessSnapshotEntry>() == 64);
};

impl Default for ProcessSnapshotEntry {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl ProcessSnapshotEntry {
    pub const EMPTY: Self = Self {
        pid: 0,
        asid: 0,
        domain_id: 0,
        ring: 0,
        realm: 0,
        state: ProcessSnapshotState::Empty as u8,
        sched_class: 0,
        slot_idx: 0,
        name_len: 0,
        fault_count: 0,
        reserved0: 0,
        committed_pages: 0,
        quota_pages: 0,
        vtime_ticks: 0,
        name: [0; 24],
        reserved1: 0,
    };

    #[must_use]
    pub fn with_name(mut self, name: &str) -> Self {
        let b = name.as_bytes();
        let n = b.len().min(self.name.len());
        self.name = [0; 24];
        self.name[..n].copy_from_slice(&b[..n]);
        self.name_len = n as u8;
        self
    }

    #[must_use]
    pub fn name_str(&self) -> &str {
        let n = usize::from(self.name_len).min(self.name.len());
        str_from_fixed(&self.name, n)
    }

    #[must_use]
    pub const fn state_enum(&self) -> ProcessSnapshotState {
        ProcessSnapshotState::from_u8(self.state)
    }

    #[must_use]
    pub const fn realm_label(&self) -> &'static str {
        match ProcessRealm::from_u8(self.realm) {
            Some(ProcessRealm::KernelCore) => "kernel",
            Some(ProcessRealm::GovernanceControl) => "gov_ctrl",
            Some(ProcessRealm::SystemDaemon) => "sys_daemon",
            Some(ProcessRealm::DriverHost) => "driver",
            Some(ProcessRealm::UserSession) => "user_sess",
            Some(ProcessRealm::UserApplication) => "user_app",
            None => "unknown",
        }
    }

    #[must_use]
    pub const fn ring_label(&self) -> &'static str {
        match self.ring {
            0 => "R0",
            1 => "R1",
            2 => "R2",
            3 => "DR",
            _ => "??",
        }
    }

    #[must_use]
    pub const fn committed_bytes(&self) -> u64 {
        (self.committed_pages as u64).saturating_mul(ABI_PAGE_BYTES as u64)
    }

    /// Pack `(instance_gen, parent_pid, unit_id, health_flags)` into the 8-byte `reserved1` word
    /// with `+0 B` ABI growth (preserving `reserved0` scheduler slice/quantum fields).
    #[inline]
    #[must_use]
    pub const fn pack_identity_word(
        instance_gen: u32,
        parent_pid: u16,
        unit_id: CanonicalUnitId,
        health_flags: u8,
    ) -> u64 {
        let cluster_and_health = (unit_id.cluster() as u8) | (health_flags & UNIT_HEALTH_MASK);
        (instance_gen as u64)
            | ((parent_pid as u64) << 32)
            | ((unit_id as u64) << 48)
            | ((cluster_and_health as u64) << 56)
    }

    #[inline]
    #[must_use]
    pub const fn with_identity(
        mut self,
        instance_gen: u32,
        parent_pid: u16,
        unit_id: CanonicalUnitId,
        health_flags: u8,
    ) -> Self {
        self.reserved1 = Self::pack_identity_word(instance_gen, parent_pid, unit_id, health_flags);
        self
    }

    #[inline]
    #[must_use]
    pub const fn instance_gen(&self) -> u32 {
        (self.reserved1 & 0xFFFF_FFFF) as u32
    }

    #[inline]
    #[must_use]
    pub const fn parent_pid(&self) -> u16 {
        ((self.reserved1 >> 32) & 0xFFFF) as u16
    }

    #[inline]
    #[must_use]
    pub const fn unit_id(&self) -> CanonicalUnitId {
        CanonicalUnitId::from_u8(((self.reserved1 >> 48) & 0xFF) as u8)
    }

    #[inline]
    #[must_use]
    pub const fn cluster(&self) -> ServiceCluster {
        let raw = ((self.reserved1 >> 56) & 0x0F) as u8;
        if raw != 0 {
            ServiceCluster::from_u8(raw)
        } else {
            ServiceCluster::from_realm(self.realm)
        }
    }

    #[inline]
    #[must_use]
    pub const fn health_flags(&self) -> u8 {
        ((self.reserved1 >> 56) as u8) & UNIT_HEALTH_MASK
    }

    #[must_use]
    pub const fn to_words(&self) -> [u64; 8] {
        let w0 = (self.pid as u64)
            | ((self.asid as u64) << 16)
            | ((self.domain_id as u64) << 32)
            | ((self.ring as u64) << 48)
            | ((self.realm as u64) << 56);
        let w1 = (self.state as u64)
            | ((self.sched_class as u64) << 8)
            | ((self.slot_idx as u64) << 16)
            | ((self.name_len as u64) << 24)
            | ((self.fault_count as u64) << 32)
            | ((self.reserved0 as u64) << 48);
        let w2 = (self.committed_pages as u64) | ((self.quota_pages as u64) << 32);
        let w3 = self.vtime_ticks;
        let mut nw = [0u64; 3];
        let mut i = 0usize;
        while i < 3 {
            let b = i * 8;
            nw[i] = u64::from_le_bytes([
                self.name[b],
                self.name[b + 1],
                self.name[b + 2],
                self.name[b + 3],
                self.name[b + 4],
                self.name[b + 5],
                self.name[b + 6],
                self.name[b + 7],
            ]);
            i += 1;
        }
        [w0, w1, w2, w3, nw[0], nw[1], nw[2], self.reserved1]
    }

    #[must_use]
    pub const fn from_words(w: [u64; 8]) -> Self {
        let b4 = w[4].to_le_bytes();
        let b5 = w[5].to_le_bytes();
        let b6 = w[6].to_le_bytes();
        Self {
            pid: (w[0] & 0xFFFF) as u16,
            asid: ((w[0] >> 16) & 0xFFFF) as u16,
            domain_id: ((w[0] >> 32) & 0xFFFF) as u16,
            ring: ((w[0] >> 48) & 0xFF) as u8,
            realm: ((w[0] >> 56) & 0xFF) as u8,
            state: (w[1] & 0xFF) as u8,
            sched_class: ((w[1] >> 8) & 0xFF) as u8,
            slot_idx: ((w[1] >> 16) & 0xFF) as u8,
            name_len: ((w[1] >> 24) & 0xFF) as u8,
            fault_count: ((w[1] >> 32) & 0xFFFF) as u16,
            reserved0: ((w[1] >> 48) & 0xFFFF) as u16,
            committed_pages: (w[2] & 0xFFFF_FFFF) as u32,
            quota_pages: ((w[2] >> 32) & 0xFFFF_FFFF) as u32,
            vtime_ticks: w[3],
            name: [
                b4[0], b4[1], b4[2], b4[3], b4[4], b4[5], b4[6], b4[7], b5[0], b5[1], b5[2], b5[3],
                b5[4], b5[5], b5[6], b5[7], b6[0], b6[1], b6[2], b6[3], b6[4], b6[5], b6[6], b6[7],
            ],
            reserved1: w[7],
        }
    }

    pub fn encode_bytes(&self, out: &mut [u8; 64]) {
        for (i, w) in self.to_words().iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
    }

    #[must_use]
    pub fn decode_bytes(raw: &[u8; 64]) -> Self {
        let mut w = [0u64; 8];
        for (i, slot) in w.iter_mut().enumerate() {
            let mut b = [0u8; 8];
            b.copy_from_slice(&raw[i * 8..i * 8 + 8]);
            *slot = u64::from_le_bytes(b);
        }
        Self::from_words(w)
    }
}

/// Consistent value copy returned by [`KernelProcessTableSnapshot::read_consistent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessTableView {
    pub seq: u32,
    pub entry_count: u8,
    pub active_slot: u8,
    pub focused_slot: u8,
    pub total_ticks: u64,
    pub entries: [ProcessSnapshotEntry; PROC_SNAPSHOT_MAX_ENTRIES],
}

impl Default for ProcessTableView {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl ProcessTableView {
    pub const EMPTY: Self = Self {
        seq: 0,
        entry_count: 0,
        active_slot: 0,
        focused_slot: 0,
        total_ticks: 0,
        entries: [ProcessSnapshotEntry::EMPTY; PROC_SNAPSHOT_MAX_ENTRIES],
    };

    #[must_use]
    pub fn active_entries(&self) -> &[ProcessSnapshotEntry] {
        let n = usize::from(self.entry_count).min(PROC_SNAPSHOT_MAX_ENTRIES);
        &self.entries[..n]
    }
}

#[repr(C, align(64))]
struct AtomicSlot64 {
    words: [AtomicU64; 8],
}

impl AtomicSlot64 {
    const fn zero() -> Self {
        Self {
            words: [const { AtomicU64::new(0) }; 8],
        }
    }
}

/// 576-byte seqlock-protected Ring 0 -> Ring 1/2 live process snapshot block in Domain A Page 0.
#[repr(C, align(64))]
pub struct KernelProcessTableSnapshot {
    seq: AtomicU32,
    entry_count: AtomicU32,
    active_slot: AtomicU32,
    focused_slot: AtomicU32,
    total_ticks: AtomicU64,
    reserved: [AtomicU64; 5],
    slots: [AtomicSlot64; PROC_SNAPSHOT_MAX_ENTRIES],
}

const _: () = {
    assert!(core::mem::size_of::<KernelProcessTableSnapshot>() == 576);
    assert!(core::mem::align_of::<KernelProcessTableSnapshot>() == 64);
};

impl Default for KernelProcessTableSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelProcessTableSnapshot {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
            entry_count: AtomicU32::new(0),
            active_slot: AtomicU32::new(0),
            focused_slot: AtomicU32::new(0),
            total_ticks: AtomicU64::new(0),
            reserved: [const { AtomicU64::new(0) }; 5],
            slots: [const { AtomicSlot64::zero() }; PROC_SNAPSHOT_MAX_ENTRIES],
        }
    }

    /// Ring 0 single-writer seqlock publication of live process rows.
    #[cold]
    #[inline(never)]
    pub fn publish(
        &self,
        active_slot: u8,
        focused_slot: u8,
        total_ticks: u64,
        entries: &[ProcessSnapshotEntry],
    ) {
        let odd = self.begin_publish();
        let n = entries.len().min(PROC_SNAPSHOT_MAX_ENTRIES);
        for (idx, entry) in entries.iter().take(n).enumerate() {
            self.write_slot_entry(idx, entry);
        }
        self.finish_publish(odd, n as u8, active_slot, focused_slot, total_ticks);
    }

    /// Begin a Ring 0 seqlock write transaction (returns the odd sequence number).
    #[inline]
    pub fn begin_publish(&self) -> u32 {
        let odd = (self.seq.load(Ordering::Relaxed) & !1u32).wrapping_add(1);
        self.seq.store(odd, Ordering::Release);
        odd
    }

    /// Write a 64-bit `KernelProcessTableSnapshot` slot and update `RuntimeTelemetry`.
    /// Also removes 2 redundant `is_empty()` checks inside `publish_fast_status`.
    pub fn write_slot_words(&self, idx: usize, words: &[u64; 8]) {
        if idx < PROC_SNAPSHOT_MAX_ENTRIES {
            let mut wi = 0usize;
            while wi < 8 {
                self.slots[idx].words[wi].store(words[wi], Ordering::Relaxed);
                wi += 1;
            }
        }
    }

    /// Write one 64-byte process snapshot entry directly into slot `idx` (0 stack staging).
    #[inline(never)]
    pub fn write_slot_entry(&self, idx: usize, entry: &ProcessSnapshotEntry) {
        self.write_slot_words(idx, &entry.to_words());
    }

    /// Complete a Ring 0 seqlock write transaction, publishing header counters and even `seq`.
    /// Stores up to `16` (`PROC_SNAPSHOT_EXT_ENTRIES`) so Ring 1 reads extended Domain B slots
    /// while Domain A callers clamp safely to `PROC_SNAPSHOT_MAX_ENTRIES`.
    #[inline]
    pub fn finish_publish(
        &self,
        odd_seq: u32,
        entry_count: u8,
        active_slot: u8,
        focused_slot: u8,
        total_ticks: u64,
    ) {
        let n = usize::from(entry_count).min(crate::proc_snapshot_ext::PROC_SNAPSHOT_EXT_ENTRIES);
        self.entry_count.store(n as u32, Ordering::Relaxed);
        self.active_slot
            .store(u32::from(active_slot), Ordering::Relaxed);
        self.focused_slot
            .store(u32::from(focused_slot), Ordering::Relaxed);
        self.total_ticks.store(total_ticks, Ordering::Relaxed);
        self.seq.store(odd_seq.wrapping_add(1), Ordering::Release);
    }

    #[inline]
    pub(crate) fn seq_acquire(&self) -> u32 {
        self.seq.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn read_header_relaxed(&self) -> (usize, u8, u8, u64) {
        (
            self.entry_count.load(Ordering::Relaxed) as usize,
            self.active_slot.load(Ordering::Relaxed) as u8,
            self.focused_slot.load(Ordering::Relaxed) as u8,
            self.total_ticks.load(Ordering::Relaxed),
        )
    }

    #[inline]
    pub(crate) fn read_base_slot_relaxed(&self, idx: usize) -> ProcessSnapshotEntry {
        let mut words = [0u64; 8];
        let mut wi = 0usize;
        while wi < 8 {
            words[wi] = self.slots[idx].words[wi].load(Ordering::Relaxed);
            wi += 1;
        }
        ProcessSnapshotEntry::from_words(words)
    }

    /// Zero-syscall bounded seqlock reader directly into `dst` (zero 536 B stack return copy).
    #[must_use]
    pub fn read_consistent_into(&self, dst: &mut ProcessTableView) -> bool {
        for _ in 0..4 {
            let s0 = self.seq.load(Ordering::Acquire);
            if s0 == 0 || (s0 & 1) != 0 {
                if s0 == 0 {
                    return false;
                }
                core::hint::spin_loop();
                continue;
            }
            let count =
                (self.entry_count.load(Ordering::Relaxed) as usize).min(PROC_SNAPSHOT_MAX_ENTRIES);
            let active = self.active_slot.load(Ordering::Relaxed) as u8;
            let focused = self.focused_slot.load(Ordering::Relaxed) as u8;
            let ticks = self.total_ticks.load(Ordering::Relaxed);
            let mut tmp = [ProcessSnapshotEntry::EMPTY; PROC_SNAPSHOT_MAX_ENTRIES];
            let mut idx = 0usize;
            while idx < count {
                let mut words = [0u64; 8];
                let mut wi = 0usize;
                while wi < 8 {
                    words[wi] = self.slots[idx].words[wi].load(Ordering::Relaxed);
                    wi += 1;
                }
                tmp[idx] = ProcessSnapshotEntry::from_words(words);
                idx += 1;
            }
            let s1 = self.seq.load(Ordering::Acquire);
            if s0 == s1 {
                dst.seq = s0;
                dst.entry_count = count as u8;
                dst.active_slot = active;
                dst.focused_slot = focused;
                dst.total_ticks = ticks;
                dst.entries = tmp;
                return true;
            }
        }
        false
    }

    /// Zero-syscall bounded seqlock reader usable from hardware-RO Ring 1/Ring 2 pages.
    #[must_use]
    pub fn read_consistent(&self) -> Option<ProcessTableView> {
        let mut out = ProcessTableView::EMPTY;
        self.read_consistent_into(&mut out).then_some(out)
    }
}

// ── Consolidated Submodule: `addressing` ─────────────────────────────────────
/// Strict V2 global object reference and zero-PTY diagnostic frame (64 B each).
pub mod addressing {
    use crate::cap_obj::rights_mask_allowed_for_kind;
    use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
    use crate::constants::{ABI_DIAG_MAGIC, ABI_GLOBAL_OBJ_MAGIC, ABI_VERSION, KERN_OBJ_KIND_MAX};
    use crate::error::KernelErrorCode;

    /// 64 B global object reference (replaces POSIX fd with capability binding).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GlobalObjectRef {
        pub magic: u32,
        pub abi_version: u16,
        pub object_kind: u16,
        pub domain_id: u32,
        pub namespace_epoch: u32,
        pub cap_id: u32,
        pub cap_generation: u32,
        pub access_rights: u32,
        pub flags: u32,
        pub byte_offset: u64,
        pub byte_len: u64,
        pub uri_sha256_prefix: [u8; 8],
        pub crc32c: u32,
        pub reserved0: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<GlobalObjectRef>() == 64);
        assert!(core::mem::align_of::<GlobalObjectRef>() == 8);
        assert!(core::mem::offset_of!(GlobalObjectRef, crc32c) == 56);
    };

    impl GlobalObjectRef {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 64] {
            let mut out = [0u8; 64];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.object_kind.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.domain_id.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.namespace_epoch.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.cap_id.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.cap_generation.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.access_rights.to_le_bytes());
            let _ = write_bytes(&mut out, 28, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.byte_offset.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.byte_len.to_le_bytes());
            let _ = write_bytes(&mut out, 48, &self.uri_sha256_prefix);
            let _ = write_bytes(&mut out, 60, &self.reserved0.to_le_bytes());
            let crc = crc32c_abi(&out[..56]);
            let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
            let mut uri_sha256_prefix = [0u8; 8];
            let _ = write_bytes(&mut uri_sha256_prefix, 0, &buf[48..56]);
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                object_kind: read_u16_le(buf, 6),
                domain_id: read_u32_le(buf, 8),
                namespace_epoch: read_u32_le(buf, 12),
                cap_id: read_u32_le(buf, 16),
                cap_generation: read_u32_le(buf, 20),
                access_rights: read_u32_le(buf, 24),
                flags: read_u32_le(buf, 28),
                byte_offset: read_u64_le(buf, 32),
                byte_len: read_u64_le(buf, 40),
                uri_sha256_prefix,
                crc32c: read_u32_le(buf, 56),
                reserved0: read_u32_le(buf, 60),
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_GLOBAL_OBJ_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.object_kind == 0 || self.object_kind > KERN_OBJ_KIND_MAX {
                return Err(KernelErrorCode::InvalidObjectKind);
            }
            let Some(allowed) = rights_mask_allowed_for_kind(self.object_kind) else {
                return Err(KernelErrorCode::InvalidObjectKind);
            };
            if self.cap_id == 0 || self.cap_generation == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.access_rights == 0 || (self.access_rights & !allowed) != 0 {
                return Err(KernelErrorCode::InvalidRights);
            }
            if self.flags != 0 || self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if self.byte_offset.checked_add(self.byte_len).is_none() {
                return Err(KernelErrorCode::InvalidLength);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..56]) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 64 B zero-PTY diagnostic frame (domain/opcode/epoch stamped by kernel).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DiagFrame {
        pub magic: u32,
        pub abi_version: u16,
        pub domain_id: u16,
        pub severity: u8,
        pub flags: u8,
        pub event_code: u16,
        pub op_code: u16,
        pub reserved0: u16,
        pub session_badge: u64,
        pub policy_epoch: u64,
        pub detail_hash_prefix: [u8; 24],
        pub crc32c: u32,
        pub reserved1: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<DiagFrame>() == 64);
        assert!(core::mem::align_of::<DiagFrame>() == 8);
        assert!(core::mem::offset_of!(DiagFrame, crc32c) == 56);
    };

    impl DiagFrame {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 64] {
            let mut out = [0u8; 64];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.domain_id.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &[self.severity, self.flags]);
            let _ = write_bytes(&mut out, 10, &self.event_code.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.op_code.to_le_bytes());
            let _ = write_bytes(&mut out, 14, &self.reserved0.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.session_badge.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.policy_epoch.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.detail_hash_prefix);
            let _ = write_bytes(&mut out, 60, &self.reserved1.to_le_bytes());
            let crc = crc32c_abi(&out[..56]);
            let _ = write_bytes(&mut out, 56, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
            let mut detail_hash_prefix = [0u8; 24];
            let _ = write_bytes(&mut detail_hash_prefix, 0, &buf[32..56]);
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                domain_id: read_u16_le(buf, 6),
                severity: *buf.get(8).unwrap_or(&0),
                flags: *buf.get(9).unwrap_or(&0),
                event_code: read_u16_le(buf, 10),
                op_code: read_u16_le(buf, 12),
                reserved0: read_u16_le(buf, 14),
                session_badge: read_u64_le(buf, 16),
                policy_epoch: read_u64_le(buf, 24),
                detail_hash_prefix,
                crc32c: read_u32_le(buf, 56),
                reserved1: read_u32_le(buf, 60),
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_DIAG_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.domain_id == 0 || self.event_code == 0 || self.severity > 3 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.flags != 0 || self.reserved0 != 0 || self.reserved1 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..56]) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }
}
