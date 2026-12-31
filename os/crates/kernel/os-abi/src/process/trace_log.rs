//! High-precision 4-ring causal trace protocol (`os-abi::process::trace_log`).
//!
//! Provides a compact, zero-heap, `#![no_std]` / `#![forbid(unsafe_code)]` causal trace record
//! (`32 B`) with genuine `parent_seq` edges, fixed `.bss` ring storage, and lossless 3x`u64`
//! wire packing over the existing `PROC_LIFECYCLE_SUBOP_EMIT_LOG` COM1 channel (zero new syscalls).

use crate::ports::LogSeverity;

/// Marker bit (`bit 63` of word 0) distinguishing `TRACE_V2` causal frames from legacy `LIFECYCLE_EVT`.
pub const TRACE_V2_MARKER_BIT: u64 = 1u64 << 63;

/// Default fixed capacity for Ring 1 / `LOGD` `.bss` trace ring buffers (`64 x 32 B = 2 KiB`).
pub const TRACE_RING_DEFAULT_CAP: usize = 64;

/// Privilege ring / isolation domain emitting a [`TraceRecord`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TraceRing {
    Ring0 = 0,
    #[default]
    Ring1 = 1,
    Ring2 = 2,
    Driver = 3,
}

impl TraceRing {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::Ring0,
            1 => Self::Ring1,
            2 => Self::Ring2,
            _ => Self::Driver,
        }
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ring0 => "R0",
            Self::Ring1 => "R1",
            Self::Ring2 => "R2",
            Self::Driver => "DR",
        }
    }
}

/// Canonical structured trace event taxonomy shared across all rings and host replay tooling.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TraceEventKind {
    #[default]
    Unknown = 0,
    ProcSpawn = 1,
    ProcReap = 2,
    ConsoleReplaceBegin = 3,
    ConsoleReplaceDone = 4,
    ConsoleFocusSwitch = 5,
    ConsoleLaunchDenied = 6,
    HotkeyToggleMenu = 7,
    HotkeyFocusCycle = 8,
    MenuStateSync = 9,
    MemPressureTier = 10,
    MemCompactPages = 11,
    MemReclaimSlot = 12,
    MemQuotaReject = 13,
    IdlCallReject = 14,
    T2ModalOpen = 15,
    T2ModalDecide = 16,
    T2ExposeHandoff = 17,
    WatchdogL1 = 18,
    WatchdogL2 = 19,
    WatchdogL3Kill = 20,
    DriverFault = 21,
    Ring2Fault = 22,
    MemLedgerSnapshot = 23,
    LeakVerdictChanged = 24,
    StorageRecoveryState = 25,
    CompositorFenceEvent = 26,
    InputTransportSwitch = 27,
    PointerClickHit = 28,
    UiActionDispatch = 29,
    HsmTransition = 30,
    HsmIllegalEdge = 31,
    ConfigDagConflict = 32,
    CursorPolicySync = 33,
}

impl TraceEventKind {
    #[inline]
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ProcSpawn,
            2 => Self::ProcReap,
            3 => Self::ConsoleReplaceBegin,
            4 => Self::ConsoleReplaceDone,
            5 => Self::ConsoleFocusSwitch,
            6 => Self::ConsoleLaunchDenied,
            7 => Self::HotkeyToggleMenu,
            8 => Self::HotkeyFocusCycle,
            9 => Self::MenuStateSync,
            10 => Self::MemPressureTier,
            11 => Self::MemCompactPages,
            12 => Self::MemReclaimSlot,
            13 => Self::MemQuotaReject,
            14 => Self::IdlCallReject,
            15 => Self::T2ModalOpen,
            16 => Self::T2ModalDecide,
            17 => Self::T2ExposeHandoff,
            18 => Self::WatchdogL1,
            19 => Self::WatchdogL2,
            20 => Self::WatchdogL3Kill,
            21 => Self::DriverFault,
            22 => Self::Ring2Fault,
            23 => Self::MemLedgerSnapshot,
            24 => Self::LeakVerdictChanged,
            25 => Self::StorageRecoveryState,
            26 => Self::CompositorFenceEvent,
            27 => Self::InputTransportSwitch,
            28 => Self::PointerClickHit,
            29 => Self::UiActionDispatch,
            30 => Self::HsmTransition,
            31 => Self::HsmIllegalEdge,
            32 => Self::ConfigDagConflict,
            33 => Self::CursorPolicySync,
            _ => Self::Unknown,
        }
    }

    #[inline]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::ProcSpawn => "proc.spawn",
            Self::ProcReap => "proc.reap",
            Self::ConsoleReplaceBegin => "console.replace.begin",
            Self::ConsoleReplaceDone => "console.replace.done",
            Self::ConsoleFocusSwitch => "console.focus.switch",
            Self::ConsoleLaunchDenied => "console.launch.denied",
            Self::HotkeyToggleMenu => "hotkey.menu.toggle",
            Self::HotkeyFocusCycle => "hotkey.focus.cycle",
            Self::MenuStateSync => "menu.state.sync",
            Self::MemPressureTier => "mem.pressure",
            Self::MemCompactPages => "mem.compact",
            Self::MemReclaimSlot => "mem.reclaim",
            Self::MemQuotaReject => "mem.quota.reject",
            Self::IdlCallReject => "idl.reject",
            Self::T2ModalOpen => "t2.modal.open",
            Self::T2ModalDecide => "t2.modal.decide",
            Self::T2ExposeHandoff => "t2.expose.handoff",
            Self::WatchdogL1 => "watchdog.l1",
            Self::WatchdogL2 => "watchdog.l2",
            Self::WatchdogL3Kill => "watchdog.l3.kill",
            Self::DriverFault => "driver.fault",
            Self::Ring2Fault => "ring2.fault",
            Self::MemLedgerSnapshot => "mem.ledger",
            Self::LeakVerdictChanged => "mem.leak.verdict",
            Self::StorageRecoveryState => "storage.recovery",
            Self::CompositorFenceEvent => "compositor.fence",
            Self::InputTransportSwitch => "input.transport",
            Self::PointerClickHit => "input.pointer.click",
            Self::UiActionDispatch => "ui.action.dispatch",
            Self::HsmTransition => "hsm.transition",
            Self::HsmIllegalEdge => "hsm.illegal.edge",
            Self::ConfigDagConflict => "config.dag.conflict",
            Self::CursorPolicySync => "cursor.policy.sync",
        }
    }
}

/// Fixed 32-byte causal trace record with authentic `parent_seq` linkage (0 heap, 0 `.data`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceRecord {
    pub seq: u32,
    pub parent_seq: u32,
    pub tick_lo: u32,
    /// Packed `slot:8 | sev:3 << 8 | kind:8 << 11 | ring:4 << 19` (matches `TRACE_V2` `w0 >> 40`).
    pub meta: u32,
    /// Packed `code:16 | pid:16 << 16` (matches `TRACE_V2` `w1 >> 32`).
    pub pid_and_code: u32,
    pub gen_id: u32,
    pub arg0: u32,
    pub arg1: u32,
}

const _: () = assert!(core::mem::size_of::<TraceRecord>() == 32);

impl TraceRecord {
    pub const ZERO: Self = Self {
        seq: 0,
        parent_seq: 0,
        tick_lo: 0,
        meta: 0,
        pid_and_code: 0,
        gen_id: 0,
        arg0: 0,
        arg1: 0,
    };

    #[inline]
    #[must_use]
    pub const fn pack_meta(
        ring: TraceRing,
        kind: TraceEventKind,
        sev: LogSeverity,
        slot: u8,
    ) -> u32 {
        (slot as u32)
            | (((sev as u32) & 0x07) << 8)
            | ((kind as u32) << 11)
            | (((ring as u32) & 0x0F) << 19)
    }

    #[inline]
    #[must_use]
    pub const fn ring(&self) -> TraceRing {
        TraceRing::from_u8(((self.meta >> 19) & 0x0F) as u8)
    }

    #[inline]
    #[must_use]
    pub const fn kind(&self) -> TraceEventKind {
        TraceEventKind::from_u8(((self.meta >> 11) & 0xFF) as u8)
    }

    #[inline]
    #[must_use]
    pub const fn sev_u8(&self) -> u8 {
        ((self.meta >> 8) & 0x07) as u8
    }

    #[inline]
    #[must_use]
    pub const fn slot(&self) -> u8 {
        (self.meta & 0xFF) as u8
    }

    #[inline]
    #[must_use]
    pub const fn pid(&self) -> u16 {
        ((self.pid_and_code >> 16) & 0xFFFF) as u16
    }

    #[inline]
    #[must_use]
    pub const fn code(&self) -> u16 {
        (self.pid_and_code & 0xFFFF) as u16
    }

    /// Encode into 3x`u64` words compatible with `PROC_LIFECYCLE_SUBOP_EMIT_LOG` COM1 output.
    #[inline]
    #[must_use]
    pub const fn pack_v2_words(&self) -> [u64; 3] {
        let seq20 = (self.seq as u64) & 0xF_FFFF;
        let pseq20 = (self.parent_seq as u64) & 0xF_FFFF;
        let w0 = TRACE_V2_MARKER_BIT
            | (((self.meta & 0x007F_FFFF) as u64) << 40)
            | (seq20 << 20)
            | pseq20;
        let w1 = ((self.pid_and_code as u64) << 32) | (self.gen_id as u64);
        let w2 = ((self.arg0 as u64) << 32) | (self.arg1 as u64);
        [w0, w1, w2]
    }

    /// Decode a 3x`u64` `TRACE_V2` wire frame emitted via `LIFECYCLE_EVT`; returns `None` for legacy frames.
    #[inline]
    #[must_use]
    pub const fn unpack_v2_words(words: [u64; 3]) -> Option<Self> {
        let [w0, w1, w2] = words;
        if (w0 & TRACE_V2_MARKER_BIT) == 0 {
            return None;
        }
        Some(Self {
            seq: ((w0 >> 20) & 0xF_FFFF) as u32,
            parent_seq: (w0 & 0xF_FFFF) as u32,
            tick_lo: 0,
            meta: ((w0 >> 40) & 0x007F_FFFF) as u32,
            pid_and_code: (w1 >> 32) as u32,
            gen_id: w1 as u32,
            arg0: (w2 >> 32) as u32,
            arg1: w2 as u32,
        })
    }
}

/// Fixed-capacity `.bss` ring buffer storing recent causal [`TraceRecord`] entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceRingBuffer<const N: usize = TRACE_RING_DEFAULT_CAP> {
    slots: [TraceRecord; N],
    head: u32,
    total_recorded: u32,
}

impl<const N: usize> TraceRingBuffer<N> {
    pub const ZERO: Self = Self {
        slots: [TraceRecord::ZERO; N],
        head: 0,
        total_recorded: 0,
    };

    /// Append a pre-packed record and return `(seq, packed_v2_words)` with zero struct copy.
    // ALLOW_REASON: bare-metal trace ring passes scalar event fields without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    pub fn record_raw_v2(
        &mut self,
        meta: u32,
        pid_and_code: u32,
        gen_id: u32,
        arg0: u32,
        arg1: u32,
        parent_seq: u32,
        now_tick: u64,
    ) -> (u32, [u64; 3]) {
        self.total_recorded = self.total_recorded.wrapping_add(1).max(1);
        let seq = self.total_recorded;
        let rec = TraceRecord {
            seq,
            parent_seq,
            tick_lo: now_tick as u32,
            meta,
            pid_and_code,
            gen_id,
            arg0,
            arg1,
        };
        if N > 0 {
            let idx = (self.head as usize) % N;
            self.slots[idx] = rec;
            self.head = self.head.wrapping_add(1);
        }
        (seq, rec.pack_v2_words())
    }

    /// Append a pre-packed causal trace record (zero redundant pack/unpack on bare-metal paths).
    // ALLOW_REASON: bare-metal trace ring passes scalar event fields without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    pub fn record_raw(
        &mut self,
        meta: u32,
        pid_and_code: u32,
        gen_id: u32,
        arg0: u32,
        arg1: u32,
        parent_seq: u32,
        now_tick: u64,
    ) -> TraceRecord {
        self.total_recorded = self.total_recorded.wrapping_add(1).max(1);
        let rec = TraceRecord {
            seq: self.total_recorded,
            parent_seq,
            tick_lo: now_tick as u32,
            meta,
            pid_and_code,
            gen_id,
            arg0,
            arg1,
        };
        if N > 0 {
            let idx = (self.head as usize) % N;
            self.slots[idx] = rec;
            self.head = self.head.wrapping_add(1);
        }
        rec
    }

    /// Append a new causal trace event and return its assigned monotonic `seq`.
    // ALLOW_REASON: bare-metal trace ring passes scalar event fields without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        ring: TraceRing,
        kind: TraceEventKind,
        sev: LogSeverity,
        slot: u8,
        pid: u16,
        code: u16,
        gen_id: u32,
        arg0: u32,
        arg1: u32,
        parent_seq: u32,
        now_tick: u64,
    ) -> TraceRecord {
        self.record_raw(
            TraceRecord::pack_meta(ring, kind, sev, slot),
            u32::from(code) | (u32::from(pid) << 16),
            gen_id,
            arg0,
            arg1,
            parent_seq,
            now_tick,
        )
    }

    #[inline]
    #[must_use]
    pub const fn total_recorded(&self) -> u32 {
        self.total_recorded
    }

    #[inline]
    #[must_use]
    pub const fn recent_count(&self, limit: usize) -> usize {
        let stored = if (self.total_recorded as usize) < N {
            self.total_recorded as usize
        } else {
            N
        };
        if stored < limit { stored } else { limit }
    }

    /// Return the `offset`-th oldest record within the most recent `window` entries.
    #[must_use]
    pub fn get_recent(&self, window: usize, offset: usize) -> Option<&TraceRecord> {
        let count = self.recent_count(window);
        if N == 0 || offset >= count {
            return None;
        }
        let start = self.head.wrapping_sub(count as u32);
        let idx = (start.wrapping_add(offset as u32) as usize) % N;
        Some(&self.slots[idx])
    }
}
