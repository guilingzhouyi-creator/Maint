//! Unified 4-ring causal execution trace taxonomy & zero-heap `.bss` ring buffer
//! (`os-abi::process::trace_log`, `#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Stores native [`Gos1ExecEvent`] records directly with full 32-bit `seq` / `parent_seq` /
//! `corr_id` (zero 20-bit truncation, zero legacy V1/V2 text packing) and explicitly separates
//! `overwritten_count`, `last_contiguous_seq`, and `decode_drops` per `TRACE_AND_RECOVERY.md` §1-2.

use crate::ports::LogSeverity;
use crate::process::gos1::Gos1ExecEvent;

/// Default fixed capacity for Ring 1 / `LOGD` `.bss` trace ring buffers (`64 x 52 B = 3,328 B`).
pub const TRACE_RING_DEFAULT_CAP: usize = 64;

/// Privilege ring / isolation domain emitting a [`Gos1ExecEvent`].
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

/// Canonical structured trace event taxonomy shared across all rings and `os-obs`.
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

/// Stored 52-byte ring record uniting `Gos1Header` provenance with full 40-byte `Gos1ExecEvent`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gos1ExecRecord {
    pub tick_lo: u32,
    pub origin_id: u8,
    pub flags: u8,
    pub boot_gen: u16,
    pub stream_gen: u16,
    pub reserved: u16,
    pub event: Gos1ExecEvent,
}

const _: () = assert!(core::mem::size_of::<Gos1ExecRecord>() == 52);

impl Gos1ExecRecord {
    pub const ZERO: Self = Self {
        tick_lo: 0,
        origin_id: 0,
        flags: 0,
        boot_gen: 0,
        stream_gen: 0,
        reserved: 0,
        event: Gos1ExecEvent::ZERO,
    };

    #[inline]
    #[must_use]
    pub const fn ring(&self) -> TraceRing {
        TraceRing::from_u8(self.event.ring)
    }

    #[inline]
    #[must_use]
    pub const fn kind(&self) -> TraceEventKind {
        TraceEventKind::from_u8(self.event.event_kind)
    }
}

/// Fixed-capacity `.bss` ring buffer storing lossless `GOS1` execution records with explicitly
/// separated `overwritten_count`, `last_contiguous_seq`, and `decode_drops` accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceRingBuffer<const N: usize = TRACE_RING_DEFAULT_CAP> {
    slots: [Gos1ExecRecord; N],
    head: u32,
    total_recorded: u32,
    overwritten_count: u32,
    last_contiguous_seq: u32,
    decode_drops: u32,
}

impl<const N: usize> TraceRingBuffer<N> {
    pub const ZERO: Self = Self {
        slots: [Gos1ExecRecord::ZERO; N],
        head: 0,
        total_recorded: 0,
        overwritten_count: 0,
        last_contiguous_seq: 0,
        decode_drops: 0,
    };

    /// Append one pre-populated [`Gos1ExecRecord`] assigning the next monotonic 32-bit `seq`
    /// (unless `assign_seq == false`, preserving caller's sequence).
    pub fn push_record(&mut self, mut rec: Gos1ExecRecord, assign_seq: bool) -> Gos1ExecRecord {
        self.total_recorded = self.total_recorded.wrapping_add(1).max(1);
        if assign_seq {
            rec.event.seq = self.total_recorded;
        }
        if rec.event.seq == self.last_contiguous_seq.wrapping_add(1) {
            self.last_contiguous_seq = rec.event.seq;
        } else if self.last_contiguous_seq == 0 && rec.event.seq == 1 {
            self.last_contiguous_seq = 1;
        }
        if N > 0 {
            if self.overwritten_count > 0 || (self.total_recorded as usize) > N {
                self.overwritten_count = self.overwritten_count.saturating_add(1);
            }
            let idx = (self.head as usize) % N;
            self.slots[idx] = rec;
            self.head = self.head.wrapping_add(1);
        }
        rec
    }

    /// Convenience constructor recording one local execution event with full 32-bit `seq`.
    // ALLOW_REASON: bare-metal trace ring passes scalar event fields without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        ring: TraceRing,
        kind: TraceEventKind,
        sev: LogSeverity,
        origin_id: u8,
        site_id: u16,
        slot: u8,
        pid: u16,
        code: u16,
        gen_id: u32,
        arg0: u32,
        arg1: u32,
        parent_seq: u32,
        corr_id: u32,
        now_tick: u64,
    ) -> Gos1ExecRecord {
        let rec = Gos1ExecRecord {
            tick_lo: now_tick as u32,
            origin_id,
            flags: 0,
            boot_gen: 0,
            stream_gen: 0,
            reserved: 0,
            event: Gos1ExecEvent {
                seq: 0,
                parent_seq,
                corr_id,
                gen_id,
                arg0,
                arg1,
                site_id,
                pid,
                code,
                event_kind: kind as u8,
                slot,
                ring: ring as u8,
                sev: sev as u8,
                drop_epoch_lo: 0,
                frame_or_aux: 0,
            },
        };
        self.push_record(rec, true)
    }

    #[inline]
    pub fn record_decode_drop(&mut self) {
        self.decode_drops = self.decode_drops.saturating_add(1);
    }

    #[inline]
    #[must_use]
    pub const fn total_recorded(&self) -> u32 {
        self.total_recorded
    }

    #[inline]
    #[must_use]
    pub const fn overwritten_count(&self) -> u32 {
        self.overwritten_count
    }

    #[inline]
    #[must_use]
    pub const fn last_contiguous_seq(&self) -> u32 {
        self.last_contiguous_seq
    }

    #[inline]
    #[must_use]
    pub const fn decode_drops(&self) -> u32 {
        self.decode_drops
    }

    #[inline]
    #[must_use]
    pub const fn recent_count(&self, limit: usize) -> usize {
        let stored = if self.overwritten_count == 0 && (self.total_recorded as usize) < N {
            self.total_recorded as usize
        } else {
            N
        };
        if stored < limit { stored } else { limit }
    }

    /// Return the `offset`-th oldest record within the most recent `window` entries.
    #[must_use]
    pub fn get_recent(&self, window: usize, offset: usize) -> Option<&Gos1ExecRecord> {
        let count = self.recent_count(window);
        if N == 0 || offset >= count {
            return None;
        }
        let start = self.head.wrapping_sub(count as u32);
        let idx = (start.wrapping_add(offset as u32) as usize) % N;
        Some(&self.slots[idx])
    }
}
