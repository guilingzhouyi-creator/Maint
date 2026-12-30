//! Extended Ring 0 -> Ring 1 16-slot process snapshot tail (`KernelProcessTableExtSlots`,
//! `ProcessTableView16`, 512 B @ Domain B `5312..5824`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Shares the authoritative seqlock header in Domain A [`crate::proc_snapshot::KernelProcessTableSnapshot`]
//! so Ring 1 `proc.list` and `svc.list` observe up to `16` concurrent units (`0..16`) with `+0 B` extra RAM.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::proc_snapshot::{
    KernelProcessTableSnapshot, PROC_SNAPSHOT_MAX_ENTRIES, ProcessSnapshotEntry, ProcessTableView,
};

/// Extended live process table capacity covering all 16 CPL3/kernel units (`0..16`).
pub const PROC_SNAPSHOT_EXT_ENTRIES: usize = 16;

#[repr(C, align(64))]
struct AtomicExtSlot64 {
    words: [AtomicU64; 8],
}

impl AtomicExtSlot64 {
    const fn zero() -> Self {
        Self {
            words: [const { AtomicU64::new(0) }; 8],
        }
    }
}

/// 512-byte extension holding process snapshot entries `8..16` in Domain B Page 1 (`R0:RW | R1:RW | R2:UNMAPPED`).
#[repr(C, align(64))]
pub struct KernelProcessTableExtSlots {
    slots: [AtomicExtSlot64; PROC_SNAPSHOT_EXT_ENTRIES - PROC_SNAPSHOT_MAX_ENTRIES],
}

const _: () = {
    assert!(core::mem::size_of::<KernelProcessTableExtSlots>() == 512);
    assert!(core::mem::align_of::<KernelProcessTableExtSlots>() == 64);
};

impl Default for KernelProcessTableExtSlots {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelProcessTableExtSlots {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicExtSlot64::zero() };
                PROC_SNAPSHOT_EXT_ENTRIES - PROC_SNAPSHOT_MAX_ENTRIES],
        }
    }

    /// Write raw 64-byte slot words into extension slot `ext_idx` (`0..8`, corresponding to global `8..16`).
    pub fn write_ext_slot_words(&self, ext_idx: usize, words: &[u64; 8]) {
        if let Some(slot) = self.slots.get(ext_idx) {
            let mut wi = 0usize;
            while wi < 8 {
                slot.words[wi].store(words[wi], Ordering::Relaxed);
                wi += 1;
            }
        }
    }

    /// Read raw 64-byte slot words from extension slot `ext_idx` (`0..8`).
    #[inline]
    pub(crate) fn read_ext_slot(&self, ext_idx: usize) -> ProcessSnapshotEntry {
        let mut words = [0u64; 8];
        if let Some(slot) = self.slots.get(ext_idx) {
            let mut wi = 0usize;
            while wi < 8 {
                words[wi] = slot.words[wi].load(Ordering::Relaxed);
                wi += 1;
            }
        }
        ProcessSnapshotEntry::from_words(words)
    }
}

/// Consistent 16-entry Ring 1 process snapshot view (`0..8` Domain A + `8..16` Domain B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessTableView16 {
    pub seq: u32,
    pub entry_count: u8,
    pub active_slot: u8,
    pub focused_slot: u8,
    pub total_ticks: u64,
    pub entries: [ProcessSnapshotEntry; PROC_SNAPSHOT_EXT_ENTRIES],
}

impl Default for ProcessTableView16 {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl ProcessTableView16 {
    pub const EMPTY: Self = Self {
        seq: 0,
        entry_count: 0,
        active_slot: 0,
        focused_slot: 0,
        total_ticks: 0,
        entries: [ProcessSnapshotEntry::EMPTY; PROC_SNAPSHOT_EXT_ENTRIES],
    };

    #[must_use]
    pub fn active_entries(&self) -> &[ProcessSnapshotEntry] {
        let n = usize::from(self.entry_count).min(PROC_SNAPSHOT_EXT_ENTRIES);
        &self.entries[..n]
    }
}

impl From<ProcessTableView> for ProcessTableView16 {
    fn from(base: ProcessTableView) -> Self {
        let mut out = Self {
            seq: base.seq,
            entry_count: base.entry_count.min(PROC_SNAPSHOT_MAX_ENTRIES as u8),
            active_slot: base.active_slot,
            focused_slot: base.focused_slot,
            total_ticks: base.total_ticks,
            entries: [ProcessSnapshotEntry::EMPTY; PROC_SNAPSHOT_EXT_ENTRIES],
        };
        let mut i = 0usize;
        while i < PROC_SNAPSHOT_MAX_ENTRIES {
            out.entries[i] = base.entries[i];
            i += 1;
        }
        out
    }
}

/// Write global snapshot slot `idx` (`0..16`) across Domain A base (`0..8`) and optional Domain B ext (`8..16`).
pub fn write_slot_words_16(
    base: &KernelProcessTableSnapshot,
    ext: Option<&KernelProcessTableExtSlots>,
    idx: usize,
    words: &[u64; 8],
) {
    if idx < PROC_SNAPSHOT_MAX_ENTRIES {
        base.write_slot_words(idx, words);
    } else if let Some(e) = ext {
        e.write_ext_slot_words(idx - PROC_SNAPSHOT_MAX_ENTRIES, words);
    }
}

/// Tear-free Ring 1 seqlock reader collecting all `0..16` entries into `dst`.
#[must_use]
pub fn read_consistent_into_16(
    base: &KernelProcessTableSnapshot,
    ext: &KernelProcessTableExtSlots,
    dst: &mut ProcessTableView16,
) -> bool {
    for _ in 0..4 {
        let s0 = base.seq_acquire();
        if s0 == 0 || (s0 & 1) != 0 {
            if s0 == 0 {
                return false;
            }
            core::hint::spin_loop();
            continue;
        }
        let (raw_count, active, focused, ticks) = base.read_header_relaxed();
        let count = raw_count.min(PROC_SNAPSHOT_EXT_ENTRIES);
        let mut tmp = [ProcessSnapshotEntry::EMPTY; PROC_SNAPSHOT_EXT_ENTRIES];
        let mut idx = 0usize;
        while idx < count {
            tmp[idx] = if idx < PROC_SNAPSHOT_MAX_ENTRIES {
                base.read_base_slot_relaxed(idx)
            } else {
                ext.read_ext_slot(idx - PROC_SNAPSHOT_MAX_ENTRIES)
            };
            idx += 1;
        }
        let s1 = base.seq_acquire();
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
