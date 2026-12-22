//! 576-byte bounded lock-free Domain A diagnostic ring (`RescueDiagnosticRing`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 heap).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::rescue_diag::{RESCUE_DIAG_RING_SLOTS, RescueDiagnosticRecord};

#[repr(C, align(64))]
struct AtomicDiagSlot {
    words: [AtomicU64; 8],
}

impl AtomicDiagSlot {
    const fn zero() -> Self {
        Self {
            words: [const { AtomicU64::new(0) }; 8],
        }
    }
}

/// 576-byte bounded ring buffer of 8 structured CRC32C-sealed diagnostic records in Domain A.
#[repr(C, align(64))]
pub struct RescueDiagnosticRing {
    write_seq: AtomicU32,
    overflow_count: AtomicU32,
    last_err_code: AtomicU32,
    last_layer_class: AtomicU32,
    last_tick: AtomicU64,
    reserved: [AtomicU64; 5],
    slots: [AtomicDiagSlot; RESCUE_DIAG_RING_SLOTS],
}

const _: () = {
    assert!(core::mem::size_of::<RescueDiagnosticRing>() == 576);
    assert!(core::mem::align_of::<RescueDiagnosticRing>() == 64);
};

impl Default for RescueDiagnosticRing {
    fn default() -> Self {
        Self::new()
    }
}

impl RescueDiagnosticRing {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            write_seq: AtomicU32::new(0),
            overflow_count: AtomicU32::new(0),
            last_err_code: AtomicU32::new(0),
            last_layer_class: AtomicU32::new(0),
            last_tick: AtomicU64::new(0),
            reserved: [const { AtomicU64::new(0) }; 5],
            slots: [const { AtomicDiagSlot::zero() }; RESCUE_DIAG_RING_SLOTS],
        }
    }

    /// Append a structured diagnostic record, assigning monotonic `seq` and sealing CRC32C.
    pub fn push_record(&self, mut rec: RescueDiagnosticRecord) -> RescueDiagnosticRecord {
        let next_seq = self
            .write_seq
            .load(Ordering::Relaxed)
            .wrapping_add(1)
            .max(1);
        rec.seq = next_seq;
        let sealed = rec.seal();
        let slot_idx = ((next_seq - 1) as usize) & (RESCUE_DIAG_RING_SLOTS - 1);
        let words = sealed.to_words();
        for (wi, &val) in words.iter().enumerate() {
            self.slots[slot_idx].words[wi].store(val, Ordering::Relaxed);
        }
        if next_seq > RESCUE_DIAG_RING_SLOTS as u32 {
            self.overflow_count.fetch_add(1, Ordering::Relaxed);
        }
        self.last_err_code
            .store(u32::from(sealed.err_code), Ordering::Relaxed);
        self.last_layer_class.store(
            u32::from(sealed.layer) | (u32::from(sealed.diag_class) << 8),
            Ordering::Relaxed,
        );
        self.last_tick.store(sealed.tick, Ordering::Relaxed);
        self.write_seq.store(next_seq, Ordering::Release);
        sealed
    }

    #[must_use]
    pub fn total_written(&self) -> u32 {
        self.write_seq.load(Ordering::Acquire)
    }

    /// Snapshot up to `out.len()` latest valid records (newest first) with zero syscalls.
    pub fn snapshot_latest(&self, out: &mut [RescueDiagnosticRecord]) -> usize {
        let total = self.write_seq.load(Ordering::Acquire);
        if total == 0 || out.is_empty() {
            return 0;
        }
        let avail = (total as usize).min(RESCUE_DIAG_RING_SLOTS);
        let want = avail.min(out.len());
        let mut written = 0usize;
        for back in 0..want {
            let seq = total.wrapping_sub(back as u32);
            let slot_idx = (seq.wrapping_sub(1) as usize) & (RESCUE_DIAG_RING_SLOTS - 1);
            let mut words = [0u64; 8];
            for (wi, w) in words.iter_mut().enumerate() {
                *w = self.slots[slot_idx].words[wi].load(Ordering::Acquire);
            }
            let rec = RescueDiagnosticRecord::from_words(words);
            if rec.validate() {
                out[written] = rec;
                written += 1;
            }
        }
        written
    }
}
