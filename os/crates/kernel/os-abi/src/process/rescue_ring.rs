//! 576-byte bounded lock-free Domain A diagnostic ring (`RescueDiagnosticRing`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, 0 heap).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::error::KernelErrorCode;
use crate::rescue_diag::{
    RESCUE_DIAG_RING_SLOTS, RESCUE_ERR_PAYLOAD_BYTES, RescueDiagClass, RescueDiagnosticRecord,
    RescueHintCode, RescueLayer,
};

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

    /// Reserve the next monotonic sequence (`>= 1`) for an external pre-sealed write.
    #[inline]
    #[must_use]
    pub fn next_sequence(&self) -> u32 {
        self.write_seq
            .load(Ordering::Relaxed)
            .wrapping_add(1)
            .max(1)
    }

    /// Commit 8 pre-sealed `u64` words (with `seq` & `crc32c` already stamped) into the ring.
    #[cold]
    #[inline(never)]
    pub fn commit_presealed_words(
        &self,
        next_seq: u32,
        err_code: u16,
        layer_class: u32,
        tick: u64,
        words: &[u64; 8],
    ) {
        let slot_idx = ((next_seq - 1) as usize) & (RESCUE_DIAG_RING_SLOTS - 1);
        let mut wi = 0usize;
        while wi < 8 {
            self.slots[slot_idx].words[wi].store(words[wi], Ordering::Relaxed);
            wi += 1;
        }
        if next_seq > RESCUE_DIAG_RING_SLOTS as u32 {
            self.overflow_count.fetch_add(1, Ordering::Relaxed);
        }
        self.last_err_code
            .store(u32::from(err_code), Ordering::Relaxed);
        self.last_layer_class.store(layer_class, Ordering::Relaxed);
        self.last_tick.store(tick, Ordering::Relaxed);
        self.write_seq.store(next_seq, Ordering::Release);
    }

    /// Append a structured diagnostic record, assigning monotonic `seq` and sealing CRC32C.
    #[cold]
    pub fn push_record(&self, mut rec: RescueDiagnosticRecord) -> RescueDiagnosticRecord {
        let next_seq = self.next_sequence();
        rec.seq = next_seq;
        let sealed = rec.seal();
        self.commit_presealed_words(
            next_seq,
            sealed.err_code,
            u32::from(sealed.layer) | (u32::from(sealed.diag_class) << 8),
            sealed.tick,
            &sealed.to_words(),
        );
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

/// 24-byte structured `ReplyErr` payload preserving `err_code` at bytes `0..2`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RescueErrorPayload {
    pub err_code: u16,
    pub layer: u8,
    pub diag_class: u8,
    pub domain_id: u16,
    pub hint_code: u16,
    pub stage_id: u32,
    pub detail_code: u32,
    pub fault_seq: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<RescueErrorPayload>() == RESCUE_ERR_PAYLOAD_BYTES);

impl RescueErrorPayload {
    // ALLOW_REASON: bare-metal zero-heap error frame packs fixed scalar diagnostic fields.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn from_error(
        err: KernelErrorCode,
        layer: RescueLayer,
        diag_class: RescueDiagClass,
        domain_id: u16,
        stage_id: u32,
        detail_code: u32,
        fault_seq: u32,
        hint: RescueHintCode,
    ) -> Self {
        Self {
            err_code: err.as_u16(),
            layer: layer as u8,
            diag_class: diag_class as u8,
            domain_id,
            hint_code: hint as u16,
            stage_id,
            detail_code,
            fault_seq,
            reserved: 0,
        }
    }

    #[must_use]
    pub fn encode_le(&self) -> [u8; RESCUE_ERR_PAYLOAD_BYTES] {
        let mut out = [0u8; RESCUE_ERR_PAYLOAD_BYTES];
        out[0..2].copy_from_slice(&self.err_code.to_le_bytes());
        out[2] = self.layer;
        out[3] = self.diag_class;
        out[4..6].copy_from_slice(&self.domain_id.to_le_bytes());
        out[6..8].copy_from_slice(&self.hint_code.to_le_bytes());
        out[8..12].copy_from_slice(&self.stage_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.detail_code.to_le_bytes());
        out[16..20].copy_from_slice(&self.fault_seq.to_le_bytes());
        out[20..24].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    #[must_use]
    pub fn decode_le(raw: &[u8]) -> Option<Self> {
        if raw.len() < RESCUE_ERR_PAYLOAD_BYTES {
            return None;
        }
        Some(Self {
            err_code: u16::from_le_bytes([raw[0], raw[1]]),
            layer: raw[2],
            diag_class: raw[3],
            domain_id: u16::from_le_bytes([raw[4], raw[5]]),
            hint_code: u16::from_le_bytes([raw[6], raw[7]]),
            stage_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            detail_code: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            fault_seq: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            reserved: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}
