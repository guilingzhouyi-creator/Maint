//! Zero-heap `LogDaemonDigest` wire codec and `(origin_id, boot_gen, stream_gen, src_seq)`
//! causal sequence isolation map (`os-logd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::codec::write_bytes;

/// Compact 32-byte zero-heap health snapshot exported by [`crate::LogDaemonService`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogDaemonDigest {
    pub trace_total: u32,
    pub dag_total: u32,
    pub anomaly_count: u32,
    pub pending_flush_anomalies: u32,
    pub normal_evicted: u64,
    pub service_ticks: u64,
}

const _: () = assert!(core::mem::size_of::<LogDaemonDigest>() == 32);

impl LogDaemonDigest {
    /// Encode this 32-byte digest into canonical little-endian bytes (zero `unsafe`).
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let _ = write_bytes(&mut out, 0, &self.trace_total.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.dag_total.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.anomaly_count.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.pending_flush_anomalies.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.normal_evicted.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.service_ticks.to_le_bytes());
        out
    }

    /// Decode a canonical 32-byte digest from `DaemonReplyFrame::digest`.
    #[must_use]
    pub const fn from_le_bytes(b: &[u8; 32]) -> Self {
        Self {
            trace_total: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            dag_total: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            anomaly_count: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            pending_flush_anomalies: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            normal_evicted: u64::from_le_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
            service_ticks: u64::from_le_bytes([
                b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31],
            ]),
        }
    }
}

/// Fixed-capacity zero-heap mapping from `(origin_id, boot_gen, stream_gen, src_seq)` to local `LOGD` seq.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SourceSeqSlot {
    origin_id: u8,
    reserved: u8,
    boot_gen: u16,
    stream_gen: u16,
    reserved2: u16,
    src_seq: u32,
    local_seq: u32,
}

impl SourceSeqSlot {
    const EMPTY: Self = Self {
        origin_id: 0,
        reserved: 0,
        boot_gen: 0,
        stream_gen: 0,
        reserved2: 0,
        src_seq: 0,
        local_seq: 0,
    };
}

/// Zero-heap ring map isolating remote `GOS1` sequence namespaces by `(origin_id, boot_gen, stream_gen)`.
pub struct SourceSeqMap<const CAP: usize = 128> {
    slots: [SourceSeqSlot; CAP],
    cursor: usize,
}

impl<const CAP: usize> SourceSeqMap<CAP> {
    pub const ZERO: Self = Self {
        slots: [SourceSeqSlot::EMPTY; CAP],
        cursor: 0,
    };

    #[must_use]
    pub fn lookup(
        &self,
        origin_id: u8,
        boot_gen: u16,
        stream_gen: u16,
        src_seq: u32,
    ) -> Option<u32> {
        if src_seq == 0 {
            return None;
        }
        let mut i = 0usize;
        while i < CAP {
            let s = self.slots[i];
            if s.local_seq != 0
                && s.origin_id == origin_id
                && s.boot_gen == boot_gen
                && s.stream_gen == stream_gen
                && s.src_seq == src_seq
            {
                return Some(s.local_seq);
            }
            i += 1;
        }
        None
    }

    pub fn insert(
        &mut self,
        origin_id: u8,
        boot_gen: u16,
        stream_gen: u16,
        src_seq: u32,
        local_seq: u32,
    ) {
        if CAP == 0 || src_seq == 0 || local_seq == 0 {
            return;
        }
        let mut i = 0usize;
        while i < CAP {
            let s = &mut self.slots[i];
            if s.local_seq != 0
                && s.origin_id == origin_id
                && s.boot_gen == boot_gen
                && s.stream_gen == stream_gen
                && s.src_seq == src_seq
            {
                s.local_seq = local_seq;
                return;
            }
            i += 1;
        }
        let idx = self.cursor % CAP;
        self.slots[idx] = SourceSeqSlot {
            origin_id,
            reserved: 0,
            boot_gen,
            stream_gen,
            reserved2: 0,
            src_seq,
            local_seq,
        };
        self.cursor = (idx + 1) % CAP;
    }
}
