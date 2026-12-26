//! Lock-free Ring 0 -> Ring 1 high-precision diagnostic event ring (`KernelDiagRing<16>`,
//! exact 576 B in Domain B Page 1 at `7552..8128`, `R0:RW | R1:RW | R2:UNMAPPED`, `+0 B` RAM)
//! and compact CRC32C-sealed anomaly persistence codec for `BLKDRV.ELF` (`DIAG_LOG_VAULT_OBJ_ID`).

use core::sync::atomic::{AtomicU32, Ordering};

use crate::codec::crc32c_abi;
use crate::constants::KERN_CONSOLE_SHM_DIAG_RING_OFF;
use crate::ports::{EventLogSinkPort, LogSeverity};
use crate::process::sys_log::{AnomalyLogRecord, DualTierSystemLog};

/// Persistent `BlockPoolStore` CoW object ID for surviving anomaly diagnostics across reboots.
pub const DIAG_LOG_VAULT_OBJ_ID: u64 = 0x1002;
/// Magic header for persisted anomaly vault binary blob (`"DLOG"`).
pub const DIAG_VAULT_MAGIC: [u8; 4] = *b"DLOG";
/// Number of 32-byte event slots in Domain B `KernelDiagRing`.
pub const KERN_DIAG_RING_SLOTS: usize = 16;

/// Site hashes for zero-silent-drop Ring 0 instrumentation.
pub const DIAG_SITE_SURFACE_MODAL_DROP: u32 = 0x5355_0001;
pub const DIAG_SITE_VSPACE_SPAWN_FAIL: u32 = 0x5653_0002;
pub const DIAG_SITE_CPL3_FAULT_CONTAIN: u32 = 0x4350_0003;
pub const DIAG_SITE_ESCALATION_REJECT: u32 = 0x4553_0004;

/// Compact 32-byte diagnostic event emitted by Ring 0 / Tier 1 / Ring 1 / Ring 2.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelDiagEvent {
    pub tsc_tick: u64,
    pub detail_u64: u64,
    pub site_hash: u32,
    pub err_code: u16,
    pub subsystem_id: u16,
    pub pid: u16,
    pub slot_idx: u8,
    /// Low 4 bits = `LogSeverity`, high 4 bits = ring (`0=R0, 1=R1, 2=R2, 3=Drv`).
    pub ring_sev: u8,
    pub flags: u8,
    pub pad: [u8; 3],
}

const _: () = {
    assert!(core::mem::size_of::<KernelDiagEvent>() == 32);
    assert!(core::mem::align_of::<KernelDiagEvent>() == 8);
};

impl KernelDiagEvent {
    pub const EMPTY: Self = Self {
        tsc_tick: 0,
        detail_u64: 0,
        site_hash: 0,
        err_code: 0,
        subsystem_id: 0,
        pid: 0,
        slot_idx: 0,
        ring_sev: 0,
        flags: 0,
        pad: [0; 3],
    };

    #[inline]
    #[must_use]
    pub const fn pack_ring_sev(ring: u8, sev: LogSeverity) -> u8 {
        ((ring & 0x0F) << 4) | ((sev as u8) & 0x0F)
    }

    #[inline]
    #[must_use]
    pub const fn severity(&self) -> LogSeverity {
        match self.ring_sev & 0x0F {
            0 => LogSeverity::Trace,
            1 => LogSeverity::Debug,
            2 => LogSeverity::Info,
            3 => LogSeverity::Warn,
            4 => LogSeverity::Error,
            5 => LogSeverity::Critical,
            _ => LogSeverity::Fatal,
        }
    }
}

/// 576-byte lock-free SPSC diagnostic ring inside Domain B Page 1 (`7552..8128`, `R2:UNMAPPED`).
#[repr(C, align(64))]
pub struct KernelDiagRing<const N: usize = KERN_DIAG_RING_SLOTS> {
    prod_head: AtomicU32,
    cons_tail: AtomicU32,
    dropped: AtomicU32,
    reserved: [u32; 13],
    slots: [KernelDiagEvent; N],
}

const _: () = {
    assert!(core::mem::size_of::<KernelDiagRing<KERN_DIAG_RING_SLOTS>>() == 576);
    assert!(core::mem::align_of::<KernelDiagRing<KERN_DIAG_RING_SLOTS>>() == 64);
    assert!(KERN_CONSOLE_SHM_DIAG_RING_OFF + 576 <= 8_192);
};

impl<const N: usize> Default for KernelDiagRing<N> {
    fn default() -> Self {
        Self::new_zeroed()
    }
}

impl<const N: usize> KernelDiagRing<N> {
    #[must_use]
    pub const fn new_zeroed() -> Self {
        Self {
            prod_head: AtomicU32::new(0),
            cons_tail: AtomicU32::new(0),
            dropped: AtomicU32::new(0),
            reserved: [0; 13],
            slots: [KernelDiagEvent::EMPTY; N],
        }
    }

    /// Lock-free producer push (Ring 0 single-BSP writer).
    pub fn push(&mut self, ev: KernelDiagEvent) -> bool {
        const { assert!(N.is_power_of_two()) };
        let head = self.prod_head.load(Ordering::Relaxed);
        let tail = self.cons_tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= (N as u32) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let idx = (head as usize) & (N - 1);
        self.slots[idx] = ev;
        self.prod_head
            .store(head.wrapping_add(1), Ordering::Release);
        true
    }

    /// Lock-free consumer drain into Ring 1 [`DualTierSystemLog`].
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn drain_into_log<const NORM: usize, const ANOM: usize>(
        &self,
        log: &mut DualTierSystemLog<NORM, ANOM>,
    ) -> usize {
        const { assert!(N.is_power_of_two()) };
        let mut tail = self.cons_tail.load(Ordering::Relaxed);
        let head = self.prod_head.load(Ordering::Acquire);
        let mut drained = 0usize;
        while tail != head && drained < N {
            let ev = self.slots[(tail as usize) & (N - 1)];
            let subj = u64::from(ev.pid)
                | (u64::from(ev.slot_idx) << 16)
                | (u64::from((ev.ring_sev >> 4) & 0x0F) << 24);
            log.record_event(
                ev.severity(),
                ev.subsystem_id,
                ev.err_code,
                ev.site_hash,
                subj,
                ev.detail_u64,
                ev.tsc_tick,
            );
            tail = tail.wrapping_add(1);
            drained += 1;
        }
        if drained > 0 {
            self.cons_tail.store(tail, Ordering::Release);
        }
        drained
    }

    #[inline]
    #[must_use]
    pub fn dropped_count(&self) -> u32 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Compact 48-byte on-disk wire encoding per anomaly (`<= 16` anomalies = 780 B << 4 KiB block).
pub const DIAG_VAULT_ENTRY_WIRE_BYTES: usize = 48;
pub const DIAG_VAULT_HDR_BYTES: usize = 12;

/// Write `words` as little-endian bytes starting at `out[off..]`.
#[cfg_attr(target_os = "none", inline(never))]
pub fn write_u64_words_le(out: &mut [u8], off: usize, words: &[u64]) {
    let mut i = 0usize;
    while i < words.len() {
        let p = off + i * 8;
        if p + 8 <= out.len() {
            let b = words[i].to_le_bytes();
            let mut k = 0usize;
            while k < 8 {
                out[p + k] = b[k];
                k += 1;
            }
        }
        i += 1;
    }
}

/// Read `words.len()` little-endian `u64` words starting at `raw[off..]`.
#[cfg_attr(target_os = "none", inline(never))]
pub fn read_u64_words_le(raw: &[u8], off: usize, words: &mut [u64]) {
    let mut i = 0usize;
    while i < words.len() {
        let p = off + i * 8;
        if p + 8 <= raw.len() {
            let mut b = [0u8; 8];
            b.copy_from_slice(&raw[p..p + 8]);
            words[i] = u64::from_le_bytes(b);
        }
        i += 1;
    }
}

/// Shared CRC32C-sealed `[magic:4][count:2][0:2][crc32c:4][u64...]` vault encoder (`0` heap).
#[cfg_attr(target_os = "none", inline(never))]
pub fn encode_u64_vault_hdr(
    magic: [u8; 4],
    count: usize,
    payload_bytes: usize,
    out: &mut [u8],
) -> usize {
    let end = DIAG_VAULT_HDR_BYTES.saturating_add(payload_bytes);
    if out.len() < end {
        return 0;
    }
    let cnt = (count as u16).to_le_bytes();
    let crc = crc32c_abi(&out[DIAG_VAULT_HDR_BYTES..end]).to_le_bytes();
    let hdr = [
        magic[0], magic[1], magic[2], magic[3], cnt[0], cnt[1], 0, 0, crc[0], crc[1], crc[2],
        crc[3],
    ];
    let mut k = 0usize;
    while k < DIAG_VAULT_HDR_BYTES {
        out[k] = hdr[k];
        k += 1;
    }
    end
}

/// Shared CRC32C-verified vault header validator returning `Some(entry_count)` (`0` heap).
#[cfg_attr(target_os = "none", inline(never))]
pub fn validate_u64_vault_hdr(raw: &[u8], magic: [u8; 4], entry_bytes: usize) -> Option<usize> {
    if raw.len() < DIAG_VAULT_HDR_BYTES || raw[0..4] != magic {
        return None;
    }
    let count = usize::from(u16::from_le_bytes([raw[4], raw[5]]));
    let end = DIAG_VAULT_HDR_BYTES.saturating_add(count.saturating_mul(entry_bytes));
    if end > raw.len() {
        return None;
    }
    let want_crc = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    (crc32c_abi(&raw[DIAG_VAULT_HDR_BYTES..end]) == want_crc).then_some(count)
}

/// Encode up to 16 sticky anomalies into a CRC32C-sealed compact binary blob (`0` heap).
#[cfg_attr(target_os = "none", inline(never))]
pub fn encode_anomaly_vault(anomalies: &[AnomalyLogRecord], out: &mut [u8]) -> usize {
    let max_entries = out.len().saturating_sub(DIAG_VAULT_HDR_BYTES) / DIAG_VAULT_ENTRY_WIRE_BYTES;
    let count = anomalies.len().min(16).min(max_entries);
    if out.len() < DIAG_VAULT_HDR_BYTES {
        return 0;
    }
    let mut off = DIAG_VAULT_HDR_BYTES;
    let mut i = 0usize;
    while i < count {
        let rec = &anomalies[i];
        let w0 = u64::from(rec.subsystem_id)
            | (u64::from(rec.err_code) << 16)
            | (u64::from(rec.severity) << 32)
            | (1u64 << 40)
            | (u64::from(rec.hint_code) << 48);
        let w1 = u64::from(rec.site_hash) | (u64::from(rec.repeat_count) << 32);
        let words = [
            w0,
            w1,
            rec.first_tick,
            rec.last_tick,
            rec.subject_id,
            rec.sample_addr,
        ];
        write_u64_words_le(out, off, &words);
        off += DIAG_VAULT_ENTRY_WIRE_BYTES;
        i += 1;
    }
    encode_u64_vault_hdr(DIAG_VAULT_MAGIC, count, off - DIAG_VAULT_HDR_BYTES, out)
}

/// Decode and CRC32C-verify a persisted anomaly vault blob (`0` heap, fail-closed on corruption).
#[cfg_attr(target_os = "none", inline(never))]
pub fn decode_anomaly_vault(raw: &[u8], out: &mut [AnomalyLogRecord]) -> usize {
    let Some(count) = validate_u64_vault_hdr(raw, DIAG_VAULT_MAGIC, DIAG_VAULT_ENTRY_WIRE_BYTES)
    else {
        return 0;
    };
    let take = count.min(out.len());
    let mut i = 0usize;
    while i < take {
        let off = DIAG_VAULT_HDR_BYTES + i * DIAG_VAULT_ENTRY_WIRE_BYTES;
        let mut w = [0u64; 6];
        read_u64_words_le(raw, off, &mut w);
        let d = &mut out[i];
        *d = AnomalyLogRecord::EMPTY;
        d.subsystem_id = (w[0] & 0xFFFF) as u16;
        d.err_code = ((w[0] >> 16) & 0xFFFF) as u16;
        d.severity = ((w[0] >> 32) & 0xFF) as u8;
        d.flushed = 1;
        d.hint_code = ((w[0] >> 48) & 0xFFFF) as u16;
        d.site_hash = (w[1] & 0xFFFF_FFFF) as u32;
        d.repeat_count = (w[1] >> 32) as u32;
        d.first_seq = (i + 1) as u32;
        d.first_tick = w[2];
        d.last_tick = w[3];
        d.subject_id = w[4];
        d.sample_addr = w[5];
        d.seal_in_place();
        i += 1;
    }
    take
}
