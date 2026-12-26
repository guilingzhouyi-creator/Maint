//! Dual-tier zero-heap structured system log ABI (`NormalLogEntry` 64 B + `AnomalyLogRecord` 96 B,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero `.data`).
//!
//! Policy contract:
//! - Normal events (`Trace`/`Debug`/`Info`) live exclusively in an ephemeral ring buffer and
//!   naturally expire by TTL or ring rollover (zero persistent disk amplification).
//! - Anomalies (`Warn`/`Error`/`Critical`/`Fatal`) live in a sticky CRC32C-sealed vault that is
//!   NEVER overwritten by normal log traffic and deduplicates storms by `(subsystem, err_code, site_hash)`.

use crate::codec::Crc32cHasher;
use crate::constants::ABI_VERSION;
use crate::ports::{EventLogSinkPort, LogSeverity};

/// Magic tag for sticky CRC32C-sealed anomaly log records (`"ANOM"`).
pub const ABI_ANOMALY_LOG_MAGIC: u32 = u32::from_le_bytes(*b"ANOM");

/// 64-byte ephemeral normal log entry (naturally evicted by ring rollover or TTL cutoff).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NormalLogEntry {
    pub seq: u64,
    pub tick: u64,
    pub subject_id: u64,
    pub detail_addr: u64,
    pub site_hash: u32,
    pub subsystem_id: u16,
    pub err_code: u16,
    pub severity: u8,
    pub active: u8,
    pub reserved: [u8; 22],
}

const _: () = {
    assert!(core::mem::size_of::<NormalLogEntry>() == 64);
    assert!(core::mem::align_of::<NormalLogEntry>() == 64);
};

impl NormalLogEntry {
    pub const EMPTY: Self = Self {
        seq: 0,
        tick: 0,
        subject_id: 0,
        detail_addr: 0,
        site_hash: 0,
        subsystem_id: 0,
        err_code: 0,
        severity: 0,
        active: 0,
        reserved: [0; 22],
    };
}

/// 96-byte sticky CRC32C-sealed anomaly log record with storm deduplication counters.
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnomalyLogRecord {
    pub magic: u32,
    pub abi_version: u16,
    pub subsystem_id: u16,
    pub err_code: u16,
    pub severity: u8,
    pub flushed: u8,
    pub site_hash: u32,
    pub repeat_count: u32,
    pub first_seq: u32,
    pub first_tick: u64,
    pub last_tick: u64,
    pub subject_id: u64,
    pub sample_addr: u64,
    pub hint_code: u16,
    pub reserved0: u16,
    pub crc32c: u32,
    pub reserved1: [u64; 4],
}

const _: () = {
    assert!(core::mem::size_of::<AnomalyLogRecord>() == 96);
    assert!(core::mem::align_of::<AnomalyLogRecord>() == 32);
};

impl AnomalyLogRecord {
    pub const EMPTY: Self = Self {
        magic: 0,
        abi_version: 0,
        subsystem_id: 0,
        err_code: 0,
        severity: 0,
        flushed: 0,
        site_hash: 0,
        repeat_count: 0,
        first_seq: 0,
        first_tick: 0,
        last_tick: 0,
        subject_id: 0,
        sample_addr: 0,
        hint_code: 0,
        reserved0: 0,
        crc32c: 0,
        reserved1: [0; 4],
    };

    #[inline]
    const fn compute_crc(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        let words = [
            self.magic,
            (self.abi_version as u32) | ((self.subsystem_id as u32) << 16),
            (self.err_code as u32) | ((self.severity as u32) << 16) | ((self.flushed as u32) << 24),
            self.site_hash,
            self.repeat_count,
            self.first_seq,
            self.first_tick as u32,
            (self.first_tick >> 32) as u32,
            self.last_tick as u32,
            (self.last_tick >> 32) as u32,
            self.subject_id as u32,
            (self.subject_id >> 32) as u32,
            self.sample_addr as u32,
            (self.sample_addr >> 32) as u32,
            self.hint_code as u32,
        ];
        h.write_u32_words(&words);
        h.finish()
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub fn seal_in_place(&mut self) {
        self.magic = ABI_ANOMALY_LOG_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc();
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        self.magic = ABI_ANOMALY_LOG_MAGIC;
        self.abi_version = ABI_VERSION;
        self.crc32c = self.compute_crc();
        self
    }

    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.magic == ABI_ANOMALY_LOG_MAGIC
            && self.abi_version == ABI_VERSION
            && self.crc32c == self.compute_crc()
    }
}

/// Telemetry counters for `DualTierSystemLog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DualLogStats {
    pub total_normal_logged: u64,
    pub evicted_normal_rollover: u64,
    pub evicted_normal_ttl: u64,
    pub total_anomalies_logged: u64,
    pub deduplicated_anomalies: u64,
    pub active_normal_count: u16,
    pub active_anomaly_count: u16,
    pub pending_flush_anomalies: u16,
}

/// Zero-heap `.bss` dual-tier system log:
/// - `normal`: ephemeral ring (`NORM` slots) that naturally drops/expires healthy operational logs.
/// - `anomalies`: sticky deduplicated vault (`ANOM` slots) immune to normal traffic storms.
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct DualTierSystemLog<const NORM: usize = 64, const ANOM: usize = 32> {
    next_seq: u64,
    normal_head: usize,
    normal_ring: [NormalLogEntry; NORM],
    anomaly_count: usize,
    anomaly_vault: [AnomalyLogRecord; ANOM],
    stats: DualLogStats,
}

impl<const NORM: usize, const ANOM: usize> Default for DualTierSystemLog<NORM, ANOM> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const NORM: usize, const ANOM: usize> DualTierSystemLog<NORM, ANOM> {
    const CHECK_CAPS: () = {
        assert!(NORM >= 4 && NORM <= 512);
        assert!(ANOM >= 4 && ANOM <= 256);
    };

    /// All-zero constant constructor guaranteeing `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
    #[must_use]
    pub const fn new_zero() -> Self {
        let () = Self::CHECK_CAPS;
        Self {
            next_seq: 0,
            normal_head: 0,
            normal_ring: [NormalLogEntry::EMPTY; NORM],
            anomaly_count: 0,
            anomaly_vault: [AnomalyLogRecord::EMPTY; ANOM],
            stats: DualLogStats {
                total_normal_logged: 0,
                evicted_normal_rollover: 0,
                evicted_normal_ttl: 0,
                total_anomalies_logged: 0,
                deduplicated_anomalies: 0,
                active_normal_count: 0,
                active_anomaly_count: 0,
                pending_flush_anomalies: 0,
            },
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn stats(&self) -> DualLogStats {
        self.stats
    }

    /// Borrow all sticky deduplicated anomaly records (`0..anomaly_count`).
    #[inline(always)]
    #[must_use]
    pub fn anomalies(&self) -> &[AnomalyLogRecord] {
        &self.anomaly_vault[..self.anomaly_count]
    }

    /// Mark all currently recorded anomalies as durably flushed to Ring 1 `StoragePurposeId::Log`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn mark_anomalies_flushed(&mut self) -> usize {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < self.anomaly_count {
            if self.anomaly_vault[i].flushed == 0 {
                self.anomaly_vault[i].flushed = 1;
                self.anomaly_vault[i].seal_in_place();
                count += 1;
            }
            i += 1;
        }
        self.stats.pending_flush_anomalies = 0;
        count
    }

    // ALLOW_REASON: zero-heap bare-metal log helper passes scalar event fields directly.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    fn record_normal(
        &mut self,
        severity: LogSeverity,
        subsystem_id: u16,
        err_code: u16,
        site_hash: u32,
        subject_id: u64,
        detail_addr: u64,
        now_tick: u64,
    ) {
        self.next_seq = self.next_seq.saturating_add(1);
        let slot = self.normal_head;
        if self.normal_ring[slot].active != 0 {
            self.stats.evicted_normal_rollover =
                self.stats.evicted_normal_rollover.saturating_add(1);
        } else {
            self.stats.active_normal_count = self.stats.active_normal_count.saturating_add(1);
        }
        self.normal_ring[slot] = NormalLogEntry {
            seq: self.next_seq,
            tick: now_tick,
            subject_id,
            detail_addr,
            site_hash,
            subsystem_id,
            err_code,
            severity: severity as u8,
            active: 1,
            reserved: [0; 22],
        };
        self.normal_head = (slot + 1) % NORM;
        self.stats.total_normal_logged = self.stats.total_normal_logged.saturating_add(1);
    }

    // ALLOW_REASON: zero-heap bare-metal log helper passes scalar event fields directly.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    fn record_anomaly(
        &mut self,
        severity: LogSeverity,
        subsystem_id: u16,
        err_code: u16,
        site_hash: u32,
        subject_id: u64,
        detail_addr: u64,
        now_tick: u64,
    ) {
        self.next_seq = self.next_seq.saturating_add(1);
        self.stats.total_anomalies_logged = self.stats.total_anomalies_logged.saturating_add(1);
        // Deduplicate storms matching `(subsystem_id, err_code, site_hash)` in place!
        let mut i = 0usize;
        while i < self.anomaly_count {
            let rec = &mut self.anomaly_vault[i];
            if rec.subsystem_id == subsystem_id
                && rec.err_code == err_code
                && rec.site_hash == site_hash
            {
                rec.repeat_count = rec.repeat_count.saturating_add(1);
                rec.last_tick = now_tick;
                rec.sample_addr = detail_addr;
                if (severity as u8) > rec.severity {
                    rec.severity = severity as u8;
                }
                if rec.flushed != 0 {
                    rec.flushed = 0;
                    self.stats.pending_flush_anomalies =
                        self.stats.pending_flush_anomalies.saturating_add(1);
                }
                rec.seal_in_place();
                self.stats.deduplicated_anomalies =
                    self.stats.deduplicated_anomalies.saturating_add(1);
                return;
            }
            i += 1;
        }
        // Choose free slot, or evict the oldest ALREADY-FLUSHED lower-severity anomaly if full.
        let target_idx = if self.anomaly_count < ANOM {
            let idx = self.anomaly_count;
            self.anomaly_count += 1;
            self.stats.active_anomaly_count = self.anomaly_count as u16;
            Some(idx)
        } else {
            let mut victim: Option<usize> = None;
            let mut j = 0usize;
            while j < ANOM {
                let r = &self.anomaly_vault[j];
                if r.flushed != 0 && r.severity <= (severity as u8) {
                    victim = match victim {
                        None => Some(j),
                        Some(v) if r.last_tick < self.anomaly_vault[v].last_tick => Some(j),
                        other => other,
                    };
                }
                j += 1;
            }
            victim
        };
        if let Some(idx) = target_idx {
            let dst = &mut self.anomaly_vault[idx];
            *dst = AnomalyLogRecord {
                subsystem_id,
                err_code,
                severity: severity as u8,
                flushed: 0,
                site_hash,
                repeat_count: 1,
                first_seq: self.next_seq as u32,
                first_tick: now_tick,
                last_tick: now_tick,
                subject_id,
                sample_addr: detail_addr,
                ..AnomalyLogRecord::EMPTY
            };
            dst.seal_in_place();
            self.stats.pending_flush_anomalies =
                self.stats.pending_flush_anomalies.saturating_add(1);
        }
    }
}

impl<const NORM: usize, const ANOM: usize> EventLogSinkPort for DualTierSystemLog<NORM, ANOM> {
    // ALLOW_REASON: zero-heap bare-metal log sink takes scalar fields directly without heap structs.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    fn record_event(
        &mut self,
        severity: LogSeverity,
        subsystem_id: u16,
        err_code: u16,
        site_hash: u32,
        subject_id: u64,
        detail_addr: u64,
        now_tick: u64,
    ) {
        if severity.is_anomaly() {
            self.record_anomaly(
                severity,
                subsystem_id,
                err_code,
                site_hash,
                subject_id,
                detail_addr,
                now_tick,
            );
        } else {
            self.record_normal(
                severity,
                subsystem_id,
                err_code,
                site_hash,
                subject_id,
                detail_addr,
                now_tick,
            );
        }
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn expire_normal_before(&mut self, cutoff_tick: u64) -> u32 {
        let mut expired = 0u32;
        let mut i = 0usize;
        while i < NORM {
            if self.normal_ring[i].active != 0 && self.normal_ring[i].tick < cutoff_tick {
                self.normal_ring[i] = NormalLogEntry::EMPTY;
                self.stats.active_normal_count = self.stats.active_normal_count.saturating_sub(1);
                expired = expired.saturating_add(1);
            }
            i += 1;
        }
        self.stats.evicted_normal_ttl = self
            .stats
            .evicted_normal_ttl
            .saturating_add(u64::from(expired));
        expired
    }
}
