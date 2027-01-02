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
        self.stats.total_normal_logged = self.stats.total_normal_logged.wrapping_add(1);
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
        self.next_seq = self.next_seq.wrapping_add(1);
        self.stats.total_anomalies_logged = self.stats.total_anomalies_logged.wrapping_add(1);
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

// ── Consolidated Submodule: `procmgr_abi` ─────────────────────────────────────
/// Ring 0 <-> Ring 1 process manager, governance admission, and kernel loop telemetry ABI
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, cache-line-aligned descriptors).
pub mod procmgr_abi {
    use crate::bitset_pool::GenHandle;
    use crate::codec::{Crc32cHasher, crc32c_abi, write_bytes};
    use crate::constants::{
        ABI_HEARTBEAT_MAGIC, ABI_LOOP_TELEMETRY_MAGIC, ABI_PROC_SPAWN_MAGIC, ABI_VERSION,
        SVC_UNIT_KIND_CONTROL_PLANE, SVC_UNIT_KIND_DRIVER, SVC_UNIT_KIND_EXT_BASE,
        SVC_UNIT_KIND_RESCUE, SVC_UNIT_KIND_SERVICE,
    };
    use crate::error::KernelErrorCode;
    use crate::service_channel::ServiceChannelDesc;
    use crate::thread_abi::TaskPlacementClass;

    pub use crate::driver_ports::{DeviceAdmissionReq, DeviceAdmissionVerdict};

    /// Open managed unit kind identifier for Ring 1 `ProcessManager`.
    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct ManagedUnitKind(pub u16);

    impl ManagedUnitKind {
        pub const CONTROL_PLANE: Self = Self(SVC_UNIT_KIND_CONTROL_PLANE);
        pub const SERVICE: Self = Self(SVC_UNIT_KIND_SERVICE);
        pub const DRIVER: Self = Self(SVC_UNIT_KIND_DRIVER);
        pub const RESCUE: Self = Self(SVC_UNIT_KIND_RESCUE);

        #[inline(always)]
        #[must_use]
        pub const fn is_valid(self) -> bool {
            self.0 != 0
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_external(self) -> bool {
            self.0 >= SVC_UNIT_KIND_EXT_BASE
        }
    }

    /// 64-byte cache-line-aligned managed process spawn request sent from `procmgr` to Ring 0.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ProcSpawnRequest {
        pub magic: u32,
        pub abi_version: u16,
        pub unit_kind: u16,
        pub unit_id: u32,
        pub domain_id: u32,
        pub service_id: u32,
        pub cspace_root_cap: u32,
        pub vspace_id: u64,
        pub page_table_root_phys: u64,
        pub affinity_mask: u64,
        pub asid: u16,
        pub home_cpu: u8,
        pub prio: u8,
        pub placement_class: u8,
        pub reserved0: [u8; 3],
        pub policy_epoch: u32,
        pub crc32c: u32,
    }

    /// 32-byte Ring 0 -> `procmgr` process exit & cascade teardown notification.
    #[repr(C, align(32))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ProcExitNotify {
        pub pid: u16,
        pub reason_code: u16,
        pub generation: u32,
        pub domain_id: u32,
        pub exit_code: i32,
        pub drivers_quarantined: u16,
        pub accel_quarantined: u16,
        pub threads_drained: u32,
        pub tick: u64,
    }

    /// 32-byte liveness heartbeat emitted by supervised Ring 1 services and isolated CPL3 drivers.
    #[repr(C, align(32))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct HeartbeatFrame {
        pub magic: u32,
        pub abi_version: u16,
        pub loop_state: u8,
        pub reserved0: u8,
        pub domain_id: u32,
        pub revocation_epoch: u32,
        pub processed_ops: u32,
        pub in_flight: u16,
        pub error_streak: u16,
        pub tick: u64,
    }

    /// 64-byte Ring 0 main loop telemetry snapshot exported for inspection & headless CI verification.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct KernelLoopTelemetry {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub ticks_executed: u64,
        pub irqs_captured: u64,
        pub sqes_pumped: u64,
        pub faults_routed: u32,
        pub threads_reaped: u32,
        pub frames_scrubbed: u32,
        pub idle_parks: u32,
        pub active_procs: u16,
        pub inventory_devs: u16,
        pub watchdog_misses: u16,
        pub rescue_alerts: u16,
        pub reserved0: u32,
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<ProcSpawnRequest>() == 64);
        assert!(core::mem::align_of::<ProcSpawnRequest>() == 64);
        assert!(core::mem::offset_of!(ProcSpawnRequest, crc32c) == 60);
        assert!(core::mem::size_of::<ProcExitNotify>() == 32);
        assert!(core::mem::size_of::<HeartbeatFrame>() == 32);
        assert!(core::mem::size_of::<KernelLoopTelemetry>() == 64);
        assert!(core::mem::offset_of!(KernelLoopTelemetry, crc32c) == 60);
    };

    impl ProcSpawnRequest {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                magic: 0,
                abi_version: 0,
                unit_kind: 0,
                unit_id: 0,
                domain_id: 0,
                service_id: 0,
                cspace_root_cap: 0,
                vspace_id: 0,
                page_table_root_phys: 0,
                affinity_mask: 0,
                asid: 0,
                home_cpu: 0,
                prio: 0,
                placement_class: 0,
                reserved0: [0; 3],
                policy_epoch: 0,
                crc32c: 0,
            }
        }

        const fn encode_body(&self) -> [u8; 60] {
            let mut out = [0u8; 60];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
            let _ = write_bytes(&mut out, 6, &self.unit_kind.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.unit_id.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.domain_id.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.service_id.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.cspace_root_cap.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.vspace_id.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.page_table_root_phys.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.affinity_mask.to_le_bytes());
            let _ = write_bytes(&mut out, 48, &self.asid.to_le_bytes());
            let _ = write_bytes(
                &mut out,
                50,
                &[
                    self.home_cpu,
                    self.prio,
                    self.placement_class,
                    self.reserved0[0],
                    self.reserved0[1],
                    self.reserved0[2],
                ],
            );
            let _ = write_bytes(&mut out, 56, &self.policy_epoch.to_le_bytes());
            out
        }

        #[must_use]
        pub const fn seal(mut self) -> Self {
            self.magic = ABI_PROC_SPAWN_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = crc32c_abi(&self.encode_body());
            self
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_PROC_SPAWN_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if !ManagedUnitKind(self.unit_kind).is_valid()
                || self.unit_id == 0
                || self.domain_id == 0
                || self.service_id == 0
                || self.vspace_id == 0
                || self.page_table_root_phys == 0
                || !self.page_table_root_phys.is_multiple_of(4096)
                || self.affinity_mask == 0
                || TaskPlacementClass::from_u8(self.placement_class).is_none()
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.reserved0 != [0, 0, 0] {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if crc32c_abi(&self.encode_body()) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    impl HeartbeatFrame {
        #[must_use]
        pub const fn new(
            domain_id: u32,
            revocation_epoch: u32,
            loop_state: u8,
            processed_ops: u32,
            in_flight: u16,
            error_streak: u16,
            tick: u64,
        ) -> Self {
            Self {
                magic: ABI_HEARTBEAT_MAGIC,
                abi_version: ABI_VERSION,
                loop_state,
                reserved0: 0,
                domain_id,
                revocation_epoch,
                processed_ops,
                in_flight,
                error_streak,
                tick,
            }
        }

        pub const fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_HEARTBEAT_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.domain_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            Ok(())
        }
    }

    impl KernelLoopTelemetry {
        const fn compute_crc(&self) -> u32 {
            let mut h = Crc32cHasher::new();
            let w = [
                self.magic,
                (self.abi_version as u32) | ((self.flags as u32) << 16),
                self.ticks_executed as u32,
                (self.ticks_executed >> 32) as u32,
                self.irqs_captured as u32,
                (self.irqs_captured >> 32) as u32,
                self.sqes_pumped as u32,
                (self.sqes_pumped >> 32) as u32,
                self.faults_routed,
                self.threads_reaped,
                self.frames_scrubbed,
                self.idle_parks,
                (self.active_procs as u32) | ((self.inventory_devs as u32) << 16),
                (self.watchdog_misses as u32) | ((self.rescue_alerts as u32) << 16),
                self.reserved0,
            ];
            h.write_u32_words(&w);
            h.finish()
        }

        #[cold]
        #[must_use]
        pub const fn seal(mut self) -> Self {
            self.magic = ABI_LOOP_TELEMETRY_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = self.compute_crc();
            self
        }

        #[cold]
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_LOOP_TELEMETRY_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if self.reserved0 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if self.compute_crc() != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// Port decoupling Ring 1 `ProcessManager` / `DevMgr` from Ring 0 syscall transport.
    pub trait ProcControlPort {
        fn spawn_process(&mut self, req: &ProcSpawnRequest) -> Result<GenHandle, KernelErrorCode>;
        fn bind_channel(
            &mut self,
            proc_handle: GenHandle,
            desc: &ServiceChannelDesc,
        ) -> Result<(), KernelErrorCode>;
        fn teardown_cascade(
            &mut self,
            proc_handle: GenHandle,
            exit_code: i32,
        ) -> Result<ProcExitNotify, KernelErrorCode>;
    }

    /// Zero-alloc callback port invoked whenever a Ring 1 domain faults or tears down
    /// (e.g. wired by `os-svc-bus` to unregister IDL contracts and plumber rules).
    pub trait DomainTeardownHookPort {
        fn on_domain_faulted(&mut self, domain_id: u32);
    }

    impl DomainTeardownHookPort for () {
        #[inline(always)]
        fn on_domain_faulted(&mut self, _domain_id: u32) {}
    }
}
