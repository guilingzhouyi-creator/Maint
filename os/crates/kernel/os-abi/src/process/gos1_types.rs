//! Typed `GOS1` binary telemetry payload records (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! All 7 record payloads are fixed-size `#[repr(C)]`, zero-padding, little-endian structures
//! mapping 1:1 onto 4-5 x `u64` syscall registers (`32 B` or `40 B`).

/// Kind 1 (`40 B`): Authoritative COM2 boot boundary & decoupled OS/console version anchor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gos1BootEpoch {
    pub boot_gen_full: u32,
    pub abi_ver: u16,
    pub boot_mode_flags: u16,
    pub rtc_utc_secs: u64,
    pub fb_w: u16,
    pub fb_h: u16,
    pub online_cpus: u8,
    pub daemons_mask_lo: u8,
    pub daemons_mask_hi: u8,
    pub profile_flags: u8,
    pub mem_total_pages: u32,
    pub kernel_build_hash: u32,
    pub os_ver_packed: u32,
    pub console_ver_packed: u32,
}
const _: () = assert!(core::mem::size_of::<Gos1BootEpoch>() == 40);

impl Gos1BootEpoch {
    #[must_use]
    pub const fn to_words(&self) -> [u64; 5] {
        [
            (self.boot_gen_full as u64)
                | ((self.abi_ver as u64) << 32)
                | ((self.boot_mode_flags as u64) << 48),
            self.rtc_utc_secs,
            (self.fb_w as u64)
                | ((self.fb_h as u64) << 16)
                | ((self.online_cpus as u64) << 32)
                | ((self.daemons_mask_lo as u64) << 40)
                | ((self.daemons_mask_hi as u64) << 48)
                | ((self.profile_flags as u64) << 56),
            (self.mem_total_pages as u64) | ((self.kernel_build_hash as u64) << 32),
            (self.os_ver_packed as u64) | ((self.console_ver_packed as u64) << 32),
        ]
    }

    #[must_use]
    pub const fn from_words(w: [u64; 5]) -> Self {
        Self {
            boot_gen_full: w[0] as u32,
            abi_ver: (w[0] >> 32) as u16,
            boot_mode_flags: (w[0] >> 48) as u16,
            rtc_utc_secs: w[1],
            fb_w: w[2] as u16,
            fb_h: (w[2] >> 16) as u16,
            online_cpus: (w[2] >> 32) as u8,
            daemons_mask_lo: (w[2] >> 40) as u8,
            daemons_mask_hi: (w[2] >> 48) as u8,
            profile_flags: (w[2] >> 56) as u8,
            mem_total_pages: w[3] as u32,
            kernel_build_hash: (w[3] >> 32) as u32,
            os_ver_packed: w[4] as u32,
            console_ver_packed: (w[4] >> 32) as u32,
        }
    }
}

/// Kind 2 (`40 B`): Execution-Flow primary causal event (full 32-bit `seq`/`parent_seq`/`corr_id`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gos1ExecEvent {
    pub seq: u32,
    pub parent_seq: u32,
    pub corr_id: u32,
    pub gen_id: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub site_id: u16,
    pub pid: u16,
    pub code: u16,
    pub event_kind: u8,
    pub slot: u8,
    pub ring: u8,
    pub sev: u8,
    pub drop_epoch_lo: u16,
    pub frame_or_aux: u32,
}
const _: () = assert!(core::mem::size_of::<Gos1ExecEvent>() == 40);

impl Gos1ExecEvent {
    pub const ZERO: Self = Self {
        seq: 0,
        parent_seq: 0,
        corr_id: 0,
        gen_id: 0,
        arg0: 0,
        arg1: 0,
        site_id: 0,
        pid: 0,
        code: 0,
        event_kind: 0,
        slot: 0,
        ring: 0,
        sev: 0,
        drop_epoch_lo: 0,
        frame_or_aux: 0,
    };

    #[must_use]
    pub const fn to_words(&self) -> [u64; 5] {
        [
            (self.seq as u64) | ((self.parent_seq as u64) << 32),
            (self.corr_id as u64) | ((self.gen_id as u64) << 32),
            (self.arg0 as u64) | ((self.arg1 as u64) << 32),
            (self.site_id as u64)
                | ((self.pid as u64) << 16)
                | ((self.code as u64) << 32)
                | ((self.event_kind as u64) << 48)
                | ((self.slot as u64) << 56),
            (self.ring as u64)
                | ((self.sev as u64) << 8)
                | ((self.drop_epoch_lo as u64) << 16)
                | ((self.frame_or_aux as u64) << 32),
        ]
    }

    #[must_use]
    pub const fn from_words(w: [u64; 5]) -> Self {
        Self {
            seq: w[0] as u32,
            parent_seq: (w[0] >> 32) as u32,
            corr_id: w[1] as u32,
            gen_id: (w[1] >> 32) as u32,
            arg0: w[2] as u32,
            arg1: (w[2] >> 32) as u32,
            site_id: w[3] as u16,
            pid: (w[3] >> 16) as u16,
            code: (w[3] >> 32) as u16,
            event_kind: (w[3] >> 48) as u8,
            slot: (w[3] >> 56) as u8,
            ring: w[4] as u8,
            sev: (w[4] >> 8) as u8,
            drop_epoch_lo: (w[4] >> 16) as u16,
            frame_or_aux: (w[4] >> 32) as u32,
        }
    }
}

/// Kind 3 (`40 B`): Data-Flow structured telemetry sample (`channel_id` + 8 typed integer metrics).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gos1DataFlow {
    pub channel_id: u8,
    pub sub_kind: u8,
    pub valid_mask: u16,
    pub sample_seq: u32,
    pub metrics: [u32; 8],
}
const _: () = assert!(core::mem::size_of::<Gos1DataFlow>() == 40);

impl Gos1DataFlow {
    #[must_use]
    pub const fn to_words(&self) -> [u64; 5] {
        [
            (self.channel_id as u64)
                | ((self.sub_kind as u64) << 8)
                | ((self.valid_mask as u64) << 16)
                | ((self.sample_seq as u64) << 32),
            (self.metrics[0] as u64) | ((self.metrics[1] as u64) << 32),
            (self.metrics[2] as u64) | ((self.metrics[3] as u64) << 32),
            (self.metrics[4] as u64) | ((self.metrics[5] as u64) << 32),
            (self.metrics[6] as u64) | ((self.metrics[7] as u64) << 32),
        ]
    }

    #[must_use]
    pub const fn from_words(w: [u64; 5]) -> Self {
        Self {
            channel_id: w[0] as u8,
            sub_kind: (w[0] >> 8) as u8,
            valid_mask: (w[0] >> 16) as u16,
            sample_seq: (w[0] >> 32) as u32,
            metrics: [
                w[1] as u32,
                (w[1] >> 32) as u32,
                w[2] as u32,
                (w[2] >> 32) as u32,
                w[3] as u32,
                (w[3] >> 32) as u32,
                w[4] as u32,
                (w[4] >> 32) as u32,
            ],
        }
    }
}

/// Kind 4 (`32 B`): 1-page (4 KiB) physical page conservation & leak verdict record.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gos1MemLedger {
    pub used_pages: u32,
    pub free_pages: u32,
    pub slot_committed_pages: u32,
    pub instance_gen: u32,
    pub total_managed_pages: u32,
    pub quarantined_pages: u16,
    pub scrubbed_pages_lo: u16,
    pub pid: u16,
    pub site_id: u16,
    pub slot_idx: u8,
    pub event_kind: u8,
    pub leak_verdict: u8,
    pub reserved: u8,
}
const _: () = assert!(core::mem::size_of::<Gos1MemLedger>() == 32);

impl Gos1MemLedger {
    #[must_use]
    pub const fn to_words(&self) -> [u64; 4] {
        [
            (self.used_pages as u64) | ((self.free_pages as u64) << 32),
            (self.slot_committed_pages as u64) | ((self.instance_gen as u64) << 32),
            (self.total_managed_pages as u64)
                | ((self.quarantined_pages as u64) << 32)
                | ((self.scrubbed_pages_lo as u64) << 48),
            (self.pid as u64)
                | ((self.site_id as u64) << 16)
                | ((self.slot_idx as u64) << 32)
                | ((self.event_kind as u64) << 40)
                | ((self.leak_verdict as u64) << 48)
                | ((self.reserved as u64) << 56),
        ]
    }

    #[must_use]
    pub const fn from_words(w: [u64; 4]) -> Self {
        Self {
            used_pages: w[0] as u32,
            free_pages: (w[0] >> 32) as u32,
            slot_committed_pages: w[1] as u32,
            instance_gen: (w[1] >> 32) as u32,
            total_managed_pages: w[2] as u32,
            quarantined_pages: (w[2] >> 32) as u16,
            scrubbed_pages_lo: (w[2] >> 48) as u16,
            pid: w[3] as u16,
            site_id: (w[3] >> 16) as u16,
            slot_idx: (w[3] >> 32) as u8,
            event_kind: (w[3] >> 40) as u8,
            leak_verdict: (w[3] >> 48) as u8,
            reserved: (w[3] >> 56) as u8,
        }
    }
}

/// Kind 5 (`40 B`): Periodic Ring 0 anti-silent-hang heartbeat pulse.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gos1SysHealth {
    pub timer_irq_lo: u32,
    pub idle_hlt_lo: u32,
    pub used_pages: u32,
    pub free_pages: u32,
    pub hsm_4domain_packed: u32,
    pub last_present_frame_seq: u32,
    pub active_procs_mask: u16,
    pub quarantined_pages: u16,
    pub upcall_drops: u16,
    pub gpu_drops: u16,
    pub input_drops: u16,
    pub com2_tx_drops: u16,
    pub ring_overwrites: u16,
    pub logd_unresolved: u16,
}
const _: () = assert!(core::mem::size_of::<Gos1SysHealth>() == 40);

impl Gos1SysHealth {
    #[must_use]
    pub const fn to_words(&self) -> [u64; 5] {
        [
            (self.timer_irq_lo as u64) | ((self.idle_hlt_lo as u64) << 32),
            (self.used_pages as u64) | ((self.free_pages as u64) << 32),
            (self.hsm_4domain_packed as u64) | ((self.last_present_frame_seq as u64) << 32),
            (self.active_procs_mask as u64)
                | ((self.quarantined_pages as u64) << 16)
                | ((self.upcall_drops as u64) << 32)
                | ((self.gpu_drops as u64) << 48),
            (self.input_drops as u64)
                | ((self.com2_tx_drops as u64) << 16)
                | ((self.ring_overwrites as u64) << 32)
                | ((self.logd_unresolved as u64) << 48),
        ]
    }

    #[must_use]
    pub const fn from_words(w: [u64; 5]) -> Self {
        Self {
            timer_irq_lo: w[0] as u32,
            idle_hlt_lo: (w[0] >> 32) as u32,
            used_pages: w[1] as u32,
            free_pages: (w[1] >> 32) as u32,
            hsm_4domain_packed: w[2] as u32,
            last_present_frame_seq: (w[2] >> 32) as u32,
            active_procs_mask: w[3] as u16,
            quarantined_pages: (w[3] >> 16) as u16,
            upcall_drops: (w[3] >> 32) as u16,
            gpu_drops: (w[3] >> 48) as u16,
            input_drops: w[4] as u16,
            com2_tx_drops: (w[4] >> 16) as u16,
            ring_overwrites: (w[4] >> 32) as u16,
            logd_unresolved: (w[4] >> 48) as u16,
        }
    }
}

/// Kind 6 (`40 B`): Separated Governance Audit (`subtype=0`) & Effect-Owner Receipt (`subtype=1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gos1AuditReceipt {
    pub seq: u32,
    pub subtype: u8,
    pub decision: u8,
    pub durability_flags: u16,
    pub req_id: u64,
    pub subject_pid: u16,
    pub op_ver: u16,
    pub policy_gen: u32,
    pub commit_ver: u32,
    pub target_digest: u32,
    pub param_digest: u32,
    pub reason_or_deadline: u32,
}
const _: () = assert!(core::mem::size_of::<Gos1AuditReceipt>() == 40);

impl Gos1AuditReceipt {
    #[must_use]
    pub const fn to_words(&self) -> [u64; 5] {
        [
            (self.seq as u64)
                | ((self.subtype as u64) << 32)
                | ((self.decision as u64) << 40)
                | ((self.durability_flags as u64) << 48),
            self.req_id,
            (self.subject_pid as u64)
                | ((self.op_ver as u64) << 16)
                | ((self.policy_gen as u64) << 32),
            (self.commit_ver as u64) | ((self.target_digest as u64) << 32),
            (self.param_digest as u64) | ((self.reason_or_deadline as u64) << 32),
        ]
    }

    #[must_use]
    pub const fn from_words(w: [u64; 5]) -> Self {
        Self {
            seq: w[0] as u32,
            subtype: (w[0] >> 32) as u8,
            decision: (w[0] >> 40) as u8,
            durability_flags: (w[0] >> 48) as u16,
            req_id: w[1],
            subject_pid: w[2] as u16,
            op_ver: (w[2] >> 16) as u16,
            policy_gen: (w[2] >> 32) as u32,
            commit_ver: w[3] as u32,
            target_digest: (w[3] >> 32) as u32,
            param_digest: w[4] as u32,
            reason_or_deadline: (w[4] >> 32) as u32,
        }
    }
}

/// One 8-byte stage profiling tuple packed inside [`Gos1StageBatch`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gos1StageSample {
    pub stage_id: u16,
    pub dt_ticks: u16,
    pub value: u32,
}

/// Kind 7 (`40 B`): Batched 4-tuple stage profiling frame (zero strings, zero heap).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gos1StageBatch {
    pub frame_seq: u32,
    pub count: u16,
    pub batch_flags: u16,
    pub samples: [Gos1StageSample; 4],
}
const _: () = assert!(core::mem::size_of::<Gos1StageBatch>() == 40);

impl Gos1StageBatch {
    #[must_use]
    pub const fn to_words(&self) -> [u64; 5] {
        let s = &self.samples;
        [
            (self.frame_seq as u64)
                | ((self.count as u64) << 32)
                | ((self.batch_flags as u64) << 48),
            (s[0].stage_id as u64) | ((s[0].dt_ticks as u64) << 16) | ((s[0].value as u64) << 32),
            (s[1].stage_id as u64) | ((s[1].dt_ticks as u64) << 16) | ((s[1].value as u64) << 32),
            (s[2].stage_id as u64) | ((s[2].dt_ticks as u64) << 16) | ((s[2].value as u64) << 32),
            (s[3].stage_id as u64) | ((s[3].dt_ticks as u64) << 16) | ((s[3].value as u64) << 32),
        ]
    }

    #[must_use]
    pub const fn from_words(w: [u64; 5]) -> Self {
        const fn dec(x: u64) -> Gos1StageSample {
            Gos1StageSample {
                stage_id: x as u16,
                dt_ticks: (x >> 16) as u16,
                value: (x >> 32) as u32,
            }
        }
        Self {
            frame_seq: w[0] as u32,
            count: (w[0] >> 32) as u16,
            batch_flags: (w[0] >> 48) as u16,
            samples: [dec(w[1]), dec(w[2]), dec(w[3]), dec(w[4])],
        }
    }
}

// ── Consolidated Submodule: `kernel_diag` ─────────────────────────────────────
/// Lock-free Ring 0 -> Ring 1 high-precision diagnostic event ring (`KernelDiagRing<16>`,
/// exact 576 B in Domain B Page 1 at `7552..8128`, `R0:RW | R1:RW | R2:UNMAPPED`, `+0 B` RAM)
/// and compact CRC32C-sealed anomaly persistence codec for `BLKDRV.ELF` (`DIAG_LOG_VAULT_OBJ_ID`).
pub mod kernel_diag {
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
        let max_entries =
            out.len().saturating_sub(DIAG_VAULT_HDR_BYTES) / DIAG_VAULT_ENTRY_WIRE_BYTES;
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
        let Some(count) =
            validate_u64_vault_hdr(raw, DIAG_VAULT_MAGIC, DIAG_VAULT_ENTRY_WIRE_BYTES)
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
}
