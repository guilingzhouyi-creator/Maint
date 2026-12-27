//! Isolated Ring 1 CPL3 Causal Trace, OpDAG & Dual-Tier Log Daemon (`os-logd-bin`, `\EFI\OS\LOGD.ELF`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` ELF `.data`:
//! - Owns `TraceRingBuffer<64>`, `OpDagRing<32>`, and `DualTierSystemLog<64, 32>` in `.bss`.
//! - Encodes/decodes lossless `TRACE_V2` wire triples and CRC32C-sealed anomaly/DAG vaults (`0x1002`/`0x1003`).
//! - Zero dependency on storage drivers, compositor, or Ring 2 UI crates.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::SYSLOG_NORMAL_TTL_TICKS;
use os_abi::op_dag::{OpDagEdge, OpDagKind, OpDagRing};
use os_abi::ports::{EventLogSinkPort, LogSeverity};
use os_abi::process::kernel_diag::encode_anomaly_vault;
use os_abi::process::sys_log::DualTierSystemLog;
use os_abi::trace_log::{TraceEventKind, TraceRecord, TraceRing, TraceRingBuffer};
use os_user_rt::{StaticBssSlot, sys_exit_console, sys_wait_notify, user_monotonic_ticks};

/// Compact 32-byte zero-heap health snapshot exported by [`LogDaemonService`].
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

/// Fixed-capacity zero-heap mapping from `(origin_id, boot_gen, src_seq)` to local `LOGD` seq.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SourceSeqSlot {
    origin_id: u16,
    boot_gen: u32,
    src_seq: u32,
    local_seq: u32,
}

impl SourceSeqSlot {
    const EMPTY: Self = Self {
        origin_id: 0,
        boot_gen: 0,
        src_seq: 0,
        local_seq: 0,
    };
}

/// Zero-heap ring map isolating remote `TRACE_V2` sequence namespaces by `(origin_id, boot_gen)`.
pub struct SourceSeqMap<const CAP: usize = 64> {
    slots: [SourceSeqSlot; CAP],
    cursor: usize,
}

impl<const CAP: usize> SourceSeqMap<CAP> {
    pub const ZERO: Self = Self {
        slots: [SourceSeqSlot::EMPTY; CAP],
        cursor: 0,
    };

    #[must_use]
    pub fn lookup(&self, origin_id: u16, boot_gen: u32, src_seq: u32) -> Option<u32> {
        if src_seq == 0 {
            return None;
        }
        let mut i = 0usize;
        while i < CAP {
            let s = self.slots[i];
            if s.local_seq != 0
                && s.origin_id == origin_id
                && s.boot_gen == boot_gen
                && s.src_seq == src_seq
            {
                return Some(s.local_seq);
            }
            i += 1;
        }
        None
    }

    pub fn insert(&mut self, origin_id: u16, boot_gen: u32, src_seq: u32, local_seq: u32) {
        if CAP == 0 || src_seq == 0 || local_seq == 0 {
            return;
        }
        let mut i = 0usize;
        while i < CAP {
            let s = &mut self.slots[i];
            if s.local_seq != 0
                && s.origin_id == origin_id
                && s.boot_gen == boot_gen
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
            boot_gen,
            src_seq,
            local_seq,
        };
        self.cursor = (idx + 1) % CAP;
    }
}

/// Zero-`.data`, zero-heap Ring 1 Unified Causal Log & Trace Daemon state hosted in `.bss`.
pub struct LogDaemonService {
    pub trace_ring: TraceRingBuffer<64>,
    pub op_dag: OpDagRing<32>,
    pub sys_log: DualTierSystemLog<64, 32>,
    source_seq_map: SourceSeqMap<64>,
    pub unresolved_parent_edges: u32,
    pub service_ticks: u64,
}

impl LogDaemonService {
    /// All-zero sentinel guaranteeing `0 B` ELF `.data` (`SHT_NOBITS` `.bss`).
    pub const ZERO: Self = Self {
        trace_ring: TraceRingBuffer::ZERO,
        op_dag: OpDagRing::new_zero(),
        sys_log: DualTierSystemLog::new_zero(),
        source_seq_map: SourceSeqMap::ZERO,
        unresolved_parent_edges: 0,
        service_ticks: 0,
    };

    /// Record a structured 4-ring causal trace record and return its lossless `TRACE_V2` wire triple.
    // ALLOW_REASON: zero-heap bare-metal trace ingestion avoids allocating intermediate descriptor structs.
    #[allow(clippy::too_many_arguments)]
    pub fn record_trace(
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
    ) -> (u32, [u64; 3]) {
        let meta = TraceRecord::pack_meta(ring, kind, sev, slot);
        let pid_and_code = u32::from(code) | (u32::from(pid) << 16);
        self.trace_ring
            .record_raw_v2(meta, pid_and_code, gen_id, arg0, arg1, parent_seq, now_tick)
    }

    /// Decode and ingest an external 3x`u64` `TRACE_V2` wire frame scoped to `(origin_id, boot_gen)`.
    ///
    /// Remaps `parent_seq` strictly within the same `(origin_id, boot_gen)` namespace so remote
    /// sequence numbers never alias unrelated local records; unresolved parents record `0` and
    /// increment `unresolved_parent_edges`. Returns `None` for non-`TRACE_V2` frames.
    pub fn ingest_trace_v2_from_source(
        &mut self,
        origin_id: u16,
        boot_gen: u32,
        words: [u64; 3],
        now_tick: u64,
    ) -> Option<u32> {
        let rec = TraceRecord::unpack_v2_words(words)?;
        let mapped_parent = if rec.parent_seq == 0 {
            0
        } else if let Some(local_parent) =
            self.source_seq_map
                .lookup(origin_id, boot_gen, rec.parent_seq)
        {
            local_parent
        } else {
            self.unresolved_parent_edges = self.unresolved_parent_edges.saturating_add(1);
            0
        };
        let (local_seq, _) = self.trace_ring.record_raw_v2(
            rec.meta,
            rec.pid_and_code,
            rec.gen_id,
            rec.arg0,
            rec.arg1,
            mapped_parent,
            now_tick,
        );
        self.source_seq_map
            .insert(origin_id, boot_gen, rec.seq, local_seq);
        Some(local_seq)
    }

    /// Record a Ring 1 causal OpDAG node.
    // ALLOW_REASON: forwards scalar OpDAG fields without intermediate heap or wrapper allocation.
    #[allow(clippy::too_many_arguments)]
    pub fn record_dag(
        &mut self,
        ring: u8,
        kind: OpDagKind,
        edge: OpDagEdge,
        pid: u16,
        op_or_vec: u32,
        err_code: u16,
        now_tick: u64,
    ) {
        let _ = self.op_dag.record(
            ring, kind, edge, 0, 0, pid, 0, 0, op_or_vec, err_code, now_tick, 0, 0,
        );
    }

    /// Record a dual-tier event (`Warn+` sticky deduplicated anomaly, `Info/Debug` TTL-expirable).
    // ALLOW_REASON: mirrors `EventLogSinkPort::record_event` flat scalar signature without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &mut self,
        sev: LogSeverity,
        subsystem: u16,
        err_code: u16,
        site_hash: u32,
        subject_id: u64,
        sample_addr: u64,
        now_tick: u64,
    ) {
        EventLogSinkPort::record_event(
            &mut self.sys_log,
            sev,
            subsystem,
            err_code,
            site_hash,
            subject_id,
            sample_addr,
            now_tick,
        );
    }

    /// Encode sticky anomalies into a CRC32C-sealed `0x1002` vault buffer.
    pub fn encode_anomaly_vault(&self, out: &mut [u8]) -> usize {
        encode_anomaly_vault(self.sys_log.anomalies(), out)
    }

    /// Encode recent OpDAG nodes into a CRC32C-sealed `0x1003` vault buffer.
    pub fn encode_dag_vault(&self, max_nodes: usize, out: &mut [u8]) -> usize {
        self.op_dag.encode_recent_vault(max_nodes, out)
    }

    /// Expire stale normal-tier events and advance one daemon service tick.
    pub fn step_tick(&mut self, now_tick: u64) {
        let _ = EventLogSinkPort::expire_normal_before(
            &mut self.sys_log,
            now_tick.saturating_sub(SYSLOG_NORMAL_TTL_TICKS),
        );
        self.service_ticks = self.service_ticks.saturating_add(1);
    }

    /// Export a fixed 32-byte health & telemetry digest.
    #[must_use]
    pub fn health_digest(&self) -> LogDaemonDigest {
        let st = self.sys_log.stats();
        LogDaemonDigest {
            trace_total: self.trace_ring.total_recorded(),
            dag_total: self.op_dag.total_recorded(),
            anomaly_count: self.sys_log.anomalies().len() as u32,
            pending_flush_anomalies: u32::from(st.pending_flush_anomalies),
            normal_evicted: st.evicted_normal_ttl,
            service_ticks: self.service_ticks,
        }
    }
}

static LOGD_STATE: StaticBssSlot<LogDaemonService> = StaticBssSlot::new(LogDaemonService::ZERO);

/// Safe entry point executed by `_start(portal_va)` inside isolated Ring 1 CPL3 `LOGD.ELF`.
pub fn run_logd(_portal_va: u64) -> ! {
    let _ = LOGD_STATE.with_exclusive(|svc| {
        loop {
            let _ = sys_wait_notify(1);
            let now = user_monotonic_ticks();
            svc.step_tick(now);
        }
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
