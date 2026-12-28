//! Isolated Ring 1 CPL3 Causal Trace, OpDAG & Dual-Tier Log Daemon (`os-logd-bin`, `\EFI\OS\LOGD.ELF`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` ELF `.data`:
//! - Owns `TraceRingBuffer<64>`, `OpDagRing<32>`, and `DualTierSystemLog<64, 32>` in `.bss`.
//! - Encodes/decodes lossless `TRACE_V2` wire triples and CRC32C-sealed anomaly/DAG vaults (`0x1002`/`0x1003`).
//! - Zero dependency on storage drivers, compositor, or Ring 2 UI crates.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use os_abi::codec::write_bytes;
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::SYSLOG_NORMAL_TTL_TICKS;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_LOGD,
    DAEMON_STATE_ACTIVE, DAEMON_STATE_FROZEN, DaemonCallFrame, DaemonReplyFrame,
    LOGD_FLAG_AUDIT_CRITICAL, LOGD_OP_ENCODE_VAULTS, LOGD_OP_QUERY_DIGEST_AND_TAIL,
    LOGD_OP_RECORD_DUAL_TIER, LOGD_OP_RECORD_OP_DAG, LOGD_OP_RECORD_TRACE_V2,
};
use os_abi::error::KernelErrorCode;
use os_abi::op_dag::{DIAG_DAG_VAULT_OBJ_ID, OpDagEdge, OpDagKind, OpDagRing};
use os_abi::ports::{EventLogSinkPort, LogSeverity};
use os_abi::process::kernel_diag::{DIAG_LOG_VAULT_OBJ_ID, encode_anomaly_vault};
use os_abi::process::sys_log::DualTierSystemLog;
use os_abi::trace_log::{TraceEventKind, TraceRecord, TraceRing, TraceRingBuffer};
use os_user_rt::{
    DaemonPortalServerView, StaticBssSlot, sys_exit_console, sys_wait_notify, user_monotonic_ticks,
};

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
    pub active_write_gen: u32,
    pub frozen: bool,
    pub last_req_seq: u32,
    pub rejected_stale_gen: u32,
    pub audit_ack_seq: u32,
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
        active_write_gen: 0,
        frozen: false,
        last_req_seq: 0,
        rejected_stale_gen: 0,
        audit_ack_seq: 0,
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

    #[inline]
    const fn state_flags(&self) -> u8 {
        (if self.active_write_gen != 0 && !self.frozen {
            DAEMON_STATE_ACTIVE
        } else {
            0
        }) | (if self.frozen { DAEMON_STATE_FROZEN } else { 0 })
    }

    fn require_active_gen(
        &mut self,
        write_gen: u32,
        allow_frozen: bool,
    ) -> Result<(), KernelErrorCode> {
        if self.active_write_gen == 0 || write_gen != self.active_write_gen {
            self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if !allow_frozen && self.frozen {
            return Err(KernelErrorCode::Suspended);
        }
        Ok(())
    }

    /// Execute one CRC32C-validated `DaemonCallFrame` against `LogDaemonService`, returning a
    /// CRC32C-sealed `DaemonReplyFrame` and populating `payload` when applicable.
    pub fn handle_portal_call(
        &mut self,
        call: &DaemonCallFrame,
        payload: &mut [u8],
        now_tick: u64,
    ) -> DaemonReplyFrame {
        let mut rep = DaemonReplyFrame {
            service_kind: DAEMON_SERVICE_LOGD,
            resp_seq: call.req_seq,
            write_gen: self.active_write_gen,
            ..DaemonReplyFrame::empty()
        };
        if let Err(err) = call.validate(DAEMON_SERVICE_LOGD) {
            rep.status = err.as_u16();
            rep.state_flags = self.state_flags();
            return rep.seal();
        }
        let res: Result<(), KernelErrorCode> = match call.op_code {
            DAEMON_OP_PING => {
                let d = self.health_digest();
                rep.results = [
                    u64::from(d.trace_total),
                    u64::from(d.dag_total),
                    u64::from(d.anomaly_count),
                    u64::from(self.rejected_stale_gen),
                ];
                Ok(())
            }
            DAEMON_OP_ACTIVATE_GEN => {
                if call.write_gen == 0 || call.write_gen <= self.active_write_gen {
                    self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
                    Err(KernelErrorCode::InvalidGeneration)
                } else {
                    self.active_write_gen = call.write_gen;
                    self.frozen = false;
                    self.last_req_seq = call.req_seq;
                    rep.write_gen = self.active_write_gen;
                    Ok(())
                }
            }
            DAEMON_OP_FREEZE_AND_DRAIN => {
                if self.active_write_gen != 0 && call.write_gen != self.active_write_gen {
                    self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
                    Err(KernelErrorCode::InvalidGeneration)
                } else {
                    self.frozen = true;
                    self.step_tick(now_tick);
                    Ok(())
                }
            }
            LOGD_OP_RECORD_TRACE_V2 => {
                self.require_active_gen(call.write_gen, false)
                    .and_then(|()| {
                        let origin_id = (call.args[0] & 0xFFFF) as u16;
                        let boot_gen = (call.args[0] >> 32) as u32;
                        let words = [call.args[1], call.args[2], call.args[3]];
                        let Some(local_seq) =
                            self.ingest_trace_v2_from_source(origin_id, boot_gen, words, now_tick)
                        else {
                            return Err(KernelErrorCode::InvalidField);
                        };
                        self.last_req_seq = call.req_seq;
                        let r3 = if (call.flags & LOGD_FLAG_AUDIT_CRITICAL) != 0 {
                            self.audit_ack_seq = self.audit_ack_seq.wrapping_add(1).max(1);
                            u64::from(self.audit_ack_seq)
                        } else {
                            u64::from(self.rejected_stale_gen)
                        };
                        rep.results = [
                            u64::from(local_seq),
                            u64::from(self.trace_ring.total_recorded()),
                            u64::from(self.unresolved_parent_edges),
                            r3,
                        ];
                        Ok(())
                    })
            }
            LOGD_OP_RECORD_OP_DAG => self.require_active_gen(call.write_gen, false).map(|()| {
                let a0 = call.args[0];
                let ring = (a0 & 0xFF) as u8;
                let kind = OpDagKind::from_u8(((a0 >> 8) & 0xFF) as u8);
                let edge = OpDagEdge::from_u8(((a0 >> 16) & 0xFF) as u8);
                let pid = ((a0 >> 24) & 0xFFFF) as u16;
                let err_code = ((a0 >> 40) & 0xFFFF) as u16;
                self.record_dag(
                    ring,
                    kind,
                    edge,
                    pid,
                    call.args[1] as u32,
                    err_code,
                    now_tick,
                );
                self.last_req_seq = call.req_seq;
                rep.results[0] = u64::from(self.op_dag.total_recorded());
            }),
            LOGD_OP_RECORD_DUAL_TIER => self.require_active_gen(call.write_gen, false).map(|()| {
                let a0 = call.args[0];
                let sev = LogSeverity::from_u8((a0 & 0xFF) as u8);
                let subsystem = ((a0 >> 16) & 0xFFFF) as u16;
                let err_code = ((a0 >> 32) & 0xFFFF) as u16;
                self.record_event(
                    sev,
                    subsystem,
                    err_code,
                    call.args[1] as u32,
                    call.args[2],
                    call.args[3],
                    now_tick,
                );
                self.last_req_seq = call.req_seq;
                rep.results[0] = self.sys_log.anomalies().len() as u64;
                if (call.flags & LOGD_FLAG_AUDIT_CRITICAL) != 0 {
                    self.audit_ack_seq = self.audit_ack_seq.wrapping_add(1).max(1);
                    rep.results[1] = u64::from(self.audit_ack_seq);
                }
            }),
            LOGD_OP_ENCODE_VAULTS => self
                .require_active_gen(call.write_gen, true)
                .and_then(|()| {
                    let vault_id = call.args[0];
                    let written = if vault_id == DIAG_LOG_VAULT_OBJ_ID {
                        self.encode_anomaly_vault(payload)
                    } else if vault_id == DIAG_DAG_VAULT_OBJ_ID {
                        let max_n = (call.args[1] as usize).clamp(1, 32);
                        self.encode_dag_vault(max_n, payload)
                    } else {
                        return Err(KernelErrorCode::InvalidField);
                    };
                    rep.payload_len = written as u32;
                    rep.results[0] = written as u64;
                    Ok(())
                }),
            LOGD_OP_QUERY_DIGEST_AND_TAIL => {
                if self.active_write_gen != 0 && call.write_gen != self.active_write_gen {
                    self.rejected_stale_gen = self.rejected_stale_gen.saturating_add(1);
                    Err(KernelErrorCode::InvalidGeneration)
                } else {
                    let max_recs = (call.args[0] as usize).clamp(1, 16);
                    let mut emitted = 0usize;
                    let mut off = 0usize;
                    while emitted < max_recs && off + 24 <= payload.len() {
                        let Some(rec) = self.trace_ring.get_recent(max_recs, emitted) else {
                            break;
                        };
                        let [w0, w1, w2] = rec.pack_v2_words();
                        let _ = write_bytes(payload, off, &w0.to_le_bytes());
                        let _ = write_bytes(payload, off + 8, &w1.to_le_bytes());
                        let _ = write_bytes(payload, off + 16, &w2.to_le_bytes());
                        off += 24;
                        emitted += 1;
                    }
                    let d = self.health_digest();
                    rep.payload_len = off as u32;
                    rep.results = [
                        emitted as u64,
                        u64::from(d.trace_total),
                        u64::from(d.dag_total),
                        u64::from(self.rejected_stale_gen),
                    ];
                    Ok(())
                }
            }
            _ => Err(KernelErrorCode::Unsupported),
        };
        if let Err(err) = res {
            rep.status = err.as_u16();
        }
        rep.write_gen = self.active_write_gen;
        rep.state_flags = self.state_flags();
        rep.digest = self.health_digest().to_le_bytes();
        rep.seal()
    }
}

static LOGD_STATE: StaticBssSlot<LogDaemonService> = StaticBssSlot::new(LogDaemonService::ZERO);

/// Safe entry point executed by `_start(portal_va)` inside isolated Ring 1 CPL3 `LOGD.ELF`.
pub fn run_logd(portal_va: u64) -> ! {
    let Ok(mut portal) = DaemonPortalServerView::from_user_va(portal_va) else {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    };
    let _ = LOGD_STATE.with_exclusive(|svc| {
        loop {
            let now = user_monotonic_ticks();
            portal.with_regions(|r| {
                let call = *r.call;
                *r.reply = svc.handle_portal_call(&call, r.payload, now);
            });
            svc.step_tick(now);
            let _ = sys_wait_notify(0);
        }
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
