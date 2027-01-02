//! Isolated Ring 1 CPL3 Causal Trace, OpDAG & Dual-Tier Log Daemon (`os-logd-bin`, `\EFI\OS\LOGD.ELF`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` ELF `.data`:
//! - Owns `TraceRingBuffer<64>`, `OpDagRing<32>`, `DualTierSystemLog<64, 32>`, and `SourceSeqMap<128>` in `.bss`.
//! - Ingests native binary `GOS1` execution records with full 32-bit `seq`/`parent_seq`/`corr_id`
//!   and `(origin_id, boot_gen, stream_gen)` 3-tuple causal namespace isolation.
//! - Encodes CRC32C-sealed anomaly/DAG vaults (`0x1002`/`0x1003`) and 60 B `GOS1` tail frames.
//! - Zero dependency on storage drivers, compositor, or Ring 2 UI crates.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

// ── Consolidated Submodule: `seq_map` ─────────────────────────────────────
/// Zero-heap `LogDaemonDigest` wire codec and `(origin_id, boot_gen, stream_gen, src_seq)`
/// causal sequence isolation map (`os-logd-bin`, `#![no_std]`, `#![forbid(unsafe_code)]`).
mod seq_map {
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
}

pub use seq_map::{LogDaemonDigest, SourceSeqMap};

use os_abi::codec::write_bytes;
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::SYSLOG_NORMAL_TTL_TICKS;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_LOGD,
    DAEMON_STATE_ACTIVE, DAEMON_STATE_FROZEN, DaemonCallFrame, DaemonIntakeGate, DaemonReplyFrame,
    LOGD_OP_ENCODE_VAULTS, LOGD_OP_QUERY_DIGEST_AND_TAIL, LOGD_OP_RECORD_DUAL_TIER,
    LOGD_OP_RECORD_GOS1, LOGD_OP_RECORD_OP_DAG, LOGD_OP_SET_DURABILITY_STATE,
};
pub use os_abi::durable_receipt::{LOGD_MAX_UNFLUSHED_AUDIT, LogdAuditBoundary};
use os_abi::error::KernelErrorCode;
use os_abi::gos1::{
    GOS1_FLAG_ALL, GOS1_MAX_FRAME_BYTES, Gos1ExecEvent, Gos1Frame, Gos1Header, Gos1Kind,
    Gos1Payload, Gos1ScanStep, encode_gos1_words, scan_next_gos1,
};
use os_abi::op_dag::{DIAG_DAG_VAULT_OBJ_ID, OpDagEdge, OpDagKind, OpDagRing};
use os_abi::ports::{EventLogSinkPort, LogSeverity};
use os_abi::process::kernel_diag::{DIAG_LOG_VAULT_OBJ_ID, encode_anomaly_vault};
use os_abi::process::sys_log::DualTierSystemLog;
use os_abi::trace_log::{Gos1ExecRecord, TraceEventKind, TraceRing, TraceRingBuffer};
use os_user_rt::{
    DaemonPortalServerView, StaticBssSlot, sys_exit_console, sys_wait_notify, user_monotonic_ticks,
};

/// Zero-`.data`, zero-heap Ring 1 Unified Causal Log & Trace Daemon state hosted in `.bss`.
pub struct LogDaemonService {
    pub trace_ring: TraceRingBuffer<64>,
    pub op_dag: OpDagRing<32>,
    pub sys_log: DualTierSystemLog<64, 32>,
    source_seq_map: SourceSeqMap<128>,
    pub unresolved_parent_edges: u32,
    pub intake: DaemonIntakeGate,
    pub last_req_seq: u32,
    pub audit: LogdAuditBoundary,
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
        intake: DaemonIntakeGate::ZERO,
        last_req_seq: 0,
        audit: LogdAuditBoundary::ZERO,
        service_ticks: 0,
    };

    /// Record a native 4-ring `GOS1` execution trace record directly in `.bss`.
    // ALLOW_REASON: zero-heap bare-metal trace ingestion avoids allocating intermediate descriptor structs.
    #[allow(clippy::too_many_arguments)]
    pub fn record_trace(
        &mut self,
        ring: TraceRing,
        kind: TraceEventKind,
        sev: LogSeverity,
        origin_id: u8,
        site_id: u16,
        slot: u8,
        pid: u16,
        code: u16,
        gen_id: u32,
        arg0: u32,
        arg1: u32,
        parent_seq: u32,
        corr_id: u32,
        now_tick: u64,
    ) -> Gos1ExecRecord {
        self.trace_ring.record(
            ring, kind, sev, origin_id, site_id, slot, pid, code, gen_id, arg0, arg1, parent_seq,
            corr_id, now_tick,
        )
    }

    /// Ingest an external `GOS1` execution event scoped to `(origin_id, boot_gen, stream_gen)`.
    ///
    /// Remaps `parent_seq` strictly within `(origin_id, boot_gen, stream_gen)` so remote sequence
    /// numbers never alias unrelated local records; unresolved parents record `0` and increment
    /// `unresolved_parent_edges`. Preserves all `Gos1Header` + `Gos1ExecEvent` fields losslessly.
    pub fn ingest_gos1_exec(&mut self, hdr: &Gos1Header, mut ev: Gos1ExecEvent) -> Option<u32> {
        if hdr.kind_enum() != Some(Gos1Kind::ExecEvent)
            || (hdr.flags & !GOS1_FLAG_ALL) != 0
            || hdr.payload_len != Gos1Kind::ExecEvent.payload_bytes()
            || ev.seq == 0
        {
            self.trace_ring.record_decode_drop();
            return None;
        }
        let src_seq = ev.seq;
        let mapped_parent = if ev.parent_seq == 0 {
            0
        } else if let Some(local_parent) =
            self.source_seq_map
                .lookup(hdr.origin_id, hdr.boot_gen, hdr.stream_gen, ev.parent_seq)
        {
            local_parent
        } else {
            self.unresolved_parent_edges = self.unresolved_parent_edges.saturating_add(1);
            0
        };
        ev.parent_seq = mapped_parent;
        let rec = self.trace_ring.push_record(
            Gos1ExecRecord {
                tick_lo: hdr.tick_lo,
                origin_id: hdr.origin_id,
                flags: hdr.flags,
                boot_gen: hdr.boot_gen,
                stream_gen: hdr.stream_gen,
                reserved: 0,
                event: ev,
            },
            true,
        );
        self.source_seq_map.insert(
            hdr.origin_id,
            hdr.boot_gen,
            hdr.stream_gen,
            src_seq,
            rec.event.seq,
        );
        Some(rec.event.seq)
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
        (if self.intake.active_write_gen != 0 && !self.intake.frozen {
            DAEMON_STATE_ACTIVE
        } else {
            0
        }) | (if self.intake.frozen {
            DAEMON_STATE_FROZEN
        } else {
            0
        })
    }

    fn require_active_gen(
        &mut self,
        write_gen: u32,
        allow_frozen: bool,
    ) -> Result<(), KernelErrorCode> {
        self.intake
            .require_active(write_gen, allow_frozen)
            .map_err(|e| {
                if e == KernelErrorCode::BackpressureFull {
                    KernelErrorCode::Suspended
                } else {
                    e
                }
            })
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
            write_gen: self.intake.active_write_gen,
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
                    u64::from(self.intake.rejected_stale_gen),
                ];
                Ok(())
            }
            DAEMON_OP_ACTIVATE_GEN => self.intake.promote(call.write_gen).map(|g| {
                self.last_req_seq = call.req_seq;
                rep.write_gen = g;
            }),
            DAEMON_OP_FREEZE_AND_DRAIN => {
                self.intake
                    .freeze_allow_unactivated(call.write_gen)
                    .map(|()| {
                        self.step_tick(now_tick);
                    })
            }
            LOGD_OP_RECORD_GOS1 => self
                .require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    let (hdr, ev) = if call.payload_len > 0 {
                        let plen = call.payload_len as usize;
                        if plen > payload.len() {
                            self.trace_ring.record_decode_drop();
                            return Err(KernelErrorCode::InvalidField);
                        }
                        match scan_next_gos1(&payload[..plen]) {
                            Gos1ScanStep::Frame {
                                frame:
                                    Gos1Frame {
                                        header,
                                        payload: Gos1Payload::ExecEvent(ev),
                                    },
                                consumed,
                                skipped_corrupt: 0,
                            } if consumed == plen => (header, ev),
                            _ => {
                                self.trace_ring.record_decode_drop();
                                return Err(KernelErrorCode::InvalidField);
                            }
                        }
                    } else {
                        let a0 = call.args[0];
                        let origin_id = a0 as u8;
                        let flags = (a0 >> 8) as u8;
                        let boot_gen = (a0 >> 16) as u16;
                        let stream_gen = (a0 >> 32) as u16;
                        if (flags & !GOS1_FLAG_ALL) != 0 {
                            self.trace_ring.record_decode_drop();
                            return Err(KernelErrorCode::InvalidField);
                        }
                        let tick_lo = if call.args[1] != 0 {
                            call.args[1] as u32
                        } else {
                            now_tick as u32
                        };
                        let ev = Gos1ExecEvent::from_words([
                            call.args[2],
                            call.args[3],
                            call.args[4],
                            call.args[5],
                            call.args[6],
                        ]);
                        (
                            Gos1Header::new(
                                Gos1Kind::ExecEvent,
                                flags,
                                origin_id,
                                tick_lo,
                                boot_gen,
                                stream_gen,
                            ),
                            ev,
                        )
                    };
                    let (audit_crit, emerg_revoke) =
                        self.audit.check_audit_critical_gate(call.flags)?;
                    let Some(local_seq) = self.ingest_gos1_exec(&hdr, ev) else {
                        return Err(KernelErrorCode::InvalidField);
                    };
                    self.last_req_seq = call.req_seq;
                    let r3 = if audit_crit {
                        u64::from(self.audit.commit_audit_record(emerg_revoke))
                    } else {
                        u64::from(self.intake.rejected_stale_gen)
                    };
                    rep.results = [
                        u64::from(local_seq),
                        u64::from(self.trace_ring.total_recorded())
                            | (u64::from(self.trace_ring.overwritten_count()) << 32),
                        u64::from(self.unresolved_parent_edges)
                            | (u64::from(self.trace_ring.decode_drops()) << 32),
                        r3,
                    ];
                    Ok(())
                }),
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
            LOGD_OP_RECORD_DUAL_TIER => {
                self.require_active_gen(call.write_gen, false)
                    .and_then(|()| {
                        let (audit_crit, emerg_revoke) =
                            self.audit.check_audit_critical_gate(call.flags)?;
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
                        if audit_crit {
                            rep.results[1] =
                                u64::from(self.audit.commit_audit_record(emerg_revoke));
                        }
                        Ok(())
                    })
            }
            LOGD_OP_SET_DURABILITY_STATE => {
                self.require_active_gen(call.write_gen, true)
                    .and_then(|()| {
                        rep.results = self
                            .audit
                            .set_durability_state(call.args[0] != 0, call.args[1])?;
                        Ok(())
                    })
            }
            LOGD_OP_ENCODE_VAULTS => self
                .require_active_gen(call.write_gen, true)
                .and_then(|()| {
                    self.audit.require_export_cap(call.flags)?;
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
                self.intake.require_query(call.write_gen).and_then(|()| {
                    self.audit.require_read_cap(call.flags).map(|()| {
                        let max_recs = (call.args[0] as usize).clamp(1, 16);
                        let mut emitted = 0usize;
                        let mut off = 0usize;
                        let mut frame_buf = [0u8; GOS1_MAX_FRAME_BYTES];
                        while emitted < max_recs && off + GOS1_MAX_FRAME_BYTES <= payload.len() {
                            let Some(rec) = self.trace_ring.get_recent(max_recs, emitted) else {
                                break;
                            };
                            let hdr = Gos1Header::new(
                                Gos1Kind::ExecEvent,
                                rec.flags,
                                rec.origin_id,
                                rec.tick_lo,
                                rec.boot_gen,
                                rec.stream_gen,
                            );
                            if let Some(n) =
                                encode_gos1_words(&hdr, &rec.event.to_words(), &mut frame_buf)
                            {
                                let _ = write_bytes(payload, off, &frame_buf[..n]);
                                off += n;
                                emitted += 1;
                            } else {
                                break;
                            }
                        }
                        let d = self.health_digest();
                        rep.payload_len = off as u32;
                        rep.results = [
                            emitted as u64,
                            u64::from(d.trace_total),
                            u64::from(d.dag_total),
                            u64::from(self.intake.rejected_stale_gen),
                        ];
                    })
                })
            }
            _ => Err(KernelErrorCode::Unsupported),
        };
        if let Err(err) = res {
            rep.status = err.as_u16();
        }
        rep.write_gen = self.intake.active_write_gen;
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
