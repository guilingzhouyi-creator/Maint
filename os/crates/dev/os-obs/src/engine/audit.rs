//! O(1) bounded-RAM (`<= 8 MiB` RSS) dual-plane `GOS1` audit engine (`ExecFlow` + `DataFlow` +
//! `Audit/Receipt` + COM1 trap/rescue scanner).
//!
//! Semantic exit codes (matching `TRACE_AND_RECOVERY.md` §3):
//! - `0`: Clean (`0` anomalies, `0` corrupt/decode drops, `0` traps/timeouts)
//! - `10`: Execution/data-flow anomaly (`unresolved_parent_edges`, `duplicate_seq`, `seq_gap`,
//!   `out_of_order`, `mem_leak`, `hsm_illegal_edge`, `watchdog_alert`, TX/decode/queue drops;
//!   local 64-slot ring wrap is tracked as a watermark counter & header flag rather than exit `10`)
//! - `20`: Stream/wire corruption (`corrupt_bytes_skipped > 0`, `crc_mismatch_drops > 0`,
//!   `bad_header_drops > 0`, `trailing_incomplete_bytes > 0`)
//! - `30`: Fatal hang / timeout / kernel trap / `RESCUE_EVT`

use std::collections::{HashMap, VecDeque};

use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::gos1::{
    GOS1_FLAG_DECODE_DROP_SEEN, GOS1_FLAG_RING_OVERWRITTEN, GOS1_FLAG_TX_DROP_SEEN, Gos1BootEpoch,
    Gos1DataChannel, Gos1ExecEvent, Gos1Kind, Gos1MemLedger, Gos1Payload, Gos1SysHealth,
};
use os_abi::trace_log::TraceEventKind;

use crate::codec::stream_reader::{DecodedGos1, StreamDecodeStats};
use crate::engine::histogram::LatencyHistogram;

pub const EXIT_CLEAN: i32 = 0;
pub const EXIT_ANOMALY: i32 = 10;
pub const EXIT_CORRUPT: i32 = 20;
pub const EXIT_FATAL_HANG_OR_TRAP: i32 = 30;

const RECENT_SEQ_CAP_PER_STREAM: usize = 512;
const MAX_TRACKED_STREAMS: usize = 64;
const MAX_ANOMALY_SAMPLES: usize = 64;

/// Strictly isolated 3-tuple causal namespace `(origin_id, boot_gen, stream_gen)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamTuple {
    pub origin_id: u8,
    pub boot_gen: u16,
    pub stream_gen: u16,
}

/// One concise human/AI-readable anomaly sample recorded during streaming audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditAnomalySample {
    pub kind: &'static str,
    pub file_offset: u64,
    pub origin_id: u8,
    pub boot_gen: u16,
    pub stream_gen: u16,
    pub seq: u32,
    pub parent_seq: u32,
    pub site: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone)]
struct PerStreamState {
    last_seq: u32,
    recent_seqs: VecDeque<u32>,
    last_tick: u32,
    events: u64,
}

impl PerStreamState {
    fn new() -> Self {
        Self {
            last_seq: 0,
            recent_seqs: VecDeque::with_capacity(RECENT_SEQ_CAP_PER_STREAM),
            last_tick: 0,
            events: 0,
        }
    }

    fn contains_seq(&self, seq: u32) -> bool {
        self.recent_seqs.contains(&seq)
    }

    fn record_seq(&mut self, seq: u32) {
        if self.recent_seqs.len() >= RECENT_SEQ_CAP_PER_STREAM {
            self.recent_seqs.pop_front();
        }
        self.recent_seqs.push_back(seq);
    }
}

/// Bounded per-slot physical memory tracker for 1-page conservation checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct SlotMemTrack {
    pub active: bool,
    pub pid: u16,
    pub gen_id: u32,
    pub spawn_used_pages: u32,
    pub spawn_delta_pages: u32,
}

/// Complete bounded-RAM audit summary over a `GOS1` + COM1 session.
#[derive(Debug, Clone, Default)]
pub struct AuditReport {
    pub total_frames: u64,
    pub counts_by_kind: [u64; 8],
    pub counts_by_exec_kind: HashMap<u8, u64>,
    pub boot_epochs_seen: u64,
    pub boot_epoch_switches: u64,
    pub last_boot_epoch: Option<Gos1BootEpoch>,
    pub last_sys_health: Option<Gos1SysHealth>,
    pub last_hsm_packed: u32,
    pub last_present_frame_seq: u32,
    pub exec_edges_resolved: u64,
    pub unresolved_parent_edges: u64,
    pub uncertain_cause_count: u64,
    pub duplicate_seq_count: u64,
    pub seq_gap_count: u64,
    pub out_of_order_count: u64,
    pub hsm_illegal_edges: u64,
    pub watchdog_alerts: u64,
    pub fault_events: u64,
    pub mem_ledger_spawns: u64,
    pub mem_ledger_reaps: u64,
    pub mem_ledger_compacts: u64,
    pub mem_leak_violations: u64,
    pub mem_unreclaimed_slots: u64,
    pub max_used_pages: u32,
    pub last_used_pages: u32,
    pub last_free_pages: u32,
    pub max_quarantined_pages: u16,
    pub max_upcall_drops: u16,
    pub max_gpu_drops: u16,
    pub max_input_drops: u16,
    pub max_com2_tx_drops: u16,
    pub max_ring_overwrites: u16,
    pub max_logd_unresolved: u16,
    pub flag_ring_overwritten_frames: u64,
    pub flag_tx_drop_frames: u64,
    pub flag_decode_drop_frames: u64,
    pub dataflow_samples_by_channel: [u64; 6],
    pub audit_receipts_seen: u64,
    pub stage_batches_seen: u64,
    pub decode_stats: StreamDecodeStats,
    pub com1_traps_seen: u64,
    pub com1_rescue_events_seen: u64,
    pub silent_hang_detected: bool,
    pub inter_frame_tick_hist: LatencyHistogram,
    pub samples: Vec<AuditAnomalySample>,
}

impl AuditReport {
    /// Compute canonical semantic exit code (`0` clean, `10` anomaly, `20` corrupt, `30` hang/trap).
    #[must_use]
    pub fn semantic_exit_code(&self) -> i32 {
        if self.silent_hang_detected || self.com1_traps_seen > 0 || self.com1_rescue_events_seen > 0
        {
            return EXIT_FATAL_HANG_OR_TRAP;
        }
        if self.decode_stats.corrupt_bytes_skipped > 0
            || self.decode_stats.crc_mismatch_drops > 0
            || self.decode_stats.bad_header_drops > 0
            || self.decode_stats.trailing_incomplete_bytes > 0
        {
            return EXIT_CORRUPT;
        }
        let has_anomaly = self.unresolved_parent_edges > 0
            || self.duplicate_seq_count > 0
            || self.seq_gap_count > 0
            || self.out_of_order_count > 0
            || self.hsm_illegal_edges > 0
            || self.watchdog_alerts > 0
            || self.mem_leak_violations > 0
            || self.max_upcall_drops > 0
            || self.max_gpu_drops > 0
            || self.max_input_drops > 0
            || self.max_com2_tx_drops > 0
            || self.max_logd_unresolved > 0
            || self.flag_tx_drop_frames > 0
            || self.flag_decode_drop_frames > 0;
        if has_anomaly {
            EXIT_ANOMALY
        } else {
            EXIT_CLEAN
        }
    }

    /// Render a compact JSON summary suitable for AI-Agent automated triage.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(1024);
        s.push_str("{\n");
        s.push_str(&format!(
            "  \"exit_code\": {},\n",
            self.semantic_exit_code()
        ));
        s.push_str(&format!("  \"total_frames\": {},\n", self.total_frames));
        s.push_str(&format!(
            "  \"kinds\": {{\"boot_epoch\":{},\"exec\":{},\"data_flow\":{},\"mem_ledger\":{},\"sys_health\":{},\"audit_receipt\":{},\"stage_batch\":{}}},\n",
            self.counts_by_kind[Gos1Kind::BootEpoch as usize],
            self.counts_by_kind[Gos1Kind::ExecEvent as usize],
            self.counts_by_kind[Gos1Kind::DataFlow as usize],
            self.counts_by_kind[Gos1Kind::MemLedger as usize],
            self.counts_by_kind[Gos1Kind::SysHealth as usize],
            self.counts_by_kind[Gos1Kind::AuditReceipt as usize],
            self.counts_by_kind[Gos1Kind::StageBatch as usize],
        ));
        s.push_str(&format!(
            "  \"exec_flow\": {{\"resolved_edges\":{},\"unresolved_parent_edges\":{},\"uncertain_cause\":{},\"duplicate_seq\":{},\"seq_gap\":{},\"out_of_order\":{},\"boot_epoch_switches\":{},\"hsm_illegal_edges\":{},\"watchdog_alerts\":{},\"fault_events\":{}}},\n",
            self.exec_edges_resolved,
            self.unresolved_parent_edges,
            self.uncertain_cause_count,
            self.duplicate_seq_count,
            self.seq_gap_count,
            self.out_of_order_count,
            self.boot_epoch_switches,
            self.hsm_illegal_edges,
            self.watchdog_alerts,
            self.fault_events,
        ));
        s.push_str(&format!(
            "  \"data_flow\": {{\"mem_spawns\":{},\"mem_reaps\":{},\"mem_compacts\":{},\"mem_leak_violations\":{},\"max_used_pages\":{},\"last_used_pages\":{},\"last_free_pages\":{},\"max_quarantined_pages\":{},\"drops\":{{\"upcall\":{},\"gpu\":{},\"input\":{},\"com2_tx\":{},\"ring_overwrites\":{},\"logd_unresolved\":{},\"flag_tx_drop_frames\":{},\"flag_decode_drop_frames\":{}}},\"channels\":{{\"gpu\":{},\"input\":{},\"ipc\":{},\"storage\":{},\"logd\":{}}}}},\n",
            self.mem_ledger_spawns,
            self.mem_ledger_reaps,
            self.mem_ledger_compacts,
            self.mem_leak_violations,
            self.max_used_pages,
            self.last_used_pages,
            self.last_free_pages,
            self.max_quarantined_pages,
            self.max_upcall_drops,
            self.max_gpu_drops,
            self.max_input_drops,
            self.max_com2_tx_drops,
            self.max_ring_overwrites,
            self.max_logd_unresolved,
            self.flag_tx_drop_frames,
            self.flag_decode_drop_frames,
            self.dataflow_samples_by_channel[Gos1DataChannel::GpuScanout as usize],
            self.dataflow_samples_by_channel[Gos1DataChannel::InputCursor as usize],
            self.dataflow_samples_by_channel[Gos1DataChannel::IpcSched as usize],
            self.dataflow_samples_by_channel[Gos1DataChannel::StorageClock as usize],
            self.dataflow_samples_by_channel[Gos1DataChannel::LogdAccounting as usize],
        ));
        s.push_str(&format!(
            "  \"wire\": {{\"bytes\":{},\"frames_ok\":{},\"corrupt_bytes_skipped\":{},\"bad_header_drops\":{},\"crc_mismatch_drops\":{},\"trailing_incomplete_bytes\":{}}},\n",
            self.decode_stats.bytes_processed,
            self.decode_stats.frames_ok,
            self.decode_stats.corrupt_bytes_skipped,
            self.decode_stats.bad_header_drops,
            self.decode_stats.crc_mismatch_drops,
            self.decode_stats.trailing_incomplete_bytes,
        ));
        s.push_str(&format!(
            "  \"liveness\": {{\"last_hsm_hex\":\"0x{:08x}\",\"last_present_frame_seq\":{},\"com1_traps\":{},\"com1_rescue_events\":{},\"silent_hang\":{},\"tick_delta_p50\":{},\"tick_delta_p99\":{}}},\n",
            self.last_hsm_packed,
            self.last_present_frame_seq,
            self.com1_traps_seen,
            self.com1_rescue_events_seen,
            self.silent_hang_detected,
            self.inter_frame_tick_hist.percentile_upper(50),
            self.inter_frame_tick_hist.percentile_upper(99),
        ));
        s.push_str("  \"anomaly_samples\": [");
        for (i, a) in self.samples.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "\n    {{\"kind\":\"{}\",\"offset\":{},\"origin\":{},\"boot_gen\":{},\"stream_gen\":{},\"seq\":{},\"parent_seq\":{},\"site\":\"{}\",\"detail\":\"{}\"}}",
                a.kind,
                a.file_offset,
                a.origin_id,
                a.boot_gen,
                a.stream_gen,
                a.seq,
                a.parent_seq,
                a.site,
                escape_json_str(&a.detail),
            ));
        }
        if !self.samples.is_empty() {
            s.push('\n');
            s.push_str("  ");
        }
        s.push_str("]\n}\n");
        s
    }
}

/// Streaming bounded-RAM auditor consuming `DecodedGos1` frames one-by-one.
pub struct Gos1Auditor {
    pub report: AuditReport,
    streams: HashMap<StreamTuple, PerStreamState>,
    active_boot_gen: Option<u16>,
    slots: [SlotMemTrack; 16],
    last_global_tick: Option<u32>,
    last_health_timer_irq: Option<u32>,
    stagnant_health_pulses: u32,
}

impl Default for Gos1Auditor {
    fn default() -> Self {
        Self::new()
    }
}

impl Gos1Auditor {
    #[must_use]
    pub fn new() -> Self {
        Self {
            report: AuditReport::default(),
            streams: HashMap::new(),
            active_boot_gen: None,
            slots: [SlotMemTrack::default(); 16],
            last_global_tick: None,
            last_health_timer_irq: None,
            stagnant_health_pulses: 0,
        }
    }

    pub fn set_decode_stats(&mut self, stats: StreamDecodeStats) {
        self.report.decode_stats = stats;
    }

    /// Scan COM1 console text for fatal kernel traps or emergency `RESCUE_EVT` lines.
    pub fn scan_com1_text(&mut self, text: &str) {
        for line in text.lines() {
            if line.contains("OS_KERNEL_TRAP_UNHANDLED")
                || line.contains("PANIC:")
                || line.contains("TRIPLE_FAULT")
            {
                self.report.com1_traps_seen += 1;
                self.push_sample(
                    "com1_kernel_trap",
                    0,
                    TelemetryOriginId::Kernel as u8,
                    0,
                    0,
                    0,
                    0,
                    "COM1",
                    line.trim().chars().take(120).collect(),
                );
            }
            if line.contains("RESCUE_EVT") {
                self.report.com1_rescue_events_seen += 1;
                self.push_sample(
                    "com1_rescue_evt",
                    0,
                    TelemetryOriginId::Kernel as u8,
                    0,
                    0,
                    0,
                    0,
                    "COM1",
                    line.trim().chars().take(120).collect(),
                );
            }
        }
    }

    /// Ingest one CRC-verified `GOS1` frame in O(1) time and O(1) bounded memory.
    pub fn ingest(&mut self, rec: &DecodedGos1) {
        let h = rec.frame.header;
        self.report.total_frames += 1;
        let kind_idx = usize::from(h.kind);
        if kind_idx < self.report.counts_by_kind.len() {
            self.report.counts_by_kind[kind_idx] += 1;
        }
        if (h.flags & GOS1_FLAG_RING_OVERWRITTEN) != 0 {
            self.report.flag_ring_overwritten_frames += 1;
        }
        if (h.flags & GOS1_FLAG_TX_DROP_SEEN) != 0 {
            self.report.flag_tx_drop_frames += 1;
        }
        if (h.flags & GOS1_FLAG_DECODE_DROP_SEEN) != 0 {
            self.report.flag_decode_drop_frames += 1;
        }
        if let Some(prev_t) = self.last_global_tick {
            let dt = h.tick_lo.wrapping_sub(prev_t);
            self.report.inter_frame_tick_hist.record(u64::from(dt));
        }
        self.last_global_tick = Some(h.tick_lo);

        if let Some(prev_bg) = self.active_boot_gen {
            if h.boot_gen != prev_bg {
                self.report.boot_epoch_switches += 1;
                self.active_boot_gen = Some(h.boot_gen);
                // Reset per-boot slot tracking cleanly on cross-boot boundary (never create false edges).
                self.slots = [SlotMemTrack::default(); 16];
                self.last_health_timer_irq = None;
                self.stagnant_health_pulses = 0;
            }
        } else {
            self.active_boot_gen = Some(h.boot_gen);
        }

        match rec.frame.payload {
            Gos1Payload::BootEpoch(ep) => {
                self.report.boot_epochs_seen += 1;
                self.report.last_boot_epoch = Some(ep);
            }
            Gos1Payload::ExecEvent(ev) => self.audit_exec_event(rec, ev),
            Gos1Payload::DataFlow(df) => {
                let ci = usize::from(df.channel_id);
                if ci < self.report.dataflow_samples_by_channel.len() {
                    self.report.dataflow_samples_by_channel[ci] += 1;
                }
            }
            Gos1Payload::MemLedger(ml) => self.audit_mem_ledger(rec, ml),
            Gos1Payload::SysHealth(sh) => self.audit_sys_health(rec, sh),
            Gos1Payload::AuditReceipt(_) => {
                self.report.audit_receipts_seen += 1;
            }
            Gos1Payload::StageBatch(_) => {
                self.report.stage_batches_seen += 1;
            }
        }
    }

    fn audit_exec_event(&mut self, rec: &DecodedGos1, ev: Gos1ExecEvent) {
        let h = rec.frame.header;
        *self
            .report
            .counts_by_exec_kind
            .entry(ev.event_kind)
            .or_insert(0) += 1;
        let site_name = DiagSiteId::from_u16(ev.site_id).name_and_hint().0;

        if ev.event_kind == TraceEventKind::HsmIllegalEdge as u8 {
            self.report.hsm_illegal_edges += 1;
            self.push_sample(
                "hsm_illegal_edge",
                rec.file_offset,
                h.origin_id,
                h.boot_gen,
                h.stream_gen,
                ev.seq,
                ev.parent_seq,
                site_name,
                format!("pid={} code=0x{:x} arg0=0x{:x}", ev.pid, ev.code, ev.arg0),
            );
        }
        if ev.event_kind == TraceEventKind::WatchdogL1 as u8
            || ev.event_kind == TraceEventKind::WatchdogL2 as u8
            || ev.event_kind == TraceEventKind::WatchdogL3Kill as u8
        {
            self.report.watchdog_alerts += 1;
            self.push_sample(
                "watchdog_alert",
                rec.file_offset,
                h.origin_id,
                h.boot_gen,
                h.stream_gen,
                ev.seq,
                ev.parent_seq,
                site_name,
                format!("kind={} pid={} code=0x{:x}", ev.event_kind, ev.pid, ev.code),
            );
        }
        if ev.event_kind == TraceEventKind::Ring2Fault as u8
            || ev.event_kind == TraceEventKind::DriverFault as u8
        {
            self.report.fault_events += 1;
        }
        if ev.frame_or_aux > self.report.last_present_frame_seq {
            self.report.last_present_frame_seq = ev.frame_or_aux;
        }

        // Sequence-producer 3-tuple namespace `(producer_origin, boot_gen, stream_gen)`.
        // Ring 1 `SYSD` allocates one monotonic `seq` counter across all non-kernel origins
        // (`SysGovernance`, `Drv*`, `Svc*`, `Ui*`) per `(boot_gen, stream_gen)`, while Ring 0
        // (`Kernel`) stays strictly isolated in its own producer domain.
        let producer_origin = if h.origin_id == TelemetryOriginId::Kernel as u8 {
            TelemetryOriginId::Kernel as u8
        } else {
            TelemetryOriginId::SysGovernance as u8
        };
        let tuple = StreamTuple {
            origin_id: producer_origin,
            boot_gen: h.boot_gen,
            stream_gen: h.stream_gen,
        };
        if self.streams.len() >= MAX_TRACKED_STREAMS && !self.streams.contains_key(&tuple) {
            // Bounded RSS guard: evict an arbitrary stale boot tuple if cardinality exceeded.
            if let Some(evict_k) = self
                .streams
                .keys()
                .find(|k| k.boot_gen != h.boot_gen)
                .copied()
                .or_else(|| self.streams.keys().next().copied())
            {
                self.streams.remove(&evict_k);
            }
        }
        let st = self
            .streams
            .entry(tuple)
            .or_insert_with(PerStreamState::new);
        let prev = st.last_seq;
        let is_dup = ev.seq != 0 && st.contains_seq(ev.seq);
        let parent_ok = ev.parent_seq == 0 || st.contains_seq(ev.parent_seq);
        let mut is_gap = false;
        let mut is_ooo = false;
        if prev != 0 && ev.seq != 0 {
            let expected = expected_next_seq(prev);
            if is_dup {
                // Duplicate handled below.
            } else if ev.seq == expected {
                st.last_seq = ev.seq;
            } else {
                // Modular signed distance handles `u32::MAX -> 1` wraparound cleanly without false OOO.
                let forward_dist = seq_forward_distance(prev, ev.seq);
                if forward_dist > 0 && forward_dist < 0x4000_0000 {
                    is_gap = true;
                    st.last_seq = ev.seq;
                } else {
                    is_ooo = true;
                }
            }
        } else if ev.seq != 0 {
            st.last_seq = ev.seq;
        }
        if ev.seq != 0 && !is_dup {
            st.record_seq(ev.seq);
        }
        st.last_tick = h.tick_lo;
        st.events += 1;

        if is_dup {
            self.report.duplicate_seq_count += 1;
            self.push_sample(
                "duplicate_seq",
                rec.file_offset,
                h.origin_id,
                h.boot_gen,
                h.stream_gen,
                ev.seq,
                ev.parent_seq,
                site_name,
                format!("prev_seq={prev}"),
            );
        }
        if is_gap {
            self.report.seq_gap_count += 1;
            self.push_sample(
                "seq_gap",
                rec.file_offset,
                h.origin_id,
                h.boot_gen,
                h.stream_gen,
                ev.seq,
                ev.parent_seq,
                site_name,
                format!("expected={} got={}", expected_next_seq(prev), ev.seq),
            );
        }
        if is_ooo {
            self.report.out_of_order_count += 1;
            self.push_sample(
                "out_of_order",
                rec.file_offset,
                h.origin_id,
                h.boot_gen,
                h.stream_gen,
                ev.seq,
                ev.parent_seq,
                site_name,
                format!("prev_seq={prev} got={}", ev.seq),
            );
        }
        if ev.parent_seq != 0 {
            if parent_ok {
                self.report.exec_edges_resolved += 1;
            } else {
                self.report.unresolved_parent_edges += 1;
                self.report.uncertain_cause_count += 1;
                self.push_sample(
                    "unresolved_parent_edge",
                    rec.file_offset,
                    h.origin_id,
                    h.boot_gen,
                    h.stream_gen,
                    ev.seq,
                    ev.parent_seq,
                    site_name,
                    format!(
                        "parent_seq={} missing in tuple ({},{},{})",
                        ev.parent_seq, h.origin_id, h.boot_gen, h.stream_gen
                    ),
                );
            }
        }
    }

    fn audit_mem_ledger(&mut self, rec: &DecodedGos1, ml: Gos1MemLedger) {
        let h = rec.frame.header;
        self.report.last_used_pages = ml.used_pages;
        self.report.last_free_pages = ml.free_pages;
        self.report.max_used_pages = self.report.max_used_pages.max(ml.used_pages);
        self.report.max_quarantined_pages =
            self.report.max_quarantined_pages.max(ml.quarantined_pages);

        let slot = usize::from(ml.slot_idx);
        match ml.event_kind {
            1 => {
                // Spawn
                self.report.mem_ledger_spawns += 1;
                if slot < self.slots.len() {
                    self.slots[slot] = SlotMemTrack {
                        active: true,
                        pid: ml.pid,
                        gen_id: ml.instance_gen,
                        spawn_used_pages: ml.used_pages,
                        spawn_delta_pages: ml.slot_committed_pages,
                    };
                }
            }
            2 => {
                // Reap: Ring 0 passes `reclaimed_pages` in `slot_committed_pages`.
                // Strict 1-page conservation: reclaimed_pages MUST be >= spawn_delta_pages
                // and Ring 0 `leak_verdict` MUST be < 2 (checked even if `slot_idx >= 16`).
                self.report.mem_ledger_reaps += 1;
                let (prev_spawn, short_reclaim) = if slot < self.slots.len() {
                    let prev = self.slots[slot];
                    self.slots[slot].active = false;
                    (
                        prev.spawn_delta_pages,
                        prev.active
                            && prev.spawn_delta_pages > 0
                            && ml.slot_committed_pages < prev.spawn_delta_pages,
                    )
                } else {
                    (0, false)
                };
                if short_reclaim || ml.leak_verdict >= 2 {
                    self.report.mem_leak_violations += 1;
                    self.push_sample(
                        "mem_conservation_leak",
                        rec.file_offset,
                        h.origin_id,
                        h.boot_gen,
                        h.stream_gen,
                        0,
                        0,
                        DiagSiteId::from_u16(ml.site_id).name_and_hint().0,
                        format!(
                            "slot={} pid={} spawn_pages={} reclaimed_pages={} verdict={}",
                            ml.slot_idx,
                            ml.pid,
                            prev_spawn,
                            ml.slot_committed_pages,
                            ml.leak_verdict
                        ),
                    );
                }
            }
            3 => {
                self.report.mem_ledger_compacts += 1;
            }
            4 => {
                // Periodic leak verdict >= 2 (Suspected / Quarantined)
                if ml.leak_verdict >= 2 {
                    self.report.mem_leak_violations += 1;
                    self.push_sample(
                        "mem_leak_verdict",
                        rec.file_offset,
                        h.origin_id,
                        h.boot_gen,
                        h.stream_gen,
                        0,
                        0,
                        DiagSiteId::from_u16(ml.site_id).name_and_hint().0,
                        format!(
                            "slot={} pid={} verdict={} pages={}",
                            ml.slot_idx, ml.pid, ml.leak_verdict, ml.slot_committed_pages
                        ),
                    );
                }
            }
            _ => {}
        }
    }

    fn audit_sys_health(&mut self, rec: &DecodedGos1, sh: Gos1SysHealth) {
        self.report.last_sys_health = Some(sh);
        self.report.last_hsm_packed = sh.hsm_4domain_packed;
        self.report.last_used_pages = sh.used_pages;
        self.report.last_free_pages = sh.free_pages;
        self.report.max_used_pages = self.report.max_used_pages.max(sh.used_pages);
        self.report.max_quarantined_pages =
            self.report.max_quarantined_pages.max(sh.quarantined_pages);
        self.report.max_upcall_drops = self.report.max_upcall_drops.max(sh.upcall_drops);
        self.report.max_gpu_drops = self.report.max_gpu_drops.max(sh.gpu_drops);
        self.report.max_input_drops = self.report.max_input_drops.max(sh.input_drops);
        self.report.max_com2_tx_drops = self.report.max_com2_tx_drops.max(sh.com2_tx_drops);
        self.report.max_ring_overwrites = self.report.max_ring_overwrites.max(sh.ring_overwrites);
        self.report.max_logd_unresolved = self.report.max_logd_unresolved.max(sh.logd_unresolved);
        if sh.last_present_frame_seq > self.report.last_present_frame_seq {
            self.report.last_present_frame_seq = sh.last_present_frame_seq;
        }
        if let Some(prev_irq) = self.last_health_timer_irq {
            if sh.timer_irq_lo == prev_irq {
                self.stagnant_health_pulses += 1;
                if self.stagnant_health_pulses >= 3 {
                    self.report.silent_hang_detected = true;
                    let h = rec.frame.header;
                    self.push_sample(
                        "silent_hang_stagnant_timer",
                        rec.file_offset,
                        h.origin_id,
                        h.boot_gen,
                        h.stream_gen,
                        0,
                        0,
                        "Gos1SysHealth",
                        format!("timer_irq_lo stuck at {}", sh.timer_irq_lo),
                    );
                }
            } else {
                self.stagnant_health_pulses = 0;
            }
        }
        self.last_health_timer_irq = Some(sh.timer_irq_lo);
    }

    // ALLOW_REASON: internal sample helper packs 9 flat audit coordinates without heap wrapper overhead
    #[allow(clippy::too_many_arguments)]
    fn push_sample(
        &mut self,
        kind: &'static str,
        file_offset: u64,
        origin_id: u8,
        boot_gen: u16,
        stream_gen: u16,
        seq: u32,
        parent_seq: u32,
        site: &'static str,
        detail: String,
    ) {
        if self.report.samples.len() < MAX_ANOMALY_SAMPLES {
            self.report.samples.push(AuditAnomalySample {
                kind,
                file_offset,
                origin_id,
                boot_gen,
                stream_gen,
                seq,
                parent_seq,
                site,
                detail,
            });
        }
    }

    /// Finalize audit accounting (`mem_unreclaimed_slots`).
    #[must_use]
    pub fn finish(mut self) -> AuditReport {
        self.report.mem_unreclaimed_slots = self.slots.iter().filter(|s| s.active).count() as u64;
        self.report
    }
}

/// Compute next valid non-zero 32-bit sequence (`u32::MAX` wraps to `1`, matching `wrapping_add(1).max(1)`).
#[inline]
#[must_use]
pub const fn expected_next_seq(prev: u32) -> u32 {
    let next = prev.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

/// Forward distance in non-zero `1..=u32::MAX` sequence space (handles `u32::MAX -> 1` wrap).
#[inline]
#[must_use]
pub const fn seq_forward_distance(prev: u32, cur: u32) -> u32 {
    if cur >= prev {
        cur - prev
    } else {
        // Wrap skips 0 (`u32::MAX -> 1` has distance 1).
        (u32::MAX - prev).wrapping_add(cur)
    }
}

#[must_use]
pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}
