//! Sub-20ms indexed query & human/NDJSON rendering engine for `GOS1` streams.

use std::io;
use std::path::Path;

use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::gos1::{Gos1DataChannel, Gos1Kind, Gos1Payload};
use os_abi::trace_log::TraceEventKind;

use crate::codec::columnar_index::{
    Gix1Index, IndexQueryFilter, frame_matches_filter, kind_mask_for,
};
use crate::codec::stream_reader::{DecodedGos1, Gos1StreamDecoder};

#[derive(Debug, Clone, Default)]
pub struct QueryRequest {
    pub exec_flow: bool,
    pub data_flow: bool,
    pub anomalies_only: bool,
    pub around_seq: Option<(u32, u32)>,
    pub pid: Option<u16>,
    pub origin_id: Option<u8>,
    pub frame_range: Option<(u32, u32)>,
    pub limit: usize,
    pub ndjson: bool,
}

#[derive(Debug, Clone)]
pub struct QueryResult {
    pub blocks_scanned: usize,
    pub total_blocks: usize,
    pub frames: Vec<DecodedGos1>,
}

/// Execute a filtered query using `index.gix1` when present (or streaming fallback if unindexed).
pub fn execute_query(
    gos1_path: &Path,
    index: Option<&Gix1Index>,
    req: &QueryRequest,
) -> io::Result<QueryResult> {
    let mut filter = IndexQueryFilter {
        origin_id: req.origin_id,
        pid: req.pid,
        frame_range: req.frame_range,
        ..IndexQueryFilter::default()
    };
    if let Some((center, radius)) = req.around_seq {
        filter.seq_range = Some((center.saturating_sub(radius), center.saturating_add(radius)));
    }
    if req.exec_flow && !req.data_flow {
        filter.kind_mask = Some(kind_mask_for(&[
            Gos1Kind::BootEpoch,
            Gos1Kind::ExecEvent,
            Gos1Kind::AuditReceipt,
        ]));
    } else if req.data_flow && !req.exec_flow {
        filter.kind_mask = Some(kind_mask_for(&[
            Gos1Kind::DataFlow,
            Gos1Kind::MemLedger,
            Gos1Kind::SysHealth,
            Gos1Kind::StageBatch,
        ]));
    }

    let cap = if req.limit == 0 { 256 } else { req.limit };
    let mut frames = Vec::with_capacity(cap.min(4096));
    let (blocks_scanned, total_blocks) = if let Some(idx) = index {
        let (scanned, _) = idx.scan_filtered(gos1_path, filter, |rec| {
            if req.anomalies_only && !is_anomalous_frame(&rec) {
                return true;
            }
            frames.push(rec);
            req.limit == 0 || frames.len() < req.limit
        })?;
        (scanned, idx.blocks.len())
    } else {
        Gos1StreamDecoder::decode_file(gos1_path, |rec| {
            if req.limit != 0 && frames.len() >= req.limit {
                return;
            }
            if req.anomalies_only && !is_anomalous_frame(&rec) {
                return;
            }
            if !frame_matches_filter(&rec, filter) {
                return;
            }
            frames.push(rec);
        })?;
        (0, 0)
    };
    Ok(QueryResult {
        blocks_scanned,
        total_blocks,
        frames,
    })
}

#[must_use]
pub fn is_anomalous_frame(rec: &DecodedGos1) -> bool {
    match rec.frame.payload {
        Gos1Payload::ExecEvent(ev) => {
            ev.sev >= 2
                || ev.event_kind == TraceEventKind::HsmIllegalEdge as u8
                || ev.event_kind == TraceEventKind::WatchdogL1 as u8
                || ev.event_kind == TraceEventKind::WatchdogL2 as u8
                || ev.event_kind == TraceEventKind::WatchdogL3Kill as u8
                || ev.event_kind == TraceEventKind::Ring2Fault as u8
                || ev.event_kind == TraceEventKind::DriverFault as u8
                || ev.event_kind == TraceEventKind::MemQuotaReject as u8
                || ev.event_kind == TraceEventKind::IdlCallReject as u8
        }
        Gos1Payload::MemLedger(ml) => ml.leak_verdict >= 2,
        Gos1Payload::SysHealth(sh) => {
            sh.upcall_drops > 0
                || sh.gpu_drops > 0
                || sh.input_drops > 0
                || sh.com2_tx_drops > 0
                || sh.logd_unresolved > 0
        }
        _ => false,
    }
}

/// Format one `DecodedGos1` frame as a single compact human-readable or NDJSON line.
#[must_use]
pub fn format_frame_line(rec: &DecodedGos1, ndjson: bool) -> String {
    let h = rec.frame.header;
    let kind_lbl = h.kind_enum().map_or("unknown", Gos1Kind::label);
    let orig_lbl = origin_name(h.origin_id);
    if ndjson {
        return match rec.frame.payload {
            Gos1Payload::BootEpoch(ep) => format!(
                "{{\"off\":{},\"kind\":\"{}\",\"tick\":{},\"bg\":{},\"sg\":{},\"fb\":\"{}x{}\",\"cpus\":{},\"mem_pages\":{},\"daemons\":{},\"os_ver\":\"0x{:08x}\"}}",
                rec.file_offset,
                kind_lbl,
                h.tick_lo,
                h.boot_gen,
                h.stream_gen,
                ep.fb_w,
                ep.fb_h,
                ep.online_cpus,
                ep.mem_total_pages,
                ep.daemons_mask_lo,
                ep.os_ver_packed,
            ),
            Gos1Payload::ExecEvent(ev) => {
                let (sname, shint) = DiagSiteId::from_u16(ev.site_id).name_and_hint();
                format!(
                    "{{\"off\":{},\"kind\":\"{}\",\"origin\":\"{}\",\"tick\":{},\"bg\":{},\"sg\":{},\"seq\":{},\"parent\":{},\"corr\":{},\"ev\":{},\"pid\":{},\"slot\":{},\"code\":\"0x{:04x}\",\"arg0\":\"0x{:08x}\",\"arg1\":\"0x{:08x}\",\"site\":\"{}\",\"hint\":\"{}\"}}",
                    rec.file_offset,
                    kind_lbl,
                    orig_lbl,
                    h.tick_lo,
                    h.boot_gen,
                    h.stream_gen,
                    ev.seq,
                    ev.parent_seq,
                    ev.corr_id,
                    ev.event_kind,
                    ev.pid,
                    ev.slot,
                    ev.code,
                    ev.arg0,
                    ev.arg1,
                    sname,
                    shint,
                )
            }
            Gos1Payload::DataFlow(df) => format!(
                "{{\"off\":{},\"kind\":\"{}\",\"tick\":{},\"ch\":{},\"seq\":{},\"m\":[{},{},{},{},{},{}]}}",
                rec.file_offset,
                kind_lbl,
                h.tick_lo,
                df.channel_id,
                df.sample_seq,
                df.metrics[0],
                df.metrics[1],
                df.metrics[2],
                df.metrics[3],
                df.metrics[4],
                df.metrics[5],
            ),
            Gos1Payload::MemLedger(ml) => format!(
                "{{\"off\":{},\"kind\":\"{}\",\"tick\":{},\"op\":{},\"slot\":{},\"pid\":{},\"used\":{},\"free\":{},\"slot_pages\":{},\"quar\":{},\"verdict\":{}}}",
                rec.file_offset,
                kind_lbl,
                h.tick_lo,
                ml.event_kind,
                ml.slot_idx,
                ml.pid,
                ml.used_pages,
                ml.free_pages,
                ml.slot_committed_pages,
                ml.quarantined_pages,
                ml.leak_verdict,
            ),
            Gos1Payload::SysHealth(sh) => format!(
                "{{\"off\":{},\"kind\":\"{}\",\"tick\":{},\"irq\":{},\"used\":{},\"free\":{},\"hsm\":\"0x{:08x}\",\"frame\":{},\"procs\":\"0x{:04x}\",\"drops\":[{},{},{},{}],\"unres\":{}}}",
                rec.file_offset,
                kind_lbl,
                h.tick_lo,
                sh.timer_irq_lo,
                sh.used_pages,
                sh.free_pages,
                sh.hsm_4domain_packed,
                sh.last_present_frame_seq,
                sh.active_procs_mask,
                sh.upcall_drops,
                sh.gpu_drops,
                sh.input_drops,
                sh.com2_tx_drops,
                sh.logd_unresolved,
            ),
            Gos1Payload::AuditReceipt(ar) => format!(
                "{{\"off\":{},\"kind\":\"{}\",\"tick\":{},\"seq\":{},\"sub\":{},\"dec\":{},\"pid\":{},\"op\":{},\"req\":{},\"status\":{}}}",
                rec.file_offset,
                kind_lbl,
                h.tick_lo,
                ar.seq,
                ar.subtype,
                ar.decision,
                ar.subject_pid,
                ar.op_ver,
                ar.req_id,
                ar.reason_or_deadline,
            ),
            Gos1Payload::StageBatch(sb) => format!(
                "{{\"off\":{},\"kind\":\"{}\",\"tick\":{},\"count\":{}}}",
                rec.file_offset, kind_lbl, h.tick_lo, sb.count,
            ),
        };
    }

    match rec.frame.payload {
        Gos1Payload::BootEpoch(ep) => format!(
            "[t={:10}] BOOT_EPOCH bg={} fb={}x{} cpus={} mem={}p daemons=0x{:02x} dev={}",
            h.tick_lo,
            h.boot_gen,
            ep.fb_w,
            ep.fb_h,
            ep.online_cpus,
            ep.mem_total_pages,
            ep.daemons_mask_lo,
            ep.profile_flags
        ),
        Gos1Payload::ExecEvent(ev) => {
            let (sname, shint) = DiagSiteId::from_u16(ev.site_id).name_and_hint();
            format!(
                "[t={:10}] EXEC #{:<5} p={:<5} c={:<4} {} pid={} slot={} k={} code=0x{:04x} a=({:#x},{:#x}) {} ({})",
                h.tick_lo,
                ev.seq,
                ev.parent_seq,
                ev.corr_id,
                orig_lbl,
                ev.pid,
                ev.slot,
                ev.event_kind,
                ev.code,
                ev.arg0,
                ev.arg1,
                sname,
                shint,
            )
        }
        Gos1Payload::DataFlow(df) => {
            let ch = match Gos1DataChannel::from_u8(df.channel_id) {
                Some(Gos1DataChannel::GpuScanout) => "gpu",
                Some(Gos1DataChannel::InputCursor) => "input",
                Some(Gos1DataChannel::IpcSched) => "ipc",
                Some(Gos1DataChannel::StorageClock) => "storage",
                Some(Gos1DataChannel::LogdAccounting) => "logd",
                None => "unk",
            };
            format!(
                "[t={:10}] DATA[{ch}] #{:<4} m=[{}, {}, {}, {}, {}, {}]",
                h.tick_lo,
                df.sample_seq,
                df.metrics[0],
                df.metrics[1],
                df.metrics[2],
                df.metrics[3],
                df.metrics[4],
                df.metrics[5],
            )
        }
        Gos1Payload::MemLedger(ml) => format!(
            "[t={:10}] MEM_LEDGER op={} slot={} pid={} used={} free={} slot_pages={} quar={} verdict={}",
            h.tick_lo,
            ml.event_kind,
            ml.slot_idx,
            ml.pid,
            ml.used_pages,
            ml.free_pages,
            ml.slot_committed_pages,
            ml.quarantined_pages,
            ml.leak_verdict
        ),
        Gos1Payload::SysHealth(sh) => format!(
            "[t={:10}] HEALTH irq={} mem={}/{}p hsm=0x{:08x} fseq={} procs=0x{:04x} drops=(u={},g={},i={},tx={}) unres={}",
            h.tick_lo,
            sh.timer_irq_lo,
            sh.used_pages,
            sh.free_pages,
            sh.hsm_4domain_packed,
            sh.last_present_frame_seq,
            sh.active_procs_mask,
            sh.upcall_drops,
            sh.gpu_drops,
            sh.input_drops,
            sh.com2_tx_drops,
            sh.logd_unresolved,
        ),
        Gos1Payload::AuditReceipt(ar) => format!(
            "[t={:10}] AUDIT sub={} seq={} pid={} dec={} op=0x{:04x} req={} status={}",
            h.tick_lo,
            ar.subtype,
            ar.seq,
            ar.subject_pid,
            ar.decision,
            ar.op_ver,
            ar.req_id,
            ar.reason_or_deadline
        ),
        Gos1Payload::StageBatch(sb) => {
            format!("[t={:10}] STAGE_BATCH count={}", h.tick_lo, sb.count)
        }
    }
}

#[must_use]
pub const fn origin_name(origin_id: u8) -> &'static str {
    TelemetryOriginId::from_u8(origin_id).label()
}
