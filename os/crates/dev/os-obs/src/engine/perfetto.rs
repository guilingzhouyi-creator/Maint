//! Dual-plane Chrome Trace / Perfetto JSON exporter (`ExecFlow` instant/flow tracks + `DataFlow`
//! counters + `MemLedger` + `SysHealth` tracks, zero external dependencies).

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use os_abi::diag_site::DiagSiteId;
use os_abi::gos1::Gos1Payload;

use crate::codec::stream_reader::Gos1StreamDecoder;
use crate::engine::query::origin_name;

/// Stream-convert a `.gos1` binary stream directly into a Perfetto / Chrome Trace JSON file.
pub fn export_perfetto_json(
    gos1_path: &Path,
    out_path: &Path,
    max_events: usize,
) -> io::Result<usize> {
    let f = File::create(out_path)?;
    let mut w = BufWriter::with_capacity(64 * 1024, f);
    w.write_all(b"{\"displayTimeUnit\":\"ns\",\"traceEvents\":[\n")?;
    let mut written = 0usize;
    let mut write_err: Option<io::Error> = None;

    Gos1StreamDecoder::decode_file(gos1_path, |rec| {
        if write_err.is_some() || (max_events != 0 && written >= max_events) {
            return;
        }
        let h = rec.frame.header;
        let ts = u64::from(h.tick_lo);
        let line = match rec.frame.payload {
            Gos1Payload::BootEpoch(ep) => Some(format!(
                "{{\"name\":\"boot.epoch\",\"cat\":\"exec\",\"ph\":\"i\",\"s\":\"g\",\"ts\":{ts},\"pid\":0,\"tid\":0,\"args\":{{\"bg\":{},\"fb\":\"{}x{}\",\"cpus\":{},\"mem_pages\":{}}}}}",
                h.boot_gen, ep.fb_w, ep.fb_h, ep.online_cpus, ep.mem_total_pages
            )),
            Gos1Payload::ExecEvent(ev) => {
                let sname = DiagSiteId::from_u16(ev.site_id).name_and_hint().0;
                Some(format!(
                    "{{\"name\":\"{sname}\",\"cat\":\"exec\",\"ph\":\"i\",\"s\":\"t\",\"ts\":{ts},\"pid\":{},\"tid\":{},\"args\":{{\"origin\":\"{}\",\"seq\":{},\"parent\":{},\"corr\":{},\"code\":\"0x{:04x}\",\"arg0\":\"0x{:08x}\"}}}}",
                    ev.pid,
                    h.origin_id,
                    origin_name(h.origin_id),
                    ev.seq,
                    ev.parent_seq,
                    ev.corr_id,
                    ev.code,
                    ev.arg0,
                ))
            }
            Gos1Payload::DataFlow(df) => Some(format!(
                "{{\"name\":\"data.ch{}\",\"cat\":\"data\",\"ph\":\"C\",\"ts\":{ts},\"pid\":100,\"tid\":{},\"args\":{{\"m0\":{},\"m1\":{},\"m2\":{},\"m3\":{}}}}}",
                df.channel_id,
                df.channel_id,
                df.metrics[0],
                df.metrics[1],
                df.metrics[2],
                df.metrics[3]
            )),
            Gos1Payload::MemLedger(ml) => Some(format!(
                "{{\"name\":\"mem.pages\",\"cat\":\"mem\",\"ph\":\"C\",\"ts\":{ts},\"pid\":101,\"tid\":0,\"args\":{{\"used\":{},\"free\":{},\"quar\":{},\"slot_pages\":{}}}}}",
                ml.used_pages, ml.free_pages, ml.quarantined_pages, ml.slot_committed_pages
            )),
            Gos1Payload::SysHealth(sh) => Some(format!(
                "{{\"name\":\"sys.health\",\"cat\":\"health\",\"ph\":\"C\",\"ts\":{ts},\"pid\":102,\"tid\":0,\"args\":{{\"used\":{},\"free\":{},\"frame\":{},\"drops\":{}}}}}",
                sh.used_pages,
                sh.free_pages,
                sh.last_present_frame_seq,
                u32::from(sh.upcall_drops)
                    + u32::from(sh.gpu_drops)
                    + u32::from(sh.input_drops)
                    + u32::from(sh.com2_tx_drops)
            )),
            Gos1Payload::AuditReceipt(ar) => Some(format!(
                "{{\"name\":\"audit.receipt\",\"cat\":\"audit\",\"ph\":\"i\",\"s\":\"g\",\"ts\":{ts},\"pid\":{},\"tid\":200,\"args\":{{\"sub\":{},\"dec\":{},\"req\":{},\"status\":{}}}}}",
                ar.subject_pid, ar.subtype, ar.decision, ar.req_id, ar.reason_or_deadline
            )),
            Gos1Payload::StageBatch(_) => None,
        };
        if let Some(s) = line {
            let prefix = if written == 0 { "  " } else { ",\n  " };
            if let Err(e) = w
                .write_all(prefix.as_bytes())
                .and_then(|()| w.write_all(s.as_bytes()))
            {
                write_err = Some(e);
            } else {
                written += 1;
            }
        }
    })?;
    if let Some(e) = write_err {
        return Err(e);
    }
    w.write_all(b"\n]}\n")?;
    w.flush()?;
    Ok(written)
}
