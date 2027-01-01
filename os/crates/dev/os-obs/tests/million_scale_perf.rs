//! Million-scale `GOS1` throughput, columnar `Gix1Index` zone-map pruning, and `< 20 ms`
//! filtered query benchmark/regression test (`1,000,000` real CRC32C-sealed binary frames).

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::gos1::{
    GOS1_MAX_FRAME_BYTES, GOS1_PLANE_DATA, GOS1_PLANE_EXEC, Gos1BootEpoch, Gos1DataChannel,
    Gos1DataFlow, Gos1ExecEvent, Gos1Frame, Gos1Header, Gos1Kind, Gos1Payload, Gos1SysHealth,
    encode_gos1_frame,
};
use os_abi::trace_log::{TraceEventKind, TraceRing};

use os_obs::codec::columnar_index::{GIX1_BLOCK_FRAMES, Gix1Index};
use os_obs::codec::stream_reader::Gos1StreamDecoder;
use os_obs::engine::audit::{EXIT_CLEAN, Gos1Auditor};
use os_obs::engine::query::{QueryRequest, execute_query};

const TOTAL_FRAMES: u32 = 1_000_000;

fn check(cond: bool, msg: impl Into<String>) -> io::Result<()> {
    if cond {
        Ok(())
    } else {
        Err(io::Error::other(msg.into()))
    }
}

#[test]
fn million_gos1_frames_stream_audit_index_and_zone_map_query_scale() -> io::Result<()> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("gateos-obs-1m-{}-{ts}", std::process::id()));
    fs::create_dir_all(&dir)?;
    let gos1_path = dir.join("com2-1m.gos1");
    let gix_path = dir.join("com2-1m.gix1");

    // 1. Generate 1,000,000 real CRC32C-sealed GOS1 frames (BootEpoch + ExecEvent + DataFlow + SysHealth).
    {
        let mut w = BufWriter::with_capacity(256 * 1024, File::create(&gos1_path)?);
        let mut wire = [0u8; GOS1_MAX_FRAME_BYTES];

        let boot = Gos1Frame {
            header: Gos1Header::new(
                Gos1Kind::BootEpoch,
                GOS1_PLANE_EXEC,
                TelemetryOriginId::SysGovernance as u8,
                100,
                1,
                1,
            ),
            payload: Gos1Payload::BootEpoch(Gos1BootEpoch {
                boot_gen_full: 1,
                abi_ver: 5,
                fb_w: 1920,
                fb_h: 1080,
                online_cpus: 2,
                mem_total_pages: 65_536,
                ..Gos1BootEpoch::default()
            }),
        };
        let n = encode_gos1_frame(&boot, &mut wire).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "failed to encode boot frame")
        })?;
        w.write_all(&wire[..n])?;

        let mut exec_seq = 0u32;
        for i in 1..TOTAL_FRAMES {
            let tick = 100u32.wrapping_add(i.saturating_mul(2));
            let frame = if i % 1000 == 0 {
                Gos1Frame {
                    header: Gos1Header::new(
                        Gos1Kind::SysHealth,
                        GOS1_PLANE_DATA,
                        TelemetryOriginId::SysGovernance as u8,
                        tick,
                        1,
                        1,
                    ),
                    payload: Gos1Payload::SysHealth(Gos1SysHealth {
                        timer_irq_lo: i,
                        idle_hlt_lo: i / 2,
                        used_pages: 1024,
                        free_pages: 64_512,
                        hsm_4domain_packed: 0x0502_0203,
                        last_present_frame_seq: i / 10,
                        ..Gos1SysHealth::default()
                    }),
                }
            } else if i % 16 == 0 {
                Gos1Frame {
                    header: Gos1Header::new(
                        Gos1Kind::DataFlow,
                        GOS1_PLANE_DATA,
                        TelemetryOriginId::SysGovernance as u8,
                        tick,
                        1,
                        1,
                    ),
                    payload: Gos1Payload::DataFlow(Gos1DataFlow {
                        channel_id: Gos1DataChannel::GpuScanout as u8,
                        sub_kind: 0,
                        valid_mask: 0x003F,
                        sample_seq: i / 16,
                        metrics: [i, 64, 0, i / 16, 1, 2, 0, 0],
                    }),
                }
            } else {
                let prev_seq = exec_seq;
                exec_seq += 1;
                // Assign unique PID 777 only near seq 750_000 for pinpoint zone-map pruning test.
                let pid = if (750_000..=750_031).contains(&exec_seq) {
                    777
                } else {
                    (exec_seq % 12 + 1) as u16
                };
                Gos1Frame {
                    header: Gos1Header::new(
                        Gos1Kind::ExecEvent,
                        GOS1_PLANE_EXEC,
                        TelemetryOriginId::SysGovernance as u8,
                        tick,
                        1,
                        1,
                    ),
                    payload: Gos1Payload::ExecEvent(Gos1ExecEvent {
                        seq: exec_seq,
                        parent_seq: if exec_seq % 64 == 1 { 0 } else { prev_seq },
                        corr_id: (exec_seq / 64) + 1,
                        gen_id: 1,
                        arg0: i,
                        arg1: 0,
                        site_id: DiagSiteId::R1UiActionDispatch as u16,
                        pid,
                        code: 0,
                        event_kind: TraceEventKind::UiActionDispatch as u8,
                        slot: 1,
                        ring: TraceRing::Ring1 as u8,
                        sev: 1,
                        drop_epoch_lo: 0,
                        frame_or_aux: i / 16,
                    }),
                }
            };
            let len = encode_gos1_frame(&frame, &mut wire).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "failed to encode frame")
            })?;
            w.write_all(&wire[..len])?;
        }
        w.flush()?;
    }

    // 2. Measure streaming decode + O(1) audit throughput on 1,000,000 frames.
    let t_audit = Instant::now();
    let mut auditor = Gos1Auditor::new();
    let decode_stats = Gos1StreamDecoder::decode_file(&gos1_path, |rec| {
        auditor.ingest(&rec);
    })?;
    auditor.set_decode_stats(decode_stats);
    let report = auditor.finish();
    let audit_secs = t_audit.elapsed().as_secs_f64();
    let fps = (report.total_frames as f64) / audit_secs.max(1e-6);

    check(
        report.total_frames == u64::from(TOTAL_FRAMES),
        format!("frames {} != {TOTAL_FRAMES}", report.total_frames),
    )?;
    check(
        report.decode_stats.corrupt_bytes_skipped == 0,
        "corrupt bytes > 0",
    )?;
    check(
        report.semantic_exit_code() == EXIT_CLEAN,
        format!("audit exit {}", report.semantic_exit_code()),
    )?;
    check(report.unresolved_parent_edges == 0, "unresolved edges > 0")?;
    check(report.seq_gap_count == 0, "seq gaps > 0")?;
    check(report.out_of_order_count == 0, "ooo > 0")?;
    #[cfg(not(debug_assertions))]
    check(
        fps >= 1_000_000.0,
        format!(
            "release GOS1 stream+audit throughput too low: {fps:.0} frames/s ({audit_secs:.3}s)"
        ),
    )?;

    // 3. Build + persist + reload columnar Gix1Index and assert pinpoint zone-map pruning.
    let (idx, idx_stats) = Gix1Index::build_from_file(&gos1_path)?;
    check(idx_stats.corrupt_bytes_skipped == 0, "idx corrupt > 0")?;
    check(
        idx.total_frames == u64::from(TOTAL_FRAMES),
        "idx frames mismatch",
    )?;
    let expected_blocks = (TOTAL_FRAMES as usize).div_ceil(GIX1_BLOCK_FRAMES as usize);
    check(idx.blocks.len() == expected_blocks, "idx blocks mismatch")?;
    idx.write_to_file(&gix_path)?;
    let reloaded = Gix1Index::load_from_file(&gix_path)?;
    check(
        reloaded.total_frames == idx.total_frames,
        "reload frames mismatch",
    )?;
    check(
        reloaded.blocks.len() == idx.blocks.len(),
        "reload blocks mismatch",
    )?;

    // 4. Pinpoint filtered query (--around-seq 750012:12 --by-pid 777) must prune >98% of blocks!
    let t_q = Instant::now();
    let qres = execute_query(
        &gos1_path,
        Some(&reloaded),
        &QueryRequest {
            exec_flow: true,
            around_seq: Some((750_012, 12)),
            pid: Some(777),
            limit: 64,
            ..QueryRequest::default()
        },
    )?;
    let query_ms = t_q.elapsed().as_secs_f64() * 1000.0;
    check(
        qres.frames.len() == 25,
        format!("expected 25 matched frames, got {}", qres.frames.len()),
    )?;
    check(
        qres.blocks_scanned <= 2,
        format!(
            "zone-map pruning failed: scanned {}/{} blocks",
            qres.blocks_scanned, qres.total_blocks
        ),
    )?;
    #[cfg(not(debug_assertions))]
    check(
        query_ms < 20.0,
        format!("indexed 1M-frame filtered query exceeded 20 ms SLA: {query_ms:.2} ms"),
    )?;

    eprintln!(
        "[million_scale_perf] 1,000,000 frames: audit={audit_secs:.3}s ({fps:.0} f/s), query={query_ms:.2}ms (blocks {}/{})",
        qres.blocks_scanned, qres.total_blocks
    );
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
