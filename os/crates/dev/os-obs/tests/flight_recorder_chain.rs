//! Cooldown-debounced SHA-256 hash-chained `FlightRecorder` contract tests:
//! 2,048-frame ring eviction, 60s same-trigger debounce, 180s global cooldown, max=3 cap,
//! intact chain verification, and single-byte tamper detection.

use std::fs;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::gos1::{GOS1_PLANE_EXEC, Gos1ExecEvent, Gos1Frame, Gos1Header, Gos1Kind, Gos1Payload};
use os_abi::trace_log::{TraceEventKind, TraceRing};

use os_obs::codec::stream_reader::DecodedGos1;
use os_obs::engine::flight_recorder::{
    DEFAULT_RING_CAPACITY, FlightRecorder, FlightRecorderConfig, TriggerOutcome,
    verify_flight_chain,
};

fn dummy_rec(seq: u32) -> DecodedGos1 {
    DecodedGos1 {
        file_offset: u64::from(seq) * 60,
        frame_len: 60,
        frame: Gos1Frame {
            header: Gos1Header::new(
                Gos1Kind::ExecEvent,
                GOS1_PLANE_EXEC,
                TelemetryOriginId::SysGovernance as u8,
                seq * 10,
                1,
                1,
            ),
            payload: Gos1Payload::ExecEvent(Gos1ExecEvent {
                seq,
                parent_seq: seq.saturating_sub(1),
                corr_id: 1,
                gen_id: 1,
                arg0: seq,
                arg1: 0,
                site_id: DiagSiteId::R1ProcSpawn as u16,
                pid: 1,
                code: 0,
                event_kind: TraceEventKind::ProcSpawn as u8,
                slot: 1,
                ring: TraceRing::Ring1 as u8,
                sev: 1,
                drop_epoch_lo: 0,
                frame_or_aux: 0,
            }),
        },
    }
}

fn check(cond: bool, msg: &str) -> io::Result<()> {
    if cond {
        Ok(())
    } else {
        Err(io::Error::other(msg))
    }
}

#[test]
fn flight_recorder_ring_cap_cooldowns_chain_and_tamper_detection() -> io::Result<()> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("gateos-obs-flight-{}-{ts}", std::process::id()));
    let mut rec = FlightRecorder::new(FlightRecorderConfig::new(&dir));

    // Push 2,600 frames -> sliding ring strictly caps at 2,048 frames.
    for s in 1..=2600u32 {
        rec.push_frame(dummy_rec(s));
    }
    check(
        rec.buffered_frames() == DEFAULT_RING_CAPACITY,
        "ring cap mismatch",
    )?;

    check(
        rec.maybe_trigger("watchdog_l1", 100)? == TriggerOutcome::Captured(1),
        "1st trigger failed",
    )?;
    check(
        rec.snapshots[0].frame_count == DEFAULT_RING_CAPACITY,
        "snap1 frame count",
    )?;
    check(
        rec.maybe_trigger("watchdog_l1", 130)? == TriggerOutcome::DebouncedSameTrigger,
        "same-trigger cooldown failed",
    )?;
    check(
        rec.maybe_trigger("mem_leak", 140)? == TriggerOutcome::Captured(2),
        "2nd trigger failed",
    )?;
    check(
        rec.maybe_trigger("hsm_illegal", 200)? == TriggerOutcome::DebouncedGlobalCap,
        "global cooldown failed",
    )?;
    check(
        rec.maybe_trigger("hsm_illegal", 330)? == TriggerOutcome::Captured(3),
        "3rd trigger failed",
    )?;
    check(
        rec.maybe_trigger("new_kind", 900)? == TriggerOutcome::MaxSnapshotsReached,
        "max cap failed",
    )?;
    check(rec.suppressed_count == 3, "suppressed_count != 3")?;
    check(
        dir.join("replay-index.json").is_file(),
        "replay-index.json missing",
    )?;

    check(
        verify_flight_chain(&dir, &rec.snapshots)?,
        "valid chain rejected",
    )?;

    let tape2 = dir.join(&rec.snapshots[1].tape_file);
    let mut bytes = fs::read(&tape2)?;
    bytes[12] ^= 0xFF;
    fs::write(&tape2, &bytes)?;
    check(
        !verify_flight_chain(&dir, &rec.snapshots)?,
        "tampered tape not detected",
    )?;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
