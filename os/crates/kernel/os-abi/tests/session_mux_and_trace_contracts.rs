//! Contract tests for `session_mux`, `trace_log` 3x`u64` wire codec, and `DriverHostPort`.

use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::gos1::{
    GOS1_MAX_FRAME_BYTES, GOS1_PLANE_EXEC, Gos1DecodeErr, Gos1Frame, Gos1Header, Gos1Kind,
    Gos1Payload, Gos1ScanStep, encode_gos1_frame, scan_next_gos1,
};
use os_abi::ports::{
    DRIVER_HOST_KIND_BLOCK, DriverHealthDigest, DriverHostPort, DriverHostState, LogSeverity,
};
use os_abi::session_mux::{
    ConsoleLaunchMode, TERMINAL_TAB_FLAG_ACTIVE, TERMINAL_TAB_FLAG_ALIVE, TerminalSessionMuxMode,
    TerminalTabDescriptor, TerminalTabMuxState,
};
use os_abi::trace_log::{TraceEventKind, TraceRing, TraceRingBuffer};

#[test]
fn gos1_exec_event_wire_roundtrip_resync_and_crc_reject() {
    let mut ring: TraceRingBuffer<8> = TraceRingBuffer::ZERO;
    let p = ring.record(
        TraceRing::Ring1,
        TraceEventKind::ConsoleReplaceBegin,
        LogSeverity::Info,
        TelemetryOriginId::SysGovernance as u8,
        DiagSiteId::R1ConsoleReplaceBegin as u16,
        3,
        100,
        0,
        7,
        152,
        1,
        0,
        9001,
        1234,
    );
    let c = ring.record(
        TraceRing::Ring1,
        TraceEventKind::ConsoleReplaceDone,
        LogSeverity::Info,
        TelemetryOriginId::SysGovernance as u8,
        DiagSiteId::R1ConsoleReplaceDone as u16,
        3,
        101,
        0,
        8,
        152,
        101,
        p.event.seq,
        9001,
        1250,
    );
    assert_eq!(c.event.parent_seq, p.event.seq);
    assert_eq!(ring.last_contiguous_seq(), 2);
    assert_eq!(ring.overwritten_count(), 0);
    let frame = Gos1Frame {
        header: Gos1Header::new(
            Gos1Kind::ExecEvent,
            GOS1_PLANE_EXEC,
            TelemetryOriginId::SysGovernance as u8,
            c.tick_lo,
            0x0042,
            2,
        ),
        payload: Gos1Payload::ExecEvent(c.event),
    };
    let mut wire = [0u8; GOS1_MAX_FRAME_BYTES];
    let Some(n) = encode_gos1_frame(&frame, &mut wire) else {
        assert_eq!(0, 1, "gos1 encode");
        return;
    };
    assert_eq!(n, 60);
    // Resync over 5 leading junk bytes + intact frame.
    let mut noisy = [0xAAu8; 65];
    noisy[5..65].copy_from_slice(&wire[..60]);
    assert_eq!(
        scan_next_gos1(&noisy),
        Gos1ScanStep::Frame {
            frame,
            consumed: 65,
            skipped_corrupt: 5,
        }
    );
    // Bitflip in payload must be rejected by CRC32C.
    wire[24] ^= 0x01;
    assert_eq!(
        scan_next_gos1(&wire[..60]),
        Gos1ScanStep::Corrupt {
            consumed: 1,
            reason: Gos1DecodeErr::CrcMismatch,
        }
    );
}

#[test]
fn session_mux_and_driver_host_port_contracts_hold() {
    let mut mux: TerminalTabMuxState<4> = TerminalTabMuxState::ZERO;
    assert_eq!(mux.mode_enum(), TerminalSessionMuxMode::ReplaceInPlace);
    assert_eq!(
        ConsoleLaunchMode::from_u8(1),
        Some(ConsoleLaunchMode::FocusOrLaunch)
    );
    let mut d = TerminalTabDescriptor::EMPTY;
    d.tab_id = 1;
    d.owner_pid = 100;
    d.slot_idx = 3;
    d.instance_gen = 2;
    d.flags = TERMINAL_TAB_FLAG_ALIVE | TERMINAL_TAB_FLAG_ACTIVE;
    d.set_title("console-1");
    assert!(mux.set_tab(0, d).is_ok());
    assert_eq!(mux.tab_count, 1);
    assert_eq!(mux.active_tab().map(|t| t.title_str()), Some("console-1"));

    struct DummyDrv {
        digest: DriverHealthDigest,
    }
    impl DriverHostPort for DummyDrv {
        fn driver_kind(&self) -> u8 {
            DRIVER_HOST_KIND_BLOCK
        }
        fn init_host(&mut self, grant_epoch: u32) -> Result<(), os_abi::error::KernelErrorCode> {
            self.digest.driver_kind = DRIVER_HOST_KIND_BLOCK;
            self.digest.grant_epoch = grant_epoch;
            self.digest.state = DriverHostState::Ready as u8;
            Ok(())
        }
        fn step_once(&mut self) -> Result<u32, os_abi::error::KernelErrorCode> {
            self.digest.ops_completed += 1;
            Ok(1)
        }
        fn health_digest(&self) -> DriverHealthDigest {
            self.digest
        }
        fn quiesce_host(&mut self) -> Result<(), os_abi::error::KernelErrorCode> {
            self.digest.state = DriverHostState::Quiesced as u8;
            Ok(())
        }
    }
    let mut drv = DummyDrv {
        digest: DriverHealthDigest::ZERO,
    };
    assert!(drv.init_host(3).is_ok());
    assert_eq!(drv.step_once(), Ok(1));
    assert_eq!(drv.health_digest().state_enum(), DriverHostState::Ready);
    assert!(drv.quiesce_host().is_ok());
    assert_eq!(drv.health_digest().state_enum(), DriverHostState::Quiesced);
}

#[test]
fn proc_snapshot_16_slot_roundtrip_and_ui_telemetry_packing_hold() {
    use os_abi::diag_site::{
        DiagSiteId, FocusSwitchReason, MenuSyncSource, PointerClickOutcome, UiHitTargetKind,
        pack_pointer_click_code, unpack_pointer_click_code,
    };
    use os_abi::proc_snapshot::{KernelProcessTableSnapshot, ProcessSnapshotEntry};
    use os_abi::proc_snapshot_ext::{
        KernelProcessTableExtSlots, PROC_SNAPSHOT_EXT_ENTRIES, ProcessTableView16,
        read_consistent_into_16, write_slot_words_16,
    };

    let base = KernelProcessTableSnapshot::new();
    let ext = KernelProcessTableExtSlots::new();
    let pub_seq = base.begin_publish();
    for idx in 0..PROC_SNAPSHOT_EXT_ENTRIES {
        let mut e = ProcessSnapshotEntry::EMPTY;
        e.pid = (idx as u16) + 1;
        e.slot_idx = idx as u8;
        e.state = 1;
        e.committed_pages = (idx as u32) * 4 + 8;
        write_slot_words_16(&base, Some(&ext), idx, &e.to_words());
    }
    base.finish_publish(pub_seq, PROC_SNAPSHOT_EXT_ENTRIES as u8, 1, 2, 999);

    let mut view16 = ProcessTableView16::EMPTY;
    assert!(read_consistent_into_16(&base, &ext, &mut view16));
    assert_eq!(view16.entry_count, 16);
    assert_eq!(view16.active_entries().len(), 16);
    assert_eq!(view16.entries[0].pid, 1);
    assert_eq!(view16.entries[8].pid, 9);
    assert_eq!(view16.entries[15].pid, 16);
    // Domain A 8-slot reader stays safely bounded at 8 entries.
    let Some(base_view) = base.read_consistent() else {
        assert_eq!(0, 1, "base 8-slot view");
        return;
    };
    assert_eq!(base_view.active_entries().len(), 8);

    // M9-A UI/Input telemetry enum roundtrips & packing.
    assert_eq!(TraceEventKind::from_u8(28), TraceEventKind::PointerClickHit);
    assert_eq!(
        TraceEventKind::from_u8(29),
        TraceEventKind::UiActionDispatch
    );
    assert_eq!(DiagSiteId::from_u16(0x0503), DiagSiteId::R1PointerClickHit);
    assert_eq!(
        DiagSiteId::from_u16(0x0603),
        DiagSiteId::R1DriverInputFallback
    );
    assert_eq!(
        PointerClickOutcome::from_u8(3),
        PointerClickOutcome::MenuToggled
    );
    assert_eq!(
        MenuSyncSource::from_u8(2),
        MenuSyncSource::PointerBadgeClick
    );
    assert_eq!(
        FocusSwitchReason::from_u8(2),
        FocusSwitchReason::PointerClick
    );
    let packed = pack_pointer_click_code(3, UiHitTargetKind::GateOSBadge);
    assert_eq!(
        unpack_pointer_click_code(packed),
        (3, UiHitTargetKind::GateOSBadge)
    );
}
