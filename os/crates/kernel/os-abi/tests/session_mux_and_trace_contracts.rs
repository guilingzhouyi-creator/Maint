//! Contract tests for `session_mux`, `trace_log` 3x`u64` wire codec, and `DriverHostPort`.

use os_abi::ports::{
    DRIVER_HOST_KIND_BLOCK, DriverHealthDigest, DriverHostPort, DriverHostState, LogSeverity,
};
use os_abi::session_mux::{
    ConsoleLaunchMode, TERMINAL_TAB_FLAG_ACTIVE, TERMINAL_TAB_FLAG_ALIVE, TerminalSessionMuxMode,
    TerminalTabDescriptor, TerminalTabMuxState,
};
use os_abi::trace_log::{
    TRACE_V2_MARKER_BIT, TraceEventKind, TraceRecord, TraceRing, TraceRingBuffer,
};

#[test]
fn trace_v2_wire_words_roundtrip_and_reject_legacy_frames() {
    let mut ring: TraceRingBuffer<8> = TraceRingBuffer::ZERO;
    let p = ring.record(
        TraceRing::Ring1,
        TraceEventKind::ConsoleReplaceBegin,
        LogSeverity::Info,
        3,
        100,
        0,
        7,
        152,
        1,
        0,
        1234,
    );
    let c = ring.record(
        TraceRing::Ring1,
        TraceEventKind::ConsoleReplaceDone,
        LogSeverity::Info,
        3,
        101,
        0,
        8,
        152,
        101,
        p.seq,
        1250,
    );
    assert_eq!(c.parent_seq, p.seq);
    let words = c.pack_v2_words();
    assert_ne!(words[0] & TRACE_V2_MARKER_BIT, 0);
    let Some(dec) = TraceRecord::unpack_v2_words(words) else {
        assert_eq!(0, 1, "v2 decode");
        return;
    };
    assert_eq!(dec.ring(), TraceRing::Ring1);
    assert_eq!(dec.kind(), TraceEventKind::ConsoleReplaceDone);
    assert_eq!(dec.slot(), 3);
    assert_eq!(dec.pid(), 101);
    assert_eq!(dec.gen_id, 8);
    assert_eq!(dec.parent_seq, p.seq);
    assert_eq!(dec.arg0, 152);
    assert_eq!(dec.arg1, 101);

    // Legacy frame without bit 63 set must return None.
    assert!(TraceRecord::unpack_v2_words([0x0001_0002_0003, 0, 1]).is_none());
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
