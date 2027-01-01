//! Contract tests for Ring 1 `session.launch-console --mode replace|focus|tab` validation
//! and `diag.log --source trace` live `GOS1` projection inside `os-sysd-bin`.

use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply};
use os_abi::constants::{
    DOMAIN_GOV, DOMAIN_PROCMGR, KERN_CAP_RIGHT_ALL, OP_GOV_DIAG_LOG,
    OP_PROCMGR_SESSION_CLOSE_CLIENT, OP_PROCMGR_SESSION_LAUNCH_CONSOLE, SVC_TIER_MAX,
};
use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlPrimitiveType, IdlWireWriter};
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_abi::ports::LogSeverity;
use os_abi::session_mux::ConsoleLaunchMode;
use os_abi::trace_log::{TraceEventKind, TraceRing};
use os_sysd_bin::{SysdBootManifest, SysdRuntimeState};

fn peer() -> AuthenticatedPeer {
    AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: 13,
        caller_realm: ProcessRealm::UserSession as u8,
        session_max_tier: SVC_TIER_MAX,
        session_id: 1,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        focus_generation: 1,
        ..AuthenticatedPeer::default()
    }
}

fn make_req(
    state: &SysdRuntimeState,
    req_seq: u32,
    dom: u16,
    op: u32,
    wire: &[u8],
) -> ConsoleIpcRequest {
    let fp = state
        .registry
        .lookup_by_id(dom, op)
        .map_or(0, |c| c.schema_fingerprint());
    let mut req = ConsoleIpcRequest::empty();
    req.req_seq = req_seq;
    req.domain_id = dom;
    req.operation_id = op;
    req.schema_fingerprint = fp;
    req.wire_len = wire.len() as u16;
    req.wire_args[..wire.len()].copy_from_slice(wire);
    req
}

fn encode_str_arg(fid: u16, val: &str) -> ([u8; 64], usize) {
    let mut buf = [0u8; 64];
    let mut w = IdlWireWriter::new(&mut buf);
    let _ = w.write_bytes_field(fid, IdlPrimitiveType::BoundedUtf8, val.as_bytes());
    let len = w.bytes_written();
    (buf, len)
}

#[test]
fn session_launch_console_accepts_replace_focus_tab_and_rejects_invalid_mode() {
    let mut state = Box::new(SysdRuntimeState::new());
    assert!(state.init_from_manifest(&SysdBootManifest::EMPTY).is_ok());
    state.session.init_boot(true, false, 1, 2);

    let telem = KernelFastStatusSnapshot {
        active_procs: 3,
        freshness: DataFreshness::Live as u8,
        ..KernelFastStatusSnapshot::EMPTY
    };
    let mut reply = Box::new(ConsoleIpcReply::empty());
    let mut tt = Box::new(ConsoleTypedTableReply::empty());

    // --mode replace -> PendingSessionAction::LaunchConsole(Replace)
    let (wire_rep, len_rep) = encode_str_arg(1, "replace");
    let req = make_req(
        &state,
        1,
        DOMAIN_PROCMGR,
        OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
        &wire_rep[..len_rep],
    );
    assert!(state.dispatch_request(&req, peer(), telem, 10, &[], &mut tt, &mut reply));
    assert_eq!(reply.status, 0);
    assert_eq!(
        state.pending_session_action,
        os_sysd_bin::providers::session_provider::PendingSessionAction::LaunchConsole(
            ConsoleLaunchMode::Replace
        )
    );

    // --mode focus -> PendingSessionAction::LaunchConsole(FocusOrLaunch)
    let (wire_foc, len_foc) = encode_str_arg(1, "focus");
    let req = make_req(
        &state,
        2,
        DOMAIN_PROCMGR,
        OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
        &wire_foc[..len_foc],
    );
    assert!(state.dispatch_request(&req, peer(), telem, 11, &[], &mut tt, &mut reply));
    assert_eq!(reply.status, 0);
    assert_eq!(
        state.pending_session_action,
        os_sysd_bin::providers::session_provider::PendingSessionAction::LaunchConsole(
            ConsoleLaunchMode::FocusOrLaunch
        )
    );

    // --mode tab under default ReplaceInPlace MUST fail closed with InvalidRequest.
    let (wire_tab, len_tab) = encode_str_arg(1, "tab");
    let req_tab = make_req(
        &state,
        30,
        DOMAIN_PROCMGR,
        OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
        &wire_tab[..len_tab],
    );
    assert!(!state.dispatch_request(&req_tab, peer(), telem, 12, &[], &mut tt, &mut reply));
    assert_eq!(reply.status, KernelErrorCode::InvalidRequest.as_u16());

    // session.close-client captures structured (slot_idx, pid, generation) triple.
    let _ = state.session.record_console_spawned(0, 3, 16, 7, true);
    let mut cbuf = [0u8; 64];
    let mut cw = IdlWireWriter::new(&mut cbuf);
    let _ = cw.write_scalar(1, IdlPrimitiveType::U16, 16);
    let clen = cw.bytes_written();
    let req_close = make_req(
        &state,
        31,
        DOMAIN_PROCMGR,
        OP_PROCMGR_SESSION_CLOSE_CLIENT,
        &cbuf[..clen],
    );
    assert!(state.dispatch_request(&req_close, peer(), telem, 13, &[], &mut tt, &mut reply));
    assert_eq!(
        state.pending_session_action,
        os_sysd_bin::providers::session_provider::PendingSessionAction::CloseClient {
            slot_idx: 3,
            pid: 16,
            generation: 7,
        }
    );

    // Invalid mode -> fail-closed InvalidField
    let (wire_bad, len_bad) = encode_str_arg(1, "invalid_mode");
    let req = make_req(
        &state,
        3,
        DOMAIN_PROCMGR,
        OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
        &wire_bad[..len_bad],
    );
    assert!(!state.dispatch_request(&req, peer(), telem, 12, &[], &mut tt, &mut reply));
    assert_eq!(reply.status, KernelErrorCode::InvalidField.as_u16());
}

#[test]
fn diag_log_source_trace_projects_live_gos1_ring_and_filters_by_ring() {
    let mut state = Box::new(SysdRuntimeState::new());
    assert!(state.init_from_manifest(&SysdBootManifest::EMPTY).is_ok());

    let r1 = state.trace_ring.record(
        TraceRing::Ring1,
        TraceEventKind::ConsoleReplaceBegin,
        LogSeverity::Info,
        TelemetryOriginId::SysGovernance as u8,
        DiagSiteId::R1ConsoleReplaceBegin as u16,
        3,
        16,
        0,
        1,
        0,
        0,
        0,
        1,
        100,
    );
    assert_eq!(r1.event.seq, 1);
    assert_eq!(r1.kind(), TraceEventKind::ConsoleReplaceBegin);

    let _ = state.trace_ring.record(
        TraceRing::Ring1,
        TraceEventKind::ConsoleReplaceDone,
        LogSeverity::Info,
        TelemetryOriginId::SysGovernance as u8,
        DiagSiteId::R1ConsoleReplaceDone as u16,
        3,
        17,
        0,
        2,
        12,
        16,
        r1.event.seq,
        1,
        110,
    );

    let _ = state.trace_ring.record(
        TraceRing::Ring2,
        TraceEventKind::HotkeyToggleMenu,
        LogSeverity::Info,
        TelemetryOriginId::UiDesktop as u8,
        DiagSiteId::R1HotkeyDispatch as u16,
        1,
        2,
        0,
        1,
        1,
        0,
        0,
        2,
        120,
    );

    let telem = KernelFastStatusSnapshot {
        active_procs: 3,
        freshness: DataFreshness::Live as u8,
        ..KernelFastStatusSnapshot::EMPTY
    };
    let mut reply = Box::new(ConsoleIpcReply::empty());
    let mut tt = Box::new(ConsoleTypedTableReply::empty());

    // Query all trace entries (--source trace, fid=3)
    let (wire_all, len_all) = encode_str_arg(3, "trace");
    let req = make_req(
        &state,
        10,
        DOMAIN_GOV,
        OP_GOV_DIAG_LOG,
        &wire_all[..len_all],
    );
    assert!(state.dispatch_request(&req, peer(), telem, 130, &[], &mut tt, &mut reply));
    assert_eq!(reply.status, 0);
    assert_eq!(tt.table.title_bytes(), b"DIAG TRACE");
    assert_eq!(tt.table.row_count, 3);
    assert_eq!(tt.table.rows[1][6], IdlCell::Hex32(12));

    // Filter to R1 only (fid=2 "R1", fid=3 "trace")
    let mut buf = [0u8; 64];
    let mut w = IdlWireWriter::new(&mut buf);
    let _ = w.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"R1");
    let _ = w.write_bytes_field(3, IdlPrimitiveType::BoundedUtf8, b"trace");
    let len_f = w.bytes_written();
    let req_f = make_req(&state, 11, DOMAIN_GOV, OP_GOV_DIAG_LOG, &buf[..len_f]);
    assert!(state.dispatch_request(&req_f, peer(), telem, 131, &[], &mut tt, &mut reply));
    assert_eq!(reply.status, 0);
    assert_eq!(tt.table.row_count, 2);
}
