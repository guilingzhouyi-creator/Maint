//! Contract tests for Wave H2–H3 `PendingT2Modal` indefinite TTL (`ttl_ticks == 0`),
//! `mem.monitor` structured query, `settings.set --profile dev --compact on`, and `SystemConfigSourcePort`.

#![forbid(unsafe_code)]

use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_MEMORY, KERN_CAP_RIGHT_ALL, KEY_D, OP_CONSOLE_POWER_HALT,
    OP_GOV_SETTINGS_GET, OP_GOV_SETTINGS_SET, OP_PROCMGR_MEM_MONITOR, SVC_APPROVAL_DECISION_DENY,
    SVC_TIER_T2_ELEVATED,
};
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlPrimitiveType, IdlWireWriter};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_abi::ports::SystemConfigSourcePort;
use os_svc_compositor::{ApprovalCardOverlay, ApprovalPromptSpec, ApprovalPromptView};
use os_sysd_bin::ui::pending_modal::{PendingModalOutcome, PendingT2Modal};
use os_sysd_bin::{DEFAULT_BOOT_WORKSPACES, SysdRuntimeState};

fn peer_t2() -> AuthenticatedPeer {
    AuthenticatedPeer {
        caller_pid: 16,
        caller_domain_id: DOMAIN_CONSOLE,
        caller_realm: ProcessRealm::UserApplication as u8,
        principal_kind: 1,
        session_max_tier: SVC_TIER_T2_ELEVATED,
        reserved0: 0,
        caller_proc_gen: 1,
        session_id: 1,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        channel_id: 1,
        focus_generation: 1,
    }
}

fn live_status() -> KernelFastStatusSnapshot {
    KernelFastStatusSnapshot {
        ticks_executed: 500,
        mem_committed_pages: 320,
        mem_total_pages: 52_944,
        policy_epoch: 1,
        freshness: DataFreshness::Live as u8,
        ..KernelFastStatusSnapshot::EMPTY
    }
}

#[test]
fn pending_t2_modal_zero_ttl_never_auto_dismisses_and_denies_on_d_key() {
    let mut overlay = ApprovalCardOverlay::new();
    let prompt_res = ApprovalPromptView::try_from_spec(ApprovalPromptSpec {
        approval_id: 42,
        policy_epoch: 1,
        session_badge: 1,
        domain_id: DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_POWER_HALT,
        bound_uri_sha256: [1; 32],
        bound_args_sha256: [2; 32],
        bound_profile_sha256: [3; 32],
        nonce: [
            0x13, 0x57, 0x9B, 0xDF, 0x24, 0x68, 0xAC, 0xF0, 0x0E, 0x3A, 0x71, 0xC5, 0x49, 0x82,
            0xB6, 0xD1,
        ],
    });
    assert!(prompt_res.is_ok());
    if let Ok(prompt) = prompt_res {
        assert!(overlay.open(prompt, 1, 1_000).is_ok());
    }

    let mut modal = PendingT2Modal::ZERO;
    modal.arm(
        3,
        1,
        peer_t2(),
        DOMAIN_CONSOLE,
        OP_CONSOLE_POWER_HALT,
        7,
        0xDEAD_BEEF,
        &[],
        1,
        1_000,
        0,
    );
    assert_eq!(modal.deadline_tick, u64::MAX);

    // Even after trillions of ticks with no key, ttl=0 modal MUST NOT auto-dismiss.
    assert_eq!(
        modal.poll_step(&mut overlay, &[], u64::MAX - 1),
        PendingModalOutcome::StillWaiting
    );
    assert!(modal.active);

    // Pressing 'D' decides immediately with Deny.
    let deny_key = KeyEvent::new(
        KeyCode(KEY_D),
        KeyAction::Press,
        KeyModifiers(0),
        u32::from(b'd'),
        1,
        2_000,
    );
    assert_eq!(
        modal.poll_step(&mut overlay, &[deny_key], 2_000),
        PendingModalOutcome::Decided {
            approval_id: 42,
            decision: SVC_APPROVAL_DECISION_DENY,
        }
    );
    assert!(!modal.active);
}

#[test]
fn sysd_dispatches_mem_monitor_and_settings_profile_compact_toggle() {
    let mut state = SysdRuntimeState::new();
    assert!(state.init_default().is_ok());
    assert_eq!(state.t2_modal_ttl_secs(), 0);
    assert!(!state.is_dev_profile_active());

    let mut typed = ConsoleTypedTableReply::empty();
    let mut reply = ConsoleIpcReply::empty();

    // 1. Dispatch `mem.monitor` -> returns live structured 8-column table.
    let fp_mm = state
        .registry
        .lookup_by_id(DOMAIN_MEMORY, OP_PROCMGR_MEM_MONITOR)
        .map_or(0, |c| c.schema_fingerprint());
    let req_mm = ConsoleIpcRequest {
        req_seq: 1,
        domain_id: DOMAIN_MEMORY,
        operation_id: OP_PROCMGR_MEM_MONITOR,
        schema_fingerprint: fp_mm,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(
        &req_mm,
        peer_t2(),
        live_status(),
        500,
        DEFAULT_BOOT_WORKSPACES,
        &mut typed,
        &mut reply,
    ));
    assert_eq!(reply.status, 0);
    assert_eq!(typed.table.col_count, 8);
    assert!(typed.table.row_count >= 1);

    // 2. Dispatch `settings.set --profile dev --compact on` -> updates SystemConfigSourcePort.
    let fp_set = state
        .registry
        .lookup_by_id(DOMAIN_GOV, OP_GOV_SETTINGS_SET)
        .map_or(0, |c| c.schema_fingerprint());
    let mut wbuf = [0u8; 256];
    let mut wr = IdlWireWriter::new(&mut wbuf);
    assert!(
        wr.write_bytes_field(3, IdlPrimitiveType::BoundedUtf8, b"dev")
            .is_ok()
    );
    assert!(
        wr.write_bytes_field(5, IdlPrimitiveType::BoundedUtf8, b"on")
            .is_ok()
    );
    let wlen = wr.bytes_written();
    let mut req_set = ConsoleIpcRequest {
        req_seq: 2,
        domain_id: DOMAIN_GOV,
        operation_id: OP_GOV_SETTINGS_SET,
        schema_fingerprint: fp_set,
        wire_len: wlen as u16,
        ..ConsoleIpcRequest::empty()
    };
    req_set.wire_args[..wlen].copy_from_slice(&wbuf[..wlen]);
    assert!(state.dispatch_request(
        &req_set,
        peer_t2(),
        live_status(),
        501,
        DEFAULT_BOOT_WORKSPACES,
        &mut typed,
        &mut reply,
    ));
    assert_eq!(reply.status, 0);
    assert!(state.is_dev_profile_active());
    assert!(state.user_settings().compact_agent_output());

    // 3. Dispatch `settings.get` -> reports live `command_profile = dev`.
    let fp_get = state
        .registry
        .lookup_by_id(DOMAIN_GOV, OP_GOV_SETTINGS_GET)
        .map_or(0, |c| c.schema_fingerprint());
    let req_get = ConsoleIpcRequest {
        req_seq: 3,
        domain_id: DOMAIN_GOV,
        operation_id: OP_GOV_SETTINGS_GET,
        schema_fingerprint: fp_get,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(
        &req_get,
        peer_t2(),
        live_status(),
        502,
        DEFAULT_BOOT_WORKSPACES,
        &mut typed,
        &mut reply,
    ));
    assert_eq!(reply.status, 0);
    assert!(typed.table.row_count >= 8);
}
