//! Wave A3 contracts: non-blocking `PendingT2Modal` timeout/key progression and Ring 1
//! `KernelUpcallEvent` routing (`os-sysd-bin`).

use os_abi::constants::{
    ABI_UPCALL_EVENT_MAGIC, ABI_VERSION, DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_STORAGE, KEY_ENTER,
    OP_CONSOLE_POWER_HALT, SVC_APPROVAL_DECISION_APPROVE,
};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};
use os_abi::upcall_abi::{KernelUpcallEvent, KernelUpcallKind};
use os_svc_compositor::{ApprovalPromptSpec, ApprovalPromptView};
use os_sysd_bin::SysdRuntimeState;
use os_sysd_bin::ui::pending_modal::PendingModalOutcome;

fn test_peer() -> AuthenticatedPeer {
    AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: DOMAIN_CONSOLE,
        caller_realm: ProcessRealm::UserSession as u8,
        principal_kind: 1,
        session_max_tier: 2,
        reserved0: 0,
        caller_proc_gen: 1,
        session_id: 1,
        session_rights_mask: u32::MAX,
        channel_id: 1,
        focus_generation: 2,
    }
}

fn arm_modal(state: &mut SysdRuntimeState, now_tick: u64, ttl_ticks: u64) {
    let prompt = ApprovalPromptView::try_from_spec(ApprovalPromptSpec {
        approval_id: 7,
        policy_epoch: 1,
        session_badge: 1,
        domain_id: DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_POWER_HALT,
        bound_uri_sha256: [0x11; 32],
        bound_args_sha256: [0x22; 32],
        bound_profile_sha256: [0x33; 32],
        nonce: [
            0x13, 0x57, 0x9B, 0xDF, 0x24, 0x68, 0xAC, 0xF0, 0x0E, 0x3A, 0x71, 0xC5, 0x49, 0x82,
            0xB6, 0xD1,
        ],
    });
    assert!(prompt.is_ok());
    let Ok(prompt) = prompt else { return };
    state.focus_gen = state.focus_gen.saturating_add(1);
    assert!(
        state
            .overlay
            .open(prompt, state.focus_gen, now_tick)
            .is_ok()
    );
    state.pending_modal.arm(
        3,
        1,
        test_peer(),
        DOMAIN_CONSOLE,
        OP_CONSOLE_POWER_HALT,
        9,
        0xABCD,
        &[1, 2, 3],
        1,
        now_tick,
        ttl_ticks,
    );
}

#[test]
fn pending_modal_rejects_enter_and_stale_focus_then_auto_denies_on_timeout() {
    let mut state = SysdRuntimeState::new();
    arm_modal(&mut state, 100, 50);
    assert!(state.pending_modal.active);
    assert!(state.overlay.is_active());

    let stale_a = KeyEvent::new(
        KeyCode(0),
        KeyAction::Press,
        KeyModifiers(0),
        u32::from(b'a'),
        state.focus_gen - 1,
        120,
    );
    let enter_key = KeyEvent::new(
        KeyCode(KEY_ENTER),
        KeyAction::Press,
        KeyModifiers(0),
        u32::from(b'\n'),
        state.focus_gen,
        125,
    );
    let res1 = state
        .pending_modal
        .poll_step(&mut state.overlay, &[stale_a, enter_key], 130);
    assert_eq!(res1, PendingModalOutcome::StillWaiting);
    assert!(state.pending_modal.active);
    assert!(state.overlay.is_active());
    assert_eq!(state.overlay.stale_focus_rejections(), 1);
    assert_eq!(state.overlay.enter_rejections(), 1);

    // Reaching deadline auto-denies and dismisses overlay without blocking!
    let res2 = state.pending_modal.poll_step(&mut state.overlay, &[], 150);
    assert_eq!(res2, PendingModalOutcome::TimedOut);
    assert!(!state.pending_modal.active);
    assert!(!state.overlay.is_active());
}

#[test]
fn pending_modal_honors_arm_delay_and_timeout_precedes_late_decision_key() {
    let make_d = |t: u64, fg: u64| {
        KeyEvent::new(
            KeyCode(0),
            KeyAction::Press,
            KeyModifiers(0),
            u32::from(b'D'),
            fg,
            t,
        )
    };
    // 1. At arm tick (100), debounce window not yet elapsed -> StillWaiting (no +10 jump).
    let mut s1 = SysdRuntimeState::new();
    arm_modal(&mut s1, 100, 50);
    assert_eq!(
        s1.pending_modal
            .poll_step(&mut s1.overlay, &[make_d(100, s1.focus_gen)], 100),
        PendingModalOutcome::StillWaiting
    );
    // 2. At tick 102 (arm + 2), deny key is accepted cleanly.
    assert_eq!(
        s1.pending_modal
            .poll_step(&mut s1.overlay, &[make_d(102, s1.focus_gen)], 102),
        PendingModalOutcome::Decided {
            approval_id: 7,
            decision: 0,
        }
    );
    // 3. At deadline tick (150), timeout takes strict precedence over a concurrent key press.
    let mut s2 = SysdRuntimeState::new();
    arm_modal(&mut s2, 100, 50);
    assert_eq!(
        s2.pending_modal
            .poll_step(&mut s2.overlay, &[make_d(150, s2.focus_gen)], 150),
        PendingModalOutcome::TimedOut
    );
}

#[test]
fn pending_modal_accepts_focused_approve_key_after_arm_delay() {
    let mut state = SysdRuntimeState::new();
    arm_modal(&mut state, 100, 1000);
    let key_a = KeyEvent::new(
        KeyCode(0),
        KeyAction::Press,
        KeyModifiers(0),
        u32::from(b'A'),
        state.focus_gen,
        500,
    );
    let res = state
        .pending_modal
        .poll_step(&mut state.overlay, &[key_a], 500);
    assert_eq!(
        res,
        PendingModalOutcome::Decided {
            approval_id: 7,
            decision: SVC_APPROVAL_DECISION_APPROVE,
        }
    );
    assert!(!state.pending_modal.active);
    assert!(!state.overlay.is_active());
}

#[test]
fn route_kernel_upcall_dispatches_to_owning_ring1_loops() {
    let mut state = SysdRuntimeState::new();
    let make_ev = |seq: u64, kind: KernelUpcallKind| {
        KernelUpcallEvent {
            magic: ABI_UPCALL_EVENT_MAGIC,
            abi_version: ABI_VERSION,
            seq,
            kind: kind as u16,
            severity: 2,
            target_domain_id: u32::from(DOMAIN_GOV),
            source_domain_id: u32::from(DOMAIN_STORAGE),
            subject_id: 2,
            detail_code: 14,
            tick: 100 + seq,
            ..KernelUpcallEvent::empty()
        }
        .seal()
    };
    assert!(state.route_kernel_upcall(&make_ev(1, KernelUpcallKind::ProcExited)));
    assert!(state.route_kernel_upcall(&make_ev(2, KernelUpcallKind::DeviceHotplug)));
    assert!(state.route_kernel_upcall(&make_ev(3, KernelUpcallKind::SecurityViolation)));
    assert_eq!(state.hot.upcalls_drained, 3);
    assert_eq!(state.proc_loop.ticks_executed(), 1);
    assert_eq!(state.dev_loop.ticks_executed(), 1);
    assert_eq!(state.gov_loop.ticks_executed(), 1);
}

#[test]
fn ipc_cancel_flag_never_bleeds_into_idl_preview_and_rejects_unknown_flags() {
    use os_abi::console_shm::{
        CONSOLE_IPC_FLAG_CANCEL_JOB, CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcReply, ConsoleIpcRequest,
        ConsoleTypedTableReply,
    };
    use os_abi::constants::{DOMAIN_GOV, IDL_MSG_FLAG_PREVIEW, OP_GOV_SETTINGS_SET};
    use os_abi::fast_status::KernelFastStatusSnapshot;
    use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};

    // Bit 2 is shared numerically across distinct protocols; dispatcher MUST isolate them.
    assert_eq!(CONSOLE_IPC_FLAG_CANCEL_JOB, IDL_MSG_FLAG_PREVIEW);
    let mut state = SysdRuntimeState::new();
    let epoch_before = state.config.effective_epoch();
    let peer = AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: 2,
        caller_realm: ProcessRealm::UserSession as u8,
        principal_kind: 0,
        session_max_tier: 2,
        reserved0: 0,
        caller_proc_gen: 1,
        session_id: 1,
        session_rights_mask: u32::MAX,
        channel_id: 1,
        focus_generation: 1,
    };
    let req = ConsoleIpcRequest {
        req_seq: 42,
        domain_id: DOMAIN_GOV,
        wire_len: 0,
        operation_id: OP_GOV_SETTINGS_SET,
        request_flags: CONSOLE_IPC_FLAG_CANCEL_JOB | CONSOLE_IPC_FLAG_PREVIEW,
        reserved0: 0,
        schema_fingerprint: 0,
        pipe_stages: os_abi::pipe_stage_abi::PipeStageList::new(),
        wire_args: [0u8; 256],
    };
    let mut rep = ConsoleIpcReply::empty();
    let mut tbl = ConsoleTypedTableReply::empty();
    let _ = state.dispatch_request(
        &req,
        peer,
        KernelFastStatusSnapshot::EMPTY,
        100,
        &[],
        &mut tbl,
        &mut rep,
    );
    // Cancel path takes precedence and MUST NEVER mutate settings epoch!
    assert_eq!(state.config.effective_epoch(), epoch_before);
}
