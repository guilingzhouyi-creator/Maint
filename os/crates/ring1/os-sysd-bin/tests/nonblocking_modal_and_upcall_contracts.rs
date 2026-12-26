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
