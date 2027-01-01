#![allow(clippy::panic_in_result_fn)]
//! End-to-end separation test: Ring 2 `HeadlessConsoleSession` dispatches typed IDL requests
//! while Ring 1 `os-svc-compositor::ApprovalCardOverlay` exclusively handles T2 approvals.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::constants::{
    DOMAIN_STORAGE, KERN_CAP_RIGHT_ALL, KEY_ENTER, OP_STORAGE_DISK_FORMAT,
    SVC_APPROVAL_ARM_DELAY_TICKS, SVC_TIER_MAX,
};
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::native_bus::ApprovalAuthority;
use os_console::{ConsoleLoopEvent, HeadlessConsoleSession};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view};
use os_svc_compositor::{
    ApprovalCardOverlay, ApprovalKeyOutcome, ApprovalPromptSpec, ApprovalPromptView,
};

fn type_line(
    loop_ctl: &mut HeadlessConsoleSession<80, 24>,
    line: &str,
    tick: &mut u64,
) -> ConsoleLoopEvent {
    for &b in line.as_bytes() {
        *tick += 1;
        let _ = loop_ctl.feed_serial_byte(b, *tick);
    }
    *tick += 1;
    loop_ctl.feed_serial_byte(b'\n', *tick)
}

#[test]
fn ring2_headless_console_and_ring1_approval_overlay_separation() -> Result<(), String> {
    let reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::with_builtins()
        .map_err(|e| format!("{e:?}"))?;
    let mut cat = CatalogProjectionView::new();
    let _ = project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut cat);
    let mut ctl = HeadlessConsoleSession::<80, 24>::new(
        cat,
        "USER_SESSION",
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        7,
    );
    let mut tick = 10u64;

    // 1. Dynamic IDL completion (Tab on "storage.disk.") completes unambiguously to "storage.disk.format".
    for &b in b"storage.disk." {
        tick += 1;
        let _ = ctl.feed_serial_byte(b, tick);
    }
    tick += 1;
    assert_eq!(
        ctl.feed_serial_byte(b'\t', tick),
        ConsoleLoopEvent::Completed(1)
    );
    assert_eq!(ctl.input_str(), "storage.disk.format");

    // 2. Ctrl+C emits CancelDispatched and clears line.
    tick += 1;
    assert_eq!(
        ctl.feed_serial_byte(0x03, tick),
        ConsoleLoopEvent::CancelDispatched
    );
    assert_eq!(ctl.input_str(), "");

    // 3. Built-in `console.help` renders structured `IdlResultTable` into viewport.
    let help_ev = type_line(&mut ctl, "console.help", &mut tick);
    assert!(matches!(help_ev, ConsoleLoopEvent::IdlDispatched(_)));
    let mut dirty_lines = 0usize;
    let _ = ctl.screen.flush_dirty_rows(|_, _, _, _| dirty_lines += 1);
    assert!(dirty_lines >= 4);

    // 4. Shell metacharacter injection rejected at Ring 2 with zero dispatch.
    let bad_ev = type_line(&mut ctl, "sys.status | sh", &mut tick);
    assert!(matches!(bad_ev, ConsoleLoopEvent::ParseRejected(_)));

    // 5. Ring 2 dispatches T2 `storage.disk.format --device-id 1` to Ring 1; Ring 1 opens Layer 2 overlay.
    let t2_ev = type_line(&mut ctl, "storage.disk.format --device-id 1", &mut tick);
    let ConsoleLoopEvent::IdlDispatched(inv) = t2_ev else {
        return Err(format!("expected IdlDispatched, got {t2_ev:?}"));
    };
    assert_eq!(inv.header.domain_id, DOMAIN_STORAGE);
    assert_eq!(inv.header.operation_id, OP_STORAGE_DISK_FORMAT);

    // Ring 1 compositor stages & enforces anti-stale-Enter ApprovalCardOverlay.
    let prompt = ApprovalPromptView::try_from_spec(ApprovalPromptSpec {
        approval_id: 1,
        policy_epoch: 7,
        session_badge: 1,
        domain_id: inv.header.domain_id,
        operation_id: inv.header.operation_id,
        bound_uri_sha256: [0xA1; 32],
        bound_args_sha256: [0xB2; 32],
        bound_profile_sha256: [0xC3; 32],
        nonce: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
    })
    .map_err(|e| format!("{e:?}"))?;
    let mut overlay = ApprovalCardOverlay::new();
    overlay
        .open(prompt, 2, tick)
        .map_err(|e| format!("{e:?}"))?;

    let stale_enter = KeyEvent::new(
        KeyCode(KEY_ENTER),
        KeyAction::Press,
        KeyModifiers(0),
        u32::from(b'\n'),
        1,
        tick + 10,
    );
    assert_eq!(
        overlay.handle_key_event(stale_enter, tick + 10, ApprovalAuthority::HumanSupervisor),
        ApprovalKeyOutcome::RejectedStaleFocus
    );
    tick += SVC_APPROVAL_ARM_DELAY_TICKS + 1;
    let fresh_enter = KeyEvent::new(
        KeyCode(KEY_ENTER),
        KeyAction::Press,
        KeyModifiers(0),
        u32::from(b'\n'),
        2,
        tick,
    );
    assert_eq!(
        overlay.handle_key_event(fresh_enter, tick, ApprovalAuthority::HumanSupervisor),
        ApprovalKeyOutcome::IgnoredEnterForbidden
    );
    let key_a = KeyEvent::new(
        KeyCode(30),
        KeyAction::Press,
        KeyModifiers(0),
        u32::from(b'a'),
        2,
        tick,
    );
    assert!(matches!(
        overlay.handle_key_event(key_a, tick, ApprovalAuthority::None),
        ApprovalKeyOutcome::AuthorityDenied(_)
    ));
    assert!(matches!(
        overlay.handle_key_event(key_a, tick, ApprovalAuthority::HumanSupervisor),
        ApprovalKeyOutcome::Decided(_)
    ));
    assert!(!overlay.is_active());
    Ok(())
}
