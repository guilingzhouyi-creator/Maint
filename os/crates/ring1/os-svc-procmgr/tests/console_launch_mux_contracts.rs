//! Contract tests for single-window terminal mutex, atomic in-place replace,
//! taskbar focus-or-launch semantics, re-entrant busy rejection, and MultiTabMux reservation.

use os_abi::error::KernelErrorCode;
use os_abi::session_mux::{
    ConsoleLaunchMode, TERMINAL_TAB_FLAG_ACTIVE, TERMINAL_TAB_FLAG_ALIVE,
    TERMINAL_TAB_FLAG_WINDOWED, TerminalSessionMuxMode,
};
use os_svc_procmgr::{ConsoleLaunchPlan, SystemSessionController};

#[test]
fn replace_in_place_mode_enforces_single_window_mutex_and_slot_reuse() {
    let mut sess = SystemSessionController::ZERO;
    sess.init_boot(true, false, 1, 2);
    assert_eq!(sess.mux_mode, TerminalSessionMuxMode::ReplaceInPlace as u8);

    // No active console -> both Replace and FocusOrLaunch spawn fresh in idx 0.
    assert_eq!(
        sess.plan_console_launch(ConsoleLaunchMode::Replace),
        ConsoleLaunchPlan::SpawnFresh { target_idx: 0 }
    );
    assert_eq!(
        sess.plan_console_launch(ConsoleLaunchMode::FocusOrLaunch),
        ConsoleLaunchPlan::SpawnFresh { target_idx: 0 }
    );
    let _ = sess.record_console_spawned(0, 3, 16, 1, true);
    assert_eq!(sess.active_console_count(), 1);
    assert_eq!(sess.active_console_idx, 0);

    // FocusOrLaunch focuses the existing terminal without tearing it down.
    let plan_focus = sess.plan_console_launch(ConsoleLaunchMode::FocusOrLaunch);
    assert!(matches!(
        plan_focus,
        ConsoleLaunchPlan::FocusExisting(c) if c.pid == 16 && c.slot_idx == 3 && c.generation == 1
    ));

    // Non-MultiTabMux modes MUST reject NewTab fail-closed instead of destroying existing console.
    assert_eq!(
        sess.plan_console_launch(ConsoleLaunchMode::NewTab),
        ConsoleLaunchPlan::Reject(KernelErrorCode::InvalidRequest)
    );

    // Explicit Replace plans atomic terminate+reap+reuse on target_idx 0.
    let plan_replace = sess.plan_console_launch(ConsoleLaunchMode::Replace);
    assert!(matches!(
        plan_replace,
        ConsoleLaunchPlan::ReplaceExisting { old, target_idx: 0 }
            if old.pid == 16 && old.slot_idx == 3 && old.generation == 1
    ));

    // Re-entrant launch while launch_in_progress is set MUST fail-closed with Busy.
    sess.launch_in_progress = true;
    assert_eq!(
        sess.plan_console_launch(ConsoleLaunchMode::Replace),
        ConsoleLaunchPlan::Reject(KernelErrorCode::Busy)
    );
    sess.launch_in_progress = false;

    // Simulate atomic replace: clear slot 0 and respawn with same preferred slot 3, new PID 17.
    sess.clear_console_slot(0);
    assert_eq!(sess.active_console_count(), 0);
    let _ = sess.record_console_spawned(0, 3, 17, 2, true);
    assert_eq!(sess.active_console_count(), 1);
    assert_eq!(sess.focused_pid, 17);

    // Exported tab-mux state reflects live single console accurately.
    let mux = sess.export_tab_mux_state();
    assert_eq!(mux.mode, TerminalSessionMuxMode::ReplaceInPlace as u8);
    assert_eq!(mux.tab_count, 1);
    assert_eq!(mux.active_idx, 0);
    assert_eq!(mux.tabs[0].owner_pid, 17);
    assert_eq!(mux.tabs[0].slot_idx, 3);
    assert_eq!(
        mux.tabs[0].flags,
        TERMINAL_TAB_FLAG_ALIVE | TERMINAL_TAB_FLAG_ACTIVE | TERMINAL_TAB_FLAG_WINDOWED
    );
}

#[test]
fn single_exclusive_and_multi_tab_modes_and_offline_desktop_rejection() {
    let mut sess = SystemSessionController::ZERO;
    sess.init_boot(false, false, 0, 0);
    // Desktop offline -> fail-closed InvalidRequest.
    assert_eq!(
        sess.plan_console_launch(ConsoleLaunchMode::Replace),
        ConsoleLaunchPlan::Reject(KernelErrorCode::InvalidRequest)
    );

    sess.init_boot(true, false, 1, 2);
    let _ = sess.record_console_spawned(0, 3, 16, 1, true);

    // SingleExclusive mode focuses existing terminal on Replace and rejects NewTab.
    sess.mux_mode = TerminalSessionMuxMode::SingleExclusive as u8;
    assert!(matches!(
        sess.plan_console_launch(ConsoleLaunchMode::Replace),
        ConsoleLaunchPlan::FocusExisting(c) if c.pid == 16
    ));
    assert_eq!(
        sess.plan_console_launch(ConsoleLaunchMode::NewTab),
        ConsoleLaunchPlan::Reject(KernelErrorCode::InvalidRequest)
    );

    // MultiTabMux reserves spawning into free console slot 1 on NewTab until quota full.
    sess.mux_mode = TerminalSessionMuxMode::MultiTabMux as u8;
    assert_eq!(
        sess.plan_console_launch(ConsoleLaunchMode::NewTab),
        ConsoleLaunchPlan::SpawnFresh { target_idx: 1 }
    );
    let _ = sess.record_console_spawned(1, 4, 18, 1, true);
    assert_eq!(sess.active_console_count(), 2);
    assert_eq!(
        sess.plan_console_launch(ConsoleLaunchMode::NewTab),
        ConsoleLaunchPlan::Reject(KernelErrorCode::QuotaExceeded)
    );
}
