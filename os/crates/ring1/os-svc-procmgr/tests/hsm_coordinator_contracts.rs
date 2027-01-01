//! Contract tests for the 4-Domain Orthogonal HSM Coordinator (`os_svc_procmgr::hsm_runtime`).

use os_abi::error::KernelErrorCode;
use os_svc_procmgr::{
    CUR_DISABLED_NON_GUI, CUR_EV_CONFIG_CHANGED, CUR_EV_IDLE_TIMEOUT, CUR_EV_POINTER_ACTIVITY,
    CUR_EV_REBAKE_DONE, CUR_HIDDEN_IDLE, CUR_REBAKING_APPEARANCE, CUR_SUPPRESSED_MODAL,
    CUR_VISIBLE_ACTIVE, GateOsHsmCoordinator, PROC_ANTILIVELOCK_YIELD, PROC_DAEMON_RECOVERY,
    PROC_DRAIN_UPCALLS, PROC_EV_BUDGET_EXHAUSTED, PROC_EV_DAEMON_EXITED, PROC_EV_EXIT_WAKE,
    PROC_EV_LATCH_PENDING, PROC_EV_REAP_FAILED, PROC_EV_RECLAIM_CLEAN, PROC_EV_SLOT_REAPED,
    PROC_MONITOR_IDLE, PROC_REAP_SLOT, PROC_RECONCILE_LATCH, PTR_DRV_ARMED_GUI_ACTIVE,
    PTR_DRV_QUIESCED_NON_GUI, SESS_EV_BEGIN_T2_MODAL, SESS_EV_BOOT_CONSOLE, SESS_EV_BOOT_DESKTOP,
    SESS_EV_END_T2_MODAL, SESS_EV_ENTER_DESKTOP, SESS_EV_FOCUS_APP, SESS_EV_LEAVE_DESKTOP,
    SESS_EV_OPEN_MENU, SESS_FULLSCREEN_CONSOLE, SESS_GUARD_DESKTOP_ALIVE, SESS_GUI_APP_FOCUSED,
    SESS_GUI_DESKTOP_IDLE, SESS_GUI_QUICK_MENU_OPEN, SESS_TRUSTED_T2_MODAL,
};

#[test]
fn non_gui_boot_keeps_pointer_quiesced_and_cursor_disabled() {
    let mut hsm = GateOsHsmCoordinator::ZERO;
    hsm.init_runtime(true);
    assert_eq!(hsm.pointer_drv.current, PTR_DRV_QUIESCED_NON_GUI);
    assert_eq!(hsm.cursor.current, CUR_DISABLED_NON_GUI);

    assert!(hsm.dispatch_session(SESS_EV_BOOT_CONSOLE, 0).is_ok());
    assert_eq!(hsm.session.current, SESS_FULLSCREEN_CONSOLE);
    assert!(!hsm.is_gui_render_active());
    assert_eq!(hsm.pointer_drv.current, PTR_DRV_QUIESCED_NON_GUI);
    assert_eq!(hsm.cursor.current, CUR_DISABLED_NON_GUI);

    assert!(hsm.dispatch_session(SESS_EV_ENTER_DESKTOP, 0).is_ok());
    assert_eq!(hsm.session.current, SESS_GUI_DESKTOP_IDLE);
    assert!(hsm.is_gui_render_active());
    assert_eq!(hsm.pointer_drv.current, PTR_DRV_ARMED_GUI_ACTIVE);
    assert_eq!(hsm.cursor.current, CUR_VISIBLE_ACTIVE);

    assert!(hsm.dispatch_session(SESS_EV_LEAVE_DESKTOP, 0).is_ok());
    assert_eq!(hsm.session.current, SESS_FULLSCREEN_CONSOLE);
    assert!(!hsm.is_gui_render_active());
    assert_eq!(hsm.pointer_drv.current, PTR_DRV_QUIESCED_NON_GUI);
    assert_eq!(hsm.cursor.current, CUR_DISABLED_NON_GUI);
}

#[test]
fn t2_modal_preemption_suppresses_pointer_and_restores_shallow_history() {
    let mut hsm = GateOsHsmCoordinator::ZERO;
    hsm.init_runtime(true);
    assert!(hsm.dispatch_session(SESS_EV_BOOT_DESKTOP, 0).is_ok());
    assert!(hsm.dispatch_session(SESS_EV_FOCUS_APP, 0).is_ok());
    assert_eq!(hsm.session.current, SESS_GUI_APP_FOCUSED);

    assert!(hsm.dispatch_session(SESS_EV_BEGIN_T2_MODAL, 0).is_ok());
    assert_eq!(hsm.session.current, SESS_TRUSTED_T2_MODAL);
    assert!(!hsm.is_gui_render_active());
    assert_eq!(hsm.pointer_drv.current, PTR_DRV_QUIESCED_NON_GUI);
    assert_eq!(hsm.cursor.current, CUR_SUPPRESSED_MODAL);

    let res = hsm.dispatch_session(SESS_EV_END_T2_MODAL, SESS_GUARD_DESKTOP_ALIVE);
    assert!(res.is_ok());
    if let Ok(out) = res {
        assert!(out.used_history);
    }
    assert_eq!(hsm.session.current, SESS_GUI_APP_FOCUSED);
    assert_eq!(hsm.pointer_drv.current, PTR_DRV_ARMED_GUI_ACTIVE);
    assert_eq!(hsm.cursor.current, CUR_VISIBLE_ACTIVE);
}

#[test]
fn virtual_mouse_only_idle_hide_and_appearance_rebake_guards() {
    let mut hsm = GateOsHsmCoordinator::ZERO;
    hsm.init_runtime(true);
    assert!(hsm.dispatch_session(SESS_EV_BOOT_DESKTOP, 0).is_ok());
    assert!(hsm.dispatch_session(SESS_EV_OPEN_MENU, 0).is_ok());
    assert_eq!(hsm.session.current, SESS_GUI_QUICK_MENU_OPEN);

    assert_eq!(
        hsm.dispatch_cursor(CUR_EV_IDLE_TIMEOUT, false, true),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(hsm.cursor.current, CUR_VISIBLE_ACTIVE);

    assert!(hsm.dispatch_cursor(CUR_EV_IDLE_TIMEOUT, true, true).is_ok());
    assert_eq!(hsm.cursor.current, CUR_HIDDEN_IDLE);
    assert!(
        hsm.dispatch_cursor(CUR_EV_POINTER_ACTIVITY, true, true)
            .is_ok()
    );
    assert_eq!(hsm.cursor.current, CUR_VISIBLE_ACTIVE);

    assert!(
        hsm.dispatch_cursor(CUR_EV_CONFIG_CHANGED, true, true)
            .is_ok()
    );
    assert_eq!(hsm.cursor.current, CUR_REBAKING_APPEARANCE);
    assert!(hsm.dispatch_cursor(CUR_EV_REBAKE_DONE, true, true).is_ok());
    assert_eq!(hsm.cursor.current, CUR_VISIBLE_ACTIVE);
}

#[test]
fn proc_supervision_hsm_handles_latch_reconcile_daemon_exit_and_antilivelock() {
    let mut hsm = GateOsHsmCoordinator::ZERO;
    hsm.init_runtime(false);
    assert_eq!(hsm.proc_sup.current, PROC_MONITOR_IDLE);

    assert!(hsm.dispatch_proc(PROC_EV_EXIT_WAKE, 0).is_ok());
    assert_eq!(hsm.proc_sup.current, PROC_DRAIN_UPCALLS);
    assert!(hsm.dispatch_proc(PROC_EV_LATCH_PENDING, 0).is_ok());
    assert_eq!(hsm.proc_sup.current, PROC_RECONCILE_LATCH);
    assert!(hsm.dispatch_proc(PROC_EV_SLOT_REAPED, 0).is_ok());
    assert_eq!(hsm.proc_sup.current, PROC_REAP_SLOT);
    assert!(hsm.dispatch_proc(PROC_EV_LATCH_PENDING, 0).is_ok());
    assert!(hsm.dispatch_proc(PROC_EV_DAEMON_EXITED, 0).is_ok());
    assert_eq!(hsm.proc_sup.current, PROC_DAEMON_RECOVERY);
    assert!(hsm.dispatch_proc(PROC_EV_LATCH_PENDING, 0).is_ok());
    assert!(hsm.dispatch_proc(PROC_EV_BUDGET_EXHAUSTED, 0).is_ok());
    assert_eq!(hsm.proc_sup.current, PROC_ANTILIVELOCK_YIELD);
    assert!(hsm.dispatch_proc(PROC_EV_RECLAIM_CLEAN, 0).is_ok());
    assert_eq!(hsm.proc_sup.current, PROC_MONITOR_IDLE);
    // Zero spurious rejected_edges on clean init, Non-GUI boot, and multi-slot quarantine!
    let mut clean = GateOsHsmCoordinator::ZERO;
    clean.init_runtime(true);
    assert!(clean.dispatch_session(SESS_EV_BOOT_CONSOLE, 0).is_ok());
    assert_eq!(clean.snapshot().rejected_edges_total, 0);
    assert!(clean.dispatch_proc(PROC_EV_EXIT_WAKE, 0).is_ok());
    assert!(clean.dispatch_proc(PROC_EV_LATCH_PENDING, 0).is_ok());
    assert!(clean.dispatch_proc(PROC_EV_REAP_FAILED, 0).is_ok());
    assert!(clean.dispatch_proc(PROC_EV_LATCH_PENDING, 0).is_ok());
    assert!(clean.dispatch_proc(PROC_EV_RECLAIM_CLEAN, 0).is_ok());
    assert_eq!(clean.snapshot().rejected_edges_total, 0);
}
