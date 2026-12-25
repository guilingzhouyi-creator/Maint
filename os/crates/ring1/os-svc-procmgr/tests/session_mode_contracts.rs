//! Wave D3 contract tests for `SystemSessionController`: Desktop-first 0-console boot,
//! Console close -> keep Desktop + expose GC, Desktop exit -> cascade to System Console (no halt),
//! bottom bar & config toggles, and Domain B mirror encoding.

use os_abi::constants::{
    GLOBAL_HOTKEY_BIT_ALT_TAB, GLOBAL_HOTKEY_BIT_ALT_X, GLOBAL_HOTKEY_BIT_SUPER_X,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::{
    SESSION_FLAG_BOTTOM_BAR_VISIBLE, SESSION_FLAG_CONSOLE_FULLSCREEN, SESSION_FLAG_DESKTOP_ALIVE,
    SessionModeKind,
};
use os_svc_procmgr::{SessionExitDirective, SystemSessionController};

#[test]
fn desktop_boot_starts_with_zero_consoles_and_survives_console_close() {
    let mut sess = SystemSessionController::ZERO;
    sess.init_boot(true, false, 1, 2);
    assert_eq!(sess.mode_kind(), SessionModeKind::DesktopSession);
    assert!(sess.desktop_alive());
    assert_eq!(sess.active_console_count(), 0);
    assert!(sess.config.bottom_bar_visible);

    let (hk, lo, pids, _, _) = sess.pack_domain_b_mirror();
    assert_eq!(
        hk,
        GLOBAL_HOTKEY_BIT_SUPER_X | GLOBAL_HOTKEY_BIT_ALT_X | GLOBAL_HOTKEY_BIT_ALT_TAB
    );
    assert_eq!(
        (lo >> 8) as u8 & SESSION_FLAG_DESKTOP_ALIVE,
        SESSION_FLAG_DESKTOP_ALIVE
    );
    assert_eq!(
        (lo >> 8) as u8 & SESSION_FLAG_BOTTOM_BAR_VISIBLE,
        SESSION_FLAG_BOTTOM_BAR_VISIBLE
    );
    assert_eq!((pids >> 16) as u16, 2);

    // Spawn Console #1 (PID 16)
    let Ok(cidx) = sess.find_free_console_slot() else {
        assert_eq!(0, 1, "free console slot");
        return;
    };
    let _sid = sess.record_console_spawned(cidx, 3, 16, 1, true);
    assert_eq!(sess.active_console_count(), 1);
    assert_eq!(sess.focused_pid, 16);

    // Toggle bottom bar OFF and menu key to Alt+X
    assert!(sess.set_bottom_bar_visible(false).is_ok());
    assert!(sess.update_desktop_config(Some(900), Some(1)).is_ok());
    let (hk2, lo2, _, sc_lo, _) = sess.pack_domain_b_mirror();
    assert_eq!(hk2, GLOBAL_HOTKEY_BIT_ALT_X | GLOBAL_HOTKEY_BIT_ALT_TAB);
    assert_eq!((lo2 >> 8) as u8 & SESSION_FLAG_BOTTOM_BAR_VISIBLE, 0);
    assert_eq!((sc_lo & 0xFFFF) as u16, 900);

    // Console exits -> Desktop MUST stay alive & receive focus back!
    assert_eq!(
        sess.on_client_exited(16),
        SessionExitDirective::ReapConsoleKeepDesktop {
            slot_idx: 3,
            pid: 16,
            generation: 1,
            desktop_slot: 1,
            desktop_pid: 2,
        }
    );
    assert!(sess.desktop_alive());
    assert_eq!(sess.active_console_count(), 0);
    assert_eq!(sess.focused_pid, 2);
}

#[test]
fn desktop_exit_cascades_children_and_falls_back_to_system_console() {
    let mut sess = SystemSessionController::ZERO;
    sess.init_boot(true, false, 1, 2);
    let Ok(cidx) = sess.find_free_console_slot() else {
        assert_eq!(0, 1, "slot");
        return;
    };
    let _ = sess.record_console_spawned(cidx, 3, 16, 1, true);

    // Desktop exits -> cascade reap child console + Desktop, transition to SystemConsoleOnly!
    let dir = sess.on_client_exited(2);
    assert!(matches!(
        dir,
        SessionExitDirective::CascadeDesktopToSystemConsole { .. }
    ));
    if let SessionExitDirective::CascadeDesktopToSystemConsole {
        desktop_slot,
        desktop_pid,
        child_count,
        child_slots,
        ..
    } = dir
    {
        assert_eq!(desktop_slot, 1);
        assert_eq!(desktop_pid, 2);
        assert_eq!(child_count, 1);
        assert_eq!(child_slots[0], (3, 16, 1));
    }
    assert_eq!(sess.mode_kind(), SessionModeKind::SystemConsoleOnly);
    assert!(!sess.desktop_alive());
    assert_eq!(sess.active_console_count(), 0);
    // desktop.bar MUST be rejected when desktop is absent!
    assert_eq!(
        sess.set_bottom_bar_visible(true),
        Err(KernelErrorCode::InvalidRequest)
    );

    // Ring 1 spawns fullscreen System Console (PID 17)
    let Ok(cidx2) = sess.find_free_console_slot() else {
        assert_eq!(0, 1, "slot");
        return;
    };
    let _ = sess.record_console_spawned(cidx2, 3, 17, 2, false);
    let (_, lo, _, _, _) = sess.pack_domain_b_mirror();
    assert_eq!((lo >> 8) as u8 & SESSION_FLAG_DESKTOP_ALIVE, 0);
    assert_eq!(
        (lo >> 8) as u8 & SESSION_FLAG_CONSOLE_FULLSCREEN,
        SESSION_FLAG_CONSOLE_FULLSCREEN
    );

    // If standalone System Console exits cleanly (without power.halt), Ring 1 respawns it!
    assert_eq!(
        sess.on_client_exited(17),
        SessionExitDirective::RespawnSystemConsole {
            old_slot: 3,
            old_pid: 17,
            old_gen: 2,
        }
    );
}
