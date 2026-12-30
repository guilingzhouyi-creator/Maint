//! Desktop shell action dispatch & strict IDL wire encoding (`os-desktop-bin`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).
//!
//! Separates explicit `Win+X -> [I]` (`LaunchConsole` -> `--mode replace`) from bottom-bar
//! `[Terminal]` pill activation (`FocusConsole` -> `--mode focus`) so clicking the taskbar pill
//! focuses the active terminal without tearing down its process or state.

use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_PROCMGR, OP_COMPOSITOR_DESKTOP_MENU,
    OP_CONSOLE_POWER_HALT, OP_PROCMGR_SESSION_LAUNCH_CONSOLE, OP_PROCMGR_SESSION_LEAVE_DESKTOP,
};
use os_abi::error::KernelErrorCode;
use os_abi::pipe_stage_abi::PipeStageList;
use os_user_rt::app::Ring2LoopHost;
use os_user_rt::idl::IdlCallSpec;

use crate::DesktopShellApp;

/// High-level action produced by keyboard/pointer interaction on the 3-item `Win+X` menu
/// or the zero-telemetry bottom bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickMenuAction {
    None,
    /// `Win+X -> [I]` / Enter on Terminal: atomic in-place replace (`--mode replace`).
    LaunchConsole,
    /// Taskbar `[Terminal]` pill click: focus existing terminal or launch (`--mode focus`).
    FocusConsole,
    /// `Win+X -> [E]`: leave Desktop Shell and return to fullscreen System Console.
    LeaveDesktop,
    /// `Win+X -> [U]`: enter Ring 1 Layer 2 T2 human-approval shutdown modal.
    PowerHalt,
    /// `Esc` or outside click while menu open: request Ring 1 single-writer `desktop.menu close`.
    CloseMenu,
    /// Explicit keyboard menu-key toggle via Ring 1 single-writer `desktop.menu toggle`.
    ToggleMenu,
}

/// Pre-encoded `IdlWireWriter` TLV payload for `fid = 1` (`BoundedUtf8 = 10`, `"replace"`, 8-byte aligned).
pub const WIRE_ARGS_MODE_REPLACE: [u8; 16] = [
    1, 0, 10, 0, 7, 0, 0, 0, b'r', b'e', b'p', b'l', b'a', b'c', b'e', 0,
];

/// Pre-encoded `IdlWireWriter` TLV payload for `fid = 1` (`BoundedUtf8 = 10`, `"focus"`, 8-byte aligned).
pub const WIRE_ARGS_MODE_FOCUS: [u8; 16] = [
    1, 0, 10, 0, 5, 0, 0, 0, b'f', b'o', b'c', b'u', b's', 0, 0, 0,
];

/// Pre-encoded `IdlWireWriter` TLV payload for `fid = 1` (`BoundedUtf8 = 10`, `"close"`, 8-byte aligned).
pub const WIRE_ARGS_MENU_CLOSE: [u8; 16] = [
    1, 0, 10, 0, 5, 0, 0, 0, b'c', b'l', b'o', b's', b'e', 0, 0, 0,
];

/// Pre-encoded `IdlWireWriter` TLV payload for `fid = 1` (`BoundedUtf8 = 10`, `"toggle"`, 8-byte aligned).
pub const WIRE_ARGS_MENU_TOGGLE: [u8; 16] = [
    1, 0, 10, 0, 6, 0, 0, 0, b't', b'o', b'g', b'g', b'l', b'e', 0, 0,
];

/// Return canonical Ring 1 IDL wire arguments for `action`.
#[inline]
#[must_use]
pub const fn wire_args_for_action(action: QuickMenuAction) -> &'static [u8] {
    match action {
        QuickMenuAction::LaunchConsole => &WIRE_ARGS_MODE_REPLACE,
        QuickMenuAction::FocusConsole => &WIRE_ARGS_MODE_FOCUS,
        QuickMenuAction::CloseMenu => &WIRE_ARGS_MENU_CLOSE,
        QuickMenuAction::ToggleMenu => &WIRE_ARGS_MENU_TOGGLE,
        QuickMenuAction::None | QuickMenuAction::LeaveDesktop | QuickMenuAction::PowerHalt => &[],
    }
}

impl DesktopShellApp {
    /// Dispatch a desktop shell quick-menu or taskbar pill action to Ring 1 over IDL.
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn dispatch_action(
        &mut self,
        action: QuickMenuAction,
        host: &mut Ring2LoopHost<'_>,
    ) {
        let (domain_id, operation_id, schema_fingerprint, wire_args): (u16, u32, u64, &[u8]) =
            match action {
                QuickMenuAction::None => return,
                QuickMenuAction::LaunchConsole | QuickMenuAction::FocusConsole => {
                    if self.launch_inflight {
                        return;
                    }
                    self.launch_inflight = true;
                    (
                        DOMAIN_PROCMGR,
                        OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
                        self.fp_launch_console,
                        if action == QuickMenuAction::FocusConsole {
                            &WIRE_ARGS_MODE_FOCUS
                        } else {
                            &WIRE_ARGS_MODE_REPLACE
                        },
                    )
                }
                QuickMenuAction::LeaveDesktop => (
                    DOMAIN_PROCMGR,
                    OP_PROCMGR_SESSION_LEAVE_DESKTOP,
                    self.fp_leave_desktop,
                    &[],
                ),
                QuickMenuAction::PowerHalt => (
                    DOMAIN_CONSOLE,
                    OP_CONSOLE_POWER_HALT,
                    self.fp_power_halt,
                    &[],
                ),
                QuickMenuAction::CloseMenu | QuickMenuAction::ToggleMenu => (
                    DOMAIN_COMPOSITOR,
                    OP_COMPOSITOR_DESKTOP_MENU,
                    self.fp_desktop_menu,
                    if action == QuickMenuAction::CloseMenu {
                        &WIRE_ARGS_MENU_CLOSE
                    } else {
                        &WIRE_ARGS_MENU_TOGGLE
                    },
                ),
            };
        let Some(tid) = (schema_fingerprint != 0)
            .then(|| self.next_req_seq.checked_add(1))
            .flatten()
        else {
            self.finish_dispatch_outcome(KernelErrorCode::ToolNotFound.as_u16(), false);
            return;
        };
        self.next_req_seq = tid;
        host.flush_dirty_now(self, false);
        let spec = IdlCallSpec {
            domain_id,
            operation_id,
            req_seq: tid,
            request_flags: 0,
            schema_fingerprint,
            pipe_stages: PipeStageList::new(),
            wire_args,
        };
        let (status, approval_applied) = match host.try_call_ring1_idl(&spec, |reply, _, _| {
            (reply.status, reply.approval_applied != 0)
        }) {
            Ok(pair) => pair,
            Err(err) => (err.as_u16(), false),
        };
        self.finish_dispatch_outcome(status, approval_applied);
    }
}
