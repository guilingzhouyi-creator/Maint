//! Ring 1 session supervision & desktop configuration IDL provider/handler
//! (`session.status`, `session.launch-console`, `session.close-client`, `session.leave-desktop`,
//! `session.enter-desktop`, `desktop.bar`, `desktop.config`, zero unsafe, zero heap).

use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_PROCMGR, IDL_MSG_FLAG_PREVIEW, OP_COMPOSITOR_DESKTOP_BAR,
    OP_COMPOSITOR_DESKTOP_CONFIG, OP_PROCMGR_SESSION_CLOSE_CLIENT,
    OP_PROCMGR_SESSION_ENTER_DESKTOP, OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
    OP_PROCMGR_SESSION_LEAVE_DESKTOP, OP_PROCMGR_SESSION_STATUS,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::SessionModeKind;
use os_abi::idl::IdlResultTable;
use os_svc_bus::{
    HandlerContext, QueryContext, QueryProviderPort, ServiceDispatchOutcome, ServiceHandlerPort,
};
use os_svc_procmgr::SystemSessionController;

use crate::boot::services::{MsgWriter, read_arg_str, read_arg_u64};
use crate::providers::telemetry::{
    match_ascii_choice, push_kv_bool, push_kv_text, push_kv_u64, push_kv_u64_packed,
};

/// Deferred Ring 1 post-dispatch session lifecycle command executed by `SYSD` main loop
/// after replying to the Ring 2 caller (avoids tearing down caller's portal mid-reply).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PendingSessionAction {
    #[default]
    None,
    LaunchConsole,
    CloseClient(u16),
    LeaveDesktop,
    EnterDesktop,
    SyncDesktopConfig,
}

/// Read-only `session.status` query provider (`provider_idx = 5`).
pub struct SessionStatusQueryProvider<'a> {
    pub session: &'a SystemSessionController,
}

impl QueryProviderPort for SessionStatusQueryProvider<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_PROCMGR
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        if ctx.operation_id != OP_PROCMGR_SESSION_STATUS {
            return Ok(false);
        }
        crate::providers::telemetry::reset_kv_table(out, "SESSION STATUS (session.status)");
        let mode_lbl = match self.session.mode_kind() {
            SessionModeKind::DesktopSession => "desktop_session",
            SessionModeKind::SystemConsoleOnly => "system_console",
            SessionModeKind::SelfcheckDirect => "selfcheck_direct",
            SessionModeKind::Halting => "halting",
        };
        push_kv_text(out, "session_mode", mode_lbl, "ring1.session");
        push_kv_bool(
            out,
            "desktop_alive",
            self.session.desktop_alive(),
            "ring1.session",
        );
        push_kv_u64_packed(
            out,
            "ring1.session",
            "desktop_pid|active_consoles|focused_pid|spawns_total|reaps_total|pages_reclaimed",
            &[
                u64::from(if self.session.desktop.active {
                    self.session.desktop.pid
                } else {
                    0
                }),
                u64::from(self.session.active_console_count()),
                u64::from(self.session.focused_pid),
                u64::from(self.session.spawns_total),
                u64::from(self.session.reaps_total),
                self.session.pages_reclaimed_total,
            ],
            false,
        );
        push_kv_bool(
            out,
            "bottom_bar_visible",
            self.session.config.bottom_bar_visible,
            "ring1.desktop",
        );
        push_kv_u64(
            out,
            "canvas_ratio_permille",
            u64::from(self.session.config.canvas_ratio_permille),
            "ring1.desktop",
        );
        push_kv_text(
            out,
            "quick_menu_key",
            if self.session.config.menu_hotkey_mode == 1 {
                "alt+x"
            } else {
                "super+x"
            },
            "ring1.desktop",
        );
        Ok(true)
    }
}

/// Mutating Ring 1 session & desktop shell configuration handler (`handler_idx = 5`).
pub struct SessionAndDesktopHandler<'a> {
    pub session: &'a mut SystemSessionController,
    pub pending: &'a mut PendingSessionAction,
}

#[inline(never)]
pub(crate) fn msg_ok(text: &str, committed: bool) -> ServiceDispatchOutcome {
    let mut w = MsgWriter::new();
    w.s(text).outcome(committed)
}

impl ServiceHandlerPort for SessionAndDesktopHandler<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_PROCMGR
    }

    #[inline(never)]
    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out: &mut IdlResultTable,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        let preview = (ctx.request_flags & IDL_MSG_FLAG_PREVIEW) != 0;
        let alive = self.session.desktop_alive();
        if ctx.domain_id == DOMAIN_PROCMGR && ctx.operation_id == OP_PROCMGR_SESSION_ENTER_DESKTOP {
            if alive {
                return Err(KernelErrorCode::InvalidRequest);
            }
            if !preview {
                *self.pending = PendingSessionAction::EnterDesktop;
            }
            return Ok(Some(msg_ok("entering desktop", !preview)));
        }
        if !alive {
            return Err(KernelErrorCode::InvalidRequest);
        }
        match (ctx.domain_id, ctx.operation_id) {
            (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LAUNCH_CONSOLE) => {
                let _ = self.session.find_free_console_slot()?;
                if !preview {
                    *self.pending = PendingSessionAction::LaunchConsole;
                }
                Ok(Some(msg_ok("launching console", !preview)))
            }
            (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_CLOSE_CLIENT) => {
                let raw_pid = read_arg_u64(ctx.wire_args, 1)?.unwrap_or(0);
                let pid = u16::try_from(raw_pid).map_err(|_| KernelErrorCode::InvalidField)?;
                if pid == 0
                    || self
                        .session
                        .find_client_by_pid(pid)
                        .is_none_or(|c| c.is_desktop)
                {
                    return Err(KernelErrorCode::ResourceNotFound);
                }
                if !preview {
                    *self.pending = PendingSessionAction::CloseClient(pid);
                }
                Ok(Some(msg_ok("closing client", !preview)))
            }
            (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LEAVE_DESKTOP) => {
                if !preview {
                    *self.pending = PendingSessionAction::LeaveDesktop;
                }
                Ok(Some(msg_ok("leaving desktop", !preview)))
            }
            (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_BAR) => {
                let vis_s = read_arg_str(ctx.wire_args, 1)?.ok_or(KernelErrorCode::InvalidField)?;
                let next_vis = match match_ascii_choice(vis_s, "on|true|show|off|false|hide") {
                    Some(0..=2) => true,
                    Some(3..=5) => false,
                    _ => return Err(KernelErrorCode::InvalidField),
                };
                if !preview {
                    self.session.set_bottom_bar_visible(next_vis)?;
                    *self.pending = PendingSessionAction::SyncDesktopConfig;
                }
                Ok(Some(msg_ok(
                    if next_vis {
                        "desktop bottom bar: ON"
                    } else {
                        "desktop bottom bar: OFF"
                    },
                    !preview,
                )))
            }
            (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_CONFIG) => {
                let ratio = match read_arg_u64(ctx.wire_args, 1)? {
                    Some(v) => Some(u16::try_from(v).map_err(|_| KernelErrorCode::InvalidField)?),
                    None => None,
                };
                let mk = match read_arg_str(ctx.wire_args, 2)? {
                    Some(s) => Some(
                        match_ascii_choice(s, "super+x|alt+x")
                            .ok_or(KernelErrorCode::InvalidField)? as u8,
                    ),
                    None => None,
                };
                if !preview {
                    self.session.update_desktop_config(ratio, mk)?;
                    *self.pending = PendingSessionAction::SyncDesktopConfig;
                }
                Ok(Some(msg_ok("desktop config updated", !preview)))
            }
            _ => Ok(None),
        }
    }
}
