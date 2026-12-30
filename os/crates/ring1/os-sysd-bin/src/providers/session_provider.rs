//! Ring 1 session supervision & desktop configuration IDL provider/handler
//! (`session.status`, `session.launch-console`, `session.close-client`, `session.leave-desktop`,
//! `session.enter-desktop`, `desktop.bar`, `desktop.config`, zero unsafe, zero heap).

use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_PROCMGR, IDL_MSG_FLAG_PREVIEW, OP_COMPOSITOR_DESKTOP_BAR,
    OP_COMPOSITOR_DESKTOP_CONFIG, OP_COMPOSITOR_DESKTOP_MENU, OP_PROCMGR_SESSION_CLOSE_CLIENT,
    OP_PROCMGR_SESSION_ENTER_DESKTOP, OP_PROCMGR_SESSION_LAUNCH_CONSOLE,
    OP_PROCMGR_SESSION_LEAVE_DESKTOP, OP_PROCMGR_SESSION_STATUS,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::session_mux::ConsoleLaunchMode;
use os_svc_bus::{
    HandlerContext, QueryContext, QueryProviderPort, ServiceDispatchOutcome, ServiceHandlerPort,
};
use os_svc_procmgr::{ConsoleLaunchPlan, SystemSessionController};

use crate::boot::services::{MsgWriter, read_arg_u64, read_arg_u64_or};
use crate::providers::telemetry::{
    DOM_DESKTOP, DOM_SESSION, dom_pack, push_kv_bool_packed, push_kv_text_packed,
    push_kv_u64_packed, read_choice_arg,
};

/// Deferred Ring 1 post-dispatch session lifecycle command executed by `SYSD` main loop
/// after replying to the Ring 2 caller (avoids tearing down caller's portal mid-reply).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PendingSessionAction {
    #[default]
    None,
    LaunchConsole(ConsoleLaunchMode),
    CloseClient {
        slot_idx: u16,
        pid: u16,
        generation: u32,
    },
    LeaveDesktop,
    EnterDesktop,
    SyncDesktopConfig,
    SetQuickMenu(u8),
}

/// Read-only `session.status` query provider (`provider_idx = 5`).
pub struct SessionStatusQueryProvider<'a> {
    pub session: &'a SystemSessionController,
    pub activation: &'a os_svc_procmgr::SessionActivationTable<4, 8, 4>,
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
        crate::providers::telemetry::reset_kv_table(out, "SESSION STATUS");
        let mode_lbl = crate::providers::telemetry::nth_pipe_key(
            "desktop_session|system_console|selfcheck_direct|halting",
            self.session.mode_kind() as usize,
        )
        .unwrap_or("desktop_session");
        push_kv_text_packed(
            out,
            const { dom_pack(&[DOM_SESSION, DOM_DESKTOP]) },
            "session_mode|quick_menu_key",
            &[
                mode_lbl,
                if self.session.config.menu_hotkey_mode == 1 {
                    "alt+x"
                } else {
                    "super+x"
                },
            ],
        );
        push_kv_bool_packed(
            out,
            const { dom_pack(&[DOM_SESSION, DOM_DESKTOP]) },
            "desktop_alive|bottom_bar_visible",
            &[
                self.session.desktop_alive(),
                self.session.config.bottom_bar_visible,
            ],
        );
        let (act_insts, act_leases) = self.activation.active_counts();
        push_kv_u64_packed(
            out,
            const { dom_pack(&[DOM_DESKTOP, DOM_SESSION]) },
            "canvas_ratio_permille|desktop_pid|active_consoles|focused_pid|spawns_total|reaps_total|pages_reclaimed|act_insts|act_leases",
            &[
                u64::from(self.session.config.canvas_ratio_permille),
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
                u64::from(act_insts),
                u64::from(act_leases),
            ],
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
        let (act, msg) = match (ctx.domain_id, ctx.operation_id) {
            (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_ENTER_DESKTOP) => {
                if alive {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                (PendingSessionAction::EnterDesktop, "entering desktop")
            }
            (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LAUNCH_CONSOLE) => {
                let req_mode = match read_choice_arg(ctx.wire_args, 1, "replace|focus|tab")? {
                    Some(1) => ConsoleLaunchMode::FocusOrLaunch,
                    Some(2) => ConsoleLaunchMode::NewTab,
                    _ => ConsoleLaunchMode::Replace,
                };
                if let ConsoleLaunchPlan::Reject(err) = self.session.plan_console_launch(req_mode) {
                    return Err(err);
                }
                (
                    PendingSessionAction::LaunchConsole(req_mode),
                    "launching console",
                )
            }
            (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_CLOSE_CLIENT) => {
                if !alive {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                let raw_pid = read_arg_u64_or(ctx.wire_args, 1, 0)?;
                let pid = u16::try_from(raw_pid).map_err(|_| KernelErrorCode::InvalidField)?;
                let Some(client) = self
                    .session
                    .find_client_by_pid(pid)
                    .filter(|c| pid != 0 && !c.is_desktop)
                else {
                    return Err(KernelErrorCode::ResourceNotFound);
                };
                (
                    PendingSessionAction::CloseClient {
                        slot_idx: client.slot_idx,
                        pid: client.pid,
                        generation: client.generation,
                    },
                    "closing client",
                )
            }
            (DOMAIN_PROCMGR, OP_PROCMGR_SESSION_LEAVE_DESKTOP) => {
                if !alive {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                (PendingSessionAction::LeaveDesktop, "leaving desktop")
            }
            (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_BAR) => {
                if !alive {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                let next_vis = read_choice_arg(ctx.wire_args, 1, "on|true|show|off|false|hide")?
                    .ok_or(KernelErrorCode::InvalidField)?
                    < 3;
                if !preview {
                    self.session.set_bottom_bar_visible(next_vis)?;
                }
                (
                    PendingSessionAction::SyncDesktopConfig,
                    if next_vis {
                        "desktop bottom bar: ON"
                    } else {
                        "desktop bottom bar: OFF"
                    },
                )
            }
            (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_CONFIG) => {
                if !alive {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                let ratio = match read_arg_u64(ctx.wire_args, 1)? {
                    Some(v) => Some(u16::try_from(v).map_err(|_| KernelErrorCode::InvalidField)?),
                    None => None,
                };
                let mk = read_choice_arg(ctx.wire_args, 2, "super+x|alt+x")?.map(|i| i as u8);
                if !preview {
                    self.session.update_desktop_config(ratio, mk)?;
                }
                (
                    PendingSessionAction::SyncDesktopConfig,
                    "desktop config updated",
                )
            }
            (DOMAIN_COMPOSITOR, OP_COMPOSITOR_DESKTOP_MENU) => {
                if !alive {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                let mode = read_choice_arg(ctx.wire_args, 1, "close|open|toggle")?
                    .ok_or(KernelErrorCode::InvalidField)? as u8;
                (
                    PendingSessionAction::SetQuickMenu(mode),
                    match mode {
                        0 => "quick menu: CLOSED",
                        1 => "quick menu: OPEN",
                        _ => "quick menu: TOGGLED",
                    },
                )
            }
            _ => return Ok(None),
        };
        if !preview {
            *self.pending = act;
        }
        Ok(Some(msg_ok(msg, !preview)))
    }
}
