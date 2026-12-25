//! Extended T1 mutation handler (`settings.{set,reset}`, `drv.{bind,quarantine}`,
//! `proc.terminate`, `sched.policy`) split from `ops_ext.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::constants::{
    DOMAIN_DEVMGR, DOMAIN_GOV, DOMAIN_PROCMGR, GLOBAL_HOTKEY_BIT_ALT_TAB, GLOBAL_HOTKEY_BIT_ALT_X,
    GLOBAL_HOTKEY_BIT_SUPER_X, GLOBAL_HOTKEY_MASK_DEFAULT, IDL_MSG_FLAG_PREVIEW, OP_DEVMGR_BIND,
    OP_DEVMGR_QUARANTINE, OP_GOV_APPROVAL_DECIDE, OP_GOV_NOTIFY_DISMISS, OP_GOV_SETTINGS_RESET,
    OP_GOV_SETTINGS_SET, OP_PROCMGR_PROC_TERMINATE, OP_PROCMGR_SCHED_POLICY,
};
use os_abi::error::KernelErrorCode;
use os_abi::system_settings::{
    SETTINGS_FLAG_COMPACT_AGENT_OUTPUT, SETTINGS_FLAG_DEV_PROFILE_ACTIVE, SystemSettingsBlob,
};
use os_svc_bus::{HandlerContext, ServiceDispatchOutcome};

use crate::SysdRuntimeState;
use crate::boot::services::{MsgWriter, fmt_msg_u64, read_arg_bool, read_arg_u64, read_req_u64};
use crate::providers::ops_ext::sched_profile_label;
use crate::providers::session_provider::{PendingSessionAction, msg_ok as msg_out};
use crate::providers::telemetry::read_choice_arg;

/// Unified T1 mutation handler for the 6 extended production commands (`handler_idx = 6`).
pub struct ExtendedMutHandler<'a> {
    pub boot_dev_mode: bool,
    pub state: &'a mut SysdRuntimeState,
}

impl ExtendedMutHandler<'_> {
    #[inline(never)]
    pub fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let preview = (ctx.request_flags & IDL_MSG_FLAG_PREVIEW) != 0;
        match (ctx.domain_id, ctx.operation_id) {
            (DOMAIN_GOV, OP_GOV_SETTINGS_SET) => self.handle_settings_set(ctx, preview),
            (DOMAIN_GOV, OP_GOV_SETTINGS_RESET) => self.handle_settings_reset(ctx, preview),
            (DOMAIN_GOV, OP_GOV_APPROVAL_DECIDE) => self.handle_approval_decide(ctx, preview),
            (DOMAIN_GOV, OP_GOV_NOTIFY_DISMISS) => self.handle_notify_dismiss(ctx, preview),
            (DOMAIN_DEVMGR, OP_DEVMGR_BIND) => self.handle_drv_toggle(ctx, preview, true),
            (DOMAIN_DEVMGR, OP_DEVMGR_QUARANTINE) => self.handle_drv_toggle(ctx, preview, false),
            (DOMAIN_PROCMGR, OP_PROCMGR_PROC_TERMINATE) => self.handle_proc_terminate(ctx, preview),
            (DOMAIN_PROCMGR, OP_PROCMGR_SCHED_POLICY) => self.handle_sched_policy(ctx, preview),
            _ => Err(KernelErrorCode::ToolNotFound),
        }
    }

    fn handle_approval_decide(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let id = read_req_u64(ctx.wire_args, 1)?;
        let approve = read_choice_arg(ctx.wire_args, 2, "approve|deny")?
            .ok_or(KernelErrorCode::InvalidField)?
            == 0;
        if preview {
            return Ok(msg_out("PREVIEW approval.decide valid", false));
        }
        let gen_ep = self.state.storage.blk_store.gen_epoch();
        let dec = self.state.async_approvals.decide(
            id,
            approve,
            gen_ep,
            ctx.policy_epoch,
            ctx.now_tick,
        )?;
        Ok(fmt_msg_u64(
            "ASYNC APPROVAL id=",
            dec.id,
            if dec.approved { " APPROVED" } else { " DENIED" },
        ))
    }

    fn handle_notify_dismiss(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let id = read_arg_u64(ctx.wire_args, 1)?.unwrap_or(0) as u32;
        if preview {
            return Ok(msg_out("PREVIEW notify.dismiss valid", false));
        }
        self.state.pending_notify_dismiss_id = Some(id);
        Ok(fmt_msg_u64("NOTIFICATION DISMISSED id=", u64::from(id), ""))
    }

    #[inline(never)]
    fn commit_settings(&mut self, mut next: SystemSettingsBlob, sync_desktop: bool, persist: bool) {
        let st = &mut *self.state;
        next.settings_epoch = st.settings.settings_epoch.saturating_add(1).max(1);
        let sealed = next.normalized().seal();
        st.settings = sealed;
        if sync_desktop {
            st.session.config.apply_settings_blob(&sealed);
            st.active_theme_id = u16::from(sealed.theme_preset_id);
            st.pending_session_action = PendingSessionAction::SyncDesktopConfig;
        }
        if persist {
            st.settings_dirty_persist = true;
        }
    }

    fn handle_settings_set(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let mut next = self.state.settings;
        if let Some(i) = read_choice_arg(ctx.wire_args, 1, "slate-dark|midnight|high-contrast")? {
            next.theme_preset_id = i as u8;
        }
        if let Some(i) = read_choice_arg(ctx.wire_args, 2, "both|super+x|alt+x")? {
            const HK: [u32; 3] = [
                GLOBAL_HOTKEY_MASK_DEFAULT,
                GLOBAL_HOTKEY_BIT_SUPER_X | GLOBAL_HOTKEY_BIT_ALT_TAB,
                GLOBAL_HOTKEY_BIT_ALT_X | GLOBAL_HOTKEY_BIT_ALT_TAB,
            ];
            next.hotkey_enable_mask = HK[i.min(2)];
        }
        if let Some(i) = read_choice_arg(ctx.wire_args, 3, "prod|dev")? {
            if i == 0 {
                next.flags &= !SETTINGS_FLAG_DEV_PROFILE_ACTIVE;
            } else {
                if !self.boot_dev_mode {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                next.flags |= SETTINGS_FLAG_DEV_PROFILE_ACTIVE;
            }
        }
        if let Some(v) = read_arg_u64(ctx.wire_args, 4)? {
            if !(500..=1000).contains(&v) {
                return Err(KernelErrorCode::InvalidField);
            }
            next.canvas_ratio_permille = v as u16;
        }
        if let Some(i) = read_choice_arg(ctx.wire_args, 5, "on|off")? {
            if i == 0 {
                next.flags |= SETTINGS_FLAG_COMPACT_AGENT_OUTPUT;
            } else {
                next.flags &= !SETTINGS_FLAG_COMPACT_AGENT_OUTPUT;
            }
        }
        let persist = read_arg_bool(ctx.wire_args, 6)?.unwrap_or(false);
        if !preview {
            self.commit_settings(next, true, persist);
        }
        Ok(msg_out(
            if persist {
                "settings updated (persist)"
            } else {
                "settings updated (live)"
            },
            !preview,
        ))
    }

    fn handle_settings_reset(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let persist = read_arg_bool(ctx.wire_args, 1)?.unwrap_or(false);
        if !preview {
            self.commit_settings(SystemSettingsBlob::DEFAULT_SEALED, true, persist);
        }
        Ok(msg_out("settings reset (defaults)", !preview))
    }

    fn handle_drv_toggle(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
        is_bind: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let uid = read_req_u64(ctx.wire_args, 1)? as u32;
        if preview {
            self.state
                .drv_registry
                .lookup(uid)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
        } else if is_bind {
            let _ = self.state.drv_registry.bind_device(uid)?;
        } else {
            self.state.drv_registry.quarantine_device(uid)?;
        }
        let (ws_ok, msg_s) = match (preview, is_bind) {
            (true, true) => (false, "PREVIEW drv.bind"),
            (true, false) => (false, "PREVIEW drv.quarantine"),
            (false, true) => (true, "driver bound"),
            (false, false) => (true, "driver quarantined"),
        };
        Ok(msg_out(msg_s, ws_ok))
    }

    fn handle_proc_terminate(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let pid = read_req_u64(ctx.wire_args, 1)? as u16;
        let Some(client) = self.state.session.find_client_by_pid(pid) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if client.is_desktop {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !preview {
            self.state.pending_session_action = PendingSessionAction::CloseClient(pid);
        }
        Ok(msg_out("terminating client", !preview))
    }

    fn handle_sched_policy(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let next_p = read_choice_arg(ctx.wire_args, 1, "balanced|low-latency|throughput")?
            .ok_or(KernelErrorCode::InvalidField)? as u8;
        let persist = read_arg_bool(ctx.wire_args, 2)?.unwrap_or(false);
        if !preview {
            let mut next = self.state.settings;
            next.sched_profile = next_p;
            self.commit_settings(next, false, persist);
        }
        let mut w = MsgWriter::new();
        w.s("sched.policy=")
            .s(sched_profile_label(next_p))
            .s(" boosts=")
            .u(u64::from(self.state.runtime_telem.sched_wakeup_boosts));
        Ok(w.outcome(!preview))
    }
}
