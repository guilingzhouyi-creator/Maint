//! Extended T1 mutation handler (`settings.{set,reset}`, `drv.{bind,quarantine}`,
//! `proc.terminate`, `sched.policy`) split from `ops_ext.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`).

use os_abi::constants::{
    DOMAIN_DEVMGR, DOMAIN_GOV, DOMAIN_PROCMGR, GLOBAL_HOTKEY_BIT_ALT_TAB, GLOBAL_HOTKEY_BIT_ALT_X,
    GLOBAL_HOTKEY_BIT_SUPER_X, GLOBAL_HOTKEY_MASK_DEFAULT, IDL_MSG_FLAG_PREVIEW, OP_DEVMGR_BIND,
    OP_DEVMGR_QUARANTINE, OP_GOV_APPROVAL_DECIDE, OP_GOV_NOTIFY_DISMISS, OP_GOV_SETTINGS_RESET,
    OP_GOV_SETTINGS_SET, OP_PROCMGR_PROC_TERMINATE, OP_PROCMGR_SCHED_POLICY,
};
use os_abi::error::KernelErrorCode;
use os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot;
use os_abi::system_settings::{
    SETTINGS_FLAG_COMPACT_AGENT_OUTPUT, SETTINGS_FLAG_DEV_PROFILE_ACTIVE, SystemSettingsBlob,
};
use os_svc_bus::{HandlerContext, ServiceDispatchOutcome};
use os_svc_devmgr::DriverClusterRegistry;
use os_svc_governance::PendingAsyncApprovalQueue;
use os_svc_procmgr::SystemSessionController;

use crate::boot::services::{MsgWriter, fmt_msg_u64, read_arg_bool, read_arg_str, read_arg_u64};
use crate::providers::ops_ext::sched_profile_label;
use crate::providers::session_provider::{PendingSessionAction, msg_ok as msg_out};
use crate::providers::telemetry::match_ascii_choice;

/// Unified T1 mutation handler for the 6 extended production commands (`handler_idx = 6`).
pub struct ExtendedMutHandler<'a> {
    pub settings: &'a mut SystemSettingsBlob,
    pub settings_dirty_persist: &'a mut bool,
    pub drv_registry: &'a mut DriverClusterRegistry<24>,
    pub session: &'a mut SystemSessionController,
    pub pending: &'a mut PendingSessionAction,
    pub active_theme_id: &'a mut u16,
    pub boot_dev_mode: bool,
    pub rt: &'a KernelRuntimeTelemetrySnapshot,
    pub async_approvals: &'a mut PendingAsyncApprovalQueue<8>,
    pub pending_notify_dismiss_id: &'a mut Option<u32>,
    pub storage_gen_epoch: u64,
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
        let id = read_arg_u64(ctx.wire_args, 1)?.ok_or(KernelErrorCode::InvalidField)?;
        let dec_s = read_arg_str(ctx.wire_args, 2)?.ok_or(KernelErrorCode::InvalidField)?;
        let approve = match match_ascii_choice(dec_s, "approve|deny") {
            Some(0) => true,
            Some(1) => false,
            _ => return Err(KernelErrorCode::InvalidField),
        };
        if preview {
            return Ok(msg_out("PREVIEW approval.decide valid", false));
        }
        let dec = self.async_approvals.decide(
            id,
            approve,
            self.storage_gen_epoch,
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
        *self.pending_notify_dismiss_id = Some(id);
        Ok(fmt_msg_u64("NOTIFICATION DISMISSED id=", u64::from(id), ""))
    }

    #[inline(never)]
    fn commit_settings(&mut self, mut next: SystemSettingsBlob, sync_desktop: bool, persist: bool) {
        next.settings_epoch = self.settings.settings_epoch.saturating_add(1).max(1);
        let sealed = next.normalized().seal();
        *self.settings = sealed;
        if sync_desktop {
            self.session.config.apply_settings_blob(&sealed);
            *self.active_theme_id = u16::from(sealed.theme_preset_id);
            *self.pending = PendingSessionAction::SyncDesktopConfig;
        }
        if persist {
            *self.settings_dirty_persist = true;
        }
    }

    fn handle_settings_set(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let mut next = *self.settings;
        if let Some(s) = read_arg_str(ctx.wire_args, 1)? {
            next.theme_preset_id = match_ascii_choice(s, "slate-dark|midnight|high-contrast")
                .ok_or(KernelErrorCode::InvalidField)? as u8;
        }
        if let Some(s) = read_arg_str(ctx.wire_args, 2)? {
            next.hotkey_enable_mask = match match_ascii_choice(s, "both|super+x|alt+x") {
                Some(0) => GLOBAL_HOTKEY_MASK_DEFAULT,
                Some(1) => GLOBAL_HOTKEY_BIT_SUPER_X | GLOBAL_HOTKEY_BIT_ALT_TAB,
                Some(2) => GLOBAL_HOTKEY_BIT_ALT_X | GLOBAL_HOTKEY_BIT_ALT_TAB,
                _ => return Err(KernelErrorCode::InvalidField),
            };
        }
        if let Some(s) = read_arg_str(ctx.wire_args, 3)? {
            match match_ascii_choice(s, "prod|dev") {
                Some(0) => next.flags &= !SETTINGS_FLAG_DEV_PROFILE_ACTIVE,
                Some(1) => {
                    if !self.boot_dev_mode {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    next.flags |= SETTINGS_FLAG_DEV_PROFILE_ACTIVE;
                }
                _ => return Err(KernelErrorCode::InvalidField),
            }
        }
        if let Some(v) = read_arg_u64(ctx.wire_args, 4)? {
            if !(500..=1000).contains(&v) {
                return Err(KernelErrorCode::InvalidField);
            }
            next.canvas_ratio_permille = v as u16;
        }
        if let Some(s) = read_arg_str(ctx.wire_args, 5)? {
            match match_ascii_choice(s, "on|off") {
                Some(0) => next.flags |= SETTINGS_FLAG_COMPACT_AGENT_OUTPUT,
                Some(1) => next.flags &= !SETTINGS_FLAG_COMPACT_AGENT_OUTPUT,
                _ => return Err(KernelErrorCode::InvalidField),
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
        let uid = read_arg_u64(ctx.wire_args, 1)?.ok_or(KernelErrorCode::InvalidField)? as u32;
        if preview {
            if self.drv_registry.lookup(uid).is_none() {
                return Err(KernelErrorCode::ResourceNotFound);
            }
            return Ok(msg_out(
                if is_bind {
                    "PREVIEW drv.bind"
                } else {
                    "PREVIEW drv.quarantine"
                },
                false,
            ));
        }
        if is_bind {
            let _ = self.drv_registry.bind_device(uid)?;
            Ok(msg_out("driver bound", true))
        } else {
            self.drv_registry.quarantine_device(uid)?;
            Ok(msg_out("driver quarantined", true))
        }
    }

    fn handle_proc_terminate(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let pid = read_arg_u64(ctx.wire_args, 1)?.ok_or(KernelErrorCode::InvalidField)? as u16;
        let Some(client) = self.session.find_client_by_pid(pid) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if client.is_desktop {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !preview {
            *self.pending = PendingSessionAction::CloseClient(pid);
        }
        Ok(msg_out("terminating client", !preview))
    }

    fn handle_sched_policy(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let s = read_arg_str(ctx.wire_args, 1)?.ok_or(KernelErrorCode::InvalidField)?;
        let next_p = match_ascii_choice(s, "balanced|low-latency|throughput")
            .ok_or(KernelErrorCode::InvalidField)? as u8;
        let persist = read_arg_bool(ctx.wire_args, 2)?.unwrap_or(false);
        if !preview {
            let mut next = *self.settings;
            next.sched_profile = next_p;
            self.commit_settings(next, false, persist);
        }
        let mut w = MsgWriter::new();
        w.s("sched.policy=")
            .s(sched_profile_label(next_p))
            .s(" boosts=")
            .u(u64::from(self.rt.sched_wakeup_boosts));
        Ok(w.outcome(!preview))
    }
}
