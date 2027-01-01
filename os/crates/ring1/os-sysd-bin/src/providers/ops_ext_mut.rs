//! Extended T1 mutation handler (`settings.{set,reset}`, `drv.{bind,quarantine}`,
//! `proc.terminate`, `sched.policy`) split from `ops_ext.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`).

//! # Consolidated Ring 1 Domain Module (`ops_ext_mut`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `time_provider`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::constants::{
    DOMAIN_DEVMGR, DOMAIN_GOV, DOMAIN_PROCMGR, GLOBAL_HOTKEY_BIT_ALT_TAB, GLOBAL_HOTKEY_BIT_ALT_X,
    GLOBAL_HOTKEY_BIT_SUPER_X, GLOBAL_HOTKEY_MASK_DEFAULT, IDL_MSG_FLAG_PREVIEW, OP_DEVMGR_BIND,
    OP_DEVMGR_QUARANTINE, OP_GOV_APPROVAL_DECIDE, OP_GOV_NOTIFY_DISMISS,
    OP_GOV_SETTINGS_APPEARANCE, OP_GOV_SETTINGS_RESET, OP_GOV_SETTINGS_SET, OP_GOV_SETTINGS_UX,
    OP_PROCMGR_PROC_TERMINATE, OP_PROCMGR_SCHED_POLICY,
};
use os_abi::error::KernelErrorCode;
use os_abi::system_settings::{
    SETTINGS_FLAG_COMPACT_AGENT_OUTPUT, SETTINGS_FLAG_DEV_PROFILE_ACTIVE, SystemSettingsBlob,
};
use os_svc_bus::{HandlerContext, ServiceDispatchOutcome};

use crate::SysdRuntimeState;
use crate::boot::services::{
    MsgWriter, fmt_msg_u64, read_arg_bool_or, read_arg_u64, read_arg_u64_or, read_req_u64,
};
use crate::providers::ops_ext::{SCHED_CHOICES, sched_profile_label};
use crate::providers::session_provider::{PendingSessionAction, msg_ok as msg_out};
use crate::providers::telemetry::read_choice_arg;

#[cfg_attr(target_os = "none", inline(never))]
fn read_range_u16_opt(
    wire: &[u8],
    fid: u16,
    lo: u16,
    hi: u16,
) -> Result<Option<u16>, KernelErrorCode> {
    let Some(v) = read_arg_u64(wire, fid)? else {
        return Ok(None);
    };
    if v < u64::from(lo) || v > u64::from(hi) {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(Some(v as u16))
}

pub(crate) const APPEARANCE_CHOICES: &str = "solid|tinted|acrylic|liquid-glass|bar|block|underline|bar-smooth|block-smooth|underline-smooth|compact|default|spacious|auto|visible|hidden|dual|compact|raw|reduced|snappy|gentle|bouncy|persisted|ephemeral|policy-locked";

/// Unified T1 mutation handler for the extended production commands (`handler_idx = 6`).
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
            (DOMAIN_GOV, OP_GOV_SETTINGS_APPEARANCE | OP_GOV_SETTINGS_UX) => self
                .handle_settings_appearance_or_ux(
                    ctx,
                    preview,
                    ctx.operation_id == OP_GOV_SETTINGS_UX,
                ),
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
        let (p, v, s) = if preview {
            ("PREVIEW approval.decide", id, "")
        } else {
            let gen_ep = self.state.storage.blk_store.gen_epoch();
            let dec = self.state.async_approvals.decide(
                id,
                approve,
                gen_ep,
                ctx.policy_epoch,
                ctx.now_tick,
            )?;
            (
                "ASYNC APPROVAL id=",
                dec.id,
                if dec.approved { " APPROVED" } else { " DENIED" },
            )
        };
        Ok(if preview {
            msg_out(p, false)
        } else {
            fmt_msg_u64(p, v, s)
        })
    }

    fn handle_notify_dismiss(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let id = read_arg_u64_or(ctx.wire_args, 1, 0)? as u32;
        if preview {
            return Ok(msg_out("PREVIEW notify.dismiss", false));
        }
        self.state.pending_notify_dismiss_id = Some(id);
        Ok(fmt_msg_u64("NOTIFY DISMISSED id=", u64::from(id), ""))
    }

    #[inline(never)]
    fn commit_settings(&mut self, next: &SystemSettingsBlob, sync_desktop: bool, persist: bool) {
        let st = &mut *self.state;
        let _ = st.config.commit_mutation(next, persist);
        st.color_pipeline
            .set_preset(st.config.active_theme_preset());
        if sync_desktop {
            st.session.config.apply_settings_blob(&st.config.settings);
            st.pending_session_action = PendingSessionAction::SyncDesktopConfig;
        }
    }

    #[inline(never)]
    fn commit_settings_outcome(
        &mut self,
        next: &SystemSettingsBlob,
        preview: bool,
        persist: bool,
    ) -> ServiceDispatchOutcome {
        if !preview {
            self.commit_settings(next, true, persist);
        }
        msg_out(
            if persist {
                "settings live (persist queued)"
            } else {
                "settings live (ephemeral)"
            },
            !preview,
        )
    }

    fn handle_settings_set(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let mut next = self.state.config.settings;
        if let Some(i) = read_choice_arg(
            ctx.wire_args,
            1,
            "slate-dark|midnight|high-contrast|obsidian-glass|claude-dark",
        )? {
            next.theme_preset_id = i as u8;
        }
        if let Some(i) = read_choice_arg(ctx.wire_args, 2, "both|super+x|alt+x")? {
            next.hotkey_enable_mask = match i {
                1 => GLOBAL_HOTKEY_BIT_SUPER_X | GLOBAL_HOTKEY_BIT_ALT_TAB,
                2 => GLOBAL_HOTKEY_BIT_ALT_X | GLOBAL_HOTKEY_BIT_ALT_TAB,
                _ => GLOBAL_HOTKEY_MASK_DEFAULT,
            };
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
        if let Some(v) = read_range_u16_opt(ctx.wire_args, 4, 500, 1000)? {
            next.canvas_ratio_permille = v;
        }
        if let Some(i) = read_choice_arg(ctx.wire_args, 5, "on|off")? {
            let on = i == 0;
            next.flags = if on {
                next.flags | SETTINGS_FLAG_COMPACT_AGENT_OUTPUT
            } else {
                next.flags & !SETTINGS_FLAG_COMPACT_AGENT_OUTPUT
            };
        }
        let persist = read_arg_bool_or(ctx.wire_args, 6, false)?;
        Ok(self.commit_settings_outcome(&next, preview, persist))
    }

    fn handle_settings_appearance_or_ux(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
        is_ux: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        if self.state.partitions.is_trusted_modal_exclusive() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let mut w = self.state.config.settings.appearance_word();
        let wa = ctx.wire_args;

        const BOUNDS: [(u16, u16); 5] = [(0, 0), (500, 1000), (0, 4), (0, 12), (1000, 1500)];

        const MASKS: [u16; 5] = [0x03, 0x07, 0x1F, 0x3FF, 0xFFF];

        const fn row(
            fid: u32,
            bidx: u32,
            sh: u32,
            mode: u32,
            midx: u32,
            off: u32,
            len: u32,
        ) -> u32 {
            fid | (bidx << 4) | (sh << 7) | (mode << 13) | (midx << 16) | (off << 19) | (len << 27)
        }

        const ROWS: [u32; 10] = [
            row(1, 1, 0, 0, 3, 0, 0),
            row(2, 0, 10, 0, 0, 0, 31),
            row(3, 2, 12, 0, 1, 0, 0),
            row(4, 3, 15, 1, 0, 0, 0),
            row(5, 0, 34, 3, 1, 34, 30),
            row(1 | 8, 0, 17, 4, 4, 95, 24),
            row(2 | 8, 4, 29, 2, 2, 0, 0),
            row(3 | 8, 0, 37, 0, 0, 120, 19),
            row(4 | 8, 0, 39, 0, 0, 140, 16),
            row(5 | 8, 0, 41, 0, 0, 157, 28),
        ];

        const PAD: [u16; 3] = [6 | (8 << 6), 10 | (12 << 6), 14 | (18 << 6)];
        for r in ROWS {
            if ((r & 8) != 0) != is_ux {
                continue;
            }
            let fid = (r & 7) as u16;
            let (lo, hi) = BOUNDS[((r >> 4) & 7) as usize];
            let off = ((r >> 19) & 0xFF) as usize;
            let len = match ((r >> 27) & 0x1F) as usize {
                31 => 33,
                30 => 60,
                v => v,
            };
            let Some(raw) = (if len == 0 {
                read_range_u16_opt(wa, fid, lo, hi)?
            } else {
                read_choice_arg(
                    wa,
                    fid,
                    os_abi::utf8::str_from_fixed(&APPEARANCE_CHOICES.as_bytes()[off..], len),
                )?
                .map(|i| i as u16)
            }) else {
                continue;
            };
            let shift = (r >> 7) & 0x3F;
            let mask = u64::from(MASKS[((r >> 16) & 7).min(4) as usize]);
            let val = match (r >> 13) & 7 {
                1 if (raw & 3) == 0 => u64::from(raw >> 2),
                2 if (raw - lo) % 25 == 0 => u64::from((raw - lo) / 25),
                1 | 2 => return Err(KernelErrorCode::InvalidField),
                3 => u64::from(if raw >= 3 { (raw - 3) | 4 } else { raw }),
                4 => u64::from(PAD[(raw as usize).min(2)]),
                _ => u64::from(raw.wrapping_sub(lo)),
            };
            w = (w & !(mask << shift)) | ((val & mask) << shift);
        }
        let persist = read_arg_bool_or(wa, 6, false)?;
        let mut next = self.state.config.settings;
        next.set_appearance_word(w);
        Ok(self.commit_settings_outcome(&next, preview, persist))
    }

    fn handle_settings_reset(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let persist = read_arg_bool_or(ctx.wire_args, 1, false)?;
        if !preview {
            self.commit_settings(&SystemSettingsBlob::DEFAULT_SEALED, true, persist);
        }
        Ok(msg_out("settings reset", !preview))
    }

    #[inline(never)]
    fn handle_drv_toggle(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
        is_bind: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let uid = read_req_u64(ctx.wire_args, 1)? as u32;
        if !self.state.devmgrd_cutover.can_old_writer_commit() {
            self.state
                .rpc_devmgrd_mutate_device(uid, preview, is_bind)?;
        } else if preview {
            let ent = self
                .state
                .drv_registry
                .lookup(uid)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            if matches!(
                ent.isolation_tier,
                os_abi::device_abi::DriverIsolationTier::Tier0EmergencyRing0
            ) {
                return Err(if is_bind {
                    KernelErrorCode::InvalidRequest
                } else {
                    KernelErrorCode::PermissionDenied
                });
            }
        } else if is_bind {
            let _ = self.state.drv_registry.bind_device(uid)?;
        } else {
            self.state.drv_registry.quarantine_device(uid)?;
        }
        let msg_s = match (preview, is_bind) {
            (true, true) => "PREVIEW drv.bind",
            (true, false) => "PREVIEW drv.quarantine",
            (false, true) => "driver bound",
            (false, false) => "driver quarantined",
        };
        Ok(msg_out(msg_s, !preview))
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
            self.state.pending_session_action = PendingSessionAction::CloseClient {
                slot_idx: client.slot_idx,
                pid: client.pid,
                generation: client.generation,
            };
        }
        Ok(msg_out("terminating client", !preview))
    }

    fn handle_sched_policy(
        &mut self,
        ctx: &HandlerContext<'_>,
        preview: bool,
    ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
        let next_p = read_choice_arg(ctx.wire_args, 1, SCHED_CHOICES)?
            .ok_or(KernelErrorCode::InvalidField)? as u8;
        let persist = read_arg_bool_or(ctx.wire_args, 2, false)?;
        if !preview {
            let mut next = self.state.config.settings;
            next.sched_profile = next_p;
            self.commit_settings(&next, false, persist);
        }
        let mut w = MsgWriter::new();
        w.ss("sched.policy=", sched_profile_label(next_p)).su(
            " boosts=",
            u64::from(self.state.runtime_telem.sched_wakeup_boosts),
        );
        Ok(w.outcome(!preview))
    }
}

// ── Consolidated Submodule: `time_provider` ─────────────────────────────────────
/// Ring 1 authoritative ISO-UTC time query & mutation provider (`DOMAIN_TIME = 21`)
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero periodic polling).
pub mod time_provider {
    use os_abi::ascii_fmt::write_u64_dec;
    use os_abi::clock_abi::{parse_tz_offset_mins, unix_secs_to_civil};
    use os_abi::constants::{
        DOMAIN_TIME, IDL_MSG_FLAG_PREVIEW, OP_TIME_CALIBRATE, OP_TIME_NOW, OP_TIME_STATUS,
        OP_TIME_TZ_SET,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::IdlResultTable;
    use os_abi::utf8::str_from_fixed;
    use os_svc_bus::{HandlerContext, QueryContext, QueryProviderPort, ServiceDispatchOutcome};
    use os_svc_time::ClockCalibrationCommit;
    use os_user_rt::{Ring1PortalView, sys_proc_clock_ctl};

    use crate::SysdRuntimeState;
    use crate::boot::services::{MsgWriter, read_arg_bool_or, read_arg_str, read_req_str};
    use crate::providers::session_provider::msg_ok;
    use crate::providers::telemetry::{
        DOM_TIME, dom1, push_kv_bool_packed, push_kv_text_packed, push_kv_u64_packed,
        reset_kv_table,
    };

    #[inline(never)]
    fn format_tz_offset(offset_mins: i16, dst: &mut [u8; 8]) -> &str {
        if offset_mins == 0 {
            return "UTC";
        }
        let abs = offset_mins.unsigned_abs();
        let h = (abs / 60) as u8;
        let m = (abs % 60) as u8;
        dst[0] = if offset_mins >= 0 { b'+' } else { b'-' };
        dst[1] = b'0' + (h / 10) % 10;
        dst[2] = b'0' + (h % 10);
        dst[3] = b':';
        dst[4] = b'0' + (m / 10) % 10;
        dst[5] = b'0' + (m % 10);
        str_from_fixed(dst, 6)
    }

    #[inline(never)]
    fn format_signed_i64(val: i64, dst: &mut [u8; 24]) -> &str {
        let mut pos = 0usize;
        if val < 0 {
            dst[0] = b'-';
            pos = 1;
        }
        pos = write_u64_dec(dst, pos, val.unsigned_abs());
        str_from_fixed(dst, pos)
    }

    #[inline(never)]
    fn fmt_iso_opt(secs_opt: Option<u64>, tz_off: i16, dst: &mut [u8; 25]) -> &str {
        if let Some(secs) = secs_opt {
            let (buf, len) = unix_secs_to_civil(secs, tz_off).format_iso8601();
            *dst = buf;
            if len > 0 {
                return str_from_fixed(dst, len);
            }
        }
        "unseeded"
    }

    impl SysdRuntimeState {
        /// Push a verified Ring 1 [`ClockCalibrationCommit`] into Ring 0 Domain A Page 0 Seqlock.
        #[cold]
        #[inline(never)]
        pub(crate) fn apply_clock_commit_to_ring0(
            &mut self,
            portal: &mut Ring1PortalView,
            commit: ClockCalibrationCommit,
        ) {
            let _ = sys_proc_clock_ctl(
                commit.utc_secs,
                commit.subsec_us,
                commit.source_kind as u8,
                commit.flags,
                commit.drift_ppb,
                commit.tz_offset_mins,
                commit.tz_flags,
                commit.last_sync_mono_secs,
            );
            self.clock_snapshot = portal.read_clock_snapshot();
        }
    }

    /// Read-only query provider for `time.now` and `time.status` (`pidx = 7`).
    pub struct TimeQueryProvider<'a> {
        pub state: &'a SysdRuntimeState,
    }

    impl QueryProviderPort for TimeQueryProvider<'_> {
        fn domain_id(&self) -> u16 {
            DOMAIN_TIME
        }

        #[inline(never)]
        fn query(
            &self,
            ctx: &QueryContext<'_>,
            out: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode> {
            let clk = &self.state.clock_snapshot;
            let auth = &self.state.time_authority;

            match ctx.operation_id {
                OP_TIME_NOW => {
                    let tz_off = match read_arg_str(ctx.wire_args, 1)? {
                        Some(raw) => parse_tz_offset_mins(raw.as_bytes())
                            .ok_or(KernelErrorCode::InvalidField)?,
                        None => auth.tz_config.tz_offset_mins,
                    };
                    reset_kv_table(out, "AUTHORITATIVE ISO-UTC TIME (time.now)");
                    let secs_opt = clk.utc_now_secs_and_us(ctx.now_tick).map(|(s, _)| s);
                    let unix_secs = secs_opt.unwrap_or(0);
                    let (mut ub, mut lb) = ([0u8; 25], [0u8; 25]);
                    let utc_str = fmt_iso_opt(secs_opt, 0, &mut ub);
                    let loc_str = fmt_iso_opt(secs_opt, tz_off, &mut lb);
                    let mut tz_buf = [0u8; 8];
                    let tz_str = format_tz_offset(tz_off, &mut tz_buf);
                    push_kv_text_packed(
                        out,
                        dom1(DOM_TIME),
                        "utc_iso8601|local_iso8601|timezone|source|sync_state",
                        &[
                            utc_str,
                            loc_str,
                            tz_str,
                            clk.source_kind.as_str(),
                            auth.state.as_str(),
                        ],
                    );
                    push_kv_u64_packed(
                        out,
                        dom1(DOM_TIME),
                        "unix_utc_secs|monotonic_ms",
                        &[unix_secs, clk.monotonic_ms(ctx.now_tick)],
                    );
                    Ok(true)
                }
                OP_TIME_STATUS => {
                    reset_kv_table(out, "AUTHORITATIVE CLOCK STATUS (time.status)");
                    let mut tz_buf = [0u8; 8];
                    let mut dr_buf = [0u8; 24];
                    let tz_str = format_tz_offset(auth.tz_config.tz_offset_mins, &mut tz_buf);
                    let dr_str = format_signed_i64(i64::from(clk.drift_ppb), &mut dr_buf);
                    push_kv_text_packed(
                        out,
                        dom1(DOM_TIME),
                        "source|sync_state|timezone|drift_ppb",
                        &[
                            clk.source_kind.as_str(),
                            auth.state.as_str(),
                            tz_str,
                            dr_str,
                        ],
                    );
                    push_kv_bool_packed(
                        out,
                        dom1(DOM_TIME),
                        "utc_valid|mono_calibrated|net_calibrated|anomaly_flagged",
                        &[
                            clk.is_utc_valid(),
                            clk.is_monotonic_calibrated(),
                            clk.is_net_calibrated(),
                            auth.anomaly_flagged,
                        ],
                    );
                    push_kv_u64_packed(
                        out,
                        dom1(DOM_TIME),
                        "tsc_khz|calibrations_ok|anomalies_rejected|requests_sent|last_rtt_us|last_sync_mono_secs",
                        &[
                            u64::from(clk.effective_tsc_khz()),
                            u64::from(auth.calibrations_ok),
                            u64::from(auth.anomalies_rejected),
                            u64::from(auth.requests_sent),
                            u64::from(auth.last_rtt_us),
                            u64::from(clk.last_sync_mono_secs),
                        ],
                    );
                    Ok(true)
                }
                _ => Ok(false),
            }
        }
    }

    /// T1 mutation handler for `time.tz.set` and `time.calibrate` (`handler_idx = 7`).
    pub struct TimeMutHandler<'a> {
        pub state: &'a mut SysdRuntimeState,
    }

    impl TimeMutHandler<'_> {
        #[inline(never)]
        pub fn handle(
            &mut self,
            ctx: &HandlerContext<'_>,
        ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
            let preview = (ctx.request_flags & IDL_MSG_FLAG_PREVIEW) != 0;

            match (ctx.domain_id, ctx.operation_id) {
                (DOMAIN_TIME, OP_TIME_TZ_SET) => {
                    let raw = read_req_str(ctx.wire_args, 1)?;
                    let offset_mins = parse_tz_offset_mins(raw.as_bytes())
                        .ok_or(KernelErrorCode::InvalidField)?;
                    let persist = read_arg_bool_or(ctx.wire_args, 2, false)?;
                    if preview {
                        return Ok(msg_ok("PREVIEW time.tz.set", false));
                    }
                    let commit = self
                        .state
                        .time_authority
                        .set_timezone_offset(offset_mins, &self.state.clock_snapshot)?;
                    self.state.clock_snapshot.tz_offset_mins = offset_mins;
                    self.state.pending_clock_ctl = commit;
                    self.state.pending_clock_ctl_active = true;
                    let mut next = self.state.config.settings;
                    next.set_timezone_config(self.state.time_authority.tz_config);
                    let _ = self.state.config.commit_mutation(&next, persist);
                    let mut tz_buf = [0u8; 8];
                    let tz_str = format_tz_offset(offset_mins, &mut tz_buf);
                    let mut w = MsgWriter::new();
                    w.s("TIMEZONE SET tz=").s(tz_str);
                    if persist {
                        w.s(" (persist)");
                    }
                    Ok(w.outcome(true))
                }
                (DOMAIN_TIME, OP_TIME_CALIBRATE) => {
                    let force = read_arg_bool_or(ctx.wire_args, 1, false)?;
                    if preview {
                        return Ok(msg_ok("PREVIEW time.calibrate", false));
                    }
                    let mono_us = self.state.clock_snapshot.monotonic_us(ctx.now_tick);
                    let queued = self
                        .state
                        .time_authority
                        .request_single_shot_calibration(mono_us, force);
                    let msg = if queued {
                        "TIME CALIBRATE QUEUED (48B SNTPv4)"
                    } else {
                        "TIME OFFLINE: deferred until net recovery"
                    };
                    Ok(msg_ok(msg, queued))
                }
                _ => Err(KernelErrorCode::ToolNotFound),
            }
        }
    }
}
