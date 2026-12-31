//! Ring 1 authoritative ISO-UTC time query & mutation provider (`DOMAIN_TIME = 21`)
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero periodic polling).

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
    DOM_TIME, dom1, push_kv_bool_packed, push_kv_text_packed, push_kv_u64_packed, reset_kv_table,
};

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

fn format_signed_i64(val: i64, dst: &mut [u8; 24]) -> &str {
    let mut pos = 0usize;
    if val < 0 {
        dst[0] = b'-';
        pos = 1;
    }
    pos = write_u64_dec(dst, pos, val.unsigned_abs());
    str_from_fixed(dst, pos)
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
                    Some(raw) => {
                        parse_tz_offset_mins(raw.as_bytes()).ok_or(KernelErrorCode::InvalidField)?
                    }
                    None => auth.tz_config.tz_offset_mins,
                };
                reset_kv_table(out, "AUTHORITATIVE ISO-UTC TIME (time.now)");
                let (utc_buf, utc_len, loc_buf, loc_len, unix_secs) =
                    if let Some((secs, _)) = clk.utc_now_secs_and_us(ctx.now_tick) {
                        let (ub, ul) = unix_secs_to_civil(secs, 0).format_iso8601();
                        let (lb, ll) = unix_secs_to_civil(secs, tz_off).format_iso8601();
                        (ub, ul, lb, ll, secs)
                    } else {
                        ([0u8; 25], 0, [0u8; 25], 0, 0)
                    };
                let utc_str = if utc_len > 0 {
                    str_from_fixed(&utc_buf, utc_len)
                } else {
                    "unseeded"
                };
                let loc_str = if loc_len > 0 {
                    str_from_fixed(&loc_buf, loc_len)
                } else {
                    "unseeded"
                };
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
                let offset_mins =
                    parse_tz_offset_mins(raw.as_bytes()).ok_or(KernelErrorCode::InvalidField)?;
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
