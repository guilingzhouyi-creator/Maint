//! High-precision 4-ring causal trace sink for `os-sysd-bin` (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Compact 4-register ABI (`0` stack spills at call sites, `0 B` `.rodata`) writing into
//! `SysdRuntimeState::trace_ring` (`2 KiB .bss`) and emitting lossless 3x`u64` `TRACE_V2` wire
//! frames via `PROC_LIFECYCLE_SUBOP_EMIT_LOG` to COM1.

use os_abi::diag_site::{DiagSiteId, TelemetryOriginId};
use os_abi::ports::LogSeverity;
use os_abi::trace_log::{TRACE_V2_MARKER_BIT, TraceEventKind, TraceRecord, TraceRing};

use crate::SysdRuntimeState;

#[inline(always)]
pub(crate) const fn trace_meta(kind: TraceEventKind, sev: LogSeverity, slot: u8) -> u32 {
    TraceRecord::pack_meta(TraceRing::Ring1, kind, sev, slot)
}

#[inline(always)]
pub(crate) const fn trace_pid_code(pid: u16, code: u16) -> u32 {
    (code as u32) | ((pid as u32) << 16)
}

#[inline(always)]
pub(crate) const fn trace_u64_pair(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | (lo as u64)
}

#[inline(always)]
pub(crate) const fn trace_origin_site(origin: TelemetryOriginId, site: DiagSiteId) -> u32 {
    ((origin as u32) << 16) | (site as u32)
}

impl SysdRuntimeState {
    /// Record one pre-packed causal trace event into `trace_ring` (or `svc.logd` post-cutover)
    /// and emit a lossless 4-word telemetry frame (`TELEM_EVT` on COM2, `LIFECYCLE_EVT` on COM1)
    /// carrying `tick_lo`, `TelemetryOriginId`, `DiagSiteId`, and monotonic `drop_watermark`.
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_trace_with_site(
        &mut self,
        meta: u32,
        pid_code: u32,
        arg0_arg1: u64,
        pseq_gen: u64,
        origin_site: u32,
    ) -> u32 {
        let now = os_user_rt::user_monotonic_ticks();
        let (seq, words) =
            if !self.local_trace_writer_locked && self.logd_cutover.can_old_writer_commit() {
                self.trace_ring.record_raw_v2(
                    meta,
                    pid_code,
                    pseq_gen as u32,
                    (arg0_arg1 >> 32) as u32,
                    arg0_arg1 as u32,
                    (pseq_gen >> 32) as u32,
                    now,
                )
            } else {
                let local_seq = self.logd_req_seq.wrapping_add(1).max(1);
                self.logd_req_seq = local_seq;
                let w0 = TRACE_V2_MARKER_BIT
                    | (((meta & 0x007F_FFFF) as u64) << 40)
                    | (((local_seq as u64) & 0xF_FFFF) << 20)
                    | ((pseq_gen >> 32) & 0xF_FFFF);
                let w = [
                    w0,
                    ((pid_code as u64) << 32) | ((pseq_gen as u32) as u64),
                    arg0_arg1,
                ];
                let _ = self.forward_trace_v2_to_logd(w);
                (local_seq, w)
            };
        let drop_wm = self
            .logd_forward_failures
            .saturating_add(self.trace_com1_drops)
            .min(u32::from(u8::MAX)) as u64;
        let aux_w3 = (u64::from(now as u32))
            | (u64::from((origin_site >> 16) as u8) << 32)
            | (u64::from(origin_site as u16) << 40)
            | (drop_wm << 56);
        if os_user_rt::sys_proc_emit_telemetry(words[0], words[1], words[2], aux_w3) != 0 {
            self.trace_com1_drops = self.trace_com1_drops.saturating_add(1);
        }
        seq
    }

    /// Record one pre-packed causal trace event with default `SysGovernance` origin & unspecified site.
    #[cold]
    #[inline(never)]
    pub(crate) fn emit_trace_packed(
        &mut self,
        meta: u32,
        pid_code: u32,
        arg0_arg1: u64,
        pseq_gen: u64,
    ) -> u32 {
        self.emit_trace_with_site(
            meta,
            pid_code,
            arg0_arg1,
            pseq_gen,
            trace_origin_site(TelemetryOriginId::SysGovernance, DiagSiteId::Unspecified),
        )
    }
}
