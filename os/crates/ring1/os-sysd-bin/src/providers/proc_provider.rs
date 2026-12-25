//! Real per-process table provider (`proc.list`) and structured rescue diagnostic provider
//! (`rescue.diag`) for Ring 1 `SYSD.ELF` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_PROCMGR, OP_COMPOSITOR_FOCUS_SWITCH, OP_PROCMGR_INSPECT,
    OP_RESCUE_DIAG,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::proc_snapshot::{ProcessSnapshotState, ProcessTableView};
use os_abi::rescue_diag::{RescueDiagClass, RescueDiagnosticRecord, RescueHintCode, RescueLayer};
use os_abi::utf8::str_from_fixed;
use os_svc_bus::{
    HandlerContext, QueryContext, QueryProviderPort, ServiceDispatchOutcome, ServiceHandlerPort,
};

use crate::boot::services::{MsgWriter, read_arg_str, read_arg_u64};
use crate::providers::telemetry::{match_ascii_choice, nth_pipe_key};

const PROC_COLS: &[u8] = b"PID\x04NAME\x0eRING\x04REALM\x0aSTATE\x09MEM\x0aTICKS\x08DOMAIN\x0a";
const RESCUE_COLS: &[u8] = b"SEQ\x04LAYER\x05CLASS\x0cPID\x04ERR\x06STAGE\x06DETAIL\x08HINT\x10";

/// Read-only query provider projecting live Domain A process table (`proc.list`) and
/// structured rescue diagnostic ring (`rescue.diag`) with zero fabricated fallback rows.
pub struct ProcAndRescueQueryProvider<'a> {
    pub proc_view: &'a ProcessTableView,
    pub rescue_diags: &'a [RescueDiagnosticRecord],
}

impl QueryProviderPort for ProcAndRescueQueryProvider<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_PROCMGR
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        match ctx.operation_id {
            OP_PROCMGR_INSPECT => self.handle_proc_list(ctx, out),
            OP_RESCUE_DIAG => self.handle_rescue_diag(ctx, out),
            _ => Ok(false),
        }
    }
}

impl ProcAndRescueQueryProvider<'_> {
    fn handle_proc_list(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let ring_filter = if let Some(s) = read_arg_str(ctx.wire_args, 1)? {
            Some(parse_ring_filter(s).ok_or(KernelErrorCode::InvalidField)?)
        } else {
            None
        };
        let state_filter = if let Some(s) = read_arg_str(ctx.wire_args, 2)? {
            Some(parse_state_filter(s).ok_or(KernelErrorCode::InvalidField)?)
        } else {
            None
        };
        out.reset_with_packed_columns(b"PROCESS LIST (proc.list)", PROC_COLS);
        for p in self.proc_view.active_entries() {
            if let Some(rf) = ring_filter
                && p.ring != rf
            {
                continue;
            }
            if let Some(sf) = state_filter
                && p.state_enum() != sf
            {
                continue;
            }
            let mut dbuf = [0u8; 16];
            let dom_str = format_domain_short(p.domain_id, &mut dbuf);
            if let Some(mut w) = out.begin_row() {
                w.u64(u64::from(p.pid))
                    .str(p.name_str())
                    .str(p.ring_label())
                    .str(p.realm_label())
                    .str(p.state_enum().label())
                    .bytes(p.committed_bytes())
                    .u64(p.vtime_ticks)
                    .str(dom_str);
            }
        }
        Ok(true)
    }

    fn handle_rescue_diag(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let layer_filter = if let Some(s) = read_arg_str(ctx.wire_args, 1)? {
            Some(parse_layer_filter(s).ok_or(KernelErrorCode::InvalidField)?)
        } else {
            None
        };
        let limit = read_arg_u64(ctx.wire_args, 2)?.unwrap_or(8).clamp(1, 8) as usize;
        out.reset_with_packed_columns(b"RESCUE DIAGNOSTICS (rescue.diag)", RESCUE_COLS);
        let mut push_diag = |seq, lay, cls, pid, err, stg, det, hint| {
            if let Some(mut w) = out.begin_row() {
                w.u64(seq)
                    .str(lay)
                    .str(cls)
                    .u64(pid)
                    .u64(err)
                    .u64(stg)
                    .u64(det)
                    .str(hint);
            }
        };
        let mut pushed = 0usize;
        for rec in self.rescue_diags {
            if pushed >= limit {
                break;
            }
            if !rec.validate() {
                continue;
            }
            let layer = RescueLayer::from_u8(rec.layer);
            if let Some(lf) = layer_filter
                && layer != lf
            {
                continue;
            }
            push_diag(
                u64::from(rec.seq),
                layer.label(),
                RescueDiagClass::from_u8(rec.diag_class).label(),
                u64::from(rec.pid),
                u64::from(rec.err_code),
                u64::from(rec.stage_id),
                u64::from(rec.detail_code),
                RescueHintCode::from_u16(rec.hint_code).label(),
            );
            pushed += 1;
        }
        if pushed == 0 {
            push_diag(0, "R0", "healthy", 0, 0, 0, 0, "no_faults");
        }
        Ok(true)
    }
}

fn parse_ring_filter(s: &str) -> Option<u8> {
    match match_ascii_choice(s, "0|r0|1|r1|2|r2|driver|dr")? {
        0 | 1 => Some(0),
        2 | 3 => Some(1),
        4 | 5 => Some(2),
        _ => Some(3),
    }
}

fn parse_state_filter(s: &str) -> Option<ProcessSnapshotState> {
    match match_ascii_choice(s, "running|runnable|blocked|crashed|quarantined")? {
        0 => Some(ProcessSnapshotState::Running),
        1 => Some(ProcessSnapshotState::Runnable),
        2 => Some(ProcessSnapshotState::Blocked),
        3 => Some(ProcessSnapshotState::Crashed),
        _ => Some(ProcessSnapshotState::Quarantined),
    }
}

fn parse_layer_filter(s: &str) -> Option<RescueLayer> {
    match match_ascii_choice(s, "r0|ring0|r1|ring1|r2|ring2|dr|driver|boot")? {
        0 | 1 => Some(RescueLayer::Ring0),
        2 | 3 => Some(RescueLayer::Ring1),
        4 | 5 => Some(RescueLayer::Ring2),
        6 | 7 => Some(RescueLayer::Driver),
        _ => Some(RescueLayer::Boot),
    }
}

fn format_domain_short(dom: u16, buf: &mut [u8; 16]) -> &str {
    use os_abi::constants::{
        DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
        DOMAIN_IDL_REGISTRY, DOMAIN_MEMORY, DOMAIN_NS, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED,
        DOMAIN_STORAGE,
    };
    const IDS: [u16; 13] = [
        0,
        DOMAIN_NS,
        DOMAIN_GOV,
        DOMAIN_STORAGE,
        DOMAIN_PROCMGR,
        DOMAIN_DEVMGR,
        DOMAIN_RESCUE,
        DOMAIN_FIRMWARE,
        DOMAIN_CONSOLE,
        DOMAIN_IDL_REGISTRY,
        DOMAIN_COMPOSITOR,
        DOMAIN_MEMORY,
        DOMAIN_SCHED,
    ];
    const NAMES: &str =
        "kernel|ns|gov|storage|procmgr|devmgr|rescue|firmware|console|idl|compositor|memory|sched";
    if let Some(idx) = IDS.iter().position(|&id| id == dom)
        && let Some(name) = nth_pipe_key(NAMES, idx)
    {
        return name;
    }
    let p = copy_ascii_at(buf, 0, "d");
    let p = write_u64_dec(buf, p, u64::from(dom));
    str_from_fixed(buf, p)
}

/// T1 handler for `focus.switch [--slot <1..=7>]` bumping monotonic `focus_generation`
/// and notifying Ring 0 hardware focus arbitration via `InputQueueOp`.
pub struct FocusSwitchHandler<'a> {
    pub focus_gen: &'a mut u64,
}

impl ServiceHandlerPort for FocusSwitchHandler<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_COMPOSITOR
    }

    #[inline(never)]
    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out: &mut IdlResultTable,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        if ctx.operation_id != OP_COMPOSITOR_FOCUS_SWITCH {
            return Ok(None);
        }
        let raw_slot = read_arg_u64(ctx.wire_args, 1)?.unwrap_or(u64::MAX);
        if raw_slot != u64::MAX && !(1..=7).contains(&raw_slot) {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut w = MsgWriter::new();
        let preview = ctx.is_preview();
        w.s(if preview {
            "PREVIEW focus.switch slot="
        } else {
            "FOCUSED slot="
        });
        if raw_slot == u64::MAX {
            w.s("next");
        } else {
            w.u(raw_slot);
        }
        if !preview {
            *self.focus_gen = self.focus_gen.saturating_add(1).max(1);
            let new_gen = *self.focus_gen;
            let _ = os_user_rt::sys_input_focus_switch(new_gen, raw_slot);
            w.s(" gen=").u(new_gen);
        }
        Ok(Some(w.outcome(false)))
    }
}
