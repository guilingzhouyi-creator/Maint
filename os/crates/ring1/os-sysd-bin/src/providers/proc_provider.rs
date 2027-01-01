//! Real per-process table provider (`proc.list`) and structured rescue diagnostic provider
//! (`rescue.diag`) for Ring 1 `SYSD.ELF` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::ascii_fmt::copy_ascii_at;
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_PROCMGR, OP_COMPOSITOR_FOCUS_SWITCH, OP_PROCMGR_INSPECT,
    OP_PROCMGR_SVC_LIST, OP_RESCUE_DIAG,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::proc_snapshot::ProcessSnapshotState;
use os_abi::rescue_diag::{RescueDiagClass, RescueHintCode, RescueLayer};
use os_abi::service_identity::{
    CanonicalUnitId, ServiceCluster, UNIT_HEALTH_DEGRADED, UNIT_HEALTH_READ_ONLY,
    UNIT_HEALTH_WRITER_ACTIVE,
};
use os_abi::text_ref::FixedStringPool;
use os_abi::utf8::str_from_fixed;
use os_svc_bus::{
    HandlerContext, QueryContext, QueryProviderPort, ServiceDispatchOutcome, ServiceHandlerPort,
};

use crate::SysdRuntimeState;
use crate::boot::services::{MsgWriter, read_arg_limit, read_arg_u64_or};
use crate::providers::telemetry::{nth_pipe_key, read_choice_arg};

const PROC_COLS: &[u8] = b"PID\x04UNIT\x0eGEN\x04CLUSTER\x07RING\x04STATE\x09MEM\x0aTICKS\x08";
const SVC_COLS: &[u8] = b"CLUSTER\x07UNIT\x0ePID\x04GEN\x04STATE\x09WGEN\x04MEM\x0aHEALTH\x0e";
const RESCUE_COLS: &[u8] = b"SEQ\x04LAYER\x05CLASS\x0cPID\x04ERR\x06STAGE\x06DETAIL\x08HINT\x10";

/// Read-only query provider projecting live Domain A process table (`proc.list`), clustered
/// services/units (`svc.list`), and structured rescue diagnostic ring (`rescue.diag`) with zero mocks.
pub struct ProcAndRescueQueryProvider<'a> {
    pub state: &'a SysdRuntimeState,
}

impl QueryProviderPort for ProcAndRescueQueryProvider<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_PROCMGR
    }

    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        match ctx.operation_id {
            OP_PROCMGR_INSPECT => self.handle_proc_list(ctx, out),
            OP_PROCMGR_SVC_LIST => self.handle_svc_list(ctx, out),
            OP_RESCUE_DIAG => self.handle_rescue_diag(ctx, out),
            _ => Ok(false),
        }
    }
}

#[cfg_attr(target_os = "none", inline(never))]
fn parse_cluster_filter(
    wire_args: &[u8],
    field_id: u16,
) -> Result<Option<ServiceCluster>, KernelErrorCode> {
    Ok(
        read_choice_arg(wire_args, field_id, "core|daemon|driver|session|app")?
            .map(|i| ServiceCluster::from_u8((i as u8).saturating_add(1))),
    )
}

#[cfg_attr(target_os = "none", inline(never))]
pub(crate) fn format_unit_health(flags: u8, buf: &mut [u8; 16]) -> &str {
    if flags == 0 {
        return "ok";
    }
    let mut p = 0usize;
    let mut i = 0usize;
    while i < 4 {
        if (flags & (1u8 << (4 + i))) != 0 {
            if p > 0 {
                p = copy_ascii_at(buf, p, ",");
            }
            if let Some(tag) = nth_pipe_key("writer|degraded|leak|ro", i) {
                p = copy_ascii_at(buf, p, tag);
            }
        }
        i += 1;
    }
    str_from_fixed(buf, p)
}

fn daemon_cutover_health(fsm: &os_svc_procmgr::SingleWriterCutoverFsm) -> (u8, u32) {
    let f = if fsm.is_active_new_writer() {
        UNIT_HEALTH_WRITER_ACTIVE
    } else if fsm.old_writer_revoked {
        UNIT_HEALTH_DEGRADED
    } else {
        0
    };
    (f, fsm.new_write_gen)
}

impl ProcAndRescueQueryProvider<'_> {
    fn handle_proc_list(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let ring_filter =
            read_choice_arg(ctx.wire_args, 1, "0|r0|1|r1|2|r2|driver|dr")?.map(|i| (i / 2) as u8);
        let state_filter = read_choice_arg(
            ctx.wire_args,
            2,
            "running|runnable|blocked|crashed|quarantined",
        )?
        .map(|i| ProcessSnapshotState::from_u8((i as u8).saturating_add(1)));
        let cluster_filter = parse_cluster_filter(ctx.wire_args, 3)?;
        out.reset_with_packed_columns(b"PROCESS LIST", PROC_COLS);
        for p in self.state.proc_snapshot.active_entries() {
            let cluster = p.cluster();
            if ring_filter.is_some_and(|rf| p.ring != rf)
                || state_filter.is_some_and(|sf| p.state_enum() != sf)
                || cluster_filter.is_some_and(|cf| cluster != cf)
            {
                continue;
            }
            if let Some(mut w) = out.begin_row() {
                w.u64(u64::from(p.pid))
                    .str(p.name_str())
                    .u64(u64::from(p.instance_gen()))
                    .str(cluster.label())
                    .str(p.ring_label())
                    .str(p.state_enum().label())
                    .bytes(p.committed_bytes())
                    .u64(p.vtime_ticks);
            }
        }
        Ok(true)
    }

    fn handle_svc_list(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let cluster_filter = parse_cluster_filter(ctx.wire_args, 1)?;
        out.reset_with_packed_columns(b"SERVICE CLUSTERS", SVC_COLS);
        // Zero-heap generational TextRef pool isolating service/cluster string projections (M20-C4).
        let mut str_pool: FixedStringPool<256, 24> = FixedStringPool::ZERO;
        let _ = str_pool.init_zeroed(DOMAIN_PROCMGR);
        let st = self.state;
        for cid in 1u8..=5u8 {
            let target_cluster = ServiceCluster::from_u8(cid);
            if cluster_filter.is_some_and(|cf| cf != target_cluster) {
                continue;
            }
            for p in st.proc_snapshot.active_entries() {
                if p.cluster() != target_cluster {
                    continue;
                }
                let (mut hflags, wgen) = match p.unit_id() {
                    CanonicalUnitId::SvcLogd => daemon_cutover_health(&st.logd_cutover),
                    CanonicalUnitId::SvcStoraged => {
                        let (f, g) = daemon_cutover_health(&st.storaged_cutover);
                        (
                            f | (u8::from(!st.storage.catalog_state.allows_mutation())
                                * UNIT_HEALTH_READ_ONLY),
                            g,
                        )
                    }
                    CanonicalUnitId::SvcCompd => daemon_cutover_health(&st.compd_cutover),
                    CanonicalUnitId::SvcDevmgr => daemon_cutover_health(&st.devmgrd_cutover),
                    CanonicalUnitId::SvcFont => {
                        let (f, g) = daemon_cutover_health(&st.fontd_cutover);
                        (f | UNIT_HEALTH_READ_ONLY, g)
                    }
                    CanonicalUnitId::DrvBlock => (
                        u8::from(st.runtime_telem.drivers_quarantined != 0) * UNIT_HEALTH_DEGRADED,
                        st.runtime_telem.blk_grant_epoch,
                    ),
                    _ => (0, 0),
                };
                hflags |= p.health_flags()
                    | (u8::from(p.state >= ProcessSnapshotState::Crashed as u8)
                        * UNIT_HEALTH_DEGRADED);
                let mut hbuf = [0u8; 16];
                let c_ref = str_pool
                    .intern(target_cluster.label())
                    .and_then(|h| str_pool.to_text_ref(h))
                    .ok();
                let u_ref = str_pool
                    .intern(p.name_str())
                    .and_then(|h| str_pool.to_text_ref(h))
                    .ok();
                let cluster_lbl = c_ref
                    .and_then(|tr| str_pool.resolve_text_ref(tr).ok())
                    .unwrap_or_else(|| target_cluster.label());
                let unit_lbl = u_ref
                    .and_then(|tr| str_pool.resolve_text_ref(tr).ok())
                    .unwrap_or_else(|| p.name_str());
                if let Some(mut w) = out.begin_row() {
                    w.str(cluster_lbl)
                        .str(unit_lbl)
                        .u64(u64::from(p.pid))
                        .u64(u64::from(p.instance_gen()))
                        .str(p.state_enum().label())
                        .u64(u64::from(wgen))
                        .bytes(p.committed_bytes())
                        .str(format_unit_health(hflags, &mut hbuf));
                }
            }
        }
        Ok(true)
    }

    fn handle_rescue_diag(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let layer_filter = read_choice_arg(
            ctx.wire_args,
            1,
            "r0|ring0|r1|ring1|r2|ring2|dr|driver|boot",
        )?
        .map(|i| RescueLayer::from_u8((i / 2) as u8));
        let limit = read_arg_limit(ctx.wire_args, 2, 8, 8)?;
        out.reset_with_packed_columns(b"RESCUE DIAGNOSTICS", RESCUE_COLS);
        // ALLOW_REASON: bare-metal 8-column rescue row helper avoids duplicating row writer inline.
        #[allow(clippy::too_many_arguments)]
        #[cfg_attr(target_os = "none", inline(never))]
        fn push_diag(
            out: &mut IdlResultTable,
            seq: u64,
            lay: &str,
            cls: &str,
            pid: u64,
            err: u64,
            stg: u64,
            det: u64,
            hint: &str,
        ) {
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
        }
        let mut pushed = 0usize;
        let diag_n = usize::from(self.state.rescue_diag_count).min(self.state.rescue_diags.len());
        for rec in &self.state.rescue_diags[..diag_n] {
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
                out,
                u64::from(rec.seq),
                nth_pipe_key("R0|R1|R2|DR|BOOT", layer as usize).unwrap_or("R0"),
                nth_pipe_key(
                    "none|cpu_fault|cap_denied|dma_fault|watchdog|storage_io|driver_crash|protocol|quota|boot_check",
                    RescueDiagClass::from_u8(rec.diag_class) as usize,
                )
                .unwrap_or("none"),
                u64::from(rec.pid),
                u64::from(rec.err_code),
                u64::from(rec.stage_id),
                u64::from(rec.detail_code),
                nth_pipe_key(
                    "inspect_health|check_cap_rights|inspect_fault_addr|restart_driver|check_mount|verify_auth|raise_quota|switch_slot",
                    RescueHintCode::from_u16(rec.hint_code) as usize,
                )
                .unwrap_or("inspect_health"),
            );
            pushed += 1;
        }
        if pushed == 0 {
            push_diag(out, 0, "R0", "healthy", 0, 0, 0, 0, "no_faults");
        }
        Ok(true)
    }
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

    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out: &mut IdlResultTable,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        if ctx.operation_id != OP_COMPOSITOR_FOCUS_SWITCH {
            return Ok(None);
        }
        let raw_slot = read_arg_u64_or(ctx.wire_args, 1, u64::MAX)?;
        if raw_slot != u64::MAX && !matches!(raw_slot, 1..=7) {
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
            *self.focus_gen = self.focus_gen.wrapping_add(1).max(1);
            let new_gen = *self.focus_gen;
            let _ = os_user_rt::sys_input_focus_switch(new_gen, raw_slot);
            w.s(" gen=").u(new_gen);
        }
        Ok(Some(w.outcome(false)))
    }
}
