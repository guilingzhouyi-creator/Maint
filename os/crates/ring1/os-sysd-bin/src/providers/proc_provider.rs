//! Real per-process table provider (`proc.list`) and structured rescue diagnostic provider
//! (`rescue.diag`) for Ring 1 `SYSD.ELF` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::console_shm::ConsoleLiveTelemetry;
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_PROCMGR, DOMAIN_RESCUE, IDL_MSG_FLAG_REQUEST,
    OP_COMPOSITOR_FOCUS_SWITCH, OP_PROCMGR_INSPECT, OP_RESCUE_DIAG,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{
    IdlCell, IdlColumnDesc, IdlFieldValue, IdlMessageHeader, IdlResultTable, IdlWireReader,
};
use os_abi::operation_abi::ProcessRealm;
use os_abi::proc_snapshot::{
    PROC_SNAPSHOT_MAX_ENTRIES, ProcessSnapshotEntry, ProcessSnapshotState, ProcessTableView,
};
use os_abi::rescue_diag::{RescueDiagClass, RescueDiagnosticRecord, RescueHintCode, RescueLayer};
use os_abi::utf8::str_from_fixed;
use os_svc_bus::{
    HandlerContext, QueryContext, QueryProviderPort, ServiceDispatchOutcome, ServiceHandlerPort,
};

const PROC_COLS: [IdlColumnDesc; 8] = [
    IdlColumnDesc::new("PID", 4),
    IdlColumnDesc::new("NAME", 14),
    IdlColumnDesc::new("RING", 4),
    IdlColumnDesc::new("REALM", 10),
    IdlColumnDesc::new("STATE", 9),
    IdlColumnDesc::new("MEM", 10),
    IdlColumnDesc::new("TICKS", 8),
    IdlColumnDesc::new("DOMAIN", 10),
];

const RESCUE_COLS: [IdlColumnDesc; 8] = [
    IdlColumnDesc::new("SEQ", 4),
    IdlColumnDesc::new("LAYER", 5),
    IdlColumnDesc::new("CLASS", 12),
    IdlColumnDesc::new("PID", 4),
    IdlColumnDesc::new("ERR", 6),
    IdlColumnDesc::new("STAGE", 6),
    IdlColumnDesc::new("DETAIL", 8),
    IdlColumnDesc::new("HINT", 16),
];

/// Read-only query provider projecting live Domain A process table (`proc.list`) and
/// structured rescue diagnostic ring (`rescue.diag`).
pub struct ProcAndRescueQueryProvider<'a> {
    pub telem: ConsoleLiveTelemetry,
    pub proc_view: &'a ProcessTableView,
    pub rescue_diags: &'a [RescueDiagnosticRecord],
    pub schema_fingerprint: u64,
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
        let mut ring_filter: Option<u8> = None;
        let mut state_filter: Option<ProcessSnapshotState> = None;
        if !ctx.wire_args.is_empty() {
            let hdr = request_hdr(
                DOMAIN_PROCMGR,
                OP_PROCMGR_INSPECT,
                self.schema_fingerprint,
                ctx.wire_args.len(),
            );
            let mut rdr = IdlWireReader::new(&hdr, ctx.wire_args, &[])?;
            while let Some(f) = rdr.next_field()? {
                match (f.field_id, f.value) {
                    (1, IdlFieldValue::Utf8(s)) => {
                        ring_filter = parse_ring_filter(s);
                        if ring_filter.is_none() {
                            return Err(KernelErrorCode::InvalidField);
                        }
                    }
                    (2, IdlFieldValue::Utf8(s)) => {
                        state_filter = parse_state_filter(s);
                        if state_filter.is_none() {
                            return Err(KernelErrorCode::InvalidField);
                        }
                    }
                    _ => {}
                }
            }
        }
        out.reset_with_title_bytes(b"ACTIVE KERNEL & USER PROCESSES (proc.list)");
        for col in PROC_COLS {
            let _ = out.add_column(col);
        }
        let mut fallback = [ProcessSnapshotEntry::EMPTY; PROC_SNAPSHOT_MAX_ENTRIES];
        let rows: &[ProcessSnapshotEntry] = if self.proc_view.entry_count > 0 {
            self.proc_view.active_entries()
        } else {
            let n = build_fallback_rows(&self.telem, &mut fallback);
            &fallback[..n]
        };
        for p in rows {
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
            let _ = out.push_row(&[
                IdlCell::U64(u64::from(p.pid)),
                IdlCell::text(p.name_str()),
                IdlCell::text(p.ring_label()),
                IdlCell::text(p.realm_label()),
                IdlCell::text(p.state_enum().label()),
                IdlCell::Bytes(p.committed_bytes()),
                IdlCell::U64(p.vtime_ticks),
                IdlCell::text(dom_str),
            ]);
        }
        Ok(true)
    }

    fn handle_rescue_diag(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let mut layer_filter: Option<RescueLayer> = None;
        let mut limit = 8usize;
        if !ctx.wire_args.is_empty() {
            let hdr = request_hdr(
                DOMAIN_RESCUE,
                OP_RESCUE_DIAG,
                self.schema_fingerprint,
                ctx.wire_args.len(),
            );
            let mut rdr = IdlWireReader::new(&hdr, ctx.wire_args, &[])?;
            while let Some(f) = rdr.next_field()? {
                match (f.field_id, f.value) {
                    (1, IdlFieldValue::Utf8(s)) => {
                        layer_filter = parse_layer_filter(s);
                        if layer_filter.is_none() {
                            return Err(KernelErrorCode::InvalidField);
                        }
                    }
                    (2, IdlFieldValue::U64(v)) => {
                        limit = (v.clamp(1, 8)) as usize;
                    }
                    _ => {}
                }
            }
        }
        out.reset_with_title_bytes(b"RESCUE DIAGNOSTIC RING (rescue.diag)");
        for col in RESCUE_COLS {
            let _ = out.add_column(col);
        }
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
            let _ = out.push_row(&[
                IdlCell::U64(u64::from(rec.seq)),
                IdlCell::text(layer.label()),
                IdlCell::text(RescueDiagClass::from_u8(rec.diag_class).label()),
                IdlCell::U64(u64::from(rec.pid)),
                IdlCell::U64(u64::from(rec.err_code)),
                IdlCell::U64(u64::from(rec.stage_id)),
                IdlCell::U64(u64::from(rec.detail_code)),
                IdlCell::text(RescueHintCode::from_u16(rec.hint_code).label()),
            ]);
            pushed += 1;
        }
        if pushed == 0 {
            let _ = out.push_row(&[
                IdlCell::U64(0),
                IdlCell::text("R0"),
                IdlCell::text("healthy"),
                IdlCell::U64(0),
                IdlCell::U64(0),
                IdlCell::U64(0),
                IdlCell::U64(0),
                IdlCell::text("no_faults"),
            ]);
        }
        Ok(true)
    }
}

fn request_hdr(domain_id: u16, op_id: u32, fp: u64, len: usize) -> IdlMessageHeader {
    IdlMessageHeader {
        magic: 0,
        abi_version: 0,
        flags: IDL_MSG_FLAG_REQUEST,
        domain_id,
        payload_len: len as u16,
        operation_id: op_id,
        schema_fingerprint: fp,
        handle_count: 0,
        depth: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal()
}

fn parse_ring_filter(s: &str) -> Option<u8> {
    if s.eq_ignore_ascii_case("0") || s.eq_ignore_ascii_case("r0") {
        Some(0)
    } else if s.eq_ignore_ascii_case("1") || s.eq_ignore_ascii_case("r1") {
        Some(1)
    } else if s.eq_ignore_ascii_case("2") || s.eq_ignore_ascii_case("r2") {
        Some(2)
    } else if s.eq_ignore_ascii_case("driver") || s.eq_ignore_ascii_case("dr") {
        Some(3)
    } else {
        None
    }
}

fn parse_state_filter(s: &str) -> Option<ProcessSnapshotState> {
    if s.eq_ignore_ascii_case("running") {
        Some(ProcessSnapshotState::Running)
    } else if s.eq_ignore_ascii_case("runnable") {
        Some(ProcessSnapshotState::Runnable)
    } else if s.eq_ignore_ascii_case("blocked") {
        Some(ProcessSnapshotState::Blocked)
    } else if s.eq_ignore_ascii_case("crashed") {
        Some(ProcessSnapshotState::Crashed)
    } else if s.eq_ignore_ascii_case("quarantined") {
        Some(ProcessSnapshotState::Quarantined)
    } else {
        None
    }
}

fn parse_layer_filter(s: &str) -> Option<RescueLayer> {
    if s.eq_ignore_ascii_case("r0") || s.eq_ignore_ascii_case("ring0") {
        Some(RescueLayer::Ring0)
    } else if s.eq_ignore_ascii_case("r1") || s.eq_ignore_ascii_case("ring1") {
        Some(RescueLayer::Ring1)
    } else if s.eq_ignore_ascii_case("r2") || s.eq_ignore_ascii_case("ring2") {
        Some(RescueLayer::Ring2)
    } else if s.eq_ignore_ascii_case("dr") || s.eq_ignore_ascii_case("driver") {
        Some(RescueLayer::Driver)
    } else if s.eq_ignore_ascii_case("boot") {
        Some(RescueLayer::Boot)
    } else {
        None
    }
}

fn format_domain_short(dom: u16, buf: &mut [u8; 16]) -> &str {
    use os_abi::constants::{
        DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
        DOMAIN_IDL_REGISTRY, DOMAIN_MEMORY, DOMAIN_NS, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED,
        DOMAIN_STORAGE,
    };
    match dom {
        0 => "kernel",
        DOMAIN_NS => "ns",
        DOMAIN_GOV => "gov",
        DOMAIN_STORAGE => "storage",
        DOMAIN_PROCMGR => "procmgr",
        DOMAIN_DEVMGR => "devmgr",
        DOMAIN_RESCUE => "rescue",
        DOMAIN_FIRMWARE => "firmware",
        DOMAIN_CONSOLE => "console",
        DOMAIN_IDL_REGISTRY => "idl",
        DOMAIN_COMPOSITOR => "compositor",
        DOMAIN_MEMORY => "memory",
        DOMAIN_SCHED => "sched",
        other => {
            let p = copy_ascii_at(buf, 0, "d");
            let p = write_u64_dec(buf, p, u64::from(other));
            str_from_fixed(buf, p)
        }
    }
}

fn build_fallback_rows(
    telem: &ConsoleLiveTelemetry,
    out: &mut [ProcessSnapshotEntry; PROC_SNAPSHOT_MAX_ENTRIES],
) -> usize {
    let n = usize::from(telem.active_procs).clamp(1, 4);
    let defs: [(u16, &str, u8, ProcessRealm, u16, u32); 4] = [
        (0, "kernel", 0, ProcessRealm::KernelCore, 0, 16),
        (1, "SYSD.ELF", 1, ProcessRealm::GovernanceControl, 3, 24),
        (2, "CONSOLE.ELF", 2, ProcessRealm::UserSession, 13, 12),
        (3, "BLKDRV.ELF", 3, ProcessRealm::DriverHost, 5, 8),
    ];
    for (i, &(pid, name, ring, realm, dom, pages)) in defs.iter().take(n).enumerate() {
        out[i] = ProcessSnapshotEntry {
            pid,
            asid: pid,
            domain_id: dom,
            ring,
            realm: realm as u8,
            state: if pid <= 1 {
                ProcessSnapshotState::Running as u8
            } else {
                ProcessSnapshotState::Runnable as u8
            },
            committed_pages: pages,
            vtime_ticks: telem.ticks_executed,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name(name);
    }
    n
}

/// T1 handler for `focus.switch [--slot <1..=7>]` bumping monotonic `focus_generation`
/// and notifying Ring 0 hardware focus arbitration via `InputQueueOp`.
pub struct FocusSwitchHandler<'a> {
    pub focus_gen: &'a mut u64,
    pub schema_fingerprint: u64,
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
        let mut target_slot: Option<u64> = None;
        if !ctx.wire_args.is_empty() {
            let hdr = IdlMessageHeader {
                magic: 0,
                abi_version: 0,
                flags: IDL_MSG_FLAG_REQUEST,
                domain_id: DOMAIN_COMPOSITOR,
                payload_len: ctx.wire_args.len() as u16,
                operation_id: OP_COMPOSITOR_FOCUS_SWITCH,
                schema_fingerprint: self.schema_fingerprint,
                handle_count: 0,
                depth: 1,
                reserved0: 0,
                crc32c: 0,
            }
            .seal();
            let mut rdr = IdlWireReader::new(&hdr, ctx.wire_args, &[])?;
            while let Some(f) = rdr.next_field()? {
                if f.field_id == 1
                    && let IdlFieldValue::U64(v) = f.value
                {
                    target_slot = Some(v);
                }
            }
        }
        let raw_slot = target_slot.unwrap_or(u64::MAX);
        if raw_slot != u64::MAX && !(1..=7).contains(&raw_slot) {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut buf = [0u8; 96];
        let mut p = 0usize;
        if ctx.is_preview() {
            p = copy_ascii_at(&mut buf, p, "PREVIEW focus.switch slot=");
            p = if raw_slot == u64::MAX {
                copy_ascii_at(&mut buf, p, "next")
            } else {
                write_u64_dec(&mut buf, p, raw_slot)
            };
            return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])));
        }
        *self.focus_gen = self.focus_gen.saturating_add(1).max(1);
        let new_gen = *self.focus_gen;
        let _ = os_user_rt::sys_input_focus_switch(new_gen, raw_slot);
        p = copy_ascii_at(&mut buf, p, "FOCUSED slot=");
        p = if raw_slot == u64::MAX {
            copy_ascii_at(&mut buf, p, "next")
        } else {
            write_u64_dec(&mut buf, p, raw_slot)
        };
        p = copy_ascii_at(&mut buf, p, " gen=");
        p = write_u64_dec(&mut buf, p, new_gen);
        Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])))
    }
}
