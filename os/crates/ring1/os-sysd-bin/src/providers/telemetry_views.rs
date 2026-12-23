//! Live scheduler (`sched.stats --view summary|cpus|slots`), memory (`mem.stats --detail`),
//! and governance (`gov.policy.inspect --section`) table builders split from `telemetry.rs`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::constants::{DOMAIN_GOV, DOMAIN_SCHED, OP_GOV_INSPECT, OP_PROCMGR_SCHED_STATS};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
use os_abi::runtime_telemetry::{
    RT_CPU_FLAG_HYBRID, RT_CPU_FLAG_INVPCID, RT_CPU_FLAG_PCID, RT_CPU_FLAG_SMAP, RT_CPU_FLAG_SMEP,
};
use os_abi::utf8::str_from_fixed;
use os_svc_bus::QueryContext;

use crate::boot::services::{open_wire_reader, parse_str_field};
use crate::providers::telemetry::{
    DOM_ASYNC, DOM_BRIDGE, DOM_DEVMGR, DOM_GOV, DOM_SCHED, DOM_TCB, DOM_TIMER,
    LiveTelemetryQueryProvider, match_ascii_choice, push_kv_row, push_kv_text, push_kv_u64,
    push_kv_u64_dom, reset_kv_table,
};

const SCHED_CPU_COLS: [IdlColumnDesc; 5] = [
    IdlColumnDesc::new("CPU", 4),
    IdlColumnDesc::new("APIC", 6),
    IdlColumnDesc::new("CLASS", 12),
    IdlColumnDesc::new("ROLE", 8),
    IdlColumnDesc::new("STATUS", 8),
];

const SCHED_SLOT_COLS: [IdlColumnDesc; 7] = [
    IdlColumnDesc::new("PID", 4),
    IdlColumnDesc::new("NAME", 13),
    IdlColumnDesc::new("RING", 4),
    IdlColumnDesc::new("STATE", 9),
    IdlColumnDesc::new("SLICE/Q", 8),
    IdlColumnDesc::new("VTIME", 8),
    IdlColumnDesc::new("FAULTS", 6),
];

impl LiveTelemetryQueryProvider<'_> {
    #[inline(never)]
    pub(crate) fn handle_sched_stats(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let mut view_idx = 0usize;
        if let Some(mut rdr) = open_wire_reader(
            DOMAIN_SCHED,
            OP_PROCMGR_SCHED_STATS,
            self.schema_fingerprint,
            ctx.wire_args,
        ) {
            while let Some(f) = rdr.next_field()? {
                if f.field_id == 1 {
                    let s = parse_str_field(f.value).ok_or(KernelErrorCode::InvalidField)?;
                    view_idx = match_ascii_choice(s, &["summary", "cpus", "slots"])
                        .ok_or(KernelErrorCode::InvalidField)?;
                }
            }
        }
        if view_idx == 1 {
            out.reset_with_columns(
                b"ONLINE SMP CPU TOPOLOGY (sched.stats --view cpus)",
                &SCHED_CPU_COLS,
            );
            let online = self.rt.online_cpu_mask.max(1);
            for cpu in 0..8usize {
                if ((online >> cpu) & 1) == 0 {
                    continue;
                }
                let class = match self.rt.core_type_for_cpu(cpu) {
                    1 => "performance",
                    2 => "efficiency",
                    3 => "lp_eff",
                    _ => "symmetric",
                };
                let _ = out.push_row(&[
                    IdlCell::U64(cpu as u64),
                    IdlCell::U64(u64::from(self.rt.apic_id_for_cpu(cpu))),
                    IdlCell::from_str_trunc(class),
                    IdlCell::from_str_trunc(if cpu == 0 { "bsp" } else { "ap" }),
                    IdlCell::from_str_trunc("online"),
                ]);
            }
            return Ok(());
        }
        if view_idx == 2 {
            out.reset_with_columns(
                b"RING0 SCHEDULER SLOTS (sched.stats --view slots)",
                &SCHED_SLOT_COLS,
            );
            for p in self.proc_view.active_entries() {
                let slice = p.reserved0 & 0xFF;
                let quantum = (p.reserved0 >> 8) & 0xFF;
                let mut sq = [0u8; 16];
                let mut pos = write_u64_dec(&mut sq, 0, u64::from(slice));
                pos = copy_ascii_at(&mut sq, pos, "/");
                pos = write_u64_dec(&mut sq, pos, u64::from(quantum));
                let _ = out.push_row(&[
                    IdlCell::U64(u64::from(p.pid)),
                    IdlCell::from_str_trunc(p.name_str()),
                    IdlCell::from_str_trunc(p.ring_label()),
                    IdlCell::from_str_trunc(p.state_enum().label()),
                    IdlCell::from_str_trunc(str_from_fixed(&sq, pos)),
                    IdlCell::U64(p.vtime_ticks),
                    IdlCell::U64(u64::from(p.fault_count)),
                ]);
            }
            return Ok(());
        }
        let s = self.status;
        reset_kv_table(out, "RING0 SCHEDULER & SMP TELEMETRY (sched.stats)");
        push_kv_u64_dom(
            out,
            DOM_SCHED,
            &[
                ("online_cpus", u64::from(s.online_cpus.max(1))),
                ("p_core_count", u64::from(self.rt.p_core_mask.count_ones())),
                ("e_core_count", u64::from(self.rt.e_core_mask.count_ones())),
            ],
        );
        push_kv_u64(out, "timer_irq_count", self.rt.timer_irq_count, DOM_TIMER);
        push_kv_u64_dom(
            out,
            DOM_SCHED,
            &[
                ("preempt_switches", self.rt.preempt_switches),
                ("voluntary_yields", self.rt.voluntary_yields),
                ("tlb_shootdowns", self.rt.tlb_shootdowns),
                ("ap_sched_ticks", self.rt.ap_sched_ticks),
                ("slots_running", u64::from(self.rt.slots_running)),
                ("slots_runnable", u64::from(self.rt.slots_runnable)),
                ("slots_blocked", u64::from(self.rt.slots_blocked)),
                ("slots_quarantined", u64::from(self.rt.slots_quarantined)),
            ],
        );
        push_kv_row(
            out,
            "waitset_blocked_mask",
            IdlCell::Hex32(self.rt.waitset_blocked_mask as u32),
            DOM_SCHED,
        );
        push_kv_u64_dom(
            out,
            DOM_SCHED,
            &[
                ("band0_rt_runnable", u64::from(s.runnable_rt)),
                ("band1_eevdf_runnable", u64::from(s.runnable_fair)),
                ("direct_ipc_switches", s.ipc_switches),
            ],
        );
        push_kv_u64_dom(
            out,
            DOM_ASYNC,
            &[
                ("async_tasks_pending", u64::from(s.async_pending)),
                ("async_cqe_completed", s.async_completed),
            ],
        );
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn handle_gov_inspect(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let mut sec_mask = 0x0Fu8;
        if let Some(mut rdr) = open_wire_reader(
            DOMAIN_GOV,
            OP_GOV_INSPECT,
            self.schema_fingerprint,
            ctx.wire_args,
        ) {
            while let Some(f) = rdr.next_field()? {
                if f.field_id == 1 {
                    let s = parse_str_field(f.value).ok_or(KernelErrorCode::InvalidField)?;
                    sec_mask = match match_ascii_choice(
                        s,
                        &["all", "tiers", "budget", "audit", "isolation"],
                    ) {
                        Some(0) => 0x0F,
                        Some(i) => 1u8 << (i - 1),
                        None => return Err(KernelErrorCode::InvalidField),
                    };
                }
            }
        }
        reset_kv_table(out, "GOVERNANCE & HARDWARE ISOLATION POLICY");
        if (sec_mask & 0x01) != 0 {
            push_kv_u64_dom(
                out,
                DOM_GOV,
                &[
                    ("policy_epoch", self.status.policy_epoch),
                    ("session_max_tier", u64::from(ctx.peer.session_max_tier)),
                ],
            );
            push_kv_row(
                out,
                "session_rights_mask",
                IdlCell::Hex32(ctx.peer.session_rights_mask),
                DOM_GOV,
            );
            push_kv_u64(out, "approvals_pending", self.approvals_pending, DOM_GOV);
        }
        if (sec_mask & 0x02) != 0 {
            push_kv_u64(out, "receipts_active", self.receipts_active, DOM_GOV);
            push_kv_text(out, "watchdog_state", self.watchdog_state, DOM_GOV);
        }
        if (sec_mask & 0x04) != 0 {
            push_kv_u64(
                out,
                "security_violations",
                u64::from(self.rt.security_violations),
                DOM_TCB,
            );
            push_kv_u64_dom(
                out,
                DOM_BRIDGE,
                &[
                    ("upcalls_published", u64::from(self.rt.upcalls_published)),
                    ("upcalls_dropped", u64::from(self.rt.upcalls_dropped)),
                ],
            );
            push_kv_u64(out, "upcalls_drained", self.upcalls_drained, DOM_GOV);
        }
        if (sec_mask & 0x08) != 0 {
            let cf = self.rt.cpu_sec_flags;
            let mut fbuf = [0u8; 32];
            let mut fp = 0usize;
            for (bit, name) in [
                (RT_CPU_FLAG_PCID, "pcid"),
                (RT_CPU_FLAG_INVPCID, "invpcid"),
                (RT_CPU_FLAG_SMEP, "smep"),
                (RT_CPU_FLAG_SMAP, "smap"),
                (RT_CPU_FLAG_HYBRID, "hybrid"),
            ] {
                if (cf & bit) != 0 {
                    if fp > 0 {
                        fp = copy_ascii_at(&mut fbuf, fp, "+");
                    }
                    fp = copy_ascii_at(&mut fbuf, fp, name);
                }
            }
            let cpu_lbl = if fp == 0 {
                "base"
            } else {
                str_from_fixed(&fbuf, fp)
            };
            push_kv_row(
                out,
                "vtd_enforced",
                IdlCell::Bool(self.rt.vtd_enforced != 0),
                DOM_TCB,
            );
            push_kv_u64(
                out,
                "iommu_units",
                u64::from(self.rt.iommu_unit_count),
                DOM_TCB,
            );
            push_kv_text(out, "cpu_hw_isolation", cpu_lbl, DOM_TCB);
            push_kv_u64_dom(
                out,
                DOM_DEVMGR,
                &[
                    ("drivers_bound", u64::from(self.rt.drivers_bound)),
                    ("driver_restarts", u64::from(self.rt.driver_restarts)),
                ],
            );
        }
        Ok(())
    }
}
