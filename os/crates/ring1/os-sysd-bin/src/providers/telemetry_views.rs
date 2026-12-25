//! Live scheduler (`sched.stats --view summary|cpus|slots`), memory (`mem.stats --detail`),
//! and governance (`gov.policy.inspect --section`) table builders split from `telemetry.rs`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::constants::ABI_PAGE_BYTES;
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::runtime_telemetry::{
    RT_CPU_FLAG_HYBRID, RT_CPU_FLAG_INVPCID, RT_CPU_FLAG_PCID, RT_CPU_FLAG_SMAP, RT_CPU_FLAG_SMEP,
};
use os_abi::utf8::str_from_fixed;
use os_svc_bus::QueryContext;

use crate::providers::telemetry::{
    DOM_ASYNC, DOM_BRIDGE, DOM_DEVMGR, DOM_GOV, DOM_SCHED, DOM_TCB, DOM_TIMER,
    LiveTelemetryQueryProvider, push_kv_bool, push_kv_hex32, push_kv_text, push_kv_u64,
    push_kv_u64_packed, read_choice_arg, reset_kv_table,
};

const SCHED_CPU_COLS: &[u8] = b"CPU\x04APIC\x06CLASS\x0cROLE\x08STATUS\x08";
const SCHED_SLOT_COLS: &[u8] = b"PID\x04NAME\x0dRING\x04STATE\x09SLICE/Q\x08VTIME\x08FAULTS\x06";
const MEM_MON_COLS: &[u8] =
    b"TICK\x08EVT\x06COMMIT\x0eDELTA\x08SURF_PG\x08GC_PG\x07PSI10\x07PSI60\x07";

fn fmt_signed_pages(delta: i16, buf: &mut [u8; 12]) -> &str {
    let mut p = 0usize;
    let abs = if delta < 0 {
        buf[0] = b'-';
        p = 1;
        delta.unsigned_abs()
    } else if delta > 0 {
        buf[0] = b'+';
        p = 1;
        delta as u16
    } else {
        0u16
    };
    p = write_u64_dec(buf, p, u64::from(abs));
    if p < buf.len() {
        buf[p] = b'p';
        p += 1;
    }
    str_from_fixed(buf, p)
}

fn fmt_psi_pct(val_2048: u16, buf: &mut [u8; 10]) -> &str {
    let tenths = (u64::from(val_2048).saturating_mul(1_000) / 2_048).min(1_000);
    let mut p = write_u64_dec(buf, 0, tenths / 10);
    if p + 2 < buf.len() {
        buf[p] = b'.';
        buf[p + 1] = b'0' + ((tenths % 10) as u8);
        buf[p + 2] = b'%';
        p += 3;
    }
    str_from_fixed(buf, p)
}

impl LiveTelemetryQueryProvider<'_> {
    #[inline(never)]
    pub(crate) fn handle_sched_stats(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let view_idx = read_choice_arg(ctx.wire_args, 1, "summary|cpus|slots")?.unwrap_or(0);
        let rt = &self.state.runtime_telem;
        if view_idx == 1 {
            out.reset_with_packed_columns(
                b"SMP CPU TOPOLOGY (sched.stats --view cpus)",
                SCHED_CPU_COLS,
            );
            let online = rt.online_cpu_mask.max(1);
            for cpu in 0..8usize {
                if ((online >> cpu) & 1) == 0 {
                    continue;
                }
                let class = crate::providers::telemetry::nth_pipe_key(
                    "symmetric|performance|efficiency|lp_eff",
                    usize::from(rt.core_type_for_cpu(cpu)),
                )
                .unwrap_or("symmetric");
                if let Some(mut w) = out.begin_row() {
                    w.u64(cpu as u64)
                        .u64(u64::from(rt.apic_id_for_cpu(cpu)))
                        .str(class)
                        .str(if cpu == 0 { "bsp" } else { "ap" })
                        .str("online");
                }
            }
            return Ok(());
        }
        if view_idx == 2 {
            out.reset_with_packed_columns(
                b"SCHEDULER SLOTS (sched.stats --view slots)",
                SCHED_SLOT_COLS,
            );
            for p in self.state.proc_snapshot.active_entries() {
                let slice = p.reserved0 & 0xFF;
                let quantum = (p.reserved0 >> 8) & 0xFF;
                let mut sq = [0u8; 16];
                let mut pos = write_u64_dec(&mut sq, 0, u64::from(slice));
                pos = copy_ascii_at(&mut sq, pos, "/");
                pos = write_u64_dec(&mut sq, pos, u64::from(quantum));
                if let Some(mut w) = out.begin_row() {
                    w.u64(u64::from(p.pid))
                        .str(p.name_str())
                        .str(p.ring_label())
                        .str(p.state_enum().label())
                        .str(str_from_fixed(&sq, pos))
                        .u64(p.vtime_ticks)
                        .u64(u64::from(p.fault_count));
                }
            }
            return Ok(());
        }
        let s = self.status;
        reset_kv_table(out, "SCHEDULER TELEMETRY (sched.stats)");
        push_kv_u64_packed(
            out,
            DOM_SCHED,
            "online_cpus|p_core_count|e_core_count",
            &[
                u64::from(s.online_cpus.max(1)),
                u64::from(rt.p_core_mask.count_ones()),
                u64::from(rt.e_core_mask.count_ones()),
            ],
            false,
        );
        push_kv_u64(out, "timer_irq_count", rt.timer_irq_count, DOM_TIMER);
        push_kv_u64_packed(
            out,
            DOM_SCHED,
            "preempt_switches|voluntary_yields|tlb_shootdowns|ap_sched_ticks|slots_running|slots_runnable|slots_blocked|slots_quarantined",
            &[
                rt.preempt_switches,
                rt.voluntary_yields,
                rt.tlb_shootdowns,
                rt.ap_sched_ticks,
                u64::from(rt.slots_running),
                u64::from(rt.slots_runnable),
                u64::from(rt.slots_blocked),
                u64::from(rt.slots_quarantined),
            ],
            false,
        );
        push_kv_hex32(
            out,
            "waitset_blocked_mask",
            rt.waitset_blocked_mask as u32,
            DOM_SCHED,
        );
        push_kv_u64_packed(
            out,
            DOM_SCHED,
            "band0_rt_runnable|band1_eevdf_runnable|direct_ipc_switches",
            &[
                u64::from(s.runnable_rt),
                u64::from(s.runnable_fair),
                s.ipc_switches,
            ],
            false,
        );
        push_kv_u64_packed(
            out,
            DOM_ASYNC,
            "async_tasks_pending|async_cqe_completed",
            &[u64::from(s.async_pending), s.async_completed],
            false,
        );
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn handle_gov_inspect(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let st = self.state;
        let rt = &st.runtime_telem;
        let sec_mask = match read_choice_arg(ctx.wire_args, 1, "all|tiers|budget|audit|isolation")?
        {
            None | Some(0) => 0x0Fu8,
            Some(i) => 1u8 << (i - 1),
        };
        reset_kv_table(out, "GOVERNANCE POLICY");
        if (sec_mask & 0x01) != 0 {
            push_kv_u64_packed(
                out,
                DOM_GOV,
                "policy_epoch|session_max_tier",
                &[
                    self.status.policy_epoch,
                    u64::from(ctx.peer.session_max_tier),
                ],
                false,
            );
            push_kv_hex32(
                out,
                "session_rights_mask",
                ctx.peer.session_rights_mask,
                DOM_GOV,
            );
            push_kv_u64(
                out,
                "approvals_pending",
                st.approvals.pending_count() as u64,
                DOM_GOV,
            );
        }
        if (sec_mask & 0x02) != 0 {
            push_kv_u64(out, "receipts_active", st.receipts.count() as u64, DOM_GOV);
            let wd_lbl = crate::providers::telemetry::nth_pipe_key(
                "healthy|l1_throttle|l2_rerender|l3_restart",
                st.watchdog.worst_state() as usize,
            )
            .unwrap_or("healthy");
            push_kv_text(out, "watchdog_state", wd_lbl, DOM_GOV);
        }
        if (sec_mask & 0x04) != 0 {
            push_kv_u64(
                out,
                "security_violations",
                u64::from(rt.security_violations),
                DOM_TCB,
            );
            push_kv_u64_packed(
                out,
                DOM_BRIDGE,
                "upcalls_published|upcalls_dropped",
                &[
                    u64::from(rt.upcalls_published),
                    u64::from(rt.upcalls_dropped),
                ],
                false,
            );
            push_kv_u64(out, "upcalls_drained", st.upcalls_drained, DOM_GOV);
        }
        if (sec_mask & 0x08) != 0 {
            let cf = rt.cpu_sec_flags;
            const CPU_BITS: [u8; 5] = [
                RT_CPU_FLAG_PCID,
                RT_CPU_FLAG_INVPCID,
                RT_CPU_FLAG_SMEP,
                RT_CPU_FLAG_SMAP,
                RT_CPU_FLAG_HYBRID,
            ];
            let mut fbuf = [0u8; 32];
            let mut fp = 0usize;
            let mut bi = 0usize;
            while bi < 5 {
                if (cf & CPU_BITS[bi]) != 0 {
                    if fp > 0 {
                        fp = copy_ascii_at(&mut fbuf, fp, "+");
                    }
                    let nm = crate::providers::telemetry::nth_pipe_key(
                        "pcid|invpcid|smep|smap|hybrid",
                        bi,
                    )
                    .unwrap_or("");
                    fp = copy_ascii_at(&mut fbuf, fp, nm);
                }
                bi += 1;
            }
            let cpu_lbl = if fp == 0 {
                "base"
            } else {
                str_from_fixed(&fbuf, fp)
            };
            push_kv_bool(out, "vtd_enforced", rt.vtd_enforced != 0, DOM_TCB);
            push_kv_u64(out, "iommu_units", u64::from(rt.iommu_unit_count), DOM_TCB);
            push_kv_text(out, "cpu_hw_isolation", cpu_lbl, DOM_TCB);
            push_kv_u64_packed(
                out,
                DOM_DEVMGR,
                "drivers_bound|driver_restarts",
                &[u64::from(rt.drivers_bound), u64::from(rt.driver_restarts)],
                false,
            );
        }
        Ok(())
    }

    #[inline(never)]
    pub(crate) fn handle_mem_monitor(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let limit = crate::boot::services::read_arg_u64(ctx.wire_args, 1)?
            .unwrap_or(12)
            .clamp(1, 16) as usize;
        out.reset_with_packed_columns(b"MEMORY MONITOR (mem.monitor)", MEM_MON_COLS);
        let pgb = ABI_PAGE_BYTES as u64;
        let ratio = ((self.status.mem_committed_pages << 11) / self.status.mem_total_pages.max(1))
            .min(2_048) as u16;
        let gc_stats = os_abi::ports::RenderBufferGcPort::gc_stats(&self.state.partitions);
        let live_fallback = [os_abi::mem_monitor::KernelMemSample {
            tick: self.status.ticks_executed,
            committed_pages: self.status.mem_committed_pages.min(u64::from(u32::MAX)) as u32,
            surface_buffer_pages: gc_stats.active_surface_pages.min(u32::from(u16::MAX)) as u16,
            scrubbed_gc_pages: gc_stats.total_pages_reclaimed().min(u32::from(u16::MAX)) as u16,
            ewma_short_2048: ratio,
            ewma_long_2048: ratio,
            ..os_abi::mem_monitor::KernelMemSample::ZERO
        }];
        let mem_n = usize::from(self.state.mem_sample_count).min(self.state.mem_samples.len());
        let mem_samples = &self.state.mem_samples[..mem_n];
        let slice = if mem_samples.is_empty() {
            &live_fallback[..]
        } else {
            let start = mem_samples.len().saturating_sub(limit);
            &mem_samples[start..]
        };
        for s in slice {
            let mut db = [0u8; 12];
            let mut p10 = [0u8; 10];
            let mut p60 = [0u8; 10];
            let gc_pg = u64::from(s.scrubbed_gc_pages);
            if let Some(mut w) = out.begin_row() {
                w.u64(s.tick)
                    .str(os_abi::mem_monitor::KernelMemEventKind::from_u8(s.event_kind).as_str())
                    .bytes(u64::from(s.committed_pages).saturating_mul(pgb))
                    .str(fmt_signed_pages(s.delta_pages_signed, &mut db))
                    .u64(u64::from(s.surface_buffer_pages))
                    .u64(gc_pg)
                    .str(fmt_psi_pct(s.ewma_short_2048, &mut p10))
                    .str(fmt_psi_pct(s.ewma_long_2048, &mut p60));
            }
        }
        Ok(())
    }
}
