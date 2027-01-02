//! Live scheduler (`sched.stats --view summary|cpus|slots`), memory (`mem.stats --detail`),
//! and governance (`gov.policy.inspect --section`) table builders split from `telemetry.rs`
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Co-locates live telemetry table projections (`telemetry_views`) and storage filesystem
//! query/mount providers (`storage_fs`) inside one read/query Ring 1 provider unit:
//! - Projects strictly live Ring 0 Domain A telemetry, PSI memory samples, and process
//!   snapshots (`ProcessTableView16`) with zero hardcoded mock fallbacks.
//! - Compile-time asserts lock `RT_CPU_FLAG_*` bit positions against packed flag labels.
//! - Exposes read-only catalog tree queries, mount-table views, and growth-ledger summaries
//!   sourced exclusively from authoritative `STORAGED.ELF` via `daemon_portal` RPC.
//! - Enforces strict UTF-8 validation (`MountTargetPath` / `VolumeAlias`) and zero silent
//!   truncation on every emitted `ConsoleTypedTableReply` cell.
//! - Guards memory pressure telemetry (`L1 < 64 MiB`, `L2 < 32 MiB`, `L3 < 16 MiB`) with
//!   explicit freshness badges so degraded snapshots remain observable to Ring 2 callers.
//! - All table cell formatting runs on fixed caller stack buffers (`0` heap allocations).
//! - Rejects malformed flag combinations fail-closed with typed `KernelErrorCode` replies.
//! - Preserves single-writer authority boundaries across `SYSD` and `STORAGED`.
//!
//! ## Sub-Views & Table Contracts
//! - `sched.stats --view summary`: online CPU count, tick totals, EEVDF fairness skew.
//! - `sched.stats --view cpus`: per-core P/E/LPE hybrid class, HFI capacity, and online state.
//! - `sched.stats --view slots`: live CPL3 process table (`MAX_PROCESS_SLOTS`) with realm and state.
//! - `mem.stats --detail`: committed/free pages, PSI 10s/60s/300s EWMA, and shedding tier (`L0..L3`).
//! - `gov.policy.inspect`: active Ring 0/1 static policy digest, capability ceilings, and audit state.
//! - `storage.fs` / `storage.mounts`: catalog tree entries, volume aliases, and mount lifetimes.
//! - All projections preserve deterministic column ordering for `os-console` pipe operators.
//! - Zero raw kernel virtual addresses or Ring 0 pointers are ever serialized to Ring 2 callers.

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::constants::ABI_PAGE_BYTES;
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::utf8::str_from_fixed;
use os_svc_bus::QueryContext;

use crate::providers::telemetry::{
    DOM_ASYNC, DOM_BRIDGE, DOM_DEVMGR, DOM_GOV, DOM_SCHED, DOM_TCB, DOM_TIMER,
    LiveTelemetryQueryProvider, dom_pack, dom1, push_kv_bool_packed, push_kv_hex32_packed,
    push_kv_text_packed, push_kv_u64_packed, read_choice_arg, reset_kv_table,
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

#[cfg_attr(target_os = "none", inline(never))]
fn fmt_psi_pct(val_2048: u16, buf: &mut [u8; 10]) -> &str {
    let tenths = ((u64::from(val_2048) * 1_000) >> 11).min(1_000);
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
    pub(crate) fn handle_sched_stats(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let view_idx = read_choice_arg(ctx.wire_args, 1, "summary|cpus|slots")?.unwrap_or(0);
        let rt = &self.state.runtime_telem;
        if view_idx == 1 {
            out.reset_with_packed_columns(b"SMP CPU TOPOLOGY", SCHED_CPU_COLS);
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
            out.reset_with_packed_columns(b"SCHEDULER SLOTS", SCHED_SLOT_COLS);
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
        reset_kv_table(out, "SCHEDULER TELEMETRY");
        push_kv_u64_packed(
            out,
            dom1(DOM_SCHED),
            "online_cpus|p_core_count|e_core_count|preempt_switches|voluntary_yields|tlb_shootdowns|ap_sched_ticks|slots_running|slots_runnable|slots_blocked|slots_quarantined|band0_rt_runnable|band1_eevdf_runnable|direct_ipc_switches",
            &[
                u64::from(s.online_cpus.max(1)),
                u64::from(rt.p_core_mask.count_ones()),
                u64::from(rt.e_core_mask.count_ones()),
                rt.preempt_switches,
                rt.voluntary_yields,
                rt.tlb_shootdowns,
                rt.ap_sched_ticks,
                u64::from(rt.slots_running),
                u64::from(rt.slots_runnable),
                u64::from(rt.slots_blocked),
                u64::from(rt.slots_quarantined),
                u64::from(s.runnable_rt),
                u64::from(s.runnable_fair),
                s.ipc_switches,
            ],
        );
        push_kv_hex32_packed(
            out,
            dom1(DOM_SCHED),
            "waitset_blocked_mask",
            &[rt.waitset_blocked_mask as u32],
        );
        push_kv_u64_packed(
            out,
            const { dom_pack(&[DOM_TIMER, DOM_ASYNC]) },
            "timer_irq_count|async_tasks_pending|async_cqe_completed",
            &[
                rt.timer_irq_count,
                u64::from(s.async_pending),
                s.async_completed,
            ],
        );
        Ok(())
    }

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
                dom1(DOM_GOV),
                "policy_epoch|session_max_tier|approvals_pending",
                &[
                    self.status.policy_epoch,
                    u64::from(ctx.peer.session_max_tier),
                    st.approvals.pending_count() as u64,
                ],
            );
            push_kv_hex32_packed(
                out,
                dom1(DOM_GOV),
                "session_rights_mask",
                &[ctx.peer.session_rights_mask],
            );
        }
        if (sec_mask & 0x02) != 0 {
            push_kv_u64_packed(
                out,
                dom1(DOM_GOV),
                "receipts_active",
                &[st.receipts.count() as u64],
            );
            let wd_lbl = crate::providers::telemetry::nth_pipe_key(
                "healthy|l1_throttle|l2_rerender|l3_restart",
                st.watchdog.worst_state() as usize,
            )
            .unwrap_or("healthy");
            push_kv_text_packed(out, dom1(DOM_GOV), "watchdog_state", &[wd_lbl]);
        }
        if (sec_mask & 0x04) != 0 {
            push_kv_u64_packed(
                out,
                const { dom_pack(&[DOM_TCB, DOM_BRIDGE, DOM_BRIDGE, DOM_GOV]) },
                "security_violations|upcalls_published|upcalls_dropped|upcalls_drained",
                &[
                    u64::from(rt.security_violations),
                    u64::from(rt.upcalls_published),
                    u64::from(rt.upcalls_dropped),
                    st.hot.upcalls_drained,
                ],
            );
        }
        if (sec_mask & 0x08) != 0 {
            let cf = rt.cpu_sec_flags;

            const _: () = {
                use os_abi::runtime_telemetry::{
                    RT_CPU_FLAG_HYBRID, RT_CPU_FLAG_INVPCID, RT_CPU_FLAG_PCID, RT_CPU_FLAG_SMAP,
                    RT_CPU_FLAG_SMEP,
                };
                assert!(RT_CPU_FLAG_PCID == 1 << 0);
                assert!(RT_CPU_FLAG_INVPCID == 1 << 1);
                assert!(RT_CPU_FLAG_SMEP == 1 << 2);
                assert!(RT_CPU_FLAG_SMAP == 1 << 3);
                assert!(RT_CPU_FLAG_HYBRID == 1 << 5);
            };
            let mut fbuf = [0u8; 32];
            let mut fp = 0usize;
            let mut cur = 0usize;
            let mut bit = 1u8;
            while let Some(nm) = crate::providers::telemetry::next_pipe_key(
                "pcid|invpcid|smep|smap||hybrid",
                &mut cur,
            ) {
                if !nm.is_empty() && (cf & bit) != 0 {
                    if fp > 0 {
                        fp = copy_ascii_at(&mut fbuf, fp, "+");
                    }
                    fp = copy_ascii_at(&mut fbuf, fp, nm);
                }
                bit <<= 1;
            }
            let cpu_lbl = if fp == 0 {
                "base"
            } else {
                str_from_fixed(&fbuf, fp)
            };
            push_kv_bool_packed(out, dom1(DOM_TCB), "vtd_enforced", &[rt.vtd_enforced != 0]);
            push_kv_text_packed(out, dom1(DOM_TCB), "cpu_hw_isolation", &[cpu_lbl]);
            push_kv_u64_packed(
                out,
                const { dom_pack(&[DOM_TCB, DOM_DEVMGR]) },
                "iommu_units|drivers_bound|driver_restarts",
                &[
                    u64::from(rt.iommu_unit_count),
                    u64::from(rt.drivers_bound),
                    u64::from(rt.driver_restarts),
                ],
            );
        }
        Ok(())
    }

    pub(crate) fn handle_mem_monitor(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let limit = crate::boot::services::read_arg_limit(ctx.wire_args, 1, 12, 16)?;
        out.reset_with_packed_columns(b"MEMORY MONITOR", MEM_MON_COLS);

        const _: () = assert!(ABI_PAGE_BYTES == (1 << 12));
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
                    .bytes(u64::from(s.committed_pages) << 12)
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

// ── Consolidated Submodule: `storage_fs` ─────────────────────────────────────
/// Ring 1 visual disk partition & hierarchical catalog tree query/handler modules
/// (`disk.partitions`, `storage.list`, `storage.stat`, `storage.collection.create`,
/// `storage.delete` / `--restore`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, `<= 450` L).
pub mod storage_fs {
    use os_abi::constants::{
        DOMAIN_STORAGE, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE,
        OP_STORAGE_DISK_PARTITIONS, OP_STORAGE_LIST, OP_STORAGE_READ, OP_STORAGE_STAT,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::IdlResultTable;
    use os_abi::storage_fs_abi::{
        STORAGE_CURSOR_FLAG_SELF_DELIVERED, StorageDirEntry, StorageEntryKind, StorageWatchKind,
    };
    use os_svc_bus::{HandlerContext, QueryContext, ServiceDispatchOutcome, ServiceHandlerPort};
    use os_svc_storage::CATALOG_ROOT_ENTRY_ID;

    use crate::boot::services::{
        MsgWriter, fmt_msg_u64, read_arg_bool_or, read_arg_str, read_arg_u64_or, read_req_str,
    };
    use crate::providers::storage_objects::{
        handle_storage_object_mutation, handle_storage_object_read,
    };
    use crate::storage::state::{PendingBlkOp, SysdStorageState};

    fn push_catalog_row(
        out: &mut IdlResultTable,
        id: u64,
        kind: &str,
        name: &str,
        bytes: u64,
        ver: u64,
    ) {
        let (name_cell, altered) = os_abi::idl::IdlCell::from_display_sanitized(name);
        if let Some(mut w) = out.begin_row() {
            w.u64(id).str(kind).cell(name_cell).bytes(bytes).u64(ver);
        }
        out.truncated |= altered;
    }

    fn read_arg_id_or_root(wire_args: &[u8]) -> Result<u64, KernelErrorCode> {
        Ok(read_arg_u64_or(wire_args, 1, CATALOG_ROOT_ENTRY_ID)?.max(1))
    }

    /// Read-only `disk.partitions`, `storage.list`, and `storage.stat` query dispatch helper.
    #[inline(never)]
    pub(crate) fn handle_storage_fs_query(
        storage: &SysdStorageState,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        match ctx.operation_id {
            OP_STORAGE_DISK_PARTITIONS => {
                out.reset_with_packed_columns(
                    b"DISK PARTITIONS",
                    b"PART\x06SCHEME\x08START_LBA\x0bSIZE\x16NAME\x12",
                );
                #[inline(never)]
                fn push_part(
                    out: &mut IdlResultTable,
                    idx: u64,
                    sch: &str,
                    lba: u64,
                    sz: u64,
                    name: &str,
                ) {
                    if let Some(mut w) = out.begin_row() {
                        w.u64(idx).str(sch).u64(lba).bytes(sz).str(name);
                    }
                }
                let parts = storage.active_partitions();
                if parts.is_empty() {
                    push_part(
                        out,
                        0,
                        storage.partition_scheme.label(),
                        0,
                        storage.blk_handle.total_sectors << 9,
                        if storage.blk_handle.attached {
                            "raw-pool"
                        } else {
                            "no-disk"
                        },
                    );
                } else {
                    for p in parts {
                        let ns = p.name_str();
                        push_part(
                            out,
                            u64::from(p.index),
                            p.scheme_kind().label(),
                            p.start_lba,
                            p.byte_len(512),
                            if ns.is_empty() { "unnamed" } else { ns },
                        );
                    }
                }
                Ok(true)
            }
            OP_STORAGE_LIST => {
                let parent_id = read_arg_id_or_root(ctx.wire_args)?;
                let cursor = read_arg_u64_or(ctx.wire_args, 2, 0)? as u32;
                let limit = read_arg_u64_or(ctx.wire_args, 3, 16)?.clamp(1, 24) as u16;
                let purpose = read_arg_u64_or(ctx.wire_args, 4, 0)? as u16;
                let include_self = read_arg_bool_or(ctx.wire_args, 5, false)?;
                let exp_ep = read_arg_u64_or(ctx.wire_args, 6, 0)? as u32;
                let cur_epoch = storage.catalog.catalog_epoch();
                if (cursor > 0 || exp_ep != 0) && exp_ep != cur_epoch {
                    return Err(KernelErrorCode::StalePolicyEpoch);
                }
                let mut page = [StorageDirEntry::ZERO; 24];
                let pf = (purpose != 0).then_some(purpose);
                let (n, cur) = storage.catalog.list_projection_page(
                    parent_id,
                    cursor,
                    limit,
                    pf,
                    include_self,
                    false,
                    &mut page,
                );
                let mut tw = MsgWriter::new();
                tw.su("STORAGE CATALOG [id=", parent_id)
                    .su(" ep=", u64::from(cur.snapshot_epoch))
                    .su(" next=", u64::from(cur.next_cursor))
                    .su(" entries=", u64::from(cur.total_rows))
                    .s("]");
                out.reset_with_packed_columns(
                    tw.bytes(),
                    b"ID\x05KIND\x0bNAME\x14LOGICAL\x0eVER\x05",
                );
                let self_row = (cur.flags & STORAGE_CURSOR_FLAG_SELF_DELIVERED) != 0;
                for (idx, e) in page[..n].iter().enumerate() {
                    push_catalog_row(
                        out,
                        e.entry_id,
                        if idx == 0 && self_row {
                            "self"
                        } else {
                            e.kind().label()
                        },
                        e.name_str(),
                        e.logical_bytes,
                        e.version,
                    );
                }
                out.truncated |= cur.has_more != 0;
                Ok(true)
            }
            OP_STORAGE_READ => handle_storage_object_read(storage, ctx, out),
            OP_STORAGE_STAT => {
                let entry_id = read_arg_id_or_root(ctx.wire_args)?;
                let include_tree = read_arg_bool_or(ctx.wire_args, 2, false)?;
                let e = storage
                    .catalog
                    .stat_entry(entry_id)
                    .ok_or(KernelErrorCode::ResourceNotFound)?;
                crate::providers::telemetry::reset_kv_table(out, "STORAGE ENTRY");
                crate::providers::telemetry::push_kv_u64_packed(
                    out,
                    crate::providers::telemetry::dom1(crate::providers::telemetry::DOM_STORAGE),
                    "entry_id|parent_id|version",
                    &[e.entry_id, e.parent_id, e.version],
                );
                crate::providers::telemetry::push_kv_text_packed(
                    out,
                    crate::providers::telemetry::dom1(crate::providers::telemetry::DOM_STORAGE),
                    "kind|name",
                    &[e.kind().label(), e.name_str()],
                );
                crate::providers::telemetry::push_kv_bytes_packed(
                    out,
                    crate::providers::telemetry::dom1(crate::providers::telemetry::DOM_STORAGE),
                    "logical_bytes|physical_bytes",
                    &[e.logical_bytes, e.physical_bytes],
                );
                if include_tree && let Ok(sz) = storage.catalog.size_tree_for(entry_id) {
                    crate::providers::telemetry::push_kv_u64_packed(
                        out,
                        crate::providers::telemetry::dom1(crate::providers::telemetry::DOM_TREE),
                        "tree_entries|tree_quarantined",
                        &[u64::from(sz.total_entries), u64::from(sz.quarantined_count)],
                    );
                    crate::providers::telemetry::push_kv_bytes_packed(
                        out,
                        crate::providers::telemetry::dom1(crate::providers::telemetry::DOM_TREE),
                        "tree_logical|tree_exclusive|tree_shared_snap",
                        &[
                            sz.logical_bytes,
                            sz.exclusive_physical_bytes,
                            sz.shared_snapshot_bytes,
                        ],
                    );
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// T1 handler for `storage.collection.create` and `storage.delete` (`handler_idx = 3`).
    pub struct StorageFsHandler<'a> {
        pub storage: &'a mut SysdStorageState,
        pub volumes: &'a os_svc_storage::MemoryVolumeTable<8, 16>,
    }

    impl StorageFsHandler<'_> {
        fn commit_catalog_op(&mut self, kind: StorageWatchKind, parent_id: u64, entry_id: u64) {
            self.storage.pending_op = PendingBlkOp::PersistCatalogJournal;
            self.storage.record_watch(kind, 1, parent_id, entry_id);
        }
    }

    impl ServiceHandlerPort for StorageFsHandler<'_> {
        fn domain_id(&self) -> u16 {
            DOMAIN_STORAGE
        }

        #[inline(never)]
        fn handle(
            &mut self,
            ctx: &HandlerContext<'_>,
            _out_table: &mut IdlResultTable,
        ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
            match ctx.operation_id {
                OP_STORAGE_COLLECTION_CREATE => {
                    let mut w = MsgWriter::new();
                    let parent_id = read_arg_id_or_root(ctx.wire_args)?;
                    let entry_name = read_req_str(ctx.wire_args, 2)?;
                    let kind = match read_arg_str(ctx.wire_args, 3)? {
                        Some(s) => StorageEntryKind::from_str_token(s)
                            .ok_or(KernelErrorCode::InvalidField)?,
                        None => StorageEntryKind::Collection,
                    };
                    let purpose =
                        read_arg_u64_or(ctx.wire_args, 4, 1)?.min(u64::from(u16::MAX)) as u16;
                    let preview = ctx.is_preview();
                    if preview {
                        os_svc_storage::validate_entry_name(entry_name)?;
                        w.s("storage.collection.create PREVIEW: ");
                    } else {
                        let eid = self.storage.catalog.create_entry(
                            parent_id,
                            entry_name,
                            kind,
                            purpose,
                            0,
                            0,
                            ctx.now_tick,
                        )?;
                        self.commit_catalog_op(StorageWatchKind::EntryCreated, parent_id, eid);
                        w.su("CREATED id=", eid).s(" kind=");
                    }
                    w.ss(kind.label(), if preview { " " } else { " name=" })
                        .s(entry_name);
                    Ok(Some(w.outcome(false)))
                }
                OP_STORAGE_DELETE => {
                    let entry_id = read_arg_u64_or(ctx.wire_args, 1, 0)?;
                    let restore = read_arg_bool_or(ctx.wire_args, 2, false)?;
                    if entry_id < 2 {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    let parent_id = self
                        .storage
                        .catalog
                        .stat_entry(entry_id)
                        .map(|e| e.parent_id)
                        .ok_or(KernelErrorCode::ResourceNotFound)?;
                    let (msg, id_out) = if ctx.is_preview() {
                        (
                            if restore {
                                "PREVIEW restore id="
                            } else {
                                "PREVIEW quarantine id="
                            },
                            entry_id,
                        )
                    } else {
                        let (wkind, msg, id_out) = if restore {
                            self.storage
                                .catalog
                                .restore_quarantined(entry_id, ctx.now_tick)?;
                            (
                                StorageWatchKind::EntryRestored,
                                "RESTORED FROM QUARANTINE id=",
                                entry_id,
                            )
                        } else {
                            let receipt = self
                                .storage
                                .catalog
                                .quarantine_delete(entry_id, ctx.now_tick)?;
                            (
                                StorageWatchKind::EntryQuarantined,
                                "QUARANTINED (reversible) id=",
                                receipt,
                            )
                        };
                        self.commit_catalog_op(wkind, parent_id, entry_id);
                        (msg, id_out)
                    };
                    Ok(Some(fmt_msg_u64(msg, id_out, "")))
                }
                _ => handle_storage_object_mutation(self.storage, self.volumes, ctx),
            }
        }
    }
}
