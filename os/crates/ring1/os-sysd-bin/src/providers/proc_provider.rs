//! Real per-process table provider (`proc.list`) and structured rescue diagnostic provider
//! (`rescue.diag`) for Ring 1 `SYSD.ELF` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

//! # Consolidated Ring 1 Domain Module (`proc_provider`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `storage_query`, `storage_objects`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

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

// ── Consolidated Submodule: `storage_query` ─────────────────────────────────────
/// Ring 1 live storage & namespace query providers, CoW snapshot handler, and T2 disk format
/// executor (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 B `.data`, `<= 450` lines).
pub mod storage_query {
    use os_abi::constants::{
        ABI_PAGE_BYTES, DOMAIN_STORAGE, OP_NS_STAT, OP_STORAGE_CACHE_PLAN, OP_STORAGE_DISK_FORMAT,
        OP_STORAGE_DISK_LIST, OP_STORAGE_GROWTH_QUERY, OP_STORAGE_POOL_INSPECT,
        OP_STORAGE_SNAPSHOT,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::{IdlCell, IdlResultTable};
    use os_abi::operation_abi::MountAccessMode;
    use os_abi::storage_fs_abi::StorageWatchKind;
    use os_svc_bus::{
        ApprovedActionBinding, HandlerContext, QueryContext, QueryProviderPort,
        ServiceDispatchOutcome, ServiceHandlerPort, T2ActionExecutorPort,
    };
    use os_svc_storage::{DiskStorageQueryService, MemoryVolumeTable};
    use os_user_rt::Ring1PortalView;

    use crate::SysdRuntimeState;
    use crate::boot::services::{
        MsgWriter, fmt_msg_u64, read_arg_u64, read_arg_u64_or, verify_t2_binding,
    };
    pub use crate::storage::state::{PendingBlkOp, SysdStorageState};

    const DEFAULT_GROWTH_WINDOW_SECS: u64 = 86_400;

    const DEFAULT_CACHE_TTL_SECS: u64 = 7 * 86_400;

    const DEFAULT_CACHE_BUDGET_BYTES: u64 = 64 * 1024 * 1024;

    /// Authoritative Ring 1 storage & namespace query provider (`provider_idx = 2`).
    pub struct StorageQueryProvider<'a> {
        pub state: &'a SysdRuntimeState,
    }

    impl QueryProviderPort for StorageQueryProvider<'_> {
        fn domain_id(&self) -> u16 {
            DOMAIN_STORAGE
        }

        #[cfg_attr(target_os = "none", inline(never))]
        fn query(
            &self,
            ctx: &QueryContext<'_>,
            out: &mut IdlResultTable,
        ) -> Result<bool, KernelErrorCode> {
            let storage = &self.state.storage;
            let volumes = &self.state.volumes;

            match ctx.operation_id {
                OP_STORAGE_DISK_LIST => {
                    let devs = storage.active_devices();
                    DiskStorageQueryService::query_disk_list_into(devs, out);
                    if devs.is_empty()
                        && let Some(mut w) = out.begin_row()
                    {
                        w.u64(0).str("none").bytes(0).bytes(0).u64(0).str("NO-DISK");
                    }
                    Ok(true)
                }
                OP_STORAGE_POOL_INSPECT => {
                    let cap = storage.capacity_summary();
                    DiskStorageQueryService::query_pool_inspect_into(
                        storage.blk_store.gen_epoch(),
                        storage.blk_store.record_count() as u64,
                        &cap,
                        storage.live_used_bytes(),
                        out,
                    );
                    Ok(true)
                }
                OP_STORAGE_GROWTH_QUERY => {
                    let window_secs =
                        read_arg_u64_or(ctx.wire_args, 1, DEFAULT_GROWTH_WINDOW_SECS)?;
                    storage.growth_ledger.query_into_table(
                        u32::from(DOMAIN_STORAGE),
                        storage.live_used_bytes(),
                        u64::from(storage.snapshot_count) << 12,
                        window_secs,
                        out,
                    );
                    Ok(true)
                }
                OP_STORAGE_CACHE_PLAN => {
                    let older_than = read_arg_u64_or(ctx.wire_args, 1, DEFAULT_CACHE_TTL_SECS)?;
                    let limit_bytes =
                        read_arg_u64_or(ctx.wire_args, 2, DEFAULT_CACHE_BUDGET_BYTES)?;
                    let reclaimable = storage.r1_reclaimable_bytes.min(limit_bytes);
                    out.reset_with_packed_columns(b"CACHE PLAN", b"METRIC\x16VALUE\x16POLICY\x10");
                    let r = crate::providers::telemetry::push_kv_row;
                    r(
                        out,
                        "ttl_threshold",
                        IdlCell::DurationSecs(older_than),
                        "r1-only",
                    );
                    r(
                        out,
                        "reclaim_budget",
                        IdlCell::Bytes(limit_bytes),
                        "bounded",
                    );
                    r(
                        out,
                        "reclaimable_est",
                        IdlCell::Bytes(reclaimable),
                        "preview-0w",
                    );
                    r(
                        out,
                        "protected_snapshots",
                        IdlCell::U64(u64::from(storage.snapshot_count)),
                        "retained",
                    );
                    Ok(true)
                }
                OP_NS_STAT => {
                    let filter_vol = read_arg_u64(ctx.wire_args, 1)?;
                    out.reset_with_packed_columns(
                        b"NAMESPACE MOUNTS",
                        b"MOUNT\x06VOL\x06TARGET\x14MODE\x06LIFETIME\x0aNS_VER\x07",
                    );
                    let ns_ver = u64::from(volumes.namespace_version());
                    #[cfg_attr(target_os = "none", inline(never))]
                    fn push_ns(
                        out: &mut IdlResultTable,
                        mid: u64,
                        vid: u64,
                        tgt: &str,
                        mode: &str,
                        life: &str,
                        ns_ver: u64,
                    ) {
                        if let Some(mut w) = out.begin_row() {
                            w.u64(mid).u64(vid).str(tgt).str(mode).str(life).u64(ns_ver);
                        }
                    }
                    let mut count = 0usize;
                    volumes.for_each_mount(|m| {
                        if filter_vol.is_some_and(|fv| fv != m.volume_ref.resource_id) {
                            return;
                        }
                        let mode_s = if m.mode == MountAccessMode::ReadWrite {
                            "rw"
                        } else {
                            "ro"
                        };
                        let life_s = crate::providers::telemetry::nth_pipe_key(
                            "task|session|persistent",
                            m.lifetime as usize,
                        )
                        .unwrap_or("session");
                        let target = if m.target_str().is_empty() {
                            "(hashed)"
                        } else {
                            m.target_str()
                        };
                        push_ns(
                            out,
                            m.mount_id,
                            m.volume_ref.resource_id,
                            target,
                            mode_s,
                            life_s,
                            ns_ver,
                        );
                        count += 1;
                    });
                    if count == 0 {
                        push_ns(out, 0, 0, "(no active mounts)", "-", "session", ns_ver);
                    }
                    Ok(true)
                }
                _ => crate::providers::storage_fs::handle_storage_fs_query(storage, ctx, out),
            }
        }
    }

    /// T1 CoW snapshot handler (`storage.object.snapshot`, `handler_idx = 2`).
    pub struct StorageSnapshotHandler<'a> {
        pub storage: &'a mut SysdStorageState,
    }

    impl ServiceHandlerPort for StorageSnapshotHandler<'_> {
        fn domain_id(&self) -> u16 {
            DOMAIN_STORAGE
        }

        fn handle(
            &mut self,
            ctx: &HandlerContext<'_>,
            _out_table: &mut IdlResultTable,
        ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
            if ctx.operation_id != OP_STORAGE_SNAPSHOT {
                return Ok(None);
            }
            let next_snap = self.storage.snapshot_count.wrapping_add(1);
            if ctx.is_preview() {
                let mut w = MsgWriter::new();
                w.s("storage.object.snapshot PREVIEW: next=")
                    .u(u64::from(next_snap))
                    .s(" epoch=")
                    .u(self.storage.blk_store.gen_epoch());
                return Ok(Some(w.outcome(false)));
            }
            self.storage.snapshot_count = next_snap;
            self.storage.project_snapshot_into_catalog(
                next_snap,
                ABI_PAGE_BYTES as u64,
                ctx.now_tick,
            );
            self.storage.record_watch(
                StorageWatchKind::SnapshotCreated,
                1,
                1,
                u64::from(next_snap),
            );
            let durable_blk = (self.storage.blk_handle.attached
                && self.storage.blk_store.is_formatted())
                || self.storage.blk_handle.total_sectors > 0;
            if durable_blk {
                self.storage.pending_op = PendingBlkOp::PersistSnapshot(next_snap);
            }
            Ok(Some(fmt_msg_u64(
                "storage.object.snapshot COMMITTED: id=",
                u64::from(next_snap),
                if durable_blk {
                    " durable=blk0"
                } else {
                    " durable=mem"
                },
            )))
        }
    }

    /// Post-approval T2 executor for `storage.disk.format` (`executor_idx = 1`).
    pub struct DiskFormatT2Executor<'a> {
        pub storage: &'a mut SysdStorageState,
        pub volumes: &'a mut MemoryVolumeTable<8, 16>,
        pub portal: Option<&'a mut Ring1PortalView>,
    }

    impl T2ActionExecutorPort for DiskFormatT2Executor<'_> {
        fn domain_id(&self) -> u16 {
            DOMAIN_STORAGE
        }

        fn operation_id(&self) -> u32 {
            OP_STORAGE_DISK_FORMAT
        }

        fn execute_approved(
            &mut self,
            binding: &ApprovedActionBinding<'_>,
        ) -> Result<ServiceDispatchOutcome, KernelErrorCode> {
            verify_t2_binding(binding, DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT)?;
            let Some(portal) = self.portal.as_deref_mut() else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            let fmt_res = self
                .storage
                .blk_handle
                .with_port(portal, |blk| self.storage.blk_store.format_fresh(blk))
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            fmt_res?;
            self.storage.blk_handle.media_state =
                crate::storage::blk_transport::DiskMediaState::Recovered;
            let new_gen = self.volumes.bump_volume_after_format(1).unwrap_or(2);
            let cap = self.storage.blk_handle.total_4k_blocks();
            self.storage.snapshot_count = 0;
            self.storage.sync_online_blk0(cap, 0, u64::from(new_gen));
            self.storage
                .record_watch(StorageWatchKind::PoolFormatted, 1, 1, 0);
            Ok(fmt_msg_u64(
                "RING1 T2 DISK FORMATTED: blk0 gen=",
                u64::from(new_gen),
                " S0=fresh",
            ))
        }
    }
}

// ── Consolidated Submodule: `storage_objects` ─────────────────────────────────────
/// Ring 1 `storage.object.write`, `storage.object.read`, and `storage.entry.rename` handlers
/// split out of `storage_fs.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, `<= 450` L).
pub mod storage_objects {
    use os_abi::constants::{OP_STORAGE_RENAME, OP_STORAGE_WRITE_NEW_VERSION};
    use os_abi::error::KernelErrorCode;
    use os_abi::idl::IdlResultTable;
    use os_abi::storage_fs_abi::{StorageEntryKind, StorageWatchKind};
    use os_svc_bus::{HandlerContext, QueryContext, ServiceDispatchOutcome};

    use crate::boot::services::{MsgWriter, read_arg_u64_or, read_req_str, write_hex_bytes};
    use crate::providers::telemetry::{
        DOM_STORAGE, dom1, push_kv_bytes_packed, push_kv_text_packed, push_kv_u64_packed,
        reset_kv_table,
    };
    use crate::storage::state::{PendingBlkOp, SysdStorageState};

    pub(crate) fn handle_storage_object_read(
        storage: &SysdStorageState,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        let entry_id = read_arg_u64_or(ctx.wire_args, 1, 0)?;
        let e = storage
            .catalog
            .stat_entry(entry_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if e.kind() != StorageEntryKind::Object {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let (bytes, sha) = storage
            .read_verified_object_payload(entry_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let preview_str = core::str::from_utf8(bytes).unwrap_or("(binary)");
        let mut sha_hex = [0u8; 16];
        let sp = write_hex_bytes(&mut sha_hex, 0, &sha[..8]);
        reset_kv_table(out, "STORAGE OBJECT (SHA-256)");
        push_kv_u64_packed(
            out,
            dom1(DOM_STORAGE),
            "entry_id|version",
            &[e.entry_id, e.version],
        );
        push_kv_bytes_packed(out, dom1(DOM_STORAGE), "bytes", &[bytes.len() as u64]);
        push_kv_text_packed(
            out,
            dom1(DOM_STORAGE),
            "name|sha256_prefix|data",
            &[
                e.name_str(),
                os_abi::utf8::str_from_fixed(&sha_hex, sp),
                preview_str,
            ],
        );
        Ok(true)
    }

    pub(crate) fn handle_storage_object_mutation(
        storage: &mut SysdStorageState,
        volumes: &os_svc_storage::MemoryVolumeTable<8, 16>,
        ctx: &HandlerContext<'_>,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        if !matches!(
            ctx.operation_id,
            OP_STORAGE_RENAME | OP_STORAGE_WRITE_NEW_VERSION
        ) {
            return Ok(None);
        }
        let entry_id = read_arg_u64_or(ctx.wire_args, 1, 0)?;
        let arg2 = read_req_str(ctx.wire_args, 2)?;
        let preview = ctx.is_preview();
        if !preview && !storage.catalog_state.allows_mutation() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if !preview && volumes.find_volume_by_id(1).is_some() {
            let _ = volumes.verify_rw_mount_active(1, ctx.peer.session_id)?;
        }
        let mut w = MsgWriter::new();
        if ctx.operation_id == OP_STORAGE_RENAME {
            if preview {
                os_svc_storage::validate_entry_name(arg2)?;
            } else {
                let parent_id = storage
                    .catalog
                    .stat_entry(entry_id)
                    .map(|e| e.parent_id)
                    .ok_or(KernelErrorCode::ResourceNotFound)?;
                storage.catalog.rename_entry(entry_id, arg2, ctx.now_tick)?;
                storage.pending_op = PendingBlkOp::PersistCatalogJournal;
                storage.record_watch(StorageWatchKind::EntryRenamed, 1, parent_id, entry_id);
            }
            w.su(
                if preview {
                    "storage.entry.rename PREVIEW id="
                } else {
                    "RENAMED id="
                },
                entry_id,
            )
            .ss(if preview { " -> " } else { " name=" }, arg2);
        } else {
            let payload = arg2.as_bytes();
            let ent = *storage
                .catalog
                .stat_entry(entry_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            if ent.kind() != StorageEntryKind::Object {
                return Err(KernelErrorCode::InvalidRequest);
            }
            w.su(
                if preview {
                    "storage.object.write PREVIEW id="
                } else {
                    "WRITTEN id="
                },
                entry_id,
            )
            .su(" bytes=", payload.len() as u64);
            if !preview {
                let (slot, sha) = storage
                    .stage_object_payload(entry_id, payload)
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
                let phys = (payload.len() as u64).div_ceil(4096).max(1) * 4096;
                storage.catalog.update_object_size(
                    entry_id,
                    payload.len() as u64,
                    phys,
                    ent.version.wrapping_add(1),
                    ctx.now_tick,
                )?;
                storage.pending_op = PendingBlkOp::PersistObject {
                    entry_id,
                    slot_idx: slot,
                    session_id: ctx.peer.session_id,
                };
                storage.record_watch(StorageWatchKind::EntryUpdated, 1, ent.parent_id, entry_id);
                w.s(" sha=").hex4(&sha);
            }
        }
        Ok(Some(w.outcome(false)))
    }
}
