//! Ring 1 live storage & namespace query providers, CoW snapshot handler, and T2 disk format
//! executor (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 B `.data`, `<= 450` lines).

use os_abi::constants::{
    ABI_PAGE_BYTES, DOMAIN_STORAGE, OP_NS_STAT, OP_STORAGE_CACHE_PLAN, OP_STORAGE_DISK_FORMAT,
    OP_STORAGE_DISK_LIST, OP_STORAGE_GROWTH_QUERY, OP_STORAGE_POOL_INSPECT, OP_STORAGE_SNAPSHOT,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlResultTable};
use os_abi::operation_abi::MountAccessMode;
use os_abi::storage_fs_abi::StorageWatchKind;
use os_svc_bus::{
    ApprovedActionBinding, HandlerContext, QueryContext, QueryProviderPort, ServiceDispatchOutcome,
    ServiceHandlerPort, T2ActionExecutorPort,
};
use os_svc_governance::{ConsumedApprovalPermit, Ring1ApprovalChannel};
use os_svc_storage::{DiskStorageQueryService, MemoryVolumeTable, StorageGrowthAttributionEntry};
use os_user_rt::Ring1PortalView;

use crate::SysdRuntimeState;
use crate::boot::services::{MsgWriter, fmt_msg_u64, read_arg_u64};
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
                    read_arg_u64(ctx.wire_args, 1)?.unwrap_or(DEFAULT_GROWTH_WINDOW_SECS);
                let snap_bytes =
                    u64::from(storage.snapshot_count).saturating_mul(ABI_PAGE_BYTES as u64);
                let entries = [
                    StorageGrowthAttributionEntry {
                        owner_domain_id: u32::from(DOMAIN_STORAGE),
                        purpose_label: "state-cow",
                        added_bytes: storage.live_used_bytes(),
                        freed_bytes: 0,
                        retained_ref_bytes: snap_bytes,
                        attributed: true,
                    },
                    StorageGrowthAttributionEntry {
                        owner_domain_id: u32::from(DOMAIN_STORAGE),
                        purpose_label: "cache-r1",
                        added_bytes: storage.r1_reclaimable_bytes,
                        freed_bytes: 0,
                        retained_ref_bytes: 0,
                        attributed: true,
                    },
                ];
                DiskStorageQueryService::query_storage_growth_into(&entries, window_secs, out);
                Ok(true)
            }
            OP_STORAGE_CACHE_PLAN => {
                let older_than = read_arg_u64(ctx.wire_args, 1)?.unwrap_or(DEFAULT_CACHE_TTL_SECS);
                let limit_bytes =
                    read_arg_u64(ctx.wire_args, 2)?.unwrap_or(DEFAULT_CACHE_BUDGET_BYTES);
                let reclaimable = storage.r1_reclaimable_bytes.min(limit_bytes);
                out.reset_with_packed_columns(
                    b"CACHE PLAN (storage.cache.plan)",
                    b"METRIC\x16VALUE\x16POLICY\x10",
                );
                crate::providers::telemetry::push_kv_row(
                    out,
                    "ttl_threshold",
                    IdlCell::DurationSecs(older_than),
                    "r1-only",
                );
                crate::providers::telemetry::push_kv_bytes(
                    out,
                    "reclaim_budget",
                    limit_bytes,
                    "bounded",
                );
                crate::providers::telemetry::push_kv_bytes(
                    out,
                    "reclaimable_est",
                    reclaimable,
                    "preview-0w",
                );
                crate::providers::telemetry::push_kv_u64(
                    out,
                    "protected_snapshots",
                    u64::from(storage.snapshot_count),
                    "retained",
                );
                Ok(true)
            }
            OP_NS_STAT => {
                let filter_vol = read_arg_u64(ctx.wire_args, 1)?;
                out.reset_with_packed_columns(
                    b"NAMESPACE MOUNTS (ns.mounts.stat)",
                    b"MOUNT\x06VOL\x06TARGET\x14MODE\x06LIFETIME\x0aNS_VER\x07",
                );
                let ns_ver = u64::from(volumes.namespace_version());
                #[inline(never)]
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

    #[inline(never)]
    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out_table: &mut IdlResultTable,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        if ctx.operation_id != OP_STORAGE_SNAPSHOT {
            return Ok(None);
        }
        let next_snap = self.storage.snapshot_count.saturating_add(1);
        if ctx.is_preview() {
            let mut w = MsgWriter::new();
            w.s("storage.object.snapshot PREVIEW: next=")
                .u(u64::from(next_snap))
                .s(" epoch=")
                .u(self.storage.blk_store.gen_epoch());
            return Ok(Some(w.outcome(false)));
        }
        self.storage.snapshot_count = next_snap;
        self.storage
            .project_snapshot_into_catalog(next_snap, ABI_PAGE_BYTES as u64, ctx.now_tick);
        self.storage.record_watch(
            StorageWatchKind::SnapshotCreated,
            1,
            1,
            u64::from(next_snap),
        );
        let durable_blk = self.storage.blk_handle.attached && self.storage.blk_store.is_formatted();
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
        let permit = ConsumedApprovalPermit {
            approval_id: binding.approval_id,
            session_id: binding.session_id,
            domain_id: binding.domain_id,
            operation_id: binding.operation_id,
            policy_epoch: binding.policy_epoch,
        };
        Ring1ApprovalChannel::<8>::verify_permit_binding(
            &permit,
            binding.caller_realm,
            DOMAIN_STORAGE,
            OP_STORAGE_DISK_FORMAT,
        )?;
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
