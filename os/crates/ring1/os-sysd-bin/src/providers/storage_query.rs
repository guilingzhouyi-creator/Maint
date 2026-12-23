//! Ring 1 live storage & namespace query providers, CoW snapshot handler, and T2 disk format
//! executor (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 B `.data`, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::constants::{
    ABI_PAGE_BYTES, DOMAIN_NS, DOMAIN_STORAGE, OP_NS_STAT, OP_STORAGE_CACHE_PLAN,
    OP_STORAGE_DISK_FORMAT, OP_STORAGE_DISK_LIST, OP_STORAGE_GROWTH_QUERY, OP_STORAGE_POOL_INSPECT,
    OP_STORAGE_SNAPSHOT,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlFieldValue, IdlResultTable};
use os_abi::operation_abi::{MountAccessMode, MountLifetime};
use os_abi::storage_fs_abi::StorageWatchKind;
use os_svc_bus::{
    ApprovedActionBinding, HandlerContext, QueryContext, QueryProviderPort, ServiceDispatchOutcome,
    ServiceHandlerPort, T2ActionExecutorPort,
};
use os_svc_governance::{ConsumedApprovalPermit, Ring1ApprovalChannel};
use os_svc_storage::{DiskStorageQueryService, MemoryVolumeTable, StorageGrowthAttributionEntry};
use os_user_rt::Ring1PortalView;

use crate::boot::services::open_wire_reader;
pub use crate::storage::state::{PendingBlkOp, SysdStorageState};

const DEFAULT_GROWTH_WINDOW_SECS: u64 = 86_400;
const DEFAULT_CACHE_TTL_SECS: u64 = 7 * 86_400;
const DEFAULT_CACHE_BUDGET_BYTES: u64 = 64 * 1024 * 1024;

/// Authoritative Ring 1 storage & namespace query provider (`provider_idx = 2`).
pub struct StorageQueryProvider<'a> {
    pub storage: &'a SysdStorageState,
    pub volumes: &'a MemoryVolumeTable<8, 16>,
    pub schema_fingerprint: u64,
}

impl QueryProviderPort for StorageQueryProvider<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_STORAGE
    }

    fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        match ctx.operation_id {
            OP_STORAGE_DISK_LIST => {
                let devs = self.storage.active_devices();
                DiskStorageQueryService::query_disk_list_into(devs, out);
                if devs.is_empty() {
                    let _ = out.push_row(&[
                        IdlCell::U64(0),
                        IdlCell::from_str_trunc("none"),
                        IdlCell::Bytes(0),
                        IdlCell::Bytes(0),
                        IdlCell::U64(0),
                        IdlCell::from_str_trunc("NO-DISK"),
                    ]);
                }
                Ok(true)
            }
            OP_STORAGE_POOL_INSPECT => {
                let cap = self.storage.capacity_summary();
                DiskStorageQueryService::query_pool_inspect_into(
                    self.storage.blk_store.gen_epoch(),
                    self.storage.blk_store.record_count() as u64,
                    &cap,
                    self.storage.live_used_bytes(),
                    out,
                );
                Ok(true)
            }
            OP_STORAGE_GROWTH_QUERY => {
                let mut window_secs = DEFAULT_GROWTH_WINDOW_SECS;
                if let Some(mut rdr) = open_wire_reader(
                    DOMAIN_STORAGE,
                    ctx.operation_id,
                    self.schema_fingerprint,
                    ctx.wire_args,
                ) {
                    while let Ok(Some(f)) = rdr.next_field() {
                        if f.field_id == 1
                            && let IdlFieldValue::DurationSecs(v) = f.value
                        {
                            window_secs = v;
                        }
                    }
                }
                let snap_bytes =
                    u64::from(self.storage.snapshot_count).saturating_mul(ABI_PAGE_BYTES as u64);
                let entries = [
                    StorageGrowthAttributionEntry {
                        owner_domain_id: u32::from(DOMAIN_STORAGE),
                        purpose_label: "state-cow",
                        added_bytes: self.storage.live_used_bytes(),
                        freed_bytes: 0,
                        retained_ref_bytes: snap_bytes,
                        attributed: true,
                    },
                    StorageGrowthAttributionEntry {
                        owner_domain_id: u32::from(DOMAIN_STORAGE),
                        purpose_label: "cache-r1",
                        added_bytes: self.storage.r1_reclaimable_bytes,
                        freed_bytes: 0,
                        retained_ref_bytes: 0,
                        attributed: true,
                    },
                ];
                DiskStorageQueryService::query_storage_growth_into(&entries, window_secs, out);
                Ok(true)
            }
            OP_STORAGE_CACHE_PLAN => {
                let (mut older_than, mut limit_bytes) =
                    (DEFAULT_CACHE_TTL_SECS, DEFAULT_CACHE_BUDGET_BYTES);
                if let Some(mut rdr) = open_wire_reader(
                    DOMAIN_STORAGE,
                    ctx.operation_id,
                    self.schema_fingerprint,
                    ctx.wire_args,
                ) {
                    while let Ok(Some(f)) = rdr.next_field() {
                        match (f.field_id, f.value) {
                            (1, IdlFieldValue::DurationSecs(v)) => older_than = v,
                            (2, IdlFieldValue::ByteSize(v)) => limit_bytes = v,
                            _ => {}
                        }
                    }
                }
                let reclaimable = self.storage.r1_reclaimable_bytes.min(limit_bytes);
                out.reset_with_columns(
                    b"CACHE RECLAIM PREVIEW (storage.cache.plan)",
                    &[
                        IdlColumnDesc::new("METRIC", 22),
                        IdlColumnDesc::new("VALUE", 22),
                        IdlColumnDesc::new("POLICY", 16),
                    ],
                );
                let rows = [
                    (
                        "ttl_threshold",
                        IdlCell::DurationSecs(older_than),
                        "r1-only",
                    ),
                    ("reclaim_budget", IdlCell::Bytes(limit_bytes), "bounded"),
                    ("reclaimable_est", IdlCell::Bytes(reclaimable), "preview-0w"),
                    (
                        "protected_snapshots",
                        IdlCell::U64(u64::from(self.storage.snapshot_count)),
                        "retained",
                    ),
                ];
                for &(k, v, p) in &rows {
                    let _ =
                        out.push_row(&[IdlCell::from_str_trunc(k), v, IdlCell::from_str_trunc(p)]);
                }
                Ok(true)
            }
            OP_NS_STAT => {
                let mut filter_vol: Option<u64> = None;
                if let Some(mut rdr) = open_wire_reader(
                    DOMAIN_NS,
                    ctx.operation_id,
                    self.schema_fingerprint,
                    ctx.wire_args,
                ) {
                    while let Ok(Some(f)) = rdr.next_field() {
                        if f.field_id == 1
                            && let IdlFieldValue::U64(v) = f.value
                        {
                            filter_vol = Some(v);
                        }
                    }
                }
                out.reset_with_columns(
                    b"SESSION NAMESPACE MOUNTS (ns.mounts.stat)",
                    &[
                        IdlColumnDesc::new("MOUNT", 6),
                        IdlColumnDesc::new("VOL", 6),
                        IdlColumnDesc::new("TARGET", 20),
                        IdlColumnDesc::new("MODE", 6),
                        IdlColumnDesc::new("LIFETIME", 10),
                        IdlColumnDesc::new("NS_VER", 7),
                    ],
                );
                let ns_ver = u64::from(self.volumes.namespace_version());
                let mut count = 0usize;
                self.volumes.for_each_mount(|m| {
                    if filter_vol.is_some_and(|fv| fv != m.volume_ref.resource_id) {
                        return;
                    }
                    let mode_s = match m.mode {
                        MountAccessMode::ReadOnly => "ro",
                        MountAccessMode::ReadWrite => "rw",
                    };
                    let life_s = match m.lifetime {
                        MountLifetime::Task => "task",
                        MountLifetime::Session => "session",
                        MountLifetime::Persistent => "persistent",
                    };
                    let target = if m.target_str().is_empty() {
                        "(hashed)"
                    } else {
                        m.target_str()
                    };
                    let _ = out.push_row(&[
                        IdlCell::U64(m.mount_id),
                        IdlCell::U64(m.volume_ref.resource_id),
                        IdlCell::from_str_trunc(target),
                        IdlCell::from_str_trunc(mode_s),
                        IdlCell::from_str_trunc(life_s),
                        IdlCell::U64(ns_ver),
                    ]);
                    count += 1;
                });
                if count == 0 {
                    let _ = out.push_row(&[
                        IdlCell::U64(0),
                        IdlCell::U64(0),
                        IdlCell::from_str_trunc("(no active mounts)"),
                        IdlCell::from_str_trunc("-"),
                        IdlCell::from_str_trunc("session"),
                        IdlCell::U64(ns_ver),
                    ]);
                }
                Ok(true)
            }
            _ => crate::providers::storage_fs::handle_storage_fs_query(
                self.storage,
                ctx,
                self.schema_fingerprint,
                out,
            ),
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
        let mut buf = [0u8; 128];
        let next_snap = self.storage.snapshot_count.saturating_add(1);
        if ctx.is_preview() {
            let mut p = copy_ascii_at(&mut buf, 0, "storage.object.snapshot PREVIEW: next=");
            p = write_u64_dec(&mut buf, p, u64::from(next_snap));
            p = copy_ascii_at(&mut buf, p, " epoch=");
            p = write_u64_dec(&mut buf, p, self.storage.blk_store.gen_epoch());
            return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])));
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
        let mut p = copy_ascii_at(&mut buf, 0, "storage.object.snapshot COMMITTED: id=");
        p = write_u64_dec(&mut buf, p, u64::from(next_snap));
        p = copy_ascii_at(
            &mut buf,
            p,
            if durable_blk {
                " durable=blk0"
            } else {
                " durable=mem"
            },
        );
        Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])))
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
        let new_gen = self.volumes.bump_volume_after_format(1).unwrap_or(2);
        let cap = self.storage.blk_handle.total_4k_blocks();
        self.storage.snapshot_count = 0;
        self.storage.sync_online_blk0(cap, 0, u64::from(new_gen));
        self.storage
            .record_watch(StorageWatchKind::PoolFormatted, 1, 1, 0);
        let mut buf = [0u8; 128];
        let mut p = copy_ascii_at(&mut buf, 0, "RING1 T2 DISK FORMATTED: blk0 gen=");
        p = write_u64_dec(&mut buf, p, u64::from(new_gen));
        p = copy_ascii_at(&mut buf, p, " S0=fresh");
        Ok(ServiceDispatchOutcome::message_bytes(&buf[..p]))
    }
}
