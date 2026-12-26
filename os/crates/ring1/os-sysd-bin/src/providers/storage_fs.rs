//! Ring 1 visual disk partition & hierarchical catalog tree query/handler modules
//! (`disk.partitions`, `storage.list`, `storage.stat`, `storage.collection.create`,
//! `storage.delete` / `--restore`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, `<= 450` L).

use os_abi::constants::{
    DOMAIN_STORAGE, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE, OP_STORAGE_DISK_PARTITIONS,
    OP_STORAGE_LIST, OP_STORAGE_READ, OP_STORAGE_STAT,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::storage_fs_abi::{StorageDirEntry, StorageEntryKind, StorageWatchKind};
use os_svc_bus::{HandlerContext, QueryContext, ServiceDispatchOutcome, ServiceHandlerPort};
use os_svc_storage::CATALOG_ROOT_ENTRY_ID;

use crate::boot::services::{
    MsgWriter, fmt_msg_u64, read_arg_bool_or, read_arg_limit, read_arg_str, read_arg_u64_or,
    read_req_str,
};
use crate::providers::storage_objects::{
    handle_storage_object_mutation, handle_storage_object_read,
};
use crate::storage::state::{PendingBlkOp, SysdStorageState};

#[inline(never)]
fn push_catalog_row(
    out: &mut IdlResultTable,
    id: u64,
    kind: &str,
    name: &str,
    bytes: u64,
    ver: u64,
) {
    if let Some(mut w) = out.begin_row() {
        w.u64(id).str(kind).str(name).bytes(bytes).u64(ver);
    }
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
            #[cfg_attr(target_os = "none", inline(never))]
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
            let scheme_lbl = storage.partition_scheme.label();
            if parts.is_empty() {
                let total_b = storage.blk_handle.total_sectors.saturating_mul(512);
                push_part(
                    out,
                    0,
                    scheme_lbl,
                    0,
                    total_b,
                    if storage.blk_handle.attached {
                        "raw-pool"
                    } else {
                        "no-disk"
                    },
                );
            } else {
                for p in parts {
                    let name = if p.name_str().is_empty() {
                        "unnamed"
                    } else {
                        p.name_str()
                    };
                    push_part(
                        out,
                        u64::from(p.index),
                        p.scheme_kind().label(),
                        p.start_lba,
                        p.byte_len(512),
                        name,
                    );
                }
            }
            Ok(true)
        }
        OP_STORAGE_LIST => {
            let parent_id = read_arg_id_or_root(ctx.wire_args)?;
            let cursor = read_arg_u64_or(ctx.wire_args, 2, 0)?.min(u64::from(u32::MAX)) as u32;
            let limit = read_arg_limit(ctx.wire_args, 3, 16, 24)? as u16;
            let purpose = read_arg_u64_or(ctx.wire_args, 4, 0)?.min(u64::from(u16::MAX)) as u16;
            let include_self = read_arg_bool_or(ctx.wire_args, 5, false)?;
            let emit_self = include_self && cursor == 0 && limit > 0;
            let mut page = [StorageDirEntry::ZERO; 24];
            let child_limit = if emit_self {
                limit.saturating_sub(1)
            } else {
                limit
            };
            let pf = if purpose == 0 { None } else { Some(purpose) };
            let (n, cur) = storage.catalog.list_children_page(
                parent_id,
                cursor,
                child_limit,
                pf,
                false,
                &mut page,
            );
            let parent_entry = storage.catalog.stat_entry(parent_id);
            let mut tw = MsgWriter::new();
            tw.su("STORAGE CATALOG [id=", parent_id)
                .ss(" name=", parent_entry.map_or("/", |e| e.name_str()))
                .su(" entries=", u64::from(cur.total_rows))
                .s("]");
            out.reset_with_packed_columns(tw.bytes(), b"ID\x05KIND\x0bNAME\x14LOGICAL\x0eVER\x05");
            if emit_self && let Some(pe) = parent_entry {
                let sz = if pe.kind() == StorageEntryKind::Collection {
                    storage.catalog.subtree_logical_bytes(pe.entry_id)
                } else {
                    pe.logical_bytes
                };
                push_catalog_row(out, pe.entry_id, "self", pe.name_str(), sz, pe.version);
            }
            for e in page.iter().take(n) {
                push_catalog_row(
                    out,
                    e.entry_id,
                    e.kind().label(),
                    e.name_str(),
                    e.logical_bytes,
                    e.version,
                );
            }
            out.truncated = cur.has_more != 0;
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
                    Some(s) => {
                        StorageEntryKind::from_str_token(s).ok_or(KernelErrorCode::InvalidField)?
                    }
                    None => StorageEntryKind::Collection,
                };
                let purpose = read_arg_u64_or(ctx.wire_args, 4, 1)?.min(u64::from(u16::MAX)) as u16;
                os_svc_storage::validate_entry_name(entry_name)?;
                let preview = ctx.is_preview();
                if preview {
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
            _ => handle_storage_object_mutation(self.storage, ctx),
        }
    }
}
