//! Ring 1 visual disk partition & hierarchical catalog tree query/handler modules
//! (`disk.partitions`, `storage.list`, `storage.stat`, `storage.collection.create`,
//! `storage.delete` / `--restore`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, `<= 450` L).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::constants::{
    DOMAIN_STORAGE, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE, OP_STORAGE_DISK_PARTITIONS,
    OP_STORAGE_LIST, OP_STORAGE_READ, OP_STORAGE_STAT,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlFieldValue, IdlResultTable};
use os_abi::storage_fs_abi::{StorageDirEntry, StorageEntryKind, StorageWatchKind};
use os_svc_bus::{HandlerContext, QueryContext, ServiceDispatchOutcome, ServiceHandlerPort};
use os_svc_storage::CATALOG_ROOT_ENTRY_ID;

use crate::boot::services::open_wire_reader;
use crate::providers::storage_objects::{
    handle_storage_object_mutation, handle_storage_object_read,
};
use crate::storage::state::{PendingBlkOp, SysdStorageState};

/// Read-only `disk.partitions`, `storage.list`, and `storage.stat` query dispatch helper.
#[inline(never)]
pub(crate) fn handle_storage_fs_query(
    storage: &SysdStorageState,
    ctx: &QueryContext<'_>,
    schema_fingerprint: u64,
    out: &mut IdlResultTable,
) -> Result<bool, KernelErrorCode> {
    match ctx.operation_id {
        OP_STORAGE_DISK_PARTITIONS => {
            out.reset_with_columns(
                b"BLOCK PARTITION TABLE (disk.partitions)",
                &[
                    IdlColumnDesc::new("PART", 6),
                    IdlColumnDesc::new("SCHEME", 8),
                    IdlColumnDesc::new("START_LBA", 11),
                    IdlColumnDesc::new("SIZE", 22),
                    IdlColumnDesc::new("NAME", 18),
                ],
            );
            let parts = storage.active_partitions();
            let scheme_lbl = storage.partition_scheme.label();
            if parts.is_empty() {
                let total_b = storage.blk_handle.total_sectors.saturating_mul(512);
                let _ = out.push_row(&[
                    IdlCell::U64(0),
                    IdlCell::from_str_trunc(scheme_lbl),
                    IdlCell::U64(0),
                    IdlCell::Bytes(total_b),
                    IdlCell::from_str_trunc(if storage.blk_handle.attached {
                        "raw-s0-pool"
                    } else {
                        "no-disk"
                    }),
                ]);
            } else {
                for p in parts {
                    let name = if p.name_str().is_empty() {
                        "unnamed"
                    } else {
                        p.name_str()
                    };
                    let _ = out.push_row(&[
                        IdlCell::U64(u64::from(p.index)),
                        IdlCell::from_str_trunc(p.scheme_kind().label()),
                        IdlCell::U64(p.start_lba),
                        IdlCell::Bytes(p.byte_len(512)),
                        IdlCell::from_str_trunc(name),
                    ]);
                }
            }
            Ok(true)
        }
        OP_STORAGE_LIST => {
            let (mut parent_id, mut cursor, mut limit, mut purpose, mut include_self) =
                (CATALOG_ROOT_ENTRY_ID, 0u32, 16u16, 0u16, false);
            if let Some(mut rdr) = open_wire_reader(
                DOMAIN_STORAGE,
                ctx.operation_id,
                schema_fingerprint,
                ctx.wire_args,
            ) {
                while let Ok(Some(f)) = rdr.next_field() {
                    match (f.field_id, f.value) {
                        (1, IdlFieldValue::U64(v)) => parent_id = v.max(1),
                        (2, IdlFieldValue::U64(v)) => cursor = v.min(u64::from(u32::MAX)) as u32,
                        (3, IdlFieldValue::U64(v)) => limit = (v.clamp(1, 20)) as u16,
                        (4, IdlFieldValue::U64(v)) => purpose = v.min(u64::from(u16::MAX)) as u16,
                        (5, IdlFieldValue::Bool(v)) => include_self = v,
                        _ => {}
                    }
                }
            }
            let mut page = [StorageDirEntry::ZERO; 20];
            let pf = if purpose == 0 { None } else { Some(purpose) };
            let (n, cur) = storage
                .catalog
                .list_children_page(parent_id, cursor, limit, pf, false, &mut page);
            let parent_entry = storage.catalog.stat_entry(parent_id);
            let mut tbuf = [0u8; 64];
            let mut tp = copy_ascii_at(&mut tbuf, 0, "STORAGE CATALOG [id=");
            tp = write_u64_dec(&mut tbuf, tp, parent_id);
            tp = copy_ascii_at(&mut tbuf, tp, " name=");
            tp = copy_ascii_at(&mut tbuf, tp, parent_entry.map_or("/", |e| e.name_str()));
            tp = copy_ascii_at(&mut tbuf, tp, " entries=");
            tp = write_u64_dec(&mut tbuf, tp, u64::from(cur.total_rows));
            tp = copy_ascii_at(&mut tbuf, tp, "]");
            out.reset_with_columns(
                &tbuf[..tp],
                &[
                    IdlColumnDesc::new("ID", 5),
                    IdlColumnDesc::new("KIND", 11),
                    IdlColumnDesc::new("NAME", 20),
                    IdlColumnDesc::new("LOGICAL", 14),
                    IdlColumnDesc::new("VER", 5),
                ],
            );
            if include_self && let Some(pe) = parent_entry {
                let sz = if pe.kind() == StorageEntryKind::Collection {
                    storage.catalog.subtree_logical_bytes(pe.entry_id)
                } else {
                    pe.logical_bytes
                };
                let _ = out.push_row(&[
                    IdlCell::U64(pe.entry_id),
                    IdlCell::from_str_trunc("self"),
                    IdlCell::from_str_trunc(pe.name_str()),
                    IdlCell::Bytes(sz),
                    IdlCell::U64(pe.version),
                ]);
            }
            for e in page.iter().take(n) {
                let _ = out.push_row(&[
                    IdlCell::U64(e.entry_id),
                    IdlCell::from_str_trunc(e.kind().label()),
                    IdlCell::from_str_trunc(e.name_str()),
                    IdlCell::Bytes(e.logical_bytes),
                    IdlCell::U64(e.version),
                ]);
            }
            if n == 0 && !include_self {
                let _ = out.push_row(&[
                    IdlCell::U64(parent_id),
                    IdlCell::from_str_trunc("empty"),
                    IdlCell::from_str_trunc("(no entries)"),
                    IdlCell::Bytes(0),
                    IdlCell::U64(u64::from(cur.total_rows)),
                ]);
            }
            Ok(true)
        }
        OP_STORAGE_READ => handle_storage_object_read(storage, ctx, schema_fingerprint, out),
        OP_STORAGE_STAT => {
            let (mut entry_id, mut include_tree) = (CATALOG_ROOT_ENTRY_ID, false);
            if let Some(mut rdr) = open_wire_reader(
                DOMAIN_STORAGE,
                ctx.operation_id,
                schema_fingerprint,
                ctx.wire_args,
            ) {
                while let Ok(Some(f)) = rdr.next_field() {
                    match (f.field_id, f.value) {
                        (1, IdlFieldValue::U64(v)) => entry_id = v.max(1),
                        (2, IdlFieldValue::Bool(v)) => include_tree = v,
                        _ => {}
                    }
                }
            }
            let e = storage
                .catalog
                .stat_entry(entry_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            out.reset_with_columns(
                b"STORAGE ENTRY METADATA (storage.stat)",
                &[
                    IdlColumnDesc::new("METRIC", 22),
                    IdlColumnDesc::new("VALUE", 26),
                    IdlColumnDesc::new("DOMAIN", 14),
                ],
            );
            let base_rows = [
                ("entry_id", IdlCell::U64(e.entry_id)),
                ("parent_id", IdlCell::U64(e.parent_id)),
                ("kind", IdlCell::from_str_trunc(e.kind().label())),
                ("name", IdlCell::from_str_trunc(e.name_str())),
                ("logical_bytes", IdlCell::Bytes(e.logical_bytes)),
                ("physical_bytes", IdlCell::Bytes(e.physical_bytes)),
                ("version", IdlCell::U64(e.version)),
            ];
            for &(k, v) in &base_rows {
                crate::providers::telemetry::push_kv_row(out, k, v, "ring1.storage");
            }
            if include_tree && let Ok(sz) = storage.catalog.size_tree_for(entry_id) {
                let tree_rows = [
                    ("tree_entries", IdlCell::U64(u64::from(sz.total_entries))),
                    ("tree_logical", IdlCell::Bytes(sz.logical_bytes)),
                    (
                        "tree_exclusive",
                        IdlCell::Bytes(sz.exclusive_physical_bytes),
                    ),
                    ("tree_shared_snap", IdlCell::Bytes(sz.shared_snapshot_bytes)),
                    (
                        "tree_quarantined",
                        IdlCell::U64(u64::from(sz.quarantined_count)),
                    ),
                ];
                for &(k, v) in &tree_rows {
                    crate::providers::telemetry::push_kv_row(out, k, v, "ring1.tree");
                }
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// T1 handler for `storage.collection.create` and `storage.delete` (`handler_idx = 3`).
pub struct StorageFsHandler<'a> {
    pub storage: &'a mut SysdStorageState,
    pub schema_fingerprint: u64,
}

impl ServiceHandlerPort for StorageFsHandler<'_> {
    fn domain_id(&self) -> u16 {
        DOMAIN_STORAGE
    }

    fn handle(
        &mut self,
        ctx: &HandlerContext<'_>,
        _out_table: &mut IdlResultTable,
    ) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
        let mut rdr = open_wire_reader(
            DOMAIN_STORAGE,
            ctx.operation_id,
            self.schema_fingerprint,
            ctx.wire_args,
        )
        .ok_or(KernelErrorCode::InvalidRequest)?;
        let mut buf = [0u8; 128];

        match ctx.operation_id {
            OP_STORAGE_COLLECTION_CREATE => {
                let (mut parent_id, mut kind, mut purpose) =
                    (CATALOG_ROOT_ENTRY_ID, StorageEntryKind::Collection, 1u16);
                let mut name: Option<&str> = None;
                while let Ok(Some(f)) = rdr.next_field() {
                    match (f.field_id, f.value) {
                        (1, IdlFieldValue::U64(v)) => parent_id = v.max(1),
                        (2, IdlFieldValue::Utf8(s)) => name = Some(s),
                        (3, IdlFieldValue::Utf8(s)) => {
                            kind = StorageEntryKind::from_str_token(s)
                                .ok_or(KernelErrorCode::InvalidField)?;
                        }
                        (4, IdlFieldValue::U64(v)) => purpose = v.min(u64::from(u16::MAX)) as u16,
                        _ => {}
                    }
                }
                let entry_name = name.ok_or(KernelErrorCode::InvalidField)?;
                os_svc_storage::validate_entry_name(entry_name)?;
                if ctx.is_preview() {
                    let mut p = copy_ascii_at(&mut buf, 0, "storage.collection.create PREVIEW: ");
                    p = copy_ascii_at(&mut buf, p, kind.label());
                    p = copy_ascii_at(&mut buf, p, " ");
                    p = copy_ascii_at(&mut buf, p, entry_name);
                    return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])));
                }
                let eid = self.storage.catalog.create_entry(
                    parent_id,
                    entry_name,
                    kind,
                    purpose,
                    0,
                    0,
                    ctx.now_tick,
                )?;
                self.storage.pending_op = PendingBlkOp::PersistCatalogJournal;
                self.storage
                    .record_watch(StorageWatchKind::EntryCreated, 1, parent_id, eid);
                let mut p = copy_ascii_at(&mut buf, 0, "CREATED id=");
                p = write_u64_dec(&mut buf, p, eid);
                p = copy_ascii_at(&mut buf, p, " kind=");
                p = copy_ascii_at(&mut buf, p, kind.label());
                p = copy_ascii_at(&mut buf, p, " name=");
                p = copy_ascii_at(&mut buf, p, entry_name);
                Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])))
            }
            OP_STORAGE_DELETE => {
                let (mut entry_id, mut restore) = (0u64, false);
                while let Ok(Some(f)) = rdr.next_field() {
                    match (f.field_id, f.value) {
                        (1, IdlFieldValue::U64(v)) => entry_id = v,
                        (2, IdlFieldValue::Bool(v)) => restore = v,
                        _ => {}
                    }
                }
                if entry_id < 2 {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                let parent_id = self
                    .storage
                    .catalog
                    .stat_entry(entry_id)
                    .map(|e| e.parent_id)
                    .ok_or(KernelErrorCode::ResourceNotFound)?;
                if ctx.is_preview() {
                    let mut p = copy_ascii_at(
                        &mut buf,
                        0,
                        if restore {
                            "storage.delete PREVIEW restore id="
                        } else {
                            "storage.delete PREVIEW quarantine id="
                        },
                    );
                    p = write_u64_dec(&mut buf, p, entry_id);
                    return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])));
                }
                if restore {
                    self.storage
                        .catalog
                        .restore_quarantined(entry_id, ctx.now_tick)?;
                    self.storage.pending_op = PendingBlkOp::PersistCatalogJournal;
                    self.storage.record_watch(
                        StorageWatchKind::EntryRestored,
                        1,
                        parent_id,
                        entry_id,
                    );
                    let mut p = copy_ascii_at(&mut buf, 0, "RESTORED FROM QUARANTINE id=");
                    p = write_u64_dec(&mut buf, p, entry_id);
                    Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])))
                } else {
                    let receipt = self
                        .storage
                        .catalog
                        .quarantine_delete(entry_id, ctx.now_tick)?;
                    self.storage.pending_op = PendingBlkOp::PersistCatalogJournal;
                    self.storage.record_watch(
                        StorageWatchKind::EntryQuarantined,
                        1,
                        parent_id,
                        entry_id,
                    );
                    let mut p = copy_ascii_at(&mut buf, 0, "QUARANTINED (reversible) id=");
                    p = write_u64_dec(&mut buf, p, receipt);
                    Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])))
                }
            }
            _ => handle_storage_object_mutation(self.storage, ctx, rdr),
        }
    }
}
