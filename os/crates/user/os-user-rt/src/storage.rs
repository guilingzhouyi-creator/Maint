//! Zero-unsafe, zero-heap Ring 2 storage visualization client SDK (`os_user_rt::storage`).
//!
//! Enables decoupled Ring 2 visual disk/file manager applications (e.g. `StorageExplorerApp`)
//! to query GPT/MBR partitions, browse cursor-paginated collections, inspect subtree byte totals,
//! create/soft-delete/restore entries, and observe live Domain D `StorageWatchRing` events
//! without depending on Ring 1 crates or bloating `os-console-bin`.

use os_abi::console_shm::{ConsoleIpcReply, ConsoleTypedTableReply, REPLY_KIND_TYPED_TABLE};
use os_abi::constants::{
    DOMAIN_STORAGE, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE, OP_STORAGE_DISK_PARTITIONS,
    OP_STORAGE_LIST, OP_STORAGE_STAT,
};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlPrimitiveType, IdlWireWriter};
use os_abi::pipe_stage_abi::PipeStageList;
use os_abi::storage_fs_abi::{StorageEntryKind, StorageWatchEvent};

use crate::app_rt::Ring2LoopHost;
use crate::idl_client::IdlCallSpec;

/// Cursor-paginated `storage.list` request parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageListQuery {
    pub parent_id: u64,
    pub cursor: u32,
    pub limit: u16,
    pub purpose_filter: u16,
}

impl StorageListQuery {
    pub const ROOT_FIRST_PAGE: Self = Self {
        parent_id: 1,
        cursor: 0,
        limit: 16,
        purpose_filter: 0,
    };
}

/// Typed `storage.collection.create` request parameters.
#[derive(Debug, Clone, Copy)]
pub struct StorageCreateSpec<'a> {
    pub parent_id: u64,
    pub name: &'a str,
    pub kind: StorageEntryKind,
    pub purpose_id: u16,
}

fn lookup_fingerprint(host: &mut Ring2LoopHost<'_>, op_id: u32) -> Result<u64, KernelErrorCode> {
    host.portal_mut()
        .with_regions(|r| {
            r.catalog
                .lookup_by_id(DOMAIN_STORAGE, op_id)
                .map(|e| e.schema_fingerprint)
        })
        .ok_or(KernelErrorCode::ToolNotFound)
}

/// Issue a read-only `disk.partitions` query and invoke `on_table` with the zero-copy typed table.
pub fn query_partitions<R>(
    host: &mut Ring2LoopHost<'_>,
    req_seq: u32,
    device_id: Option<u16>,
    on_table: impl FnOnce(&ConsoleTypedTableReply) -> R,
) -> Result<R, KernelErrorCode> {
    let fp = lookup_fingerprint(host, OP_STORAGE_DISK_PARTITIONS)?;
    let mut wire = [0u8; 64];
    let mut w = IdlWireWriter::new(&mut wire);
    if let Some(dev) = device_id {
        w.write_scalar(1, IdlPrimitiveType::U16, u64::from(dev))?;
    }
    let len = w.bytes_written();
    let spec = IdlCallSpec {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_DISK_PARTITIONS,
        req_seq,
        request_flags: 0,
        schema_fingerprint: fp,
        pipe_stages: PipeStageList::new(),
        wire_args: &wire[..len],
    };
    host.call_ring1_idl(&spec, |rep, tt, _| {
        if rep.status != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if rep.reply_kind != REPLY_KIND_TYPED_TABLE {
            return Err(KernelErrorCode::ProtocolError);
        }
        tt.validate(req_seq)?;
        Ok(on_table(tt))
    })
}

/// Issue a cursor-paginated `storage.list` query over Domain C3/D zero-copy typed tables.
pub fn list_entries_page<R>(
    host: &mut Ring2LoopHost<'_>,
    req_seq: u32,
    q: StorageListQuery,
    on_table: impl FnOnce(&ConsoleTypedTableReply) -> R,
) -> Result<R, KernelErrorCode> {
    let fp = lookup_fingerprint(host, OP_STORAGE_LIST)?;
    let mut wire = [0u8; 64];
    let mut w = IdlWireWriter::new(&mut wire);
    w.write_scalar(1, IdlPrimitiveType::U64, q.parent_id.max(1))?;
    w.write_scalar(2, IdlPrimitiveType::U32, u64::from(q.cursor))?;
    w.write_scalar(3, IdlPrimitiveType::U16, u64::from(q.limit.clamp(1, 24)))?;
    if q.purpose_filter != 0 {
        w.write_scalar(4, IdlPrimitiveType::U16, u64::from(q.purpose_filter))?;
    }
    let len = w.bytes_written();
    let spec = IdlCallSpec {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_LIST,
        req_seq,
        request_flags: 0,
        schema_fingerprint: fp,
        pipe_stages: PipeStageList::new(),
        wire_args: &wire[..len],
    };
    host.call_ring1_idl(&spec, |rep, tt, _| {
        if rep.status != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if rep.reply_kind != REPLY_KIND_TYPED_TABLE {
            return Err(KernelErrorCode::ProtocolError);
        }
        tt.validate(req_seq)?;
        Ok(on_table(tt))
    })
}

/// Issue a read-only `storage.stat` query (optionally with `--tree true` subtree aggregation).
pub fn stat_entry<R>(
    host: &mut Ring2LoopHost<'_>,
    req_seq: u32,
    entry_id: u64,
    include_tree: bool,
    on_table: impl FnOnce(&ConsoleTypedTableReply) -> R,
) -> Result<R, KernelErrorCode> {
    let fp = lookup_fingerprint(host, OP_STORAGE_STAT)?;
    let mut wire = [0u8; 48];
    let mut w = IdlWireWriter::new(&mut wire);
    w.write_scalar(1, IdlPrimitiveType::U64, entry_id.max(1))?;
    w.write_scalar(2, IdlPrimitiveType::Bool, u64::from(include_tree))?;
    let len = w.bytes_written();
    let spec = IdlCallSpec {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_STAT,
        req_seq,
        request_flags: 0,
        schema_fingerprint: fp,
        pipe_stages: PipeStageList::new(),
        wire_args: &wire[..len],
    };
    host.call_ring1_idl(&spec, |rep, tt, _| {
        if rep.status != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if rep.reply_kind != REPLY_KIND_TYPED_TABLE {
            return Err(KernelErrorCode::ProtocolError);
        }
        tt.validate(req_seq)?;
        Ok(on_table(tt))
    })
}

/// Create a collection or object entry in Ring 1's catalog tree (`T1` reversible).
pub fn create_entry<R>(
    host: &mut Ring2LoopHost<'_>,
    req_seq: u32,
    create: &StorageCreateSpec<'_>,
    on_reply: impl FnOnce(&ConsoleIpcReply) -> R,
) -> Result<R, KernelErrorCode> {
    let fp = lookup_fingerprint(host, OP_STORAGE_COLLECTION_CREATE)?;
    let mut wire = [0u8; 128];
    let mut w = IdlWireWriter::new(&mut wire);
    w.write_scalar(1, IdlPrimitiveType::U64, create.parent_id.max(1))?;
    w.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, create.name.as_bytes())?;
    w.write_bytes_field(
        3,
        IdlPrimitiveType::BoundedUtf8,
        create.kind.label().as_bytes(),
    )?;
    if create.purpose_id != 0 {
        w.write_scalar(4, IdlPrimitiveType::U16, u64::from(create.purpose_id))?;
    }
    let len = w.bytes_written();
    let spec = IdlCallSpec {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_COLLECTION_CREATE,
        req_seq,
        request_flags: 0,
        schema_fingerprint: fp,
        pipe_stages: PipeStageList::new(),
        wire_args: &wire[..len],
    };
    Ok(host.call_ring1_idl(&spec, |rep, _, _| on_reply(rep)))
}

/// Soft-delete an entry to quarantine (`restore = false`) or restore it (`restore = true`).
pub fn delete_or_restore_entry<R>(
    host: &mut Ring2LoopHost<'_>,
    req_seq: u32,
    entry_id: u64,
    restore: bool,
    on_reply: impl FnOnce(&ConsoleIpcReply) -> R,
) -> Result<R, KernelErrorCode> {
    let fp = lookup_fingerprint(host, OP_STORAGE_DELETE)?;
    let mut wire = [0u8; 48];
    let mut w = IdlWireWriter::new(&mut wire);
    w.write_scalar(1, IdlPrimitiveType::U64, entry_id)?;
    w.write_scalar(2, IdlPrimitiveType::Bool, u64::from(restore))?;
    let len = w.bytes_written();
    let spec = IdlCallSpec {
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_DELETE,
        req_seq,
        request_flags: 0,
        schema_fingerprint: fp,
        pipe_stages: PipeStageList::new(),
        wire_args: &wire[..len],
    };
    Ok(host.call_ring1_idl(&spec, |rep, _, _| on_reply(rep)))
}

/// Zero-syscall poll of Domain D `StorageWatchRing` change notifications.
pub fn poll_watch_events(
    host: &mut Ring2LoopHost<'_>,
    last_seq: &mut u32,
    out: &mut [StorageWatchEvent],
) -> (usize, u32) {
    host.portal_mut().poll_storage_watch(last_seq, out)
}
