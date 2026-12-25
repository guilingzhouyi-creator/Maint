//! Ring 1 `storage.object.write`, `storage.object.read`, and `storage.entry.rename` handlers
//! split out of `storage_fs.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, `<= 450` L).

use os_abi::constants::{OP_STORAGE_RENAME, OP_STORAGE_WRITE_NEW_VERSION};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::storage_fs_abi::{StorageEntryKind, StorageWatchKind};
use os_svc_bus::{HandlerContext, QueryContext, ServiceDispatchOutcome};

use crate::boot::services::{MsgWriter, read_arg_str, read_arg_u64, write_hex_bytes};
use crate::providers::telemetry::{
    DOM_STORAGE, push_kv_bytes, push_kv_text_packed, push_kv_u64_packed,
};
use crate::storage::state::{PendingBlkOp, SysdStorageState};

const OBJ_READ_COLS: &[u8] = b"FIELD\x10VALUE\x20DOMAIN\x0e";

pub(crate) fn handle_storage_object_read(
    storage: &SysdStorageState,
    ctx: &QueryContext<'_>,
    out: &mut IdlResultTable,
) -> Result<bool, KernelErrorCode> {
    let entry_id = read_arg_u64(ctx.wire_args, 1)?.unwrap_or(0);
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
    out.reset_with_packed_columns(b"STORAGE OBJECT (SHA-256)", OBJ_READ_COLS);
    push_kv_u64_packed(
        out,
        DOM_STORAGE,
        "entry_id|version",
        &[e.entry_id, e.version],
        false,
    );
    push_kv_bytes(out, "bytes", bytes.len() as u64, DOM_STORAGE);
    push_kv_text_packed(
        out,
        DOM_STORAGE,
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
    ctx: &HandlerContext<'_>,
) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
    let mut w = MsgWriter::new();
    match ctx.operation_id {
        OP_STORAGE_RENAME => {
            let entry_id = read_arg_u64(ctx.wire_args, 1)?.unwrap_or(0);
            let nn = read_arg_str(ctx.wire_args, 2)?.ok_or(KernelErrorCode::InvalidField)?;
            os_svc_storage::validate_entry_name(nn)?;
            let preview = ctx.is_preview();
            if !preview {
                let parent_id = storage
                    .catalog
                    .stat_entry(entry_id)
                    .map(|e| e.parent_id)
                    .ok_or(KernelErrorCode::ResourceNotFound)?;
                storage.catalog.rename_entry(entry_id, nn, ctx.now_tick)?;
                storage.pending_op = PendingBlkOp::PersistCatalogJournal;
                storage.record_watch(StorageWatchKind::EntryRenamed, 1, parent_id, entry_id);
            }
            w.s(if preview {
                "storage.entry.rename PREVIEW id="
            } else {
                "RENAMED id="
            })
            .u(entry_id)
            .s(if preview { " -> " } else { " name=" })
            .s(nn);
            Ok(Some(w.outcome(false)))
        }
        OP_STORAGE_WRITE_NEW_VERSION => {
            let entry_id = read_arg_u64(ctx.wire_args, 1)?.unwrap_or(0);
            let payload = read_arg_str(ctx.wire_args, 2)?
                .ok_or(KernelErrorCode::InvalidField)?
                .as_bytes();
            let ent = *storage
                .catalog
                .stat_entry(entry_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            if ent.kind() != StorageEntryKind::Object {
                return Err(KernelErrorCode::InvalidRequest);
            }
            let preview = ctx.is_preview();
            w.s(if preview {
                "storage.object.write PREVIEW id="
            } else {
                "WRITTEN id="
            })
            .u(entry_id)
            .s(" bytes=")
            .u(payload.len() as u64);
            if !preview {
                let (slot, sha) = storage
                    .stage_object_payload(entry_id, payload)
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
                let phys = (payload.len() as u64).div_ceil(4096).max(1) * 4096;
                storage.catalog.update_object_size(
                    entry_id,
                    payload.len() as u64,
                    phys,
                    ent.version.saturating_add(1),
                    ctx.now_tick,
                )?;
                storage.pending_op = PendingBlkOp::PersistObject {
                    entry_id,
                    slot_idx: slot,
                };
                storage.record_watch(StorageWatchKind::EntryUpdated, 1, ent.parent_id, entry_id);
                w.s(" sha=").hex4(&sha);
            }
            Ok(Some(w.outcome(false)))
        }
        _ => Ok(None),
    }
}
