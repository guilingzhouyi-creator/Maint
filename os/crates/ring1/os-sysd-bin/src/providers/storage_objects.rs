//! Ring 1 `storage.object.write`, `storage.object.read`, and `storage.entry.rename` handlers
//! split out of `storage_fs.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, `<= 450` L).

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
