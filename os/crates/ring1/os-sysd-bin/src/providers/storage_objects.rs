//! Ring 1 `storage.object.write`, `storage.object.read`, and `storage.entry.rename` handlers
//! split out of `storage_fs.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, `<= 450` L).

use os_abi::ascii_fmt::{copy_ascii_at, write_hex_byte_upper, write_u64_dec};
use os_abi::constants::{DOMAIN_STORAGE, OP_STORAGE_RENAME, OP_STORAGE_WRITE_NEW_VERSION};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlFieldValue, IdlResultTable, IdlWireReader};
use os_abi::storage_fs_abi::{StorageEntryKind, StorageWatchKind};
use os_svc_bus::{HandlerContext, QueryContext, ServiceDispatchOutcome};

use crate::boot::services::open_wire_reader;
use crate::providers::telemetry::{DOM_STORAGE, push_kv_row};
use crate::storage::state::{PendingBlkOp, SysdStorageState};

const OBJ_READ_COLS: [IdlColumnDesc; 3] = [
    IdlColumnDesc::new("FIELD", 16),
    IdlColumnDesc::new("VALUE", 32),
    IdlColumnDesc::new("DOMAIN", 14),
];

pub(crate) fn handle_storage_object_read(
    storage: &SysdStorageState,
    ctx: &QueryContext<'_>,
    schema_fingerprint: u64,
    out: &mut IdlResultTable,
) -> Result<bool, KernelErrorCode> {
    let mut entry_id = 0u64;
    if let Some(mut rdr) = open_wire_reader(
        DOMAIN_STORAGE,
        ctx.operation_id,
        schema_fingerprint,
        ctx.wire_args,
    ) {
        while let Ok(Some(f)) = rdr.next_field() {
            if f.field_id == 1
                && let IdlFieldValue::U64(v) = f.value
            {
                entry_id = v;
            }
        }
    }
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
    let mut sp = 0usize;
    for &b in sha.iter().take(8) {
        sp = write_hex_byte_upper(&mut sha_hex, sp, b);
    }
    out.reset_with_columns(b"STORAGE OBJECT READ (SHA-256 VERIFIED)", &OBJ_READ_COLS);
    for &(k, v) in &[
        ("entry_id", IdlCell::U64(e.entry_id)),
        ("name", IdlCell::from_str_trunc(e.name_str())),
        ("version", IdlCell::U64(e.version)),
        ("bytes", IdlCell::Bytes(bytes.len() as u64)),
        (
            "sha256_prefix",
            IdlCell::from_str_trunc(os_abi::utf8::str_from_fixed(&sha_hex, sp)),
        ),
        ("data", IdlCell::from_str_trunc(preview_str)),
    ] {
        push_kv_row(out, k, v, DOM_STORAGE);
    }
    Ok(true)
}

pub(crate) fn handle_storage_object_mutation(
    storage: &mut SysdStorageState,
    ctx: &HandlerContext<'_>,
    mut rdr: IdlWireReader<'_>,
) -> Result<Option<ServiceDispatchOutcome>, KernelErrorCode> {
    let mut buf = [0u8; 128];
    match ctx.operation_id {
        OP_STORAGE_RENAME => {
            let (mut entry_id, mut new_name) = (0u64, None);
            while let Ok(Some(f)) = rdr.next_field() {
                match (f.field_id, f.value) {
                    (1, IdlFieldValue::U64(v)) => entry_id = v,
                    (2, IdlFieldValue::Utf8(s)) => new_name = Some(s),
                    _ => {}
                }
            }
            let nn = new_name.ok_or(KernelErrorCode::InvalidField)?;
            os_svc_storage::validate_entry_name(nn)?;
            if ctx.is_preview() {
                let mut p = copy_ascii_at(&mut buf, 0, "storage.entry.rename PREVIEW id=");
                p = write_u64_dec(&mut buf, p, entry_id);
                p = copy_ascii_at(&mut buf, p, " -> ");
                p = copy_ascii_at(&mut buf, p, nn);
                return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])));
            }
            let parent_id = storage
                .catalog
                .stat_entry(entry_id)
                .map(|e| e.parent_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            storage.catalog.rename_entry(entry_id, nn, ctx.now_tick)?;
            storage.pending_op = PendingBlkOp::PersistCatalogJournal;
            storage.record_watch(StorageWatchKind::EntryRenamed, 1, parent_id, entry_id);
            let mut p = copy_ascii_at(&mut buf, 0, "RENAMED id=");
            p = write_u64_dec(&mut buf, p, entry_id);
            p = copy_ascii_at(&mut buf, p, " name=");
            p = copy_ascii_at(&mut buf, p, nn);
            Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])))
        }
        OP_STORAGE_WRITE_NEW_VERSION => {
            let (mut entry_id, mut data_str) = (0u64, None);
            while let Ok(Some(f)) = rdr.next_field() {
                match (f.field_id, f.value) {
                    (1, IdlFieldValue::U64(v)) => entry_id = v,
                    (2, IdlFieldValue::Utf8(s)) => data_str = Some(s),
                    _ => {}
                }
            }
            let payload = data_str.ok_or(KernelErrorCode::InvalidField)?.as_bytes();
            let ent = *storage
                .catalog
                .stat_entry(entry_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            if ent.kind() != StorageEntryKind::Object {
                return Err(KernelErrorCode::InvalidRequest);
            }
            if ctx.is_preview() {
                let mut p = copy_ascii_at(&mut buf, 0, "storage.object.write PREVIEW id=");
                p = write_u64_dec(&mut buf, p, entry_id);
                p = copy_ascii_at(&mut buf, p, " bytes=");
                p = write_u64_dec(&mut buf, p, payload.len() as u64);
                return Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])));
            }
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
            let mut p = copy_ascii_at(&mut buf, 0, "WRITTEN id=");
            p = write_u64_dec(&mut buf, p, entry_id);
            p = copy_ascii_at(&mut buf, p, " bytes=");
            p = write_u64_dec(&mut buf, p, payload.len() as u64);
            p = copy_ascii_at(&mut buf, p, " sha=");
            for &b in sha.iter().take(4) {
                p = write_hex_byte_upper(&mut buf, p, b);
            }
            Ok(Some(ServiceDispatchOutcome::message_bytes(&buf[..p])))
        }
        _ => Ok(None),
    }
}
