//! Isolated `STORAGED.ELF` `DaemonServicePortal` (`GDM1`) RPC dispatch (`<= 280` lines,
//! `#![forbid(unsafe_code)]`, 0 heap, 0 large stack arrays).

use os_abi::block_abi::BlockTransportPort;
use os_abi::codec::write_bytes;
use os_abi::constants::{DOMAIN_STORAGE, KERN_DAEMON_PORTAL_PAYLOAD_BYTES};
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_STORAGED,
    DaemonCallFrame, DaemonReplyFrame, STORAGED_FLAG_REQUIRE_RW_MOUNT,
    STORAGED_FLAG_SYS_JOURNAL_INTERNAL, STORAGED_OP_ATTACH_RECOVER, STORAGED_OP_CREATE_ENTRY,
    STORAGED_OP_FLUSH_SYNC, STORAGED_OP_FORMAT_EXPLICIT, STORAGED_OP_MOUNT_COMMIT,
    STORAGED_OP_MOUNT_PREVIEW, STORAGED_OP_PERSIST_JOURNAL, STORAGED_OP_QUERY_DIGEST,
    STORAGED_OP_RECEIPT_QUERY, STORAGED_OP_RECEIPT_UPSERT, STORAGED_OP_SNAPSHOT_CREATE,
    STORAGED_OP_SNAPSHOT_READ, STORAGED_OP_STAT_MEDIA, STORAGED_OP_UNMOUNT,
    STORAGED_OP_UPGRADE_CTL, is_storaged_system_metadata_obj,
};
use os_abi::durable_receipt::DurableEffectReceiptLedger;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{MountAccessMode, MountLifetime};
use os_abi::path_name::MountTargetPath;
use os_abi::storage_fs_abi::StorageEntryKind;
use os_abi::upgrade_fsm::UpgradeKeyRing;
use os_abi::version_upgrade::{
    EFFECT_RECEIPT_VAULT_OBJ_ID, GATEOS_DEFAULT_TERMINAL_VERSION, GATEOS_OS_VERSION,
    UPGRADE_STATE_VAULT_OBJ_ID,
};
use os_svc_storage::CatalogRecoveryState;

use crate::{DiskMediaState, STORAGED_CATALOG_JOURNAL_OBJ_ID, StorageDaemonService};

fn flush_and_record<B: BlockTransportPort>(
    svc: &mut StorageDaemonService,
    blk: Option<&mut B>,
) -> Result<(), KernelErrorCode> {
    let Some(b) = blk else {
        svc.last_flush_err = KernelErrorCode::ResourceNotFound.as_u16();
        return Err(KernelErrorCode::ResourceNotFound);
    };
    if let Err(e) = b.flush() {
        svc.last_flush_err = e.as_u16().max(1);
        return Err(e);
    }
    svc.last_flush_err = 0;
    Ok(())
}

pub(crate) fn dispatch_portal_call<B: BlockTransportPort>(
    svc: &mut StorageDaemonService,
    call: &DaemonCallFrame,
    payload: &mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
    mut blk: Option<&mut B>,
    now_tick: u64,
) -> DaemonReplyFrame {
    svc.ensure_init();
    let mut rep = DaemonReplyFrame::empty();
    rep.service_kind = DAEMON_SERVICE_STORAGED;
    rep.resp_seq = call.req_seq;
    if let Err(err) = call.validate(DAEMON_SERVICE_STORAGED) {
        rep.status = err.as_u16();
        rep.write_gen = svc.active_write_gen;
        rep.state_flags = svc.state_flags();
        rep.digest = svc.health_digest().to_le_bytes();
        return rep.seal();
    }
    let res: Result<(), KernelErrorCode> = match call.op_code {
        DAEMON_OP_PING => {
            rep.results = [
                u64::from(svc.blk_handle.media_state as u8),
                svc.blk_store.gen_epoch(),
                u64::from(svc.catalog.catalog_epoch()),
                u64::from(svc.rejected_stale_gen),
            ];
            Ok(())
        }

        // Single-writer generation lifecycle controls (`ACTIVATE_GEN` / `FREEZE_AND_DRAIN`).
        DAEMON_OP_ACTIVATE_GEN => {
            if call.write_gen == 0 || call.write_gen < svc.active_write_gen {
                svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
                Err(KernelErrorCode::InvalidGeneration)
            } else {
                svc.active_write_gen = call.write_gen;
                svc.frozen = false;
                svc.last_req_seq = call.req_seq;
                rep.results[0] = u64::from(svc.active_write_gen);
                Ok(())
            }
        }
        // Lifecycle freeze & drain: reject subsequent mutations after flushing recovered media.
        DAEMON_OP_FREEZE_AND_DRAIN => svc.require_active_gen(call.write_gen, true).and_then(|()| {
            svc.frozen = true;
            if svc.blk_handle.media_state == DiskMediaState::Recovered && blk.is_some() {
                flush_and_record(svc, blk.as_deref_mut())?;
            }
            Ok(())
        }),
        // Media recovery, health digest, and catalog entry mutation ops.
        STORAGED_OP_ATTACH_RECOVER => {
            svc.require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    let Some(b) = blk.as_deref_mut() else {
                        return Err(KernelErrorCode::ResourceNotFound);
                    };
                    let (ms, ep, recs) =
                        svc.attach_and_recover_media(b, call.args[0], call.args[1] != 0)?;
                    rep.results = [u64::from(ms as u8), ep, recs, svc.blk_handle.total_sectors];
                    Ok(())
                })
        }
        // Health digest telemetry query (allowed while frozen if write_gen matches).
        STORAGED_OP_QUERY_DIGEST => {
            if svc.active_write_gen != 0 && call.write_gen != svc.active_write_gen {
                svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
                Err(KernelErrorCode::InvalidGeneration)
            } else {
                let d = svc.health_digest();
                rep.results = [
                    d.pool_epoch,
                    d.live_physical_bytes,
                    u64::from(d.catalog_epoch),
                    u64::from(svc.rejected_stale_gen),
                ];
                Ok(())
            }
        }
        // Catalog object / collection creation under active single-writer generation.
        STORAGED_OP_CREATE_ENTRY => svc
            .require_active_gen(call.write_gen, false)
            .and_then(|()| {
                if blk.as_ref().is_some_and(|b| b.geometry().read_only) {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                let mut name_buf = [0u8; 64];
                let n = call.copy_stable_payload(payload, &mut name_buf, call.args[3] as u32)?;
                let name = core::str::from_utf8(&name_buf[..n])
                    .map_err(|_| KernelErrorCode::InvalidField)?;
                let kind = if call.args[1] == 1 {
                    StorageEntryKind::Object
                } else {
                    StorageEntryKind::Collection
                };
                let eid =
                    svc.create_entry_tracked(call.args[0], name, kind, call.args[2], now_tick)?;
                svc.last_req_seq = call.req_seq;
                rep.results = [eid, u64::from(svc.catalog.catalog_epoch()), 0, 0];
                Ok(())
            }),

        // Volume mount preview & commit with strict 48 B path binding and RW digest verification.
        STORAGED_OP_MOUNT_PREVIEW | STORAGED_OP_MOUNT_COMMIT => svc
            .require_active_gen(call.write_gen, false)
            .and_then(|()| {
                let mut pbuf = [0u8; 48];
                let n = call.copy_stable_payload(payload, &mut pbuf, call.args[4] as u32)?;
                let target_str =
                    core::str::from_utf8(&pbuf[..n]).map_err(|_| KernelErrorCode::InvalidField)?;
                let parsed_target = MountTargetPath::parse_strict(target_str)?;
                let target_ns = if call.args[1] != 0 {
                    call.args[1]
                } else {
                    parsed_target.candidate_hash_u64()
                };
                let mode = if call.args[2] != 0 {
                    MountAccessMode::ReadWrite
                } else {
                    MountAccessMode::ReadOnly
                };
                let session_id = call.args[3] as u32;
                if session_id == 0 {
                    return Err(KernelErrorCode::InvalidField);
                }
                let rw_approved = (call.args[3] >> 32) != 0;
                let plan = svc.volumes.preview_mount_path(
                    "blk0",
                    target_ns,
                    &parsed_target,
                    mode,
                    MountLifetime::Session,
                    session_id,
                    DOMAIN_STORAGE,
                )?;
                let expected_digest = call.args[5];
                if call.op_code == STORAGED_OP_MOUNT_COMMIT {
                    if expected_digest != 0 && plan.plan_digest_u64() != expected_digest {
                        return Err(KernelErrorCode::StalePolicyEpoch);
                    }
                    let mref = svc.volumes.commit_mount(&plan, rw_approved)?;
                    rep.results = [
                        mref.resource_id,
                        u64::from(svc.volumes.active_mount_count() as u32),
                        plan.plan_digest_u64(),
                        0,
                    ];
                } else {
                    rep.results = [
                        u64::from(plan.requires_rw_approval),
                        u64::from(plan.expected_ns_version),
                        plan.plan_digest_u64(),
                        0,
                    ];
                }
                Ok(())
            }),

        // Volume unmount by exact target path: validate mount FIRST, await durable blk.flush()
        // on RW mounts BEFORE releasing the mount entry (0 media writes/flushes on RO unmount).
        STORAGED_OP_UNMOUNT => svc
            .require_active_gen(call.write_gen, false)
            .and_then(|()| {
                let mut pbuf = [0u8; 48];
                let n = call.copy_stable_payload(payload, &mut pbuf, call.args[3] as u32)?;
                let target =
                    core::str::from_utf8(&pbuf[..n]).map_err(|_| KernelErrorCode::InvalidField)?;
                let target_ns = call.args[0];
                let session_id =
                    u32::try_from(call.args[1]).map_err(|_| KernelErrorCode::InvalidField)?;
                if session_id == 0 {
                    return Err(KernelErrorCode::InvalidField);
                }
                let (_, will_flush_rw) = svc
                    .volumes
                    .peek_mount_by_target_path(target_ns, target, session_id)?;
                if will_flush_rw {
                    flush_and_record(svc, blk.as_deref_mut())?;
                }
                let (vol_id, was_rw) = svc
                    .volumes
                    .unmount_by_target_path(target_ns, target, session_id)?;
                rep.results = [
                    vol_id,
                    u64::from(was_rw),
                    u64::from(svc.volumes.active_mount_count() as u32),
                    0,
                ];
                Ok(())
            }),

        // Durable block flush synchronization.
        STORAGED_OP_FLUSH_SYNC => svc
            .require_active_gen(call.write_gen, false)
            .and_then(|()| {
                flush_and_record(svc, blk.as_deref_mut())?;
                rep.results = [svc.blk_store.gen_epoch(), 0, 0, 0];
                Ok(())
            }),

        // Durable object or catalog journal writeback:
        // - Whole-device write protection (`geometry().read_only`) fails closed for ALL writes.
        // - Non-system / user objects UNCONDITIONALLY require verified active RW mount (no flag bypass!).
        // - `STORAGED_FLAG_SYS_JOURNAL_INTERNAL` is rejected on any non-system object ID.
        STORAGED_OP_PERSIST_JOURNAL => {
            svc.require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    if svc.blk_handle.media_state != DiskMediaState::Recovered
                        || svc.blk_store.gen_epoch() == 0
                    {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    let obj_id = call.args[0];
                    if obj_id == UPGRADE_STATE_VAULT_OBJ_ID || obj_id == EFFECT_RECEIPT_VAULT_OBJ_ID
                    {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    let is_sys = is_storaged_system_metadata_obj(obj_id);
                    if !is_sys && (call.flags & STORAGED_FLAG_SYS_JOURNAL_INTERNAL) != 0 {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    let need_rw_mount = !is_sys
                        || (call.flags & STORAGED_FLAG_REQUIRE_RW_MOUNT) != 0
                        || call.args[2] != 0
                        || call.args[3] != 0;
                    if need_rw_mount {
                        let vol_id = call.args[2];
                        let session_id = u32::try_from(call.args[3])
                            .map_err(|_| KernelErrorCode::InvalidField)?;
                        if vol_id == 0 || session_id == 0 {
                            return Err(KernelErrorCode::InvalidField);
                        }
                        let _ = svc.volumes.verify_rw_mount_active(vol_id, session_id)?;
                    }
                    let Some(b) = blk.as_deref_mut() else {
                        return Err(KernelErrorCode::ResourceNotFound);
                    };
                    if b.geometry().read_only {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    if obj_id != 0 {
                        if obj_id == STORAGED_CATALOG_JOURNAL_OBJ_ID
                            && !svc.catalog_state.allows_mutation()
                        {
                            return Err(KernelErrorCode::PermissionDenied);
                        }
                        let n = call.copy_stable_payload(
                            payload,
                            &mut svc.io_scratch[..KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
                            call.args[1] as u32,
                        )?;
                        svc.blk_store
                            .put_streaming_object(b, obj_id, &svc.io_scratch[..n])?;
                        rep.results = [n as u64, svc.blk_store.gen_epoch(), 0, 0];
                    } else {
                        if !svc.catalog_state.allows_mutation() {
                            return Err(KernelErrorCode::PermissionDenied);
                        }
                        let jn = svc.catalog.serialize_journal(&mut svc.io_scratch)?;
                        svc.blk_store.put_streaming_object(
                            b,
                            STORAGED_CATALOG_JOURNAL_OBJ_ID,
                            &svc.io_scratch[..jn],
                        )?;
                        rep.results = [jn as u64, svc.blk_store.gen_epoch(), 0, 0];
                    }
                    Ok(())
                })
        }
        // Explicit T2-approved volume format (never triggered implicitly during mount/attach).
        STORAGED_OP_FORMAT_EXPLICIT => {
            svc.require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    let vol_id = call.args[0];
                    if vol_id == 0 {
                        return Err(KernelErrorCode::InvalidField);
                    }
                    let t2_approved = call.args[1] != 0;
                    if !t2_approved {
                        return Err(KernelErrorCode::ApprovalRequired);
                    }
                    let Some(b) = blk.as_deref_mut() else {
                        return Err(KernelErrorCode::ResourceNotFound);
                    };
                    if b.geometry().read_only {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    let mut conflict = false;
                    if svc.volumes.find_volume_by_id(vol_id).is_none() {
                        svc.volumes.for_each_volume(|v| {
                            if v.backing_device_id == 1 || v.alias_bytes() == b"blk0" {
                                conflict = true;
                            }
                        });
                    }
                    if conflict {
                        return Err(KernelErrorCode::ProviderConflict);
                    }
                    let uuid = if call.args[2] != 0 {
                        call.args[2]
                    } else {
                        crate::STORAGED_DEFAULT_POOL_UUID
                    };
                    svc.blk_store.init_zeroed(uuid);
                    svc.blk_store.format_fresh(b)?;
                    svc.catalog.init_zeroed();
                    svc.catalog.seed_default_hierarchy(now_tick);
                    svc.catalog_state = CatalogRecoveryState::FreshSeeded;
                    svc.receipt_ledger = DurableEffectReceiptLedger::ZERO;
                    svc.upgrade_fsm
                        .init_defaults(GATEOS_OS_VERSION, GATEOS_DEFAULT_TERMINAL_VERSION);
                    svc.upgrade_keys = UpgradeKeyRing::ZERO;
                    svc.blk_handle.media_state = DiskMediaState::Recovered;
                    svc.blk_handle.total_sectors = b.geometry().total_sectors;
                    svc.blk_handle.read_only = b.geometry().read_only;
                    let new_gen = if svc.volumes.find_volume_by_id(vol_id).is_some() {
                        svc.volumes.bump_volume_after_format(vol_id)?
                    } else {
                        let _ = svc.volumes.register_volume(vol_id, 1, "blk0", false, false);
                        let _ = svc.volumes.bind_volume_device(vol_id, 1);
                        1
                    };
                    rep.results = [
                        u64::from(new_gen),
                        svc.blk_store.gen_epoch(),
                        svc.blk_handle.total_sectors,
                        0,
                    ];
                    Ok(())
                })
        }
        // Pin an immutable read-only snapshot at current `gen_epoch`.
        STORAGED_OP_SNAPSHOT_CREATE => {
            svc.require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    if svc.blk_handle.media_state != DiskMediaState::Recovered {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    let pin = svc.blk_store.create_ro_snapshot()?;
                    rep.results = [
                        u64::from(pin.snapshot_id),
                        pin.pinned_gen_epoch,
                        svc.blk_store.active_snapshot_count() as u64,
                        0,
                    ];
                    Ok(())
                })
        }
        // Read an object strictly as it existed at a pinned RO snapshot generation.
        STORAGED_OP_SNAPSHOT_READ => {
            if svc.active_write_gen != 0 && call.write_gen != svc.active_write_gen {
                svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
                Err(KernelErrorCode::InvalidGeneration)
            } else {
                let obj_id = call.args[1];
                let pin_opt = u32::try_from(call.args[0])
                    .ok()
                    .and_then(|sid| svc.blk_store.get_ro_snapshot(sid).map(|p| (sid, p)));
                match (pin_opt, obj_id, blk) {
                    (Some((sid, pin)), oid, Some(b)) if oid != 0 => svc
                        .blk_store
                        .read_verified_at_snapshot(
                            b,
                            sid,
                            oid,
                            &mut svc.io_scratch[..KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
                        )
                        .map(|n| {
                            let _ = write_bytes(payload, 0, &svc.io_scratch[..n]);
                            rep.payload_len = n as u32;
                            rep.results = [
                                n as u64,
                                pin.pinned_gen_epoch,
                                u64::from(os_abi::codec::crc32c_abi(&svc.io_scratch[..n])),
                                0,
                            ];
                        }),
                    _ => Err(KernelErrorCode::ResourceNotFound),
                }
            }
        }
        STORAGED_OP_RECEIPT_UPSERT => {
            crate::upgrade_receipt_rpc::handle_receipt_upsert(svc, call, payload, blk, &mut rep)
        }
        STORAGED_OP_RECEIPT_QUERY => {
            crate::upgrade_receipt_rpc::handle_receipt_query(svc, call, payload, blk, &mut rep)
        }
        STORAGED_OP_UPGRADE_CTL => {
            crate::upgrade_receipt_rpc::handle_upgrade_ctl(svc, call, payload, blk, &mut rep)
        }
        // Read-only media stats or CRC32C-verified CoW object readback.
        STORAGED_OP_STAT_MEDIA => {
            if svc.active_write_gen != 0 && call.write_gen != svc.active_write_gen {
                svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
                Err(KernelErrorCode::InvalidGeneration)
            } else if call.args[0] != 0 {
                match blk {
                    None => Err(KernelErrorCode::ResourceNotFound),
                    Some(b) => svc
                        .blk_store
                        .read_verified_streaming(
                            b,
                            call.args[0],
                            &mut svc.io_scratch[..KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
                        )
                        .map(|n| {
                            let _ = write_bytes(payload, 0, &svc.io_scratch[..n]);
                            rep.payload_len = n as u32;
                            rep.results = [
                                n as u64,
                                u64::from(os_abi::codec::crc32c_abi(&svc.io_scratch[..n])),
                                svc.blk_store.gen_epoch(),
                                u64::from(svc.blk_handle.media_state as u8),
                            ];
                        }),
                }
            } else {
                rep.results = [
                    u64::from(svc.blk_handle.media_state as u8),
                    svc.blk_handle.total_sectors,
                    u64::from(svc.last_flush_err),
                    u64::from(svc.volumes.active_mount_count() as u32)
                        | (u64::from(svc.catalog_state as u8) << 32)
                        | (u64::from(svc.blk_handle.read_only) << 40),
                ];
                Ok(())
            }
        }
        _ => Err(KernelErrorCode::Unsupported),
    };
    if let Err(err) = res {
        rep.status = err.as_u16();
    }
    rep.write_gen = svc.active_write_gen;
    rep.state_flags = svc.state_flags();
    rep.digest = svc.health_digest().to_le_bytes();
    rep.seal()
}
