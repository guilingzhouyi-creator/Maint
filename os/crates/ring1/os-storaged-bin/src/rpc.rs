//! Isolated `STORAGED.ELF` `DaemonServicePortal` (`GDM1`) RPC dispatch (`<= 280` lines,
//! `#![forbid(unsafe_code)]`, 0 heap, 0 large stack arrays).

use os_abi::block_abi::BlockTransportPort;
use os_abi::codec::write_bytes;
use os_abi::constants::{DOMAIN_STORAGE, KERN_DAEMON_PORTAL_PAYLOAD_BYTES};
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_STORAGED,
    DaemonCallFrame, DaemonReplyFrame, STORAGED_FLAG_REQUIRE_RW_MOUNT, STORAGED_OP_ATTACH_RECOVER,
    STORAGED_OP_CREATE_ENTRY, STORAGED_OP_FLUSH_SYNC, STORAGED_OP_FORMAT_EXPLICIT,
    STORAGED_OP_MOUNT_COMMIT, STORAGED_OP_MOUNT_PREVIEW, STORAGED_OP_PERSIST_JOURNAL,
    STORAGED_OP_QUERY_DIGEST, STORAGED_OP_SNAPSHOT_CREATE, STORAGED_OP_SNAPSHOT_READ,
    STORAGED_OP_STAT_MEDIA, STORAGED_OP_UNMOUNT,
};
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{MountAccessMode, MountLifetime};
use os_abi::storage_fs_abi::StorageEntryKind;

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

        // Volume mount preview & commit with 48 B exact-path matching and RW digest verification.
        STORAGED_OP_MOUNT_PREVIEW | STORAGED_OP_MOUNT_COMMIT => svc
            .require_active_gen(call.write_gen, false)
            .and_then(|()| {
                let mut pbuf = [0u8; 48];
                let n = call.copy_stable_payload(payload, &mut pbuf, call.args[4] as u32)?;
                let target =
                    core::str::from_utf8(&pbuf[..n]).map_err(|_| KernelErrorCode::InvalidField)?;
                let target_ns = call.args[1].max(1);
                let mode = if call.args[2] != 0 {
                    MountAccessMode::ReadWrite
                } else {
                    MountAccessMode::ReadOnly
                };
                let session_id = (call.args[3] as u32).max(1);
                let rw_approved = (call.args[3] >> 32) != 0;
                let plan = svc.volumes.preview_mount(
                    "blk0",
                    target_ns,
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
                    svc.volumes.set_mount_target_path(mref.resource_id, target);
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

        // Volume unmount by exact target path (flushes RW mounts before releasing).
        STORAGED_OP_UNMOUNT => svc
            .require_active_gen(call.write_gen, false)
            .and_then(|()| {
                let mut pbuf = [0u8; 48];
                let n = call.copy_stable_payload(payload, &mut pbuf, call.args[3] as u32)?;
                let target =
                    core::str::from_utf8(&pbuf[..n]).map_err(|_| KernelErrorCode::InvalidField)?;
                let target_ns = call.args[0].max(1);
                let session_id = (call.args[1] as u32).max(1);
                let (vol_id, was_rw) = svc
                    .volumes
                    .unmount_by_target_path(target_ns, target, session_id)?;
                if was_rw {
                    flush_and_record(svc, blk.as_deref_mut())?;
                }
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

        // Durable object or catalog journal writeback gated on recovered media and optional RW mount.
        STORAGED_OP_PERSIST_JOURNAL => {
            svc.require_active_gen(call.write_gen, false)
                .and_then(|()| {
                    if svc.blk_handle.media_state != DiskMediaState::Recovered
                        || svc.blk_store.gen_epoch() == 0
                    {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    if (call.flags & STORAGED_FLAG_REQUIRE_RW_MOUNT) != 0 {
                        let vol_id = call.args[2].max(1);
                        let session_id = call.args[3] as u32;
                        let _ = svc.volumes.verify_rw_mount_active(vol_id, session_id)?;
                    }
                    let Some(b) = blk.as_deref_mut() else {
                        return Err(KernelErrorCode::ResourceNotFound);
                    };
                    let obj_id = call.args[0];
                    if obj_id != 0 {
                        let mut local = [0u8; 256];
                        let n =
                            call.copy_stable_payload(payload, &mut local, call.args[1] as u32)?;
                        svc.blk_store.put_durable_object(b, obj_id, &local[..n])?;
                        rep.results = [n as u64, svc.blk_store.gen_epoch(), 0, 0];
                    } else {
                        let jn = svc.catalog.serialize_journal(&mut svc.io_scratch)?;
                        svc.blk_store.put_durable_object(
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
                    let vol_id = call.args[0].max(1);
                    let t2_approved = call.args[1] != 0;
                    if !t2_approved {
                        return Err(KernelErrorCode::ApprovalRequired);
                    }
                    let Some(b) = blk.as_deref_mut() else {
                        return Err(KernelErrorCode::ResourceNotFound);
                    };
                    let uuid = if call.args[2] != 0 {
                        call.args[2]
                    } else {
                        crate::STORAGED_DEFAULT_POOL_UUID
                    };
                    svc.blk_store.init_zeroed(uuid);
                    svc.blk_store.format_fresh(b)?;
                    svc.blk_handle.media_state = DiskMediaState::Recovered;
                    svc.blk_handle.total_sectors = b.geometry().total_sectors;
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
                    let cur_gen = svc.blk_store.gen_epoch();
                    if svc.blk_handle.media_state != DiskMediaState::Recovered || cur_gen == 0 {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    let idx = usize::from(svc.snapshot_count);
                    if idx >= svc.snapshot_gens.len() {
                        return Err(KernelErrorCode::QuotaExceeded);
                    }
                    svc.snapshot_gens[idx] = cur_gen;
                    svc.snapshot_count += 1;
                    rep.results = [(idx + 1) as u64, cur_gen, u64::from(svc.snapshot_count), 0];
                    Ok(())
                })
        }
        // Read an object strictly as it existed at a pinned RO snapshot generation.
        STORAGED_OP_SNAPSHOT_READ => {
            if svc.active_write_gen != 0 && call.write_gen != svc.active_write_gen {
                svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
                Err(KernelErrorCode::InvalidGeneration)
            } else {
                let sid = call.args[0] as usize;
                let obj_id = call.args[1];
                if sid == 0 || sid > usize::from(svc.snapshot_count) || obj_id == 0 {
                    Err(KernelErrorCode::ResourceNotFound)
                } else {
                    let pinned_gen = svc.snapshot_gens[sid - 1];
                    match blk {
                        None => Err(KernelErrorCode::ResourceNotFound),
                        Some(b) => {
                            let mut tmp = [0u8; 256];
                            svc.blk_store
                                .read_verified_object_at_gen(b, obj_id, pinned_gen, &mut tmp)
                                .map(|n| {
                                    let _ = write_bytes(payload, 0, &tmp[..n]);
                                    rep.payload_len = n as u32;
                                    rep.results = [
                                        n as u64,
                                        pinned_gen,
                                        u64::from(os_abi::codec::crc32c_abi(&tmp[..n])),
                                        0,
                                    ];
                                })
                        }
                    }
                }
            }
        }
        // Read-only media stats or CRC32C-verified CoW object readback.
        STORAGED_OP_STAT_MEDIA => {
            if svc.active_write_gen != 0 && call.write_gen != svc.active_write_gen {
                svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
                Err(KernelErrorCode::InvalidGeneration)
            } else if call.args[0] != 0 {
                match blk {
                    None => Err(KernelErrorCode::ResourceNotFound),
                    Some(b) => {
                        let mut tmp = [0u8; 256];
                        svc.blk_store
                            .read_verified_object(b, call.args[0], &mut tmp)
                            .map(|n| {
                                let _ = write_bytes(payload, 0, &tmp[..n]);
                                rep.payload_len = n as u32;
                                rep.results = [
                                    n as u64,
                                    u64::from(os_abi::codec::crc32c_abi(&tmp[..n])),
                                    svc.blk_store.gen_epoch(),
                                    u64::from(svc.blk_handle.media_state as u8),
                                ];
                            })
                    }
                }
            } else {
                rep.results = [
                    u64::from(svc.blk_handle.media_state as u8),
                    svc.blk_handle.total_sectors,
                    u64::from(svc.last_flush_err),
                    u64::from(svc.volumes.active_mount_count() as u32),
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
