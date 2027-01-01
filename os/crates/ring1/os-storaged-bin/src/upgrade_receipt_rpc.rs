//! M18 durable `EffectReceipt` reconciliation and decoupled OS / Terminal A/B atomic upgrade
//! RPC handlers inside isolated `STORAGED.ELF` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::block_abi::BlockTransportPort;
use os_abi::codec::write_bytes;
use os_abi::constants::KERN_DAEMON_PORTAL_PAYLOAD_BYTES;
use os_abi::daemon_portal::{DaemonCallFrame, DaemonReplyFrame};
use os_abi::durable_receipt::{DURABLE_RECEIPT_BYTES, DurableEffectReceipt, ReceiptUpsertOutcome};
use os_abi::error::KernelErrorCode;
use os_abi::upgrade_fsm::{
    BootCheckOutcome, UPGRADE_DEFAULT_BOOT_BUDGET, UPGRADE_VAULT_WIRE_BYTES,
};
use os_abi::version_upgrade::{
    EFFECT_RECEIPT_VAULT_OBJ_ID, OS_VERSION_DESC_BYTES, SignedUpgradeManifest,
    TERMINAL_VERSION_DESC_BYTES, UPGRADE_MANIFEST_BYTES, UPGRADE_STATE_VAULT_OBJ_ID,
    UpgradeCtlSubOp, UpgradeTargetKind, VersionCompatVerdict, negotiate_os_terminal_compat,
};

use os_svc_storage::CatalogRecoveryState;

use crate::{DiskMediaState, StorageDaemonService};

// ── Durable Vault Persistence Helpers ────────────────────────────────────────

/// Serialize the full `GRV1` EffectReceipt ledger and flush media before reply ACK.
fn persist_receipt_vault<B: BlockTransportPort>(
    svc: &mut StorageDaemonService,
    blk: &mut B,
) -> Result<(), KernelErrorCode> {
    let has_flush = blk.geometry().supports_flush;
    if has_flush {
        blk.flush()?;
        svc.receipt_ledger.mark_all_flushed();
    }
    let n = svc
        .receipt_ledger
        .encode_vault(&mut svc.io_scratch[..KERN_DAEMON_PORTAL_PAYLOAD_BYTES])?;
    svc.blk_store
        .put_streaming_object(blk, EFFECT_RECEIPT_VAULT_OBJ_ID, &svc.io_scratch[..n])?;
    if has_flush && let Err(e) = blk.flush() {
        svc.last_flush_err = e.as_u16().max(1);
        svc.blk_handle.media_state = DiskMediaState::CorruptOrIoError;
        svc.catalog_state = CatalogRecoveryState::CorruptReadOnly;
        return Err(e);
    }
    Ok(())
}

/// Serialize the full `GUV1` decoupled A/B upgrade FSM and flush media before reply ACK.
pub(crate) fn persist_upgrade_vault<B: BlockTransportPort>(
    svc: &mut StorageDaemonService,
    blk: &mut B,
) -> Result<(), KernelErrorCode> {
    let has_flush = blk.geometry().supports_flush;
    if has_flush {
        blk.flush()?;
    }
    let n = svc
        .upgrade_fsm
        .encode_vault(&mut svc.io_scratch[..UPGRADE_VAULT_WIRE_BYTES])?;
    svc.blk_store
        .put_streaming_object(blk, UPGRADE_STATE_VAULT_OBJ_ID, &svc.io_scratch[..n])?;
    if has_flush && let Err(e) = blk.flush() {
        svc.last_flush_err = e.as_u16().max(1);
        svc.blk_handle.media_state = DiskMediaState::CorruptOrIoError;
        svc.catalog_state = CatalogRecoveryState::CorruptReadOnly;
        return Err(e);
    }
    Ok(())
}

fn parse_target_arg(raw: u64) -> Result<UpgradeTargetKind, KernelErrorCode> {
    let b = u8::try_from(raw).map_err(|_| KernelErrorCode::InvalidField)?;
    UpgradeTargetKind::from_u8(b).ok_or(KernelErrorCode::InvalidField)
}

/// Fail-closed gate verifying recovered, writable media before any durable mutation.
fn require_writable_media<'a, B: BlockTransportPort>(
    svc: &StorageDaemonService,
    blk: Option<&'a mut B>,
) -> Result<&'a mut B, KernelErrorCode> {
    if svc.blk_handle.media_state != DiskMediaState::Recovered || svc.blk_store.gen_epoch() == 0 {
        return Err(KernelErrorCode::PermissionDenied);
    }
    let Some(b) = blk else {
        return Err(KernelErrorCode::ResourceNotFound);
    };
    if b.geometry().read_only {
        return Err(KernelErrorCode::PermissionDenied);
    }
    Ok(b)
}

/// Handle `STORAGED_OP_RECEIPT_UPSERT` (`0x020E`): idempotent cross-reboot receipt persistence.
pub(crate) fn handle_receipt_upsert<B: BlockTransportPort>(
    svc: &mut StorageDaemonService,
    call: &DaemonCallFrame,
    payload: &mut [u8],
    blk: Option<&mut B>,
    rep: &mut DaemonReplyFrame,
) -> Result<(), KernelErrorCode> {
    svc.require_active_gen(call.write_gen, false)?;
    let b = require_writable_media(svc, blk)?;
    let expected_crc = u32::try_from(call.args[0]).map_err(|_| KernelErrorCode::InvalidField)?;
    let mut raw = [0u8; DURABLE_RECEIPT_BYTES];
    let n = call.copy_stable_payload(payload, &mut raw, expected_crc)?;
    if n != DURABLE_RECEIPT_BYTES {
        return Err(KernelErrorCode::InvalidLength);
    }
    let rec =
        DurableEffectReceipt::decode_and_verify(&raw).ok_or(KernelErrorCode::InternalCorruption)?;
    let saved = svc.receipt_ledger;
    match svc.receipt_ledger.upsert_idempotent(rec)? {
        ReceiptUpsertOutcome::AlreadyApplied(existing) => {
            if let Some(en) = existing.encode_bytes(payload) {
                rep.payload_len = en as u32;
            }
            rep.results = [
                2,
                existing.commit_version,
                u64::from(existing.state),
                u64::from(existing.durability_flags),
            ];
            Ok(())
        }
        ReceiptUpsertOutcome::Inserted(_) | ReceiptUpsertOutcome::Updated(_) => {
            if let Err(e) = persist_receipt_vault(svc, b) {
                svc.receipt_ledger = saved;
                return Err(e);
            }
            rep.results = [
                1,
                svc.blk_store.gen_epoch(),
                svc.receipt_ledger.len() as u64,
                svc.receipt_ledger.vault_epoch(),
            ];
            Ok(())
        }
    }
}

/// Handle `STORAGED_OP_RECEIPT_QUERY` (`0x020F`): query or explicitly reconcile `Unknown` receipt.
pub(crate) fn handle_receipt_query<B: BlockTransportPort>(
    svc: &mut StorageDaemonService,
    call: &DaemonCallFrame,
    payload: &mut [u8],
    blk: Option<&mut B>,
    rep: &mut DaemonReplyFrame,
) -> Result<(), KernelErrorCode> {
    let create_key = call.args[0];
    let action = call.args[1];
    if action == 0 {
        if svc.active_write_gen != 0 && call.write_gen != svc.active_write_gen {
            svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let (_, rec) = svc
            .receipt_ledger
            .find_by_create_key(create_key)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let en = rec
            .encode_bytes(payload)
            .ok_or(KernelErrorCode::BufferTooSmall)?;
        rep.payload_len = en as u32;
        rep.results = [
            1,
            rec.commit_version,
            u64::from(rec.state),
            u64::from(rec.durability_flags),
        ];
        return Ok(());
    }
    if action != 1 && action != 2 {
        return Err(KernelErrorCode::InvalidField);
    }
    svc.require_active_gen(call.write_gen, false)?;
    let b = require_writable_media(svc, blk)?;
    let saved = svc.receipt_ledger;
    let rec = svc
        .receipt_ledger
        .reconcile_unknown(create_key, action == 1, call.args[2])?;
    if let Err(e) = persist_receipt_vault(svc, b) {
        svc.receipt_ledger = saved;
        return Err(e);
    }
    let (_, flushed_rec) = svc
        .receipt_ledger
        .find_by_create_key(create_key)
        .unwrap_or((0, rec));
    let en = flushed_rec
        .encode_bytes(payload)
        .ok_or(KernelErrorCode::BufferTooSmall)?;
    rep.payload_len = en as u32;
    rep.results = [
        1,
        flushed_rec.commit_version,
        u64::from(flushed_rec.state),
        u64::from(flushed_rec.durability_flags),
    ];
    Ok(())
}

/// Handle `STORAGED_OP_UPGRADE_CTL` (`0x0210`): decoupled OS / Terminal A/B upgrade FSM.
pub(crate) fn handle_upgrade_ctl<B: BlockTransportPort>(
    svc: &mut StorageDaemonService,
    call: &DaemonCallFrame,
    payload: &mut [u8],
    blk: Option<&mut B>,
    rep: &mut DaemonReplyFrame,
) -> Result<(), KernelErrorCode> {
    svc.upgrade_fsm.ensure_init();
    let sub_u8 = u8::try_from(call.args[0]).map_err(|_| KernelErrorCode::InvalidField)?;
    let sub = UpgradeCtlSubOp::from_u8(sub_u8).ok_or(KernelErrorCode::InvalidField)?;

    match sub {
        // Export sealed OS + Terminal version descriptors and live negotiated verdict.
        UpgradeCtlSubOp::Status => {
            if svc.active_write_gen != 0 && call.write_gen != svc.active_write_gen {
                svc.rejected_stale_gen = svc.rejected_stale_gen.saturating_add(1);
                return Err(KernelErrorCode::InvalidGeneration);
            }
            let target = parse_target_arg(call.args[1])?;
            let tr = *svc.upgrade_fsm.track(target);
            let os_desc = svc.upgrade_fsm.live_os_desc();
            let term_desc = svc.upgrade_fsm.live_terminal_desc();
            let verdict = negotiate_os_terminal_compat(&os_desc, &term_desc);
            let vcode: u64 = match verdict {
                VersionCompatVerdict::Compatible { negotiated_caps } => negotiated_caps << 8,
                VersionCompatVerdict::DegradedFeatures {
                    negotiated_caps, ..
                } => 1 | (negotiated_caps << 8),
                VersionCompatVerdict::Incompatible { reason } => 2 | (u64::from(reason as u8) << 8),
            };
            let n0 = os_desc
                .encode_bytes(payload)
                .ok_or(KernelErrorCode::BufferTooSmall)?;
            let n1 = term_desc
                .encode_bytes(
                    payload
                        .get_mut(OS_VERSION_DESC_BYTES..)
                        .ok_or(KernelErrorCode::BufferTooSmall)?,
                )
                .ok_or(KernelErrorCode::BufferTooSmall)?;
            if n0 + n1 != OS_VERSION_DESC_BYTES + TERMINAL_VERSION_DESC_BYTES {
                return Err(KernelErrorCode::InternalCorruption);
            }
            rep.payload_len = (n0 + n1) as u32;
            let packed = u64::from(tr.active_slot)
                | (u64::from(tr.lkg_slot) << 8)
                | (u64::from(tr.phase) << 16)
                | (u64::from(tr.boot_attempts_left) << 24)
                | (u64::from(tr.staged_slot) << 32);
            rep.results = [
                packed,
                u64::from(tr.active_version().to_u32()),
                u64::from(tr.commit_count) | (u64::from(tr.lkg_rollback_count) << 32),
                vcode,
            ];
            Ok(())
        }
        // Install a high-entropy 32-byte HMAC-SHA256 signing key (T2 approval mandatory).
        UpgradeCtlSubOp::RegisterKey => {
            svc.require_active_gen(call.write_gen, false)?;
            if call.args[1] == 0 {
                return Err(KernelErrorCode::ApprovalRequired);
            }
            let key_id = u32::try_from(call.args[2]).map_err(|_| KernelErrorCode::InvalidField)?;
            let expected_crc =
                u32::try_from(call.args[3]).map_err(|_| KernelErrorCode::InvalidField)?;
            if svc.upgrade_fsm.is_key_revoked(key_id) {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let mut kbuf = [0u8; 32];
            let n = call.copy_stable_payload(payload, &mut kbuf, expected_crc)?;
            if n != 32 {
                return Err(KernelErrorCode::InvalidLength);
            }
            svc.upgrade_keys.register_key(key_id, kbuf)?;
            rep.results = [u64::from(key_id), 1, 0, 0];
            Ok(())
        }
        // Permanently revoke, zeroize, and durably persist a signing key tombstone (T2 mandatory).
        UpgradeCtlSubOp::RevokeKey => {
            svc.require_active_gen(call.write_gen, false)?;
            if call.args[1] == 0 {
                return Err(KernelErrorCode::ApprovalRequired);
            }
            let b = require_writable_media(svc, blk)?;
            let key_id = u32::try_from(call.args[2]).map_err(|_| KernelErrorCode::InvalidField)?;
            let saved_fsm = svc.upgrade_fsm;
            let saved_keys = svc.upgrade_keys;
            svc.upgrade_keys.revoke_key(key_id)?;
            if let Err(e) = svc.upgrade_fsm.record_revoked_key_id(key_id) {
                svc.upgrade_keys = saved_keys;
                return Err(e);
            }
            if let Err(e) = persist_upgrade_vault(svc, b) {
                svc.upgrade_fsm = saved_fsm;
                svc.upgrade_keys = saved_keys;
                return Err(e);
            }
            rep.results = [u64::from(key_id), 0, svc.upgrade_fsm.vault_generation, 0];
            Ok(())
        }
        // Verify manifest CRC32C, HMAC-SHA256 signature, payload SHA-256, anti-downgrade, and peer matrix.
        UpgradeCtlSubOp::StageVerify => {
            svc.require_active_gen(call.write_gen, false)?;
            let b = require_writable_media(svc, blk)?;
            let expected_target = parse_target_arg(call.args[1])?;
            let expected_crc =
                u32::try_from(call.args[2]).map_err(|_| KernelErrorCode::InvalidField)?;
            let mut buf = [0u8; UPGRADE_MANIFEST_BYTES + 32];
            let n = call.copy_stable_payload(payload, &mut buf, expected_crc)?;
            if n != UPGRADE_MANIFEST_BYTES + 32 {
                return Err(KernelErrorCode::InvalidLength);
            }
            let manifest =
                SignedUpgradeManifest::decode_and_verify_crc(&buf[..UPGRADE_MANIFEST_BYTES])
                    .ok_or(KernelErrorCode::InternalCorruption)?;
            if manifest.target_kind != expected_target as u8 {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut obs_sha = [0u8; 32];
            obs_sha.copy_from_slice(&buf[UPGRADE_MANIFEST_BYTES..UPGRADE_MANIFEST_BYTES + 32]);
            let saved = svc.upgrade_fsm;
            let verdict =
                svc.upgrade_fsm
                    .stage_and_verify(&manifest, &obs_sha, &svc.upgrade_keys)?;
            if let Err(e) = persist_upgrade_vault(svc, b) {
                svc.upgrade_fsm = saved;
                return Err(e);
            }
            let degraded = u64::from(matches!(
                verdict,
                VersionCompatVerdict::DegradedFeatures { .. }
            ));
            rep.results = [
                u64::from(manifest.target_slot),
                u64::from(manifest.version.to_u32()),
                degraded,
                svc.upgrade_fsm.vault_generation,
            ];
            Ok(())
        }
        // T2-gated atomic switch to verified inactive slot while preserving LKG fallback.
        UpgradeCtlSubOp::CommitT2 => {
            svc.require_active_gen(call.write_gen, false)?;
            let b = require_writable_media(svc, blk)?;
            let target = parse_target_arg(call.args[1])?;
            let t2_approved = call.args[2] != 0;
            let idem_key = call.args[3];
            let budget = if call.args[4] == 0 {
                UPGRADE_DEFAULT_BOOT_BUDGET
            } else {
                u8::try_from(call.args[4])
                    .ok()
                    .filter(|&v| v <= 5)
                    .ok_or(KernelErrorCode::InvalidField)?
            };
            let saved = svc.upgrade_fsm;
            let slot = svc
                .upgrade_fsm
                .commit_staged(target, t2_approved, idem_key, budget)?;
            if let Err(e) = persist_upgrade_vault(svc, b) {
                svc.upgrade_fsm = saved;
                return Err(e);
            }
            rep.results = [
                u64::from(slot),
                u64::from(budget),
                svc.upgrade_fsm.vault_generation,
                0,
            ];
            Ok(())
        }
        // Promote active slot to LKG strictly after required boot health bits pass.
        UpgradeCtlSubOp::ConfirmHealth => {
            svc.require_active_gen(call.write_gen, false)?;
            let b = require_writable_media(svc, blk)?;
            let target = parse_target_arg(call.args[1])?;
            let health_mask =
                u32::try_from(call.args[2]).map_err(|_| KernelErrorCode::InvalidField)?;
            let saved = svc.upgrade_fsm;
            let lkg = svc.upgrade_fsm.confirm_boot_health(target, health_mask)?;
            if let Err(e) = persist_upgrade_vault(svc, b) {
                svc.upgrade_fsm = saved;
                return Err(e);
            }
            rep.results = [u64::from(lkg), svc.upgrade_fsm.vault_generation, 0, 0];
            Ok(())
        }
        // Operator T2-approved rollback to preserved LKG slot.
        UpgradeCtlSubOp::RollbackT2 => {
            svc.require_active_gen(call.write_gen, false)?;
            let b = require_writable_media(svc, blk)?;
            let target = parse_target_arg(call.args[1])?;
            let t2_approved = call.args[2] != 0;
            let saved = svc.upgrade_fsm;
            let slot = svc.upgrade_fsm.manual_rollback(target, t2_approved)?;
            if let Err(e) = persist_upgrade_vault(svc, b) {
                svc.upgrade_fsm = saved;
                return Err(e);
            }
            rep.results = [
                u64::from(slot),
                u64::from(svc.upgrade_fsm.track(target).lkg_rollback_count),
                svc.upgrade_fsm.vault_generation,
                0,
            ];
            Ok(())
        }
        // Evaluate pending boot attempt counter and trigger automatic LKG rollback at zero.
        UpgradeCtlSubOp::OnBootCheck => {
            svc.require_active_gen(call.write_gen, false)?;
            let target = parse_target_arg(call.args[1])?;
            let saved = svc.upgrade_fsm;
            let out = svc.upgrade_fsm.on_boot_start(target);
            if svc.upgrade_fsm != saved {
                let b = match require_writable_media(svc, blk) {
                    Ok(b) => b,
                    Err(e) => {
                        svc.upgrade_fsm = saved;
                        return Err(e);
                    }
                };
                if let Err(e) = persist_upgrade_vault(svc, b) {
                    svc.upgrade_fsm = saved;
                    return Err(e);
                }
            }
            rep.results = match out {
                BootCheckOutcome::HealthyIdle => [0, 0, 0, 0],
                BootCheckOutcome::BootAttemptArmed {
                    active_slot,
                    remaining_attempts,
                } => [1, u64::from(active_slot), u64::from(remaining_attempts), 0],
                BootCheckOutcome::AutoRolledBackToLkg {
                    restored_slot,
                    restored_version,
                    rollback_count,
                } => [
                    2,
                    u64::from(restored_slot),
                    u64::from(restored_version.to_u32()),
                    u64::from(rollback_count),
                ],
            };
            let _ = write_bytes(payload, 0, &[]);
            Ok(())
        }
    }
}
