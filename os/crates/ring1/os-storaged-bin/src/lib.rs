//! Isolated Ring 1 CPL3 Storage, CoW Catalog & Volume Daemon (`os-storaged-bin`, `\EFI\OS\STORAGED.ELF`).
//! # Consolidated Domain Module (`lib`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `upgrade_receipt_rpc`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

// MODULE_SIZE_REASON: Cohesive Ring 1 STORAGED daemon runtime and signed A/B upgrade-receipt RPC handler within +10% E_eff grace band
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` ELF `.data`.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub use rpc::blk_port;
mod rpc;

// ── Consolidated Submodule: `upgrade_receipt_rpc` ─────────────────────────────────────
/// M18 durable `EffectReceipt` reconciliation and decoupled OS / Terminal A/B atomic upgrade
/// RPC handlers inside isolated `STORAGED.ELF` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
mod upgrade_receipt_rpc {
    use os_abi::block_abi::BlockTransportPort;
    use os_abi::codec::write_bytes;
    use os_abi::constants::KERN_DAEMON_PORTAL_PAYLOAD_BYTES;
    use os_abi::daemon_portal::{DaemonCallFrame, DaemonReplyFrame};
    use os_abi::durable_receipt::{
        DURABLE_RECEIPT_BYTES, DurableEffectReceipt, ReceiptUpsertOutcome,
    };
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
        svc.blk_store.put_streaming_object(
            blk,
            EFFECT_RECEIPT_VAULT_OBJ_ID,
            &svc.io_scratch[..n],
        )?;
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
        svc.blk_store.put_streaming_object(
            blk,
            UPGRADE_STATE_VAULT_OBJ_ID,
            &svc.io_scratch[..n],
        )?;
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
        if svc.blk_handle.media_state != DiskMediaState::Recovered || svc.blk_store.gen_epoch() == 0
        {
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
        let expected_crc =
            u32::try_from(call.args[0]).map_err(|_| KernelErrorCode::InvalidField)?;
        let mut raw = [0u8; DURABLE_RECEIPT_BYTES];
        let n = call.copy_stable_payload(payload, &mut raw, expected_crc)?;
        if n != DURABLE_RECEIPT_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let rec = DurableEffectReceipt::decode_and_verify(&raw)
            .ok_or(KernelErrorCode::InternalCorruption)?;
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
            svc.intake.require_query(call.write_gen)?;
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
                svc.intake.require_query(call.write_gen)?;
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
                    VersionCompatVerdict::Incompatible { reason } => {
                        2 | (u64::from(reason as u8) << 8)
                    }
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
                let key_id =
                    u32::try_from(call.args[2]).map_err(|_| KernelErrorCode::InvalidField)?;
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
                let key_id =
                    u32::try_from(call.args[2]).map_err(|_| KernelErrorCode::InvalidField)?;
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
}

use os_abi::block_abi::BlockTransportPort;
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le, write_bytes};
use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::{BLK_SECTOR_BYTES, DOMAIN_STORAGE, KERN_DAEMON_PORTAL_PAYLOAD_BYTES};
use os_abi::daemon_portal::{
    DaemonCallFrame, DaemonIntakeGate, DaemonReplyFrame, STORAGED_OP_ATTACH_RECOVER,
};
use os_abi::durable_receipt::DurableEffectReceiptLedger;
use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::{PartitionDesc, PartitionScheme, StorageEntryKind};
use os_abi::upgrade_fsm::{AbUpgradeFsm, UpgradeKeyRing};
use os_abi::version_upgrade::{
    EFFECT_RECEIPT_VAULT_OBJ_ID, GATEOS_DEFAULT_TERMINAL_VERSION, GATEOS_OS_VERSION,
    UPGRADE_STATE_VAULT_OBJ_ID, UpgradeTargetKind,
};
use os_svc_storage::{
    CATALOG_JOURNAL_MAX_BYTES, CATALOG_ROOT_ENTRY_ID, CatalogRecoveryState, CatalogTreeIndex,
    GrowthPurposeKind, MemoryVolumeTable, MultiExtentPool, StorageGrowthLedger,
    probe_partition_table, validate_entry_name,
};
use os_user_rt::{
    DaemonPortalServerView, StaticBssSlot, sys_exit_console, sys_wait_notify, user_monotonic_ticks,
};

pub use blk_port::{DiskMediaState, StoragedBlkHandle, StoragedBlkPort};

/// Default pool UUID for isolated `STORAGED.ELF` cold-start initialization.
pub const STORAGED_DEFAULT_POOL_UUID: u64 = 0x4741_5445_4F53_5132;
/// Reserved CoW object ID for the lossless CRC32C-sealed `<= 8 KiB` catalog journal.
pub const STORAGED_CATALOG_JOURNAL_OBJ_ID: u64 = 0x4341_544C_0000_0001;
/// Base CoW object ID for user catalog objects (`USER_OBJ_ID_BASE | entry_id`).
pub const STORAGED_USER_OBJ_ID_BASE: u64 = 0x4F42_4A31_0000_0000;

/// Compact 32-byte zero-heap health snapshot exported by [`StorageDaemonService`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageDaemonDigest {
    pub pool_epoch: u64,
    pub live_physical_bytes: u64,
    pub catalog_epoch: u32,
    pub catalog_live_entries: u16,
    pub active_mounts: u16,
    pub service_ticks: u64,
}

const _: () = assert!(core::mem::size_of::<StorageDaemonDigest>() == 32);

impl StorageDaemonDigest {
    #[must_use]
    pub const fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let p0 = self.pool_epoch.to_le_bytes();
        let p1 = self.live_physical_bytes.to_le_bytes();
        let p2 = self.catalog_epoch.to_le_bytes();
        let p3 = self.catalog_live_entries.to_le_bytes();
        let p4 = self.active_mounts.to_le_bytes();
        let p5 = self.service_ticks.to_le_bytes();
        let mut i = 0usize;
        while i < 8 {
            out[i] = p0[i];
            out[8 + i] = p1[i];
            out[24 + i] = p5[i];
            i += 1;
        }
        out[16] = p2[0];
        out[17] = p2[1];
        out[18] = p2[2];
        out[19] = p2[3];
        out[20] = p3[0];
        out[21] = p3[1];
        out[22] = p4[0];
        out[23] = p4[1];
        out
    }

    #[must_use]
    pub const fn from_le_bytes(b: &[u8; 32]) -> Self {
        Self {
            pool_epoch: read_u64_le(b, 0),
            live_physical_bytes: read_u64_le(b, 8),
            catalog_epoch: read_u32_le(b, 16),
            catalog_live_entries: read_u16_le(b, 20),
            active_mounts: read_u16_le(b, 22),
            service_ticks: read_u64_le(b, 24),
        }
    }
}

/// Zero-`.data`, zero-heap Ring 1 Storage Daemon state hosted in `SHT_NOBITS` `.bss`.
pub struct StorageDaemonService {
    pub blk_handle: StoragedBlkHandle,
    pub blk_store: MultiExtentPool<32>,
    pub volumes: MemoryVolumeTable<8, 16>,
    pub catalog: CatalogTreeIndex<64>,
    pub catalog_state: CatalogRecoveryState,
    pub growth_ledger: StorageGrowthLedger<8>,
    pub receipt_ledger: DurableEffectReceiptLedger<32>,
    pub upgrade_fsm: AbUpgradeFsm,
    pub upgrade_keys: UpgradeKeyRing<4>,
    pub partitions: [PartitionDesc; 8],
    pub partition_count: u8,
    pub partition_scheme: PartitionScheme,
    pub intake: DaemonIntakeGate,
    pub last_req_seq: u32,
    pub last_flush_err: u16,
    pub service_ticks: u64,
    pub initialized: bool,
    pub(crate) io_scratch: [u8; CATALOG_JOURNAL_MAX_BYTES],
}

impl StorageDaemonService {
    /// All-zero sentinel guaranteeing `0 B` ELF `.data` (`SHT_NOBITS` `.bss`).
    pub const ZERO: Self = Self {
        blk_handle: StoragedBlkHandle::ZERO,
        blk_store: MultiExtentPool::ZERO,
        volumes: MemoryVolumeTable::ZERO,
        catalog: CatalogTreeIndex::ZERO,
        catalog_state: CatalogRecoveryState::Uninitialized,
        growth_ledger: StorageGrowthLedger::ZERO,
        receipt_ledger: DurableEffectReceiptLedger::ZERO,
        upgrade_fsm: AbUpgradeFsm::ZERO,
        upgrade_keys: UpgradeKeyRing::ZERO,
        partitions: [PartitionDesc::ZERO; 8],
        partition_count: 0,
        partition_scheme: PartitionScheme::Raw,
        intake: DaemonIntakeGate::ZERO,
        last_req_seq: 0,
        last_flush_err: 0,
        service_ticks: 0,
        initialized: false,
        io_scratch: [0; CATALOG_JOURNAL_MAX_BYTES],
    };

    /// Initialize an all-zero `.bss` storage daemon in-place and seed the hierarchical catalog root.
    pub fn init_zeroed(&mut self, pool_uuid: u64) {
        self.blk_handle = StoragedBlkHandle::ZERO;
        self.blk_store.init_zeroed(pool_uuid);
        self.volumes.init_zeroed();
        self.catalog.init_zeroed();
        self.catalog.seed_default_hierarchy(1);
        self.catalog_state = CatalogRecoveryState::FreshSeeded;
        self.receipt_ledger = DurableEffectReceiptLedger::ZERO;
        self.upgrade_fsm.ensure_init();
        self.initialized = true;
    }

    pub(crate) fn ensure_init(&mut self) {
        if !self.initialized {
            self.init_zeroed(STORAGED_DEFAULT_POOL_UUID);
        }
    }

    pub(crate) fn require_active_gen(
        &mut self,
        call_gen: u32,
        allow_frozen: bool,
    ) -> Result<(), KernelErrorCode> {
        self.intake.require_active(call_gen, allow_frozen)
    }

    /// Recover existing CoW media or classify it without EVER implicitly formatting non-blank media.
    pub fn attach_and_recover_media<B: BlockTransportPort>(
        &mut self,
        blk: &mut B,
        pool_uuid: u64,
        allow_format_blank: bool,
    ) -> Result<(DiskMediaState, u64, u64), KernelErrorCode> {
        self.ensure_init();
        let uuid = if pool_uuid == 0 {
            STORAGED_DEFAULT_POOL_UUID
        } else {
            pool_uuid
        };
        self.blk_store.init_zeroed(uuid);
        if let Ok((scheme, count)) = probe_partition_table(blk, &mut self.partitions) {
            self.partition_scheme = scheme;
            self.partition_count = count as u8;
        }
        let geom = blk.geometry();
        let mut recovered_records = 0u64;
        let media_state = match self.blk_store.recover_from_disk(blk) {
            Ok(rep) => {
                recovered_records = rep.recovered_records as u64;
                self.catalog_state = match self.blk_store.read_verified_streaming(
                    blk,
                    STORAGED_CATALOG_JOURNAL_OBJ_ID,
                    &mut self.io_scratch,
                ) {
                    Ok(jn) => match self.io_scratch.get(..jn) {
                        Some(raw) => match self.catalog.deserialize_journal(raw) {
                            Ok(_) => CatalogRecoveryState::RecoveredClean,
                            Err(KernelErrorCode::UnsupportedVersion) => {
                                CatalogRecoveryState::UnsupportedFormat
                            }
                            Err(_) => CatalogRecoveryState::CorruptReadOnly,
                        },
                        None => CatalogRecoveryState::CorruptReadOnly,
                    },
                    Err(KernelErrorCode::ResourceNotFound) => CatalogRecoveryState::FreshSeeded,
                    Err(_) => CatalogRecoveryState::CorruptReadOnly,
                };
                // Hydrate durable EffectReceipt ledger (`0x0001_0031`) across cold reboots;
                // fail closed on read/CRC/schema corruption (only `ResourceNotFound` is fresh).
                let mut vault_corrupt = false;
                self.receipt_ledger = DurableEffectReceiptLedger::ZERO;
                match self.blk_store.read_verified_streaming(
                    blk,
                    EFFECT_RECEIPT_VAULT_OBJ_ID,
                    &mut self.io_scratch[..KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
                ) {
                    Ok(rn) => {
                        if self
                            .receipt_ledger
                            .decode_vault(&self.io_scratch[..rn])
                            .is_err()
                        {
                            self.receipt_ledger = DurableEffectReceiptLedger::ZERO;
                            vault_corrupt = true;
                        }
                    }
                    Err(KernelErrorCode::ResourceNotFound) => {}
                    Err(_) => {
                        vault_corrupt = true;
                    }
                }
                // Hydrate decoupled OS/Terminal A/B upgrade vault (`0x0001_0030`), replay persisted
                // key revocations, and enforce automatic LKG rollback when boot budget exhausts.
                self.upgrade_fsm
                    .init_defaults(GATEOS_OS_VERSION, GATEOS_DEFAULT_TERMINAL_VERSION);
                match self.blk_store.read_verified_streaming(
                    blk,
                    UPGRADE_STATE_VAULT_OBJ_ID,
                    &mut self.io_scratch[..KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
                ) {
                    Ok(un) => {
                        if self
                            .upgrade_fsm
                            .decode_vault(&self.io_scratch[..un])
                            .is_err()
                        {
                            self.upgrade_fsm
                                .init_defaults(GATEOS_OS_VERSION, GATEOS_DEFAULT_TERMINAL_VERSION);
                            vault_corrupt = true;
                        } else {
                            self.upgrade_fsm
                                .sync_revocations_into(&mut self.upgrade_keys);
                            let saved_fsm = self.upgrade_fsm;
                            let _ = self.upgrade_fsm.on_boot_start(UpgradeTargetKind::OsImage);
                            let _ = self
                                .upgrade_fsm
                                .on_boot_start(UpgradeTargetKind::TerminalBundle);
                            if self.upgrade_fsm != saved_fsm
                                && (geom.read_only
                                    || crate::upgrade_receipt_rpc::persist_upgrade_vault(self, blk)
                                        .is_err())
                            {
                                self.upgrade_fsm = saved_fsm;
                                vault_corrupt = true;
                            }
                        }
                    }
                    Err(KernelErrorCode::ResourceNotFound) => {}
                    Err(_) => {
                        vault_corrupt = true;
                    }
                }
                if vault_corrupt {
                    self.catalog_state = CatalogRecoveryState::CorruptReadOnly;
                    DiskMediaState::CorruptOrIoError
                } else {
                    DiskMediaState::Recovered
                }
            }
            Err(KernelErrorCode::OwnerMismatch) => {
                self.catalog_state = CatalogRecoveryState::Uninitialized;
                DiskMediaState::ForeignPool
            }
            Err(KernelErrorCode::InvalidMagic | KernelErrorCode::InternalCorruption) => {
                let mut buf = [0u8; BLK_SECTOR_BYTES];
                let blank = [0u64, 1, 8].into_iter().all(|lba| {
                    blk.read_sectors(lba, &mut buf).is_ok() && os_abi::is_all_zero(&buf)
                });
                if blank {
                    if allow_format_blank {
                        if geom.read_only {
                            return Err(KernelErrorCode::PermissionDenied);
                        }
                        self.blk_store.format_fresh(blk)?;
                        self.catalog.init_zeroed();
                        self.catalog.seed_default_hierarchy(1);
                        self.catalog_state = CatalogRecoveryState::FreshSeeded;
                        self.receipt_ledger = DurableEffectReceiptLedger::ZERO;
                        self.upgrade_fsm
                            .init_defaults(GATEOS_OS_VERSION, GATEOS_DEFAULT_TERMINAL_VERSION);
                        self.upgrade_keys = UpgradeKeyRing::ZERO;
                        DiskMediaState::Recovered
                    } else {
                        self.catalog_state = CatalogRecoveryState::Uninitialized;
                        DiskMediaState::BlankUninitialized
                    }
                } else {
                    self.catalog_state = CatalogRecoveryState::CorruptReadOnly;
                    DiskMediaState::CorruptOrIoError
                }
            }
            Err(_) => {
                self.catalog_state = CatalogRecoveryState::CorruptReadOnly;
                DiskMediaState::CorruptOrIoError
            }
        };
        self.blk_handle.media_state = media_state;
        self.blk_handle.total_sectors = geom.total_sectors;
        self.blk_handle.supports_flush = geom.supports_flush;
        self.blk_handle.read_only = geom.read_only;
        let sb_gen = (recovered_records as u32).wrapping_add(1).max(1);
        if self.volumes.find_volume_by_id(1).is_none() {
            let _ = self
                .volumes
                .register_volume(1, sb_gen, "blk0", geom.read_only, false);
            let _ = self.volumes.bind_volume_device(1, 1);
        }
        Ok((media_state, self.blk_store.gen_epoch(), recovered_records))
    }

    /// Create a validated collection or object entry under `parent_id` and record storage growth.
    pub fn create_entry_tracked(
        &mut self,
        parent_id: u64,
        name: &str,
        kind: StorageEntryKind,
        logical_bytes: u64,
        now_tick: u64,
    ) -> Result<u64, KernelErrorCode> {
        if !self.catalog_state.allows_mutation() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        validate_entry_name(name)?;
        let eid = self.catalog.create_entry(
            parent_id.max(CATALOG_ROOT_ENTRY_ID),
            name,
            kind,
            1,
            logical_bytes,
            logical_bytes,
            now_tick,
        )?;
        if logical_bytes > 0 {
            self.growth_ledger.record_io(
                u32::from(DOMAIN_STORAGE),
                GrowthPurposeKind::UserObject,
                logical_bytes,
                0,
                0,
            );
        }
        Ok(eid)
    }

    /// Serialize the CRC32C-sealed catalog journal into `out`.
    pub fn serialize_journal(&self, out: &mut [u8]) -> Result<usize, KernelErrorCode> {
        self.catalog.serialize_journal(out)
    }

    /// Advance one bounded daemon service tick.
    pub fn step_tick(&mut self, _now_tick: u64) {
        self.service_ticks = self.service_ticks.saturating_add(1);
    }

    #[must_use]
    pub const fn state_flags(&self) -> u8 {
        self.intake.state_flags()
    }

    /// Export a fixed 32-byte health & telemetry digest.
    #[must_use]
    pub fn health_digest(&self) -> StorageDaemonDigest {
        StorageDaemonDigest {
            pool_epoch: self.blk_store.gen_epoch(),
            live_physical_bytes: self.blk_store.live_physical_bytes(),
            catalog_epoch: self.catalog.catalog_epoch(),
            catalog_live_entries: self.catalog.live_count() as u16,
            active_mounts: self.volumes.active_mount_count() as u16,
            service_ticks: self.service_ticks,
        }
    }

    /// Process one validated `DaemonCallFrame` on `STORAGED`'s isolated 16 KiB `GDM1` portal.
    pub fn handle_portal_call<B: BlockTransportPort>(
        &mut self,
        call: &DaemonCallFrame,
        payload: &mut [u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES],
        blk: Option<&mut B>,
        now_tick: u64,
    ) -> DaemonReplyFrame {
        rpc::dispatch_portal_call(self, call, payload, blk, now_tick)
    }
}

static STORAGED_STATE: StaticBssSlot<StorageDaemonService> =
    StaticBssSlot::new(StorageDaemonService::ZERO);
static PORTAL_STAGE: StaticBssSlot<[u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]> =
    StaticBssSlot::new([0; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);

/// Safe entry point executed by `_start(portal_va)` inside isolated Ring 1 CPL3 `STORAGED.ELF`.
pub fn run_storaged(portal_va: u64) -> ! {
    let Ok(mut portal) = DaemonPortalServerView::from_user_va(portal_va) else {
        sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
    };
    let _ = STORAGED_STATE.with_exclusive(|svc| {
        let _ = PORTAL_STAGE.with_exclusive(|stage| {
            svc.init_zeroed(STORAGED_DEFAULT_POOL_UUID);
            loop {
                let now = user_monotonic_ticks();
                let call = portal.read_call();
                if call.op_code == STORAGED_OP_ATTACH_RECOVER && !svc.blk_handle.attached {
                    let _ = svc.blk_handle.bind_and_start(&mut portal);
                }
                let req_len = (call.payload_len as usize).min(stage.len());
                if req_len > 0 {
                    portal.with_regions(|r| {
                        let _ = write_bytes(stage, 0, &r.payload[..req_len]);
                    });
                }
                let mut h = svc.blk_handle;
                let rep = if let Some(rep) = h.with_port(&mut portal, |blk| {
                    svc.handle_portal_call(&call, stage, Some(blk), now)
                }) {
                    rep
                } else {
                    svc.handle_portal_call::<StoragedBlkPort<'_>>(&call, stage, None, now)
                };
                svc.blk_handle.next_seq = h.next_seq;
                let rep_len = (rep.payload_len as usize).min(stage.len());
                portal.with_regions(|r| {
                    if rep_len > 0 {
                        let _ = write_bytes(r.payload, 0, &stage[..rep_len]);
                    }
                    *r.reply = rep;
                });
                svc.step_tick(now);
                let _ = sys_wait_notify(0);
            }
        });
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
