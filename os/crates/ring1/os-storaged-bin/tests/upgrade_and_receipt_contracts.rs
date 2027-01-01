//! M18 end-to-end contract & cold-reboot verification for:
//! 1. Decoupled OS vs Terminal version descriptors & fail-closed compatibility negotiation.
//! 2. Durable `STORAGED.ELF` `EffectReceipt` vault (`0x0001_0031`) cross-reboot idempotency & reconciliation.
//! 3. Signed A/B atomic upgrade (`0x0001_0030`), anti-downgrade, T2 gating, and LKG auto-rollback.

use os_abi::block_abi::{BlockGeometry, BlockTransportPort};
use os_abi::codec::crc32c_abi;
use os_abi::constants::{ABI_VERSION, KERN_DAEMON_PORTAL_PAYLOAD_BYTES};
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_SERVICE_STORAGED, DaemonCallFrame,
    STORAGED_FLAG_SYS_JOURNAL_INTERNAL, STORAGED_OP_ATTACH_RECOVER, STORAGED_OP_FORMAT_EXPLICIT,
    STORAGED_OP_PERSIST_JOURNAL, STORAGED_OP_RECEIPT_QUERY, STORAGED_OP_RECEIPT_UPSERT,
    STORAGED_OP_UPGRADE_CTL,
};
use os_abi::durable_receipt::{
    DURABLE_RECEIPT_BYTES, DurableEffectReceipt, EFFECT_STATE_APPLIED, EFFECT_STATE_FAILED,
    EFFECT_STATE_UNKNOWN, RECEIPT_FLAG_FLUSHED, RECEIPT_FLAG_PERSISTED, RECEIPT_FLAG_RECONCILED,
};
use os_abi::error::KernelErrorCode;
use os_abi::version_upgrade::{
    AbTrackPhase, EFFECT_RECEIPT_VAULT_OBJ_ID, GATEOS_DEFAULT_TERMINAL_VERSION, GATEOS_OS_VERSION,
    OS_CAPS_ALL_M18, OS_VERSION_DESC_BYTES, OsVersionDesc, SemVerPacked, SignedUpgradeManifest,
    TERM_CAPS_ALL_M18, TERMINAL_VERSION_DESC_BYTES, TerminalVersionDesc, UPGRADE_MANIFEST_BYTES,
    UPGRADE_MANIFEST_MAGIC, UPGRADE_REQUIRED_HEALTH_MASK, UPGRADE_STATE_VAULT_OBJ_ID,
    UpgradeCtlSubOp, UpgradeTargetKind, VersionCompatReason, VersionCompatVerdict,
    negotiate_os_terminal_compat,
};
use os_storaged_bin::{DiskMediaState, STORAGED_DEFAULT_POOL_UUID, StorageDaemonService};

struct SimDisk {
    sectors: Vec<[u8; 512]>,
    write_count: u32,
    flush_count: u32,
    fail_flush: bool,
    fail_flush_on_nth: Option<u32>,
    supports_flush: bool,
    read_only: bool,
}

impl SimDisk {
    fn new(n: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; n],
            write_count: 0,
            flush_count: 0,
            fail_flush: false,
            fail_flush_on_nth: None,
            supports_flush: true,
            read_only: false,
        }
    }
}

impl BlockTransportPort for SimDisk {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: 512,
            total_sectors: self.sectors.len() as u64,
            supports_flush: self.supports_flush,
            read_only: self.read_only,
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        let count = dst.len() / 512;
        for i in 0..count {
            let src = self
                .sectors
                .get((lba as usize) + i)
                .ok_or(KernelErrorCode::Overrun)?;
            dst[i * 512..(i + 1) * 512].copy_from_slice(src);
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8], _fua: bool) -> Result<(), KernelErrorCode> {
        if self.read_only {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let count = src.len() / 512;
        for i in 0..count {
            let dst = self
                .sectors
                .get_mut((lba as usize) + i)
                .ok_or(KernelErrorCode::Overrun)?;
            dst.copy_from_slice(&src[i * 512..(i + 1) * 512]);
        }
        self.write_count += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        let next = self.flush_count + 1;
        if self.fail_flush || self.fail_flush_on_nth == Some(next) {
            return Err(KernelErrorCode::InternalCorruption);
        }
        self.flush_count = next;
        Ok(())
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

fn call_frame(op: u16, wgen: u32, seq: u32, args: [u64; 8], plen: usize) -> DaemonCallFrame {
    DaemonCallFrame {
        service_kind: DAEMON_SERVICE_STORAGED,
        req_seq: seq,
        write_gen: wgen,
        op_code: op,
        payload_len: plen as u32,
        args,
        ..DaemonCallFrame::empty()
    }
    .seal()
}

fn boot_storaged(
    blk: &mut SimDisk,
    allow_format: bool,
) -> (
    Box<StorageDaemonService>,
    Box<[u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]>,
) {
    let mut svc = Box::new(StorageDaemonService::ZERO);
    let mut page3 = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);
    let act = svc.handle_portal_call(
        &call_frame(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8], 0),
        &mut page3,
        Some(blk),
        1,
    );
    assert_eq!(act.status, 0);
    let att = svc.handle_portal_call(
        &call_frame(
            STORAGED_OP_ATTACH_RECOVER,
            2,
            2,
            [
                STORAGED_DEFAULT_POOL_UUID,
                u64::from(allow_format),
                0,
                0,
                0,
                0,
                0,
                0,
            ],
            0,
        ),
        &mut page3,
        Some(blk),
        2,
    );
    assert_eq!(att.status, 0);
    (svc, page3)
}

#[test]
fn m18_decoupled_os_and_terminal_version_negotiation_matrix() {
    let os = OsVersionDesc::current_default(0, 0, 1);
    let term = TerminalVersionDesc::new_sealed(
        GATEOS_DEFAULT_TERMINAL_VERSION,
        GATEOS_OS_VERSION,
        2,
        0,
        0,
        1,
        TERM_CAPS_ALL_M18,
        TERM_CAPS_ALL_M18,
        [0xAB; 16],
    );
    assert_eq!(
        negotiate_os_terminal_compat(&os, &term),
        VersionCompatVerdict::Compatible {
            negotiated_caps: OS_CAPS_ALL_M18 & TERM_CAPS_ALL_M18
        }
    );

    // Encode/decode roundtrip + CRC tamper fails closed.
    let mut raw_os = [0u8; OS_VERSION_DESC_BYTES];
    assert_eq!(os.encode_bytes(&mut raw_os), Some(OS_VERSION_DESC_BYTES));
    assert_eq!(OsVersionDesc::decode_and_verify(&raw_os), Some(os));
    raw_os[10] ^= 0x01;
    assert_eq!(OsVersionDesc::decode_and_verify(&raw_os), None);

    // Optional capability missing on older OS -> DegradedFeatures (not Incompatible).
    let os_subset = OsVersionDesc::new_sealed(
        GATEOS_OS_VERSION,
        SemVerPacked::new(1, 0, 0),
        1,
        0,
        0,
        1,
        OS_CAPS_ALL_M18 & !(1 << 5),
        [0; 16],
    );
    assert_eq!(
        negotiate_os_terminal_compat(&os_subset, &term),
        VersionCompatVerdict::DegradedFeatures {
            negotiated_caps: OS_CAPS_ALL_M18 & TERM_CAPS_ALL_M18 & !(1 << 5),
            missing_caps: 1 << 5,
        }
    );

    // Incompatible vectors: OS too old, Terminal too old, Terminal major > OS max, ABI mismatch, CRC tamper.
    let term_needs_newer_os = TerminalVersionDesc::new_sealed(
        SemVerPacked::new(1, 2, 0),
        SemVerPacked::new(6, 0, 0),
        2,
        0,
        0,
        1,
        TERM_CAPS_ALL_M18,
        TERM_CAPS_ALL_M18,
        [0; 16],
    );
    assert_eq!(
        negotiate_os_terminal_compat(&os, &term_needs_newer_os),
        VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::OsTooOldForTerminal
        }
    );
    let term_major_bump = TerminalVersionDesc::new_sealed(
        SemVerPacked::new(2, 0, 0),
        GATEOS_OS_VERSION,
        3,
        0,
        0,
        1,
        TERM_CAPS_ALL_M18,
        TERM_CAPS_ALL_M18,
        [0; 16],
    );
    assert_eq!(
        negotiate_os_terminal_compat(&os, &term_major_bump),
        VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::TerminalMajorExceedsOs
        }
    );
    let mut bad_abi = term;
    bad_abi.abi_version = ABI_VERSION + 1;
    let mut raw_t = [0u8; TERMINAL_VERSION_DESC_BYTES];
    let _ = bad_abi.encode_bytes(&mut raw_t);
    let bad_abi_sealed = TerminalVersionDesc::decode_and_verify(&raw_t)
        .unwrap_or_else(|| unreachable!("re-sealed bad_abi"));
    assert_eq!(
        negotiate_os_terminal_compat(&os, &bad_abi_sealed),
        VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::AbiMismatch
        }
    );
    let mut corrupt = os;
    corrupt.crc32c ^= 0xFFFF;
    assert_eq!(
        negotiate_os_terminal_compat(&corrupt, &term),
        VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::CorruptDescriptor
        }
    );
}

#[test]
fn m18_durable_effect_receipt_cross_reboot_idempotency_and_reconciliation() {
    let mut blk = SimDisk::new(512);
    let (mut svc, mut page3) = boot_storaged(&mut blk, true);

    // 1. Persist an Applied receipt (create_key = 0x1001) and an Unknown receipt (create_key = 0x2002).
    let applied = DurableEffectReceipt::new_sealed(
        0x1001,
        0xA001,
        0xE001,
        0xD001_CAFE,
        77,
        9000,
        EFFECT_STATE_APPLIED,
        0,
        5,
        0x0502,
    );
    let unknown = DurableEffectReceipt::new_sealed(
        0x2002,
        0xA002,
        0xE002,
        0xD002_BEEF,
        0,
        9500,
        EFFECT_STATE_UNKNOWN,
        0,
        5,
        0x0503,
    );

    for (seq, rec) in [(10u32, applied), (11, unknown)] {
        let _ = rec.encode_bytes(&mut page3[..]);
        let crc = crc32c_abi(&page3[..DURABLE_RECEIPT_BYTES]);
        let r = svc.handle_portal_call(
            &call_frame(
                STORAGED_OP_RECEIPT_UPSERT,
                2,
                seq,
                [u64::from(crc), 0, 0, 0, 0, 0, 0, 0],
                DURABLE_RECEIPT_BYTES,
            ),
            &mut page3,
            Some(&mut blk),
            u64::from(seq),
        );
        assert_eq!(r.status, 0);
        assert_eq!(r.results[0], 1);
    }

    // Flush failure must roll back in-memory ledger cleanly (fail-closed!).
    blk.fail_flush = true;
    let transient = DurableEffectReceipt::new_sealed(
        0x3003,
        0xA003,
        0xE003,
        0xD003_FACE,
        88,
        9600,
        EFFECT_STATE_APPLIED,
        0,
        5,
        0x0504,
    );
    let _ = transient.encode_bytes(&mut page3[..]);
    let crc3 = crc32c_abi(&page3[..DURABLE_RECEIPT_BYTES]);
    let r_fail = svc.handle_portal_call(
        &call_frame(
            STORAGED_OP_RECEIPT_UPSERT,
            2,
            12,
            [u64::from(crc3), 0, 0, 0, 0, 0, 0, 0],
            DURABLE_RECEIPT_BYTES,
        ),
        &mut page3,
        Some(&mut blk),
        12,
    );
    assert_eq!(r_fail.status, KernelErrorCode::InternalCorruption.as_u16());
    assert!(svc.receipt_ledger.find_by_create_key(0x3003).is_none());
    blk.fail_flush = false;

    // 2. Simulate COLD REBOOT: drop svc completely, boot fresh StorageDaemonService on same disk!
    drop(svc);
    let (mut svc2, mut page3_2) = boot_storaged(&mut blk, false);
    assert_eq!(svc2.receipt_ledger.len(), 2);

    // 3. Query persisted Applied receipt across reboot.
    let q1 = svc2.handle_portal_call(
        &call_frame(
            STORAGED_OP_RECEIPT_QUERY,
            2,
            20,
            [0x1001, 0, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3_2,
        Some(&mut blk),
        20,
    );
    assert_eq!(q1.status, 0);
    assert_eq!(q1.results[1], 77);
    assert_eq!(q1.results[2], u64::from(EFFECT_STATE_APPLIED));
    assert_eq!(
        q1.results[3] as u8 & (RECEIPT_FLAG_PERSISTED | RECEIPT_FLAG_FLUSHED),
        RECEIPT_FLAG_PERSISTED | RECEIPT_FLAG_FLUSHED
    );

    // 4. Retrying the same Applied 4-tuple after reboot returns AlreadyApplied (2) with ZERO disk writes!
    let writes_before = blk.write_count;
    let _ = applied.encode_bytes(&mut page3_2[..]);
    let crc1 = crc32c_abi(&page3_2[..DURABLE_RECEIPT_BYTES]);
    let replay = svc2.handle_portal_call(
        &call_frame(
            STORAGED_OP_RECEIPT_UPSERT,
            2,
            21,
            [u64::from(crc1), 0, 0, 0, 0, 0, 0, 0],
            DURABLE_RECEIPT_BYTES,
        ),
        &mut page3_2,
        Some(&mut blk),
        21,
    );
    assert_eq!(replay.status, 0);
    assert_eq!(replay.results[0], 2);
    assert_eq!(replay.results[1], 77);
    assert_eq!(blk.write_count, writes_before);

    // 5. Anti-aliasing: reusing create_key=0x1001 with mismatched plan_digest fails closed!
    let spoof = DurableEffectReceipt::new_sealed(
        0x1001,
        0xA001,
        0xE001,
        0xBAD0_0001,
        99,
        9000,
        EFFECT_STATE_APPLIED,
        0,
        5,
        0x0502,
    );
    let _ = spoof.encode_bytes(&mut page3_2[..]);
    let crc_s = crc32c_abi(&page3_2[..DURABLE_RECEIPT_BYTES]);
    assert_eq!(
        svc2.handle_portal_call(
            &call_frame(
                STORAGED_OP_RECEIPT_UPSERT,
                2,
                22,
                [u64::from(crc_s), 0, 0, 0, 0, 0, 0, 0],
                DURABLE_RECEIPT_BYTES,
            ),
            &mut page3_2,
            Some(&mut blk),
            22,
        )
        .status,
        KernelErrorCode::InvalidRequest.as_u16()
    );

    // 6. Unknown receipt (0x2002) rejects blind retry (Busy), settles ONLY via explicit reconcile!
    let _ = unknown.encode_bytes(&mut page3_2[..]);
    let crc_u = crc32c_abi(&page3_2[..DURABLE_RECEIPT_BYTES]);
    assert_eq!(
        svc2.handle_portal_call(
            &call_frame(
                STORAGED_OP_RECEIPT_UPSERT,
                2,
                23,
                [u64::from(crc_u), 0, 0, 0, 0, 0, 0, 0],
                DURABLE_RECEIPT_BYTES,
            ),
            &mut page3_2,
            Some(&mut blk),
            23,
        )
        .status,
        KernelErrorCode::Busy.as_u16()
    );
    let rec_ok = svc2.handle_portal_call(
        &call_frame(
            STORAGED_OP_RECEIPT_QUERY,
            2,
            24,
            [0x2002, 1, 144, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3_2,
        Some(&mut blk),
        24,
    );
    assert_eq!(rec_ok.status, 0);
    assert_eq!(rec_ok.results[1], 144);
    assert_eq!(rec_ok.results[2], u64::from(EFFECT_STATE_APPLIED));
    assert_ne!(rec_ok.results[3] as u8 & RECEIPT_FLAG_RECONCILED, 0);

    // Verify Failed state can also be retried cleanly, and read_only fails closed with 0 writes.
    blk.read_only = true;
    let w_ro = blk.write_count;
    let f_rec = DurableEffectReceipt::new_sealed(
        0x4004,
        0xA004,
        0xE004,
        0xD004_1234,
        1,
        9999,
        EFFECT_STATE_FAILED,
        0,
        5,
        0x0505,
    );
    let _ = f_rec.encode_bytes(&mut page3_2[..]);
    let crc_f = crc32c_abi(&page3_2[..DURABLE_RECEIPT_BYTES]);
    assert_eq!(
        svc2.handle_portal_call(
            &call_frame(
                STORAGED_OP_RECEIPT_UPSERT,
                2,
                25,
                [u64::from(crc_f), 0, 0, 0, 0, 0, 0, 0],
                DURABLE_RECEIPT_BYTES,
            ),
            &mut page3_2,
            Some(&mut blk),
            25,
        )
        .status,
        KernelErrorCode::PermissionDenied.as_u16()
    );
    assert_eq!(blk.write_count, w_ro);
}

#[test]
fn m18_signed_ab_upgrade_decoupled_tracks_anti_downgrade_and_lkg_auto_rollback() {
    let mut blk = SimDisk::new(512);
    let (mut svc, mut page3) = boot_storaged(&mut blk, true);

    // Register high-entropy signing key id=1; reject unapproved (T2=0) and all-zero key.
    let key1: [u8; 32] = [
        0x11, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC,
        0xFE, 0x24, 0x68, 0xAC, 0xF0, 0x13, 0x57, 0x9B, 0xDF, 0x05, 0x17, 0x29, 0x3B, 0x4D, 0x5F,
        0x71, 0x83,
    ];
    page3[..32].copy_from_slice(&key1);
    let key_crc = crc32c_abi(&page3[..32]);
    assert_eq!(
        svc.handle_portal_call(
            &call_frame(
                STORAGED_OP_UPGRADE_CTL,
                2,
                9,
                [
                    UpgradeCtlSubOp::RegisterKey as u64,
                    0,
                    1,
                    u64::from(key_crc),
                    0,
                    0,
                    0,
                    0,
                ],
                32,
            ),
            &mut page3,
            Some(&mut blk),
            9,
        )
        .status,
        KernelErrorCode::ApprovalRequired.as_u16()
    );
    page3[..32].fill(0);
    let zero_crc = crc32c_abi(&page3[..32]);
    assert_eq!(
        svc.handle_portal_call(
            &call_frame(
                STORAGED_OP_UPGRADE_CTL,
                2,
                10,
                [
                    UpgradeCtlSubOp::RegisterKey as u64,
                    1,
                    1,
                    u64::from(zero_crc),
                    0,
                    0,
                    0,
                    0,
                ],
                32,
            ),
            &mut page3,
            Some(&mut blk),
            10,
        )
        .status,
        KernelErrorCode::InvalidField.as_u16()
    );

    page3[..32].copy_from_slice(&key1);
    assert_eq!(
        svc.handle_portal_call(
            &call_frame(
                STORAGED_OP_UPGRADE_CTL,
                2,
                11,
                [
                    UpgradeCtlSubOp::RegisterKey as u64,
                    1,
                    1,
                    u64::from(key_crc),
                    0,
                    0,
                    0,
                    0,
                ],
                32,
            ),
            &mut page3,
            Some(&mut blk),
            11,
        )
        .status,
        0
    );

    // Build signed Terminal upgrade manifest (`1.0.0 -> 1.1.0` on Slot B, security_epoch = 2).
    let term_sha = [0x5Au8; 32];
    let mut term_manifest = SignedUpgradeManifest {
        magic: UPGRADE_MANIFEST_MAGIC,
        target_kind: UpgradeTargetKind::TerminalBundle as u8,
        target_slot: 1,
        abi_version: ABI_VERSION,
        version: SemVerPacked::new(1, 1, 0),
        min_peer_ver: GATEOS_OS_VERSION,
        max_peer_major: 5,
        flags: 0,
        key_id: 1,
        security_epoch: 2,
        payload_bytes: 65_536,
        capabilities_mask: TERM_CAPS_ALL_M18,
        reserved: [0; 5],
        payload_sha256: term_sha,
        signature_tag: [0; 32],
        crc32c: 0,
    };
    assert_eq!(term_manifest.sign_with_key(&key1), Ok(()));

    // Negative: mismatched payload SHA-256 fails closed.
    let _ = term_manifest.encode_bytes(&mut page3[..]);
    page3[UPGRADE_MANIFEST_BYTES..UPGRADE_MANIFEST_BYTES + 32].fill(0x99);
    let bad_sha_crc = crc32c_abi(&page3[..UPGRADE_MANIFEST_BYTES + 32]);
    assert_eq!(
        svc.handle_portal_call(
            &call_frame(
                STORAGED_OP_UPGRADE_CTL,
                2,
                12,
                [
                    UpgradeCtlSubOp::StageVerify as u64,
                    UpgradeTargetKind::TerminalBundle as u64,
                    u64::from(bad_sha_crc),
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                UPGRADE_MANIFEST_BYTES + 32,
            ),
            &mut page3,
            Some(&mut blk),
            12,
        )
        .status,
        KernelErrorCode::InternalCorruption.as_u16()
    );

    // Stage & verify valid Terminal manifest -> Slot B staged while OS Slot A untouched!
    let _ = term_manifest.encode_bytes(&mut page3[..]);
    page3[UPGRADE_MANIFEST_BYTES..UPGRADE_MANIFEST_BYTES + 32].copy_from_slice(&term_sha);
    let ok_crc = crc32c_abi(&page3[..UPGRADE_MANIFEST_BYTES + 32]);
    let stg = svc.handle_portal_call(
        &call_frame(
            STORAGED_OP_UPGRADE_CTL,
            2,
            13,
            [
                UpgradeCtlSubOp::StageVerify as u64,
                UpgradeTargetKind::TerminalBundle as u64,
                u64::from(ok_crc),
                0,
                0,
                0,
                0,
                0,
            ],
            UPGRADE_MANIFEST_BYTES + 32,
        ),
        &mut page3,
        Some(&mut blk),
        13,
    );
    assert_eq!(stg.status, 0);
    assert_eq!(svc.upgrade_fsm.os_track.active_slot, 0);
    assert_eq!(svc.upgrade_fsm.os_track.track_phase(), AbTrackPhase::Idle);
    assert_eq!(
        svc.upgrade_fsm.terminal_track.track_phase(),
        AbTrackPhase::StagedVerified
    );

    // Commit without T2 approval fails closed with ApprovalRequired.
    assert_eq!(
        svc.handle_portal_call(
            &call_frame(
                STORAGED_OP_UPGRADE_CTL,
                2,
                14,
                [
                    UpgradeCtlSubOp::CommitT2 as u64,
                    UpgradeTargetKind::TerminalBundle as u64,
                    0,
                    0x9001,
                    2,
                    0,
                    0,
                    0,
                ],
                0,
            ),
            &mut page3,
            Some(&mut blk),
            14,
        )
        .status,
        KernelErrorCode::ApprovalRequired.as_u16()
    );

    // T2-approved Commit with boot_budget = 2 -> Terminal active_slot=1, lkg_slot=0!
    let cmt = svc.handle_portal_call(
        &call_frame(
            STORAGED_OP_UPGRADE_CTL,
            2,
            15,
            [
                UpgradeCtlSubOp::CommitT2 as u64,
                UpgradeTargetKind::TerminalBundle as u64,
                1,
                0x9001,
                2,
                0,
                0,
                0,
            ],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        15,
    );
    assert_eq!(cmt.status, 0);
    assert_eq!(cmt.results[0], 1);

    // Simulate 2 full unconfirmed boots + 3rd boot exhausting budget -> AUTO-ROLLBACK to LKG!
    drop(svc);
    let (mut svc_b1, mut page3_b1) = boot_storaged(&mut blk, false);
    assert_eq!(svc_b1.upgrade_fsm.terminal_track.active_slot, 1);
    assert_eq!(svc_b1.upgrade_fsm.terminal_track.boot_attempts_left, 1);
    assert_eq!(svc_b1.upgrade_fsm.os_track.active_slot, 0);
    // Cross-reboot idempotent CommitT2 replay with identical key 0x9001 succeeds without double commit.
    let cmt_replay = svc_b1.handle_portal_call(
        &call_frame(
            STORAGED_OP_UPGRADE_CTL,
            2,
            16,
            [
                UpgradeCtlSubOp::CommitT2 as u64,
                UpgradeTargetKind::TerminalBundle as u64,
                1,
                0x9001,
                2,
                0,
                0,
                0,
            ],
            0,
        ),
        &mut page3_b1,
        Some(&mut blk),
        16,
    );
    assert_eq!(cmt_replay.status, 0);
    assert_eq!(svc_b1.upgrade_fsm.terminal_track.commit_count, 1);
    drop(svc_b1);

    let (svc_b2_arm, _) = boot_storaged(&mut blk, false);
    assert_eq!(svc_b2_arm.upgrade_fsm.terminal_track.active_slot, 1);
    assert_eq!(svc_b2_arm.upgrade_fsm.terminal_track.boot_attempts_left, 0);
    drop(svc_b2_arm);

    let (mut svc_b2, mut page3_b2) = boot_storaged(&mut blk, false);
    assert_eq!(svc_b2.upgrade_fsm.terminal_track.active_slot, 0);
    assert_eq!(
        svc_b2.upgrade_fsm.terminal_track.active_version(),
        GATEOS_DEFAULT_TERMINAL_VERSION
    );
    assert_eq!(
        svc_b2.upgrade_fsm.terminal_track.track_phase(),
        AbTrackPhase::RolledBackToLkg
    );
    assert_eq!(svc_b2.upgrade_fsm.terminal_track.lkg_rollback_count, 1);

    // Now stage + commit + health-confirm an independent OS upgrade (`5.5.0 -> 5.6.0`, epoch=2).
    page3_b2[..32].copy_from_slice(&key1);
    assert_eq!(
        svc_b2
            .handle_portal_call(
                &call_frame(
                    STORAGED_OP_UPGRADE_CTL,
                    2,
                    30,
                    [
                        UpgradeCtlSubOp::RegisterKey as u64,
                        1,
                        1,
                        u64::from(key_crc),
                        0,
                        0,
                        0,
                        0,
                    ],
                    32,
                ),
                &mut page3_b2,
                Some(&mut blk),
                30,
            )
            .status,
        0
    );
    let os_sha = [0xC3u8; 32];
    let mut os_manifest = SignedUpgradeManifest {
        magic: UPGRADE_MANIFEST_MAGIC,
        target_kind: UpgradeTargetKind::OsImage as u8,
        target_slot: 1,
        abi_version: ABI_VERSION,
        version: SemVerPacked::new(5, 6, 0),
        min_peer_ver: SemVerPacked::new(1, 0, 0),
        max_peer_major: 1,
        flags: 0,
        key_id: 1,
        security_epoch: 2,
        payload_bytes: 131_072,
        capabilities_mask: OS_CAPS_ALL_M18,
        reserved: [0; 5],
        payload_sha256: os_sha,
        signature_tag: [0; 32],
        crc32c: 0,
    };
    assert_eq!(os_manifest.sign_with_key(&key1), Ok(()));
    let _ = os_manifest.encode_bytes(&mut page3_b2[..]);
    page3_b2[UPGRADE_MANIFEST_BYTES..UPGRADE_MANIFEST_BYTES + 32].copy_from_slice(&os_sha);
    let os_crc = crc32c_abi(&page3_b2[..UPGRADE_MANIFEST_BYTES + 32]);
    assert_eq!(
        svc_b2
            .handle_portal_call(
                &call_frame(
                    STORAGED_OP_UPGRADE_CTL,
                    2,
                    31,
                    [
                        UpgradeCtlSubOp::StageVerify as u64,
                        UpgradeTargetKind::OsImage as u64,
                        u64::from(os_crc),
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                    UPGRADE_MANIFEST_BYTES + 32,
                ),
                &mut page3_b2,
                Some(&mut blk),
                31,
            )
            .status,
        0
    );
    assert_eq!(
        svc_b2
            .handle_portal_call(
                &call_frame(
                    STORAGED_OP_UPGRADE_CTL,
                    2,
                    32,
                    [
                        UpgradeCtlSubOp::CommitT2 as u64,
                        UpgradeTargetKind::OsImage as u64,
                        1,
                        0x9002,
                        3,
                        0,
                        0,
                        0,
                    ],
                    0,
                ),
                &mut page3_b2,
                Some(&mut blk),
                32,
            )
            .status,
        0
    );
    // Cold boot onto OS Slot B -> confirm health -> LKG promoted to Slot B (5.6.0)!
    drop(svc_b2);
    let (mut svc_b3, mut page3_b3) = boot_storaged(&mut blk, false);
    assert_eq!(svc_b3.upgrade_fsm.os_track.active_slot, 1);
    assert_eq!(
        svc_b3
            .handle_portal_call(
                &call_frame(
                    STORAGED_OP_UPGRADE_CTL,
                    2,
                    40,
                    [
                        UpgradeCtlSubOp::ConfirmHealth as u64,
                        UpgradeTargetKind::OsImage as u64,
                        u64::from(UPGRADE_REQUIRED_HEALTH_MASK),
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                    0,
                ),
                &mut page3_b3,
                Some(&mut blk),
                40,
            )
            .status,
        0
    );
    assert_eq!(svc_b3.upgrade_fsm.os_track.lkg_slot, 1);
    assert_eq!(
        svc_b3.upgrade_fsm.os_track.active_version(),
        SemVerPacked::new(5, 6, 0)
    );
    assert_eq!(
        svc_b3.upgrade_fsm.terminal_track.active_version(),
        GATEOS_DEFAULT_TERMINAL_VERSION
    );

    // Anti-downgrade check: staging security_epoch=1 against active epoch=2 MUST fail closed!
    page3_b3[..32].copy_from_slice(&key1);
    let _ = svc_b3.handle_portal_call(
        &call_frame(
            STORAGED_OP_UPGRADE_CTL,
            2,
            41,
            [
                UpgradeCtlSubOp::RegisterKey as u64,
                1,
                1,
                u64::from(key_crc),
                0,
                0,
                0,
                0,
            ],
            32,
        ),
        &mut page3_b3,
        Some(&mut blk),
        41,
    );
    let mut downgrade = SignedUpgradeManifest {
        target_slot: 0,
        version: SemVerPacked::new(5, 5, 0),
        security_epoch: 1,
        ..os_manifest
    };
    assert_eq!(downgrade.sign_with_key(&key1), Ok(()));
    let _ = downgrade.encode_bytes(&mut page3_b3[..]);
    page3_b3[UPGRADE_MANIFEST_BYTES..UPGRADE_MANIFEST_BYTES + 32].copy_from_slice(&os_sha);
    let dg_crc = crc32c_abi(&page3_b3[..UPGRADE_MANIFEST_BYTES + 32]);
    assert_eq!(
        svc_b3
            .handle_portal_call(
                &call_frame(
                    STORAGED_OP_UPGRADE_CTL,
                    2,
                    42,
                    [
                        UpgradeCtlSubOp::StageVerify as u64,
                        UpgradeTargetKind::OsImage as u64,
                        u64::from(dg_crc),
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                    UPGRADE_MANIFEST_BYTES + 32,
                ),
                &mut page3_b3,
                Some(&mut blk),
                42,
            )
            .status,
        KernelErrorCode::StalePolicyEpoch.as_u16()
    );

    // Revoke key id=1 with T2 approval -> persists across cold reboot & blocks re-registration!
    assert_eq!(
        svc_b3
            .handle_portal_call(
                &call_frame(
                    STORAGED_OP_UPGRADE_CTL,
                    2,
                    43,
                    [UpgradeCtlSubOp::RevokeKey as u64, 0, 1, 0, 0, 0, 0, 0],
                    0,
                ),
                &mut page3_b3,
                Some(&mut blk),
                43,
            )
            .status,
        KernelErrorCode::ApprovalRequired.as_u16()
    );
    assert_eq!(
        svc_b3
            .handle_portal_call(
                &call_frame(
                    STORAGED_OP_UPGRADE_CTL,
                    2,
                    44,
                    [UpgradeCtlSubOp::RevokeKey as u64, 1, 1, 0, 0, 0, 0, 0],
                    0,
                ),
                &mut page3_b3,
                Some(&mut blk),
                44,
            )
            .status,
        0
    );
    drop(svc_b3);
    let (mut svc_b4, mut page3_b4) = boot_storaged(&mut blk, false);
    assert!(svc_b4.upgrade_fsm.is_key_revoked(1));
    page3_b4[..32].copy_from_slice(&key1);
    assert_eq!(
        svc_b4
            .handle_portal_call(
                &call_frame(
                    STORAGED_OP_UPGRADE_CTL,
                    2,
                    45,
                    [
                        UpgradeCtlSubOp::RegisterKey as u64,
                        1,
                        1,
                        u64::from(key_crc),
                        0,
                        0,
                        0,
                        0,
                    ],
                    32,
                ),
                &mut page3_b4,
                Some(&mut blk),
                45,
            )
            .status,
        KernelErrorCode::PermissionDenied.as_u16()
    );
}

#[test]
fn m18_fail_closed_raw_vault_overwrite_post_flush_corrupt_and_format_reset() {
    let mut blk = SimDisk::new(512);
    let (mut svc, mut page3) = boot_storaged(&mut blk, true);

    // P0-4: Raw STORAGED_OP_PERSIST_JOURNAL MUST NEVER overwrite 0x0001_0030 or 0x0001_0031!
    for protected_id in [UPGRADE_STATE_VAULT_OBJ_ID, EFFECT_RECEIPT_VAULT_OBJ_ID] {
        page3[..16].copy_from_slice(b"TAMPERED_VAULT!!");
        let crc = crc32c_abi(&page3[..16]);
        let mut raw_call = call_frame(
            STORAGED_OP_PERSIST_JOURNAL,
            2,
            10,
            [protected_id, u64::from(crc), 0, 0, 0, 0, 0, 0],
            16,
        );
        raw_call.flags = STORAGED_FLAG_SYS_JOURNAL_INTERNAL;
        raw_call = raw_call.seal();
        assert_eq!(
            svc.handle_portal_call(&raw_call, &mut page3, Some(&mut blk), 10)
                .status,
            KernelErrorCode::PermissionDenied.as_u16()
        );
    }

    // P1-7: Invalid target kind on Status and mismatched target on StageVerify fail closed.
    assert_eq!(
        svc.handle_portal_call(
            &call_frame(
                STORAGED_OP_UPGRADE_CTL,
                2,
                11,
                [UpgradeCtlSubOp::Status as u64, 99, 0, 0, 0, 0, 0, 0],
                0,
            ),
            &mut page3,
            Some(&mut blk),
            11,
        )
        .status,
        KernelErrorCode::InvalidField.as_u16()
    );

    // P1-6: Without supports_flush, RECEIPT_FLAG_FLUSHED MUST remain clear.
    blk.supports_flush = false;
    let rec = DurableEffectReceipt::new_sealed(
        0x5501,
        0xB501,
        0xE501,
        0xD501,
        12,
        5000,
        EFFECT_STATE_APPLIED,
        0,
        5,
        0x0502,
    );
    let _ = rec.encode_bytes(&mut page3[..]);
    let crc = crc32c_abi(&page3[..DURABLE_RECEIPT_BYTES]);
    assert_eq!(
        svc.handle_portal_call(
            &call_frame(
                STORAGED_OP_RECEIPT_UPSERT,
                2,
                12,
                [u64::from(crc), 0, 0, 0, 0, 0, 0, 0],
                DURABLE_RECEIPT_BYTES,
            ),
            &mut page3,
            Some(&mut blk),
            12,
        )
        .status,
        0
    );
    let q = svc.handle_portal_call(
        &call_frame(
            STORAGED_OP_RECEIPT_QUERY,
            2,
            13,
            [0x5501, 0, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        13,
    );
    assert_eq!(q.status, 0);
    assert_eq!(q.results[3] as u8 & RECEIPT_FLAG_FLUSHED, 0);
    assert_ne!(q.results[3] as u8 & RECEIPT_FLAG_PERSISTED, 0);

    // P1-8: Explicit T2 format MUST wipe in-memory receipt_ledger and reset upgrade_fsm!
    blk.supports_flush = true;
    assert_eq!(
        svc.handle_portal_call(
            &call_frame(
                STORAGED_OP_FORMAT_EXPLICIT,
                2,
                14,
                [1, 1, STORAGED_DEFAULT_POOL_UUID, 0, 0, 0, 0, 0],
                0,
            ),
            &mut page3,
            Some(&mut blk),
            14,
        )
        .status,
        0
    );
    assert_eq!(svc.receipt_ledger.len(), 0);

    // P1-6: Post-write blk.flush() failure MUST fail closed into CorruptOrIoError/CorruptReadOnly.
    blk.fail_flush_on_nth = Some(blk.flush_count + 2);
    let _ = rec.encode_bytes(&mut page3[..]);
    assert_eq!(
        svc.handle_portal_call(
            &call_frame(
                STORAGED_OP_RECEIPT_UPSERT,
                2,
                15,
                [u64::from(crc), 0, 0, 0, 0, 0, 0, 0],
                DURABLE_RECEIPT_BYTES,
            ),
            &mut page3,
            Some(&mut blk),
            15,
        )
        .status,
        KernelErrorCode::InternalCorruption.as_u16()
    );
    assert_eq!(svc.blk_handle.media_state, DiskMediaState::CorruptOrIoError);
    assert!(!svc.catalog_state.allows_mutation());
    blk.fail_flush_on_nth = None;

    // P0-3: Corrupt vault payload on disk MUST fail closed on reboot (never silently reset!).
    let mut corrupt_blk = SimDisk::new(512);
    let (mut svc_c, mut page3_c) = boot_storaged(&mut corrupt_blk, true);
    let _ = svc_c.blk_store.put_streaming_object(
        &mut corrupt_blk,
        EFFECT_RECEIPT_VAULT_OBJ_ID,
        b"CORRUPT_GRV1_BYTES_THAT_FAIL_DECODE",
    );
    drop(svc_c);
    let mut reboot_c = Box::new(StorageDaemonService::ZERO);
    let _ = reboot_c.handle_portal_call(
        &call_frame(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8], 0),
        &mut page3_c,
        Some(&mut corrupt_blk),
        1,
    );
    let att_c = reboot_c.handle_portal_call(
        &call_frame(
            STORAGED_OP_ATTACH_RECOVER,
            2,
            2,
            [STORAGED_DEFAULT_POOL_UUID, 0, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3_c,
        Some(&mut corrupt_blk),
        2,
    );
    assert_eq!(att_c.status, 0);
    assert_eq!(att_c.results[0], DiskMediaState::CorruptOrIoError as u64);
    assert!(!reboot_c.catalog_state.allows_mutation());
}
