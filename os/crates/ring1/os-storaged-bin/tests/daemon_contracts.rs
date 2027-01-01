//! Contract tests for isolated Ring 1 Storage Daemon (`os-storaged-bin`):
//! single-writer generation gating, strict `DiskMediaState` recovery guardrails,
//! RO zero-write mounts, RW flush error propagation, full 48 B target path collision defense,
//! and TOCTOU-free Page 3 `copy_stable_payload` CRC verification.

use os_abi::block_abi::{BlockGeometry, BlockTransportPort};
use os_abi::codec::{crc32c_abi, write_bytes};
use os_abi::constants::KERN_DAEMON_PORTAL_PAYLOAD_BYTES;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_STORAGED,
    DIAG_SELFCHECK_SENTINEL_OBJ_ID, DaemonCallFrame, STORAGED_FLAG_REQUIRE_RW_MOUNT,
    STORAGED_FLAG_SYS_JOURNAL_INTERNAL, STORAGED_OP_ATTACH_RECOVER, STORAGED_OP_CREATE_ENTRY,
    STORAGED_OP_FLUSH_SYNC, STORAGED_OP_FORMAT_EXPLICIT, STORAGED_OP_MOUNT_COMMIT,
    STORAGED_OP_MOUNT_PREVIEW, STORAGED_OP_PERSIST_JOURNAL, STORAGED_OP_QUERY_DIGEST,
    STORAGED_OP_STAT_MEDIA, STORAGED_OP_UNMOUNT,
};
use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::StorageEntryKind;
use os_storaged_bin::{
    DiskMediaState, STORAGED_CATALOG_JOURNAL_OBJ_ID, STORAGED_DEFAULT_POOL_UUID,
    StorageDaemonDigest, StorageDaemonService,
};
use os_svc_storage::catalog_journal::CATALOG_JOURNAL_RETIRED_MAGIC;
use os_svc_storage::{CATALOG_ROOT_ENTRY_ID, CatalogRecoveryState};

struct MockBlockDevice {
    sectors: Vec<[u8; 512]>,
    write_count: u32,
    flush_count: u32,
    fail_flush: bool,
    read_only: bool,
}

impl MockBlockDevice {
    fn new(num_sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; num_sectors],
            write_count: 0,
            flush_count: 0,
            fail_flush: false,
            read_only: false,
        }
    }
}

impl BlockTransportPort for MockBlockDevice {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: 512,
            total_sectors: self.sectors.len() as u64,
            supports_flush: true,
            read_only: self.read_only,
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        let count = dst.len() / 512;
        for i in 0..count {
            let idx = (lba as usize) + i;
            let src = self.sectors.get(idx).ok_or(KernelErrorCode::Overrun)?;
            dst[i * 512..(i + 1) * 512].copy_from_slice(src);
        }
        Ok(())
    }

    fn write_sectors(
        &mut self,
        lba: u64,
        src: &[u8],
        flush_fua: bool,
    ) -> Result<(), KernelErrorCode> {
        let count = src.len() / 512;
        for i in 0..count {
            let idx = (lba as usize) + i;
            let dst = self.sectors.get_mut(idx).ok_or(KernelErrorCode::Overrun)?;
            dst.copy_from_slice(&src[i * 512..(i + 1) * 512]);
        }
        self.write_count += 1;
        if flush_fua {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        self.flush_count += 1;
        if self.fail_flush {
            return Err(KernelErrorCode::InternalCorruption);
        }
        Ok(())
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

fn make_call(op: u16, write_gen: u32, seq: u32, args: [u64; 8], plen: usize) -> DaemonCallFrame {
    let mut c = DaemonCallFrame::empty();
    c.service_kind = DAEMON_SERVICE_STORAGED;
    c.op_code = op;
    c.write_gen = write_gen;
    c.req_seq = seq;
    c.payload_len = plen as u32;
    c.args = args;
    c.seal()
}

#[test]
fn storaged_service_tracks_entries_growth_and_serializes_journal() {
    let mut svc = Box::new(StorageDaemonService::ZERO);
    assert!(!svc.initialized);
    assert_eq!(svc.blk_handle.media_state, DiskMediaState::Detached);
    svc.init_zeroed(STORAGED_DEFAULT_POOL_UUID);
    assert!(svc.initialized);

    let before = svc.health_digest();
    assert!(before.catalog_live_entries >= 1);

    let eid = svc.create_entry_tracked(
        CATALOG_ROOT_ENTRY_ID,
        "telemetry.bin",
        StorageEntryKind::Object,
        4096,
        10,
    );
    assert!(eid.is_ok());
    svc.step_tick(11);

    let after = svc.health_digest();
    assert_eq!(after.catalog_live_entries, before.catalog_live_entries + 1);
    assert_eq!(after.service_ticks, 1);
    assert_eq!(
        StorageDaemonDigest::from_le_bytes(&after.to_le_bytes()),
        after
    );

    assert!(
        svc.create_entry_tracked(CATALOG_ROOT_ENTRY_ID, "", StorageEntryKind::Object, 1, 12)
            .is_err()
    );

    let mut journal = [0u8; 4096];
    let written = svc.serialize_journal(&mut journal);
    assert!(matches!(written, Ok(n) if n > 0));
}

#[test]
fn storaged_portal_enforces_single_writer_gen_media_guardrails_and_reboot_persistence() {
    let mut blk = MockBlockDevice::new(512);
    let mut page3 = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);
    let mut svc = Box::new(StorageDaemonService::ZERO);

    // 1. Ping before activation succeeds; media is strictly Detached.
    let rep = svc.handle_portal_call(
        &make_call(DAEMON_OP_PING, 0, 1, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        1,
    );
    assert!(rep.validate(DAEMON_SERVICE_STORAGED).is_ok());
    assert_eq!(rep.status, 0);
    assert_eq!(rep.results[0], DiskMediaState::Detached as u64);

    // 2. Activate write_gen = 2; stale write_gen = 1 MUST be rejected with InvalidGeneration.
    let rep = svc.handle_portal_call(
        &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 2, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        2,
    );
    assert_eq!(rep.status, 0);
    let stale = svc.handle_portal_call(
        &make_call(STORAGED_OP_FLUSH_SYNC, 1, 3, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        3,
    );
    assert_eq!(stale.status, KernelErrorCode::InvalidGeneration.as_u16());

    // 3. Cold attach on blank disk with allow_format_blank=0 MUST NOT implicitly format!
    let rep = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_ATTACH_RECOVER,
            2,
            4,
            [STORAGED_DEFAULT_POOL_UUID, 0, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        4,
    );
    assert_eq!(rep.status, 0);
    assert_eq!(rep.results[0], DiskMediaState::BlankUninitialized as u64);
    assert_eq!(blk.write_count, 0);

    // 4. Attempting durable write on BlankUninitialized media fails closed.
    let wfail = svc.handle_portal_call(
        &make_call(STORAGED_OP_PERSIST_JOURNAL, 2, 5, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        5,
    );
    assert_eq!(wfail.status, KernelErrorCode::PermissionDenied.as_u16());
    assert_eq!(blk.write_count, 0);

    // 5. Explicit allow_format_blank=1 on verified blank disk formats & transitions to Recovered.
    let rep = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_ATTACH_RECOVER,
            2,
            6,
            [STORAGED_DEFAULT_POOL_UUID, 1, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        6,
    );
    assert_eq!(rep.status, 0);
    assert_eq!(rep.results[0], DiskMediaState::Recovered as u64);

    // 6. Durable system metadata object write with TOCTOU CRC check & readback after simulated cold reboot.
    let sentinel = b"GATEOS_M2_STORAGED_CUTOVER_V1";
    let _ = write_bytes(&mut *page3, 0, sentinel);
    let bad_crc = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_PERSIST_JOURNAL,
            2,
            7,
            [
                DIAG_SELFCHECK_SENTINEL_OBJ_ID,
                u64::from(crc32c_abi(sentinel) ^ 1),
                0,
                0,
                0,
                0,
                0,
                0,
            ],
            sentinel.len(),
        ),
        &mut page3,
        Some(&mut blk),
        7,
    );
    assert_eq!(bad_crc.status, KernelErrorCode::InvalidCrc.as_u16());

    let ok_w = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_PERSIST_JOURNAL,
            2,
            8,
            [
                DIAG_SELFCHECK_SENTINEL_OBJ_ID,
                u64::from(crc32c_abi(sentinel)),
                0,
                0,
                0,
                0,
                0,
                0,
            ],
            sentinel.len(),
        ),
        &mut page3,
        Some(&mut blk),
        8,
    );
    assert_eq!(ok_w.status, 0);

    // Omitting STORAGED_FLAG_REQUIRE_RW_MOUNT on a user object (0x2029) MUST STILL fail closed!
    let _ = write_bytes(&mut *page3, 0, sentinel);
    let bypass_attempt = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_PERSIST_JOURNAL,
            2,
            9,
            [0x2029, u64::from(crc32c_abi(sentinel)), 0, 0, 0, 0, 0, 0],
            sentinel.len(),
        ),
        &mut page3,
        Some(&mut blk),
        9,
    );
    assert_eq!(
        bypass_attempt.status,
        KernelErrorCode::InvalidField.as_u16()
    );

    // Spoofing STORAGED_FLAG_SYS_JOURNAL_INTERNAL on a user object MUST fail with PermissionDenied!
    let mut spoof = make_call(
        STORAGED_OP_PERSIST_JOURNAL,
        2,
        10,
        [0x2029, u64::from(crc32c_abi(sentinel)), 0, 0, 0, 0, 0, 0],
        sentinel.len(),
    );
    spoof.flags = STORAGED_FLAG_SYS_JOURNAL_INTERNAL;
    let spoof_rep = svc.handle_portal_call(&spoof.seal(), &mut page3, Some(&mut blk), 10);
    assert_eq!(spoof_rep.status, KernelErrorCode::PermissionDenied.as_u16());

    // Simulate fresh cold-boot StorageDaemonService instance recovering existing media (allow_format_blank=0).
    let mut rebooted = Box::new(StorageDaemonService::ZERO);
    let _ = rebooted.handle_portal_call(
        &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        20,
    );
    let rec = rebooted.handle_portal_call(
        &make_call(
            STORAGED_OP_ATTACH_RECOVER,
            2,
            2,
            [STORAGED_DEFAULT_POOL_UUID, 0, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        21,
    );
    assert_eq!(rec.status, 0);
    assert_eq!(rec.results[0], DiskMediaState::Recovered as u64);

    let read_rep = rebooted.handle_portal_call(
        &make_call(
            STORAGED_OP_STAT_MEDIA,
            2,
            3,
            [DIAG_SELFCHECK_SENTINEL_OBJ_ID, 0, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        22,
    );
    assert_eq!(read_rep.status, 0);
    assert_eq!(read_rep.payload_len as usize, sentinel.len());
    assert_eq!(&page3[..sentinel.len()], sentinel);

    // 7. Non-empty corrupt disk MUST NEVER be formatted even when allow_format_blank=1.
    let mut corrupt_blk = MockBlockDevice::new(512);
    corrupt_blk.sectors[0][0] = 0xAA;
    let mut svc_corrupt = Box::new(StorageDaemonService::ZERO);
    let _ = svc_corrupt.handle_portal_call(
        &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8], 0),
        &mut page3,
        Some(&mut corrupt_blk),
        30,
    );
    let crep = svc_corrupt.handle_portal_call(
        &make_call(
            STORAGED_OP_ATTACH_RECOVER,
            2,
            2,
            [STORAGED_DEFAULT_POOL_UUID, 1, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut corrupt_blk),
        31,
    );
    assert_eq!(crep.status, 0);
    assert_eq!(crep.results[0], DiskMediaState::CorruptOrIoError as u64);
    assert_eq!(corrupt_blk.write_count, 0);
}

#[test]
fn storaged_mount_guardrails_enforce_ro_zero_write_rw_flush_error_and_exact_path() {
    let mut blk = MockBlockDevice::new(512);
    let mut page3 = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);
    let mut svc = Box::new(StorageDaemonService::ZERO);

    let _ = svc.handle_portal_call(
        &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        1,
    );
    let _ = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_ATTACH_RECOVER,
            2,
            2,
            [STORAGED_DEFAULT_POOL_UUID, 1, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        2,
    );

    // 1. RO mount + RO unmount performs ZERO block writes and ZERO flushes.
    let writes_before = blk.write_count;
    let flushes_before = blk.flush_count;
    let path_ro = b"/mnt/ro-audit";
    let _ = write_bytes(&mut *page3, 0, path_ro);
    let mro = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_MOUNT_COMMIT,
            2,
            3,
            [1, 100, 0, 1, u64::from(crc32c_abi(path_ro)), 0, 0, 0],
            path_ro.len(),
        ),
        &mut page3,
        Some(&mut blk),
        3,
    );
    assert_eq!(mro.status, 0);

    // Colliding target_ns_id=100 with DIFFERENT target path MUST fail unmount (48 B exact path check).
    let wrong_path = b"/mnt/ro-other";
    let _ = write_bytes(&mut *page3, 0, wrong_path);
    let um_wrong = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_UNMOUNT,
            2,
            4,
            [100, 1, 0, u64::from(crc32c_abi(wrong_path)), 0, 0, 0, 0],
            wrong_path.len(),
        ),
        &mut page3,
        Some(&mut blk),
        4,
    );
    assert_eq!(um_wrong.status, KernelErrorCode::ResourceNotFound.as_u16());

    let _ = write_bytes(&mut *page3, 0, path_ro);
    let um_ro = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_UNMOUNT,
            2,
            5,
            [100, 1, 0, u64::from(crc32c_abi(path_ro)), 0, 0, 0, 0],
            path_ro.len(),
        ),
        &mut page3,
        Some(&mut blk),
        5,
    );
    assert_eq!(um_ro.status, 0);
    assert_eq!(blk.write_count, writes_before);
    assert_eq!(blk.flush_count, flushes_before);

    // 2. RW mount commit requires rw_approved; RW unmount MUST propagate real blk.flush() failure!
    let path_rw = b"/mnt/rw-data";
    let _ = write_bytes(&mut *page3, 0, path_rw);
    let denied_rw = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_MOUNT_COMMIT,
            2,
            6,
            [1, 200, 1, 1, u64::from(crc32c_abi(path_rw)), 0, 0, 0],
            path_rw.len(),
        ),
        &mut page3,
        Some(&mut blk),
        6,
    );
    assert_eq!(denied_rw.status, KernelErrorCode::ApprovalRequired.as_u16());

    let ok_rw = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_MOUNT_COMMIT,
            2,
            7,
            [
                1,
                200,
                1,
                1 | (1u64 << 32),
                u64::from(crc32c_abi(path_rw)),
                0,
                0,
                0,
            ],
            path_rw.len(),
        ),
        &mut page3,
        Some(&mut blk),
        7,
    );
    assert_eq!(ok_rw.status, 0);

    blk.fail_flush = true;
    let _ = write_bytes(&mut *page3, 0, path_rw);
    let um_rw_fail = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_UNMOUNT,
            2,
            8,
            [200, 1, 0, u64::from(crc32c_abi(path_rw)), 0, 0, 0, 0],
            path_rw.len(),
        ),
        &mut page3,
        Some(&mut blk),
        8,
    );
    assert_eq!(
        um_rw_fail.status,
        KernelErrorCode::InternalCorruption.as_u16()
    );
    assert_eq!(
        svc.last_flush_err,
        KernelErrorCode::InternalCorruption.as_u16()
    );
    // Failed hardware flush MUST leave the RW mount intact so caller can retry safely!
    assert_eq!(svc.volumes.active_mount_count(), 1);
    blk.fail_flush = false;
    let _ = write_bytes(&mut *page3, 0, path_rw);
    let um_rw_retry = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_UNMOUNT,
            2,
            80,
            [200, 1, 0, u64::from(crc32c_abi(path_rw)), 0, 0, 0, 0],
            path_rw.len(),
        ),
        &mut page3,
        Some(&mut blk),
        80,
    );
    assert_eq!(um_rw_retry.status, 0);
    assert_eq!(svc.volumes.active_mount_count(), 0);
    assert_eq!(svc.last_flush_err, 0);

    // 3. Freeze rejects subsequent mutations while still allowing digest query.
    let fr = svc.handle_portal_call(
        &make_call(DAEMON_OP_FREEZE_AND_DRAIN, 2, 9, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        9,
    );
    assert_eq!(fr.status, 0);
    let name = b"blocked.obj";
    let _ = write_bytes(&mut *page3, 0, name);
    let blocked = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_CREATE_ENTRY,
            2,
            10,
            [
                CATALOG_ROOT_ENTRY_ID,
                1,
                128,
                u64::from(crc32c_abi(name)),
                0,
                0,
                0,
                0,
            ],
            name.len(),
        ),
        &mut page3,
        Some(&mut blk),
        10,
    );
    assert_eq!(blocked.status, KernelErrorCode::BackpressureFull.as_u16());
    let q = svc.handle_portal_call(
        &make_call(STORAGED_OP_QUERY_DIGEST, 2, 11, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        11,
    );
    assert_eq!(q.status, 0);
}

#[test]
fn storaged_strict_mount_plan_digest_rw_write_guard_and_explicit_format() {
    let mut blk = MockBlockDevice::new(512);
    let mut page3 = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);
    let mut svc = Box::new(StorageDaemonService::ZERO);

    let _ = svc.handle_portal_call(
        &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        1,
    );
    // 1. Explicit format rejects zero vol_id and requires T2 approval flag (args[1] != 0).
    let fmt_zero_vol = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_FORMAT_EXPLICIT,
            2,
            20,
            [0, 1, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        20,
    );
    assert_eq!(fmt_zero_vol.status, KernelErrorCode::InvalidField.as_u16());
    let fmt_denied = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_FORMAT_EXPLICIT,
            2,
            2,
            [1, 0, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        2,
    );
    assert_eq!(
        fmt_denied.status,
        KernelErrorCode::ApprovalRequired.as_u16()
    );
    assert_eq!(blk.write_count, 0);

    let fmt_ok = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_FORMAT_EXPLICIT,
            2,
            3,
            [1, 1, STORAGED_DEFAULT_POOL_UUID, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        3,
    );
    assert_eq!(fmt_ok.status, 0);
    assert!(fmt_ok.results[0] >= 1);

    // 2. Preview mount returns non-zero plan_digest_u64; commit rejects mismatched digest.
    let path_ro = b"/mnt/ro-strict";
    let _ = write_bytes(&mut *page3, 0, path_ro);
    let prev = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_MOUNT_PREVIEW,
            2,
            4,
            [1, 300, 0, 7, u64::from(crc32c_abi(path_ro)), 0, 0, 0],
            path_ro.len(),
        ),
        &mut page3,
        Some(&mut blk),
        4,
    );
    assert_eq!(prev.status, 0);
    let digest = prev.results[2];
    assert_ne!(digest, 0);

    let bad_commit = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_MOUNT_COMMIT,
            2,
            5,
            [
                1,
                300,
                0,
                7,
                u64::from(crc32c_abi(path_ro)),
                digest ^ 1,
                0,
                0,
            ],
            path_ro.len(),
        ),
        &mut page3,
        Some(&mut blk),
        5,
    );
    assert_eq!(
        bad_commit.status,
        KernelErrorCode::StalePolicyEpoch.as_u16()
    );

    let ok_ro = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_MOUNT_COMMIT,
            2,
            6,
            [1, 300, 0, 7, u64::from(crc32c_abi(path_ro)), digest, 0, 0],
            path_ro.len(),
        ),
        &mut page3,
        Some(&mut blk),
        6,
    );
    assert_eq!(ok_ro.status, 0);

    // 3. Per-write RW mount guard denies mutations while only RO mounted (0 disk writes!).
    let writes_before = blk.write_count;
    let payload = b"STRICT_RW_GUARD_TEST";
    let _ = write_bytes(&mut *page3, 0, payload);
    let mut w_ro = make_call(
        STORAGED_OP_PERSIST_JOURNAL,
        2,
        7,
        [0x3001, u64::from(crc32c_abi(payload)), 1, 7, 0, 0, 0, 0],
        payload.len(),
    );
    w_ro.flags = STORAGED_FLAG_REQUIRE_RW_MOUNT;
    let w_ro_rep = svc.handle_portal_call(&w_ro.seal(), &mut page3, Some(&mut blk), 7);
    assert_eq!(w_ro_rep.status, KernelErrorCode::PermissionDenied.as_u16());
    assert_eq!(blk.write_count, writes_before);

    // 4. Commit RW mount -> RW-guarded write now succeeds -> explicit format bumps gen & drains mounts.
    let path_rw = b"/mnt/rw-strict";
    let _ = write_bytes(&mut *page3, 0, path_rw);
    let ok_rw = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_MOUNT_COMMIT,
            2,
            8,
            [
                1,
                301,
                1,
                7 | (1u64 << 32),
                u64::from(crc32c_abi(path_rw)),
                0,
                0,
                0,
            ],
            path_rw.len(),
        ),
        &mut page3,
        Some(&mut blk),
        8,
    );
    assert_eq!(ok_rw.status, 0);

    let _ = write_bytes(&mut *page3, 0, payload);
    let mut w_rw = make_call(
        STORAGED_OP_PERSIST_JOURNAL,
        2,
        9,
        [0x3001, u64::from(crc32c_abi(payload)), 1, 7, 0, 0, 0, 0],
        payload.len(),
    );
    w_rw.flags = STORAGED_FLAG_REQUIRE_RW_MOUNT;
    let w_rw_rep = svc.handle_portal_call(&w_rw.seal(), &mut page3, Some(&mut blk), 9);
    assert_eq!(w_rw_rep.status, 0);
    assert!(blk.write_count > writes_before);

    let fmt_bump = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_FORMAT_EXPLICIT,
            2,
            10,
            [1, 1, STORAGED_DEFAULT_POOL_UUID, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        10,
    );
    assert_eq!(fmt_bump.status, 0);
    assert!(fmt_bump.results[0] >= 2);
    assert_eq!(svc.volumes.active_mount_count(), 0);
}

#[test]
fn storaged_ro_snapshot_rpc_preserves_pinned_generation_across_overwrites() {
    use os_abi::daemon_portal::{STORAGED_OP_SNAPSHOT_CREATE, STORAGED_OP_SNAPSHOT_READ};

    let mut svc = Box::new(StorageDaemonService::ZERO);
    let mut blk = MockBlockDevice::new(512);
    let mut page3 = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);

    assert_eq!(
        svc.handle_portal_call(
            &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8], 0),
            &mut page3,
            Some(&mut blk),
            1,
        )
        .status,
        0
    );
    assert_eq!(
        svc.handle_portal_call(
            &make_call(
                STORAGED_OP_ATTACH_RECOVER,
                2,
                2,
                [STORAGED_DEFAULT_POOL_UUID, 1, 0, 0, 0, 0, 0, 0],
                0,
            ),
            &mut page3,
            Some(&mut blk),
            2,
        )
        .status,
        0
    );

    // Commit an authorized RW mount for session 9 before writing user object 0x4042.
    let path_rw = b"/mnt/snap-rw";
    let _ = write_bytes(&mut *page3, 0, path_rw);
    assert_eq!(
        svc.handle_portal_call(
            &make_call(
                STORAGED_OP_MOUNT_COMMIT,
                2,
                20,
                [
                    1,
                    401,
                    1,
                    9 | (1u64 << 32),
                    u64::from(crc32c_abi(path_rw)),
                    0,
                    0,
                    0,
                ],
                path_rw.len(),
            ),
            &mut page3,
            Some(&mut blk),
            2,
        )
        .status,
        0
    );

    let v1 = b"SNAPSHOT_V1_IMMUTABLE";
    let _ = write_bytes(&mut *page3, 0, v1);
    assert_eq!(
        svc.handle_portal_call(
            &make_call(
                STORAGED_OP_PERSIST_JOURNAL,
                2,
                3,
                [0x4042, u64::from(crc32c_abi(v1)), 1, 9, 0, 0, 0, 0],
                v1.len(),
            ),
            &mut page3,
            Some(&mut blk),
            3,
        )
        .status,
        0
    );

    let snap = svc.handle_portal_call(
        &make_call(STORAGED_OP_SNAPSHOT_CREATE, 2, 4, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        4,
    );
    assert_eq!(snap.status, 0);
    let snap_id = snap.results[0];
    assert_eq!(snap_id, 1);

    let v2 = b"SNAPSHOT_V2_OVERWRITE";
    let _ = write_bytes(&mut *page3, 0, v2);
    assert_eq!(
        svc.handle_portal_call(
            &make_call(
                STORAGED_OP_PERSIST_JOURNAL,
                2,
                5,
                [0x4042, u64::from(crc32c_abi(v2)), 1, 9, 0, 0, 0, 0],
                v2.len(),
            ),
            &mut page3,
            Some(&mut blk),
            5,
        )
        .status,
        0
    );

    let rd_snap = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_SNAPSHOT_READ,
            2,
            6,
            [snap_id, 0x4042, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        6,
    );
    assert_eq!(rd_snap.status, 0);
    assert_eq!(rd_snap.payload_len as usize, v1.len());
    assert_eq!(&page3[..v1.len()], v1);

    let rd_live = svc.handle_portal_call(
        &make_call(
            STORAGED_OP_STAT_MEDIA,
            2,
            7,
            [0x4042, 0, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        7,
    );
    assert_eq!(rd_live.status, 0);
    assert_eq!(&page3[..v2.len()], v2);
}

#[test]
fn storaged_catalog_recovery_distinguishes_clean_legacy_and_corrupt_and_blocks_zero_session() {
    let mut blk = MockBlockDevice::new(512);
    let mut page3 = Box::new([0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES]);
    let mut svc = Box::new(StorageDaemonService::ZERO);

    assert_eq!(
        svc.handle_portal_call(
            &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8], 0),
            &mut page3,
            Some(&mut blk),
            1,
        )
        .status,
        0
    );
    assert_eq!(
        svc.handle_portal_call(
            &make_call(
                STORAGED_OP_ATTACH_RECOVER,
                2,
                2,
                [STORAGED_DEFAULT_POOL_UUID, 1, 0, 0, 0, 0, 0, 0],
                0,
            ),
            &mut page3,
            Some(&mut blk),
            2,
        )
        .status,
        0
    );
    assert_eq!(svc.catalog_state, CatalogRecoveryState::FreshSeeded);

    // 1. Create exact 43 B ASCII + 9-CJK (27 B) UTF-8 entries & persist catalog via MultiExtentPool.
    let name43 = "a".repeat(43);
    let name_cjk = "\u{4E2D}".repeat(9);
    for (seq, nm) in [(3u32, name43.as_bytes()), (4u32, name_cjk.as_bytes())] {
        let _ = write_bytes(&mut *page3, 0, nm);
        let rep = svc.handle_portal_call(
            &make_call(
                STORAGED_OP_CREATE_ENTRY,
                2,
                seq,
                [
                    CATALOG_ROOT_ENTRY_ID,
                    1,
                    128,
                    u64::from(crc32c_abi(nm)),
                    0,
                    0,
                    0,
                    0,
                ],
                nm.len(),
            ),
            &mut page3,
            Some(&mut blk),
            u64::from(seq),
        );
        assert_eq!(rep.status, 0);
    }
    assert_eq!(
        svc.handle_portal_call(
            &make_call(STORAGED_OP_PERSIST_JOURNAL, 2, 5, [0; 8], 0),
            &mut page3,
            Some(&mut blk),
            5,
        )
        .status,
        0
    );

    // Cold reboot recovers RecoveredClean with exact 43 B & 27 B UTF-8 names intact.
    let mut rebooted = Box::new(StorageDaemonService::ZERO);
    assert_eq!(
        rebooted
            .handle_portal_call(
                &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8], 0),
                &mut page3,
                Some(&mut blk),
                10,
            )
            .status,
        0
    );
    assert_eq!(
        rebooted
            .handle_portal_call(
                &make_call(
                    STORAGED_OP_ATTACH_RECOVER,
                    2,
                    2,
                    [STORAGED_DEFAULT_POOL_UUID, 0, 0, 0, 0, 0, 0, 0],
                    0,
                ),
                &mut page3,
                Some(&mut blk),
                11,
            )
            .status,
        0
    );
    assert_eq!(rebooted.catalog_state, CatalogRecoveryState::RecoveredClean);
    assert!(
        rebooted
            .catalog
            .find_child_id_by_name(CATALOG_ROOT_ENTRY_ID, &name43)
            .is_some()
    );
    assert!(
        rebooted
            .catalog
            .find_child_id_by_name(CATALOG_ROOT_ENTRY_ID, &name_cjk)
            .is_some()
    );

    // 2. Zero session_id / over-wide session_id / zero vol_id strictly rejected on RW-guarded write.
    let pay = b"ZERO_SESS_BLOCK";
    let _ = write_bytes(&mut *page3, 0, pay);
    for (seq, vid, sid) in [
        (3u32, 1u64, 0u64),
        (4u32, 0u64, 7u64),
        (5u32, 1u64, (1u64 << 32) | 7),
    ] {
        let mut c = make_call(
            STORAGED_OP_PERSIST_JOURNAL,
            2,
            seq,
            [0x7001, u64::from(crc32c_abi(pay)), vid, sid, 0, 0, 0, 0],
            pay.len(),
        );
        c.flags = STORAGED_FLAG_REQUIRE_RW_MOUNT;
        let r = rebooted.handle_portal_call(&c.seal(), &mut page3, Some(&mut blk), u64::from(seq));
        assert_eq!(r.status, KernelErrorCode::InvalidField.as_u16());
    }

    // 3. Retired GCJ1 catalog object triggers UnsupportedFormat (read-only) and blocks writes.
    let mut retired_blob = [0u8; 64];
    retired_blob[0..4].copy_from_slice(&CATALOG_JOURNAL_RETIRED_MAGIC.to_le_bytes());
    let _ = write_bytes(&mut *page3, 0, &retired_blob);
    assert_eq!(
        rebooted
            .handle_portal_call(
                &make_call(
                    STORAGED_OP_PERSIST_JOURNAL,
                    2,
                    6,
                    [
                        STORAGED_CATALOG_JOURNAL_OBJ_ID,
                        u64::from(crc32c_abi(&retired_blob)),
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                    retired_blob.len(),
                ),
                &mut page3,
                Some(&mut blk),
                12,
            )
            .status,
        0
    );
    let mut leg_svc = Box::new(StorageDaemonService::ZERO);
    let _ = leg_svc.handle_portal_call(
        &make_call(DAEMON_OP_ACTIVATE_GEN, 2, 1, [0; 8], 0),
        &mut page3,
        Some(&mut blk),
        20,
    );
    let att_leg = leg_svc.handle_portal_call(
        &make_call(
            STORAGED_OP_ATTACH_RECOVER,
            2,
            2,
            [STORAGED_DEFAULT_POOL_UUID, 1, 0, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        21,
    );
    assert_eq!(att_leg.results[0], DiskMediaState::Recovered as u64);
    assert_eq!(
        leg_svc.catalog_state,
        CatalogRecoveryState::UnsupportedFormat
    );
    let w_before = blk.write_count;
    assert_eq!(
        leg_svc
            .handle_portal_call(
                &make_call(STORAGED_OP_PERSIST_JOURNAL, 2, 3, [0; 8], 0),
                &mut page3,
                Some(&mut blk),
                22,
            )
            .status,
        KernelErrorCode::PermissionDenied.as_u16()
    );
    assert_eq!(blk.write_count, w_before);

    // Explicit format with a colliding vol_id!=1 on an already-registered blk0 must fail closed.
    let fmt_conflict = leg_svc.handle_portal_call(
        &make_call(
            STORAGED_OP_FORMAT_EXPLICIT,
            2,
            23,
            [2, 1, STORAGED_DEFAULT_POOL_UUID, 0, 0, 0, 0, 0],
            0,
        ),
        &mut page3,
        Some(&mut blk),
        23,
    );
    assert_eq!(
        fmt_conflict.status,
        KernelErrorCode::ProviderConflict.as_u16()
    );
    assert_eq!(blk.write_count, w_before);

    // Whole-device read_only also blocks STORAGED_OP_CREATE_ENTRY.
    blk.read_only = true;
    let _ = write_bytes(&mut *page3, 0, b"ro_entry");
    let ro_create = leg_svc.handle_portal_call(
        &make_call(STORAGED_OP_CREATE_ENTRY, 2, 24, [1, 1, 0, 8, 0, 0, 0, 0], 8),
        &mut page3,
        Some(&mut blk),
        24,
    );
    assert_eq!(ro_create.status, KernelErrorCode::PermissionDenied.as_u16());
}
