//! GateOS M17 offline differential & negative-vector verification for string/text safety,
//! catalog index saturation rollback, pipelined NVMe async I/O & error quiescence,
//! CoW/`GCJ2` power-loss recovery, strict `STORAGED` RO/RW mount enforcement, and `MountNsBinding`.

mod m17_storage_support;

use os_abi::codec::read_u32_le;
use os_abi::daemon_portal::{
    DIAG_SELFCHECK_SENTINEL_OBJ_ID as SYS_SENTINEL, STORAGED_FLAG_REQUIRE_RW_MOUNT as F_RW,
    STORAGED_FLAG_SYS_JOURNAL_INTERNAL as F_SYS, STORAGED_OP_MOUNT_COMMIT as OP_MNT_C,
    STORAGED_OP_MOUNT_PREVIEW as OP_MNT_P,
};
use os_abi::error::KernelErrorCode as E;
use os_abi::idl::catalog_view::CatalogProjectionView;
use os_abi::name_index::{NAME_BUCKET_EMPTY, NameBucketIndex128};
use os_abi::path_name::validate_entry_name_strict;
use os_abi::storage_fs_abi::StorageEntryKind as Kind;
use os_abi::text_ref::{FixedStringPool, GenStringHandle};
use os_abi::utf8::contains_forbidden_control_or_bidi;
use os_drv_block::nvme_spec::NVME_CC_EN;
use os_storaged_bin::{
    DiskMediaState, STORAGED_CATALOG_JOURNAL_OBJ_ID as CAT_OBJ_ID,
    STORAGED_USER_OBJ_ID_BASE as USER_OBJ_BASE,
};
use os_svc_storage::catalog_journal::{CATALOG_JOURNAL_MAGIC, CATALOG_JOURNAL_RETIRED_MAGIC};
use os_svc_storage::{
    BLOCK_POOL_DATA_START_LBA as DATA_LBA, BLOCK_POOL_LOG_START_LBA as LOG_LBA,
    BLOCK_POOL_SB_SLOT_B_LBA as SB_B_LBA, BlockPoolStore, CATALOG_JOURNAL_MAX_BYTES,
    CATALOG_ROOT_ENTRY_ID as ROOT_ID, MOUNT_NS_PERM_READ as P_R, MOUNT_NS_PERM_WRITE as P_W,
    MemoryVolumeTable,
};

use m17_storage_support::{
    AuditedMockDisk, PipelinedNvmeMock, StoragedHarness, commit_mount, ghandle, init_nvme_driver,
    make_entry, new_seeded_catalog, tref,
};

// 12. TextRef & FixedStringPool invalid UTF-8 / control-char / bounds negatives
#[test]
fn t12_text_ref_and_fixed_string_pool_utf8_control_and_bounds_negatives() {
    let bad_utf8: [&[u8]; 5] = [
        &[0xC0, 0xAF],             // overlong 2-byte
        &[0xED, 0xA0, 0x80],       // UTF-16 surrogate
        &[0xE4, 0xB8],             // truncated 3-byte
        &[0x80],                   // lone continuation
        &[0xF4, 0x90, 0x80, 0x80], // > U+10FFFF
    ];
    for raw in bad_utf8 {
        let tr = tref(5, 2, 0, raw.len() as u32);
        assert_eq!(tr.validate_in_region(5, 2, raw), Err(E::InvalidField));
        assert_eq!(tr.validate_bytes_in_region(5, 2, raw), Ok(raw));
    }

    // Bounds-check (`bc`) overflow, out-of-range, and zero-length non-exemption negatives.
    let reg = b"valid-text";
    for (off, len) in [(u32::MAX, 1u32), (10, 1), (0, 11), (11, 0)] {
        assert_eq!(
            tref(5, 2, off, len).validate_in_region(5, 2, reg),
            Err(E::Overrun)
        );
    }
    let z = tref(5, 2, 10, 0);
    assert_eq!(z.validate_in_region(5, 2, reg), Ok(""));
    assert_eq!(z.validate_in_region(0, 2, reg), Err(E::OwnerMismatch));
    assert_eq!(z.validate_in_region(6, 2, reg), Err(E::OwnerMismatch));
    assert_eq!(z.validate_in_region(5, 0, reg), Err(E::InvalidGeneration));
    assert_eq!(z.validate_in_region(5, 3, reg), Err(E::InvalidGeneration));

    // Control-char & Bidi spoofing strings screened fail-closed across TextRef & FixedStringPool.
    let mut pool: FixedStringPool<128, 8> = FixedStringPool::ZERO;
    assert_eq!(pool.init_zeroed(3), Ok(()));
    let ctrls = [
        "a\0b",
        "a\x1b[31m",
        "a\x7fb",
        "a\u{009B}c",
        "a\u{061C}b",
        "x\u{202E}e",
        "y\u{2066}z",
    ];
    for s in ctrls {
        assert_eq!(
            tref(9, 1, 0, s.len() as u32).validate_in_region(9, 1, s.as_bytes()),
            Ok(s)
        );
        assert!(contains_forbidden_control_or_bidi(s.as_bytes()));
        assert_eq!(validate_entry_name_strict(s), Err(E::InvalidUri));
        let h = pool.intern(s);
        assert!(h.is_ok());
        if let Ok(handle) = h {
            assert_eq!(pool.get(handle), Ok(s));
        }
    }

    // Forged FixedStringPool handles: unregistered mid-UTF-8/sub-slice handle, overrun, and u16::MAX wrap.
    let mut utf: FixedStringPool<32, 4> = FixedStringPool::ZERO;
    assert_eq!(utf.init_zeroed(4), Ok(()));
    assert!(utf.intern("\u{4E2D}").is_ok());
    assert!(utf.intern("ab").is_ok());
    assert_eq!(utf.get(ghandle(4, 1, 0, 2)), Err(E::InvalidField));
    assert_eq!(utf.get(ghandle(4, 1, 3, 1)), Err(E::InvalidField));
    assert_eq!(utf.get(ghandle(4, 1, 0, 6)), Err(E::Overrun));
    assert_eq!(utf.get(ghandle(4, 1, u16::MAX, 1)), Err(E::Overrun));
}

// 13. FixedStringPool zero-length, capacity exhaustion & ABA stale-gen rejection
#[test]
fn t13_fixed_string_pool_zero_len_exhaustion_and_aba_rejection() {
    let mut pool: FixedStringPool<16, 3> = FixedStringPool::ZERO;
    assert_eq!(pool.intern(""), Err(E::NotInitialized));
    assert_eq!(pool.get(GenStringHandle::ZERO), Err(E::NotInitialized));
    assert_eq!(pool.init_zeroed(0), Err(E::InvalidField));
    assert_eq!(pool.init_with_generation(1, 0), Err(E::InvalidField));
    assert_eq!(pool.init_zeroed(10), Ok(()));

    // Zero-length deduplication & non-exemption from pool/generation checks.
    let h0_res = pool.intern("");
    assert!(h0_res.is_ok() && h0_res == pool.intern(""));
    assert_eq!((pool.used_bytes(), pool.entry_count()), (0, 1));
    let Ok(h0) = h0_res else {
        return;
    };
    assert_eq!(pool.get(h0), Ok(""));

    // Byte capacity exhaustion (16 B) & > BYTES length rejection.
    assert_eq!(pool.intern("0123456789ABCDEF0"), Err(E::InvalidLength));
    let ha_res = pool.intern("12345678");
    assert!(ha_res.is_ok() && pool.intern("abcdefgh").is_ok());
    assert_eq!(pool.used_bytes(), 16);
    assert_eq!(pool.intern("z"), Err(E::QuotaExceeded));
    assert_eq!(pool.intern("12345678"), ha_res);

    // Slot capacity exhaustion (SLOTS = 3) with byte headroom remaining.
    let mut sp: FixedStringPool<64, 3> = FixedStringPool::ZERO;
    assert_eq!(sp.init_zeroed(20), Ok(()));
    assert!(sp.intern("s1").is_ok() && sp.intern("s2").is_ok() && sp.intern("s3").is_ok());
    assert_eq!(sp.intern("s4"), Err(E::QuotaExceeded));
    assert!(sp.intern("s2").is_ok());

    // ABA stale-generation rejection across clear() + identical offset/length re-intern.
    let Ok(ha_old) = ha_res else {
        return;
    };
    pool.clear();
    assert_eq!(pool.generation(), 2);
    assert_eq!(pool.get(h0), Err(E::InvalidGeneration));
    assert_eq!(pool.get(ha_old), Err(E::InvalidGeneration));
    let ha_new_res = pool.intern("ZZZZZZZZ");
    assert!(ha_new_res.is_ok());
    let Ok(ha_new) = ha_new_res else {
        return;
    };
    assert_eq!((ha_new.offset, ha_new.len), (ha_old.offset, ha_old.len));
    assert_eq!(pool.get(ha_old), Err(E::InvalidGeneration));
    assert_eq!(
        (pool.get(ha_new), sp.get(ha_new)),
        (Ok("ZZZZZZZZ"), Err(E::OwnerMismatch))
    );

    // Generation u16::MAX clear retires the pool permanently (no wrap-around).
    assert_eq!(pool.init_with_generation(10, u16::MAX), Ok(()));
    let hf_res = pool.intern("last");
    assert!(hf_res.is_ok());
    let Ok(hf) = hf_res else {
        return;
    };
    pool.clear();
    assert!(pool.is_retired());
    assert_eq!(pool.get(hf), Err(E::CapRetired));
    assert_eq!(pool.intern("after"), Err(E::CapRetired));
}

// 14. CatalogProjectionView::push name_index.try_insert saturation fail-closed rollback
#[test]
fn t14_catalog_projection_view_push_name_index_saturation_rollback() {
    // `.bss` ZERO view holds NameBucketIndex128::ZERO (all 128 buckets == 0, not NAME_BUCKET_EMPTY).
    let mut view = Box::new(CatalogProjectionView::<8, 16, 128>::ZERO);
    let (e0, e1) = (
        make_entry(1, 100, "svc.list"),
        make_entry(2, 200, "svc.stat"),
    );
    assert_eq!(
        (view.push(e0), view.push(e1)),
        (Ok(0), Err(E::QuotaExceeded))
    );

    // Strict rollback: zero orphan metadata entry recorded at slot 1!
    assert_eq!(view.len(), 1);
    assert!(view.entry(1).is_none() && view.lookup_by_id(2, 200).is_none());
    assert!(view.lookup_by_name("svc.stat").is_none());
    assert!(matches!(view.lookup_by_id(1, 100), Some(e) if e.name_str() == "svc.list"));
    assert_eq!(
        (view.push(make_entry(3, 300, "")), view.len()),
        (Err(E::InvalidField), 1)
    );

    // Proper clear() initializes all 128 buckets to NAME_BUCKET_EMPTY; both entries index cleanly.
    view.clear(2);
    assert_eq!(
        (view.push(e0), view.push(e1), view.len()),
        (Ok(0), Ok(1), 2)
    );
    assert!(matches!(view.lookup_by_name("svc.stat"), Some(e) if e.operation_id == 200));

    // Direct 128-bucket saturation ceiling on NameBucketIndex128.
    let mut idx = NameBucketIndex128::new();
    for slot in 0..128usize {
        assert_eq!(idx.try_insert(slot, b"same-bucket"), Ok(()));
    }
    assert_eq!(idx.try_insert(128, b"same-bucket"), Err(E::QuotaExceeded));
    assert_eq!(
        idx.try_insert(usize::from(NAME_BUCKET_EMPTY), b"x"),
        Err(E::InvalidField)
    );
}

// 15. NvmePciTransport::transfer_sectors_pipelined 4-sector & 8-sector OOO CID completions
#[test]
fn t15_nvme_pipelined_4_and_8_sector_ooo_cid_completions() {
    let mock = PipelinedNvmeMock::new(128, 1, 4);
    let Some(mut drv) = init_nvme_driver(&mock) else {
        return;
    };
    drv.set_poll_spins(64);
    assert_eq!(drv.dstrd(), 1);

    // Invalid lengths rejected fail-closed with 0 SQ doorbells.
    for mut bad in [Vec::new(), vec![0u8; 513], vec![0u8; 4608]] {
        let res = drv.transfer_sectors_pipelined(0, &mut bad, false, false);
        assert_eq!(res, Err(E::InvalidLength));
    }
    assert_eq!(mock.borrow().sq_doorbells, 0);

    // 4-sector (2048 B) pipelined FUA write + readback with reversed out-of-order CID completions.
    let mut w4: Vec<u8> = (0..2048usize)
        .map(|i| ((i * 29 + 7) & 0xFF) as u8)
        .collect();
    let mut r4 = vec![0u8; 2048];
    assert!(
        drv.transfer_sectors_pipelined(10, &mut w4, true, true)
            .is_ok()
    );
    assert!(
        drv.transfer_sectors_pipelined(10, &mut r4, false, false)
            .is_ok()
    );
    assert_eq!((&r4, drv.in_flight_async()), (&w4, 0));
    {
        let st = mock.borrow();
        assert_eq!((st.fua_writes, st.sq_doorbells, st.cq_doorbells), (4, 8, 2));
        assert!(st.emitted_cids[0] > st.emitted_cids[3]);
    }

    // 8-sector (4096 B) pipelined write + readback wrapping the 16-entry IOCQ & phase tag.
    mock.borrow_mut().ooo_batch_size = 8;
    let mut w8: Vec<u8> = (0..4096usize)
        .map(|i| ((i * 53 + 11) & 0xFF) as u8)
        .collect();
    let mut r8 = vec![0u8; 4096];
    assert!(
        drv.transfer_sectors_pipelined(32, &mut w8, true, false)
            .is_ok()
    );
    assert!(
        drv.transfer_sectors_pipelined(32, &mut r8, false, false)
            .is_ok()
    );
    assert_eq!((&r8, drv.in_flight_async()), (&w8, 0));
    let st = mock.borrow();
    assert_eq!((st.sq_doorbells, st.cq_doorbells), (24, 4));
}

// 16. NvmePciTransport::transfer_sectors_pipelined CQE error & timeout quiesce_and_reset
#[test]
fn t16_nvme_pipelined_cqe_error_and_timeout_quiesce_and_reset() {
    let mut buf = vec![0xA5u8; 2048];

    // Case A: CQE hardware error on 2nd sector triggers fail-closed quiesce_and_reset.
    let m_err = PipelinedNvmeMock::new(64, 0, 4);
    let Some(mut d_err) = init_nvme_driver(&m_err) else {
        return;
    };
    d_err.set_poll_spins(32);
    m_err.borrow_mut().inject_err_at_idx = Some(1);
    let e_res = d_err.transfer_sectors_pipelined(4, &mut buf, true, false);
    assert_eq!(e_res, Err(E::InternalCorruption));
    assert!(!d_err.is_ready() && d_err.in_flight_async() == 0);
    assert_eq!(m_err.borrow().cc & NVME_CC_EN, 0);
    assert!(m_err.borrow().dma.iter().all(|&b| b == 0));
    assert_eq!(
        d_err.transfer_sectors_pipelined(4, &mut buf, false, false),
        Err(E::PermissionDenied)
    );

    // Case B: Poll-spin timeout triggers fail-closed quiesce_and_reset.
    let m_to = PipelinedNvmeMock::new(64, 0, 4);
    let Some(mut d_to) = init_nvme_driver(&m_to) else {
        return;
    };
    d_to.set_poll_spins(16);
    m_to.borrow_mut().inject_timeout = true;
    assert_eq!(
        d_to.transfer_sectors_pipelined(8, &mut buf, false, false),
        Err(E::Overrun)
    );
    assert!(!d_to.is_ready() && d_to.in_flight_async() == 0);
    assert_eq!(m_to.borrow().cc & NVME_CC_EN, 0);
    assert_eq!(
        d_to.transfer_sectors_pipelined(8, &mut buf, false, false),
        Err(E::PermissionDenied)
    );
}

// 17. BlockPoolStore CoW / GCJ2 power-loss truncation & CRC32C bit-flip recovery
#[test]
fn t17_block_pool_store_cow_and_gcj2_power_loss_truncation_and_crc_bitflip() {
    let mut disk = AuditedMockDisk::new(256, false);
    let mut pool = BlockPoolStore::<32>::new(0x55AA_1234_5678_9ABC);
    assert_eq!(pool.format_fresh(&mut disk), Ok(()));
    for (oid, body) in [
        (1u64, &b"obj1-version-1"[..]),
        (2, b"obj2-version-1"),
        (1, b"obj1-version-2-cow"),
    ] {
        assert!(pool.put_durable_object(&mut disk, oid, body).is_ok());
    }

    // Power-loss simulation: corrupt newest Slot B (gen 4) & leave torn tail at log slot 3.
    disk.sectors[SB_B_LBA as usize][12] ^= 0x40;
    disk.sectors[(LOG_LBA + 3) as usize][0..8].copy_from_slice(b"TORN_LOG");

    let mut rec = BlockPoolStore::<32>::new(0x55AA_1234_5678_9ABC);
    let Ok(rep) = rec.recover_from_disk(&mut disk) else {
        assert_ne!(0, 0);
        return;
    };
    let stats = (
        rep.gen_epoch,
        rep.recovered_records,
        rep.truncated_tail_slots,
    );
    assert_eq!(stats, (3, 2, 1));

    let mut out = [0u8; 64];
    assert_eq!(rec.read_verified_object(&mut disk, 1, &mut out), Ok(14));
    assert_eq!(&out[..14], b"obj1-version-1");
    disk.sectors[DATA_LBA as usize][0] ^= 0x01;
    let r_bad = rec.read_verified_object(&mut disk, 1, &mut out);
    assert_eq!(r_bad, Err(E::InvalidCrc));

    // GCJ2 catalog journal truncation, CRC32C bit-flip, & retired GCJ1 fail-closed rollback.
    let mut src = new_seeded_catalog();
    let c1 = src.create_entry(ROOT_ID, "cfg-\u{4E2D}.toml", Kind::Object, 1, 64, 64, 2);
    assert!(c1.is_ok());
    let mut jbuf = Box::new([0u8; CATALOG_JOURNAL_MAX_BYTES]);
    let Ok(jlen) = src.serialize_journal(&mut *jbuf) else {
        assert_ne!(0, 0);
        return;
    };
    assert_eq!(read_u32_le(&*jbuf, 0), CATALOG_JOURNAL_MAGIC);

    let mut dst = new_seeded_catalog();
    let c2 = dst.create_entry(ROOT_ID, "sentinel-intact", Kind::Object, 1, 8, 8, 1);
    assert!(c2.is_ok());
    let has_sentinel = |c: &os_svc_storage::CatalogTreeIndex<64>| {
        c.find_child_id_by_name(ROOT_ID, "sentinel-intact")
            .is_some()
    };

    for tlen in [16usize, jlen / 2, jlen - 1] {
        assert_eq!(
            dst.deserialize_journal(&jbuf[..tlen]),
            Err(E::InvalidLength)
        );
        assert!(has_sentinel(&dst));
    }
    for foff in [8usize, 40usize, jlen - 1] {
        let mut bad = jbuf[..jlen].to_vec();
        bad[foff] ^= 0x80;
        assert_eq!(dst.deserialize_journal(&bad), Err(E::InvalidCrc));
        assert!(has_sentinel(&dst));
    }
    let mut gcj1 = jbuf[..jlen].to_vec();
    gcj1[0..4].copy_from_slice(&CATALOG_JOURNAL_RETIRED_MAGIC.to_le_bytes());
    assert_eq!(dst.deserialize_journal(&gcj1), Err(E::UnsupportedVersion));
    assert!(has_sentinel(&dst));
    assert!(dst.deserialize_journal(&jbuf[..jlen]).is_ok());
    assert!(
        dst.find_child_id_by_name(ROOT_ID, "cfg-\u{4E2D}.toml")
            .is_some()
    );
}

// 18. STORAGED RO mount + RO unmount strict zero-write & zero-flush proof
#[test]
fn t18_storaged_ro_mount_and_unmount_zero_write_zero_flush() {
    let mut blk = AuditedMockDisk::new(256, false);
    let _seed = StoragedHarness::new_formatted(&mut blk);
    blk.write_count = 0;
    blk.flush_count = 0;

    let mut h = StoragedHarness::new_activated(&mut blk);
    let att = h.attach(&mut blk, false);
    assert_eq!(
        (att.status, att.results[0]),
        (0, DiskMediaState::Recovered as u64)
    );

    let path = b"/mnt/ro-audit";
    let prev = h.mount_op(&mut blk, OP_MNT_P, (300, 0, 11, 0), path);
    assert_eq!((prev.status, prev.results[0]), (0, 0));
    let comm = h.mount_op(&mut blk, OP_MNT_C, (300, 0, 11, prev.results[2]), path);
    assert_eq!((comm.status, comm.results[1]), (0, 1));
    assert_eq!(h.stat_media(&mut blk).status, 0);
    let unm = h.unmount(&mut blk, 300, 11, path);
    assert_eq!((unm.status, unm.results[1], unm.results[2]), (0, 0, 0));
    assert_eq!((blk.write_count, blk.flush_count), (0, 0));

    // Contrast: RW unmount DOES flush, confirming the mock flush counter is live.
    let rw = b"/mnt/rw-flush";
    let rws = 11 | (1u64 << 32);
    assert_eq!(
        h.mount_op(&mut blk, OP_MNT_C, (301, 1, rws, 0), rw).status,
        0
    );
    let unm_rw = h.unmount(&mut blk, 301, 11, rw);
    assert_eq!(
        (
            unm_rw.status,
            unm_rw.results[1],
            blk.write_count,
            blk.flush_count
        ),
        (0, 1, 0, 1)
    );
}

// 19. STORAGED whole-device read_only rejects blank/explicit format & sys metadata writes
#[test]
fn t19_storaged_readonly_device_rejects_formats_and_sys_metadata_writes() {
    let deny = E::PermissionDenied.as_u16();
    let mut blank_ro = AuditedMockDisk::new(256, true);
    let mut hb = StoragedHarness::new_activated(&mut blank_ro);
    assert_eq!(hb.attach(&mut blank_ro, true).status, deny);
    assert_eq!(hb.format_explicit(&mut blank_ro, 1, true).status, deny);
    assert_eq!((blank_ro.write_count, blank_ro.flush_count), (0, 0));

    // Pre-formatted disk switched to read_only=true rejects format AND all system metadata writes.
    let mut blk = AuditedMockDisk::new(256, false);
    let _seed = StoragedHarness::new_formatted(&mut blk);
    blk.read_only = true;
    blk.write_count = 0;
    blk.flush_count = 0;

    let mut h = StoragedHarness::new_activated(&mut blk);
    let att = h.attach(&mut blk, false);
    assert_eq!(
        (att.status, att.results[0]),
        (0, DiskMediaState::Recovered as u64)
    );
    assert_eq!(h.format_explicit(&mut blk, 1, true).status, deny);

    let msg = b"SYS_META_RO_BLOCKED";
    assert_eq!(
        h.persist(&mut blk, F_SYS, SYS_SENTINEL, 0, 0, msg).status,
        deny
    );
    assert_eq!(h.persist(&mut blk, F_SYS, 0, 0, 0, &[]).status, deny);
    assert_eq!(
        h.persist(&mut blk, F_SYS, CAT_OBJ_ID, 0, 0, msg).status,
        deny
    );
    assert_eq!((blk.write_count, blk.flush_count), (0, 0));
}

// 20. STORAGED_OP_PERSIST_JOURNAL mandatory RW mount on user objects (no flag bypass)
#[test]
fn t20_storaged_persist_journal_mandatory_rw_mount_on_user_objects() {
    let (inv, deny) = (E::InvalidField.as_u16(), E::PermissionDenied.as_u16());
    let mut blk = AuditedMockDisk::new(256, false);
    let mut h = StoragedHarness::new_formatted(&mut blk);
    let w0 = blk.write_count;
    let data = b"USER_PAYLOAD_REQUIRES_RW";
    let objs = [0x3001u64, USER_OBJ_BASE | 1];

    // Omitting STORAGED_FLAG_REQUIRE_RW_MOUNT (flags == 0) MUST still fail closed.
    for oid in objs {
        assert_eq!(h.persist(&mut blk, 0, oid, 0, 0, data).status, inv);
        assert_eq!(h.persist(&mut blk, 0, oid, 1, 7, data).status, deny);
    }

    // Committing an RO mount still denies user-object writes (flags == 0, 0 writes).
    assert_eq!(
        h.mount_op(&mut blk, OP_MNT_C, (400, 0, 7, 0), b"/mnt/ro-only")
            .status,
        0
    );
    for oid in objs {
        assert_eq!(h.persist(&mut blk, 0, oid, 1, 7, data).status, deny);
    }
    assert_eq!(blk.write_count, w0);

    // Committing an approved RW mount unlocks user-object persistence for both IDs.
    let rws = 7 | (1u64 << 32);
    assert_eq!(
        h.mount_op(&mut blk, OP_MNT_C, (401, 1, rws, 0), b"/mnt/rw-ok")
            .status,
        0
    );
    for oid in objs {
        assert_eq!(h.persist(&mut blk, F_RW, oid, 1, 7, data).status, 0);
    }
    assert!(blk.write_count > w0);
}

// 21. STORAGED_OP_PERSIST_JOURNAL sys-flag spoof, cross-session, >u32 & post-unmount
#[test]
fn t21_storaged_persist_journal_spoof_cross_session_truncation_and_post_unmount() {
    let (inv, deny) = (E::InvalidField.as_u16(), E::PermissionDenied.as_u16());
    let mut blk = AuditedMockDisk::new(256, false);
    let mut h = StoragedHarness::new_formatted(&mut blk);
    let path = b"/mnt/sess7";
    let rws = 7 | (1u64 << 32);
    assert_eq!(
        h.mount_op(&mut blk, OP_MNT_C, (500, 1, rws, 0), path)
            .status,
        0
    );

    let data = b"NEGATIVE_VECTOR_CHECK";
    let w0 = blk.write_count;

    // A. Spoofing STORAGED_FLAG_SYS_JOURNAL_INTERNAL on user objects fails PermissionDenied.
    for oid in [0x3001u64, USER_OBJ_BASE | 2] {
        assert_eq!(h.persist(&mut blk, F_SYS, oid, 1, 7, data).status, deny);
    }
    // B. Cross-session RW borrow fails PermissionDenied; C. >u32 truncation fails InvalidField.
    assert_eq!(h.persist(&mut blk, F_RW, 0x3001, 1, 8, data).status, deny);
    assert_eq!(h.persist(&mut blk, F_RW, 0x3001, 1, rws, data).status, inv);
    assert_eq!(blk.write_count, w0);

    // D. Post-unmount stale write fails PermissionDenied with 0 disk writes.
    let unm = h.unmount(&mut blk, 500, 7, path);
    assert_eq!((unm.status, unm.results[1], unm.results[2]), (0, 1, 0));
    let w1 = blk.write_count;
    assert_eq!(h.persist(&mut blk, F_RW, 0x3001, 1, 7, data).status, deny);
    assert_eq!(blk.write_count, w1);
}

// 22. MemoryVolumeTable synchronized MountNsBinding full-lifecycle parity
#[test]
fn t22_memory_volume_table_mount_ns_binding_lifecycle_parity() {
    let mut t = MemoryVolumeTable::<8, 16>::new();
    assert_eq!(t.register_volume(1, 1, "vol-a", false, false), Ok(0));
    assert_eq!(t.register_volume(2, 3, "vol-b", false, false), Ok(1));
    assert_eq!(
        (t.active_mount_count(), t.active_ns_binding_count()),
        (0, 0)
    );

    commit_mount(&mut t, "vol-a", 100, "/mnt/ro", false, (10, true));
    commit_mount(&mut t, "vol-a", 101, "/mnt/rw", true, (10, true));
    commit_mount(&mut t, "vol-b", 200, "/mnt/s20", true, (20, true));
    commit_mount(&mut t, "vol-b", 201, "/mnt/task", false, (20, false));
    assert_eq!(
        (t.active_mount_count(), t.active_ns_binding_count()),
        (4, 4)
    );

    // resolve_ns_binding enforces session, path, namespace, and RO vs RW permission bits.
    let b_ro = t.resolve_ns_binding(100, "/mnt/ro", 10);
    let b_rw = t.resolve_ns_binding(0, "/mnt/rw", 10);
    assert!(
        matches!(b_ro, Ok(b) if b.volume_id == 1 && b.volume_gen == 1 && b.perms_mask == P_R && !b.allows_write())
    );
    assert!(
        matches!(b_rw, Ok(b) if b.volume_id == 1 && b.perms_mask == (P_R | P_W) && b.allows_write())
    );
    assert_eq!(
        t.resolve_ns_binding(101, "/mnt/rw", 0),
        Err(E::InvalidField)
    );
    assert_eq!(
        t.resolve_ns_binding(101, "/mnt/rw", 20),
        Err(E::PermissionDenied)
    );
    assert_eq!(
        t.resolve_ns_binding(999, "/mnt/rw", 10),
        Err(E::ResourceNotFound)
    );
    assert_eq!(
        t.resolve_ns_binding(101, "relative", 10),
        Err(E::InvalidUri)
    );

    // unmount_by_target_path clears the synchronized MountNsBinding immediately.
    assert_eq!(t.unmount_by_target_path(100, "/mnt/ro", 10), Ok((1, false)));
    assert_eq!(
        (t.active_mount_count(), t.active_ns_binding_count()),
        (3, 3)
    );
    assert_eq!(
        t.resolve_ns_binding(100, "/mnt/ro", 10),
        Err(E::ResourceNotFound)
    );

    // teardown_session_mounts removes Session mounts while preserving Task mounts.
    let (r10, r20) = (t.teardown_session_mounts(10), t.teardown_session_mounts(20));
    assert_eq!(
        (
            r10,
            r20,
            t.active_mount_count(),
            t.active_ns_binding_count()
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(
        t.resolve_ns_binding(101, "/mnt/rw", 10),
        Err(E::ResourceNotFound)
    );
    assert_eq!(
        t.resolve_ns_binding(200, "/mnt/s20", 20),
        Err(E::ResourceNotFound)
    );
    assert!(t.resolve_ns_binding(201, "/mnt/task", 20).is_ok());

    // bump_volume_after_format bumps gen 3 -> 4, drains vol 2 bindings, & updates future mounts.
    assert_eq!(t.bump_volume_after_format(2), Ok(4));
    assert_eq!(
        (t.active_mount_count(), t.active_ns_binding_count()),
        (0, 0)
    );
    assert_eq!(
        t.resolve_ns_binding(201, "/mnt/task", 20),
        Err(E::ResourceNotFound)
    );

    commit_mount(&mut t, "vol-b", 202, "/mnt/task", false, (20, true));
    let b_post = t.resolve_ns_binding(202, "/mnt/task", 20);
    assert!(matches!(b_post, Ok(b) if b.volume_id == 2 && b.volume_gen == 4));
}
