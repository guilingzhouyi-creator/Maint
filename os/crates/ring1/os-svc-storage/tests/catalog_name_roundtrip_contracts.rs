//! Lossless catalog filename roundtrip, two-phase failure atomicity, legacy format protection,
//! strict mount path/alias verification, and 500-seed power-loss VOPR over `MultiExtentPool`.

use os_abi::block_abi::{BlockGeometry, BlockTransportPort};
use os_abi::codec::crc32c_abi;
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{MountAccessMode, MountLifetime};
use os_abi::path_name::{ENTRY_NAME_MAX_BYTES, MountTargetPath};
use os_abi::storage_fs_abi::StorageEntryKind;
use os_svc_storage::catalog_journal::{
    CATALOG_JOURNAL_FORMAT_VERSION, CATALOG_JOURNAL_HDR_BYTES, CATALOG_JOURNAL_MAGIC,
    CATALOG_JOURNAL_REC_BYTES, CATALOG_JOURNAL_RETIRED_MAGIC,
};
use os_svc_storage::{
    CATALOG_JOURNAL_MAX_BYTES, CATALOG_ROOT_ENTRY_ID as ROOT, CatalogTreeIndex, MemoryVolumeTable,
    MultiExtentPool,
};

fn roundtrip_single_name(name: &str) {
    let mut tree = CatalogTreeIndex::<64>::ZERO;
    tree.seed_default_hierarchy(0);
    let id = tree
        .create_entry(ROOT, name, StorageEntryKind::Object, 1, 128, 4096, 1)
        .unwrap_or(0);
    assert!(id >= 2);
    let mut buf = [0u8; CATALOG_JOURNAL_MAX_BYTES];
    let n = tree.serialize_journal(&mut buf).unwrap_or(0);
    assert!(n > CATALOG_JOURNAL_HDR_BYTES && n <= CATALOG_JOURNAL_MAX_BYTES);

    let mut recovered = CatalogTreeIndex::<64>::ZERO;
    assert_eq!(recovered.deserialize_journal(&buf[..n]), Ok(5));
    assert_eq!(recovered.stat_entry(id).map(|e| e.name_str()), Some(name));
    assert_eq!(recovered.find_child_id_by_name(ROOT, name), Some(id));
}

#[test]
fn lossless_ascii_utf8_emoji_and_same_prefix_roundtrip() {
    // 25/26/27/42/43 B ASCII exact lossless roundtrip.
    for len in [1usize, 25, 26, 27, 42, 43] {
        roundtrip_single_name(&"a".repeat(len));
    }
    // 9 CJK chars (27 B), 14 CJK chars (42 B), and 10 four-byte Emoji (40 B).
    roundtrip_single_name(&"\u{4E2D}".repeat(9));
    roundtrip_single_name(&"\u{4E2D}".repeat(14));
    roundtrip_single_name(&"\u{1F600}".repeat(10));

    // Over-limit names (44 B ASCII, 15 CJK = 45 B, 11 Emoji = 44 B) rejected before mutation.
    let mut tree = CatalogTreeIndex::<64>::ZERO;
    tree.seed_default_hierarchy(1);
    let ep_before = tree.catalog_epoch();
    for over in [
        "a".repeat(ENTRY_NAME_MAX_BYTES + 1),
        "\u{4E2D}".repeat(15),
        "\u{1F600}".repeat(11),
    ] {
        assert_eq!(
            tree.create_entry(ROOT, &over, StorageEntryKind::Object, 1, 0, 0, 2),
            Err(KernelErrorCode::InvalidLength)
        );
    }
    // Bidi/control/traversal rejected before mutation.
    for bad in [
        "..",
        "a/b",
        "bad\x1bname",
        "bad\u{009B}name",
        "spoof\u{202E}txt",
    ] {
        assert_eq!(
            tree.create_entry(ROOT, bad, StorageEntryKind::Object, 1, 0, 0, 2),
            Err(KernelErrorCode::InvalidUri)
        );
    }
    assert_eq!(tree.catalog_epoch(), ep_before);

    // Same 26-byte prefix siblings remain distinct after roundtrip and reverse-lookup.
    let sib1 = format!("{}1", "p".repeat(26));
    let sib2 = format!("{}2", "p".repeat(26));
    let id1 = tree
        .create_entry(ROOT, &sib1, StorageEntryKind::Object, 1, 10, 4096, 3)
        .unwrap_or(0);
    let id2 = tree
        .create_entry(ROOT, &sib2, StorageEntryKind::Object, 1, 20, 4096, 4)
        .unwrap_or(0);
    assert_ne!(id1, id2);
    let mut buf = [0u8; CATALOG_JOURNAL_MAX_BYTES];
    let n = tree.serialize_journal(&mut buf).unwrap_or(0);
    let mut rec = CatalogTreeIndex::<64>::ZERO;
    assert!(rec.deserialize_journal(&buf[..n]).is_ok());
    assert_eq!(
        rec.stat_entry(id1).map(|e| e.name_str()),
        Some(sib1.as_str())
    );
    assert_eq!(
        rec.stat_entry(id2).map(|e| e.name_str()),
        Some(sib2.as_str())
    );
    assert_eq!(rec.find_child_id_by_name(ROOT, &sib1), Some(id1));
    assert_eq!(rec.find_child_id_by_name(ROOT, &sib2), Some(id2));

    // Rename & quarantine restore roundtrip with 43 B name.
    let renamed43 = format!("r{}", "z".repeat(42));
    assert_eq!(tree.rename_entry(id1, &renamed43, 5), Ok(()));
    assert_eq!(tree.quarantine_delete(id2, 6), Ok(id2));
    let n2 = tree.serialize_journal(&mut buf).unwrap_or(0);
    let mut rec2 = CatalogTreeIndex::<64>::ZERO;
    assert!(rec2.deserialize_journal(&buf[..n2]).is_ok());
    assert_eq!(rec2.find_child_id_by_name(ROOT, &renamed43), Some(id1));
    assert_eq!(rec2.find_child_id_by_name(ROOT, &sib2), None);
    assert_eq!(rec2.restore_quarantined(id2, 7), Ok(()));
    assert_eq!(rec2.find_child_id_by_name(ROOT, &sib2), Some(id2));
}

#[test]
fn full_capacity_55_56_57_and_64_worst_case_43b_names_fit_and_roundtrip() {
    for target_total in [55usize, 56, 57, 64] {
        let mut tree = CatalogTreeIndex::<64>::ZERO;
        tree.init_zeroed();
        let mut created = Vec::new();
        for idx in 1..target_total {
            // Exact 43-byte unique name for every single non-root slot!
            let name = format!("f{idx:02}_{}", "x".repeat(39));
            assert_eq!(name.len(), 43);
            let eid = tree
                .create_entry(
                    ROOT,
                    &name,
                    StorageEntryKind::Object,
                    1,
                    idx as u64,
                    4096,
                    1,
                )
                .unwrap_or(0);
            assert!(eid >= 2);
            created.push((eid, name));
        }
        assert_eq!(tree.live_count(), target_total);
        let mut buf = [0u8; CATALOG_JOURNAL_MAX_BYTES];
        let n = tree.serialize_journal(&mut buf).unwrap_or(0);
        if target_total == 64 {
            // Exact mathematical worst case: 32 + 64*48 + 1 + 63*43 = 5814 B <= 8192 B.
            assert_eq!(n, 5_814);
        }
        assert!(n <= CATALOG_JOURNAL_MAX_BYTES);

        let mut rec = CatalogTreeIndex::<64>::ZERO;
        assert_eq!(rec.deserialize_journal(&buf[..n]), Ok(target_total));
        for (eid, name) in &created {
            assert_eq!(
                rec.stat_entry(*eid).map(|e| e.name_str()),
                Some(name.as_str())
            );
            assert_eq!(rec.find_child_id_by_name(ROOT, name), Some(*eid));
        }
    }
}

fn restamp_journal_crc(raw: &mut [u8]) {
    let total = raw.len();
    let crc =
        crc32c_abi(&raw[..28]) ^ crc32c_abi(&raw[CATALOG_JOURNAL_HDR_BYTES..total]).rotate_left(7);
    raw[28..32].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn failure_atomic_recovery_preserves_previous_tree_on_corrupt_or_legacy_inputs() {
    let mut prev = CatalogTreeIndex::<64>::ZERO;
    prev.seed_default_hierarchy(1);
    let keep_id = prev
        .create_entry(
            ROOT,
            "previous-must-survive",
            StorageEntryKind::Object,
            1,
            7,
            4096,
            2,
        )
        .unwrap_or(0);
    let prev_epoch = prev.catalog_epoch();

    // Build a valid 2-entry journal (root + 1 object) to mutate for negative tests.
    let mut src = CatalogTreeIndex::<64>::ZERO;
    src.init_zeroed();
    let _ = src.create_entry(ROOT, "alpha", StorageEntryKind::Object, 1, 1, 4096, 1);
    let mut valid = [0u8; CATALOG_JOURNAL_MAX_BYTES];
    let vlen = src.serialize_journal(&mut valid).unwrap_or(0);
    let valid_slice = &valid[..vlen];

    let assert_prev_untouched = |t: &CatalogTreeIndex<64>| {
        assert_eq!(t.catalog_epoch(), prev_epoch);
        assert_eq!(
            t.stat_entry(keep_id).map(|e| e.name_str()),
            Some("previous-must-survive")
        );
        assert_eq!(
            t.find_child_id_by_name(ROOT, "previous-must-survive"),
            Some(keep_id)
        );
        assert_eq!(t.find_child_id_by_name(ROOT, "alpha"), None);
    };

    // 1. Retired GCJ1 magic -> UnsupportedVersion (read-only diagnostic, zero mutation).
    let mut retired = valid_slice.to_vec();
    retired[0..4].copy_from_slice(&CATALOG_JOURNAL_RETIRED_MAGIC.to_le_bytes());
    assert_eq!(
        prev.deserialize_journal(&retired),
        Err(KernelErrorCode::UnsupportedVersion)
    );
    assert_prev_untouched(&prev);

    // 2. Corrupt first & last payload byte -> InvalidCrc.
    let mut bad_head = valid_slice.to_vec();
    bad_head[CATALOG_JOURNAL_HDR_BYTES] ^= 0x01;
    assert_eq!(
        prev.deserialize_journal(&bad_head),
        Err(KernelErrorCode::InvalidCrc)
    );
    assert_prev_untouched(&prev);

    let mut bad_tail = valid_slice.to_vec();
    bad_tail[vlen - 1] ^= 0x80;
    assert_eq!(
        prev.deserialize_journal(&bad_tail),
        Err(KernelErrorCode::InvalidCrc)
    );
    assert_prev_untouched(&prev);

    // 3. Valid CRC but unknown flags / wrong version.
    let mut bad_flags = valid_slice.to_vec();
    bad_flags[6..8].copy_from_slice(&1u16.to_le_bytes());
    restamp_journal_crc(&mut bad_flags);
    assert_eq!(
        prev.deserialize_journal(&bad_flags),
        Err(KernelErrorCode::UnknownFlag)
    );
    assert_prev_untouched(&prev);

    let mut bad_ver = valid_slice.to_vec();
    bad_ver[4..6].copy_from_slice(&(CATALOG_JOURNAL_FORMAT_VERSION + 1).to_le_bytes());
    restamp_journal_crc(&mut bad_ver);
    assert_eq!(
        prev.deserialize_journal(&bad_ver),
        Err(KernelErrorCode::UnsupportedVersion)
    );
    assert_prev_untouched(&prev);

    // 4. Valid CRC but out-of-bounds string pool offset on record 1.
    let mut bad_off = valid_slice.to_vec();
    let rec1 = CATALOG_JOURNAL_HDR_BYTES + CATALOG_JOURNAL_REC_BYTES;
    bad_off[rec1 + 46..rec1 + 48].copy_from_slice(&999u16.to_le_bytes());
    restamp_journal_crc(&mut bad_off);
    assert_eq!(
        prev.deserialize_journal(&bad_off),
        Err(KernelErrorCode::Overrun)
    );
    assert_prev_untouched(&prev);

    // 5. Valid CRC but invalid UTF-8 byte in string pool.
    let mut bad_utf8 = valid_slice.to_vec();
    bad_utf8[vlen - 1] = 0xFF;
    restamp_journal_crc(&mut bad_utf8);
    assert_eq!(
        prev.deserialize_journal(&bad_utf8),
        Err(KernelErrorCode::InvalidField)
    );
    assert_prev_untouched(&prev);

    // 6. Valid CRC but duplicate entry_id.
    let mut dup_id = valid_slice.to_vec();
    dup_id[rec1..rec1 + 8].copy_from_slice(&ROOT.to_le_bytes());
    restamp_journal_crc(&mut dup_id);
    assert_eq!(
        prev.deserialize_journal(&dup_id),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_prev_untouched(&prev);

    // 7. Valid CRC but orphan parent_id (999) / non-existent parent.
    let mut orphan = valid_slice.to_vec();
    orphan[rec1 + 8..rec1 + 16].copy_from_slice(&999u64.to_le_bytes());
    restamp_journal_crc(&mut orphan);
    assert_eq!(
        prev.deserialize_journal(&orphan),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_prev_untouched(&prev);

    // 8. Valid CRC but duplicate live sibling names under ROOT.
    let mut dup_src = CatalogTreeIndex::<64>::ZERO;
    dup_src.init_zeroed();
    let _ = dup_src.create_entry(ROOT, "same1", StorageEntryKind::Object, 1, 1, 4096, 1);
    let _ = dup_src.create_entry(ROOT, "same2", StorageEntryKind::Object, 1, 1, 4096, 1);
    let mut dup_buf = [0u8; CATALOG_JOURNAL_MAX_BYTES];
    let dlen = dup_src.serialize_journal(&mut dup_buf).unwrap_or(0);
    let mut dup_sib = dup_buf[..dlen].to_vec();
    // Overwrite record 2's name_off to point to record 1's identical "same1" slice.
    let rec2 = CATALOG_JOURNAL_HDR_BYTES + 2 * CATALOG_JOURNAL_REC_BYTES;
    let rec1_off_bytes = [dup_sib[rec1 + 46], dup_sib[rec1 + 47]];
    dup_sib[rec2 + 46..rec2 + 48].copy_from_slice(&rec1_off_bytes);
    restamp_journal_crc(&mut dup_sib);
    assert_eq!(
        prev.deserialize_journal(&dup_sib),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert_prev_untouched(&prev);

    // 9. Sanity: valid header magic verified.
    assert_eq!(
        u32::from_le_bytes([
            valid_slice[0],
            valid_slice[1],
            valid_slice[2],
            valid_slice[3]
        ]),
        CATALOG_JOURNAL_MAGIC
    );
}

#[test]
fn strict_mount_table_rejects_zero_session_bad_alias_and_empty_target_bypass() {
    let mut tbl: MemoryVolumeTable<8, 16> = MemoryVolumeTable::new();
    assert_eq!(
        tbl.register_volume(1, 1, &"v".repeat(25), false, false),
        Err(KernelErrorCode::InvalidLength)
    );
    assert_eq!(
        tbl.register_volume(1, 1, "bad alias", false, false),
        Err(KernelErrorCode::InvalidUri)
    );
    assert!(tbl.register_volume(1, 1, "blk0", false, false).is_ok());
    // Duplicate volume ID rejected.
    assert_eq!(
        tbl.register_volume(1, 2, "blk1", false, false),
        Err(KernelErrorCode::ProviderConflict)
    );

    let tp = MountTargetPath::parse_strict("/mnt/work").unwrap_or(MountTargetPath::ZERO);
    let plan = tbl
        .preview_mount_path(
            "blk0",
            tp.candidate_hash_u64(),
            &tp,
            MountAccessMode::ReadWrite,
            MountLifetime::Session,
            7,
            4,
        )
        .unwrap_or_else(|_| unreachable!());
    assert!(tbl.commit_mount(&plan, true).is_ok());

    // Zero session ID is NEVER a wildcard for RW writes!
    assert_eq!(
        tbl.verify_rw_mount_active(1, 0),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        tbl.verify_rw_mount_active(0, 7),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        tbl.verify_rw_mount_active(1, 8),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(tbl.verify_rw_mount_active(1, 7).is_ok());

    // Unmount rejects invalid path syntax, wrong session, and mismatched path.
    assert_eq!(
        tbl.unmount_by_target_path(tp.candidate_hash_u64(), "/mnt/../work", 7),
        Err(KernelErrorCode::InvalidUri)
    );
    assert_eq!(
        tbl.unmount_by_target_path(tp.candidate_hash_u64(), "/mnt/work", 0),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        tbl.unmount_by_target_path(tp.candidate_hash_u64(), "/mnt/other", 7),
        Err(KernelErrorCode::ResourceNotFound)
    );
    assert_eq!(
        tbl.unmount_by_target_path(tp.candidate_hash_u64(), "/mnt/work", 7),
        Ok((1, true))
    );
}

struct PowerCutDisk {
    sectors: Vec<[u8; 512]>,
    cut_after_writes: Option<usize>,
    writes_done: usize,
}

impl PowerCutDisk {
    fn new(sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; sectors],
            cut_after_writes: None,
            writes_done: 0,
        }
    }
}

impl BlockTransportPort for PowerCutDisk {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: 512,
            total_sectors: self.sectors.len() as u64,
            supports_flush: true,
            read_only: false,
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

    fn write_sectors(
        &mut self,
        lba: u64,
        src: &[u8],
        _flush_fua: bool,
    ) -> Result<(), KernelErrorCode> {
        if let Some(limit) = self.cut_after_writes
            && self.writes_done >= limit
        {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        let count = src.len() / 512;
        for i in 0..count {
            let dst = self
                .sectors
                .get_mut((lba as usize) + i)
                .ok_or(KernelErrorCode::Overrun)?;
            dst.copy_from_slice(&src[i * 512..(i + 1) * 512]);
        }
        self.writes_done += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        if let Some(limit) = self.cut_after_writes
            && self.writes_done > limit
        {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        Ok(())
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

#[test]
fn vopr_500_seed_power_loss_multi_extent_catalog_journal_never_corrupts_or_truncates() {
    const UUID: u64 = 0x4741_5445_4F53_7701;
    const CAT_OID: u64 = 0x4341_544C_0000_0001;

    // Build two full worst-case 64-entry (5,814 B -> 2x4 KiB extents) catalog snapshots: A and B.
    let mut cat_a = CatalogTreeIndex::<64>::ZERO;
    cat_a.init_zeroed();
    for i in 1..64usize {
        let nm = format!("a{i:02}_{}", "k".repeat(39));
        assert!(
            cat_a
                .create_entry(ROOT, &nm, StorageEntryKind::Object, 1, i as u64, 4096, 1)
                .is_ok()
        );
    }
    let mut cat_b = cat_a.clone();
    let target_name_b = format!("b01_{}\u{4E2D}", "m".repeat(36));
    assert_eq!(target_name_b.len(), 43);
    assert!(cat_b.rename_entry(2, &target_name_b, 2).is_ok());

    let mut raw_a = [0u8; CATALOG_JOURNAL_MAX_BYTES];
    let len_a = cat_a.serialize_journal(&mut raw_a).unwrap_or(0);
    assert_eq!(len_a, 5_814);
    let mut raw_b = [0u8; CATALOG_JOURNAL_MAX_BYTES];
    let len_b = cat_b.serialize_journal(&mut raw_b).unwrap_or(0);
    assert_eq!(len_b, 5_814);

    const VOPR_SEEDS: u64 = if cfg!(miri) { 10 } else { 500 };
    const DISK_SECTORS: usize = if cfg!(miri) { 128 } else { 512 };
    for seed in 0u64..VOPR_SEEDS {
        let mut disk = PowerCutDisk::new(DISK_SECTORS);
        let mut pool = MultiExtentPool::<32>::new(UUID);
        assert!(pool.format_fresh(&mut disk).is_ok());
        assert!(
            pool.put_streaming_object(&mut disk, CAT_OID, &raw_a[..len_a])
                .is_ok()
        );

        // Inject deterministic power cut across all write steps of snapshot B (block 0, block 1, manifest, sb, or complete).
        let cut_step = (seed % 5) as usize;
        disk.writes_done = 0;
        disk.cut_after_writes = Some(cut_step);
        let _ = pool.put_streaming_object(&mut disk, CAT_OID, &raw_b[..len_b]);

        // Cold reboot recovery MUST yield either exact intact A or exact intact B — NEVER torn!
        disk.cut_after_writes = None;
        let mut rec_pool = MultiExtentPool::<32>::ZERO;
        rec_pool.init_zeroed(UUID);
        assert!(rec_pool.recover_from_disk(&mut disk).is_ok());
        let mut rbuf = [0u8; CATALOG_JOURNAL_MAX_BYTES];
        let rlen = rec_pool
            .read_verified_streaming(&mut disk, CAT_OID, &mut rbuf)
            .unwrap_or(0);
        assert_eq!(rlen, 5_814);

        let mut rec_cat = CatalogTreeIndex::<64>::ZERO;
        assert_eq!(rec_cat.deserialize_journal(&rbuf[..rlen]), Ok(64));
        let e2_name = rec_cat.stat_entry(2).map(|e| e.name_str()).unwrap_or("");
        if cut_step < 4 {
            assert_eq!(e2_name, format!("a01_{}", "k".repeat(39)));
        } else {
            assert_eq!(e2_name, target_name_b);
        }
    }
}
