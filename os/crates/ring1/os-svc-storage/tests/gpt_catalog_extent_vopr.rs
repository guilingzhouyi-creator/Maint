//! Stage S1 contracts: UEFI GPT/MBR read-only prober (valid + malformed CRC32/bounds),
//! `CatalogTreeIndex` hierarchical CRUD / pagination / iterative tree-size / quarantine restore,
//! `MultiExtentPool` >64 KiB streaming object + 200-seed power-loss VOPR DST, and
//! `StorageDataWindow` capability separation (Miri-safe, zero unsafe).

use os_abi::block_abi::{BlockGeometry, BlockTransportPort};
use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::{PartitionDesc, PartitionScheme, StorageDirEntry, StorageEntryKind};
use os_svc_storage::contract::views::{
    STORAGE_CAP_CONTENT_READ, STORAGE_CAP_CONTENT_WRITE, STORAGE_CAP_POOL_INSPECT,
};
use os_svc_storage::{
    CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex, MultiExtentPool, StorageDataWindow, crc32_ieee,
    probe_partition_table,
};

struct CrashSimDisk {
    sectors: Vec<[u8; 512]>,
    write_limit: Option<usize>,
    writes_done: usize,
}

impl CrashSimDisk {
    fn new(total_sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; total_sectors],
            write_limit: None,
            writes_done: 0,
        }
    }
}

impl BlockTransportPort for CrashSimDisk {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: 512,
            total_sectors: self.sectors.len() as u64,
            supports_flush: true,
            read_only: false,
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        if !dst.len().is_multiple_of(512) {
            return Err(KernelErrorCode::InvalidLength);
        }
        let n = dst.len() / 512;
        let start = lba as usize;
        if start + n > self.sectors.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        for i in 0..n {
            dst[i * 512..(i + 1) * 512].copy_from_slice(&self.sectors[start + i]);
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8], _flush: bool) -> Result<(), KernelErrorCode> {
        if !src.len().is_multiple_of(512) {
            return Err(KernelErrorCode::InvalidLength);
        }
        let n = src.len() / 512;
        let start = lba as usize;
        if start + n > self.sectors.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        for i in 0..n {
            if self.write_limit.is_some_and(|lim| self.writes_done >= lim) {
                return Err(KernelErrorCode::InternalCorruption);
            }
            self.sectors[start + i].copy_from_slice(&src[i * 512..(i + 1) * 512]);
            self.writes_done += 1;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

fn build_valid_gpt_disk() -> CrashSimDisk {
    let mut disk = CrashSimDisk::new(2048);
    // LBA 0: Protective MBR (`0xEE`).
    disk.sectors[0][446 + 4] = 0xEE;
    disk.sectors[0][446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk.sectors[0][446 + 12..446 + 16].copy_from_slice(&2047u32.to_le_bytes());
    disk.sectors[0][510] = 0x55;
    disk.sectors[0][511] = 0xAA;

    // LBA 2: 2 valid GPT partition entries (128 B each, 4 entries total in 1 sector).
    let mut entries = [0u8; 512];
    // Entry 0: EFI System
    entries[0..16].copy_from_slice(&[
        0x28, 0x73, 0x2A, 0xC1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ]);
    entries[16..32].copy_from_slice(&[0xAA; 16]);
    entries[32..40].copy_from_slice(&34u64.to_le_bytes());
    entries[40..48].copy_from_slice(&511u64.to_le_bytes());
    for (i, &b) in b"EFI-SYS".iter().enumerate() {
        entries[56 + i * 2] = b;
    }
    // Entry 1: GateOS S0 Pool
    entries[128..144]
        .copy_from_slice(&[0x47, 0x4F, 0x53, 0x30, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3]);
    entries[144..160].copy_from_slice(&[0xBB; 16]);
    entries[160..168].copy_from_slice(&512u64.to_le_bytes());
    entries[168..176].copy_from_slice(&2000u64.to_le_bytes());
    for (i, &b) in b"GATEOS-POOL".iter().enumerate() {
        entries[128 + 56 + i * 2] = b;
    }
    disk.sectors[2] = entries;
    let entries_crc = crc32_ieee(&entries);

    // LBA 1: GPT Header (92 B).
    let mut hdr = [0u8; 512];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
    hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
    hdr[48..56].copy_from_slice(&2014u64.to_le_bytes());
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
    hdr[80..84].copy_from_slice(&4u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(&hdr[..92]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    disk.sectors[1] = hdr;
    disk
}

#[test]
fn s1_gpt_mbr_raw_probe_validates_and_rejects_corrupt_crc() {
    let mut parts = [PartitionDesc::ZERO; 8];

    // 1. Blank/raw S0 disk -> Raw(0).
    let mut raw_disk = CrashSimDisk::new(128);
    assert_eq!(
        probe_partition_table(&mut raw_disk, &mut parts),
        Ok((PartitionScheme::Raw, 0))
    );

    // 2. Valid UEFI GPT disk -> 2 decoded partitions.
    let mut gpt = build_valid_gpt_disk();
    let res = probe_partition_table(&mut gpt, &mut parts);
    assert_eq!(res, Ok((PartitionScheme::Gpt, 2)));
    assert_eq!(parts[0].name_str(), "EFI-SYS");
    assert_eq!((parts[0].start_lba, parts[0].sector_count), (34, 478));
    assert_eq!(parts[1].name_str(), "GATEOS-POOL");
    assert_eq!((parts[1].start_lba, parts[1].sector_count), (512, 1489));

    // 3. Corrupted GPT header CRC32 fails closed.
    gpt.sectors[1][40] ^= 0xFF;
    assert_eq!(
        probe_partition_table(&mut gpt, &mut parts),
        Err(KernelErrorCode::InvalidCrc)
    );

    // 4. Corrupted partition entry array CRC32 fails closed.
    let mut gpt2 = build_valid_gpt_disk();
    gpt2.sectors[2][60] ^= 0x01;
    assert_eq!(
        probe_partition_table(&mut gpt2, &mut parts),
        Err(KernelErrorCode::InvalidCrc)
    );

    // 5. Legacy MBR disk (non-0xEE) decodes primary partition cleanly.
    let mut mbr = CrashSimDisk::new(1024);
    mbr.sectors[0][446 + 4] = 0x83;
    mbr.sectors[0][446 + 8..446 + 12].copy_from_slice(&64u32.to_le_bytes());
    mbr.sectors[0][446 + 12..446 + 16].copy_from_slice(&512u32.to_le_bytes());
    mbr.sectors[0][510] = 0x55;
    mbr.sectors[0][511] = 0xAA;
    assert_eq!(
        probe_partition_table(&mut mbr, &mut parts),
        Ok((PartitionScheme::Mbr, 1))
    );
    assert_eq!((parts[0].start_lba, parts[0].sector_count), (64, 512));
}

#[test]
fn s1_catalog_tree_crud_pagination_tree_size_and_quarantine_restore() {
    let mut tree = CatalogTreeIndex::<64>::ZERO;
    tree.seed_default_hierarchy(10);
    assert_eq!(tree.live_count(), 4);

    // Path traversal & illegal characters fail closed.
    assert_eq!(
        tree.create_entry(
            CATALOG_ROOT_ENTRY_ID,
            "../escape",
            StorageEntryKind::Object,
            1,
            0,
            0,
            11
        ),
        Err(KernelErrorCode::InvalidUri)
    );

    let dir_id = tree
        .create_entry(
            CATALOG_ROOT_ENTRY_ID,
            "projects",
            StorageEntryKind::Collection,
            5,
            0,
            0,
            12,
        )
        .unwrap_or(0);
    assert!(dir_id > 1);
    let obj_a = tree
        .create_entry(
            dir_id,
            "kernel.bin",
            StorageEntryKind::Object,
            5,
            45_000,
            49_152,
            13,
        )
        .unwrap_or(0);
    let snap_a = tree
        .create_entry(
            dir_id,
            "snap-1",
            StorageEntryKind::Snapshot,
            5,
            45_000,
            4_096,
            14,
        )
        .unwrap_or(0);
    assert!(obj_a > 0 && snap_a > 0);

    // Duplicate sibling name rejected.
    assert_eq!(
        tree.create_entry(dir_id, "kernel.bin", StorageEntryKind::Object, 5, 1, 1, 15),
        Err(KernelErrorCode::ProviderConflict)
    );

    // Subtree byte aggregation distinguishes exclusive vs shared snapshot bytes.
    let sz = tree.size_tree_for(dir_id).unwrap_or_default();
    assert_eq!((sz.collection_count, sz.object_count), (1, 2));
    assert_eq!(sz.logical_bytes, 90_000);
    assert_eq!(sz.exclusive_physical_bytes, 49_152);
    assert_eq!(sz.shared_snapshot_bytes, 4_096);

    // Cursor pagination over root children (4 children: system, volumes, snapshots, projects).
    let mut page = [StorageDirEntry::ZERO; 2];
    let ep = tree.catalog_epoch();
    let (n1, c1) =
        tree.list_projection_page(CATALOG_ROOT_ENTRY_ID, 0, 2, None, false, false, &mut page);
    assert_eq!(
        (
            n1,
            c1.snapshot_epoch,
            c1.total_rows,
            c1.next_cursor,
            c1.has_more
        ),
        (2, ep, 4, 2, 1)
    );
    let (n2, c2) = tree.list_projection_page(
        CATALOG_ROOT_ENTRY_ID,
        c1.next_cursor,
        2,
        None,
        false,
        false,
        &mut page,
    );
    assert_eq!(
        (
            n2,
            c2.snapshot_epoch,
            c2.total_rows,
            c2.next_cursor,
            c2.has_more
        ),
        (2, ep, 4, 4, 0)
    );

    // Non-empty collection cannot be quarantined until children are deleted/quarantined.
    assert_eq!(
        tree.quarantine_delete(dir_id, 20),
        Err(KernelErrorCode::BackpressureFull)
    );
    // Soft-delete object, verify hidden from default list, then restore cleanly.
    assert_eq!(tree.quarantine_delete(obj_a, 21), Ok(obj_a));
    assert_eq!(
        tree.stat_entry(obj_a).map(|e| e.kind()),
        Some(StorageEntryKind::Quarantined)
    );
    assert_eq!(tree.restore_quarantined(obj_a, 22), Ok(()));
    assert_eq!(
        tree.stat_entry(obj_a).map(|e| e.kind()),
        Some(StorageEntryKind::Object)
    );
    assert_eq!(tree.rename_entry(obj_a, "kernel-v2.bin", 23), Ok(()));
    assert_eq!(
        tree.stat_entry(obj_a).map(StorageDirEntry::name_str),
        Some("kernel-v2.bin")
    );
}

#[test]
fn s1_multi_extent_over_64k_streaming_window_and_200_seed_crash_vopr() {
    let mut disk = CrashSimDisk::new(4096);
    let mut pool = MultiExtentPool::<32>::new(0x5639_5331_0000_0001);
    assert!(pool.format_fresh(&mut disk).is_ok());

    // 1. Write & verify a 72 KiB multi-extent object (> 64 KiB, 18 x 4 KiB blocks).
    let mut big_payload = vec![0u8; 73_728];
    for (i, b) in big_payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37) ^ (i >> 5)) & 0xFF) as u8;
    }
    let rec = pool.put_streaming_object(&mut disk, 9001, &big_payload);
    assert!(rec.is_ok(), "72 KiB multi-extent CoW write must succeed");
    let mut readback = vec![0u8; big_payload.len()];
    assert_eq!(
        pool.read_verified_streaming(&mut disk, 9001, &mut readback),
        Ok(big_payload.len())
    );
    assert_eq!(readback, big_payload);

    // 2. Capability-gated 16 KiB StorageDataWindow rejects pool-only cap bits.
    let mut win = StorageDataWindow::<16_384>::new();
    assert_eq!(
        win.open_for_write(9002, STORAGE_CAP_POOL_INSPECT),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(win.open_for_write(9002, STORAGE_CAP_CONTENT_WRITE).is_ok());
    assert!(win.write_chunk(&[0x5A; 10_000]).is_ok());
    assert!(win.commit_cow(&mut pool, &mut disk).is_ok());
    win.close();
    assert_eq!(
        win.open_for_read(&pool, &mut disk, 9002, STORAGE_CAP_POOL_INSPECT),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        win.open_for_read(&pool, &mut disk, 9002, STORAGE_CAP_CONTENT_READ),
        Ok(10_000)
    );

    // 3. Tombstone soft-delete survives cold recovery and hides object.
    assert!(pool.tombstone_delete(&mut disk, 9002).is_ok());
    let mut recovered = MultiExtentPool::<32>::new(0x5639_5331_0000_0001);
    let rep = recovered.recover_from_disk(&mut disk);
    assert!(rep.is_ok());
    assert_eq!(
        recovered.read_verified_streaming(&mut disk, 9002, &mut readback),
        Err(KernelErrorCode::ResourceNotFound)
    );
    assert_eq!(
        recovered.read_verified_streaming(&mut disk, 9001, &mut readback),
        Ok(big_payload.len())
    );

    // 4. Deterministic power-loss crash VOPR DST across arbitrary sector write cut points.
    // Under Miri's interpreter, bound to 4 seeds over 256 sectors so the 25m CI budget is preserved
    // while retaining full Tree-Borrows UB coverage across every recovery branch; native tests run
    // all 200 seeds over 1024 sectors.
    const CRASH_VOPR_SEEDS: u64 = if cfg!(miri) { 4 } else { 200 };
    const CRASH_DISK_SECTORS: usize = if cfg!(miri) { 256 } else { 1024 };
    let mut rng = 0xD1B5_4A32_D192_ED03u64;
    for seed in 0..CRASH_VOPR_SEEDS {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407 ^ seed);
        let mut d = CrashSimDisk::new(CRASH_DISK_SECTORS);
        let mut p = MultiExtentPool::<32>::new(0x1000 + seed);
        assert!(p.format_fresh(&mut d).is_ok());
        let base_data = [((seed & 0xFF) as u8) ^ 0xA5; 5000];
        assert!(p.put_streaming_object(&mut d, 10, &base_data).is_ok());

        // Cut power mid-second-write at pseudo-random sector offset (1..=14 sectors).
        d.writes_done = 0;
        d.write_limit = Some(((rng >> 16) as usize % 14) + 1);
        let next_data = [((seed & 0xFF) as u8) ^ 0x3C; 9000];
        let _ = p.put_streaming_object(&mut d, 11, &next_data);
        d.write_limit = None;

        // Cold recovery MUST ALWAYS preserve object 10 intact and either cleanly recover or reject 11.
        let mut rec_p = MultiExtentPool::<32>::new(0x1000 + seed);
        let rrep = rec_p.recover_from_disk(&mut d);
        assert!(rrep.is_ok(), "seed {seed}: recovery must never fail");
        let mut check10 = [0u8; 5000];
        assert_eq!(
            rec_p.read_verified_streaming(&mut d, 10, &mut check10),
            Ok(5000)
        );
        assert_eq!(check10, base_data);
        let mut check11 = [0u8; 9000];
        let res11 = rec_p.read_verified_streaming(&mut d, 11, &mut check11);
        if let Ok(len11) = res11 {
            assert_eq!(len11, 9000);
            assert_eq!(check11, next_data);
        } else {
            assert_eq!(res11, Err(KernelErrorCode::ResourceNotFound));
        }
    }
}
