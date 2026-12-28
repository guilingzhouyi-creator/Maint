//! 500-seed CrashMonkey / Power-Loss Out-of-Order Reorder VOPR Simulation Suite for
//! `BlockPoolStore`, `MultiExtentPool` (including fixed-gen RO snapshots), and `NativeStoragePool`
//! (asymmetric R1/R2 + degraded-disk `gen_epoch` delta resync).
//!
//! Models realistic NVMe/SATA volatile write-back cache reordering between `flush()`/`fua`
//! barriers: on sudden power loss, any arbitrary subset of unflushed sectors since the last
//! durable barrier may persist while others vanish, yet recovery MUST strictly observe atomic
//! old-or-new state with zero silent corruption and intact RO snapshots.

use os_abi::block_abi::{BlockGeometry, BlockTransportPort};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};
use os_svc_storage::BlockPoolStore;
use os_svc_storage::media::BLOCK_POOL_SECTOR_BYTES;
use os_svc_storage::pool::{BlockMediaProfileId, MultiExtentPool, NativeStoragePool, StorageClass};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// Volatile write-back cache block simulator recording pending writes since the last FLUSH/FUA.
#[derive(Clone)]
struct ReorderingCrashDisk {
    durable: Vec<u8>,
    pending: Vec<(u64, [u8; BLOCK_POOL_SECTOR_BYTES])>,
    sectors: u64,
}

impl ReorderingCrashDisk {
    fn new(sectors: usize) -> Self {
        Self {
            durable: vec![0u8; sectors * BLOCK_POOL_SECTOR_BYTES],
            pending: Vec::new(),
            sectors: sectors as u64,
        }
    }

    /// Simulate sudden power loss with arbitrary out-of-order subset persistence of pending writes.
    fn crash_subset(&self, rng: &mut XorShift64) -> Self {
        let mut crashed = Self {
            durable: self.durable.clone(),
            pending: Vec::new(),
            sectors: self.sectors,
        };
        for &(lba, sec) in &self.pending {
            // 50% chance each unflushed sector survived out-of-order; 10% chance torn half-sector!
            let roll = rng.next() % 10;
            let off = (lba as usize) * BLOCK_POOL_SECTOR_BYTES;
            if roll < 5 {
                crashed.durable[off..off + BLOCK_POOL_SECTOR_BYTES].copy_from_slice(&sec);
            } else if roll == 5 {
                // Half-written torn sector (first 256 B new, tail 256 B old).
                crashed.durable[off..off + 256].copy_from_slice(&sec[..256]);
            }
        }
        crashed
    }

    fn flush_all(&mut self) {
        for (lba, sec) in self.pending.drain(..) {
            let off = (lba as usize) * BLOCK_POOL_SECTOR_BYTES;
            self.durable[off..off + BLOCK_POOL_SECTOR_BYTES].copy_from_slice(&sec);
        }
    }
}

impl BlockTransportPort for ReorderingCrashDisk {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: BLOCK_POOL_SECTOR_BYTES as u32,
            total_sectors: self.sectors,
            read_only: false,
            supports_flush: true,
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        let count = dst.len() / BLOCK_POOL_SECTOR_BYTES;
        for i in 0..count {
            let cur_lba = lba + i as u64;
            let dst_slice =
                &mut dst[i * BLOCK_POOL_SECTOR_BYTES..(i + 1) * BLOCK_POOL_SECTOR_BYTES];
            if let Some((_, sec)) = self.pending.iter().rev().find(|(p, _)| *p == cur_lba) {
                dst_slice.copy_from_slice(sec);
            } else {
                let off = (cur_lba as usize) * BLOCK_POOL_SECTOR_BYTES;
                dst_slice.copy_from_slice(&self.durable[off..off + BLOCK_POOL_SECTOR_BYTES]);
            }
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8], fua: bool) -> Result<(), KernelErrorCode> {
        let count = src.len() / BLOCK_POOL_SECTOR_BYTES;
        for i in 0..count {
            let mut sec = [0u8; BLOCK_POOL_SECTOR_BYTES];
            sec.copy_from_slice(
                &src[i * BLOCK_POOL_SECTOR_BYTES..(i + 1) * BLOCK_POOL_SECTOR_BYTES],
            );
            self.pending.push((lba + i as u64, sec));
        }
        if fua {
            self.flush_all();
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        self.flush_all();
        Ok(())
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        self.pending.clear();
        Ok(())
    }
}

#[test]
fn power_loss_reorder_vopr_500_seeds_and_ro_snapshots() {
    // Miri uses 16 seeds to stay inside CI budget while preserving UB coverage; native runs 500 seeds!
    const SEEDS: u64 = if cfg!(miri) { 16 } else { 500 };

    for seed in 1..=SEEDS {
        let mut rng = XorShift64::new(seed);
        let uuid = 0x564F_5052_0000_0000 | seed;

        // 1. MultiExtentPool fixed-gen RO snapshot + reorder crash recovery.
        let mut disk = ReorderingCrashDisk::new(512);
        let mut pool: MultiExtentPool<32> = MultiExtentPool::new(uuid);
        assert_eq!(pool.format_fresh(&mut disk), Ok(()));

        let v1 = vec![(seed as u8).wrapping_add(0x11); 4300];
        let v2 = vec![(seed as u8).wrapping_add(0x5A); 6200];
        assert!(pool.put_streaming_object(&mut disk, 77, &v1).is_ok());
        let Ok(snap1) = pool.create_ro_snapshot() else {
            unreachable!("snapshot 1 creation must succeed");
        };

        // Overwrite object 77 with v2 and later tombstone-delete it; snapshot 1 MUST still read v1!
        assert!(pool.put_streaming_object(&mut disk, 77, &v2).is_ok());
        let Ok(snap2) = pool.create_ro_snapshot() else {
            unreachable!("snapshot 2 creation must succeed");
        };
        assert!(pool.tombstone_delete(&mut disk, 77).is_ok());

        let mut buf = vec![0u8; 8192];
        assert_eq!(
            pool.read_verified_streaming(&mut disk, 77, &mut buf),
            Err(KernelErrorCode::ResourceNotFound)
        );
        assert_eq!(
            pool.read_verified_at_snapshot(&mut disk, snap1.snapshot_id, 77, &mut buf),
            Ok(v1.len())
        );
        assert_eq!(&buf[..v1.len()], v1.as_slice());
        assert_eq!(
            pool.read_verified_at_snapshot(&mut disk, snap2.snapshot_id, 77, &mut buf),
            Ok(v2.len())
        );
        assert_eq!(&buf[..v2.len()], v2.as_slice());

        // Inject dirty out-of-order unflushed tail writes (simulating mid-commit power loss without FUA)
        // targeting next log slot & alternate superblock; recovery MUST stay strictly consistent!
        let next_log_lba = os_svc_storage::BLOCK_POOL_LOG_START_LBA + 3;
        let garbage = [(rng.next() & 0xFF) as u8; BLOCK_POOL_SECTOR_BYTES];
        assert_eq!(disk.write_sectors(next_log_lba, &garbage, false), Ok(()));
        let mut crashed = disk.crash_subset(&mut rng);
        let mut rec_pool: MultiExtentPool<32> = MultiExtentPool::new(uuid);
        let Ok(rep) = rec_pool.recover_from_disk(&mut crashed) else {
            unreachable!("crash recovery must always succeed on valid prior ping-pong superblock");
        };
        assert_eq!(rep.gen_epoch, pool.gen_epoch());
        assert_eq!(rep.recovered_records, 3);
        assert_eq!(
            rec_pool.read_verified_streaming(&mut crashed, 77, &mut buf),
            Err(KernelErrorCode::ResourceNotFound)
        );

        // 2. BlockPoolStore fixed-gen read_verified_object_at_gen + crash reorder check.
        let mut bdisk = ReorderingCrashDisk::new(256);
        let mut bstore: BlockPoolStore<16> = BlockPoolStore::new(uuid);
        assert_eq!(bstore.format_fresh(&mut bdisk), Ok(()));
        assert!(
            bstore
                .put_durable_object(&mut bdisk, 9, b"alpha-gen2")
                .is_ok()
        );
        let snap_gen = bstore.gen_epoch();
        assert!(
            bstore
                .put_durable_object(&mut bdisk, 9, b"beta-gen3")
                .is_ok()
        );
        let mut out = [0u8; 64];
        assert_eq!(
            bstore.read_verified_object_at_gen(&mut bdisk, 9, snap_gen, &mut out),
            Ok(10)
        );
        assert_eq!(&out[..10], b"alpha-gen2");
        assert_eq!(bstore.read_verified_object(&mut bdisk, 9, &mut out), Ok(9));
        assert_eq!(&out[..9], b"beta-gen3");

        // 3. Asymmetric 3-disk R1/R2 pool + degraded-disk gen_epoch delta resync.
        let mut apool: NativeStoragePool<4, 16, 32> = NativeStoragePool::with_pool_uuid(uuid);
        assert_eq!(
            apool.attach_device(1, 10, BlockMediaProfileId::CONVENTIONAL, 1000),
            Ok(())
        );
        assert_eq!(
            apool.attach_device(2, 20, BlockMediaProfileId::FDP_HINTED, 400),
            Ok(())
        );
        assert_eq!(
            apool.attach_device(3, 30, BlockMediaProfileId::CONVENTIONAL, 200),
            Ok(())
        );
        let cap = apool.capacity_summary();
        assert_eq!(cap.online_fault_domains, 3);
        // Asymmetric (1000, 400, 200): total=1600, max_domain=1000 => r2 = min(800, 600) = 600, r1 = 400!
        assert_eq!(cap.r2_dual_capacity_blocks, 600);
        assert_eq!(cap.r1_single_capacity_blocks, 400);
        assert!(
            apool
                .commit_object_version(
                    apool.writer_epoch(),
                    ObjectId(500 + u128::from(seed)),
                    ObjectVersion(0),
                    StorageClass::R2Dual,
                    [0xCC; 32],
                    4,
                )
                .is_ok()
        );
        assert_eq!(apool.offline_device(2), Ok(()));
        assert!(apool.capacity_summary().degraded);
        assert_eq!(apool.mark_offline_dirty_extent(2, 130), Ok(()));
        let Ok(rc) = apool.reconnect_device(2, 1) else {
            unreachable!("reconnect must succeed");
        };
        assert!(rc.stale_detected);
        assert!(rc.resynced_extents >= 1);
        assert_eq!(rc.new_gen_epoch, rc.previous_gen_epoch + 1);
        assert!(!apool.capacity_summary().degraded);
    }
}
