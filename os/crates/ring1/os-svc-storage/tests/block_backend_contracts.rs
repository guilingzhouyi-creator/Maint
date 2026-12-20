//! Crash-recovery & cold-reboot persistence contracts for `os-svc-storage::BlockPoolStore`.

use os_abi::block_abi::{BlockGeometry, BlockTransportPort};
use os_abi::error::KernelErrorCode;
use os_svc_storage::{
    BLOCK_POOL_DATA_START_LBA, BLOCK_POOL_LOG_START_LBA, BLOCK_POOL_SB_SLOT_B_LBA, BlockPoolStore,
};

macro_rules! must_ok {
    ($expr:expr) => {{
        let res = $expr;
        assert!(res.is_ok(), "unexpected error: {:?}", res.err());
        let Ok(val) = res else {
            return;
        };
        val
    }};
}

struct MemBlockDisk {
    sectors: Vec<[u8; 512]>,
    read_only: bool,
    flushes: u32,
}

impl MemBlockDisk {
    fn new(total_sectors: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; total_sectors],
            read_only: false,
            flushes: 0,
        }
    }
}

impl BlockTransportPort for MemBlockDisk {
    fn geometry(&self) -> BlockGeometry {
        BlockGeometry {
            sector_bytes: 512,
            total_sectors: self.sectors.len() as u64,
            supports_flush: true,
            read_only: self.read_only,
        }
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
        if dst.is_empty() || !dst.len().is_multiple_of(512) {
            return Err(KernelErrorCode::InvalidLength);
        }
        let n = dst.len() / 512;
        let start = lba as usize;
        if start + n > self.sectors.len() {
            return Err(KernelErrorCode::InvalidField);
        }
        for i in 0..n {
            dst[i * 512..(i + 1) * 512].copy_from_slice(&self.sectors[start + i]);
        }
        Ok(())
    }

    fn write_sectors(
        &mut self,
        lba: u64,
        src: &[u8],
        flush_fua: bool,
    ) -> Result<(), KernelErrorCode> {
        if self.read_only {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if src.is_empty() || !src.len().is_multiple_of(512) {
            return Err(KernelErrorCode::InvalidLength);
        }
        let n = src.len() / 512;
        let start = lba as usize;
        if start + n > self.sectors.len() {
            return Err(KernelErrorCode::InvalidField);
        }
        for i in 0..n {
            self.sectors[start + i].copy_from_slice(&src[i * 512..(i + 1) * 512]);
        }
        if flush_fua {
            self.flushes += 1;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), KernelErrorCode> {
        self.flushes += 1;
        Ok(())
    }

    fn quiesce_and_reset(&mut self) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

#[test]
fn cold_reboot_recovery_replays_ping_pong_superblock_and_verifies_sha256() {
    let mut disk = MemBlockDisk::new(256);
    let uuid = 0x4741_5445_4F53_5132;
    let mut pool = BlockPoolStore::<32>::new(uuid);
    must_ok!(pool.format_fresh(&mut disk));
    must_ok!(pool.put_durable_object(&mut disk, 101, b"GateOS-Q2-Persisted-Object-Alpha"));
    must_ok!(pool.put_durable_object(&mut disk, 202, b"GateOS-Q2-Persisted-Object-Beta-v2"));
    assert_eq!(pool.gen_epoch(), 3);
    assert!(disk.flushes >= 7);

    // Cold reboot: construct brand-new empty pool over the persisted disk sectors.
    let mut rebooted = BlockPoolStore::<32>::new(uuid);
    let rep = must_ok!(rebooted.recover_from_disk(&mut disk));
    assert_eq!(rep.gen_epoch, 3);
    assert_eq!(rep.recovered_records, 2);
    assert_eq!(rep.truncated_tail_slots, 0);

    let mut out = [0u8; 64];
    let n1 = must_ok!(rebooted.read_verified_object(&mut disk, 101, &mut out));
    assert_eq!(&out[..n1], b"GateOS-Q2-Persisted-Object-Alpha");
    let n2 = must_ok!(rebooted.read_verified_object(&mut disk, 202, &mut out));
    assert_eq!(&out[..n2], b"GateOS-Q2-Persisted-Object-Beta-v2");
}

#[test]
fn torn_superblock_slot_b_and_uncommitted_log_tail_recover_cleanly_and_catch_bitflips() {
    let mut disk = MemBlockDisk::new(256);
    let uuid = 0xDEAD_BEEF_CAFE_0002;
    let mut pool = BlockPoolStore::<32>::new(uuid);
    must_ok!(pool.format_fresh(&mut disk));
    // gen_epoch=2 writes Slot B; gen_epoch=3 writes Slot A.
    must_ok!(pool.put_durable_object(&mut disk, 1, b"obj-one"));
    must_ok!(pool.put_durable_object(&mut disk, 2, b"obj-two"));

    // Corrupt Slot B (power cut mid-superblock write) & inject torn garbage at commit-log slot 2.
    disk.sectors[BLOCK_POOL_SB_SLOT_B_LBA as usize][0] ^= 0xFF;
    disk.sectors[(BLOCK_POOL_LOG_START_LBA + 2) as usize][0..8].copy_from_slice(&[0xAB; 8]);

    let mut recovered = BlockPoolStore::<32>::new(uuid);
    let rep = must_ok!(recovered.recover_from_disk(&mut disk));
    assert_eq!(rep.gen_epoch, 3);
    assert_eq!(rep.recovered_records, 2);
    assert_eq!(rep.truncated_tail_slots, 1);

    // Silent data sector bit-flip MUST be caught fail-closed by SHA-256 verification.
    disk.sectors[BLOCK_POOL_DATA_START_LBA as usize][0] ^= 0x01;
    let mut out = [0u8; 64];
    assert_eq!(
        recovered.read_verified_object(&mut disk, 1, &mut out),
        Err(KernelErrorCode::InvalidCrc)
    );

    // Wrong pool UUID fails closed.
    let mut foreign = BlockPoolStore::<32>::new(0x1111_2222_3333_4444);
    assert_eq!(
        foreign.recover_from_disk(&mut disk),
        Err(KernelErrorCode::OwnerMismatch)
    );
}
