//! Multi-extent CoW block pool engine (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::block_abi::BlockTransportPort;
use os_abi::crypto::{Sha256, ct_eq};
use os_abi::error::KernelErrorCode;

use crate::media::block_backend::{
    BLOCK_POOL_DATA_START_LBA, BLOCK_POOL_LOG_START_LBA, BLOCK_POOL_SB_SLOT_A_LBA,
    BLOCK_POOL_SB_SLOT_B_LBA, BLOCK_POOL_SECTOR_BYTES, BlockRecoveryReport,
};
pub use crate::pool::extent_record::{
    BlockBitmapAllocator, EXTENT_BLOCK_BYTES, EXTENT_BLOCK_SECTORS, EXTENT_FLAG_TOMBSTONE,
    EXTENT_POOL_MAX_EXTENTS, ExtentDesc, ExtentManifestRecord,
};
use crate::pool::extent_record::{EXTENT_MANIFEST_BYTES, EXTENT_MANIFEST_MAGIC};
use crate::pool::superblock::{S0_FORMAT_VERSION, S0_SUPERBLOCK_MAGIC, SuperblockRecord};

/// Immutable fixed-generation read-only snapshot pin inside [`MultiExtentPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolSnapshotPin {
    pub snapshot_id: u32,
    pub pinned_gen_epoch: u64,
    pub log_count_at_pin: u16,
    pub active: bool,
}

impl PoolSnapshotPin {
    pub const ZERO: Self = Self {
        snapshot_id: 0,
        pinned_gen_epoch: 0,
        log_count_at_pin: 0,
        active: false,
    };
}

/// Multi-extent CoW durable storage pool supporting objects `> 64 KiB` with 4 KiB streaming I/O,
/// bitmap block allocation, tombstones, fixed-generation RO snapshots, and Ping-Pong superblocks.
#[derive(Debug, Clone)]
pub struct MultiExtentPool<const MAX_LOGS: usize = 32> {
    pool_uuid: u64,
    gen_epoch: u64,
    live_physical_bytes: u64,
    last_log_crc: u32,
    log_count: usize,
    allocator: BlockBitmapAllocator<16>,
    records: [ExtentManifestRecord; MAX_LOGS],
    snapshots: [PoolSnapshotPin; 8],
    next_snapshot_id: u32,
}

impl<const MAX_LOGS: usize> MultiExtentPool<MAX_LOGS> {
    /// All-zero sentinel ensuring `SHT_NOBITS` `.bss` placement (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        pool_uuid: 0,
        gen_epoch: 0,
        live_physical_bytes: 0,
        last_log_crc: 0,
        log_count: 0,
        allocator: BlockBitmapAllocator::ZERO,
        records: [ExtentManifestRecord::ZERO; MAX_LOGS],
        snapshots: [PoolSnapshotPin::ZERO; 8],
        next_snapshot_id: 0,
    };

    #[must_use]
    pub const fn new(pool_uuid: u64) -> Self {
        Self {
            pool_uuid,
            gen_epoch: 0,
            live_physical_bytes: 0,
            last_log_crc: 0,
            log_count: 0,
            allocator: BlockBitmapAllocator::ZERO,
            records: [ExtentManifestRecord::ZERO; MAX_LOGS],
            snapshots: [PoolSnapshotPin::ZERO; 8],
            next_snapshot_id: 1,
        }
    }

    /// Initialize an all-zero `.bss` pool in-place without constructing a large stack temporary.
    pub fn init_zeroed(&mut self, pool_uuid: u64) {
        self.pool_uuid = pool_uuid;
        self.gen_epoch = 0;
        self.live_physical_bytes = 0;
        self.last_log_crc = 0;
        self.log_count = 0;
        self.allocator = BlockBitmapAllocator::ZERO;
        self.records = [ExtentManifestRecord::ZERO; MAX_LOGS];
        self.snapshots = [PoolSnapshotPin::ZERO; 8];
        self.next_snapshot_id = 1;
    }

    #[must_use]
    pub fn active_snapshot_count(&self) -> usize {
        self.snapshots.iter().filter(|s| s.active).count()
    }

    #[must_use]
    pub const fn gen_epoch(&self) -> u64 {
        self.gen_epoch
    }

    #[must_use]
    pub const fn live_physical_bytes(&self) -> u64 {
        self.live_physical_bytes
    }

    #[must_use]
    pub fn used_blocks(&self) -> usize {
        self.allocator.used_blocks()
    }

    fn write_superblock<B: BlockTransportPort>(
        &self,
        transport: &mut B,
        root_digest_prefix: [u8; 16],
    ) -> Result<(), KernelErrorCode> {
        let sb = SuperblockRecord {
            magic: S0_SUPERBLOCK_MAGIC,
            format_version: S0_FORMAT_VERSION,
            gen_epoch: self.gen_epoch,
            active_extent_count: self.log_count as u64,
            live_physical_bytes: self.live_physical_bytes,
            outbox_commit_seq: self.pool_uuid,
            root_digest_prefix,
            reserved0: 0,
            crc32c: 0,
        };
        let mut sec = [0u8; BLOCK_POOL_SECTOR_BYTES];
        sec[..64].copy_from_slice(&sb.seal_bytes());
        let lba = if (self.gen_epoch & 1) == 1 {
            BLOCK_POOL_SB_SLOT_A_LBA
        } else {
            BLOCK_POOL_SB_SLOT_B_LBA
        };
        transport.write_sectors(lba, &sec, true)
    }

    /// Format disk for multi-extent CoW operation (`gen_epoch = 1`, zeroed log & bitmap).
    pub fn format_fresh<B: BlockTransportPort>(
        &mut self,
        transport: &mut B,
    ) -> Result<(), KernelErrorCode> {
        let geom = transport.geometry();
        geom.validate()?;
        if geom.read_only || geom.sector_bytes as usize != BLOCK_POOL_SECTOR_BYTES {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if geom.total_sectors < BLOCK_POOL_DATA_START_LBA + EXTENT_BLOCK_SECTORS * 2 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let zero_sec = [0u8; BLOCK_POOL_SECTOR_BYTES];
        transport.write_sectors(BLOCK_POOL_SB_SLOT_B_LBA, &zero_sec, false)?;
        transport.write_sectors(BLOCK_POOL_LOG_START_LBA, &zero_sec, true)?;
        let data_blocks =
            ((geom.total_sectors - BLOCK_POOL_DATA_START_LBA) / EXTENT_BLOCK_SECTORS) as usize;
        self.allocator.init(data_blocks);
        self.gen_epoch = 1;
        self.live_physical_bytes = 0;
        self.last_log_crc = 0;
        self.log_count = 0;
        self.records = [ExtentManifestRecord::ZERO; MAX_LOGS];
        self.snapshots = [PoolSnapshotPin::ZERO; 8];
        self.next_snapshot_id = 1;
        self.write_superblock(transport, [0u8; 16])
    }

    /// Persist a multi-extent object (arbitrarily `> 64 KiB`) in 4 KiB CoW streaming chunks:
    /// `Extents + FLUSH -> ManifestRecord + FLUSH -> Ping-Pong SuperblockRecord + FLUSH`.
    pub fn put_streaming_object<B: BlockTransportPort>(
        &mut self,
        transport: &mut B,
        object_id: u64,
        payload: &[u8],
    ) -> Result<ExtentManifestRecord, KernelErrorCode> {
        if self.gen_epoch == 0 || object_id == 0 || payload.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.log_count >= MAX_LOGS.min(48) {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let blocks_needed = payload.len().div_ceil(EXTENT_BLOCK_BYTES);
        let mut extents = [ExtentDesc::ZERO; EXTENT_POOL_MAX_EXTENTS];
        let mut ext_count = 0usize;
        let mut remaining_blocks = blocks_needed;
        // Try contiguous allocation first; fall back to multi-extent fragmentation up to 16 extents.
        while remaining_blocks > 0 {
            if ext_count >= EXTENT_POOL_MAX_EXTENTS {
                for e in extents.iter().take(ext_count) {
                    let b0 =
                        ((e.start_lba - BLOCK_POOL_DATA_START_LBA) / EXTENT_BLOCK_SECTORS) as usize;
                    self.allocator.free_extent(
                        b0,
                        (e.sector_count as usize) / (EXTENT_BLOCK_SECTORS as usize),
                    );
                }
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let mut try_blocks = remaining_blocks;
            let mut allocated = None;
            while try_blocks > 0 {
                if let Some(b0) = self.allocator.alloc_contiguous(try_blocks) {
                    allocated = Some((b0, try_blocks));
                    break;
                }
                try_blocks /= 2;
            }
            let Some((b0, got)) = allocated else {
                for e in extents.iter().take(ext_count) {
                    let s0 =
                        ((e.start_lba - BLOCK_POOL_DATA_START_LBA) / EXTENT_BLOCK_SECTORS) as usize;
                    self.allocator.free_extent(
                        s0,
                        (e.sector_count as usize) / (EXTENT_BLOCK_SECTORS as usize),
                    );
                }
                return Err(KernelErrorCode::QuotaExceeded);
            };
            extents[ext_count] = ExtentDesc {
                start_lba: BLOCK_POOL_DATA_START_LBA + (b0 as u64) * EXTENT_BLOCK_SECTORS,
                sector_count: (got as u32) * (EXTENT_BLOCK_SECTORS as u32),
                byte_len: 0,
            };
            ext_count += 1;
            remaining_blocks -= got;
        }

        // 1. Stream 4 KiB blocks to each extent + incremental SHA-256 + final FLUSH barrier.
        let mut h = Sha256::new();
        let mut off = 0usize;
        let mut chunk_buf = [0u8; EXTENT_BLOCK_BYTES];
        for ext in extents.iter_mut().take(ext_count) {
            let ext_blocks = (ext.sector_count as usize) / (EXTENT_BLOCK_SECTORS as usize);
            let mut ext_bytes = 0usize;
            for b in 0..ext_blocks {
                let take = (payload.len() - off).min(EXTENT_BLOCK_BYTES);
                chunk_buf.fill(0);
                chunk_buf[..take].copy_from_slice(&payload[off..off + take]);
                h.update(&payload[off..off + take]);
                let lba = ext.start_lba + (b as u64) * EXTENT_BLOCK_SECTORS;
                let flush = off + take == payload.len();
                transport.write_sectors(lba, &chunk_buf, flush)?;
                off += take;
                ext_bytes += take;
            }
            ext.byte_len = ext_bytes as u32;
        }
        let digest = h.finalize();

        // 2. Append hash-chained extent manifest record + FLUSH barrier.
        let next_epoch = self.gen_epoch.saturating_add(1);
        let slot_idx = self.log_count;
        let rec = ExtentManifestRecord {
            magic: EXTENT_MANIFEST_MAGIC,
            slot_index: slot_idx as u32,
            pool_uuid: self.pool_uuid,
            gen_epoch: next_epoch,
            object_id,
            total_bytes: payload.len() as u64,
            prev_crc32c: self.last_log_crc,
            extent_count: ext_count as u16,
            flags: 0,
            content_sha256: digest,
            extents,
            crc32c: 0,
        };
        let sealed_raw = rec.seal_bytes();
        let sealed = ExtentManifestRecord::decode_and_verify(&sealed_raw)?;
        let mut sec = [0u8; BLOCK_POOL_SECTOR_BYTES];
        sec[..EXTENT_MANIFEST_BYTES].copy_from_slice(&sealed_raw);
        transport.write_sectors(BLOCK_POOL_LOG_START_LBA + (slot_idx as u64), &sec, true)?;

        // 3. Commit alternating Ping-Pong SuperblockRecord + FLUSH barrier.
        self.records[slot_idx] = sealed;
        self.log_count += 1;
        self.gen_epoch = next_epoch;
        self.last_log_crc = sealed.crc32c;
        self.live_physical_bytes = self
            .live_physical_bytes
            .saturating_add((blocks_needed * EXTENT_BLOCK_BYTES) as u64);
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&digest[..16]);
        self.write_superblock(transport, prefix)?;
        Ok(sealed)
    }

    /// Persist a CoW tombstone record marking `object_id` deleted without destroying prior history.
    pub fn tombstone_delete<B: BlockTransportPort>(
        &mut self,
        transport: &mut B,
        object_id: u64,
    ) -> Result<ExtentManifestRecord, KernelErrorCode> {
        if self.gen_epoch == 0 || object_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.log_count >= MAX_LOGS.min(48) {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let next_epoch = self.gen_epoch.saturating_add(1);
        let slot_idx = self.log_count;
        let rec = ExtentManifestRecord {
            magic: EXTENT_MANIFEST_MAGIC,
            slot_index: slot_idx as u32,
            pool_uuid: self.pool_uuid,
            gen_epoch: next_epoch,
            object_id,
            total_bytes: 0,
            prev_crc32c: self.last_log_crc,
            extent_count: 0,
            flags: EXTENT_FLAG_TOMBSTONE,
            content_sha256: [0; 32],
            extents: [ExtentDesc::ZERO; EXTENT_POOL_MAX_EXTENTS],
            crc32c: 0,
        };
        let sealed_raw = rec.seal_bytes();
        let sealed = ExtentManifestRecord::decode_and_verify(&sealed_raw)?;
        let mut sec = [0u8; BLOCK_POOL_SECTOR_BYTES];
        sec[..EXTENT_MANIFEST_BYTES].copy_from_slice(&sealed_raw);
        transport.write_sectors(BLOCK_POOL_LOG_START_LBA + (slot_idx as u64), &sec, true)?;
        self.records[slot_idx] = sealed;
        self.log_count += 1;
        self.gen_epoch = next_epoch;
        self.last_log_crc = sealed.crc32c;
        self.write_superblock(transport, [0; 16])?;
        Ok(sealed)
    }

    /// Cold-reboot recovery: replay valid extent manifest chain up to Ping-Pong `sb.gen_epoch` and
    /// rebuild the bitmap block allocator while truncating any torn tail records.
    pub fn recover_from_disk<B: BlockTransportPort>(
        &mut self,
        transport: &mut B,
    ) -> Result<BlockRecoveryReport, KernelErrorCode> {
        let geom = transport.geometry();
        geom.validate()?;
        let mut sec_a = [0u8; BLOCK_POOL_SECTOR_BYTES];
        let mut sec_b = [0u8; BLOCK_POOL_SECTOR_BYTES];
        transport.read_sectors(BLOCK_POOL_SB_SLOT_A_LBA, &mut sec_a)?;
        transport.read_sectors(BLOCK_POOL_SB_SLOT_B_LBA, &mut sec_b)?;
        let mut sb_a = [0u8; 64];
        let mut sb_b = [0u8; 64];
        sb_a.copy_from_slice(&sec_a[..64]);
        sb_b.copy_from_slice(&sec_b[..64]);
        let latest = SuperblockRecord::recover_latest(&sb_a, &sb_b)?;
        if latest.outbox_commit_seq != self.pool_uuid {
            return Err(KernelErrorCode::OwnerMismatch);
        }

        let data_blocks = ((geom.total_sectors.saturating_sub(BLOCK_POOL_DATA_START_LBA))
            / EXTENT_BLOCK_SECTORS) as usize;
        self.allocator.init(data_blocks);
        self.gen_epoch = latest.gen_epoch;
        self.live_physical_bytes = 0;
        self.last_log_crc = 0;
        self.log_count = 0;
        self.records = [ExtentManifestRecord::ZERO; MAX_LOGS];
        self.snapshots = [PoolSnapshotPin::ZERO; 8];
        self.next_snapshot_id = 1;

        let max_slots = MAX_LOGS.min(48);
        let mut truncated = 0usize;
        let mut sec = [0u8; BLOCK_POOL_SECTOR_BYTES];
        let mut raw = [0u8; EXTENT_MANIFEST_BYTES];
        for idx in 0..max_slots {
            transport.read_sectors(BLOCK_POOL_LOG_START_LBA + (idx as u64), &mut sec)?;
            raw.copy_from_slice(&sec[..EXTENT_MANIFEST_BYTES]);
            let Ok(rec) = ExtentManifestRecord::decode_and_verify(&raw) else {
                if raw.iter().any(|&b| b != 0) {
                    truncated += 1;
                }
                break;
            };
            if rec.pool_uuid != self.pool_uuid
                || rec.slot_index as usize != idx
                || rec.prev_crc32c != self.last_log_crc
                || rec.gen_epoch > latest.gen_epoch
            {
                truncated += 1;
                break;
            }
            for ext in rec.extents.iter().take(usize::from(rec.extent_count)) {
                let b0 = ((ext.start_lba.saturating_sub(BLOCK_POOL_DATA_START_LBA))
                    / EXTENT_BLOCK_SECTORS) as usize;
                let nb = (ext.sector_count as usize) / (EXTENT_BLOCK_SECTORS as usize);
                self.allocator.mark_allocated(b0, nb);
                self.live_physical_bytes = self
                    .live_physical_bytes
                    .saturating_add((nb * EXTENT_BLOCK_BYTES) as u64);
            }
            self.records[idx] = rec;
            self.log_count += 1;
            self.last_log_crc = rec.crc32c;
        }
        Ok(BlockRecoveryReport {
            gen_epoch: self.gen_epoch,
            recovered_records: self.log_count,
            truncated_tail_slots: truncated,
            live_physical_bytes: self.live_physical_bytes,
        })
    }

    /// Stream back the latest live multi-extent version of `object_id` and verify full SHA-256.
    pub fn read_verified_streaming<B: BlockTransportPort>(
        &self,
        transport: &mut B,
        object_id: u64,
        dst: &mut [u8],
    ) -> Result<usize, KernelErrorCode> {
        let Some(rec) = self.records[..self.log_count]
            .iter()
            .rev()
            .find(|r| r.object_id == object_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if (rec.flags & EXTENT_FLAG_TOMBSTONE) != 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let total = rec.total_bytes as usize;
        if dst.len() < total {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let mut h = Sha256::new();
        let mut off = 0usize;
        let mut chunk = [0u8; EXTENT_BLOCK_BYTES];
        for ext in rec.extents.iter().take(usize::from(rec.extent_count)) {
            let ext_blocks = (ext.sector_count as usize) / (EXTENT_BLOCK_SECTORS as usize);
            let mut ext_rem = ext.byte_len as usize;
            for b in 0..ext_blocks {
                if ext_rem == 0 {
                    break;
                }
                let lba = ext.start_lba + (b as u64) * EXTENT_BLOCK_SECTORS;
                transport.read_sectors(lba, &mut chunk)?;
                let take = ext_rem.min(EXTENT_BLOCK_BYTES).min(total - off);
                dst[off..off + take].copy_from_slice(&chunk[..take]);
                h.update(&chunk[..take]);
                off += take;
                ext_rem -= take;
            }
        }
        let actual = h.finalize();
        if off != total || !ct_eq(&actual, &rec.content_sha256) {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(total)
    }

    /// Pin an immutable read-only snapshot at the current `gen_epoch` (`0` data copy; CoW records
    /// remain intact as newer versions or tombstones are appended).
    pub fn create_ro_snapshot(&mut self) -> Result<PoolSnapshotPin, KernelErrorCode> {
        if self.gen_epoch == 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(slot) = self.snapshots.iter_mut().find(|s| !s.active) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let sid = self.next_snapshot_id.max(1);
        self.next_snapshot_id = sid.wrapping_add(1).max(1);
        let pin = PoolSnapshotPin {
            snapshot_id: sid,
            pinned_gen_epoch: self.gen_epoch,
            log_count_at_pin: self.log_count as u16,
            active: true,
        };
        *slot = pin;
        Ok(pin)
    }

    /// Release a previously pinned read-only snapshot.
    pub fn release_ro_snapshot(&mut self, snapshot_id: u32) -> Result<(), KernelErrorCode> {
        let Some(slot) = self
            .snapshots
            .iter_mut()
            .find(|s| s.active && s.snapshot_id == snapshot_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        *slot = PoolSnapshotPin::ZERO;
        Ok(())
    }

    /// Inspect an active snapshot pin.
    #[must_use]
    pub fn get_ro_snapshot(&self, snapshot_id: u32) -> Option<PoolSnapshotPin> {
        self.snapshots
            .iter()
            .copied()
            .find(|s| s.active && s.snapshot_id == snapshot_id)
    }

    /// Stream back `object_id` strictly as it existed at `snapshot_id`'s pinned `gen_epoch`,
    /// immune to subsequent CoW overwrites or tombstones, with full SHA-256 verification.
    pub fn read_verified_at_snapshot<B: BlockTransportPort>(
        &self,
        transport: &mut B,
        snapshot_id: u32,
        object_id: u64,
        dst: &mut [u8],
    ) -> Result<usize, KernelErrorCode> {
        let Some(pin) = self.get_ro_snapshot(snapshot_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let bound = usize::from(pin.log_count_at_pin).min(self.log_count);
        let Some(rec) = self.records[..bound]
            .iter()
            .rev()
            .find(|r| r.object_id == object_id && r.gen_epoch <= pin.pinned_gen_epoch)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if (rec.flags & EXTENT_FLAG_TOMBSTONE) != 0 {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let total = rec.total_bytes as usize;
        if dst.len() < total {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let mut h = Sha256::new();
        let mut off = 0usize;
        let mut chunk = [0u8; EXTENT_BLOCK_BYTES];
        for ext in rec.extents.iter().take(usize::from(rec.extent_count)) {
            let ext_blocks = (ext.sector_count as usize) / (EXTENT_BLOCK_SECTORS as usize);
            let mut ext_rem = ext.byte_len as usize;
            for b in 0..ext_blocks {
                if ext_rem == 0 {
                    break;
                }
                let lba = ext.start_lba + (b as u64) * EXTENT_BLOCK_SECTORS;
                transport.read_sectors(lba, &mut chunk)?;
                let take = ext_rem.min(EXTENT_BLOCK_BYTES).min(total - off);
                dst[off..off + take].copy_from_slice(&chunk[..take]);
                h.update(&chunk[..take]);
                off += take;
                ext_rem -= take;
            }
        }
        let actual = h.finalize();
        if off != total || !ct_eq(&actual, &rec.content_sha256) {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(total)
    }
}

// ── Consolidated Submodule: `superblock` ─────────────────────────────────────
/// Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` SSOT S0 dual-slot CRC32C-sealed
/// ping-pong superblock (`SuperblockRecord`) shared across bare-metal `os-sysd-bin` and `StorageEngine`.
pub mod superblock {
    use os_abi::codec::{crc32c_abi, read_u32_le, read_u64_le};
    use os_abi::error::KernelErrorCode;

    pub const S0_SUPERBLOCK_MAGIC: u32 = os_abi::constants::ABI_S0_SUPERBLOCK_MAGIC;
    pub const S0_FORMAT_VERSION: u32 = 2;

    /// 64-byte CRC32C-sealed S0 superblock written in ping-pong slots (Slot 0 / Slot 1) with FUA flush.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SuperblockRecord {
        pub magic: u32,
        pub format_version: u32,
        pub gen_epoch: u64,
        pub active_extent_count: u64,
        pub live_physical_bytes: u64,
        pub outbox_commit_seq: u64,
        pub root_digest_prefix: [u8; 16],
        pub reserved0: u32,
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<SuperblockRecord>() == 64);
    };

    impl SuperblockRecord {
        #[must_use]
        pub fn seal_bytes(&self) -> [u8; 64] {
            let mut out = [0u8; 64];
            let words = [
                u64::from(self.magic) | (u64::from(self.format_version) << 32),
                self.gen_epoch,
                self.active_extent_count,
                self.live_physical_bytes,
                self.outbox_commit_seq,
            ];
            os_abi::process::kernel_diag::write_u64_words_le(&mut out, 0, &words);
            out[40..56].copy_from_slice(&self.root_digest_prefix);
            out[56..60].copy_from_slice(&self.reserved0.to_le_bytes());
            let crc = crc32c_abi(&out[..60]);
            out[60..64].copy_from_slice(&crc.to_le_bytes());
            out
        }

        pub fn decode_and_verify(raw: &[u8; 64]) -> Result<Self, KernelErrorCode> {
            let stored_crc = read_u32_le(raw, 60);
            if crc32c_abi(&raw[..60]) != stored_crc {
                return Err(KernelErrorCode::InvalidCrc);
            }
            let magic = read_u32_le(raw, 0);
            let format_version = read_u32_le(raw, 4);
            if magic != S0_SUPERBLOCK_MAGIC || format_version != S0_FORMAT_VERSION {
                return Err(KernelErrorCode::InvalidMagic);
            }
            let mut root_digest_prefix = [0u8; 16];
            root_digest_prefix.copy_from_slice(&raw[40..56]);
            Ok(Self {
                magic,
                format_version,
                gen_epoch: read_u64_le(raw, 8),
                active_extent_count: read_u64_le(raw, 16),
                live_physical_bytes: read_u64_le(raw, 24),
                outbox_commit_seq: read_u64_le(raw, 32),
                root_digest_prefix,
                reserved0: read_u32_le(raw, 56),
                crc32c: stored_crc,
            })
        }

        /// Power-loss recovery: choose the highest valid `gen_epoch` across ping-pong superblock slots.
        pub fn recover_latest(
            slot_a: &[u8; 64],
            slot_b: &[u8; 64],
        ) -> Result<Self, KernelErrorCode> {
            match (
                Self::decode_and_verify(slot_a),
                Self::decode_and_verify(slot_b),
            ) {
                (Ok(a), Ok(b)) => Ok(if b.gen_epoch > a.gen_epoch { b } else { a }),
                (Ok(a), Err(_)) => Ok(a),
                (Err(_), Ok(b)) => Ok(b),
                (Err(_), Err(_)) => Err(KernelErrorCode::InternalCorruption),
            }
        }
    }
}
