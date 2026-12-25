//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` crash-durable block storage backend
//! over any [`BlockTransportPort`] (Ping-Pong `SuperblockRecord` + hash-chained `CommitLog` + SHA-256).

use os_abi::block_abi::BlockTransportPort;
use os_abi::codec::{crc32c_abi, read_u32_le, read_u64_le};
use os_abi::crypto::{ct_eq, sha256};
use os_abi::error::KernelErrorCode;

use crate::pool::superblock::{S0_FORMAT_VERSION, S0_SUPERBLOCK_MAGIC, SuperblockRecord};

pub const BLOCK_POOL_SECTOR_BYTES: usize = 512;
pub const BLOCK_POOL_MAX_OBJECT_BYTES: usize = 4096;
pub const BLOCK_POOL_SB_SLOT_A_LBA: u64 = 0;
pub const BLOCK_POOL_SB_SLOT_B_LBA: u64 = 8;
pub const BLOCK_POOL_LOG_START_LBA: u64 = 16;
pub const BLOCK_POOL_DATA_START_LBA: u64 = 64;
const COMMIT_LOG_REC_MAGIC: u32 = 0x474C_4F47; // "GLOG"
const COMMIT_LOG_REC_BYTES: usize = 96;

/// On-disk CRC32C-sealed, hash-chained commit-log entry for one durable object version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedLogRecord {
    pub magic: u32,
    pub slot_index: u32,
    pub pool_uuid: u64,
    pub gen_epoch: u64,
    pub object_id: u64,
    pub data_lba: u64,
    pub byte_len: u32,
    pub prev_crc32c: u32,
    pub content_sha256: [u8; 32],
    pub reserved0: [u8; 12],
    pub crc32c: u32,
}

impl PersistedLogRecord {
    const fn empty() -> Self {
        Self {
            magic: 0,
            slot_index: 0,
            pool_uuid: 0,
            gen_epoch: 0,
            object_id: 0,
            data_lba: 0,
            byte_len: 0,
            prev_crc32c: 0,
            content_sha256: [0; 32],
            reserved0: [0; 12],
            crc32c: 0,
        }
    }

    #[must_use]
    pub fn seal_bytes(&self) -> [u8; COMMIT_LOG_REC_BYTES] {
        let mut out = [0u8; COMMIT_LOG_REC_BYTES];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..8].copy_from_slice(&self.slot_index.to_le_bytes());
        out[8..16].copy_from_slice(&self.pool_uuid.to_le_bytes());
        out[16..24].copy_from_slice(&self.gen_epoch.to_le_bytes());
        out[24..32].copy_from_slice(&self.object_id.to_le_bytes());
        out[32..40].copy_from_slice(&self.data_lba.to_le_bytes());
        out[40..44].copy_from_slice(&self.byte_len.to_le_bytes());
        out[44..48].copy_from_slice(&self.prev_crc32c.to_le_bytes());
        out[48..80].copy_from_slice(&self.content_sha256);
        out[80..92].copy_from_slice(&self.reserved0);
        let crc = crc32c_abi(&out[..92]);
        out[92..96].copy_from_slice(&crc.to_le_bytes());
        out
    }

    pub fn decode_and_verify(raw: &[u8; COMMIT_LOG_REC_BYTES]) -> Result<Self, KernelErrorCode> {
        let stored_crc = read_u32_le(raw, 92);
        if crc32c_abi(&raw[..92]) != stored_crc {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let magic = read_u32_le(raw, 0);
        if magic != COMMIT_LOG_REC_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        let mut w = [0u64; 4];
        for (i, slot) in w.iter_mut().enumerate() {
            *slot = read_u64_le(raw, 8 + i * 8);
        }
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&raw[48..80]);
        let mut res = [0u8; 12];
        res.copy_from_slice(&raw[80..92]);
        Ok(Self {
            magic,
            slot_index: read_u32_le(raw, 4),
            pool_uuid: w[0],
            gen_epoch: w[1],
            object_id: w[2],
            data_lba: w[3],
            byte_len: read_u32_le(raw, 40),
            prev_crc32c: read_u32_le(raw, 44),
            content_sha256: sha,
            reserved0: res,
            crc32c: stored_crc,
        })
    }
}

/// Summary returned by [`BlockPoolStore::recover_from_disk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRecoveryReport {
    pub gen_epoch: u64,
    pub recovered_records: usize,
    pub truncated_tail_slots: usize,
    pub live_physical_bytes: u64,
}

/// Zero-heap CoW durable object pool backed by any [`BlockTransportPort`].
#[derive(Debug, Clone)]
pub struct BlockPoolStore<const MAX_LOGS: usize = 32> {
    pool_uuid: u64,
    gen_epoch: u64,
    live_physical_bytes: u64,
    last_log_crc: u32,
    next_data_lba: u64,
    log_count: usize,
    records: [PersistedLogRecord; MAX_LOGS],
}

impl<const MAX_LOGS: usize> BlockPoolStore<MAX_LOGS> {
    /// All-zero sentinel for `SHT_NOBITS` `.bss` placement (`0 B` ELF `.data`).
    pub const ZERO: Self = Self {
        pool_uuid: 0,
        gen_epoch: 0,
        live_physical_bytes: 0,
        last_log_crc: 0,
        next_data_lba: 0,
        log_count: 0,
        records: [const { PersistedLogRecord::empty() }; MAX_LOGS],
    };

    /// Initialize an all-zero `.bss` pool store in-place.
    pub fn init_zeroed(&mut self, pool_uuid: u64) {
        self.pool_uuid = pool_uuid;
        self.next_data_lba = BLOCK_POOL_DATA_START_LBA;
    }

    #[must_use]
    pub const fn new(pool_uuid: u64) -> Self {
        Self {
            pool_uuid,
            gen_epoch: 0,
            live_physical_bytes: 0,
            last_log_crc: 0,
            next_data_lba: BLOCK_POOL_DATA_START_LBA,
            log_count: 0,
            records: [const { PersistedLogRecord::empty() }; MAX_LOGS],
        }
    }

    #[must_use]
    pub const fn gen_epoch(&self) -> u64 {
        self.gen_epoch
    }

    #[must_use]
    pub const fn record_count(&self) -> usize {
        self.log_count
    }

    #[must_use]
    pub const fn live_physical_bytes(&self) -> u64 {
        self.live_physical_bytes
    }

    #[must_use]
    pub const fn is_formatted(&self) -> bool {
        self.gen_epoch > 0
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

    fn reset_volatile_state(&mut self, gen_epoch: u64) {
        self.gen_epoch = gen_epoch;
        self.live_physical_bytes = 0;
        self.last_log_crc = 0;
        self.next_data_lba = BLOCK_POOL_DATA_START_LBA;
        self.log_count = 0;
        self.records = [const { PersistedLogRecord::empty() }; MAX_LOGS];
    }

    /// Initialize a blank disk with an empty `gen_epoch = 1` Slot A superblock and zeroed log head.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn format_fresh<B: BlockTransportPort>(
        &mut self,
        transport: &mut B,
    ) -> Result<(), KernelErrorCode> {
        let geom = transport.geometry();
        geom.validate()?;
        if geom.read_only || geom.sector_bytes as usize != BLOCK_POOL_SECTOR_BYTES {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let min_sectors = BLOCK_POOL_DATA_START_LBA + 16;
        if geom.total_sectors < min_sectors {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let zero_sec = [0u8; BLOCK_POOL_SECTOR_BYTES];
        transport.write_sectors(BLOCK_POOL_SB_SLOT_B_LBA, &zero_sec, false)?;
        transport.write_sectors(BLOCK_POOL_LOG_START_LBA, &zero_sec, true)?;
        self.reset_volatile_state(1);
        self.write_superblock(transport, [0u8; 16])
    }

    /// Persist an object using strict CoW ordering: Data+FLUSH -> LogRecord+FLUSH -> Ping-Pong SB+FLUSH.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn put_durable_object<B: BlockTransportPort>(
        &mut self,
        transport: &mut B,
        object_id: u64,
        payload: &[u8],
    ) -> Result<PersistedLogRecord, KernelErrorCode> {
        if self.gen_epoch == 0
            || object_id == 0
            || payload.is_empty()
            || payload.len() > BLOCK_POOL_MAX_OBJECT_BYTES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.log_count >= MAX_LOGS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let sectors_needed = payload.len().div_ceil(BLOCK_POOL_SECTOR_BYTES) as u64;
        let geom = transport.geometry();
        if self
            .next_data_lba
            .checked_add(sectors_needed)
            .is_none_or(|end| end > geom.total_sectors)
        {
            return Err(KernelErrorCode::QuotaExceeded);
        }

        // 1. Write CoW data sectors + FLUSH barrier.
        let data_lba = self.next_data_lba;
        let mut buf = [0u8; BLOCK_POOL_MAX_OBJECT_BYTES];
        let padded_len = (sectors_needed as usize) * BLOCK_POOL_SECTOR_BYTES;
        buf[..payload.len()].copy_from_slice(payload);
        transport.write_sectors(data_lba, &buf[..padded_len], true)?;

        // 2. Seal & write hash-chained CommitLog record + FLUSH barrier.
        let digest = sha256(payload);
        let next_epoch = self.gen_epoch.saturating_add(1);
        let slot_idx = self.log_count;
        let mut sealed = PersistedLogRecord {
            magic: COMMIT_LOG_REC_MAGIC,
            slot_index: slot_idx as u32,
            pool_uuid: self.pool_uuid,
            gen_epoch: next_epoch,
            object_id,
            data_lba,
            byte_len: payload.len() as u32,
            prev_crc32c: self.last_log_crc,
            content_sha256: digest,
            reserved0: [0; 12],
            crc32c: 0,
        };
        let sealed_bytes = sealed.seal_bytes();
        sealed.crc32c = read_u32_le(&sealed_bytes, 92);
        let mut log_sec = [0u8; BLOCK_POOL_SECTOR_BYTES];
        log_sec[..COMMIT_LOG_REC_BYTES].copy_from_slice(&sealed_bytes);
        transport.write_sectors(BLOCK_POOL_LOG_START_LBA + (slot_idx as u64), &log_sec, true)?;

        // 3. Advance state and commit alternating Ping-Pong SuperblockRecord + FLUSH barrier.
        self.records[slot_idx] = sealed;
        self.log_count += 1;
        self.gen_epoch = next_epoch;
        self.last_log_crc = sealed.crc32c;
        self.live_physical_bytes = self.live_physical_bytes.saturating_add(padded_len as u64);
        self.next_data_lba = data_lba.saturating_add(sectors_needed);

        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&digest[..16]);
        self.write_superblock(transport, prefix)?;
        Ok(sealed)
    }

    /// Cold-reboot / power-loss recovery: recover latest Ping-Pong `SuperblockRecord`, replay valid
    /// hash-chained commit-log entries up to `sb.gen_epoch`, and ignore/truncate any torn tail.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn recover_from_disk<B: BlockTransportPort>(
        &mut self,
        transport: &mut B,
    ) -> Result<BlockRecoveryReport, KernelErrorCode> {
        let mut sec = [0u8; BLOCK_POOL_SECTOR_BYTES];
        let mut sb_a = [0u8; 64];
        let mut sb_b = [0u8; 64];
        transport.read_sectors(BLOCK_POOL_SB_SLOT_A_LBA, &mut sec)?;
        sb_a.copy_from_slice(&sec[..64]);
        transport.read_sectors(BLOCK_POOL_SB_SLOT_B_LBA, &mut sec)?;
        sb_b.copy_from_slice(&sec[..64]);
        let latest = SuperblockRecord::recover_latest(&sb_a, &sb_b)?;
        if latest.outbox_commit_seq != self.pool_uuid {
            return Err(KernelErrorCode::OwnerMismatch);
        }

        self.gen_epoch = latest.gen_epoch;
        self.live_physical_bytes = 0;
        self.last_log_crc = 0;
        self.next_data_lba = BLOCK_POOL_DATA_START_LBA;
        self.log_count = 0;
        self.records = [const { PersistedLogRecord::empty() }; MAX_LOGS];

        let max_slots = MAX_LOGS.min(32);
        let mut truncated = 0usize;
        let mut raw = [0u8; COMMIT_LOG_REC_BYTES];
        for idx in 0..max_slots {
            transport.read_sectors(BLOCK_POOL_LOG_START_LBA + (idx as u64), &mut sec)?;
            raw.copy_from_slice(&sec[..COMMIT_LOG_REC_BYTES]);
            let Ok(rec) = PersistedLogRecord::decode_and_verify(&raw) else {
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
            let sectors = (rec.byte_len as usize).div_ceil(BLOCK_POOL_SECTOR_BYTES) as u64;
            self.records[idx] = rec;
            self.log_count += 1;
            self.last_log_crc = rec.crc32c;
            self.live_physical_bytes = self
                .live_physical_bytes
                .saturating_add(sectors * (BLOCK_POOL_SECTOR_BYTES as u64));
            let end_lba = rec.data_lba.saturating_add(sectors);
            if end_lba > self.next_data_lba {
                self.next_data_lba = end_lba;
            }
        }

        Ok(BlockRecoveryReport {
            gen_epoch: self.gen_epoch,
            recovered_records: self.log_count,
            truncated_tail_slots: truncated,
            live_physical_bytes: self.live_physical_bytes,
        })
    }

    /// Read back an object's latest committed version and verify full 32-byte SHA-256 integrity.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn read_verified_object<B: BlockTransportPort>(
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
        let byte_len = rec.byte_len as usize;
        if dst.len() < byte_len || byte_len > BLOCK_POOL_MAX_OBJECT_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let padded_len = byte_len.div_ceil(BLOCK_POOL_SECTOR_BYTES) * BLOCK_POOL_SECTOR_BYTES;
        let mut buf = [0u8; BLOCK_POOL_MAX_OBJECT_BYTES];
        transport.read_sectors(rec.data_lba, &mut buf[..padded_len])?;
        let actual = sha256(&buf[..byte_len]);
        if !ct_eq(&actual, &rec.content_sha256) {
            return Err(KernelErrorCode::InvalidCrc);
        }
        dst[..byte_len].copy_from_slice(&buf[..byte_len]);
        Ok(byte_len)
    }
}
