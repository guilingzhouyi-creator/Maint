//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` crash-durable block storage backend
//! over any [`BlockTransportPort`] (Ping-Pong `SuperblockRecord` + hash-chained `CommitLog` + SHA-256).

use os_abi::block_abi::BlockTransportPort;
use os_abi::codec::{crc32c_abi, read_u32_le};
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
        let hdr_words = [
            u64::from(self.magic) | (u64::from(self.slot_index) << 32),
            self.pool_uuid,
            self.gen_epoch,
            self.object_id,
            self.data_lba,
            u64::from(self.byte_len) | (u64::from(self.prev_crc32c) << 32),
        ];
        os_abi::process::kernel_diag::write_u64_words_le(&mut out, 0, &hdr_words);
        os_abi::codec::write_bytes(&mut out, 48, &self.content_sha256);
        os_abi::codec::write_bytes(&mut out, 80, &self.reserved0);
        let crc = crc32c_abi(&out[..92]).to_le_bytes();
        os_abi::codec::write_bytes(&mut out, 92, &crc);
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
        os_abi::process::kernel_diag::read_u64_words_le(raw, 8, &mut w);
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
        os_abi::codec::write_bytes(&mut buf, 0, payload);
        transport.write_sectors(data_lba, &buf[..padded_len], true)?;

        // 2. Seal & write hash-chained CommitLog record + FLUSH barrier.
        let digest = sha256(payload);
        let next_epoch = self.gen_epoch.wrapping_add(1);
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
        buf[..BLOCK_POOL_SECTOR_BYTES].fill(0);
        os_abi::codec::write_bytes(&mut buf, 0, &sealed_bytes);
        transport.write_sectors(
            BLOCK_POOL_LOG_START_LBA + (slot_idx as u64),
            &buf[..BLOCK_POOL_SECTOR_BYTES],
            true,
        )?;

        // 3. Advance state and commit alternating Ping-Pong SuperblockRecord + FLUSH barrier.
        self.records[slot_idx] = sealed;
        self.log_count += 1;
        self.gen_epoch = next_epoch;
        self.last_log_crc = sealed.crc32c;
        self.live_physical_bytes = self.live_physical_bytes.wrapping_add(padded_len as u64);
        self.next_data_lba = data_lba.wrapping_add(sectors_needed);

        let mut prefix = [0u8; 16];
        os_abi::codec::write_bytes(&mut prefix, 0, &digest[..16]);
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

        self.reset_volatile_state(latest.gen_epoch);

        let max_slots = MAX_LOGS.min(32);
        let mut truncated = 0usize;
        let mut raw = [0u8; COMMIT_LOG_REC_BYTES];
        for idx in 0..max_slots {
            transport.read_sectors(BLOCK_POOL_LOG_START_LBA + (idx as u64), &mut sec)?;
            raw.copy_from_slice(&sec[..COMMIT_LOG_REC_BYTES]);
            let Ok(rec) = PersistedLogRecord::decode_and_verify(&raw) else {
                if !os_abi::is_all_zero(&raw) {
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
                .wrapping_add(sectors * (BLOCK_POOL_SECTOR_BYTES as u64));
            let end_lba = rec.data_lba.wrapping_add(sectors);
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
        self.read_verified_object_at_gen(transport, object_id, u64::MAX, dst)
    }

    /// Read back `object_id` as of an immutable fixed generation `max_gen_epoch` (RO snapshot
    /// isolation against later CoW overwrites) and verify full 32-byte SHA-256 integrity.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn read_verified_object_at_gen<B: BlockTransportPort>(
        &self,
        transport: &mut B,
        object_id: u64,
        max_gen_epoch: u64,
        dst: &mut [u8],
    ) -> Result<usize, KernelErrorCode> {
        let Some(rec) = self.records[..self.log_count]
            .iter()
            .rev()
            .find(|r| r.object_id == object_id && r.gen_epoch <= max_gen_epoch)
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
        os_abi::codec::write_bytes(dst, 0, &buf[..byte_len]);
        Ok(byte_len)
    }
}

// ── Consolidated Submodule: `gpt_probe` ─────────────────────────────────────
/// Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` read-only UEFI GPT & legacy MBR partition
/// table prober over any [`BlockTransportPort`] (`os-svc-storage`, `<= 450` lines).
pub mod gpt_probe {
    use os_abi::block_abi::BlockTransportPort;
    use os_abi::codec::{read_u32_le, read_u64_le};
    use os_abi::error::KernelErrorCode;
    use os_abi::storage_fs_abi::{PartitionDesc, PartitionScheme};

    const SECTOR_BYTES: usize = 512;
    const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
    const GPT_MIN_HEADER_SIZE: usize = 92;
    const GPT_MAX_ENTRIES: usize = 128;
    const MBR_PROTECTIVE_TYPE: u8 = 0xEE;

    /// Compact 16-entry reflected IEEE 802.3 CRC32 nibble lookup table (`0xEDB8_8320`, 64 B `.rodata`).
    const CRC32_IEEE_NIBBLE_LUT: [u32; 16] = {
        let mut lut = [0u32; 16];
        let mut i = 0u32;
        while i < 16 {
            let mut c = i;
            let mut b = 0u8;
            while b < 4 {
                c = if (c & 1) != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
                b += 1;
            }
            lut[i as usize] = c;
            i += 1;
        }
        lut
    };

    /// Incremental IEEE 802.3 CRC32 (standard UEFI GPT polynomial `0xEDB8_8320`, `const fn`).
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub const fn crc32_ieee_update(mut crc: u32, bytes: &[u8]) -> u32 {
        crc = !crc;
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            crc = (crc >> 4) ^ CRC32_IEEE_NIBBLE_LUT[((crc ^ (b as u32)) & 0x0F) as usize];
            crc = (crc >> 4) ^ CRC32_IEEE_NIBBLE_LUT[((crc ^ ((b >> 4) as u32)) & 0x0F) as usize];
            i += 1;
        }
        !crc
    }

    /// One-shot IEEE 802.3 CRC32 (`const fn`, matches UEFI GPT header & partition-array checksums).
    #[inline]
    #[must_use]
    pub const fn crc32_ieee(bytes: &[u8]) -> u32 {
        crc32_ieee_update(0, bytes)
    }

    #[inline]
    fn decode_utf16le_name(raw: &[u8], out: &mut [u8; 32]) -> u8 {
        let mut pos = 0usize;
        let mut i = 0usize;
        while i + 1 < raw.len() && pos < out.len() {
            let unit = u16::from_le_bytes([raw[i], raw[i + 1]]);
            i += 2;
            if unit == 0 {
                break;
            }
            out[pos] = if matches!(unit, 0x20..=0x7E) {
                unit as u8
            } else {
                b'?'
            };
            pos += 1;
        }
        pos as u8
    }

    /// Strictly read-only GPT / MBR partition table probe over any [`BlockTransportPort`].
    ///
    /// - Unpartitioned disks (e.g. raw `SuperblockRecord` GateOS disks) return `Ok((Raw, 0))`.
    /// - Protective MBR (`0xEE`) triggers full GPT header + partition array IEEE CRC32 validation;
    ///   corrupted/truncated GPT headers fail closed with `InvalidMagic` / `InvalidCrc` / `InvalidField`.
    /// - Non-protective MBR returns up to 4 active primary partitions as `Ok((Mbr, count))`.
    pub fn probe_partition_table<B: BlockTransportPort>(
        transport: &mut B,
        out: &mut [PartitionDesc],
    ) -> Result<(PartitionScheme, usize), KernelErrorCode> {
        let geom = transport.geometry();
        geom.validate()?;
        if geom.sector_bytes as usize != SECTOR_BYTES || geom.total_sectors < 2 {
            return Err(KernelErrorCode::InvalidField);
        }

        let mut sec = [0u8; SECTOR_BYTES];
        transport.read_sectors(0, &mut sec)?;
        if sec[510] != 0x55 || sec[511] != 0xAA {
            return Ok((PartitionScheme::Raw, 0));
        }

        let mut has_protective_mbr = false;
        for idx in 0..4usize {
            if sec[450 + idx * 16] == MBR_PROTECTIVE_TYPE {
                has_protective_mbr = true;
                break;
            }
        }

        if !has_protective_mbr {
            let mut written = 0usize;
            for idx in 0..4usize {
                let base = 446 + idx * 16;
                let ptype = sec[base + 4];
                let start = u64::from(read_u32_le(&sec, base + 8));
                let count = u64::from(read_u32_le(&sec, base + 12));
                if ptype == 0 || count == 0 {
                    continue;
                }
                if start
                    .checked_add(count)
                    .is_none_or(|e| e > geom.total_sectors)
                {
                    return Err(KernelErrorCode::InvalidLength);
                }
                if written < out.len() {
                    let d = &mut out[written];
                    *d = PartitionDesc::ZERO;
                    d.start_lba = start;
                    d.sector_count = count;
                    d.type_guid_crc32 = u32::from(ptype);
                    d.index = (idx + 1) as u16;
                    d.scheme = PartitionScheme::Mbr as u8;
                    d.flags = sec[base];
                    d.name_len = 4;
                    d.name[0] = b'm';
                    d.name[1] = b'b';
                    d.name[2] = b'r';
                    d.name[3] = b'1' + (idx as u8);
                    written += 1;
                }
            }
            return Ok((PartitionScheme::Mbr, written));
        }

        // Protective MBR present -> parse and strictly validate UEFI GPT Header at LBA 1.
        transport.read_sectors(1, &mut sec)?;
        if &sec[0..8] != GPT_SIGNATURE {
            return Err(KernelErrorCode::InvalidMagic);
        }
        let header_size = read_u32_le(&sec, 12) as usize;
        if !matches!(header_size, GPT_MIN_HEADER_SIZE..=SECTOR_BYTES) {
            return Err(KernelErrorCode::InvalidLength);
        }
        let stored_hdr_crc = read_u32_le(&sec, 16);
        (sec[16], sec[17], sec[18], sec[19]) = (0, 0, 0, 0);
        if crc32_ieee(sec.get(..header_size).unwrap_or(&[])) != stored_hdr_crc {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let my_lba = read_u64_le(&sec, 24);
        let first_usable = read_u64_le(&sec, 40);
        let last_usable = read_u64_le(&sec, 48);
        let entries_lba = read_u64_le(&sec, 72);
        let num_entries = read_u32_le(&sec, 80) as usize;
        let entry_size = read_u32_le(&sec, 84) as usize;
        let stored_entries_crc = read_u32_le(&sec, 88);

        if my_lba != 1
            || first_usable > last_usable
            || last_usable >= geom.total_sectors
            || entries_lba < 2
            || num_entries == 0
            || num_entries > GPT_MAX_ENTRIES
            || !matches!(entry_size, 128..=SECTOR_BYTES)
            || !SECTOR_BYTES.is_multiple_of(entry_size)
        {
            return Err(KernelErrorCode::InvalidField);
        }

        let entries_per_sec = SECTOR_BYTES / entry_size;
        let array_bytes = num_entries
            .checked_mul(entry_size)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let array_sectors = array_bytes.div_ceil(SECTOR_BYTES) as u64;
        if entries_lba
            .checked_add(array_sectors)
            .is_none_or(|end| end > geom.total_sectors)
        {
            return Err(KernelErrorCode::InvalidLength);
        }

        // Stream partition entry sectors once: verify full IEEE CRC32 AND extract active partitions.
        let mut running_crc = 0u32;
        let mut remaining_bytes = array_bytes;
        let mut written = 0usize;
        let mut entry_idx = 0usize;

        for s in 0..array_sectors {
            transport.read_sectors(entries_lba + s, &mut sec)?;
            let take_bytes = remaining_bytes.min(SECTOR_BYTES);
            running_crc = crc32_ieee_update(running_crc, sec.get(..take_bytes).unwrap_or(&[]));
            remaining_bytes -= take_bytes;

            for slot in 0..entries_per_sec {
                if entry_idx >= num_entries {
                    break;
                }
                let off = slot * entry_size;
                let Some(raw) = sec.get(off..off + 128) else {
                    break;
                };
                let cur_idx = entry_idx;
                entry_idx += 1;
                if os_abi::is_all_zero(&raw[0..16]) {
                    continue;
                }
                let start_lba = read_u64_le(raw, 32);
                let end_lba = read_u64_le(raw, 40);
                if start_lba == 0 || end_lba < start_lba || end_lba >= geom.total_sectors {
                    return Err(KernelErrorCode::InvalidLength);
                }
                let sector_count = end_lba - start_lba + 1;
                let attrs = read_u64_le(raw, 48);
                if written < out.len() {
                    let d = &mut out[written];
                    *d = PartitionDesc::ZERO;
                    d.start_lba = start_lba;
                    d.sector_count = sector_count;
                    d.type_guid_crc32 = crc32_ieee(&raw[0..16]);
                    d.part_guid_crc32 = crc32_ieee(&raw[16..32]);
                    d.index = (cur_idx + 1) as u16;
                    d.scheme = PartitionScheme::Gpt as u8;
                    d.flags = (attrs & 0xFF) as u8;
                    d.name_len = decode_utf16le_name(&raw[56..128], &mut d.name);
                    written += 1;
                }
            }
        }

        if running_crc != stored_entries_crc {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok((PartitionScheme::Gpt, written))
    }
}
