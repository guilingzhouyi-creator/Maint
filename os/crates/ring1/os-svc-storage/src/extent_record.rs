//! BlockPoolStore V3 bitmap block allocator and CRC32C-sealed on-disk multi-extent manifest
//! codec (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 B `.data`, `<= 450` lines).

use os_abi::codec::{crc32c_abi, read_u32_le, read_u64_le, write_bytes};
use os_abi::error::KernelErrorCode;

/// 4 KiB allocation unit (`8 × 512 B` sectors).
pub const EXTENT_BLOCK_BYTES: usize = 4_096;
pub const EXTENT_BLOCK_SECTORS: u64 = 8;
/// Maximum extents tracked per V3 multi-extent object (`16` extents -> multi-MiB runs).
pub const EXTENT_POOL_MAX_EXTENTS: usize = 16;
/// On-disk V3 manifest record magic (`"GMX3"`).
pub(crate) const EXTENT_MANIFEST_MAGIC: u32 = 0x474D_5833;
pub(crate) const EXTENT_MANIFEST_BYTES: usize = 352;
/// Manifest flag indicating a CoW soft-delete tombstone record.
pub const EXTENT_FLAG_TOMBSTONE: u16 = 1 << 0;

/// Fixed-capacity `u64` bitmap block allocator (`WORDS × 64` 4 KiB blocks, 0 heap, 0 B `.data`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockBitmapAllocator<const WORDS: usize = 16> {
    words: [u64; WORDS],
    total_blocks: usize,
    next_free_word_hint: usize,
}

impl<const WORDS: usize> BlockBitmapAllocator<WORDS> {
    pub const ZERO: Self = Self {
        words: [0; WORDS],
        total_blocks: 0,
        next_free_word_hint: 0,
    };

    pub fn init(&mut self, total_blocks: usize) {
        self.words = [0; WORDS];
        self.total_blocks = total_blocks.min(WORDS * 64);
        self.next_free_word_hint = 0;
    }

    #[inline(always)]
    #[must_use]
    pub const fn capacity_blocks(&self) -> usize {
        self.total_blocks
    }

    #[must_use]
    pub fn used_blocks(&self) -> usize {
        let mut used = 0usize;
        for &w in &self.words {
            used += w.count_ones() as usize;
        }
        used
    }

    #[inline(always)]
    fn is_set(&self, idx: usize) -> bool {
        idx < self.total_blocks && (self.words[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    #[inline(always)]
    fn set(&mut self, idx: usize, val: bool) {
        if idx < self.total_blocks {
            if val {
                self.words[idx >> 6] |= 1u64 << (idx & 63);
            } else {
                self.words[idx >> 6] &= !(1u64 << (idx & 63));
            }
        }
    }

    /// Allocate `count` contiguous 4 KiB blocks; fast-paths `count == 1` via `next_free_word_hint`.
    pub fn alloc_contiguous(&mut self, count: usize) -> Option<usize> {
        if count == 0 || count > self.total_blocks {
            return None;
        }
        if count == 1 && WORDS > 0 {
            let start_w = self.next_free_word_hint % WORDS;
            for step in 0..WORDS {
                let w = (start_w + step) % WORDS;
                let base = w * 64;
                if base >= self.total_blocks {
                    continue;
                }
                let rem = (self.total_blocks - base).min(64);
                let valid = if rem == 64 {
                    u64::MAX
                } else {
                    (1u64 << rem) - 1
                };
                let free = (!self.words[w]) & valid;
                if free != 0 {
                    let bit = free.trailing_zeros() as usize;
                    let idx = base + bit;
                    self.words[w] |= 1u64 << bit;
                    self.next_free_word_hint = w;
                    return Some(idx);
                }
            }
            return None;
        }
        let (mut run_start, mut run_len) = (0usize, 0usize);
        for idx in 0..self.total_blocks {
            if !self.is_set(idx) {
                if run_len == 0 {
                    run_start = idx;
                }
                run_len += 1;
                if run_len == count {
                    for b in run_start..run_start + count {
                        self.set(b, true);
                    }
                    self.next_free_word_hint = (run_start + count).min(self.total_blocks) >> 6;
                    return Some(run_start);
                }
            } else {
                run_len = 0;
            }
        }
        None
    }

    /// Mark an explicit `[start..start+count)` extent as allocated (used during crash recovery).
    pub fn mark_allocated(&mut self, start: usize, count: usize) {
        for b in start..start.saturating_add(count).min(self.total_blocks) {
            self.set(b, true);
        }
    }

    /// Free `[start..start+count)` blocks back to the bitmap allocator.
    pub fn free_extent(&mut self, start: usize, count: usize) {
        for b in start..start.saturating_add(count).min(self.total_blocks) {
            self.set(b, false);
        }
        if count > 0 {
            self.next_free_word_hint = self.next_free_word_hint.min(start >> 6);
        }
    }
}

/// One contiguous on-disk extent (`start_lba`, `sector_count`, `byte_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExtentDesc {
    pub start_lba: u64,
    pub sector_count: u32,
    pub byte_len: u32,
}

impl ExtentDesc {
    pub const ZERO: Self = Self {
        start_lba: 0,
        sector_count: 0,
        byte_len: 0,
    };
}

/// Hash-chained, CRC32C-sealed on-disk V3 multi-extent object or tombstone record (`352 B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentManifestRecord {
    pub magic: u32,
    pub slot_index: u32,
    pub pool_uuid: u64,
    pub gen_epoch: u64,
    pub object_id: u64,
    pub total_bytes: u64,
    pub prev_crc32c: u32,
    pub extent_count: u16,
    pub flags: u16,
    pub content_sha256: [u8; 32],
    pub extents: [ExtentDesc; EXTENT_POOL_MAX_EXTENTS],
    pub crc32c: u32,
}

impl ExtentManifestRecord {
    pub const ZERO: Self = Self {
        magic: 0,
        slot_index: 0,
        pool_uuid: 0,
        gen_epoch: 0,
        object_id: 0,
        total_bytes: 0,
        prev_crc32c: 0,
        extent_count: 0,
        flags: 0,
        content_sha256: [0; 32],
        extents: [ExtentDesc::ZERO; EXTENT_POOL_MAX_EXTENTS],
        crc32c: 0,
    };

    #[must_use]
    pub fn seal_bytes(&self) -> [u8; EXTENT_MANIFEST_BYTES] {
        let mut out = [0u8; EXTENT_MANIFEST_BYTES];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.slot_index.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.pool_uuid.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.gen_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.object_id.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.total_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.prev_crc32c.to_le_bytes());
        let _ = write_bytes(&mut out, 44, &self.extent_count.to_le_bytes());
        let _ = write_bytes(&mut out, 46, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.content_sha256);
        for (i, ext) in self.extents.iter().enumerate() {
            let base = 80 + i * 16;
            let _ = write_bytes(&mut out, base, &ext.start_lba.to_le_bytes());
            let _ = write_bytes(&mut out, base + 8, &ext.sector_count.to_le_bytes());
            let _ = write_bytes(&mut out, base + 12, &ext.byte_len.to_le_bytes());
        }
        let crc = crc32c_abi(&out[..348]);
        let _ = write_bytes(&mut out, 348, &crc.to_le_bytes());
        out
    }

    pub fn decode_and_verify(raw: &[u8; EXTENT_MANIFEST_BYTES]) -> Result<Self, KernelErrorCode> {
        let stored_crc = read_u32_le(raw, 348);
        if crc32c_abi(&raw[..348]) != stored_crc {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let magic = read_u32_le(raw, 0);
        if magic != EXTENT_MANIFEST_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        let ext_n = u16::from_le_bytes([raw[44], raw[45]]);
        if usize::from(ext_n) > EXTENT_POOL_MAX_EXTENTS {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&raw[48..80]);
        let mut extents = [ExtentDesc::ZERO; EXTENT_POOL_MAX_EXTENTS];
        for (i, ext) in extents.iter_mut().enumerate() {
            let base = 80 + i * 16;
            *ext = ExtentDesc {
                start_lba: read_u64_le(raw, base),
                sector_count: read_u32_le(raw, base + 8),
                byte_len: read_u32_le(raw, base + 12),
            };
        }
        Ok(Self {
            magic,
            slot_index: read_u32_le(raw, 4),
            pool_uuid: read_u64_le(raw, 8),
            gen_epoch: read_u64_le(raw, 16),
            object_id: read_u64_le(raw, 24),
            total_bytes: read_u64_le(raw, 32),
            prev_crc32c: read_u32_le(raw, 40),
            extent_count: ext_n,
            flags: u16::from_le_bytes([raw[46], raw[47]]),
            content_sha256: sha,
            extents,
            crc32c: stored_crc,
        })
    }
}
