//! Cold LZ77-compressed history archive (`ColdHistoryArchive`, `32 KiB` `.bss` pool + 2-slot
//! LRU block cache) for Ring 2 `os-console` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::display_abi::PackedCell;

use crate::render::history_codec::{compress_lz77_block, decompress_lz77_block};
use crate::render::scrollback::decode_encoded_rle;

/// Circular `.bss` byte pool holding LZ77-compressed cold history blocks (`32 KiB`).
pub const COLD_ARCHIVE_POOL_BYTES: usize = 32_768;
const COLD_ARCHIVE_POOL_MASK: usize = COLD_ARCHIVE_POOL_BYTES - 1;
/// Maximum retained compressed cold blocks (`24 * 64 = 1,536` cold lines + `256` hot lines).
pub const COLD_ARCHIVE_MAX_BLOCKS: usize = 24;
/// Maximum Color-Run RLE rows packed into one cold block before LZ77 compression.
pub const COLD_BLOCK_MAX_LINES: usize = 64;
/// Uncompressed raw staging capacity per cold block (`4 KiB`).
pub const COLD_RAW_BLOCK_CAP: usize = 4_096;
/// Framed header size per RLE row inside a raw block: `[len_lo, len_hi, cell_len, default_bg]`.
const ROW_FRAME_HDR_BYTES: usize = 4;

#[derive(Debug, Clone, Copy, Default)]
struct ColdBlockDesc {
    block_id: u32,
    pool_off: u32,
    comp_len: u16,
    line_count: u8,
    is_raw: u8,
}

impl ColdBlockDesc {
    const ZERO: Self = Self {
        block_id: 0,
        pool_off: 0,
        comp_len: 0,
        line_count: 0,
        is_raw: 0,
    };
}

/// Zero-heap `.bss` cold history archive (`32 KiB` LZ77 pool + `4 KiB` staging + 2-slot LRU).
#[derive(Debug, Clone)]
pub struct ColdHistoryArchive {
    descs: [ColdBlockDesc; COLD_ARCHIVE_MAX_BLOCKS],
    pool: [u8; COLD_ARCHIVE_POOL_BYTES],
    stage_buf: [u8; COLD_RAW_BLOCK_CAP],
    stage_offs: [u16; COLD_BLOCK_MAX_LINES],
    stage_len: u16,
    stage_lines: u8,
    block_head: u32,
    block_tail: u32,
    next_block_id: u32,
    sealed_lines: u32,
    pool_write_pos: u64,
    pool_oldest_pos: u64,
    lru_buf: [[u8; COLD_RAW_BLOCK_CAP]; 2],
    lru_offs: [[u16; COLD_BLOCK_MAX_LINES]; 2],
    lru_block_id: [u32; 2],
    lru_raw_len: [u16; 2],
    lru_line_count: [u8; 2],
    lru_stamp: [u32; 2],
    lru_clock: u32,
    pub lru_hits: u32,
    pub lru_misses: u32,
}

impl Default for ColdHistoryArchive {
    fn default() -> Self {
        Self::ZERO
    }
}

impl ColdHistoryArchive {
    /// All-zero initializer keeping the entire archive in `.bss` (`SHT_NOBITS`, `+0 B` ELF).
    // ALLOW_REASON: const ZERO initializer is placed strictly into static `.bss` (zero stack frame copy).
    #[allow(clippy::large_stack_arrays)]
    pub const ZERO: Self = Self {
        descs: [ColdBlockDesc::ZERO; COLD_ARCHIVE_MAX_BLOCKS],
        pool: [0u8; COLD_ARCHIVE_POOL_BYTES],
        stage_buf: [0u8; COLD_RAW_BLOCK_CAP],
        stage_offs: [0u16; COLD_BLOCK_MAX_LINES],
        stage_len: 0,
        stage_lines: 0,
        block_head: 0,
        block_tail: 0,
        next_block_id: 0,
        sealed_lines: 0,
        pool_write_pos: 0,
        pool_oldest_pos: 0,
        lru_buf: [[0u8; COLD_RAW_BLOCK_CAP]; 2],
        lru_offs: [[0u16; COLD_BLOCK_MAX_LINES]; 2],
        lru_block_id: [0; 2],
        lru_raw_len: [0; 2],
        lru_line_count: [0; 2],
        lru_stamp: [0; 2],
        lru_clock: 0,
        lru_hits: 0,
        lru_misses: 0,
    };

    #[inline(always)]
    #[must_use]
    pub const fn sealed_block_count(&self) -> usize {
        self.block_tail.wrapping_sub(self.block_head) as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_lines(&self) -> usize {
        (self.sealed_lines as usize).saturating_add(self.stage_lines as usize)
    }

    #[inline(always)]
    #[must_use]
    pub const fn pool_used_bytes(&self) -> usize {
        self.pool_write_pos.saturating_sub(self.pool_oldest_pos) as usize
    }

    /// Clear all cold blocks, staging buffer, and LRU cache in O(1) without zeroing `44 KiB`.
    pub fn clear(&mut self) {
        self.stage_len = 0;
        self.stage_lines = 0;
        self.block_head = 0;
        self.block_tail = 0;
        self.sealed_lines = 0;
        self.pool_write_pos = 0;
        self.pool_oldest_pos = 0;
        self.lru_block_id = [0; 2];
        self.lru_line_count = [0; 2];
    }

    /// Append one evicted Color-Run RLE row from hot `ScrollbackRing` into cold archive.
    #[inline(never)]
    pub fn push_encoded_rle_line(&mut self, rle_bytes: &[u8], cell_len: u8, default_bg: u8) {
        let need = ROW_FRAME_HDR_BYTES.saturating_add(rle_bytes.len());
        if need > COLD_RAW_BLOCK_CAP {
            return;
        }
        if usize::from(self.stage_lines) >= COLD_BLOCK_MAX_LINES
            || usize::from(self.stage_len).saturating_add(need) > COLD_RAW_BLOCK_CAP
        {
            self.seal_staged_block();
        }
        let off = usize::from(self.stage_len);
        let idx = usize::from(self.stage_lines);
        self.stage_offs[idx] = off as u16;
        let blen = (rle_bytes.len() as u16).to_le_bytes();
        self.stage_buf[off] = blen[0];
        self.stage_buf[off + 1] = blen[1];
        self.stage_buf[off + 2] = cell_len;
        self.stage_buf[off + 3] = default_bg;
        self.stage_buf[off + ROW_FRAME_HDR_BYTES..off + need].copy_from_slice(rle_bytes);
        self.stage_len = (off + need) as u16;
        self.stage_lines = (idx + 1) as u8;
    }

    fn evict_oldest_block(&mut self) {
        if self.block_head == self.block_tail {
            return;
        }
        let slot = (self.block_head as usize) % COLD_ARCHIVE_MAX_BLOCKS;
        let desc = self.descs[slot];
        self.block_head = self.block_head.wrapping_add(1);
        self.sealed_lines = self.sealed_lines.saturating_sub(u32::from(desc.line_count));
        self.pool_oldest_pos = self
            .pool_oldest_pos
            .saturating_add(u64::from(desc.comp_len));
        if self.block_head == self.block_tail {
            self.pool_oldest_pos = self.pool_write_pos;
        }
        for slot_id in &mut self.lru_block_id {
            if *slot_id == desc.block_id {
                *slot_id = 0;
            }
        }
    }

    fn write_pool_wrapped(&mut self, src: &[u8]) {
        let start = self.pool_write_pos as usize;
        for (i, &b) in src.iter().enumerate() {
            self.pool[(start + i) & COLD_ARCHIVE_POOL_MASK] = b;
        }
        self.pool_write_pos = self.pool_write_pos.saturating_add(src.len() as u64);
    }

    fn read_pool_wrapped(&self, pool_off: u32, len: usize, dst: &mut [u8]) {
        let start = pool_off as usize;
        for (i, slot) in dst.iter_mut().take(len).enumerate() {
            *slot = self.pool[(start + i) & COLD_ARCHIVE_POOL_MASK];
        }
    }

    /// Compress staged lines via LZ77 into the `32 KiB` circular pool (automatic raw fallback).
    #[inline(never)]
    pub fn seal_staged_block(&mut self) {
        if self.stage_lines == 0 {
            return;
        }
        let raw_len = usize::from(self.stage_len);
        let mut comp_buf = [0u8; COLD_RAW_BLOCK_CAP];
        let Some((comp_len, is_raw)) =
            compress_lz77_block(&self.stage_buf[..raw_len], &mut comp_buf)
        else {
            self.stage_len = 0;
            self.stage_lines = 0;
            return;
        };
        while self.sealed_block_count() >= COLD_ARCHIVE_MAX_BLOCKS {
            self.evict_oldest_block();
        }
        while self.block_head != self.block_tail
            && self
                .pool_write_pos
                .saturating_add(comp_len as u64)
                .saturating_sub(self.pool_oldest_pos)
                > COLD_ARCHIVE_POOL_BYTES as u64
        {
            self.evict_oldest_block();
        }
        self.next_block_id = self.next_block_id.wrapping_add(1).max(1);
        let pool_off = ((self.pool_write_pos as usize) & COLD_ARCHIVE_POOL_MASK) as u32;
        self.write_pool_wrapped(&comp_buf[..comp_len]);
        let slot = (self.block_tail as usize) % COLD_ARCHIVE_MAX_BLOCKS;
        self.descs[slot] = ColdBlockDesc {
            block_id: self.next_block_id,
            pool_off,
            comp_len: comp_len as u16,
            line_count: self.stage_lines,
            is_raw: u8::from(is_raw),
        };
        self.block_tail = self.block_tail.wrapping_add(1);
        self.sealed_lines = self
            .sealed_lines
            .saturating_add(u32::from(self.stage_lines));
        self.stage_len = 0;
        self.stage_lines = 0;
    }

    fn locate_sealed_block(&self, logical_idx: usize) -> Option<(ColdBlockDesc, usize)> {
        let mut acc = 0usize;
        let cnt = self.sealed_block_count();
        for i in 0..cnt {
            let slot = (self.block_head.wrapping_add(i as u32) as usize) % COLD_ARCHIVE_MAX_BLOCKS;
            let desc = self.descs[slot];
            let next_acc = acc.saturating_add(usize::from(desc.line_count));
            if logical_idx < next_acc {
                return Some((desc, logical_idx - acc));
            }
            acc = next_acc;
        }
        None
    }

    fn index_raw_block_lines(raw: &[u8], offs: &mut [u16; COLD_BLOCK_MAX_LINES]) -> u8 {
        let mut pos = 0usize;
        let mut count = 0usize;
        while count < COLD_BLOCK_MAX_LINES && pos + ROW_FRAME_HDR_BYTES <= raw.len() {
            let blen = usize::from(u16::from_le_bytes([raw[pos], raw[pos + 1]]));
            let next = pos.saturating_add(ROW_FRAME_HDR_BYTES).saturating_add(blen);
            if next > raw.len() {
                break;
            }
            offs[count] = pos as u16;
            count += 1;
            pos = next;
        }
        count as u8
    }

    #[inline(never)]
    fn decompress_block_into(
        &self,
        desc: ColdBlockDesc,
        raw: &mut [u8; COLD_RAW_BLOCK_CAP],
        offs: &mut [u16; COLD_BLOCK_MAX_LINES],
    ) -> Option<(usize, u8)> {
        let clen = usize::from(desc.comp_len).min(COLD_RAW_BLOCK_CAP);
        let mut comp = [0u8; COLD_RAW_BLOCK_CAP];
        self.read_pool_wrapped(desc.pool_off, clen, &mut comp);
        let raw_len = decompress_lz77_block(&comp[..clen], desc.is_raw != 0, raw)?;
        let cnt = Self::index_raw_block_lines(&raw[..raw_len], offs);
        Some((raw_len, cnt))
    }

    /// Pre-warm the 2-slot LRU decompressed cache for cold line `logical_idx` (called on `&mut self`).
    #[inline(never)]
    pub fn warm_line(&mut self, logical_idx: usize) {
        if logical_idx >= self.sealed_lines as usize {
            return;
        }
        let Some((desc, _)) = self.locate_sealed_block(logical_idx) else {
            return;
        };
        self.lru_clock = self.lru_clock.wrapping_add(1).max(1);
        for s in 0..2 {
            if self.lru_block_id[s] == desc.block_id {
                self.lru_stamp[s] = self.lru_clock;
                self.lru_hits = self.lru_hits.saturating_add(1);
                return;
            }
        }
        self.lru_misses = self.lru_misses.saturating_add(1);
        let victim = if self.lru_block_id[0] == 0 {
            0
        } else if self.lru_block_id[1] == 0 {
            1
        } else if self.lru_stamp[0] <= self.lru_stamp[1] {
            0
        } else {
            1
        };
        let mut raw = [0u8; COLD_RAW_BLOCK_CAP];
        let mut offs = [0u16; COLD_BLOCK_MAX_LINES];
        if let Some((raw_len, cnt)) = self.decompress_block_into(desc, &mut raw, &mut offs) {
            self.lru_buf[victim][..raw_len].copy_from_slice(&raw[..raw_len]);
            self.lru_offs[victim] = offs;
            self.lru_raw_len[victim] = raw_len as u16;
            self.lru_line_count[victim] = cnt;
            self.lru_block_id[victim] = desc.block_id;
            self.lru_stamp[victim] = self.lru_clock;
        }
    }

    fn decode_framed_row(raw: &[u8], off: usize, out: &mut [PackedCell]) -> bool {
        if off + ROW_FRAME_HDR_BYTES > raw.len() {
            return false;
        }
        let blen = usize::from(u16::from_le_bytes([raw[off], raw[off + 1]]));
        let cell_len = raw[off + 2];
        let default_bg = raw[off + 3];
        let start = off + ROW_FRAME_HDR_BYTES;
        if start + blen > raw.len() {
            return false;
        }
        decode_encoded_rle(&raw[start..start + blen], cell_len, default_bg, out);
        true
    }

    /// Decode cold logical line `logical_idx` (`0` = oldest cold line) into `out`.
    #[inline(never)]
    pub fn decode_line(&self, logical_idx: usize, out: &mut [PackedCell]) -> bool {
        let sealed = self.sealed_lines as usize;
        if logical_idx >= sealed {
            let s_idx = logical_idx - sealed;
            if s_idx >= usize::from(self.stage_lines) {
                return false;
            }
            let off = usize::from(self.stage_offs[s_idx]);
            return Self::decode_framed_row(
                &self.stage_buf[..usize::from(self.stage_len)],
                off,
                out,
            );
        }
        let Some((desc, line_in_block)) = self.locate_sealed_block(logical_idx) else {
            return false;
        };
        for s in 0..2 {
            if self.lru_block_id[s] == desc.block_id
                && line_in_block < usize::from(self.lru_line_count[s])
            {
                let off = usize::from(self.lru_offs[s][line_in_block]);
                return Self::decode_framed_row(
                    &self.lru_buf[s][..usize::from(self.lru_raw_len[s])],
                    off,
                    out,
                );
            }
        }
        let mut raw = [0u8; COLD_RAW_BLOCK_CAP];
        let mut offs = [0u16; COLD_BLOCK_MAX_LINES];
        let Some((raw_len, cnt)) = self.decompress_block_into(desc, &mut raw, &mut offs) else {
            return false;
        };
        if line_in_block >= usize::from(cnt) {
            return false;
        }
        Self::decode_framed_row(&raw[..raw_len], usize::from(offs[line_in_block]), out)
    }
}
