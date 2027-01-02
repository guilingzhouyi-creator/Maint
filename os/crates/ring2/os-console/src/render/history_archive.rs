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

// ── Consolidated Submodule: `scrollback` ─────────────────────────────────────
/// Zero-heap Color-Run compressed circular scrollback history ring (`ScrollbackRing`,
/// `#![no_std]`, `#![forbid(unsafe_code)]`, O(1) push, O(1) indexed line decode).
///
/// Compresses evicted terminal rows by trimming trailing default-background spaces and
/// encoding contiguous `(fg, bg)` runs + 1-byte ASCII (or 3-byte `0x00 + u16_le` BMP) glyphs
/// into a 24 KiB circular byte arena (~26 KiB total for up to 256 rich-colored lines,
/// ~6x smaller than an uncompressed 256x124 2D cell grid).
pub mod scrollback {
    use os_abi::color_abi::{PAL_BG, PAL_FG};
    use os_abi::display_abi::PackedCell;

    /// Maximum logical history lines indexed in O(1).
    pub const SCROLLBACK_MAX_LINES: usize = 256;
    const SCROLLBACK_LINE_MASK: usize = SCROLLBACK_MAX_LINES - 1;
    /// Fixed power-of-2 circular byte pool holding Color-Run compressed history rows (`32 KiB`,
    /// maskable via `& SCROLLBACK_ARENA_MASK` with zero integer division and 2-span memcpy wrap).
    pub const SCROLLBACK_ARENA_BYTES: usize = 32_768;
    const SCROLLBACK_ARENA_MASK: usize = SCROLLBACK_ARENA_BYTES - 1;
    const _: () = assert!(SCROLLBACK_ARENA_BYTES.is_power_of_two());
    const MAX_ENCODED_ROW_BYTES: usize = 512;

    /// Decode a contiguous Color-Run RLE byte slice into `out`, padding trailing spaces.
    #[inline(never)]
    pub(crate) fn decode_encoded_rle(
        src: &[u8],
        cell_len: u8,
        default_bg: u8,
        out: &mut [PackedCell],
    ) {
        let total = src.len();
        let max_col = out.len().min(usize::from(cell_len));
        let mut pos = 0usize;
        let mut col = 0usize;
        while pos + 3 <= total && col < max_col {
            let fg = src[pos];
            let bg = src[pos + 1];
            let run_len = usize::from(src[pos + 2]);
            pos += 3;
            for _ in 0..run_len {
                if pos >= total || col >= max_col {
                    break;
                }
                let b0 = src[pos];
                pos += 1;
                let glyph = if b0 != 0 {
                    u16::from(b0)
                } else if pos + 2 <= total {
                    let g = u16::from_le_bytes([src[pos], src[pos + 1]]);
                    pos += 2;
                    g
                } else {
                    break;
                };
                out[col] = PackedCell::new(glyph, fg, bg, 0);
                col += 1;
            }
        }
        if col < out.len() {
            out[col..].fill(PackedCell::new(0x20, PAL_FG, default_bg, 0));
        }
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct ScrollLineDesc {
        pub(crate) arena_off: u32,
        pub(crate) byte_len: u16,
        pub(crate) cell_len: u8,
        pub(crate) default_bg: u8,
    }

    /// Fixed-capacity zero-heap compressed terminal scrollback history (`~18.1 KiB`, 0 unsafe).
    #[derive(Debug, Clone)]
    pub struct ScrollbackRing {
        pub(crate) descs: [ScrollLineDesc; SCROLLBACK_MAX_LINES],
        pub(crate) arena: [u8; SCROLLBACK_ARENA_BYTES],
        pub(crate) head: u32,
        pub(crate) tail: u32,
        pub(crate) write_pos: u64,
        pub(crate) oldest_byte_pos: u64,
    }

    impl Default for ScrollbackRing {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ScrollbackRing {
        /// All-zero const initializer for zero-copy in-place `.bss` placement (`0` `.rodata` bytes).
        // ALLOW_REASON: const ZERO initializer is placed strictly into static `.bss` (zero stack frame copy).
        #[allow(clippy::large_stack_arrays)]
        pub(crate) const ZERO: Self = Self {
            descs: [ScrollLineDesc {
                arena_off: 0,
                byte_len: 0,
                cell_len: 0,
                default_bg: 0,
            }; SCROLLBACK_MAX_LINES],
            arena: [0u8; SCROLLBACK_ARENA_BYTES],
            head: 0,
            tail: 0,
            write_pos: 0,
            oldest_byte_pos: 0,
        };

        // ALLOW_REASON: const constructor for host unit tests; bare-metal uses `ZERO` in `.bss`.
        #[allow(clippy::large_stack_arrays)]
        #[must_use]
        pub const fn new() -> Self {
            Self {
                descs: [ScrollLineDesc {
                    arena_off: 0,
                    byte_len: 0,
                    cell_len: 0,
                    default_bg: PAL_BG,
                }; SCROLLBACK_MAX_LINES],
                arena: [0u8; SCROLLBACK_ARENA_BYTES],
                head: 0,
                tail: 0,
                write_pos: 0,
                oldest_byte_pos: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn len(&self) -> usize {
            self.tail.wrapping_sub(self.head) as usize
        }

        #[inline(always)]
        #[must_use]
        pub const fn is_empty(&self) -> bool {
            self.tail == self.head
        }

        #[inline(always)]
        #[must_use]
        pub const fn arena_used_bytes(&self) -> usize {
            self.write_pos.saturating_sub(self.oldest_byte_pos) as usize
        }

        /// Clear all retained scrollback lines in O(1) without touching the 24 KiB arena bytes.
        pub fn clear(&mut self) {
            self.head = 0;
            self.tail = 0;
            self.write_pos = 0;
            self.oldest_byte_pos = 0;
        }

        #[inline(never)]
        fn read_arena_wrapped(&self, base: usize, total: usize, dst: &mut [u8]) {
            let len = total.min(dst.len());
            if len == 0 {
                return;
            }
            let start = base & SCROLLBACK_ARENA_MASK;
            let first = len.min(SCROLLBACK_ARENA_BYTES - start);
            dst[..first].copy_from_slice(&self.arena[start..start + first]);
            if first < len {
                let rem = len - first;
                dst[first..len].copy_from_slice(&self.arena[..rem]);
            }
        }

        #[inline]
        fn evict_oldest_into(
            &mut self,
            cold: Option<&mut crate::render::history_archive::ColdHistoryArchive>,
        ) {
            if self.head == self.tail {
                return;
            }
            let desc = self.descs[(self.head as usize) & SCROLLBACK_LINE_MASK];
            if let Some(archive) = cold {
                let total = usize::from(desc.byte_len).min(MAX_ENCODED_ROW_BYTES);
                let base = (desc.arena_off as usize) & SCROLLBACK_ARENA_MASK;
                let mut tmp = [0u8; MAX_ENCODED_ROW_BYTES];
                self.read_arena_wrapped(base, total, &mut tmp);
                archive.push_encoded_rle_line(&tmp[..total], desc.cell_len, desc.default_bg);
            }
            self.head = self.head.wrapping_add(1);
            self.oldest_byte_pos = self
                .oldest_byte_pos
                .saturating_add(u64::from(desc.byte_len));
            if self.head == self.tail {
                self.oldest_byte_pos = self.write_pos;
            }
        }

        #[inline]
        fn write_arena_wrapped(&mut self, src: &[u8]) {
            let len = src.len();
            if len == 0 {
                return;
            }
            let start = (self.write_pos as usize) & SCROLLBACK_ARENA_MASK;
            let first = len.min(SCROLLBACK_ARENA_BYTES - start);
            self.arena[start..start + first].copy_from_slice(&src[..first]);
            if first < len {
                let rem = len - first;
                self.arena[..rem].copy_from_slice(&src[first..]);
            }
            self.write_pos = self.write_pos.saturating_add(len as u64);
        }

        fn encode_into(row: &[PackedCell], eff_len: usize, enc: &mut [u8]) -> usize {
            let mut ep = 0usize;
            let mut i = 0usize;
            while i < eff_len {
                let fg = row[i].fg();
                let bg = row[i].bg();
                let run_start = i;
                let mut run_len = 0usize;
                let mut payload_bytes = 0usize;
                while i < eff_len && run_len < 255 && row[i].fg() == fg && row[i].bg() == bg {
                    let g = row[i].glyph();
                    let need = if (0x20..=0x7E).contains(&g) { 1 } else { 3 };
                    if ep + 3 + payload_bytes + need > enc.len() {
                        break;
                    }
                    payload_bytes += need;
                    run_len += 1;
                    i += 1;
                }
                if run_len == 0 {
                    break;
                }
                enc[ep] = fg;
                enc[ep + 1] = bg;
                enc[ep + 2] = run_len as u8;
                ep += 3;
                for &cell in &row[run_start..run_start + run_len] {
                    let g = cell.glyph();
                    if (0x20..=0x7E).contains(&g) {
                        enc[ep] = g as u8;
                        ep += 1;
                    } else {
                        enc[ep] = 0;
                        enc[ep + 1] = (g & 0xFF) as u8;
                        enc[ep + 2] = (g >> 8) as u8;
                        ep += 3;
                    }
                }
            }
            ep
        }

        fn commit_encoded(
            &mut self,
            bytes: &[u8],
            eff_len: usize,
            default_bg: u8,
            mut cold: Option<&mut crate::render::history_archive::ColdHistoryArchive>,
        ) {
            while self.len() >= SCROLLBACK_MAX_LINES {
                self.evict_oldest_into(cold.as_deref_mut());
            }
            while !self.is_empty()
                && self
                    .write_pos
                    .saturating_add(bytes.len() as u64)
                    .saturating_sub(self.oldest_byte_pos)
                    > SCROLLBACK_ARENA_BYTES as u64
            {
                self.evict_oldest_into(cold.as_deref_mut());
            }
            let start_off = ((self.write_pos as usize) & SCROLLBACK_ARENA_MASK) as u32;
            self.write_arena_wrapped(bytes);
            let slot = (self.tail as usize) & SCROLLBACK_LINE_MASK;
            self.descs[slot] = ScrollLineDesc {
                arena_off: start_off,
                byte_len: bytes.len() as u16,
                cell_len: eff_len as u8,
                default_bg,
            };
            self.tail = self.tail.wrapping_add(1);
        }

        /// Compress and append one evicted screen row into the circular scrollback ring in O(1),
        /// spilling oldest hot rows into `cold` when provided.
        #[inline(never)]
        pub fn push_row_with_archive(
            &mut self,
            row: &[PackedCell],
            default_bg: u8,
            cold: Option<&mut crate::render::history_archive::ColdHistoryArchive>,
        ) {
            let mut eff_len = row.len().min(u8::MAX as usize);
            while eff_len > 0 {
                let c = row[eff_len - 1];
                if c.glyph() == 0x20 && c.bg() == default_bg {
                    eff_len -= 1;
                } else {
                    break;
                }
            }
            let mut enc = [0u8; MAX_ENCODED_ROW_BYTES];
            let ep = if eff_len == 0 {
                0
            } else {
                Self::encode_into(row, eff_len, &mut enc)
            };
            self.commit_encoded(&enc[..ep], eff_len, default_bg, cold);
        }

        /// Compress and append one evicted screen row into the circular scrollback ring in O(1).
        pub fn push_row(&mut self, row: &[PackedCell], default_bg: u8) {
            self.push_row_with_archive(row, default_bg, None);
        }

        /// Decode logical history line `idx` (`0` = oldest retained, `len - 1` = most recently evicted)
        /// into `out` in O(line_len), padding ONLY the undecoded tail with default-bg spaces.
        #[inline(never)]
        pub fn decode_line(&self, logical_idx: usize, out: &mut [PackedCell]) -> bool {
            if logical_idx >= self.len() {
                return false;
            }
            let slot = (self.head.wrapping_add(logical_idx as u32) as usize) & SCROLLBACK_LINE_MASK;
            let desc = self.descs[slot];
            let total = usize::from(desc.byte_len).min(MAX_ENCODED_ROW_BYTES);
            let base = (desc.arena_off as usize) & SCROLLBACK_ARENA_MASK;
            let mut tmp = [0u8; MAX_ENCODED_ROW_BYTES];
            self.read_arena_wrapped(base, total, &mut tmp);
            decode_encoded_rle(&tmp[..total], desc.cell_len, desc.default_bg, out);
            true
        }
    }
}

// ── Consolidated Submodule: `screen_model` ─────────────────────────────────────
/// Data-oriented zero-heap 3-region console screen model (`ConsoleScreenModel`, `0` unsafe).
///
/// Renders trusted status chrome, structured [`IdlResultTable`] viewports, byte-span parse
/// diagnostics, completion drawers, and trusted approval overlays identically for both GOP
/// graphical surfaces and Zero-ANSI COM1 serial streams.
pub mod screen_model {
    use os_abi::ascii_fmt::write_u64_dec;
    use os_abi::constants::{
        UI_COLOR_ACCENT, UI_COLOR_BG, UI_COLOR_DANGER_FG, UI_COLOR_FG, UI_COLOR_MUTED,
        UI_COLOR_STATUS_BG, UI_COLOR_STATUS_FG, UI_CONSOLE_BANNER, UI_CONSOLE_PROMPT,
    };
    use os_abi::idl::IdlResultTable;
    use os_abi::utf8::{copy_bytes_at, copy_utf8_at, floor_char_boundary, str_from_fixed};

    use crate::parse::command::ConsoleParseError;

    /// One styled text row stored inside [`ConsoleScreenModel`] (zero heap).
    #[derive(Debug, Clone, Copy)]
    pub struct StyledRow<const COLS: usize> {
        pub bytes: [u8; COLS],
        pub len: u16,
        pub fg_rgb: u32,
        pub bg_rgb: u32,
        pub dirty: bool,
    }

    impl<const COLS: usize> StyledRow<COLS> {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                bytes: [b' '; COLS],
                len: 0,
                fg_rgb: UI_COLOR_FG,
                bg_rgb: UI_COLOR_BG,
                dirty: false,
            }
        }

        pub fn write_str(&mut self, text: &str, fg_rgb: u32, bg_rgb: u32) {
            let raw = text.as_bytes();
            let n = floor_char_boundary(raw, COLS);
            self.bytes[..n].copy_from_slice(&raw[..n]);
            self.bytes[n..].fill(b' ');
            self.len = n as u16;
            self.fg_rgb = fg_rgb;
            self.bg_rgb = bg_rgb;
            self.dirty = true;
        }

        pub fn finalize_inline(&mut self, written: usize, fg_rgb: u32, bg_rgb: u32) {
            let n = written.min(COLS);
            self.bytes[n..].fill(b' ');
            self.len = n as u16;
            self.fg_rgb = fg_rgb;
            self.bg_rgb = bg_rgb;
            self.dirty = true;
        }

        #[must_use]
        pub fn as_str(&self) -> &str {
            str_from_fixed(&self.bytes, usize::from(self.len))
        }
    }

    /// Fixed-capacity 3-region screen model (Status Bar + Structured Viewport + Input/Completion).
    #[derive(Debug, Clone)]
    pub struct ConsoleScreenModel<const COLS: usize = 80, const ROWS: usize = 24> {
        rows: [StyledRow<COLS>; ROWS],
        viewport_cursor: usize,
    }

    impl<const COLS: usize, const ROWS: usize> Default for ConsoleScreenModel<COLS, ROWS> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const COLS: usize, const ROWS: usize> ConsoleScreenModel<COLS, ROWS> {
        #[must_use]
        pub const fn new() -> Self {
            assert!(ROWS >= 10 && COLS >= 40);
            Self {
                rows: [const { StyledRow::empty() }; ROWS],
                viewport_cursor: 2,
            }
        }

        #[must_use]
        pub fn row(&self, idx: usize) -> Option<&StyledRow<COLS>> {
            self.rows.get(idx)
        }

        #[must_use]
        pub const fn viewport_end(&self) -> usize {
            ROWS - 3
        }

        pub fn clear_viewport(&mut self) {
            for r in 2..self.viewport_end() {
                self.rows[r].write_str("", UI_COLOR_FG, UI_COLOR_BG);
            }
            self.viewport_cursor = 2;
        }

        /// Update the Ring 1/Compositor-owned top trusted status bar (Row 0..1).
        pub fn render_status_bar(&mut self, principal: &str, policy_epoch: u64, focus_gen: u64) {
            self.rows[0].write_str(UI_CONSOLE_BANNER, UI_COLOR_STATUS_FG, UI_COLOR_STATUS_BG);
            let row = &mut self.rows[1];
            let mut pos = copy_bytes_at(&mut row.bytes, 0, b"PRINCIPAL=");
            pos = copy_utf8_at(&mut row.bytes, pos, principal);
            pos = copy_bytes_at(&mut row.bytes, pos, b"  EPOCH=");
            pos = write_u64_dec(&mut row.bytes, pos, policy_epoch);
            pos = copy_bytes_at(&mut row.bytes, pos, b"  FOCUS_GEN=");
            pos = write_u64_dec(&mut row.bytes, pos, focus_gen);
            row.finalize_inline(pos, UI_COLOR_ACCENT, UI_COLOR_STATUS_BG);
        }

        #[inline]
        fn alloc_viewport_row_mut(&mut self) -> &mut StyledRow<COLS> {
            let end = self.viewport_end();
            if self.viewport_cursor >= end {
                for r in 2..end - 1 {
                    self.rows[r] = self.rows[r + 1];
                    self.rows[r].dirty = true;
                }
                self.viewport_cursor = end - 1;
            }
            let idx = self.viewport_cursor;
            self.viewport_cursor += 1;
            &mut self.rows[idx]
        }

        /// Append one styled line into the center viewport ring (scrolls in RAM, zero VRAM read).
        pub fn push_viewport_line(&mut self, text: &str, fg_rgb: u32) {
            self.alloc_viewport_row_mut()
                .write_str(text, fg_rgb, UI_COLOR_BG);
        }

        /// Render a strongly-typed [`IdlResultTable`] cleanly into the center viewport.
        pub fn render_table(&mut self, table: &IdlResultTable) {
            self.push_viewport_line(table.title_str(), UI_COLOR_STATUS_FG);
            {
                let row = self.alloc_viewport_row_mut();
                let mut pos = 0usize;
                for col in table.columns() {
                    pos = copy_bytes_at(&mut row.bytes, pos, col.title_bytes());
                    pos = copy_bytes_at(&mut row.bytes, pos, b" | ");
                }
                row.finalize_inline(pos, UI_COLOR_ACCENT, UI_COLOR_BG);
            }

            for r in 0..usize::from(table.row_count) {
                let Some(cells) = table.row_slice(r) else {
                    break;
                };
                let row = self.alloc_viewport_row_mut();
                let mut rpos = 0usize;
                for cell in cells {
                    rpos = cell.format_plain_into(&mut row.bytes, rpos);
                    rpos = copy_bytes_at(&mut row.bytes, rpos, b" | ");
                }
                row.finalize_inline(rpos, UI_COLOR_FG, UI_COLOR_BG);
            }
        }

        /// Render a precise byte-span parse diagnostic into the viewport.
        pub fn render_parse_error(&mut self, input: &str, err: ConsoleParseError) {
            self.push_viewport_line(input, UI_COLOR_MUTED);
            let row = self.alloc_viewport_row_mut();
            let start = err.offset.min(COLS.saturating_sub(1));
            let span = err.len.max(1).min(COLS.saturating_sub(start));
            row.bytes[..start].fill(b' ');
            row.bytes[start..start + span].fill(b'^');
            row.finalize_inline(start + span, UI_COLOR_DANGER_FG, UI_COLOR_BG);
        }

        /// Update the bottom command prompt & completion drawer (`ROWS-3..ROWS`).
        pub fn render_input_bar(&mut self, input_line: &str, completions_hint: &str) {
            self.rows[ROWS - 3].write_str(completions_hint, UI_COLOR_MUTED, UI_COLOR_BG);
            let row = &mut self.rows[ROWS - 2];
            let mut p = copy_bytes_at(&mut row.bytes, 0, UI_CONSOLE_PROMPT.as_bytes());
            p = copy_utf8_at(&mut row.bytes, p, input_line);
            row.finalize_inline(p, UI_COLOR_FG, UI_COLOR_STATUS_BG);
        }

        /// Visit every dirty row since last flush (and clear dirty flags).
        pub fn flush_dirty_rows(&mut self, mut emit: impl FnMut(usize, &str, u32, u32)) -> usize {
            let mut count = 0usize;
            for (idx, row) in self.rows.iter_mut().enumerate() {
                if row.dirty {
                    emit(idx, row.as_str(), row.fg_rgb, row.bg_rgb);
                    row.dirty = false;
                    count += 1;
                }
            }
            count
        }
    }
}
