//! Zero-heap Color-Run compressed circular scrollback history ring (`ScrollbackRing`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, O(1) push, O(1) indexed line decode).
//!
//! Compresses evicted terminal rows by trimming trailing default-background spaces and
//! encoding contiguous `(fg, bg)` runs + 1-byte ASCII (or 3-byte `0x00 + u16_le` BMP) glyphs
//! into a 24 KiB circular byte arena (~26 KiB total for up to 256 rich-colored lines,
//! ~6x smaller than an uncompressed 256x124 2D cell grid).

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
pub(crate) fn decode_encoded_rle(src: &[u8], cell_len: u8, default_bg: u8, out: &mut [PackedCell]) {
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
