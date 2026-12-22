//! Pure `#![no_std]` Castagnoli CRC32C and panic-free little-endian byte helpers.

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

#[cfg(not(feature = "compact-crc"))]
const fn build_crc32c_tables() -> [[u32; 256]; 4] {
    let mut tables = [[0u32; 256]; 4];
    let mut i = 0usize;
    while i < 256 {
        let (mut crc, mut bit) = (i as u32, 0u8);
        while bit < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ CRC32C_POLY_REFLECTED
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 4 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
}

/// 4 KiB Slice-by-4 Castagnoli CRC32C LUT (halves L1d pressure vs 8 KiB Slice-by-8).
#[cfg(not(feature = "compact-crc"))]
const CRC32C_TABLES: [[u32; 256]; 4] = build_crc32c_tables();

#[cfg(feature = "compact-crc")]
const CRC32C_NIBBLE: [u32; 16] = {
    let (mut t, mut i) = ([0u32; 16], 0usize);
    while i < 16 {
        let (mut c, mut b) = (i as u32, 0u8);
        while b < 4 {
            c = if (c & 1) != 0 {
                (c >> 1) ^ CRC32C_POLY_REFLECTED
            } else {
                c >> 1
            };
            b += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

#[cfg(feature = "compact-crc")]
#[inline(always)]
const fn compact_step_byte(mut c: u32, b: u8) -> u32 {
    c ^= b as u32;
    c = (c >> 4) ^ CRC32C_NIBBLE[(c & 0xF) as usize];
    (c >> 4) ^ CRC32C_NIBBLE[(c & 0xF) as usize]
}

#[cfg(not(feature = "compact-crc"))]
const fn step_zero_words(mut crc_inv: u32, words: usize) -> u32 {
    let mut k = 0usize;
    while k < words {
        crc_inv = CRC32C_TABLES[3][(crc_inv & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((crc_inv >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((crc_inv >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][(crc_inv >> 24) as usize];
        k += 1;
    }
    crc_inv
}

#[cfg(not(feature = "compact-crc"))]
const fn build_shift_nibbles(zero_words: usize) -> [[u32; 16]; 8] {
    let mut tbl = [[0u32; 16]; 8];
    let mut nib = 0usize;
    while nib < 8 {
        let mut v = 0u32;
        while v < 16 {
            tbl[nib][v as usize] = step_zero_words(v << (nib * 4), zero_words);
            v += 1;
        }
        nib += 1;
    }
    tbl
}

/// 512 B GF(2) nibble matrix shifting an inverted CRC32C state by 16 zero bytes (`T^4`).
#[cfg(not(feature = "compact-crc"))]
const CRC32C_SHIFT16_NIB: [[u32; 16]; 8] = build_shift_nibbles(4);
/// 512 B GF(2) nibble matrix shifting an inverted CRC32C state by 32 zero bytes (`T^8`).
#[cfg(not(feature = "compact-crc"))]
const CRC32C_SHIFT32_NIB: [[u32; 16]; 8] = build_shift_nibbles(8);

#[cfg(not(feature = "compact-crc"))]
#[inline(always)]
const fn shift_nib(tbl: &[[u32; 16]; 8], s: u32) -> u32 {
    tbl[0][(s & 0xF) as usize]
        ^ tbl[1][((s >> 4) & 0xF) as usize]
        ^ tbl[2][((s >> 8) & 0xF) as usize]
        ^ tbl[3][((s >> 12) & 0xF) as usize]
        ^ tbl[4][((s >> 16) & 0xF) as usize]
        ^ tbl[5][((s >> 20) & 0xF) as usize]
        ^ tbl[6][((s >> 24) & 0xF) as usize]
        ^ tbl[7][((s >> 28) & 0xF) as usize]
}

#[cfg(not(feature = "compact-crc"))]
#[inline(always)]
const fn step_u32_inline(crc_inv: u32, word_le: u32) -> u32 {
    let x = crc_inv ^ word_le;
    CRC32C_TABLES[3][(x & 0xFF) as usize]
        ^ CRC32C_TABLES[2][((x >> 8) & 0xFF) as usize]
        ^ CRC32C_TABLES[1][((x >> 16) & 0xFF) as usize]
        ^ CRC32C_TABLES[0][(x >> 24) as usize]
}

/// 3-lane GF(2)-parallel seeded CRC32C over 10 `u32` words (40 B payload after 4 B magic seed).
#[cfg_attr(not(feature = "compact-crc"), inline)]
#[cfg_attr(feature = "compact-crc", inline(never))]
#[must_use]
pub const fn crc32c_words10_seeded(seed_inv: u32, w: [u32; 10]) -> u32 {
    #[cfg(feature = "compact-crc")]
    {
        let mut h = Crc32cHasher::from_raw_seed(seed_inv);
        h.write_u32_words(&w);
        h.finish()
    }
    #[cfg(not(feature = "compact-crc"))]
    {
        let a_s = shift_nib(
            &CRC32C_SHIFT32_NIB,
            step_u32_inline(step_u32_inline(seed_inv, w[0]), w[1]),
        );
        let (mut b, mut c) = (0u32, 0u32);
        let mut i = 0usize;
        while i < 4 {
            b = step_u32_inline(b, w[2 + i]);
            c = step_u32_inline(c, w[6 + i]);
            i += 1;
        }
        !(a_s ^ shift_nib(&CRC32C_SHIFT16_NIB, b) ^ c)
    }
}

/// 4-lane GF(2)-parallel seeded CRC32C over 14 `u32` words (56 B payload after 4 B magic seed).
#[cfg_attr(not(feature = "compact-crc"), inline)]
#[cfg_attr(feature = "compact-crc", inline(never))]
#[must_use]
pub const fn crc32c_words14_seeded(seed_inv: u32, w: [u32; 14]) -> u32 {
    #[cfg(feature = "compact-crc")]
    {
        let mut h = Crc32cHasher::from_raw_seed(seed_inv);
        h.write_u32_words(&w);
        h.finish()
    }
    #[cfg(not(feature = "compact-crc"))]
    {
        let a_s = shift_nib(
            &CRC32C_SHIFT16_NIB,
            step_u32_inline(step_u32_inline(seed_inv, w[0]), w[1]),
        );
        let (mut b, mut c, mut d) = (0u32, 0u32, 0u32);
        let mut i = 0usize;
        while i < 4 {
            b = step_u32_inline(b, w[2 + i]);
            c = step_u32_inline(c, w[6 + i]);
            d = step_u32_inline(d, w[10 + i]);
            i += 1;
        }
        !(shift_nib(&CRC32C_SHIFT32_NIB, a_s ^ b) ^ shift_nib(&CRC32C_SHIFT16_NIB, c) ^ d)
    }
}

/// Incremental Castagnoli CRC32C update over a byte slice (zero `unsafe`, zero SIMD).
#[cfg_attr(not(feature = "compact-crc"), inline)]
#[cfg_attr(feature = "compact-crc", inline(never))]
#[must_use]
pub const fn crc32c_update(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut crc = !crc_in;
    #[cfg(feature = "compact-crc")]
    {
        let mut i = 0usize;
        while i < bytes.len() {
            crc = compact_step_byte(crc, bytes[i]);
            i += 1;
        }
        !crc
    }
    #[cfg(not(feature = "compact-crc"))]
    {
        let (t0, t1, t2, t3) = (
            &CRC32C_TABLES[0],
            &CRC32C_TABLES[1],
            &CRC32C_TABLES[2],
            &CRC32C_TABLES[3],
        );
        let mut i = 0usize;
        while i + 4 <= bytes.len() {
            crc ^= u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
            crc = t3[(crc & 0xFF) as usize]
                ^ t2[((crc >> 8) & 0xFF) as usize]
                ^ t1[((crc >> 16) & 0xFF) as usize]
                ^ t0[(crc >> 24) as usize];
            i += 4;
        }
        while i < bytes.len() {
            crc = (crc >> 8) ^ t0[((crc ^ (bytes[i] as u32)) & 0xFF) as usize];
            i += 1;
        }
        !crc
    }
}

/// Pure `#![no_std]` Castagnoli CRC32C (`0x82F6_3B78`, zero `unsafe`, zero FPU/SIMD).
#[inline]
#[must_use]
pub const fn crc32c_abi(bytes: &[u8]) -> u32 {
    crc32c_update(0, bytes)
}

/// Fold one little-endian `u32` word directly into an inverted CRC32C accumulator.
#[cfg_attr(not(feature = "compact-crc"), inline)]
#[cfg_attr(feature = "compact-crc", inline(never))]
#[must_use]
pub const fn crc32c_step_u32(crc_inv: u32, word_le: u32) -> u32 {
    #[cfg(feature = "compact-crc")]
    {
        !crc32c_update(!crc_inv, &word_le.to_le_bytes())
    }
    #[cfg(not(feature = "compact-crc"))]
    {
        let x = crc_inv ^ word_le;
        CRC32C_TABLES[3][(x & 0xFF) as usize]
            ^ CRC32C_TABLES[2][((x >> 8) & 0xFF) as usize]
            ^ CRC32C_TABLES[1][((x >> 16) & 0xFF) as usize]
            ^ CRC32C_TABLES[0][(x >> 24) as usize]
    }
}

/// Fold one little-endian `u64` word (two `u32` steps) into an inverted CRC32C accumulator.
#[inline]
#[must_use]
pub const fn crc32c_step_u64(crc_inv: u32, word_le: u64) -> u32 {
    let lo = crc32c_step_u32(crc_inv, word_le as u32);
    crc32c_step_u32(lo, (word_le >> 32) as u32)
}

/// Streaming Slice-by-4 Castagnoli CRC32C hasher (register-fed, zero stack staging buffer).
#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
pub struct Crc32cHasher(u32);

impl Default for Crc32cHasher {
    #[inline(always)]
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32cHasher {
    #[inline(always)]
    #[must_use]
    pub const fn new() -> Self {
        Self(!0u32)
    }

    /// Initialize from a pre-folded inverted CRC32C seed (`!crc32c_const(prefix_bytes)`).
    #[inline(always)]
    #[must_use]
    pub const fn from_raw_seed(raw_inv: u32) -> Self {
        Self(raw_inv)
    }

    /// Compute a compile-time pre-folded inverted seed for a constant header prefix.
    #[inline(always)]
    #[must_use]
    pub const fn const_seed(prefix: &[u8]) -> u32 {
        !crc32c_const(prefix)
    }

    #[inline]
    pub const fn write_u32(&mut self, word_le: u32) {
        self.0 = crc32c_step_u32(self.0, word_le);
    }

    #[inline]
    pub const fn write_u64(&mut self, word_le: u64) {
        self.0 = crc32c_step_u64(self.0, word_le);
    }

    /// Compact shared loop over `u32` words (keeps bare-metal `.text` small for large descriptors).
    #[inline(never)]
    pub const fn write_u32_words(&mut self, words: &[u32]) {
        let mut crc = self.0;
        let mut i = 0usize;
        while i < words.len() {
            crc = crc32c_step_u32(crc, words[i]);
            i += 1;
        }
        self.0 = crc;
    }

    #[inline(always)]
    pub const fn write_u16_pair(&mut self, lo: u16, hi: u16) {
        self.write_u32((lo as u32) | ((hi as u32) << 16));
    }

    #[inline(always)]
    pub const fn write_u16_u8_u8(&mut self, lo: u16, b2: u8, b3: u8) {
        self.write_u32((lo as u32) | ((b2 as u32) << 16) | ((b3 as u32) << 24));
    }

    #[inline(always)]
    pub const fn write_u8_u8_u16(&mut self, b0: u8, b1: u8, hi: u16) {
        self.write_u32((b0 as u32) | ((b1 as u32) << 8) | ((hi as u32) << 16));
    }

    #[inline]
    pub const fn write_bytes(&mut self, bytes: &[u8]) {
        self.0 = !crc32c_update(!self.0, bytes);
    }

    #[inline(always)]
    #[must_use]
    pub const fn finish(self) -> u32 {
        !self.0
    }
}

/// Compile-time Castagnoli CRC32C update using only the 1 KiB base table (`CRC32C_TABLES[0]`).
#[inline]
#[must_use]
pub const fn crc32c_update_const(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut crc = !crc_in;
    let mut i = 0usize;
    while i < bytes.len() {
        #[cfg(feature = "compact-crc")]
        {
            crc = compact_step_byte(crc, bytes[i]);
        }
        #[cfg(not(feature = "compact-crc"))]
        {
            crc = (crc >> 8) ^ CRC32C_TABLES[0][((crc ^ (bytes[i] as u32)) & 0xFF) as usize];
        }
        i += 1;
    }
    !crc
}

/// Compile-time Castagnoli CRC32C (`const fn`, bit-identical to [`crc32c_abi`]).
#[inline]
#[must_use]
pub const fn crc32c_const(bytes: &[u8]) -> u32 {
    crc32c_update_const(0, bytes)
}

pub use crate::codec_bytes::{
    is_all_zero, is_all_zero_fast, pack_u64_pair, read_u16_le, read_u32_le, read_u64_le,
    wrap_ring_index, write_bytes,
};

/// Fail-closed half-open `[start, start + len)` range overlap predicate (single source of truth).
/// Overflowing intervals are treated conservatively as overlapping.
#[inline(always)]
#[must_use]
pub const fn ranges_overlap_u64(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    let Some(a_end) = a_start.checked_add(a_len) else {
        return true;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return true;
    };
    a_start < b_end && b_start < a_end
}
