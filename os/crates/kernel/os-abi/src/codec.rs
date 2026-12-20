//! Pure `#![no_std]` Castagnoli CRC32C and panic-free little-endian byte helpers.

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_tables() -> [[u32; 256]; 4] {
    let mut tables = [[0u32; 256]; 4];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0u8;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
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
const CRC32C_TABLES: [[u32; 256]; 4] = build_crc32c_tables();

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
const CRC32C_SHIFT16_NIB: [[u32; 16]; 8] = build_shift_nibbles(4);
/// 512 B GF(2) nibble matrix shifting an inverted CRC32C state by 32 zero bytes (`T^8`).
const CRC32C_SHIFT32_NIB: [[u32; 16]; 8] = build_shift_nibbles(8);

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

#[inline(always)]
fn step_u32_inline(crc_inv: u32, word_le: u32) -> u32 {
    let x = crc_inv ^ word_le;
    CRC32C_TABLES[3][(x & 0xFF) as usize]
        ^ CRC32C_TABLES[2][((x >> 8) & 0xFF) as usize]
        ^ CRC32C_TABLES[1][((x >> 16) & 0xFF) as usize]
        ^ CRC32C_TABLES[0][(x >> 24) as usize]
}

/// 3-lane GF(2)-parallel seeded CRC32C over 10 `u32` words (40 B payload after 4 B magic seed).
///
/// Breaks the 10-step serial dependency chain into independent `{2, 4, 4}` lanes recombined via
/// exact GF(2) linearity (`T^8(a) ^ T^4(b) ^ c`), bit-exact with `crc32c_abi`.
#[inline]
#[must_use]
pub fn crc32c_words10_seeded(seed_inv: u32, w: [u32; 10]) -> u32 {
    let a = step_u32_inline(step_u32_inline(seed_inv, w[0]), w[1]);
    let a_s = shift_nib(&CRC32C_SHIFT32_NIB, a);
    let mut b = 0u32;
    let mut c = 0u32;
    for i in 0..4 {
        b = step_u32_inline(b, w[2 + i]);
        c = step_u32_inline(c, w[6 + i]);
    }
    !(a_s ^ shift_nib(&CRC32C_SHIFT16_NIB, b) ^ c)
}

/// 4-lane GF(2)-parallel seeded CRC32C over 14 `u32` words (56 B payload after 4 B magic seed).
///
/// Breaks the 14-step serial dependency chain into independent `{2, 4, 4, 4}` lanes recombined
/// via `T^8(T^4(a) ^ b) ^ T^4(c) ^ d`, bit-exact with `crc32c_abi`.
#[inline]
#[must_use]
pub fn crc32c_words14_seeded(seed_inv: u32, w: [u32; 14]) -> u32 {
    let a = step_u32_inline(step_u32_inline(seed_inv, w[0]), w[1]);
    let a_s = shift_nib(&CRC32C_SHIFT16_NIB, a);
    let mut b = 0u32;
    let mut c = 0u32;
    let mut d = 0u32;
    for i in 0..4 {
        b = step_u32_inline(b, w[2 + i]);
        c = step_u32_inline(c, w[6 + i]);
        d = step_u32_inline(d, w[10 + i]);
    }
    !(shift_nib(&CRC32C_SHIFT32_NIB, a_s ^ b) ^ shift_nib(&CRC32C_SHIFT16_NIB, c) ^ d)
}

/// Incremental Slice-by-4 Castagnoli CRC32C update over a byte slice (zero `unsafe`, zero SIMD).
#[inline]
#[must_use]
pub fn crc32c_update(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut crc = !crc_in;
    let t0 = &CRC32C_TABLES[0];
    let t1 = &CRC32C_TABLES[1];
    let t2 = &CRC32C_TABLES[2];
    let t3 = &CRC32C_TABLES[3];
    let (chunks4, rem) = bytes.as_chunks::<4>();
    for chunk in chunks4 {
        crc ^= u32::from_le_bytes(*chunk);
        crc = t3[(crc & 0xFF) as usize]
            ^ t2[((crc >> 8) & 0xFF) as usize]
            ^ t1[((crc >> 16) & 0xFF) as usize]
            ^ t0[(crc >> 24) as usize];
    }
    for &b in rem {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ t0[idx];
    }
    !crc
}

/// Pure `#![no_std]` Castagnoli CRC32C (`0x82F6_3B78`, zero `unsafe`, zero FPU/SIMD).
#[inline]
#[must_use]
pub fn crc32c_abi(bytes: &[u8]) -> u32 {
    crc32c_update(0, bytes)
}

/// Fold one little-endian `u32` word directly into an inverted Slice-by-4 CRC32C accumulator.
///
/// Eliminates stack staging buffers and byte-copy loops when sealing/validating ABI headers.
#[inline]
#[must_use]
pub fn crc32c_step_u32(crc_inv: u32, word_le: u32) -> u32 {
    let x = crc_inv ^ word_le;
    CRC32C_TABLES[3][(x & 0xFF) as usize]
        ^ CRC32C_TABLES[2][((x >> 8) & 0xFF) as usize]
        ^ CRC32C_TABLES[1][((x >> 16) & 0xFF) as usize]
        ^ CRC32C_TABLES[0][(x >> 24) as usize]
}

/// Fold one little-endian `u64` word (two `u32` steps) into an inverted CRC32C accumulator.
#[inline]
#[must_use]
pub fn crc32c_step_u64(crc_inv: u32, word_le: u64) -> u32 {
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
    pub fn write_u32(&mut self, word_le: u32) {
        self.0 = crc32c_step_u32(self.0, word_le);
    }

    #[inline]
    pub fn write_u64(&mut self, word_le: u64) {
        self.0 = crc32c_step_u64(self.0, word_le);
    }

    /// Compact shared loop over `u32` words (keeps bare-metal `.text` small for large descriptors).
    #[inline(never)]
    pub fn write_u32_words(&mut self, words: &[u32]) {
        let mut crc = self.0;
        let t0 = &CRC32C_TABLES[0];
        let t1 = &CRC32C_TABLES[1];
        let t2 = &CRC32C_TABLES[2];
        let t3 = &CRC32C_TABLES[3];
        for &word_le in words {
            let x = crc ^ word_le;
            crc = t3[(x & 0xFF) as usize]
                ^ t2[((x >> 8) & 0xFF) as usize]
                ^ t1[((x >> 16) & 0xFF) as usize]
                ^ t0[(x >> 24) as usize];
        }
        self.0 = crc;
    }

    #[inline(always)]
    pub fn write_u16_pair(&mut self, lo: u16, hi: u16) {
        self.write_u32(u32::from(lo) | (u32::from(hi) << 16));
    }

    #[inline(always)]
    pub fn write_u16_u8_u8(&mut self, lo: u16, b2: u8, b3: u8) {
        self.write_u32(u32::from(lo) | (u32::from(b2) << 16) | (u32::from(b3) << 24));
    }

    #[inline(always)]
    pub fn write_u8_u8_u16(&mut self, b0: u8, b1: u8, hi: u16) {
        self.write_u32(u32::from(b0) | (u32::from(b1) << 8) | (u32::from(hi) << 16));
    }

    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) {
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
    let t0 = &CRC32C_TABLES[0];
    let mut i = 0usize;
    while i < bytes.len() {
        let idx = ((crc ^ (bytes[i] as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ t0[idx];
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

/// Panic-free little-endian `u16` reader (returns 0 if out of bounds).
#[inline]
#[must_use]
pub const fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    match buf {
        _ if off > buf.len() || buf.len() - off < 2 => 0,
        _ => u16::from_le_bytes([buf[off], buf[off + 1]]),
    }
}

/// Panic-free little-endian `u32` reader.
#[inline]
#[must_use]
pub const fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    match buf {
        _ if off > buf.len() || buf.len() - off < 4 => 0,
        _ => u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]),
    }
}

/// Panic-free little-endian `u64` reader.
#[inline]
#[must_use]
pub const fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    match buf {
        _ if off > buf.len() || buf.len() - off < 8 => 0,
        _ => u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]),
    }
}

/// Copy `src` into `dst[off..off + src.len()]` if it fits; returns `true` on success.
#[inline]
pub const fn write_bytes(dst: &mut [u8], off: usize, src: &[u8]) -> bool {
    let Some(end) = off.checked_add(src.len()) else {
        return false;
    };
    if end > dst.len() {
        return false;
    }
    let mut i = 0usize;
    while i < src.len() {
        dst[off + i] = src[i];
        i += 1;
    }
    true
}

/// Pack two `u64` words into a 16-byte little-endian summary buffer (single source of truth).
#[inline(always)]
#[must_use]
pub const fn pack_u64_pair(a: u64, b: u64) -> [u8; 16] {
    let lo = a.to_le_bytes();
    let hi = b.to_le_bytes();
    [
        lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3], hi[4],
        hi[5], hi[6], hi[7],
    ]
}

/// True iff every byte in `bytes` is zero.
#[inline]
#[must_use]
pub const fn is_all_zero(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Word-at-a-time runtime zero check (`8 B/step` SWAR OR, zero `unsafe`).
#[inline]
#[must_use]
pub fn is_all_zero_fast(bytes: &[u8]) -> bool {
    let (chunks, rem) = bytes.as_chunks::<8>();
    let mut acc = 0u64;
    for chunk in chunks {
        acc |= u64::from_ne_bytes(*chunk);
    }
    if acc != 0 {
        return false;
    }
    let mut tail = 0u8;
    for &b in rem {
        tail |= b;
    }
    tail == 0
}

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

/// Zero-division ring index wrap helper (power-of-two compiles to single bitmask AND).
#[inline(always)]
#[must_use]
pub const fn wrap_ring_index<const CAP: usize>(idx: usize) -> usize {
    assert!(CAP > 0);
    if CAP.is_power_of_two() {
        idx & (CAP - 1)
    } else {
        idx % CAP
    }
}
