//! Panic-free `#![no_std]` little-endian byte, range, and ring-index helpers re-exported by `codec`.

/// Panic-free little-endian `u16` reader (returns 0 if out of bounds).
#[inline]
#[must_use]
pub const fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    if let Some(end) = off.checked_add(2)
        && end <= buf.len()
    {
        return u16::from_le_bytes([buf[off], buf[off + 1]]);
    }
    0
}

/// Panic-free little-endian `u32` reader.
#[inline]
#[must_use]
pub const fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    if let Some(end) = off.checked_add(4)
        && end <= buf.len()
    {
        return u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
    }
    0
}

/// Panic-free little-endian `u64` reader.
#[inline]
#[must_use]
pub const fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    if let Some(end) = off.checked_add(8)
        && end <= buf.len()
    {
        return u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]);
    }
    0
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
    let (lo, hi) = (a.to_le_bytes(), b.to_le_bytes());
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
