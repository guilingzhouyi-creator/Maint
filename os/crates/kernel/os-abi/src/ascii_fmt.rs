//! Zero-dependency, zero-heap `#![no_std]` ASCII integer & hex formatting primitives (`os-abi`).
//!
//! Single SSOT replacing scattered decimal/hex/cell formatting loops across Ring 0, Ring 1, and Ring 2.

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Return uppercase ASCII hex byte for the low nibble `n & 0x0F`.
#[inline(always)]
#[must_use]
pub const fn hex_nibble_upper(n: u8) -> u8 {
    HEX_UPPER[(n & 0x0F) as usize]
}

/// Return lowercase ASCII hex byte for the low nibble `n & 0x0F`.
#[inline(always)]
#[must_use]
pub const fn hex_nibble_lower(n: u8) -> u8 {
    HEX_LOWER[(n & 0x0F) as usize]
}

/// Copy `s` into `dst[pos..]` with saturating bounds, returning the new cursor position.
#[inline]
#[must_use]
pub fn copy_ascii_at(dst: &mut [u8], pos: usize, s: &str) -> usize {
    let b = s.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(pos));
    if n > 0 {
        dst[pos..pos + n].copy_from_slice(&b[..n]);
    }
    pos + n
}

/// Format `v` as unsigned base-10 ASCII at the start of `dst`, returning the number of bytes written.
#[must_use]
pub fn write_u64_dec_slice(mut v: u64, dst: &mut [u8]) -> usize {
    if dst.is_empty() {
        return 0;
    }
    if v == 0 {
        dst[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 20];
    let mut i = 20usize;
    while v > 0 && i > 0 {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let n = (20 - i).min(dst.len());
    dst[..n].copy_from_slice(&tmp[i..i + n]);
    n
}

/// Format `v` as unsigned base-10 ASCII into `dst[pos..]`, returning the new cursor position.
#[inline]
#[must_use]
pub fn write_u64_dec(dst: &mut [u8], pos: usize, v: u64) -> usize {
    if pos >= dst.len() {
        return pos;
    }
    pos + write_u64_dec_slice(v, &mut dst[pos..])
}

/// Write `b` as 2 uppercase ASCII hex digits into `dst[pos..]`, returning the new cursor position.
#[inline]
#[must_use]
pub fn write_hex_byte_upper(dst: &mut [u8], pos: usize, b: u8) -> usize {
    let avail = dst.len().saturating_sub(pos);
    if avail == 0 {
        return pos;
    }
    dst[pos] = hex_nibble_upper(b >> 4);
    if avail >= 2 {
        dst[pos + 1] = hex_nibble_upper(b);
        pos + 2
    } else {
        pos + 1
    }
}

/// Write `v` as 8 zero-padded uppercase ASCII hex digits (no `0x` prefix) into `dst[pos..]`.
#[must_use]
pub fn write_hex32_upper(dst: &mut [u8], pos: usize, v: u32) -> usize {
    let mut tmp = [0u8; 8];
    let mut i = 0usize;
    while i < 8 {
        let shift = (7 - i) * 4;
        tmp[i] = hex_nibble_upper(((v >> shift) & 0xF) as u8);
        i += 1;
    }
    let n = tmp.len().min(dst.len().saturating_sub(pos));
    if n > 0 {
        dst[pos..pos + n].copy_from_slice(&tmp[..n]);
    }
    pos + n
}

/// Write `v` as 16 zero-padded uppercase ASCII hex digits (no `0x` prefix) into `dst[pos..]`.
#[must_use]
pub fn write_hex64_upper(dst: &mut [u8], pos: usize, v: u64) -> usize {
    let mut tmp = [0u8; 16];
    let mut i = 0usize;
    while i < 16 {
        let shift = (15 - i) * 4;
        tmp[i] = hex_nibble_upper(((v >> shift) & 0xF) as u8);
        i += 1;
    }
    let n = tmp.len().min(dst.len().saturating_sub(pos));
    if n > 0 {
        dst[pos..pos + n].copy_from_slice(&tmp[..n]);
    }
    pos + n
}
