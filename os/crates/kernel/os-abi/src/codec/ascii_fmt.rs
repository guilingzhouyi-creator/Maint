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
#[cfg_attr(target_os = "none", inline(never))]
#[cfg_attr(not(target_os = "none"), inline)]
#[must_use]
pub const fn copy_ascii_at(dst: &mut [u8], pos: usize, s: &str) -> usize {
    let b = s.as_bytes();
    if pos >= dst.len() {
        return pos;
    }
    let avail = dst.len() - pos;
    let n = if b.len() < avail { b.len() } else { avail };
    let mut i = 0usize;
    while i < n {
        dst[pos + i] = b[i];
        i += 1;
    }
    pos + n
}

/// Exact unsigned base-10 ASCII digit count for `v` (`1..=20`, zero heap).
#[inline]
#[must_use]
pub const fn u64_dec_digits(mut v: u64) -> usize {
    let mut n = 1usize;
    while v >= 10 {
        v /= 10;
        n += 1;
    }
    n
}

/// Format `v` as unsigned base-10 ASCII at the start of `dst`, returning the number of bytes written.
#[must_use]
pub const fn write_u64_dec_slice(mut v: u64, dst: &mut [u8]) -> usize {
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
    let len = 20 - i;
    let n = if len < dst.len() { len } else { dst.len() };
    let mut k = 0usize;
    while k < n {
        dst[k] = tmp[i + k];
        k += 1;
    }
    n
}

/// Format `v` as unsigned base-10 ASCII into `dst[pos..]`, returning the new cursor position.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn write_u64_dec(dst: &mut [u8], pos: usize, v: u64) -> usize {
    if pos >= dst.len() {
        return pos;
    }
    let (_, tail) = dst.split_at_mut(pos);
    pos + write_u64_dec_slice(v, tail)
}

/// Write `b` as 2 uppercase ASCII hex digits into `dst[pos..]`, returning the new cursor position.
#[cfg_attr(target_os = "none", inline(never))]
#[cfg_attr(not(target_os = "none"), inline)]
#[must_use]
pub const fn write_hex_byte_upper(dst: &mut [u8], pos: usize, b: u8) -> usize {
    if pos >= dst.len() {
        return pos;
    }
    let avail = dst.len() - pos;
    dst[pos] = hex_nibble_upper(b >> 4);
    if avail >= 2 {
        dst[pos + 1] = hex_nibble_upper(b);
        pos + 2
    } else {
        pos + 1
    }
}

/// Write `v` as 8 zero-padded uppercase ASCII hex digits (no `0x` prefix) into `dst[pos..]`.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub const fn write_hex32_upper(dst: &mut [u8], pos: usize, v: u32) -> usize {
    if pos >= dst.len() {
        return pos;
    }
    let avail = dst.len() - pos;
    let n = if 8 < avail { 8 } else { avail };
    let mut i = 0usize;
    while i < n {
        let shift = (7 - i) * 4;
        dst[pos + i] = hex_nibble_upper(((v >> shift) & 0xF) as u8);
        i += 1;
    }
    pos + n
}

/// Return the next `'|'`-delimited token from `keys` starting at `*cursor`, advancing `*cursor`.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub fn next_pipe_seg<'a>(keys: &'a str, cursor: &mut usize) -> Option<&'a str> {
    let kb = keys.as_bytes();
    let start = *cursor;
    if start > kb.len() {
        return None;
    }
    let mut end = start;
    while end < kb.len() && kb[end] != b'|' {
        end += 1;
    }
    *cursor = end + 1;
    keys.get(start..end)
}

/// Return the `target_idx`-th `'|'`-delimited token in `keys` (`0`-based), or `None`.
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub fn nth_pipe_str(keys: &str, target_idx: usize) -> Option<&str> {
    let (mut cur, mut idx) = (0usize, 0usize);
    while let Some(seg) = next_pipe_seg(keys, &mut cur) {
        if idx == target_idx {
            return Some(seg);
        }
        idx += 1;
    }
    None
}

/// Match `needle` against `'|'`-delimited entries in `keys` (exact or ASCII case-insensitive).
#[cfg_attr(target_os = "none", inline(never))]
#[must_use]
pub fn match_pipe_idx(keys: &str, needle: &str, ascii_ci: bool) -> Option<usize> {
    let (mut cur, mut idx) = (0usize, 0usize);
    while let Some(seg) = next_pipe_seg(keys, &mut cur) {
        let eq = if ascii_ci {
            seg.eq_ignore_ascii_case(needle)
        } else {
            seg.as_bytes() == needle.as_bytes()
        };
        if eq {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Write `v` as 16 zero-padded uppercase ASCII hex digits (no `0x` prefix) into `dst[pos..]`.
#[must_use]
pub const fn write_hex64_upper(dst: &mut [u8], pos: usize, v: u64) -> usize {
    if pos >= dst.len() {
        return pos;
    }
    let avail = dst.len() - pos;
    let n = if 16 < avail { 16 } else { avail };
    let mut i = 0usize;
    while i < n {
        let shift = (15 - i) * 4;
        dst[pos + i] = hex_nibble_upper(((v >> shift) & 0xF) as u8);
        i += 1;
    }
    pos + n
}
