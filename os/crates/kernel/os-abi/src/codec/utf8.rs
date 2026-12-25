//! Zero-dependency, zero-heap `#![no_std]` UTF-8 & ASCII SWAR primitives (`os-abi`).
//!
//! Single SSOT for char-boundary-safe fixed-buffer truncation, 8-byte SWAR ASCII and NUL
//! scanning, fixed-buffer `&str` extraction, and case-insensitive ASCII substring search.

/// Return the largest valid UTF-8 char boundary index `<= max_len.min(bytes.len())`.
///
/// Prevents slicing through the middle of a multi-byte UTF-8 scalar when truncating into
/// fixed-size ABI buffers (`O(1)`, at most 3 continuation-byte steps, `const fn`).
#[inline]
#[must_use]
pub const fn floor_char_boundary(bytes: &[u8], max_len: usize) -> usize {
    let mut idx = if max_len < bytes.len() {
        max_len
    } else {
        bytes.len()
    };
    while idx > 0 && idx < bytes.len() && (bytes[idx] & 0xC0) == 0x80 {
        idx -= 1;
    }
    idx
}

/// 8-byte SWAR pure-ASCII predicate (`(word & 0x8080_8080_8080_8080) == 0`, zero `unsafe`).
#[inline]
#[must_use]
pub fn is_ascii_swar(bytes: &[u8]) -> bool {
    const HIGH_BITS: u64 = 0x8080_8080_8080_8080;
    let (chunks, rem) = bytes.as_chunks::<8>();
    let mut acc = 0u64;
    for chunk in chunks {
        acc |= u64::from_ne_bytes(*chunk);
    }
    if (acc & HIGH_BITS) != 0 {
        return false;
    }
    let mut tail = 0u8;
    for &b in rem {
        tail |= b;
    }
    (tail & 0x80) == 0
}

/// 8-byte SWAR NUL-terminator scan returning the prefix before the first `0x00` byte.
#[inline]
#[must_use]
pub fn trim_nul_swar(buf: &[u8]) -> &[u8] {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let (chunks, rem) = buf.as_chunks::<8>();
    for (ci, chunk) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(*chunk);
        let has_zero = w.wrapping_sub(LO) & !w & HI;
        if has_zero != 0 {
            let off = (ci << 3) + ((has_zero.trailing_zeros() as usize) >> 3);
            return &buf[..off];
        }
    }
    let base = chunks.len() << 3;
    for (i, &b) in rem.iter().enumerate() {
        if b == 0 {
            return &buf[..base + i];
        }
    }
    buf
}

/// Copy valid UTF-8 `src` into a fixed `[u8; N]` buffer using `copy_from_slice` and safe
/// char-boundary truncation (`len <= N.min(255)`).
#[inline]
#[must_use]
pub fn copy_fixed_utf8<const N: usize>(src: &str) -> ([u8; N], u8) {
    let bytes = src.as_bytes();
    let cap = if N <= 255 { N } else { 255 };
    let len = floor_char_boundary(bytes, cap);
    let mut out = [0u8; N];
    out[..len].copy_from_slice(&bytes[..len]);
    (out, len as u8)
}

/// Copy valid UTF-8 `s` into `dst[pos..]` without splitting a multi-byte scalar; returns new cursor.
#[inline]
#[must_use]
pub fn copy_utf8_at(dst: &mut [u8], pos: usize, s: &str) -> usize {
    let avail = dst.len().saturating_sub(pos);
    let bytes = s.as_bytes();
    let n = floor_char_boundary(bytes, avail);
    if n > 0 {
        dst[pos..pos + n].copy_from_slice(&bytes[..n]);
    }
    pos + n
}

/// Copy raw `src` bytes into `dst[pos..]` with saturating bounds; returns new cursor.
#[inline]
#[must_use]
pub fn copy_bytes_at(dst: &mut [u8], pos: usize, src: &[u8]) -> usize {
    let n = src.len().min(dst.len().saturating_sub(pos));
    if n > 0 {
        dst[pos..pos + n].copy_from_slice(&src[..n]);
    }
    pos + n
}

/// Borrow a validated `&str` slice from a fixed byte buffer and bounded length (returns `""` on invalid UTF-8).
#[cfg_attr(target_os = "none", inline(never))]
#[cfg_attr(not(target_os = "none"), inline)]
#[must_use]
pub fn str_from_fixed(buf: &[u8], len: usize) -> &str {
    let end = len.min(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

/// Case-insensitive ASCII substring search with first-byte prefilter (single SSOT, zero alloc).
#[inline]
#[must_use]
pub fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    let nlen = needle.len();
    if nlen == 0 || nlen > haystack.len() {
        return false;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let last = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= last {
        let b = haystack[i];
        if (b == first_lo || b == first_hi)
            && (nlen == 1 || haystack[i + 1..i + nlen].eq_ignore_ascii_case(&needle[1..]))
        {
            return true;
        }
        i += 1;
    }
    false
}
