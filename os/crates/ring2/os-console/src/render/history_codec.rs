//! Pure-safe zero-heap byte-general LZ77 block codec (`#![no_std]`, `#![forbid(unsafe_code)]`)
//! for Ring 2 cold console history archiving with automatic raw-store fallback.
//!
//! Token format:
//! - Control byte `0x00..=0x7F`: literal run of `(tag + 1)` raw bytes (`1..=128`).
//! - Control byte `0x80..=0xFF`: 2-byte match token:
//!   `len = ((tag >> 4) & 0x07) + 3` (`3..=10`),
//!   `dist = (((tag & 0x0F) << 8) | next_byte) + 1` (`1..=4096`).

const LZ_HASH_BUCKETS: usize = 256;
const LZ_MAX_DIST: usize = 4_096;
const LZ_MIN_MATCH: usize = 3;
const LZ_MAX_MATCH: usize = 10;
const LZ_MAX_LITERAL: usize = 128;

#[inline(always)]
fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
    let v = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
    ((v.wrapping_mul(0x1E35_A7BD)) >> 24) as usize & (LZ_HASH_BUCKETS - 1)
}

#[inline]
fn flush_literals(
    src: &[u8],
    lit_start: usize,
    lit_end: usize,
    dst: &mut [u8],
    out_pos: &mut usize,
) -> bool {
    let mut cur = lit_start;
    while cur < lit_end {
        let chunk = (lit_end - cur).min(LZ_MAX_LITERAL);
        if *out_pos + 1 + chunk > dst.len() {
            return false;
        }
        dst[*out_pos] = (chunk - 1) as u8;
        *out_pos += 1;
        dst[*out_pos..*out_pos + chunk].copy_from_slice(&src[cur..cur + chunk]);
        *out_pos += chunk;
        cur += chunk;
    }
    true
}

/// Compress `src` into `dst` using O(N) hashed LZ77 with raw-store fallback when incompressible.
#[inline(never)]
#[must_use]
pub fn compress_lz77_block(src: &[u8], dst: &mut [u8]) -> Option<(usize, bool)> {
    let limit = src.len();
    if limit == 0 {
        return Some((0, true));
    }
    if limit > u16::MAX as usize {
        return None;
    }
    let mut head = [u16::MAX; LZ_HASH_BUCKETS];
    let (mut out_pos, mut pos, mut lit_start) = (0usize, 0usize, 0usize);
    let max_comp = dst.len().min(limit.saturating_sub(1));
    let mut ok = max_comp > 0;
    while ok && pos < limit {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if pos + LZ_MIN_MATCH <= limit {
            let h = hash3(src[pos], src[pos + 1], src[pos + 2]);
            let prev = head[h];
            head[h] = pos as u16;
            if prev != u16::MAX {
                let p = usize::from(prev);
                let dist = pos.saturating_sub(p);
                if (1..=LZ_MAX_DIST).contains(&dist) {
                    let cap = (limit - pos).min(LZ_MAX_MATCH);
                    while best_len < cap && src[p + best_len] == src[pos + best_len] {
                        best_len += 1;
                    }
                    best_dist = dist;
                }
            }
        }
        if best_len >= LZ_MIN_MATCH {
            if lit_start < pos
                && !flush_literals(src, lit_start, pos, &mut dst[..max_comp], &mut out_pos)
            {
                ok = false;
                break;
            }
            if out_pos + 2 > max_comp {
                ok = false;
                break;
            }
            let d = best_dist - 1;
            dst[out_pos] = 0x80 | (((best_len - LZ_MIN_MATCH) as u8) << 4) | ((d >> 8) as u8);
            dst[out_pos + 1] = (d & 0xFF) as u8;
            out_pos += 2;
            pos += best_len;
            lit_start = pos;
        } else {
            pos += 1;
        }
    }
    if ok
        && lit_start < limit
        && !flush_literals(src, lit_start, limit, &mut dst[..max_comp], &mut out_pos)
    {
        ok = false;
    }
    if ok && out_pos < limit {
        return Some((out_pos, false));
    }
    if dst.len() >= limit {
        dst[..limit].copy_from_slice(src);
        return Some((limit, true));
    }
    None
}

/// Decompress a block produced by [`compress_lz77_block`] into `dst` (fail-closed bounds checks).
#[inline(never)]
#[must_use]
pub fn decompress_lz77_block(src: &[u8], is_raw: bool, dst: &mut [u8]) -> Option<usize> {
    if is_raw {
        if src.len() > dst.len() {
            return None;
        }
        dst[..src.len()].copy_from_slice(src);
        return Some(src.len());
    }
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    while in_pos < src.len() {
        let tag = src[in_pos];
        in_pos += 1;
        if (tag & 0x80) == 0 {
            let lit_len = usize::from(tag) + 1;
            if in_pos + lit_len > src.len() || out_pos + lit_len > dst.len() {
                return None;
            }
            dst[out_pos..out_pos + lit_len].copy_from_slice(&src[in_pos..in_pos + lit_len]);
            in_pos += lit_len;
            out_pos += lit_len;
        } else {
            if in_pos >= src.len() {
                return None;
            }
            let dist_lo = src[in_pos];
            in_pos += 1;
            let len = usize::from((tag >> 4) & 0x07) + LZ_MIN_MATCH;
            let dist = ((usize::from(tag & 0x0F) << 8) | usize::from(dist_lo)) + 1;
            if dist > out_pos || out_pos + len > dst.len() {
                return None;
            }
            for _ in 0..len {
                let b = dst[out_pos - dist];
                dst[out_pos] = b;
                out_pos += 1;
            }
        }
    }
    Some(out_pos)
}
