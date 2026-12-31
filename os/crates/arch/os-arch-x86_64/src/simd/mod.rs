//! Ring 1 / Ring 2 isolated x86_64 SIMD batch kernels (`simd` unsafe bucket <= 11).
//!
//! **Ring-Boundary Safety Contract**:
//! - All SIMD intrinsics are strictly compiled ONLY under `target_feature = "sse2"` (`not(miri)`).
//! - Ring 0 bare-metal targets (`x86_64-unknown-none`, `-sse`) compile ONLY the pure scalar
//!   fallbacks, guaranteeing **0 XMM/YMM/ZMM instructions** in Ring 0 and preserving lazy `XSAVEOPT`.
//! - Every SIMD kernel is verified 100% bit-equivalent to its scalar counterpart across all lengths.

mod pixel_cell;

pub use pixel_cell::{
    blend_a8_mask_row_scalar, blend_a8_mask_row_simd, blend_argb32_row_scalar,
    blend_argb32_row_simd, diff_packed_cells_scalar, diff_packed_cells_simd, fill_u32_row_scalar,
    fill_u32_row_simd,
};

use crate::sha256_hw::sha256_compress_block_accel;

const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Scalar reference predicate for forbidden ASCII control, non-ASCII, and URI/shell metacharacters.
#[inline(always)]
#[must_use]
pub const fn is_forbidden_ascii(b: u8) -> bool {
    b < 0x20
        || b >= 0x7F
        || matches!(
            b,
            b'"' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b';'
                | b'<'
                | b'>'
                | b'?'
                | b'@'
                | b'\\'
                | b'`'
                | b'|'
        )
}

const fn build_forbidden_lut() -> [u8; 256] {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        lut[i] = is_forbidden_ascii(i as u8) as u8;
        i += 1;
    }
    lut
}

static FORBIDDEN_ASCII_LUT: [u8; 256] = build_forbidden_lut();

/// True iff this build allows SIMD and runtime CPUID + `XGETBV(0)` confirm `OSXSAVE` and `XCR0[SSE|AVX]`.
#[inline]
#[must_use]
pub fn has_hw_avx2() -> bool {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    {
        use core::sync::atomic::{AtomicU8, Ordering};
        static CACHED: AtomicU8 = AtomicU8::new(0);
        let state = CACHED.load(Ordering::Relaxed);
        if state != 0 {
            return state == 2;
        }
        let ok = if crate::cpu::CpuFeatures::detect().has_avx2() {
            // SAFETY: `CpuFeatures::has_avx2()` verified `CPUID.01H:ECX[27]` (`OSXSAVE == 1`),
            // guaranteeing `xgetbv(0)` is architecturally permitted without `#UD`.
            let xcr0 = unsafe { core::arch::x86_64::_xgetbv(0) };
            (xcr0 & 0b110) == 0b110
        } else {
            false
        };
        CACHED.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
        ok
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2", not(miri))))]
    {
        false
    }
}

/// Scalar reference key scan over `keys` returning the first matching index.
#[inline]
#[must_use]
pub fn find_u64_key_scalar(keys: &[u64], target: u64) -> Option<usize> {
    let mut i = 0usize;
    while i < keys.len() {
        if keys[i] == target {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
#[target_feature(enable = "avx2")]
fn find_u64_key_avx2(keys: &[u64], target: u64) -> Option<usize> {
    use core::arch::x86_64::{
        _mm256_castsi256_pd, _mm256_cmpeq_epi64, _mm256_movemask_pd, _mm256_set_epi64x,
        _mm256_set1_epi64x,
    };

    let needle = _mm256_set1_epi64x(target as i64);
    let (chunks, rem) = keys.as_chunks::<4>();
    for (ci, c) in chunks.iter().enumerate() {
        let vec = _mm256_set_epi64x(c[3] as i64, c[2] as i64, c[1] as i64, c[0] as i64);
        let eq = _mm256_cmpeq_epi64(vec, needle);
        let mask = _mm256_movemask_pd(_mm256_castsi256_pd(eq)) as u32;
        if mask != 0 {
            return Some(ci * 4 + (mask.trailing_zeros() as usize));
        }
    }
    let tail_base = chunks.len() * 4;
    for (ti, &k) in rem.iter().enumerate() {
        if k == target {
            return Some(tail_base + ti);
        }
    }
    None
}

/// Hardware-accelerated parallel `u64` key lookup (AVX2 4-wide `vpcmpeqq` on Ring 1/2 hosts,
/// zero-XMM scalar fallback in Ring 0 bare-metal and Miri).
#[inline]
#[must_use]
pub fn find_u64_key_simd(keys: &[u64], target: u64) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    {
        if keys.len() >= 4 && has_hw_avx2() {
            // SAFETY: `has_hw_avx2()` verified CPUID AVX2 + OSXSAVE support at runtime.
            return unsafe { find_u64_key_avx2(keys, target) };
        }
    }
    find_u64_key_scalar(keys, target)
}

/// Scalar reference scan returning the first `(index, byte)` matching [`is_forbidden_ascii`].
#[inline]
#[must_use]
pub fn scan_forbidden_ascii_scalar(bytes: &[u8]) -> Option<(usize, u8)> {
    for (i, &b) in bytes.iter().enumerate() {
        if FORBIDDEN_ASCII_LUT[usize::from(b)] != 0 {
            return Some((i, b));
        }
    }
    None
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
#[target_feature(enable = "avx2")]
fn scan_forbidden_ascii_avx2(bytes: &[u8]) -> Option<(usize, u8)> {
    use core::arch::x86_64::{
        __m256i, _mm256_and_si256, _mm256_andnot_si256, _mm256_cmpeq_epi8, _mm256_cmpgt_epi8,
        _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_or_si256, _mm256_set1_epi8,
        _mm256_setr_epi8, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srli_epi16,
    };

    // 2-nibble `vpshufb` classifier covering the exact 14 forbidden metacharacters across
    // distinct hi-nibble bit planes (`2..=7` -> bits `0..=5`, zero false positives).
    #[rustfmt::skip]
    let lo_lut = _mm256_setr_epi8(
        0x14, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x00, 0x00, 0x00, 0x02, 0x2A, 0x00, 0x02, 0x02,
        0x14, 0x00, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x00, 0x00, 0x00, 0x02, 0x2A, 0x00, 0x02, 0x02,
    );
    #[rustfmt::skip]
    let hi_lut = _mm256_setr_epi8(
        0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    );
    let nib_mask = _mm256_set1_epi8(0x0F);
    let space = _mm256_set1_epi8(0x20);
    let del = _mm256_set1_epi8(0x7F);
    let zero = _mm256_setzero_si256();
    let all_ones = _mm256_set1_epi8(-1);

    let (chunks, rem) = bytes.as_chunks::<32>();
    for (ci, c) in chunks.iter().enumerate() {
        // SAFETY: `c` is an exact `[u8; 32]` slice, so unaligned 32-byte vector load is in-bounds.
        let v = unsafe { _mm256_loadu_si256(c.as_ptr().cast::<__m256i>()) };
        let is_ctrl_or_non_ascii = _mm256_cmpgt_epi8(space, v);
        let is_del = _mm256_cmpeq_epi8(v, del);
        let lo = _mm256_and_si256(v, nib_mask);
        let hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), nib_mask);
        let hit = _mm256_and_si256(
            _mm256_shuffle_epi8(lo_lut, lo),
            _mm256_shuffle_epi8(hi_lut, hi),
        );
        let is_meta = _mm256_andnot_si256(_mm256_cmpeq_epi8(hit, zero), all_ones);
        let bad = _mm256_or_si256(_mm256_or_si256(is_ctrl_or_non_ascii, is_del), is_meta);
        let mask = _mm256_movemask_epi8(bad) as u32;
        if mask != 0 {
            let pos = ci * 32 + (mask.trailing_zeros() as usize);
            return Some((pos, bytes[pos]));
        }
    }
    let tail_base = chunks.len() * 32;
    for (ti, &b) in rem.iter().enumerate() {
        if FORBIDDEN_ASCII_LUT[usize::from(b)] != 0 {
            return Some((tail_base + ti, b));
        }
    }
    None
}

/// Hardware-accelerated 32 B/cycle forbidden ASCII & URI/shell metacharacter scanner for Ring 1/2
/// gateways (100% bit-equivalent to [`scan_forbidden_ascii_scalar`]; zero-XMM on bare-metal).
#[inline]
#[must_use]
pub fn scan_forbidden_ascii_simd(bytes: &[u8]) -> Option<(usize, u8)> {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    {
        if bytes.len() >= 32 && has_hw_avx2() {
            // SAFETY: `has_hw_avx2()` verified CPUID AVX2 + OSXSAVE support at runtime.
            return unsafe { scan_forbidden_ascii_avx2(bytes) };
        }
    }
    scan_forbidden_ascii_scalar(bytes)
}

/// Batched RFC 6962 audit leaf hashing (`SHA-256(0x00 || entry_96b)`) for Ring 1 audit sealing,
/// exploiting SHA-NI hardware compression without dynamic allocation or padding branches.
pub fn sha256_batch_leaves_accel(entries: &[[u8; 96]], out: &mut [[u8; 32]]) -> usize {
    let count = entries.len().min(out.len());
    let mut b0 = [0u8; 64];
    let mut b1 = [0u8; 64];
    // Fixed padding for exact 97-byte message (`0x00 || 96B` = 776 bits = 0x0308):
    // Block 0: [0x00, entry[0..63]] (64 B)
    // Block 1: [entry[63..96] (33 B), 0x80, 0x00 * 22, 0x0000_0000_0000_0308 (8 B)]
    b0[0] = 0x00;
    b1[33] = 0x80;
    b1[62] = 0x03;
    b1[63] = 0x08;

    let mut i = 0usize;
    while i < count {
        let entry = &entries[i];
        b0[1..64].copy_from_slice(&entry[..63]);
        b1[0..33].copy_from_slice(&entry[63..96]);
        let mut state = H0;
        sha256_compress_block_accel(&mut state, &b0);
        sha256_compress_block_accel(&mut state, &b1);
        let (dst_chunks, _) = out[i].as_chunks_mut::<4>();
        for (chunk, word) in dst_chunks.iter_mut().zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        i += 1;
    }
    count
}
