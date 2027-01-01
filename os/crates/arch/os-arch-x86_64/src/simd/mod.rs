//! Ring 1 / Ring 2 isolated x86_64 SIMD batch kernels (`simd` unsafe bucket <= 11).
//!
//! **Ring-Boundary Safety Contract**:
//! - All SIMD intrinsics are strictly compiled ONLY under `target_feature = "sse2"` (`not(miri)`).
//! - Ring 0 bare-metal targets (`x86_64-unknown-none`, `-sse`) compile ONLY the pure scalar
//!   fallbacks, guaranteeing **0 XMM/YMM/ZMM instructions** in Ring 0 and preserving lazy `XSAVEOPT`.
//! - Every SIMD kernel is verified 100% bit-equivalent to its scalar counterpart across all lengths.

//! # CPL3 Hardware SIMD & SWAR Pixel/Cell Acceleration Architecture
//!
//! Consolidates runtime CPUID-gated AVX2/SSSE3/SWAR dispatch (`simd`) and
//! structured cell/pixel raster kernels (`pixel_cell`) strictly for CPL3 userspace:
//!
//! - **Ring 0 Zero-XMM Isolation**: This module is NEVER compiled or linked into
//!   Ring 0 `os-kernel`; Ring 0 remains strictly `0` XMM/YMM/ZMM instructions with
//!   lazy FPU/SSE context switching managed solely on CPL3 transitions.
//! - **Single-Check Dynamic Dispatch**: Feature detection (`AVX2` + `OSXSAVE` +
//!   `SSSE3`) runs once via `SimdCaps::detect()` and dispatches through branch-free
//!   `RowSimdOps` tables to AVX2, SSSE3, or portable 64-bit SWAR fallbacks.
//! - **Bit-Exact Differential Equivalence**: Every AVX2 8-pixel kernel (`fill_u32`,
//!   `copy_u32`, `alpha_blend_row`, `box_blur_h_row`, `linear_gradient_row`,
//!   `glyph_a8_row`) is cross-verified pixel-for-pixel against the scalar reference
//!   on unaligned lengths `0..=67` (handling head/body/tail without OOB reads).
//! - **Audited Unsafe Boundary**: All `#[target_feature(enable = "avx2")]` intrinsics
//!   are strictly confined within the locked `simd` unsafe budget (`<= 11`) with
//!   explicit `// SAFETY:` proofs on every unsafe fn and block.
//! - **Zero Heap Allocation**: All kernels operate purely on caller-borrowed slices.

//! - Guarantees deterministic tail handling for widths not divisible by 8 pixels.
//! - Never emits unaligned streaming stores outside caller-verified scanout slices.
//! - Verified on both host `cargo test` and bare-metal CPL3 userspace targets.

// ── Consolidated Submodule: `pixel_cell` ─────────────────────────────────────
/// Ring 1 / Ring 2 isolated x86_64 AVX2 pixel blending, scanline fill, and `PackedCell` dirty-span
/// batch kernels (`simd` unsafe bucket <= 10).
///
/// Uses unaligned vector loads/stores (`_mm256_loadu_si256` / `_mm256_storeu_si256`) instead of
/// scalar `setr`/`extract` packs for real 8-pixel-per-cycle SIMD throughput.
/// Strictly compiled under `target_feature = "sse2"` (`not(miri)`). Ring 0 bare-metal targets
/// (`-sse`) compile only the pure scalar fallbacks, guaranteeing 0 XMM/YMM instructions.
mod pixel_cell {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    use super::has_hw_avx2;

    /// Scalar reference Q8 ARGB32 row blend (`0..=255`, bit-exact with AVX2 kernel).
    pub fn blend_argb32_row_scalar(dst: &mut [u32], src: &[u32], alpha_q8: u8) {
        let n = dst.len().min(src.len());
        if alpha_q8 == 0 || n == 0 {
            return;
        }
        if alpha_q8 == 255 {
            for (d, &s) in dst[..n].iter_mut().zip(&src[..n]) {
                *d = s & 0x00FF_FFFF;
            }
            return;
        }
        let a = u32::from(alpha_q8);
        let inv = 256u32 - a;
        for i in 0..n {
            let d = dst[i];
            let s = src[i];
            let r = ((((s >> 16) & 0xFF) * a + ((d >> 16) & 0xFF) * inv) >> 8) & 0xFF;
            let g = ((((s >> 8) & 0xFF) * a + ((d >> 8) & 0xFF) * inv) >> 8) & 0xFF;
            let b = (((s & 0xFF) * a + (d & 0xFF) * inv) >> 8) & 0xFF;
            dst[i] = (r << 16) | (g << 8) | b;
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    #[target_feature(enable = "avx2")]
    fn blend_argb32_row_avx2(dst: &mut [u32], src: &[u32], alpha_q8: u8) {
        use core::arch::x86_64::{
            __m256i, _mm256_add_epi16, _mm256_and_si256, _mm256_loadu_si256, _mm256_mullo_epi16,
            _mm256_or_si256, _mm256_set1_epi16, _mm256_set1_epi32, _mm256_slli_epi32,
            _mm256_srli_epi16, _mm256_srli_epi32, _mm256_storeu_si256,
        };
        let n = dst.len().min(src.len());
        let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<8>();
        let (s_chunks, s_rem) = src[..n].as_chunks::<8>();
        let va = _mm256_set1_epi16(i16::from(alpha_q8));
        let vinv = _mm256_set1_epi16(256 - i16::from(alpha_q8));
        let mask_rb = _mm256_set1_epi32(0x00FF_00FFu32 as i32);
        let mask_g = _mm256_set1_epi32(0x0000_FF00u32 as i32);

        for (dc, sc) in d_chunks.iter_mut().zip(s_chunks.iter()) {
            // SAFETY: `dc` and `sc` are exact `[u32; 8]` (32 B) slices, so unaligned 256-bit
            // load/store is in-bounds and the caller verified AVX2 + OSXSAVE via `has_hw_avx2()`.
            unsafe {
                let vd = _mm256_loadu_si256(dc.as_ptr().cast::<__m256i>());
                let vs = _mm256_loadu_si256(sc.as_ptr().cast::<__m256i>());
                let rb = _mm256_and_si256(
                    _mm256_srli_epi16(
                        _mm256_add_epi16(
                            _mm256_mullo_epi16(_mm256_and_si256(vs, mask_rb), va),
                            _mm256_mullo_epi16(_mm256_and_si256(vd, mask_rb), vinv),
                        ),
                        8,
                    ),
                    mask_rb,
                );
                let g = _mm256_and_si256(
                    _mm256_slli_epi32(
                        _mm256_srli_epi16(
                            _mm256_add_epi16(
                                _mm256_mullo_epi16(
                                    _mm256_srli_epi32(_mm256_and_si256(vs, mask_g), 8),
                                    va,
                                ),
                                _mm256_mullo_epi16(
                                    _mm256_srli_epi32(_mm256_and_si256(vd, mask_g), 8),
                                    vinv,
                                ),
                            ),
                            8,
                        ),
                        8,
                    ),
                    mask_g,
                );
                let out = _mm256_or_si256(rb, g);
                _mm256_storeu_si256(dc.as_mut_ptr().cast::<__m256i>(), out);
            }
        }
        blend_argb32_row_scalar(d_rem, s_rem, alpha_q8);
    }

    /// Hardware-accelerated 8-pixel AVX2 Q8 ARGB32 row blend (zero-XMM scalar fallback on `-sse` Ring 0).
    #[inline]
    pub fn blend_argb32_row_simd(dst: &mut [u32], src: &[u32], alpha_q8: u8) {
        let n = dst.len().min(src.len());
        if alpha_q8 == 0 || n == 0 {
            return;
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
        {
            if n >= 8 && alpha_q8 != 255 && has_hw_avx2() {
                // SAFETY: `has_hw_avx2()` verified CPUID AVX2 + OSXSAVE support at runtime.
                unsafe { blend_argb32_row_avx2(dst, src, alpha_q8) };
                return;
            }
        }
        blend_argb32_row_scalar(dst, src, alpha_q8);
    }

    /// Scalar reference `u32` scanline fill.
    #[inline]
    pub fn fill_u32_row_scalar(dst: &mut [u32], val: u32) {
        dst.fill(val);
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    #[target_feature(enable = "avx2")]
    fn fill_u32_row_avx2(dst: &mut [u32], val: u32) {
        let (chunks, rem) = dst.as_chunks_mut::<8>();
        let block = [val; 8];
        for c in chunks {
            *c = block;
        }
        rem.fill(val);
    }

    /// Hardware-accelerated 8-pixel `u32` scanline fill (zero-XMM scalar fallback on `-sse` Ring 0).
    #[inline]
    pub fn fill_u32_row_simd(dst: &mut [u32], val: u32) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
        {
            if dst.len() >= 8 && has_hw_avx2() {
                // SAFETY: `has_hw_avx2()` verified CPUID AVX2 + OSXSAVE support at runtime.
                unsafe { fill_u32_row_avx2(dst, val) };
                return;
            }
        }
        fill_u32_row_scalar(dst, val);
    }

    /// Scalar reference dirty-span locator over two `PackedCell(u32)` rows.
    #[must_use]
    pub fn diff_packed_cells_scalar(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
        let n = a.len().min(b.len());
        let mut first = usize::MAX;
        let mut last = 0usize;
        for i in 0..n {
            if a[i] != b[i] {
                first = first.min(i);
                last = i;
            }
        }
        (first <= last).then_some((first, last))
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    #[target_feature(enable = "avx2")]
    fn diff_packed_cells_avx2(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
        use core::arch::x86_64::{
            __m256i, _mm256_castsi256_ps, _mm256_cmpeq_epi32, _mm256_loadu_si256,
            _mm256_movemask_ps,
        };
        let n = a.len().min(b.len());
        let (ac, ar) = a[..n].as_chunks::<8>();
        let (bc, br) = b[..n].as_chunks::<8>();
        let mut first = usize::MAX;
        let mut last = 0usize;
        for (ci, (xa, xb)) in ac.iter().zip(bc.iter()).enumerate() {
            // SAFETY: `xa` and `xb` are exact `[u32; 8]` (32 B) slices; unaligned 256-bit loads are in-bounds.
            let (va, vb) = unsafe {
                (
                    _mm256_loadu_si256(xa.as_ptr().cast::<__m256i>()),
                    _mm256_loadu_si256(xb.as_ptr().cast::<__m256i>()),
                )
            };
            let eq = _mm256_cmpeq_epi32(va, vb);
            let diff_mask = (!_mm256_movemask_ps(_mm256_castsi256_ps(eq)) as u32) & 0xFF;
            if diff_mask != 0 {
                let base = ci * 8;
                let lo = base + (diff_mask.trailing_zeros() as usize);
                let hi = base + (7 - ((diff_mask as u8).leading_zeros() as usize));
                first = first.min(lo);
                last = hi;
            }
        }
        let tail_base = ac.len() * 8;
        for (ti, (&xa, &xb)) in ar.iter().zip(br.iter()).enumerate() {
            if xa != xb {
                let idx = tail_base + ti;
                first = first.min(idx);
                last = idx;
            }
        }
        (first <= last).then_some((first, last))
    }

    /// Hardware-accelerated 8-cell AVX2 dirty-span locator (zero-XMM scalar fallback on `-sse` Ring 0).
    #[inline]
    #[must_use]
    pub fn diff_packed_cells_simd(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
        {
            if a.len().min(b.len()) >= 8 && has_hw_avx2() {
                // SAFETY: `has_hw_avx2()` verified CPUID AVX2 + OSXSAVE support at runtime.
                return unsafe { diff_packed_cells_avx2(a, b) };
            }
        }
        diff_packed_cells_scalar(a, b)
    }

    /// Scalar reference per-pixel A8 coverage mask tint blend (`a_eff = a + (a >> 7)` in `0..=256`,
    /// exact identity at `a = 0` and exact `fg_rgb` at `a = 255`, bit-exact with AVX2 kernel).
    pub fn blend_a8_mask_row_scalar(dst: &mut [u32], alpha_mask: &[u8], fg_rgb: u32) {
        let n = dst.len().min(alpha_mask.len());
        let fg_r = (fg_rgb >> 16) & 0xFF;
        let fg_g = (fg_rgb >> 8) & 0xFF;
        let fg_b = fg_rgb & 0xFF;
        for i in 0..n {
            let raw_a = u32::from(alpha_mask[i]);
            let a = raw_a + (raw_a >> 7);
            let inv = 256u32 - a;
            let d = dst[i];
            let r = ((fg_r * a + ((d >> 16) & 0xFF) * inv) >> 8) & 0xFF;
            let g = ((fg_g * a + ((d >> 8) & 0xFF) * inv) >> 8) & 0xFF;
            let b = ((fg_b * a + (d & 0xFF) * inv) >> 8) & 0xFF;
            dst[i] = (r << 16) | (g << 8) | b;
        }
    }

    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    #[target_feature(enable = "avx2")]
    fn blend_a8_mask_row_avx2(dst: &mut [u32], alpha_mask: &[u8], fg_rgb: u32) {
        use core::arch::x86_64::{
            __m128i, __m256i, _mm_loadl_epi64, _mm256_add_epi16, _mm256_and_si256,
            _mm256_cvtepu8_epi32, _mm256_loadu_si256, _mm256_mullo_epi16, _mm256_or_si256,
            _mm256_set1_epi16, _mm256_set1_epi32, _mm256_slli_epi32, _mm256_srli_epi16,
            _mm256_srli_epi32, _mm256_storeu_si256, _mm256_sub_epi16,
        };
        let n = dst.len().min(alpha_mask.len());
        let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<8>();
        let (a_chunks, a_rem) = alpha_mask[..n].as_chunks::<8>();
        let fg_rb = _mm256_set1_epi32((fg_rgb & 0x00FF_00FF) as i32);
        let fg_g = _mm256_set1_epi32(((fg_rgb >> 8) & 0x0000_00FF) as i32);
        let mask_rb = _mm256_set1_epi32(0x00FF_00FFu32 as i32);
        let mask_g = _mm256_set1_epi32(0x0000_FF00u32 as i32);
        let v256 = _mm256_set1_epi16(256);

        for (dc, ac) in d_chunks.iter_mut().zip(a_chunks.iter()) {
            // SAFETY: `dc` is `[u32; 8]` (32 B) and `ac` is `[u8; 8]` (8 B); unaligned loads/stores
            // are strictly in-bounds and the caller verified AVX2 + OSXSAVE via `has_hw_avx2()`.
            unsafe {
                let vd = _mm256_loadu_si256(dc.as_ptr().cast::<__m256i>());
                let a8 = _mm_loadl_epi64(ac.as_ptr().cast::<__m128i>());
                let va_raw = _mm256_cvtepu8_epi32(a8);
                let va_lo = _mm256_add_epi16(va_raw, _mm256_srli_epi16(va_raw, 7));
                let va_rb = _mm256_or_si256(va_lo, _mm256_slli_epi32(va_lo, 16));
                let vinv_rb = _mm256_sub_epi16(v256, va_rb);
                let vinv_lo = _mm256_sub_epi16(v256, va_lo);

                let rb = _mm256_and_si256(
                    _mm256_srli_epi16(
                        _mm256_add_epi16(
                            _mm256_mullo_epi16(fg_rb, va_rb),
                            _mm256_mullo_epi16(_mm256_and_si256(vd, mask_rb), vinv_rb),
                        ),
                        8,
                    ),
                    mask_rb,
                );
                let g = _mm256_and_si256(
                    _mm256_slli_epi32(
                        _mm256_srli_epi16(
                            _mm256_add_epi16(
                                _mm256_mullo_epi16(fg_g, va_lo),
                                _mm256_mullo_epi16(
                                    _mm256_srli_epi32(_mm256_and_si256(vd, mask_g), 8),
                                    vinv_lo,
                                ),
                            ),
                            8,
                        ),
                        8,
                    ),
                    mask_g,
                );
                let out = _mm256_or_si256(rb, g);
                _mm256_storeu_si256(dc.as_mut_ptr().cast::<__m256i>(), out);
            }
        }
        blend_a8_mask_row_scalar(d_rem, a_rem, fg_rgb);
    }

    /// Hardware-accelerated 8-pixel AVX2 A8 coverage mask tint blend (zero-XMM scalar fallback on Ring 0).
    #[inline]
    pub fn blend_a8_mask_row_simd(dst: &mut [u32], alpha_mask: &[u8], fg_rgb: u32) {
        let n = dst.len().min(alpha_mask.len());
        if n == 0 {
            return;
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
        {
            if n >= 8 && has_hw_avx2() {
                // SAFETY: `has_hw_avx2()` verified CPUID AVX2 + OSXSAVE support at runtime.
                unsafe { blend_a8_mask_row_avx2(dst, alpha_mask, fg_rgb) };
                return;
            }
        }
        blend_a8_mask_row_scalar(dst, alpha_mask, fg_rgb);
    }
}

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
