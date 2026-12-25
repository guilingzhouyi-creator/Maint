//! Ring 1 / Ring 2 isolated x86_64 AVX2 pixel blending, scanline fill, and `PackedCell` dirty-span
//! batch kernels (`simd` unsafe bucket <= 8; uses **3** dispatch calls here + **3** in `mod.rs` = 6).
//!
//! Strictly compiled under `target_feature = "sse2"` (`not(miri)`). Ring 0 bare-metal targets
//! (`-sse`) compile only the pure scalar fallbacks, guaranteeing 0 XMM/YMM instructions.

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
        _mm256_add_epi16, _mm256_and_si256, _mm256_extract_epi32, _mm256_mullo_epi16,
        _mm256_or_si256, _mm256_set1_epi16, _mm256_set1_epi32, _mm256_setr_epi32,
        _mm256_slli_epi32, _mm256_srli_epi16, _mm256_srli_epi32,
    };
    let n = dst.len().min(src.len());
    let (d_chunks, d_rem) = dst[..n].as_chunks_mut::<8>();
    let (s_chunks, s_rem) = src[..n].as_chunks::<8>();
    let va = _mm256_set1_epi16(i16::from(alpha_q8));
    let vinv = _mm256_set1_epi16(256 - i16::from(alpha_q8));
    let mask_rb = _mm256_set1_epi32(0x00FF_00FFu32 as i32);
    let mask_g = _mm256_set1_epi32(0x0000_FF00u32 as i32);

    for (dc, sc) in d_chunks.iter_mut().zip(s_chunks.iter()) {
        let vd = _mm256_setr_epi32(
            dc[0] as i32,
            dc[1] as i32,
            dc[2] as i32,
            dc[3] as i32,
            dc[4] as i32,
            dc[5] as i32,
            dc[6] as i32,
            dc[7] as i32,
        );
        let vs = _mm256_setr_epi32(
            sc[0] as i32,
            sc[1] as i32,
            sc[2] as i32,
            sc[3] as i32,
            sc[4] as i32,
            sc[5] as i32,
            sc[6] as i32,
            sc[7] as i32,
        );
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
                        _mm256_mullo_epi16(_mm256_srli_epi32(_mm256_and_si256(vs, mask_g), 8), va),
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
        *dc = [
            _mm256_extract_epi32::<0>(out) as u32,
            _mm256_extract_epi32::<1>(out) as u32,
            _mm256_extract_epi32::<2>(out) as u32,
            _mm256_extract_epi32::<3>(out) as u32,
            _mm256_extract_epi32::<4>(out) as u32,
            _mm256_extract_epi32::<5>(out) as u32,
            _mm256_extract_epi32::<6>(out) as u32,
            _mm256_extract_epi32::<7>(out) as u32,
        ];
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
        _mm256_castsi256_ps, _mm256_cmpeq_epi32, _mm256_movemask_ps, _mm256_setr_epi32,
    };
    let n = a.len().min(b.len());
    let (ac, ar) = a[..n].as_chunks::<8>();
    let (bc, br) = b[..n].as_chunks::<8>();
    let mut first = usize::MAX;
    let mut last = 0usize;
    for (ci, (xa, xb)) in ac.iter().zip(bc.iter()).enumerate() {
        let va = _mm256_setr_epi32(
            xa[0] as i32,
            xa[1] as i32,
            xa[2] as i32,
            xa[3] as i32,
            xa[4] as i32,
            xa[5] as i32,
            xa[6] as i32,
            xa[7] as i32,
        );
        let vb = _mm256_setr_epi32(
            xb[0] as i32,
            xb[1] as i32,
            xb[2] as i32,
            xb[3] as i32,
            xb[4] as i32,
            xb[5] as i32,
            xb[6] as i32,
            xb[7] as i32,
        );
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
