//! Hardware-accelerated SHA-256 (Intel/AMD SHA-NI) for Ring 1 / UEFI slow-path audit sealing.
//!
//! Strictly gated behind `target_feature = "sse2"` so Ring 0 bare-metal `x86_64-unknown-none`
//! (`-sse`) never emits XMM/SIMD instructions and preserves lazy `XSAVEOPT`. On hosts/Ring 1
//! with `CPUID.07H:EBX[29]` (SHA-NI), accelerates FIPS 180-4 compression by 4-8x with 100%
//! bit-identical output to `os_abi::crypto::sha256`.

use os_abi::crypto::sha256_compress_block;
use os_abi::service_channel::DigestAccelPort;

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

/// True iff this build target allows SSE2 and the CPU supports Intel/AMD SHA-NI extensions.
#[inline]
#[must_use]
pub fn has_hw_sha256() -> bool {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    {
        crate::cpu::CpuFeatures::detect().has_shani()
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2", not(miri))))]
    {
        false
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
#[inline(always)]
fn be_i32(block: &[u8; 64], off: usize) -> i32 {
    u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]) as i32
}

/// # Safety
/// Caller must verify `has_hw_sha256()` (CPUID SHA-NI + SSE4.1 + SSSE3) before invoking.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
#[target_feature(enable = "sha,sse4.1,ssse3")]
unsafe fn sha256_compress_block_shani(state: &mut [u32; 8], block: &[u8; 64]) {
    use core::arch::x86_64::{
        _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_extract_epi32, _mm_setr_epi32,
        _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi32,
    };

    let s0 = _mm_setr_epi32(
        state[0] as i32,
        state[1] as i32,
        state[2] as i32,
        state[3] as i32,
    );
    let s1 = _mm_setr_epi32(
        state[4] as i32,
        state[5] as i32,
        state[6] as i32,
        state[7] as i32,
    );
    let tmp = _mm_shuffle_epi32(s0, 0xB1);
    let s1_rev = _mm_shuffle_epi32(s1, 0x1B);
    let mut abef = _mm_alignr_epi8(tmp, s1_rev, 8);
    let mut cdgh = _mm_blend_epi16(s1_rev, tmp, 0xF0);
    let abef_save = abef;
    let cdgh_save = cdgh;

    let mut m0 = _mm_setr_epi32(
        be_i32(block, 0),
        be_i32(block, 4),
        be_i32(block, 8),
        be_i32(block, 12),
    );
    let mut m1 = _mm_setr_epi32(
        be_i32(block, 16),
        be_i32(block, 20),
        be_i32(block, 24),
        be_i32(block, 28),
    );
    let mut m2 = _mm_setr_epi32(
        be_i32(block, 32),
        be_i32(block, 36),
        be_i32(block, 40),
        be_i32(block, 44),
    );
    let mut m3 = _mm_setr_epi32(
        be_i32(block, 48),
        be_i32(block, 52),
        be_i32(block, 56),
        be_i32(block, 60),
    );

    macro_rules! rnd4 {
        ($m:expr, $k0:expr, $k1:expr, $k2:expr, $k3:expr) => {{
            let msg = _mm_add_epi32(
                $m,
                _mm_setr_epi32($k0 as i32, $k1 as i32, $k2 as i32, $k3 as i32),
            );
            cdgh = _mm_sha256rnds2_epu32(cdgh, abef, msg);
            let msg_hi = _mm_shuffle_epi32(msg, 0x0E);
            abef = _mm_sha256rnds2_epu32(abef, cdgh, msg_hi);
        }};
    }
    macro_rules! sched {
        ($ma:ident, $mb:ident, $mc:ident, $md:ident) => {{
            $ma = _mm_sha256msg1_epu32($ma, $mb);
            let t = _mm_alignr_epi8($md, $mc, 4);
            $ma = _mm_add_epi32($ma, t);
            $ma = _mm_sha256msg2_epu32($ma, $md);
        }};
    }

    rnd4!(
        m0,
        0x428a_2f98u32,
        0x7137_4491u32,
        0xb5c0_fbcfu32,
        0xe9b5_dba5u32
    );
    rnd4!(
        m1,
        0x3956_c25bu32,
        0x59f1_11f1u32,
        0x923f_82a4u32,
        0xab1c_5ed5u32
    );
    rnd4!(
        m2,
        0xd807_aa98u32,
        0x1283_5b01u32,
        0x2431_85beu32,
        0x550c_7dc3u32
    );
    rnd4!(
        m3,
        0x72be_5d74u32,
        0x80de_b1feu32,
        0x9bdc_06a7u32,
        0xc19b_f174u32
    );

    sched!(m0, m1, m2, m3);
    rnd4!(
        m0,
        0xe49b_69c1u32,
        0xefbe_4786u32,
        0x0fc1_9dc6u32,
        0x240c_a1ccu32
    );
    sched!(m1, m2, m3, m0);
    rnd4!(
        m1,
        0x2de9_2c6fu32,
        0x4a74_84aau32,
        0x5cb0_a9dcu32,
        0x76f9_88dau32
    );
    sched!(m2, m3, m0, m1);
    rnd4!(
        m2,
        0x983e_5152u32,
        0xa831_c66du32,
        0xb003_27c8u32,
        0xbf59_7fc7u32
    );
    sched!(m3, m0, m1, m2);
    rnd4!(
        m3,
        0xc6e0_0bf3u32,
        0xd5a7_9147u32,
        0x06ca_6351u32,
        0x1429_2967u32
    );

    sched!(m0, m1, m2, m3);
    rnd4!(
        m0,
        0x27b7_0a85u32,
        0x2e1b_2138u32,
        0x4d2c_6dfcu32,
        0x5338_0d13u32
    );
    sched!(m1, m2, m3, m0);
    rnd4!(
        m1,
        0x650a_7354u32,
        0x766a_0abbu32,
        0x81c2_c92eu32,
        0x9272_2c85u32
    );
    sched!(m2, m3, m0, m1);
    rnd4!(
        m2,
        0xa2bf_e8a1u32,
        0xa81a_664bu32,
        0xc24b_8b70u32,
        0xc76c_51a3u32
    );
    sched!(m3, m0, m1, m2);
    rnd4!(
        m3,
        0xd192_e819u32,
        0xd699_0624u32,
        0xf40e_3585u32,
        0x106a_a070u32
    );

    sched!(m0, m1, m2, m3);
    rnd4!(
        m0,
        0x19a4_c116u32,
        0x1e37_6c08u32,
        0x2748_774cu32,
        0x34b0_bcb5u32
    );
    sched!(m1, m2, m3, m0);
    rnd4!(
        m1,
        0x391c_0cb3u32,
        0x4ed8_aa4au32,
        0x5b9c_ca4fu32,
        0x682e_6ff3u32
    );
    sched!(m2, m3, m0, m1);
    rnd4!(
        m2,
        0x748f_82eeu32,
        0x78a5_636fu32,
        0x84c8_7814u32,
        0x8cc7_0208u32
    );
    sched!(m3, m0, m1, m2);
    rnd4!(
        m3,
        0x90be_fffau32,
        0xa450_6cebu32,
        0xbef9_a3f7u32,
        0xc671_78f2u32
    );

    abef = _mm_add_epi32(abef, abef_save);
    cdgh = _mm_add_epi32(cdgh, cdgh_save);

    let t0 = _mm_shuffle_epi32(abef, 0x1B);
    let t1 = _mm_shuffle_epi32(cdgh, 0xB1);
    let out0 = _mm_blend_epi16(t0, t1, 0xF0);
    let out1 = _mm_alignr_epi8(t1, t0, 8);

    state[0] = _mm_extract_epi32(out0, 0) as u32;
    state[1] = _mm_extract_epi32(out0, 1) as u32;
    state[2] = _mm_extract_epi32(out0, 2) as u32;
    state[3] = _mm_extract_epi32(out0, 3) as u32;
    state[4] = _mm_extract_epi32(out1, 0) as u32;
    state[5] = _mm_extract_epi32(out1, 1) as u32;
    state[6] = _mm_extract_epi32(out1, 2) as u32;
    state[7] = _mm_extract_epi32(out1, 3) as u32;
}

/// Hardware-accelerated single-block SHA-256 compression (SHA-NI when available, else software).
#[inline]
pub fn sha256_compress_block_accel(state: &mut [u32; 8], block: &[u8; 64]) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
    {
        if has_hw_sha256() {
            // SAFETY: `has_hw_sha256()` verified CPUID SHA-NI + SSE4.1 + SSSE3 support.
            unsafe { sha256_compress_block_shani(state, block) };
            return;
        }
    }
    sha256_compress_block(state, block);
}

#[inline(always)]
fn finalize_state(state: [u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let (chunks, _) = out.as_chunks_mut::<4>();
    for (chunk, word) in chunks.iter_mut().zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Hardware-accelerated RFC 6962 internal Merkle node hash (`SHA-256(0x01 || left || right)`).
#[must_use]
pub fn sha256_rfc6962_node_accel(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut state = H0;
    let mut b0 = [0u8; 64];
    b0[0] = 0x01;
    b0[1..33].copy_from_slice(left);
    b0[33..64].copy_from_slice(&right[..31]);
    sha256_compress_block_accel(&mut state, &b0);

    let mut b1 = [0u8; 64];
    b1[0] = right[31];
    b1[1] = 0x80;
    b1[62] = 0x02;
    b1[63] = 0x08;
    sha256_compress_block_accel(&mut state, &b1);
    finalize_state(state)
}

/// Hardware-accelerated one-shot SHA-256 (SHA-NI on Ring 1/host, pure software fallback).
#[must_use]
pub fn sha256_accel(data: &[u8]) -> [u8; 32] {
    let mut state = H0;
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress_block_accel(&mut state, block);
    }
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        sha256_compress_block_accel(&mut state, &tail);
        tail = [0u8; 64];
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress_block_accel(&mut state, &tail);
    finalize_state(state)
}

/// Hardware-accelerated RFC 6962 audit leaf digest (`SHA-256(0x00 || entry_96)`, 2 compressions).
#[must_use]
pub fn sha256_rfc6962_leaf_96_accel(entry_96: &[u8; 96]) -> [u8; 32] {
    let mut state = H0;
    let mut b0 = [0u8; 64];
    b0[0] = 0x00;
    b0[1..64].copy_from_slice(&entry_96[..63]);
    sha256_compress_block_accel(&mut state, &b0);

    let mut b1 = [0u8; 64];
    b1[0..33].copy_from_slice(&entry_96[63..96]);
    b1[33] = 0x80;
    // 97 bytes = 776 bits = 0x0308
    b1[62] = 0x03;
    b1[63] = 0x08;
    sha256_compress_block_accel(&mut state, &b1);
    finalize_state(state)
}

/// Hardware `DigestAccelPort` bridging Intel/AMD SHA-NI into arch-neutral Ring 1 governance services.
#[derive(Debug, Clone, Copy, Default)]
pub struct HwSha256Accel;

impl DigestAccelPort for HwSha256Accel {
    #[inline]
    fn sha256_rfc6962_leaf_96(&self, entry_96: &[u8; 96]) -> [u8; 32] {
        sha256_rfc6962_leaf_96_accel(entry_96)
    }

    #[inline]
    fn sha256_rfc6962_node(&self, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        sha256_rfc6962_node_accel(left, right)
    }
}

// ── Consolidated Submodule: `crc_hw` ─────────────────────────────────────
/// GPR-only 3-way pipelined x86_64 hardware CRC32C acceleration (`crc32q`/`crc32b`, ZERO XMM touch).
///
/// Preserves lazy `XSAVEOPT` by operating strictly on integer GPRs. Exploits x86_64 `crc32q`
/// 3-cycle latency / 1-cycle throughput via 3 independent lane accumulators combined through
/// compile-time GF(2) nibble shift matrices (`SHIFT_1024B` + `SHIFT_256B`, 1 KiB total `.rodata`).
pub mod crc_hw {
    use os_abi::codec::crc32c_abi;

    use crate::cpu::CpuFeatures;

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    const fn gf2_mul_vec(mat: &[u32; 32], mut vec: u32) -> u32 {
        let mut sum = 0u32;
        let mut i = 0usize;
        while vec != 0 {
            if (vec & 1) != 0 {
                sum ^= mat[i];
            }
            vec >>= 1;
            i += 1;
        }
        sum
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    const fn gf2_square(mat: &[u32; 32]) -> [u32; 32] {
        let mut out = [0u32; 32];
        let mut i = 0usize;
        while i < 32 {
            out[i] = gf2_mul_vec(mat, mat[i]);
            i += 1;
        }
        out
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    const fn build_shift_nibble_table(squarings_from_one_bit: usize) -> [[u32; 16]; 8] {
        let mut mat = [0u32; 32];
        mat[0] = CRC32C_POLY_REFLECTED;
        let mut i = 1usize;
        while i < 32 {
            mat[i] = 1u32 << (i - 1);
            i += 1;
        }
        let mut s = 0usize;
        while s < squarings_from_one_bit {
            mat = gf2_square(&mat);
            s += 1;
        }
        let mut tbl = [[0u32; 16]; 8];
        let mut nib = 0usize;
        while nib < 8 {
            let mut val = 0usize;
            while val < 16 {
                tbl[nib][val] = gf2_mul_vec(&mat, (val as u32) << (nib * 4));
                val += 1;
            }
            nib += 1;
        }
        tbl
    }

    // 2^11 bits = 2048 bits = 256 bytes; 2^13 bits = 8192 bits = 1024 bytes.
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    const SHIFT_256B: [[u32; 16]; 8] = build_shift_nibble_table(11);
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    const SHIFT_1024B: [[u32; 16]; 8] = build_shift_nibble_table(13);

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[inline(always)]
    fn gf2_shift_zeros(tbl: &[[u32; 16]; 8], x: u32) -> u32 {
        tbl[0][(x & 0xF) as usize]
            ^ tbl[1][((x >> 4) & 0xF) as usize]
            ^ tbl[2][((x >> 8) & 0xF) as usize]
            ^ tbl[3][((x >> 12) & 0xF) as usize]
            ^ tbl[4][((x >> 16) & 0xF) as usize]
            ^ tbl[5][((x >> 20) & 0xF) as usize]
            ^ tbl[6][((x >> 24) & 0xF) as usize]
            ^ tbl[7][((x >> 28) & 0xF) as usize]
    }

    /// True iff the CPU advertises hardware Castagnoli `crc32` instructions (`CPUID.01H:ECX[20]`).
    #[inline]
    #[must_use]
    pub fn has_hw_crc32c() -> bool {
        CpuFeatures::detect().has_sse42_crc32c()
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[inline(always)]
    fn crc32c_3way_pass(
        crc: u64,
        chunks: &[[u8; 8]],
        lane_words: usize,
        shift_tbl: &[[u32; 16]; 8],
    ) -> u64 {
        let mut c0 = crc;
        let mut c1 = 0u64;
        let mut c2 = 0u64;
        let lane1 = lane_words;
        let lane2 = lane_words * 2;
        let mut i = 0usize;
        while i < lane_words {
            let w0 = u64::from_le_bytes(chunks[i]);
            let w1 = u64::from_le_bytes(chunks[lane1 + i]);
            let w2 = u64::from_le_bytes(chunks[lane2 + i]);
            // SAFETY: Caller verified SSE4.2 `crc32` support via `has_hw_crc32c()`; three independent
            // GPR-only `crc32q` instructions saturate pipeline throughput with zero memory/XMM touch.
            unsafe {
                core::arch::asm!(
                    "crc32 {c0}, {w0}",
                    "crc32 {c1}, {w1}",
                    "crc32 {c2}, {w2}",
                    c0 = inout(reg) c0,
                    c1 = inout(reg) c1,
                    c2 = inout(reg) c2,
                    w0 = in(reg) w0,
                    w1 = in(reg) w1,
                    w2 = in(reg) w2,
                    options(pure, nomem, nostack, preserves_flags)
                );
            }
            i += 1;
        }
        let c01 = gf2_shift_zeros(shift_tbl, c0 as u32) ^ (c1 as u32);
        let combined = gf2_shift_zeros(shift_tbl, c01) ^ (c2 as u32);
        u64::from(combined)
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[inline(always)]
    fn crc32c_gpr_short(mut crc: u64, chunks: &[[u8; 8]], rem: &[u8]) -> u32 {
        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk);
            // SAFETY: Caller verified SSE4.2 `crc32` support via `has_hw_crc32c()`; GPR-only instruction.
            unsafe {
                core::arch::asm!(
                    "crc32 {crc}, {word}",
                    crc = inout(reg) crc,
                    word = in(reg) word,
                    options(pure, nomem, nostack, preserves_flags)
                );
            }
        }
        for &b in rem {
            let mut crc32 = crc as u32;
            // SAFETY: Caller verified SSE4.2 `crc32` support via `has_hw_crc32c()`; 8-bit GPR-only.
            unsafe {
                core::arch::asm!(
                    "crc32 {crc:e}, {b}",
                    crc = inout(reg) crc32,
                    b = in(reg_byte) b,
                    options(pure, nomem, nostack, preserves_flags)
                );
            }
            crc = u64::from(crc32);
        }
        !(crc as u32)
    }

    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[inline(always)]
    fn crc32c_gpr_tail(mut crc: u64, chunks: &[[u8; 8]], rem: &[u8]) -> u32 {
        let mut idx = 0usize;
        while idx + 4 <= chunks.len() {
            let w0 = u64::from_le_bytes(chunks[idx]);
            let w1 = u64::from_le_bytes(chunks[idx + 1]);
            let w2 = u64::from_le_bytes(chunks[idx + 2]);
            let w3 = u64::from_le_bytes(chunks[idx + 3]);
            // SAFETY: Caller verified SSE4.2 `crc32` support via `has_hw_crc32c()`; GPR-only instruction
            // touches zero memory and zero FPU/SIMD registers.
            unsafe {
                core::arch::asm!(
                    "crc32 {crc}, {w0}",
                    "crc32 {crc}, {w1}",
                    "crc32 {crc}, {w2}",
                    "crc32 {crc}, {w3}",
                    crc = inout(reg) crc,
                    w0 = in(reg) w0,
                    w1 = in(reg) w1,
                    w2 = in(reg) w2,
                    w3 = in(reg) w3,
                    options(pure, nomem, nostack, preserves_flags)
                );
            }
            idx += 4;
        }
        crc32c_gpr_short(crc, &chunks[idx..], rem)
    }

    /// Compact GPR-only hardware Castagnoli CRC32C (`crc32q`/`crc32b`, `0 B` `.rodata` tables,
    /// `0` XMM instructions) tailored for Ring 0 small headers (`<= 512 B`).
    #[must_use]
    pub fn crc32c_gpr_compact(bytes: &[u8]) -> u32 {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            if has_hw_crc32c() {
                let (chunks, rem) = bytes.as_chunks::<8>();
                return crc32c_gpr_short(0xFFFF_FFFF, chunks, rem);
            }
        }
        crc32c_abi(bytes)
    }

    /// Compute Castagnoli CRC32C using 3-way parallel GPR-only `crc32q`/`crc32b` (0 XMM touch).
    #[must_use]
    pub fn crc32c_gpr(bytes: &[u8]) -> u32 {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            if has_hw_crc32c() {
                let mut crc: u64 = 0xFFFF_FFFF;
                let (chunks, rem) = bytes.as_chunks::<8>();
                let mut idx = 0usize;
                // 3 * 128 u64 words = 3072 B per pass (saturates 3-cycle crc32q pipeline).
                while idx + 384 <= chunks.len() {
                    crc = crc32c_3way_pass(crc, &chunks[idx..idx + 384], 128, &SHIFT_1024B);
                    idx += 384;
                }
                // 3 * 32 u64 words = 768 B per pass for medium buffers & 4 KiB page remainder.
                while idx + 96 <= chunks.len() {
                    crc = crc32c_3way_pass(crc, &chunks[idx..idx + 96], 32, &SHIFT_256B);
                    idx += 96;
                }
                return crc32c_gpr_tail(crc, &chunks[idx..], rem);
            }
        }
        crc32c_abi(bytes)
    }
}

// ── Consolidated Submodule: `serial` ─────────────────────────────────────
/// x86_64 COM1/UART16550 serial driver implementing arch-neutral `os_abi::RescueTransportPort`.
///
/// Uses strongly-typed length-prefixed binary `RescueFrame` framing (zero PTY, zero ANSI).
pub mod serial {
    use os_abi::error::KernelErrorCode;
    use os_abi::rescue_port::{RESCUE_MAX_FRAME_BYTES, RescueTransportPort};

    pub const COM1_PORT: u16 = 0x03F8;
    pub const COM2_PORT: u16 = 0x02F8;

    /// Minimal audited UART 16550 port-I/O driver (`2` unsafe blocks total).
    #[derive(Debug, Clone, Copy)]
    pub struct Uart16550 {
        base_port: u16,
    }

    impl Uart16550 {
        #[must_use]
        pub const fn new(base_port: u16) -> Self {
            Self { base_port }
        }

        #[must_use]
        pub const fn com1() -> Self {
            Self::new(COM1_PORT)
        }

        #[must_use]
        pub const fn com2() -> Self {
            Self::new(COM2_PORT)
        }

        /// Probe and initialize optional UART via 16550 Scratch Register (`base + 7`, `0x5A` probe).
        #[cold]
        pub fn probe_and_init(&self) -> bool {
            self.outb(7, 0x5A);
            if self.inb(7) != 0x5A {
                return false;
            }
            self.init();
            true
        }

        #[must_use]
        pub const fn base_port(&self) -> u16 {
            self.base_port
        }

        #[inline]
        fn inb(self, offset: u16) -> u8 {
            #[cfg(any(target_os = "none", target_os = "uefi"))]
            {
                let val: u8;
                let port = self.base_port.wrapping_add(offset);
                // SAFETY: Reading UART 16550 I/O register at configured COM port in ring 0 bare-metal/UEFI mode.
                unsafe {
                    core::arch::asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack));
                }
                val
            }
            #[cfg(not(any(target_os = "none", target_os = "uefi")))]
            {
                let _ = offset;
                0
            }
        }

        #[inline]
        fn outb(self, offset: u16, value: u8) {
            #[cfg(any(target_os = "none", target_os = "uefi"))]
            {
                let port = self.base_port.wrapping_add(offset);
                // SAFETY: Writing UART 16550 I/O register at configured COM port in ring 0 bare-metal/UEFI mode.
                unsafe {
                    core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack));
                }
            }
            #[cfg(not(any(target_os = "none", target_os = "uefi")))]
            {
                let _ = (offset, value);
            }
        }

        /// Initialize UART 16550 to 115200 8N1 with FIFO enabled (no interrupts).
        #[cold]
        pub fn init(&self) {
            const SEQ: [(u8, u8); 7] = [
                (1, 0x00),
                (3, 0x80),
                (0, 0x01),
                (1, 0x00),
                (3, 0x03),
                (2, 0xC7),
                (4, 0x0B),
            ];
            for &(reg, val) in &SEQ {
                self.outb(u16::from(reg), val);
            }
        }

        pub fn write_byte(&self, byte: u8) {
            for _ in 0..131_072 {
                if (self.inb(5) & 0x20) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            self.outb(0, byte);
        }

        /// Wait (bounded) until both TX holding and shift registers are empty (`LSR.TEMT = 1`).
        pub fn flush_tx(&self) {
            for _ in 0..131_072 {
                if (self.inb(5) & 0x40) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
        }

        #[inline(never)]
        pub fn write_str(&self, msg: &str) {
            for &b in msg.as_bytes() {
                self.write_byte(b);
            }
        }

        pub fn try_read_byte(&self) -> Option<u8> {
            if (self.inb(5) & 0x01) != 0 {
                Some(self.inb(0))
            } else {
                None
            }
        }
    }

    impl RescueTransportPort for Uart16550 {
        type Error = KernelErrorCode;

        fn write_frame(&mut self, encoded_frame: &[u8]) -> Result<(), Self::Error> {
            if encoded_frame.is_empty() || encoded_frame.len() > RESCUE_MAX_FRAME_BYTES {
                return Err(KernelErrorCode::InvalidLength);
            }
            let len_hdr = (encoded_frame.len() as u16).to_le_bytes();
            self.write_byte(len_hdr[0]);
            self.write_byte(len_hdr[1]);
            for &b in encoded_frame {
                self.write_byte(b);
            }
            Ok(())
        }

        fn read_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, Self::Error> {
            let Some(lo) = self.try_read_byte() else {
                return Ok(None);
            };
            let Some(hi) = self.try_read_byte() else {
                return Err(KernelErrorCode::InvalidLength);
            };
            let frame_len = usize::from(u16::from_le_bytes([lo, hi]));
            if frame_len == 0 || frame_len > RESCUE_MAX_FRAME_BYTES || frame_len > out.len() {
                return Err(KernelErrorCode::InvalidLength);
            }
            for slot in out.iter_mut().take(frame_len) {
                let Some(b) = self.try_read_byte() else {
                    return Err(KernelErrorCode::InvalidLength);
                };
                *slot = b;
            }
            Ok(Some(frame_len))
        }

        fn flush(&mut self) -> Result<(), Self::Error> {
            for _ in 0..8192 {
                if (self.inb(5) & 0x40) != 0 {
                    break;
                }
            }
            Ok(())
        }
    }
}
