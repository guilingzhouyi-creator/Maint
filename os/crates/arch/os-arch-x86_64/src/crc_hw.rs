//! GPR-only 3-way pipelined x86_64 hardware CRC32C acceleration (`crc32q`/`crc32b`, ZERO XMM touch).
//!
//! Preserves lazy `XSAVEOPT` by operating strictly on integer GPRs. Exploits x86_64 `crc32q`
//! 3-cycle latency / 1-cycle throughput via 3 independent lane accumulators combined through
//! compile-time GF(2) nibble shift matrices (`SHIFT_1024B` + `SHIFT_256B`, 1 KiB total `.rodata`).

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
