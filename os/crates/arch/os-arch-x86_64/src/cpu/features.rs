//! One-shot cached x86_64 `CPUID` feature discovery (`#![no_std]`, ZERO `unsafe`).
//!
//! Queries `CPUID` leaves `0`, `1`, `6`, `7.0`, `0xD.1`, and `0x8000_0007` at most once and caches
//! the packed 64-bit capability mask in an `AtomicU64` so hot paths (`crc32c_gpr`, `rdrand64`,
//! `invpcid`, `sha256_accel`, `rdpid`, `clwb`, hybrid topology) never serialize the CPU pipeline.

use core::sync::atomic::{AtomicU64, Ordering};

const FLAG_INITIALIZED: u64 = 1u64 << 63;

/// 64-bit hardware capability bitmask detected via `CPUID` (0 `unsafe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuFeatures(u64);

impl CpuFeatures {
    pub const SSE42_CRC32C: u64 = 1 << 0;
    pub const PCID: u64 = 1 << 1;
    pub const INVPCID: u64 = 1 << 2;
    pub const RDRAND: u64 = 1 << 3;
    pub const RDSEED: u64 = 1 << 4;
    pub const SHANI: u64 = 1 << 5;
    pub const XSAVE: u64 = 1 << 6;
    pub const XSAVEOPT: u64 = 1 << 7;
    pub const FSGSBASE: u64 = 1 << 8;
    pub const SMEP: u64 = 1 << 9;
    pub const SMAP: u64 = 1 << 10;
    pub const INVARIANT_TSC: u64 = 1 << 11;
    pub const PCLMULQDQ: u64 = 1 << 12;
    pub const AVX2: u64 = 1 << 13;
    pub const WAITPKG: u64 = 1 << 14;
    pub const SSE41: u64 = 1 << 15;
    pub const BMI1: u64 = 1 << 16;
    pub const BMI2: u64 = 1 << 17;
    pub const POPCNT: u64 = 1 << 18;
    pub const MOVBE: u64 = 1 << 19;
    pub const CLFLUSHOPT: u64 = 1 << 20;
    pub const CLWB: u64 = 1 << 21;
    pub const RDPID: u64 = 1 << 22;
    pub const HYBRID: u64 = 1 << 23;
    pub const HFI: u64 = 1 << 24;
    pub const ITD: u64 = 1 << 25;
    pub const XSAVEC: u64 = 1 << 26;
    pub const X2APIC: u64 = 1 << 27;
    pub const TSC_DEADLINE: u64 = 1 << 28;
    pub const PAT: u64 = 1 << 29;
    pub const UMIP: u64 = 1 << 30;
    /// Hardware AVX + XCR0.AVX (`CPUID.01H:ECX[28]` & `CPUID.0DH:0.EAX[2]`), independent of pre-boot `CR4.OSXSAVE`.
    pub const AVX: u64 = 1 << 31;
    /// Hardware AVX2 silicon support (`CPUID.07H:EBX[5]`), independent of pre-boot `CR4.OSXSAVE`.
    pub const HW_AVX2: u64 = 1 << 32;

    /// Construct from raw capability bits (deterministic helper for tests / bare-metal handoff).
    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits & !FLAG_INITIALIZED)
    }

    /// Raw capability bitmask (excluding internal init sentinel).
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0 & !FLAG_INITIALIZED
    }

    /// Detect and cache CPU hardware features once per process/boot (lock-free, 0 `unsafe`).
    #[inline(always)]
    #[must_use]
    pub fn detect() -> Self {
        static CACHED: AtomicU64 = AtomicU64::new(0);
        let raw = CACHED.load(Ordering::Relaxed);
        // Sign-bit test (`test rax, rax; js`) avoids 10-byte `movabs` masks on hot paths;
        // `has_*()` checks specific feature bits and `bits()` masks off `FLAG_INITIALIZED`.
        if (raw as i64) < 0 {
            return Self(raw);
        }
        let detected = Self::detect_uncached();
        let stored = detected.0 | FLAG_INITIALIZED;
        CACHED.store(stored, Ordering::Relaxed);
        Self(stored)
    }

    /// Compact shared `CPUID(leaf, subleaf)` wrapper returning `(eax | (ebx<<32), ecx | (edx<<32))`
    /// in two registers (`rax:rdx`, zero stack `sret` across callers).
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[cold]
    #[inline(never)]
    pub fn cpuid_leaf(leaf: u32, subleaf: u32) -> (u64, u64) {
        let r = core::arch::x86_64::__cpuid_count(leaf, subleaf);
        (
            u64::from(r.eax) | (u64::from(r.ebx) << 32),
            u64::from(r.ecx) | (u64::from(r.edx) << 32),
        )
    }

    #[cold]
    fn detect_uncached() -> Self {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        const ALL_BITS: [(u8, u8); 30] = [
            // ((leaf_tag << 5) | bit_shift, dst_bit)
            (1, 12),
            (17, 1),
            (19, 15),
            (20, 0),
            (21, 27),
            (22, 19),
            (23, 18),
            (24, 28),
            (26, 6),
            (30, 3),
            ((1 << 5) | 16, 29),
            ((2 << 5) | 19, 24),
            ((2 << 5) | 23, 25),
            (3 << 5, 8),
            ((3 << 5) | 3, 16),
            ((3 << 5) | 7, 9),
            ((3 << 5) | 8, 17),
            ((3 << 5) | 10, 2),
            ((3 << 5) | 18, 4),
            ((3 << 5) | 20, 10),
            ((3 << 5) | 23, 20),
            ((3 << 5) | 24, 21),
            ((3 << 5) | 29, 5),
            ((4 << 5) | 2, 30),
            ((4 << 5) | 5, 14),
            ((4 << 5) | 22, 22),
            ((5 << 5) | 15, 23),
            (6 << 5, 7),
            ((6 << 5) | 1, 26),
            ((7 << 5) | 8, 11),
        ];
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            let max_leaf = Self::cpuid_leaf(0, 0).0 as u32;
            let mut regs = [0u32; 8];
            let mut osxsave = false;
            if max_leaf >= 1 {
                let (_, cd) = Self::cpuid_leaf(1, 0);
                (regs[0], regs[1]) = (cd as u32, (cd >> 32) as u32);
                osxsave = (regs[0] & (1 << 27)) != 0;
            }
            if max_leaf >= 6 {
                regs[2] = Self::cpuid_leaf(6, 0).0 as u32;
            }
            if max_leaf >= 7 {
                let (ab, cd) = Self::cpuid_leaf(7, 0);
                (regs[3], regs[4], regs[5]) = ((ab >> 32) as u32, cd as u32, (cd >> 32) as u32);
            }
            let mut xcr0_supported = 0u32;
            if max_leaf >= 0x0D && (regs[0] & (1 << 26)) != 0 {
                xcr0_supported = Self::cpuid_leaf(0x0D, 0).0 as u32;
                regs[6] = Self::cpuid_leaf(0x0D, 1).0 as u32;
            }
            if (Self::cpuid_leaf(0x8000_0000, 0).0 as u32) >= 0x8000_0007 {
                regs[7] = (Self::cpuid_leaf(0x8000_0007, 0).1 >> 32) as u32;
            }
            let mut bits = 0u64;
            for &(rs, dst) in &ALL_BITS {
                if (regs[usize::from(rs >> 5)] & (1u32 << (rs & 31))) != 0 {
                    bits |= 1u64 << dst;
                }
            }
            let hw_avx = (regs[0] & (1 << 28)) != 0 && (xcr0_supported & 0b111) == 0b111;
            let hw_avx2 = (regs[3] & (1 << 5)) != 0;
            if hw_avx {
                bits |= Self::AVX;
            }
            if hw_avx2 {
                bits |= Self::HW_AVX2;
            }
            if osxsave && hw_avx && hw_avx2 {
                bits |= Self::AVX2;
            }
            Self(bits)
        }
        #[cfg(not(all(target_arch = "x86_64", not(miri))))]
        {
            Self(0)
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_sse42_crc32c(self) -> bool {
        (self.0 & Self::SSE42_CRC32C) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_pcid(self) -> bool {
        (self.0 & Self::PCID) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_invpcid(self) -> bool {
        (self.0 & Self::INVPCID) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_rdrand(self) -> bool {
        (self.0 & Self::RDRAND) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_rdseed(self) -> bool {
        (self.0 & Self::RDSEED) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_shani(self) -> bool {
        (self.0 & Self::SHANI) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_xsave(self) -> bool {
        (self.0 & Self::XSAVE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_xsaveopt(self) -> bool {
        (self.0 & Self::XSAVEOPT) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_xsavec(self) -> bool {
        (self.0 & Self::XSAVEC) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_fsgsbase(self) -> bool {
        (self.0 & Self::FSGSBASE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_smep(self) -> bool {
        (self.0 & Self::SMEP) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_smap(self) -> bool {
        (self.0 & Self::SMAP) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_invariant_tsc(self) -> bool {
        (self.0 & Self::INVARIANT_TSC) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_pclmulqdq(self) -> bool {
        (self.0 & Self::PCLMULQDQ) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_avx2(self) -> bool {
        (self.0 & Self::AVX2) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_waitpkg(self) -> bool {
        (self.0 & Self::WAITPKG) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_sse41(self) -> bool {
        (self.0 & Self::SSE41) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_bmi1(self) -> bool {
        (self.0 & Self::BMI1) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_bmi2(self) -> bool {
        (self.0 & Self::BMI2) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_popcnt(self) -> bool {
        (self.0 & Self::POPCNT) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_movbe(self) -> bool {
        (self.0 & Self::MOVBE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_clflushopt(self) -> bool {
        (self.0 & Self::CLFLUSHOPT) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_clwb(self) -> bool {
        (self.0 & Self::CLWB) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_rdpid(self) -> bool {
        (self.0 & Self::RDPID) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_hybrid(self) -> bool {
        (self.0 & Self::HYBRID) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_hfi(self) -> bool {
        (self.0 & Self::HFI) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_itd(self) -> bool {
        (self.0 & Self::ITD) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_x2apic(self) -> bool {
        (self.0 & Self::X2APIC) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_tsc_deadline(self) -> bool {
        (self.0 & Self::TSC_DEADLINE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_pat(self) -> bool {
        (self.0 & Self::PAT) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_umip(self) -> bool {
        (self.0 & Self::UMIP) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_avx(self) -> bool {
        (self.0 & Self::AVX) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_hw_avx2(self) -> bool {
        (self.0 & Self::HW_AVX2) != 0
    }
}
