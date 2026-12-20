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

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline]
fn map_cpuid_bits(reg: u32, pairs: &[(u8, u64)]) -> u64 {
    let mut out = 0u64;
    for &(shift, flag) in pairs {
        if (reg & (1u32 << shift)) != 0 {
            out |= flag;
        }
    }
    out
}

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

    #[cold]
    fn detect_uncached() -> Self {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            let mut bits = 0u64;
            let leaf0 = core::arch::x86_64::__cpuid(0);
            let max_leaf = leaf0.eax;
            let mut osxsave = false;
            if max_leaf >= 1 {
                let leaf1 = core::arch::x86_64::__cpuid(1);
                bits |= map_cpuid_bits(
                    leaf1.ecx,
                    &[
                        (1, Self::PCLMULQDQ),
                        (17, Self::PCID),
                        (19, Self::SSE41),
                        (20, Self::SSE42_CRC32C),
                        (21, Self::X2APIC),
                        (22, Self::MOVBE),
                        (23, Self::POPCNT),
                        (24, Self::TSC_DEADLINE),
                        (26, Self::XSAVE),
                        (30, Self::RDRAND),
                    ],
                );
                if (leaf1.edx & (1 << 16)) != 0 {
                    bits |= Self::PAT;
                }
                osxsave = (leaf1.ecx & (1 << 27)) != 0;
            }
            if max_leaf >= 6 {
                let leaf6 = core::arch::x86_64::__cpuid(6);
                bits |= map_cpuid_bits(leaf6.eax, &[(19, Self::HFI), (23, Self::ITD)]);
            }
            if max_leaf >= 7 {
                let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
                bits |= map_cpuid_bits(
                    leaf7.ebx,
                    &[
                        (0, Self::FSGSBASE),
                        (3, Self::BMI1),
                        (7, Self::SMEP),
                        (8, Self::BMI2),
                        (10, Self::INVPCID),
                        (18, Self::RDSEED),
                        (20, Self::SMAP),
                        (23, Self::CLFLUSHOPT),
                        (24, Self::CLWB),
                        (29, Self::SHANI),
                    ],
                );
                if osxsave && (leaf7.ebx & (1 << 5)) != 0 {
                    bits |= Self::AVX2;
                }
                bits |= map_cpuid_bits(
                    leaf7.ecx,
                    &[(2, Self::UMIP), (5, Self::WAITPKG), (22, Self::RDPID)],
                );
                if (leaf7.edx & (1 << 15)) != 0 {
                    bits |= Self::HYBRID;
                }
            }
            if max_leaf >= 0x0D && (bits & Self::XSAVE) != 0 {
                let leaf_d1 = core::arch::x86_64::__cpuid_count(0x0D, 1);
                if (leaf_d1.eax & (1 << 0)) != 0 {
                    bits |= Self::XSAVEOPT;
                }
                if (leaf_d1.eax & (1 << 1)) != 0 {
                    bits |= Self::XSAVEC;
                }
            }
            let max_ext = core::arch::x86_64::__cpuid(0x8000_0000).eax;
            if max_ext >= 0x8000_0007 {
                let ext7 = core::arch::x86_64::__cpuid(0x8000_0007);
                if (ext7.edx & (1 << 8)) != 0 {
                    bits |= Self::INVARIANT_TSC;
                }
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
}
