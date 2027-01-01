//! Audited CPU hardware security activation (`CR0.WP`, `CR4.SMEP/SMAP/UMIP`) and
//! Linux-aligned `IA32_PAT` Write-Combining (`PA1 = WC`) initialization.

use super::features::CpuFeatures;
#[cfg(target_os = "none")]
use super::msr::{X86_CR0_WP, X86_MSR_IA32_PAT, X86_PAT_VALUE_WC_PA1};

/// Summary of hardware security, CPL3 SIMD enablement & PAT attributes activated on the local CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuSecurityReport {
    pub wp_enabled: bool,
    pub smep_enabled: bool,
    pub smap_enabled: bool,
    pub umip_enabled: bool,
    pub pcide_enabled: bool,
    pub osfxsr_enabled: bool,
    pub osxsave_enabled: bool,
    pub pat_wc_programmed: bool,
}

/// Pure host-testable computation of the `CR4` feature mask to activate for a given `CpuFeatures`.
/// Enables `OSFXSR | OSXMMEXCPT` for CPL3 SSE2 baseline and `OSXSAVE` when CPUID reports `XSAVE`
/// (Ring 0 stays strictly `-sse,-sse2` integer-only).
#[must_use]
pub const fn compute_cr4_security_bits(features: CpuFeatures) -> u64 {
    let mut mask = super::msr::X86_CR4_OSFXSR | super::msr::X86_CR4_OSXMMEXCPT;
    if features.has_smep() {
        mask |= super::msr::X86_CR4_SMEP;
    }
    if features.has_smap() {
        mask |= super::msr::X86_CR4_SMAP;
    }
    if features.has_umip() {
        mask |= super::msr::X86_CR4_UMIP;
    }
    if features.has_pcid() {
        mask |= super::msr::X86_CR4_PCIDE;
    }
    if features.has_xsave() {
        mask |= super::msr::X86_CR4_OSXSAVE;
    }
    mask
}

/// Compute the target `XCR0` bitmask for CPL3 SIMD (`X87|SSE`, plus `AVX` when hardware AVX is
/// supported by silicon and `CPUID.0DH:0.EAX`, independent of pre-boot `CR4.OSXSAVE`).
#[must_use]
pub const fn compute_xcr0_user_mask(features: CpuFeatures) -> u64 {
    if !features.has_xsave() {
        return 0;
    }
    let mut xcr0 = super::msr::X86_XCR0_X87_SSE;
    if features.has_avx() || features.has_avx2() {
        xcr0 |= super::msr::X86_XCR0_AVX;
    }
    xcr0
}

/// Activate `CR0.WP`, `CR4.{OSFXSR,OSXMMEXCPT,OSXSAVE,SMEP,SMAP,UMIP,PCIDE}`, optional `XCR0`,
/// and `IA32_PAT` (`PA1 = WC`) on bare-metal CPL0.
///
/// # Safety
/// Must execute at CPL0 on an x86_64 CPU after verified W^X page tables are active in `CR3`.
#[cold]
#[cfg(target_os = "none")]
pub unsafe fn enable_cpu_security_and_pat(features: CpuFeatures) -> CpuSecurityReport {
    let cr4_add = compute_cr4_security_bits(features);
    let xcr0_mask = compute_xcr0_user_mask(features);
    // SAFETY: CPL0 updates `CR0.WP`, clears `CR0.EM`/`CR0.TS` + sets `CR0.MP`, enables
    // CPUID-validated `CR4` security & CPL3 SIMD bits, and programs `XCR0` when `OSXSAVE` is active.
    unsafe {
        core::arch::asm!(
            "mov rax, cr0",
            "and rax, -13",
            "or rax, {wp_mp}",
            "mov cr0, rax",
            "mov rax, cr4",
            "or rax, {cr4_add}",
            "mov cr4, rax",
            "test {xcr0}, {xcr0}",
            "jz 2f",
            "xor ecx, ecx",
            "mov eax, {xcr0:e}",
            "xor edx, edx",
            "xsetbv",
            "2:",
            wp_mp = const (X86_CR0_WP | (1u64 << 1)),
            cr4_add = in(reg) cr4_add,
            xcr0 = in(reg) xcr0_mask,
            out("rax") _,
            out("rcx") _,
            out("rdx") _,
            options(nomem, nostack)
        );
    }
    let mut pat_wc_programmed = false;
    if features.has_pat() {
        let lo = X86_PAT_VALUE_WC_PA1 as u32;
        let hi = (X86_PAT_VALUE_WC_PA1 >> 32) as u32;
        // SAFETY: CPUID leaf 1 EDX bit 16 confirmed `PAT` support; writing `IA32_PAT` sets PA1=WC
        // while keeping PA0=WB, PA2=UC-, PA3=UC identical to architectural defaults.
        unsafe {
            core::arch::asm!(
                "wrmsr",
                "mov rax, cr3",
                "mov cr3, rax",
                in("ecx") X86_MSR_IA32_PAT,
                inout("eax") lo => _,
                in("edx") hi,
                options(nostack)
            );
        }
        pat_wc_programmed = true;
    }
    CpuSecurityReport {
        wp_enabled: true,
        smep_enabled: features.has_smep(),
        smap_enabled: features.has_smap(),
        umip_enabled: features.has_umip(),
        pcide_enabled: features.has_pcid(),
        osfxsr_enabled: true,
        osxsave_enabled: xcr0_mask != 0,
        pat_wc_programmed,
    }
}
