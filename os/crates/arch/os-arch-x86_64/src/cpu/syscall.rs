//! Per-CPU `GSBASE`/`SWAPGS` kernel stack scratch area and `SYSCALL`/`SYSRET` MSR configuration.

use os_abi::error::KernelErrorCode;

use super::gdt_tss::{KERNEL_CS_SEL, USER_CS_SEL};
use crate::paging::is_canonical_vaddr;

pub const IA32_EFER: u32 = 0xC000_0080;
pub const IA32_STAR: u32 = 0xC000_0081;
pub const IA32_LSTAR: u32 = 0xC000_0082;
pub const IA32_FMASK: u32 = 0xC000_0084;
pub const IA32_GS_BASE: u32 = 0xC000_0101;
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

pub const EFER_SCE: u64 = 1 << 0;
pub const EFER_NXE: u64 = 1 << 11;
/// Mask IF (bit 9), TF (bit 8), DF (bit 10), AC (bit 18) immediately on `SYSCALL` entry.
pub const SYSCALL_FMASK_DEFAULT: u64 = (1 << 8) | (1 << 9) | (1 << 10) | (1 << 18);

/// Cache-line-aligned per-CPU scratch structure addressed via `GSBASE` in CPL0 and swapped to
/// `KERNEL_GS_BASE` whenever running in CPL3.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default)]
pub struct PerCpuArea {
    pub kernel_rsp: u64,
    pub saved_user_rsp: u64,
    pub selftest_resume_rsp: u64,
    pub selftest_result: u64,
    pub cpu_id: u32,
    pub active_domain_id: u32,
    pub active_asid: u16,
    pub fpu_owner_dirty: u8,
    pub selftest_exit_flag: u8,
    pub active_pid: u16,
    pub active_realm: u8,
    pub force_iret_switch: u8,
    pub active_pml4_phys: u64,
}

const _: () = {
    assert!(core::mem::size_of::<PerCpuArea>() == 64);
    assert!(core::mem::offset_of!(PerCpuArea, kernel_rsp) == 0);
    assert!(core::mem::offset_of!(PerCpuArea, saved_user_rsp) == 8);
    assert!(core::mem::offset_of!(PerCpuArea, selftest_resume_rsp) == 16);
    assert!(core::mem::offset_of!(PerCpuArea, selftest_result) == 24);
    assert!(core::mem::offset_of!(PerCpuArea, selftest_exit_flag) == 43);
    assert!(core::mem::align_of::<PerCpuArea>() == 64);
};

/// Validated architectural MSR payload for `SYSCALL`/`SYSRET` activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallMsrConfig {
    pub star: u64,
    pub lstar: u64,
    pub fmask: u64,
    pub kernel_gs_base: u64,
}

impl SyscallMsrConfig {
    /// Construct and validate MSR values (`lstar` & `kernel_gs_base` MUST be canonical upper-half).
    #[cold]
    pub fn build(lstar: u64, percpu: &PerCpuArea) -> Result<Self, KernelErrorCode> {
        let kernel_gs_base = core::ptr::from_ref(percpu) as u64;
        if lstar == 0 || !is_canonical_vaddr(lstar) || kernel_gs_base == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        // SYSRET 64-bit loads CS = (STAR[63:48] + 16) | 3 and SS = (STAR[63:48] + 8) | 3.
        // With USER_DS = 0x18|3 and USER_CS = 0x20|3, base = 0x10 | 3 = (USER_CS - 16).
        let sysret_base = u64::from(USER_CS_SEL.saturating_sub(16));
        let syscall_base = u64::from(KERNEL_CS_SEL);
        let star = (sysret_base << 48) | (syscall_base << 32);
        Ok(Self {
            star,
            lstar,
            fmask: SYSCALL_FMASK_DEFAULT,
            kernel_gs_base,
        })
    }

    /// Program `IA32_EFER.SCE|NXE`, `STAR`, `LSTAR`, `FMASK`, `GS_BASE`, and `KERNEL_GS_BASE` on CPL0.
    ///
    /// # Safety
    /// Must execute at CPL0 on an x86_64 CPU supporting `SYSCALL`/`NXE`; `lstar` must point to
    /// a valid naked assembly `SYSCALL` trampoline performing `swapgs` and stack switch.
    #[cold]
    #[cfg(target_os = "none")]
    pub unsafe fn program_hardware(&self) {
        #[inline(always)]
        fn write_msr_pair(msr: u32, val: u64) {
            let lo = val as u32;
            let hi = (val >> 32) as u32;
            // SAFETY: Called exclusively inside CPL0 `program_hardware` with validated MSRs.
            unsafe {
                core::arch::asm!(
                    "wrmsr",
                    in("ecx") msr,
                    in("eax") lo,
                    in("edx") hi,
                    options(nomem, nostack, preserves_flags)
                );
            }
        }
        let efer_lo: u32;
        let efer_hi: u32;
        // SAFETY: Reading `IA32_EFER` at CPL0 has no memory side effects.
        unsafe {
            core::arch::asm!(
                "rdmsr",
                in("ecx") IA32_EFER,
                out("eax") efer_lo,
                out("edx") efer_hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        let efer = (u64::from(efer_hi) << 32) | u64::from(efer_lo);
        write_msr_pair(IA32_EFER, efer | EFER_SCE | EFER_NXE);
        write_msr_pair(IA32_STAR, self.star);
        write_msr_pair(IA32_LSTAR, self.lstar);
        write_msr_pair(IA32_FMASK, self.fmask);
        // Invariant: CPL0 holds `GS_BASE = &PerCpuArea` and `KERNEL_GS_BASE = 0` (user TLS).
        write_msr_pair(IA32_GS_BASE, self.kernel_gs_base);
        write_msr_pair(IA32_KERNEL_GS_BASE, 0);
    }
}

/// Validate a user RIP before `SYSRET` to defend against the classic Intel `SYSRET` non-canonical #GP bug.
#[inline]
#[must_use]
pub const fn is_safe_sysret_rip(user_rip: u64) -> bool {
    user_rip != 0 && (user_rip >> 47) == 0
}

// ── Consolidated Submodule: `gdt_tss` ─────────────────────────────────────
/// Per-CPU x86_64 GDT and 64-bit TSS with dedicated IST stacks (`#DF`, `#NMI`, `#MC`).
///
/// Segment selector layout matches `SYSRET` hardware requirements:
/// - `0x08`: Kernel Code (64-bit, CPL0)
/// - `0x10`: Kernel Data (CPL0)
/// - `0x18 | 3`: User Data (CPL3)
/// - `0x20 | 3`: User Code (64-bit, CPL3)
/// - `0x28`: 16-byte 64-bit TSS descriptor
pub mod gdt_tss {
    use os_abi::error::KernelErrorCode;

    pub const KERNEL_CS_SEL: u16 = 0x08;
    pub const KERNEL_DS_SEL: u16 = 0x10;
    pub const USER_DS_SEL: u16 = 0x18 | 3;
    pub const USER_CS_SEL: u16 = 0x20 | 3;
    pub const TSS_SEL: u16 = 0x28;

    /// Dedicated IST indices (1-based in IDT entries).
    pub const IST_DOUBLE_FAULT: u8 = 1;
    pub const IST_NMI: u8 = 2;
    pub const IST_MACHINE_CHECK: u8 = 3;

    /// Architectural 104-byte x86_64 Task State Segment (`#[repr(C, packed(4))]`).
    #[repr(C, packed(4))]
    #[derive(Debug, Clone, Copy)]
    pub struct Tss64 {
        reserved0: u32,
        pub rsp: [u64; 3],
        reserved1: u64,
        pub ist: [u64; 7],
        reserved2: u64,
        reserved3: u16,
        pub iomap_base: u16,
    }

    const _: () = {
        assert!(core::mem::size_of::<Tss64>() == 104);
    };

    impl Default for Tss64 {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Tss64 {
        #[must_use]
        pub const fn new() -> Self {
            Self {
                reserved0: 0,
                rsp: [0; 3],
                reserved1: 0,
                ist: [0; 7],
                reserved2: 0,
                reserved3: 0,
                iomap_base: 104,
            }
        }

        /// Configure CPL0 kernel stack (`RSP0`) and dedicated 16-byte-aligned IST tops for `#DF/#NMI/#MC`.
        #[cold]
        pub fn configure_stacks(
            &mut self,
            rsp0: u64,
            ist_df: u64,
            ist_nmi: u64,
            ist_mc: u64,
        ) -> Result<(), KernelErrorCode> {
            if rsp0 == 0
                || ist_df == 0
                || ist_nmi == 0
                || ist_mc == 0
                || ((rsp0 | ist_df | ist_nmi | ist_mc) & 15) != 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            self.rsp[0] = rsp0;
            self.ist[(IST_DOUBLE_FAULT - 1) as usize] = ist_df;
            self.ist[(IST_NMI - 1) as usize] = ist_nmi;
            self.ist[(IST_MACHINE_CHECK - 1) as usize] = ist_mc;
            Ok(())
        }
    }

    /// 7-slot GDT holding null, Kernel CS/DS, User DS/CS, and 16-byte 64-bit TSS descriptor.
    #[repr(C, align(16))]
    #[derive(Debug, Clone, Copy)]
    pub struct GdtTable {
        entries: [u64; 7],
    }

    #[cfg(target_os = "none")]
    #[repr(C, packed(2))]
    struct DescriptorTablePointer {
        limit: u16,
        base: u64,
    }

    /// Static 64-bit GDT descriptor constants matching `SYSRET` selector ordering.
    pub const GDT_DESC_KERNEL_CS: u64 = 0x00AF_9A00_0000_FFFF;
    pub const GDT_DESC_KERNEL_DS: u64 = 0x00CF_9200_0000_FFFF;
    pub const GDT_DESC_USER_DS: u64 = 0x00CF_F200_0000_FFFF;
    pub const GDT_DESC_USER_CS: u64 = 0x00AF_FA00_0000_FFFF;

    static GDT_STATIC_HEAD: [u64; 5] = [
        0,
        GDT_DESC_KERNEL_CS,
        GDT_DESC_KERNEL_DS,
        GDT_DESC_USER_DS,
        GDT_DESC_USER_CS,
    ];

    impl GdtTable {
        /// Initialize a GDT in place from `.rodata` descriptor prefix + 64-bit TSS linear address.
        #[cold]
        pub fn init_for_tss_addr(&mut self, tss_addr: u64) {
            let mut i = 0usize;
            while i < 5 {
                self.entries[i] = GDT_STATIC_HEAD[i];
                i += 1;
            }
            let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
            self.entries[5] = (tss_limit & 0xFFFF)
                | ((tss_addr & 0x00FF_FFFF) << 16)
                | (0x89u64 << 40)
                | (((tss_limit >> 16) & 0x0F) << 48)
                | (((tss_addr >> 24) & 0xFF) << 56);
            self.entries[6] = tss_addr >> 32;
        }

        /// Build a canonical 64-bit GDT embedding a known TSS linear address at compile time.
        #[must_use]
        pub const fn build_for_tss_addr(tss_addr: u64) -> Self {
            let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
            let tss_lo = (tss_limit & 0xFFFF)
                | ((tss_addr & 0x00FF_FFFF) << 16)
                | (0x89u64 << 40)
                | (((tss_limit >> 16) & 0x0F) << 48)
                | (((tss_addr >> 24) & 0xFF) << 56);
            let tss_hi = tss_addr >> 32;

            Self {
                entries: [
                    0,
                    GDT_DESC_KERNEL_CS,
                    GDT_DESC_KERNEL_DS,
                    GDT_DESC_USER_DS,
                    GDT_DESC_USER_CS,
                    tss_lo,
                    tss_hi,
                ],
            }
        }

        /// Build a canonical 64-bit GDT embedding the linear address of `tss`.
        #[must_use]
        pub fn build_for_tss(tss: &Tss64) -> Self {
            Self::build_for_tss_addr(core::ptr::from_ref(tss) as u64)
        }

        #[must_use]
        pub const fn entry(&self, idx: usize) -> Option<u64> {
            if idx < self.entries.len() {
                Some(self.entries[idx])
            } else {
                None
            }
        }

        /// Load this GDT (`lgdt`) and TSS selector (`ltr`) on bare-metal x86_64 CPL0.
        ///
        /// # Safety
        /// Caller must ensure `self` and its referenced `Tss64` live for `'static` at valid mapped
        /// kernel virtual addresses and that this runs at CPL0 on the target CPU.
        #[cfg(target_os = "none")]
        #[cold]
        pub unsafe fn load_gdt_and_tss(&'static self) {
            let ptr = DescriptorTablePointer {
                limit: (core::mem::size_of::<Self>() - 1) as u16,
                base: core::ptr::from_ref(self) as u64,
            };
            // SAFETY: `ptr` points to a `'static` 16-byte aligned GDT with valid 64-bit kernel CS/DS
            // and TSS entries; `retfq` reloads `CS` to `KERNEL_CS_SEL` before zeroing `FS`/`GS` and
            // loading `TR` via `ltr`. Caller guarantees CPL0 execution on a valid kernel stack.
            unsafe {
                core::arch::asm!(
                    "lgdt [{gdtr}]",
                    "push {kcs}",
                    "lea rax, [rip + 2f]",
                    "push rax",
                    "retfq",
                    "2:",
                    "mov ax, {kds}",
                    "mov ds, ax",
                    "mov es, ax",
                    "mov ss, ax",
                    "xor eax, eax",
                    "mov fs, ax",
                    "mov gs, ax",
                    "ltr {tss:x}",
                    gdtr = in(reg) &ptr,
                    kcs = const KERNEL_CS_SEL as u64,
                    kds = const KERNEL_DS_SEL,
                    tss = in(reg) TSS_SEL,
                    out("rax") _,
                );
            }
        }
    }
}

// ── Consolidated Submodule: `security` ─────────────────────────────────────
/// Audited CPU hardware security activation (`CR0.WP`, `CR4.SMEP/SMAP/UMIP`) and
/// Linux-aligned `IA32_PAT` Write-Combining (`PA1 = WC`) initialization.
pub mod security {
    use super::super::features::CpuFeatures;
    #[cfg(target_os = "none")]
    use super::super::msr::{X86_CR0_WP, X86_MSR_IA32_PAT, X86_PAT_VALUE_WC_PA1};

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
        let mut mask = super::super::msr::X86_CR4_OSFXSR | super::super::msr::X86_CR4_OSXMMEXCPT;
        if features.has_smep() {
            mask |= super::super::msr::X86_CR4_SMEP;
        }
        if features.has_smap() {
            mask |= super::super::msr::X86_CR4_SMAP;
        }
        if features.has_umip() {
            mask |= super::super::msr::X86_CR4_UMIP;
        }
        if features.has_pcid() {
            mask |= super::super::msr::X86_CR4_PCIDE;
        }
        if features.has_xsave() {
            mask |= super::super::msr::X86_CR4_OSXSAVE;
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
        let mut xcr0 = super::super::msr::X86_XCR0_X87_SSE;
        if features.has_avx() || features.has_avx2() {
            xcr0 |= super::super::msr::X86_XCR0_AVX;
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
}

// ── Consolidated Submodule: `features` ─────────────────────────────────────
/// One-shot cached x86_64 `CPUID` feature discovery (`#![no_std]`, ZERO `unsafe`).
///
/// Queries `CPUID` leaves `0`, `1`, `6`, `7.0`, `0xD.1`, and `0x8000_0007` at most once and caches
/// the packed 64-bit capability mask in an `AtomicU64` so hot paths (`crc32c_gpr`, `rdrand64`,
/// `invpcid`, `sha256_accel`, `rdpid`, `clwb`, hybrid topology) never serialize the CPU pipeline.
pub mod features {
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
}
