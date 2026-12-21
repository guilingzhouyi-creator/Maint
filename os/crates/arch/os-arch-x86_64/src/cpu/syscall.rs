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
