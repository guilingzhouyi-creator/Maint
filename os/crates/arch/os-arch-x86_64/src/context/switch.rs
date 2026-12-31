//! Single-cacheline 64 B callee-saved x86_64 `ContextFrame` and lazy `XSAVEOPT`/`XRSTOR`
//! ownership tracker (`context` unsafe bucket: 6 / 8, 0 XMM/YMM on bare-metal `-sse` targets).

use os_abi::error::KernelErrorCode;

/// Exact 64-byte single-cacheline x86_64 callee-saved register frame (`8 × u64`, `align(64)`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContextFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rip: u64,
    pub rsp: u64,
}

const _: () = {
    assert!(core::mem::size_of::<ContextFrame>() == 64);
    assert!(core::mem::align_of::<ContextFrame>() == 64);
    assert!(core::mem::offset_of!(ContextFrame, r15) == 0);
    assert!(core::mem::offset_of!(ContextFrame, rip) == 48);
    assert!(core::mem::offset_of!(ContextFrame, rsp) == 56);
};

impl ContextFrame {
    /// Initialize a new kernel/user entry frame with canonical 16-byte-aligned stack.
    pub const fn new_entry(entry_rip: u64, stack_top: u64) -> Result<Self, KernelErrorCode> {
        if entry_rip == 0 || stack_top == 0 || !stack_top.is_multiple_of(16) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            rbp: 0,
            rbx: 0,
            rip: entry_rip,
            rsp: stack_top,
        })
    }

    /// Perform a low-level callee-saved context switch on bare-metal x86_64 CPL0 (`2` unsafe).
    ///
    /// # Safety
    /// `prev` and `next` must point to valid, distinct, non-overlapping 64-byte-aligned
    /// `ContextFrame` instances whose `rsp`/`rip` point to valid mapped stacks and code.
    #[cfg(target_os = "none")]
    pub unsafe fn switch_to(prev: *mut Self, next: *const Self) {
        // SAFETY: Caller upholds valid distinct `prev`/`next` pointers and mapped kernel stacks;
        // only integer GPRs are touched so lazy FPU/XSAVE state remains untouched.
        unsafe {
            core::arch::asm!(
                "mov [rdi + 0], r15",
                "mov [rdi + 8], r14",
                "mov [rdi + 16], r13",
                "mov [rdi + 24], r12",
                "mov [rdi + 32], rbp",
                "mov [rdi + 40], rbx",
                "mov [rdi + 56], rsp",
                "lea rax, [rip + 2f]",
                "mov [rdi + 48], rax",
                "mov r15, [rsi + 0]",
                "mov r14, [rsi + 8]",
                "mov r13, [rsi + 16]",
                "mov r12, [rsi + 24]",
                "mov rbp, [rsi + 32]",
                "mov rbx, [rsi + 40]",
                "mov rsp, [rsi + 56]",
                "jmp [rsi + 48]",
                "2:",
                in("rdi") prev,
                in("rsi") next,
                out("rax") _,
                clobber_abi("sysv64")
            );
        }
    }
}

/// Switch hardware `CR3` to a validated 4 KiB-aligned PML4 root with optional 12-bit PCID and
/// bit-63 `NOFLUSH` (`pcid == 0` performs a standard full-flush CR3 load).
///
/// # Safety
/// Caller must execute at CPL0 with a W^X-audited higher-half-compatible PML4 root, and MUST only
/// pass `pcid != 0` / `no_flush = true` when `CR4.PCIDE = 1` is active on the current CPU.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller executes at CPL0 with a W^X-audited PML4 root and valid PCIDE state.
#[cfg(target_os = "none")]
#[inline(never)]
pub unsafe fn write_cr3_with_pcid(pml4_phys: u64, pcid: u16, no_flush: bool) {
    let masked = pml4_phys & os_abi::constants::ABI_PAGE_FRAME_MASK_52;
    let encoded = if pcid == 0 {
        masked
    } else {
        crate::mm::encode_cr3_with_pcid(masked, pcid, no_flush).unwrap_or(masked)
    };
    // SAFETY: `encoded` packs validated 4 KiB-aligned `pml4_phys` and optional PCID/NOFLUSH bits.
    unsafe {
        core::arch::asm!(
            "mov cr3, {cr3}",
            cr3 = in(reg) encoded,
            options(nostack, preserves_flags)
        );
    }
}

/// 64-byte-aligned XSAVE/XSAVEOPT/FXSAVE user FPU/SSE/AVX save area (`832 B` covers
/// 512 B legacy x87+SSE + 64 B XSAVE header + 256 B AVX YMM_Hi128 state).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct XSaveArea832 {
    pub bytes: [u8; 832],
}

impl Default for XSaveArea832 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl XSaveArea832 {
    pub const ZERO: Self = Self { bytes: [0u8; 832] };

    #[must_use]
    pub const fn new() -> Self {
        Self::ZERO
    }
}

const _: () = {
    assert!(core::mem::align_of::<XSaveArea832>() == 64);
    assert!(core::mem::size_of::<XSaveArea832>() == 832);
};

/// Preserve compatibility alias for legacy 576 B footprint tests (`576 B` legacy + header).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct XSaveArea512 {
    pub bytes: [u8; 576],
}

impl Default for XSaveArea512 {
    fn default() -> Self {
        Self::new()
    }
}

impl XSaveArea512 {
    #[must_use]
    pub const fn new() -> Self {
        Self { bytes: [0u8; 576] }
    }
}

const _: () = {
    assert!(core::mem::align_of::<XSaveArea512>() == 64);
    assert!(core::mem::size_of::<XSaveArea512>() == 576);
};

/// Eagerly save CPL3 FPU/SSE/AVX register state on bare-metal slot switch using `XSAVEOPT`
/// (when `xcr0_mask != 0 && has_xsaveopt`), `XSAVE` (when `xcr0_mask != 0`), or `FXSAVE64`
/// fallback (`0` XMM instructions in Ring 0 codegen).
///
/// # Safety
/// `area` must be a valid, writable, 64-byte-aligned [`XSaveArea832`]; `CR4.OSFXSR` must be
/// enabled, and if `xcr0_mask != 0` then `CR4.OSXSAVE` and `XCR0` must include `xcr0_mask`.
#[cfg(target_os = "none")]
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees valid 64 B aligned writable `area` and matching CR4/XCR0 state at CPL0.
pub unsafe fn save_user_fpu_state(area: *mut XSaveArea832, xcr0_mask: u64, has_xsaveopt: bool) {
    let lo = xcr0_mask as u32;
    let hi = (xcr0_mask >> 32) as u32;
    // SAFETY: Valid 64 B aligned writable `XSaveArea832` at CPL0 with CR4.OSFXSR (and OSXSAVE if xcr0_mask!=0).
    unsafe {
        if xcr0_mask == 0 {
            core::arch::asm!("fxsave64 [{buf}]", buf = in(reg) area, options(nostack, preserves_flags));
        } else if has_xsaveopt {
            core::arch::asm!(
                "xsaveopt64 [{buf}]",
                buf = in(reg) area,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags)
            );
        } else {
            core::arch::asm!(
                "xsave64 [{buf}]",
                buf = in(reg) area,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags)
            );
        }
    }
}

/// Eagerly restore CPL3 FPU/SSE/AVX register state on bare-metal slot switch using `XRSTOR64`
/// (when `xcr0_mask != 0`) or `FXRSTOR64` fallback (or clean reset when `!initialized`).
///
/// # Safety
/// `area` must be a valid, readable, 64-byte-aligned [`XSaveArea832`] (zero-initialized or saved
/// by [`save_user_fpu_state`]); `CR4.OSFXSR` (and `CR4.OSXSAVE` if `xcr0_mask != 0`) must be set.
#[cfg(target_os = "none")]
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees valid 64 B aligned readable `area` and matching CR4/XCR0 state at CPL0.
pub unsafe fn restore_user_fpu_state(area: *const XSaveArea832, xcr0_mask: u64) {
    let lo = xcr0_mask as u32;
    let hi = (xcr0_mask >> 32) as u32;
    // SAFETY: Valid 64 B aligned readable `XSaveArea832` at CPL0 (`xrstor64` with XSTATE_BV=0 cleanly resets FPU/SSE/AVX).
    unsafe {
        if xcr0_mask == 0 {
            core::arch::asm!("fxrstor64 [{buf}]", buf = in(reg) area, options(nostack, preserves_flags));
        } else {
            core::arch::asm!(
                "xrstor64 [{buf}]",
                buf = in(reg) area,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags)
            );
        }
    }
}

/// Save modified FPU/SIMD state lazily using `XSAVEOPT` on SSE2-capable targets (`2` unsafe).
/// Strictly compiled out on bare-metal `-sse` Ring 0 builds to guarantee 0 XMM emission.
///
/// # Safety
/// `area` must point to a valid, writable, 64-byte-aligned `XSaveArea512`; `CR4.OSXSAVE` and
/// `CPUID.0DH.1:EAX[0]` (XSAVEOPT) must be enabled, and `mask` must only enable bits in `XCR0`.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
pub unsafe fn xsaveopt_state(area: *mut XSaveArea512, mask: u64) -> Result<(), KernelErrorCode> {
    if area.is_null() || !(area as usize).is_multiple_of(64) {
        return Err(KernelErrorCode::InvalidField);
    }
    if !crate::cpu::CpuFeatures::detect().has_xsaveopt() {
        return Err(KernelErrorCode::Unsupported);
    }
    let lo = mask as u32;
    let hi = (mask >> 32) as u32;
    // SAFETY: Caller guaranteed valid 64 B aligned writable `area` and active OSXSAVE; CPUID verified XSAVEOPT.
    unsafe {
        core::arch::asm!(
            "xsaveopt [{buf}]",
            buf = in(reg) area,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags)
        );
    }
    Ok(())
}

/// Restore FPU/SIMD state lazily using `XRSTOR` on SSE2-capable targets (`2` unsafe).
///
/// # Safety
/// `area` must point to a valid, readable, 64-byte-aligned `XSaveArea512` previously saved by
/// `xsaveopt_state` (or zero-initialized); `CR4.OSXSAVE` must be enabled and `mask` valid in `XCR0`.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(miri)))]
pub unsafe fn xrstor_state(area: *const XSaveArea512, mask: u64) -> Result<(), KernelErrorCode> {
    if area.is_null() || !(area as usize).is_multiple_of(64) {
        return Err(KernelErrorCode::InvalidField);
    }
    if !crate::cpu::CpuFeatures::detect().has_xsaveopt() {
        return Err(KernelErrorCode::Unsupported);
    }
    let lo = mask as u32;
    let hi = (mask >> 32) as u32;
    // SAFETY: Caller guaranteed valid 64 B aligned readable `area` and active OSXSAVE; CPUID verified XSAVEOPT.
    unsafe {
        core::arch::asm!(
            "xrstor [{buf}]",
            buf = in(reg) area,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags)
        );
    }
    Ok(())
}

/// Lazy FPU/SIMD state tracker enforcing zero XMM/YMM cost on integer-only kernel/IPC paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XSaveOwnerTracker {
    current_owner_tcb: Option<u32>,
    ts_trapped: bool,
    save_count: u64,
    restore_count: u64,
}

impl XSaveOwnerTracker {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current_owner_tcb: None,
            ts_trapped: true,
            save_count: 0,
            restore_count: 0,
        }
    }

    /// On context switch to `next_tcb`, simply arm `CR0.TS` without touching XSAVE buffers.
    pub fn on_task_switch(&mut self, next_tcb: u32) -> bool {
        let same_owner = self.current_owner_tcb == Some(next_tcb);
        self.ts_trapped = !same_owner;
        self.ts_trapped
    }

    /// On `#NM` (`VEC_DEVICE_NOT_AVAILABLE`), switch FPU ownership lazily and record save/restore.
    pub fn on_device_not_available_trap(&mut self, faulting_tcb: u32) -> (Option<u32>, u32) {
        let prev = self.current_owner_tcb;
        if prev.is_some() && prev != Some(faulting_tcb) {
            self.save_count = self.save_count.saturating_add(1);
        }
        if prev != Some(faulting_tcb) {
            self.restore_count = self.restore_count.saturating_add(1);
            self.current_owner_tcb = Some(faulting_tcb);
        }
        self.ts_trapped = false;
        (prev, faulting_tcb)
    }

    #[must_use]
    pub const fn is_ts_armed(&self) -> bool {
        self.ts_trapped
    }

    #[must_use]
    pub const fn save_restore_counts(&self) -> (u64, u64) {
        (self.save_count, self.restore_count)
    }
}
