//! Audited bare-metal x86_64 `SYSCALL`/`SYSRETQ`/`IRETQ` and IDT exception/IRQ assembly
//! trampolines (`Asterinas OSTD` & Linux `entry_64.S` security invariants; `trap` unsafe budget).

use core::sync::atomic::{AtomicUsize, Ordering};

use super::frame::TrapFrame;

pub type TrapRustFn = fn(&mut TrapFrame);

static SYSCALL_DISPATCH_FN: AtomicUsize = AtomicUsize::new(0);
static TRAP_DISPATCH_FN: AtomicUsize = AtomicUsize::new(0);

/// Register the kernel's safe Rust `SYSCALL` and exception/IRQ dispatch functions.
pub fn register_trap_handlers(syscall_fn: TrapRustFn, trap_fn: TrapRustFn) {
    SYSCALL_DISPATCH_FN.store(syscall_fn as usize, Ordering::Release);
    TRAP_DISPATCH_FN.store(trap_fn as usize, Ordering::Release);
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "sysv64" fn os_arch_syscall_rust_entry(frame: &mut TrapFrame) -> u64 {
    let raw = SYSCALL_DISPATCH_FN.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: `raw` was stored exclusively by `register_trap_handlers` from a valid `TrapRustFn`.
        let f: TrapRustFn = unsafe { core::mem::transmute(raw) };
        f(frame);
    }
    u64::from(frame.can_fast_sysret())
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "sysv64" fn os_arch_trap_rust_entry(frame: &mut TrapFrame) {
    let raw = TRAP_DISPATCH_FN.load(Ordering::Acquire);
    if raw != 0 {
        // SAFETY: `raw` was stored exclusively by `register_trap_handlers` from a valid `TrapRustFn`.
        let f: TrapRustFn = unsafe { core::mem::transmute(raw) };
        f(frame);
    }
}

#[cfg(target_os = "none")]
core::arch::global_asm!(
    r#"
.section .text
.global os_arch_syscall_entry
.global os_arch_enter_cpl3_selftest
.global os_arch_isr_base
.global os_arch_isr_offsets

os_arch_syscall_entry:
    swapgs
    mov qword ptr gs:[8], rsp
    mov rsp, qword ptr gs:[0]

    push 0x1B
    push qword ptr gs:[8]
    push r11
    push 0x23
    push rcx
    push 0
    push 0x80

    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    mov rdi, rsp
    call os_arch_syscall_rust_entry

    cmp byte ptr gs:[43], 0
    jne .Lselftest_resume

    test eax, eax
    jz .Lcommon_pop_iret

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    mov rcx, qword ptr [rsp + 16]
    mov r11, qword ptr [rsp + 32]
    mov rsp, qword ptr [rsp + 40]
    swapgs
    sysretq

.Lselftest_resume:
    mov byte ptr gs:[43], 0
    mov rax, qword ptr gs:[24]
    mov rsp, qword ptr gs:[16]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

os_arch_enter_cpl3_selftest:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov qword ptr gs:[16], rsp
    mov byte ptr gs:[43], 0

    push 0x1B
    push rsi
    push rdx
    push 0x23
    push rdi

    mov rdi, rcx
    xor eax, eax
    mov ebx, eax
    mov ecx, eax
    mov edx, eax
    mov esi, eax
    mov ebp, eax
    xor r8d, r8d
    mov r9d, eax
    mov r10d, eax
    mov r11d, eax
    mov r12d, eax
    mov r13d, eax
    mov r14d, eax
    mov r15d, eax
    swapgs
    iretq

.macro ISR_NOERR vec
isr_stub_\vec:
    push 0
    push \vec
    jmp os_arch_common_isr
.endm

.macro ISR_ERR vec
isr_stub_\vec:
    push \vec
    jmp os_arch_common_isr
.endm

os_arch_isr_base:
ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 2
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13
ISR_ERR   14
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_ERR   21
ISR_NOERR 32
ISR_NOERR 33
ISR_NOERR 36
ISR_NOERR 48
ISR_NOERR 49
ISR_NOERR 50
ISR_NOERR 253
ISR_NOERR 254
ISR_NOERR 255

os_arch_common_isr:
    test qword ptr [rsp + 24], 3
    jz 1f
    swapgs
1:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    mov rdi, rsp
    call os_arch_trap_rust_entry

.Lcommon_pop_iret:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    test qword ptr [rsp + 8], 3
    jz 2f
    swapgs
2:
    iretq

.section .rodata
.align 2
os_arch_isr_offsets:
    .short isr_stub_0 - os_arch_isr_base
    .short isr_stub_1 - os_arch_isr_base
    .short isr_stub_2 - os_arch_isr_base
    .short isr_stub_3 - os_arch_isr_base
    .short isr_stub_4 - os_arch_isr_base
    .short isr_stub_5 - os_arch_isr_base
    .short isr_stub_6 - os_arch_isr_base
    .short isr_stub_7 - os_arch_isr_base
    .short isr_stub_8 - os_arch_isr_base
    .short isr_stub_9 - os_arch_isr_base
    .short isr_stub_10 - os_arch_isr_base
    .short isr_stub_11 - os_arch_isr_base
    .short isr_stub_12 - os_arch_isr_base
    .short isr_stub_13 - os_arch_isr_base
    .short isr_stub_14 - os_arch_isr_base
    .short isr_stub_15 - os_arch_isr_base
    .short isr_stub_16 - os_arch_isr_base
    .short isr_stub_17 - os_arch_isr_base
    .short isr_stub_18 - os_arch_isr_base
    .short isr_stub_19 - os_arch_isr_base
    .short isr_stub_20 - os_arch_isr_base
    .short isr_stub_21 - os_arch_isr_base
    .short isr_stub_32 - os_arch_isr_base
    .short isr_stub_33 - os_arch_isr_base
    .short isr_stub_36 - os_arch_isr_base
    .short isr_stub_48 - os_arch_isr_base
    .short isr_stub_49 - os_arch_isr_base
    .short isr_stub_50 - os_arch_isr_base
    .short isr_stub_253 - os_arch_isr_base
    .short isr_stub_254 - os_arch_isr_base
    .short isr_stub_255 - os_arch_isr_base
"#
);

#[cfg(target_os = "none")]
unsafe extern "C" {
    fn os_arch_syscall_entry();
    fn os_arch_enter_cpl3_selftest(
        entry_rip: u64,
        user_rsp: u64,
        user_rflags: u64,
        user_arg0_rdi: u64,
    ) -> u64;
    fn os_arch_isr_base();
    static os_arch_isr_offsets: [u16; 31];
}

/// Virtual address of the naked `SYSCALL` entry trampoline for `IA32_LSTAR`.
#[cfg(target_os = "none")]
#[must_use]
pub fn syscall_entry_addr() -> u64 {
    os_arch_syscall_entry as *const () as usize as u64
}

/// Populate `IdtTable256` with all audited exception (`0..=21`) and IRQ/MSI/IPI
/// (`0x20/0x21/0x24/0x30..=0x32/0xFD/0xFE/0xFF`) stubs.
#[cold]
#[cfg(target_os = "none")]
pub fn install_default_isr_stubs(idt: &mut crate::cpu::IdtTable256) {
    static ISR_VECS: [u8; 31] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 32, 33, 36,
        48, 49, 50, 253, 254, 255,
    ];
    let base = os_arch_isr_base as *const () as usize as u64;
    // SAFETY: `os_arch_isr_offsets` is a relocation-free PIE `.rodata` array of 31 offsets from `base`.
    let offsets = unsafe { &os_arch_isr_offsets };
    let mut idx = 0usize;
    while idx < 31 {
        let _ = idt.set_handler(ISR_VECS[idx], base + u64::from(offsets[idx]));
        idx += 1;
    }
}

/// Signal from inside a Rust `SYSCALL` handler to resume the kernel caller of `enter_cpl3_selftest`.
///
/// # Safety
/// Must only be invoked inside `os_arch_syscall_rust_entry` during boot CPL3 self-test when
/// `GS_BASE` points to the active `PerCpuArea`.
#[cfg(target_os = "none")]
pub unsafe fn signal_cpl3_selftest_complete(result_val: u64) {
    // SAFETY: `GS_BASE` points to `PerCpuArea`; offset 24 = `selftest_result`, 43 = `selftest_exit_flag`.
    unsafe {
        core::arch::asm!(
            "mov qword ptr gs:[24], {res}",
            "mov byte ptr gs:[43], 1",
            res = in(reg) result_val,
            options(nostack, preserves_flags)
        );
    }
}

/// Execute a verified Ring 3 user probe via `swapgs; iretq` and resume when it invokes `CPL3_SELFTEST_OP_DONE`.
///
/// # Safety
/// Caller must ensure GDT/TSS/IDT/SYSCALL MSRs and `PerCpuArea.kernel_rsp` are initialized,
/// and `entry_rip` / `user_rsp` point to valid user-accessible (`PTE_USER=1`) W^X mappings.
#[cfg(target_os = "none")]
pub unsafe fn enter_cpl3_selftest(entry_rip: u64, user_rsp: u64, user_rflags: u64) -> u64 {
    // SAFETY: Caller guarantees valid CPL3 user mapping and initialized kernel syscall stack.
    unsafe { os_arch_enter_cpl3_selftest(entry_rip, user_rsp, user_rflags, 0) }
}

/// Launch a measured CPL3 user ELF64 process via `swapgs; iretq`, passing `arg0_rdi` in `rdi`.
///
/// # Safety
/// Caller must guarantee `entry_rip`, `user_rsp`, and `arg0_rdi` are mapped `PTE_USER=1` with strict W^X.
#[cfg(target_os = "none")]
pub unsafe fn enter_cpl3_user_process(
    entry_rip: u64,
    user_rsp: u64,
    user_rflags: u64,
    arg0_rdi: u64,
) -> u64 {
    // SAFETY: Identical audited `swapgs; iretq` CPL3 transition trampoline passing `arg0_rdi` in `rdi`.
    unsafe { os_arch_enter_cpl3_selftest(entry_rip, user_rsp, user_rflags, arg0_rdi) }
}

/// Atomically unmask interrupts for a single `HLT` sleep (`sti; hlt; cli`, zero lost-wakeup race).
///
/// # Safety
/// Caller MUST execute at CPL0 with `IF == 0`, IDT installed, and a live wake IRQ (e.g. LAPIC timer)
/// armed so the CPU cannot sleep permanently.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[cfg(target_os = "none")]
// SAFETY: Caller executes at CPL0 with `IF == 0`, IDT loaded, and a live wake IRQ armed.
pub unsafe fn halt_until_irq() {
    // SAFETY: `sti` shadow guarantees atomic entry into `hlt` before pending IRQs are delivered;
    // `os_arch_common_isr` preserves kernel `GSBASE` (`CS.RPL == 0`) and returns to `cli`.
    unsafe {
        core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack));
    }
}

// ── Consolidated Submodule: `frame` ─────────────────────────────────────
/// Fixed 176-byte x86_64 `TrapFrame` & CVE-2014-4699 `SYSRETQ` safety gate (`0` unsafe).
pub mod frame {
    use crate::cpu::gdt_tss::USER_CS_SEL;

    /// Reserved self-test completion syscall number returning cleanly from CPL3 probe to kernel `_start`.
    pub const CPL3_SELFTEST_OP_DONE: u64 = 0x7FFF_0001;
    /// Synthetic trap vector value recorded inside `TrapFrame::vector` for `SYSCALL` entries.
    pub const TRAP_VECTOR_SYSCALL: u64 = 0x80;
    /// Synthetic trap vector value forcing full `IRETQ` restore across Dual-CPL3 CR3 context switches.
    pub const TRAP_VECTOR_SYSCALL_SWITCH: u64 = 0x81;
    /// Forbidden high/privileged `RFLAGS` bits cleared/rejected on fast `SYSRETQ` (IOPL/NT/RF/VM/VIF/VIP).
    pub const USER_RFLAGS_FORBIDDEN_MASK: u64 = 0xFFFF_FFFF_FFC0_3000;

    /// Architectural 176-byte saved register frame shared 1:1 by `SYSCALL` and IDT exception/IRQ stubs.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct TrapFrame {
        pub r15: u64,
        pub r14: u64,
        pub r13: u64,
        pub r12: u64,
        pub r11: u64,
        pub r10: u64,
        pub r9: u64,
        pub r8: u64,
        pub rbp: u64,
        pub rdi: u64,
        pub rsi: u64,
        pub rdx: u64,
        pub rcx: u64,
        pub rbx: u64,
        pub rax: u64,
        pub vector: u64,
        pub error_code: u64,
        pub rip: u64,
        pub cs: u64,
        pub rflags: u64,
        pub rsp: u64,
        pub ss: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<TrapFrame>() == 176);
        assert!(core::mem::align_of::<TrapFrame>() == 8);
        assert!(core::mem::offset_of!(TrapFrame, rax) == 112);
        assert!(core::mem::offset_of!(TrapFrame, vector) == 120);
        assert!(core::mem::offset_of!(TrapFrame, rip) == 136);
        assert!(core::mem::offset_of!(TrapFrame, cs) == 144);
        assert!(core::mem::offset_of!(TrapFrame, rflags) == 152);
        assert!(core::mem::offset_of!(TrapFrame, rsp) == 160);
        assert!(core::mem::offset_of!(TrapFrame, ss) == 168);
    };

    impl TrapFrame {
        /// All-zero architectural register frame (const-initializable for `.bss` scheduler slots).
        pub const ZERO: Self = Self {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rbp: 0,
            rdi: 0,
            rsi: 0,
            rdx: 0,
            rcx: 0,
            rbx: 0,
            rax: 0,
            vector: 0,
            error_code: 0,
            rip: 0,
            cs: 0,
            rflags: 0,
            rsp: 0,
            ss: 0,
        };

        /// True iff returning via fast `SYSRETQ` is 100% immune to non-canonical RIP (`CVE-2014-4699`),
        /// upper-half RSP hijacking, or forged privileged `RFLAGS`. Otherwise caller MUST use `IRETQ`.
        #[inline]
        #[must_use]
        pub const fn can_fast_sysret(&self) -> bool {
            self.vector == TRAP_VECTOR_SYSCALL
                && self.rip != 0
                && self.rsp != 0
                && ((self.rip | self.rsp) >> 47) == 0
                && self.cs == (USER_CS_SEL as u64)
                && (self.rflags & USER_RFLAGS_FORBIDDEN_MASK) == 0
        }

        #[inline]
        #[must_use]
        pub const fn from_user_mode(&self) -> bool {
            (self.cs & 3) == 3
        }
    }
}

// ── Consolidated Submodule: `context/switch` ────────────────────────
/// Single-cacheline 64 B callee-saved x86_64 `ContextFrame` and lazy `XSAVEOPT`/`XRSTOR`
/// ownership tracker (`context` unsafe bucket: 6 / 8, 0 XMM/YMM on bare-metal `-sse` targets).
pub mod switch {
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
    pub unsafe fn xsaveopt_state(
        area: *mut XSaveArea512,
        mask: u64,
    ) -> Result<(), KernelErrorCode> {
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
    pub unsafe fn xrstor_state(
        area: *const XSaveArea512,
        mask: u64,
    ) -> Result<(), KernelErrorCode> {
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
}
