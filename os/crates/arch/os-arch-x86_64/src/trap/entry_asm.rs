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
