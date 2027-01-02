//! Audited x86_64 trap, exception, IRQ, and `SYSCALL`/`SYSRETQ`/`IRETQ` trampoline primitives.

pub mod entry_asm;
pub use entry_asm::frame;

pub use entry_asm::{TrapRustFn, register_trap_handlers};
#[cfg(target_os = "none")]
pub use entry_asm::{
    enter_cpl3_selftest, enter_cpl3_user_process, halt_until_irq, install_default_isr_stubs,
    signal_cpl3_selftest_complete, syscall_entry_addr,
};
pub use frame::{
    CPL3_SELFTEST_OP_DONE, TRAP_VECTOR_SYSCALL, TRAP_VECTOR_SYSCALL_SWITCH, TrapFrame,
    USER_RFLAGS_FORBIDDEN_MASK,
};
