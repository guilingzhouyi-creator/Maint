//! Fixed 176-byte x86_64 `TrapFrame` & CVE-2014-4699 `SYSRETQ` safety gate (`0` unsafe).

use crate::cpu::gdt_tss::USER_CS_SEL;
use crate::cpu::syscall::is_safe_sysret_rip;
use crate::paging::is_user_canonical_vaddr;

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
            && is_safe_sysret_rip(self.rip)
            && self.rsp != 0
            && is_user_canonical_vaddr(self.rsp)
            && self.cs == (USER_CS_SEL as u64)
            && (self.rflags & USER_RFLAGS_FORBIDDEN_MASK) == 0
    }

    #[inline]
    #[must_use]
    pub const fn from_user_mode(&self) -> bool {
        (self.cs & 3) == 3
    }
}
