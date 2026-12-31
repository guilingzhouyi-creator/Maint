//! Centralized x86_64 architectural MSR, control-register, PAT, and legacy I/O port constants (`0` unsafe).
//!
//! Single source of truth for every raw x86_64 MSR index and legacy I/O port number across
//! `os-arch-x86_64` (enforced by `os-gates` `OS_ARCH_NO_RAW_MSR_OR_PORT_LITERALS`).

use super::syscall::{
    EFER_NXE, EFER_SCE, IA32_EFER, IA32_FMASK, IA32_GS_BASE, IA32_KERNEL_GS_BASE, IA32_LSTAR,
    IA32_STAR,
};

pub const X86_MSR_IA32_APIC_BASE: u32 = 0x0000_001B;
pub const X86_MSR_IA32_PAT: u32 = 0x0000_0277;
pub const X86_MSR_IA32_TSC_DEADLINE: u32 = 0x0000_06E0;
pub const X86_MSR_X2APIC_BASE: u32 = 0x0000_0800;
pub const X86_MSR_X2APIC_ID: u32 = 0x0000_0802;
pub const X86_MSR_X2APIC_EOI: u32 = 0x0000_080B;
pub const X86_MSR_X2APIC_SVR: u32 = 0x0000_080F;
pub const X86_MSR_X2APIC_ICR: u32 = 0x0000_0830;
pub const X86_MSR_X2APIC_LVT_TIMER: u32 = 0x0000_0832;
pub const X86_MSR_X2APIC_TIMER_INIT: u32 = 0x0000_0838;
pub const X86_MSR_X2APIC_TIMER_DIV: u32 = 0x0000_083E;

pub const X86_MSR_IA32_EFER: u32 = IA32_EFER;
pub const X86_MSR_IA32_STAR: u32 = IA32_STAR;
pub const X86_MSR_IA32_LSTAR: u32 = IA32_LSTAR;
pub const X86_MSR_IA32_FMASK: u32 = IA32_FMASK;
pub const X86_MSR_IA32_FS_BASE: u32 = 0xC000_0100;
pub const X86_MSR_IA32_GS_BASE: u32 = IA32_GS_BASE;
pub const X86_MSR_IA32_KERNEL_GS_BASE: u32 = IA32_KERNEL_GS_BASE;

/// `CR0.WP` (Write Protect): prevents Ring 0 writes to read-only pages.
pub const X86_CR0_WP: u64 = 1 << 16;
/// `CR4.OSFXSR` / `CR4.OSXMMEXCPT` (enables CPL3 FXSAVE/SSE state while Ring 0 stays integer-only).
pub const X86_CR4_OSFXSR: u64 = 1 << 9;
pub const X86_CR4_OSXMMEXCPT: u64 = 1 << 10;
/// `CR4.UMIP` (User-Mode Instruction Prevention: blocks CPL3 SGDT/SIDT/SLDT/SMSW/STR).
pub const X86_CR4_UMIP: u64 = 1 << 11;
/// `CR4.PCIDE` (Process-Context Identifier Enable: unlocks 12-bit CR3 PCID + bit-63 NOFLUSH).
pub const X86_CR4_PCIDE: u64 = 1 << 17;
/// `CR4.OSXSAVE` (enables CPL3 `XGETBV`/`XSAVE`/`XRSTOR` & AVX/YMM state when supported).
pub const X86_CR4_OSXSAVE: u64 = 1 << 18;
/// `CR4.SMEP` (Supervisor Mode Execution Prevention).
pub const X86_CR4_SMEP: u64 = 1 << 20;
/// `CR4.SMAP` (Supervisor Mode Access Prevention).
pub const X86_CR4_SMAP: u64 = 1 << 21;
/// `XCR0` feature bits (`X87 | SSE` baseline; `+ AVX` when CPU supports AVX2).
pub const X86_XCR0_X87_SSE: u64 = 0b011;
pub const X86_XCR0_AVX: u64 = 0b100;

/// `IA32_EFER.SCE` (System Call Extensions).
pub const X86_EFER_SCE: u64 = EFER_SCE;
/// `IA32_EFER.NXE` (No-Execute Enable): enforces W^X NX page-table bit.
pub const X86_EFER_NXE: u64 = EFER_NXE;

/// `IA32_APIC_BASE` control bits (xAPIC global enable & x2APIC MSR mode enable).
pub const X86_APIC_BASE_X2APIC_ENABLE: u64 = 1 << 10;
pub const X86_APIC_BASE_GLOBAL_ENABLE: u64 = 1 << 11;

/// Canonical Linux-compatible `IA32_PAT` (`0x277`) table placing Write-Combining (`WC = 0x01`)
/// at **Entry 1 (`PA1`, `PWT=1, PCD=0, PAT=0`)** so BOTH 4 KiB and 2 MiB huge pages select WC
/// identically via `PTE_PWT` without 4K bit-7 vs 2M bit-12 PAT ambiguity:
/// - PA0 = `0x06` (WB)  | PA1 = `0x01` (WC)  | PA2 = `0x07` (UC-) | PA3 = `0x00` (UC)
/// - PA4 = `0x06` (WB)  | PA5 = `0x05` (WP)  | PA6 = `0x07` (UC-) | PA7 = `0x00` (UC)
pub const X86_PAT_VALUE_WC_PA1: u64 = 0x0007_0506_0007_0106;

/// Legacy dual-8259 PIC I/O ports (remapped & masked permanently during early boot).
pub const X86_PORT_PIC1_CMD: u16 = 0x0020;
pub const X86_PORT_PIC1_DATA: u16 = 0x0021;
pub const X86_PORT_PIC2_CMD: u16 = 0x00A0;
pub const X86_PORT_PIC2_DATA: u16 = 0x00A1;

/// Legacy i8042 PS/2 keyboard controller I/O ports.
pub const X86_PORT_PS2_DATA: u16 = 0x0060;
pub const X86_PORT_PS2_STATUS: u16 = 0x0064;
