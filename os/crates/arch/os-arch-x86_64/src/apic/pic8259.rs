//! Legacy dual-8259 PIC remap & permanent mask (`apic` unsafe budget).

#[cfg(target_os = "none")]
use crate::cpu::msr::{
    X86_PORT_PIC1_CMD, X86_PORT_PIC1_DATA, X86_PORT_PIC2_CMD, X86_PORT_PIC2_DATA,
};

/// Remap master/slave 8259 PIC to vectors `0x20`/`0x28` and mask all 16 IRQ lines (`0xFF`)
/// so legacy spurious interrupts can never collide with x86_64 CPU exceptions `0x00..=0x1F`.
///
/// # Safety
/// Must execute at CPL0 during early x86_64 platform initialization before enabling interrupts.
#[cold]
#[cfg(target_os = "none")]
pub unsafe fn remap_and_disable_8259_pic() {
    // SAFETY: Standard IBM PC/AT 8259A ICW1..ICW4 sequence + OCW1 full mask (`0xFF`) at CPL0.
    unsafe {
        core::arch::asm!(
            "mov al, 0x11",
            "out {p1c}, al",
            "out {p2c}, al",
            "mov al, 0x20",
            "out {p1d}, al",
            "mov al, 0x28",
            "out {p2d}, al",
            "mov al, 0x04",
            "out {p1d}, al",
            "mov al, 0x02",
            "out {p2d}, al",
            "mov al, 0x01",
            "out {p1d}, al",
            "out {p2d}, al",
            "mov al, 0xFF",
            "out {p1d}, al",
            "out {p2d}, al",
            p1c = const X86_PORT_PIC1_CMD,
            p1d = const X86_PORT_PIC1_DATA,
            p2c = const X86_PORT_PIC2_CMD,
            p2d = const X86_PORT_PIC2_DATA,
            out("al") _,
            options(nomem, nostack)
        );
    }
}
