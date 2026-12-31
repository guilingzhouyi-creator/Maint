//! Bare-metal Ring 0 trap, IRQ, and SYSCALL hardware entry dispatch (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::arch::asm;

use os_abi::console_shm::KERN_USER_EXIT_SYSCALL_OP;
use os_arch_x86_64::apic::{
    LAPIC_IRQ_COM1_VECTOR, LAPIC_IRQ_PS2_VECTOR, LAPIC_MSI_BLK_VECTOR, LAPIC_MSI_GPU_VECTOR,
    LAPIC_MSI_INPUT_VECTOR, LAPIC_SMP_WAKEUP_VECTOR, LAPIC_TIMER_VECTOR,
    LAPIC_TLB_SHOOTDOWN_VECTOR,
};
use os_arch_x86_64::trap::{CPL3_SELFTEST_OP_DONE, TrapFrame, signal_cpl3_selftest_complete};
use os_kernel::ClosedSyscallOp;

use crate::boot::arch_bringup::{
    MAX_SMP_CPUS, boot_lapic, current_cpu_id, on_lapic_timer_eoi_and_rearm, percpu_slot_ptr,
};
use crate::proc::context_switch as multi_cpl3;

pub(crate) fn baremetal_syscall_handler(frame: &mut TrapFrame) {
    let cpu_idx = (current_cpu_id() as usize).min(MAX_SMP_CPUS - 1);
    // SAFETY: Single-CPU exclusive access to this CPU's initialized `PerCpuArea` slot at CPL0.
    let percpu = unsafe { &mut *percpu_slot_ptr(cpu_idx) };
    if crate::proc::syscall_entry::handle_multi_cpl3_syscall(frame, percpu) {
        return;
    }
    let op = frame.rax;
    if op == ClosedSyscallOp::ClockRead as u64 {
        // SAFETY: `RDTSC` is architecturally available on x86_64 and has no memory side effects.
        frame.rax = unsafe { core::arch::x86_64::_rdtsc() }.max(1);
        return;
    }
    if op == CPL3_SELFTEST_OP_DONE || op == KERN_USER_EXIT_SYSCALL_OP {
        // SAFETY: Inside `os_arch_syscall_rust_entry` with active `PerCpuArea`.
        unsafe { signal_cpl3_selftest_complete(frame.rdi) };
        return;
    }
    frame.rax = u64::MAX;
}

pub(crate) fn baremetal_trap_handler(frame: &mut TrapFrame) {
    if frame.vector == 255 {
        return;
    }
    let cpu_idx = (current_cpu_id() as usize).min(MAX_SMP_CPUS - 1);
    // SAFETY: Single-CPU exclusive access to this CPU's initialized `PerCpuArea` slot at CPL0.
    let percpu = unsafe { &mut *percpu_slot_ptr(cpu_idx) };
    if frame.vector == u64::from(LAPIC_TLB_SHOOTDOWN_VECTOR) {
        crate::boot::smp::on_tlb_shootdown_ipi(cpu_idx as u16);
        if let Some(lapic) = boot_lapic() {
            // SAFETY: Hardware LAPIC EOI at CPL0 inside Vector `0xFE` interrupt gate.
            unsafe { lapic.send_eoi() };
        }
        return;
    }
    if frame.vector == u64::from(LAPIC_SMP_WAKEUP_VECTOR) {
        if let Some(lapic) = boot_lapic() {
            // SAFETY: Hardware LAPIC EOI at CPL0 inside Vector `0xFD` SMP wakeup IPI gate.
            unsafe { lapic.send_eoi() };
        }
        return;
    }
    if frame.vector == u64::from(LAPIC_IRQ_PS2_VECTOR)
        || frame.vector == u64::from(LAPIC_IRQ_COM1_VECTOR)
        || frame.vector == u64::from(LAPIC_MSI_INPUT_VECTOR)
        || frame.vector == u64::from(LAPIC_MSI_GPU_VECTOR)
        || frame.vector == u64::from(LAPIC_MSI_BLK_VECTOR)
    {
        crate::proc::waitset::record_hw_irq(frame.vector as u8);
        if let Some(lapic) = boot_lapic() {
            // SAFETY: Hardware LAPIC EOI at CPL0 inside edge-triggered IRQ/MSI interrupt gate.
            unsafe { lapic.send_eoi() };
        }
        return;
    }
    if frame.vector == u64::from(LAPIC_TIMER_VECTOR) {
        if cpu_idx != 0 {
            if let Some(lapic) = boot_lapic() {
                // SAFETY: AP-local LAPIC EOI inside Vector `0x20` periodic timer gate (never touches BSP state).
                unsafe { lapic.send_eoi() };
            }
            return;
        }
        on_lapic_timer_eoi_and_rearm();
        if frame.from_user_mode() {
            multi_cpl3::on_hardware_timer_irq(frame, percpu);
        } else {
            crate::proc::waitset::record_kernel_timer_irq();
        }
        return;
    }
    if multi_cpl3::contain_cpl3_fault(frame, percpu) {
        return;
    }
    unhandled_trap_halt(frame);
}

#[cold]
fn unhandled_trap_halt(frame: &TrapFrame) -> ! {
    let cr2: u64;
    // SAFETY: Reading `CR2` at CPL0 inside exception handler has no side effects.
    unsafe {
        asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    crate::ipc::crash_xray::dump_crash_xray_and_dag(frame, cr2);
    crate::baremetal_entry::halt_forever()
}
