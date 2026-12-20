//! Bare-metal x86_64 CPL0 hardware bring-up (`GDT/TSS/IST`, `IDT`, `IA32_PAT WC`, `SMEP/SMAP/UMIP`,
//! 8259 PIC mask, `LocalApic`, `SYSCALL/SYSRETQ`, and real CPL3 `IRETQ->SYSCALL->SYSRETQ` probe).

#![cfg(target_os = "none")]

use core::arch::asm;

use os_abi::boot_info::KernelBootInfoV2;
use os_abi::compositor_abi::InitUserProcessDescV2;
use os_abi::console_shm::KERN_USER_EXIT_SYSCALL_OP;
use os_abi::constants::{
    KERN_BOOT_FLAG_HAS_FRAMEBUFFER, KERN_CPL3_SELFTEST_CODE_VA, KERN_CPL3_SELFTEST_STACK_TOP_VA,
    KERN_FB_BASE_VA, KERN_KSTACK_IST_BYTES, KERN_KSTACK_SYSCALL_BYTES,
    KERN_TAG_KERNEL_TRAP_UNHANDLED, KERN_USER_RFLAGS_DEFAULT,
};
use os_abi::display_abi::BootFramebufferDescV2;
use os_arch_x86_64::apic::{LocalApic, remap_and_disable_8259_pic};
use os_arch_x86_64::cpu::{
    CpuFeatures, GdtTable, IdtTable256, PerCpuArea, SyscallMsrConfig, Tss64,
    enable_cpu_security_and_pat, write_cr3_with_pcid,
};
use os_arch_x86_64::trap::{
    CPL3_SELFTEST_OP_DONE, TrapFrame, enter_cpl3_selftest, enter_cpl3_user_process,
    install_default_isr_stubs, register_trap_handlers, signal_cpl3_selftest_complete,
    syscall_entry_addr,
};
use os_arch_x86_64::{Uart16550, X86_64Arch};
use os_kernel::ClosedSyscallOp;

use crate::{console_bridge, dual_cpl3};

#[repr(C, align(16))]
struct AlignedStack<const N: usize>([u8; N]);

static mut IST1_DF_STACK: AlignedStack<KERN_KSTACK_IST_BYTES> =
    AlignedStack([0; KERN_KSTACK_IST_BYTES]);
static mut IST2_NMI_STACK: AlignedStack<KERN_KSTACK_IST_BYTES> =
    AlignedStack([0; KERN_KSTACK_IST_BYTES]);
static mut IST3_MC_STACK: AlignedStack<KERN_KSTACK_IST_BYTES> =
    AlignedStack([0; KERN_KSTACK_IST_BYTES]);
static mut SYSCALL_KSTACK: AlignedStack<KERN_KSTACK_SYSCALL_BYTES> =
    AlignedStack([0; KERN_KSTACK_SYSCALL_BYTES]);
static mut BOOT_TSS: Tss64 = Tss64::new();
static mut BOOT_GDT: GdtTable = GdtTable::build_for_tss_addr(0);
static mut BOOT_IDT: IdtTable256 = IdtTable256::new();
static mut BOOT_PERCPU: PerCpuArea = PerCpuArea {
    kernel_rsp: 0,
    saved_user_rsp: 0,
    selftest_resume_rsp: 0,
    selftest_result: 0,
    cpu_id: 0,
    active_domain_id: 0,
    active_asid: 0,
    fpu_owner_dirty: 0,
    selftest_exit_flag: 0,
    active_pid: 0,
    active_realm: 0,
    force_iret_switch: 0,
    active_pml4_phys: 0,
};

fn read_cr3_phys() -> u64 {
    let cr3: u64;
    // SAFETY: Reading `CR3` at CPL0 has no side effects.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3 & 0x000F_FFFF_FFFF_F000
}

fn baremetal_syscall_handler(frame: &mut TrapFrame) {
    let percpu_ptr = &raw mut BOOT_PERCPU;
    // SAFETY: Single-core BSP syscall handler owns `BOOT_PERCPU` exclusively while at CPL0.
    let percpu = unsafe { &mut *percpu_ptr };
    if dual_cpl3::handle_dual_syscall(frame, percpu) {
        return;
    }
    let op = frame.rax;
    if op == ClosedSyscallOp::ClockRead as u64 {
        // SAFETY: `RDTSC` is architecturally available on x86_64 and has no memory side effects.
        let tsc = unsafe { core::arch::x86_64::_rdtsc() };
        frame.rax = tsc.max(1);
        return;
    }
    if op == ClosedSyscallOp::SurfaceCommitOp as u64 {
        frame.rax = console_bridge::handle_surface_commit(frame.rdi);
        return;
    }
    if op == ClosedSyscallOp::InputQueueOp as u64 {
        frame.rax = console_bridge::handle_input_focus_bump(frame.rdi);
        return;
    }
    if op == ClosedSyscallOp::IdlChannelCall as u64 {
        frame.rax = console_bridge::handle_idl_query(frame.rdi as u16, frame.rsi as u32);
        return;
    }
    if op == ClosedSyscallOp::UserWaitNotify as u64 {
        frame.rax = console_bridge::pump_input_events();
        return;
    }
    if op == CPL3_SELFTEST_OP_DONE || op == KERN_USER_EXIT_SYSCALL_OP {
        // SAFETY: Inside `os_arch_syscall_rust_entry` with active `PerCpuArea`.
        unsafe {
            signal_cpl3_selftest_complete(frame.rdi);
        }
        return;
    }
    frame.rax = u64::MAX;
}

fn write_hex_u64(serial: &Uart16550, v: u64) {
    let mut buf = [0u8; 18];
    buf[0] = b'0';
    buf[1] = b'x';
    let end = os_abi::ascii_fmt::write_hex64_upper(&mut buf, 2, v);
    for &b in &buf[..end] {
        serial.write_byte(b);
    }
}

fn baremetal_trap_handler(frame: &mut TrapFrame) {
    if frame.vector == 255 {
        return;
    }
    let percpu_ptr = &raw mut BOOT_PERCPU;
    // SAFETY: Single-core BSP trap handler owns `BOOT_PERCPU` exclusively while at CPL0.
    let percpu = unsafe { &mut *percpu_ptr };
    if dual_cpl3::try_recover_ring2_fault(frame, percpu) {
        return;
    }
    let serial = Uart16550::com1();
    let cr2: u64;
    // SAFETY: Reading `CR2` at CPL0 inside exception handler has no side effects.
    unsafe {
        asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    serial.write_str(KERN_TAG_KERNEL_TRAP_UNHANDLED);
    serial.write_str("VEC=");
    write_hex_u64(&serial, frame.vector);
    serial.write_str(" ERR=");
    write_hex_u64(&serial, frame.error_code);
    serial.write_str(" RIP=");
    write_hex_u64(&serial, frame.rip);
    serial.write_str(" RSP=");
    write_hex_u64(&serial, frame.rsp);
    serial.write_str(" CR2=");
    write_hex_u64(&serial, cr2);
    serial.write_str("\r\n");
    loop {
        // SAFETY: Halting CPU on unexpected early hardware fault at CPL0.
        unsafe {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

/// Complete real x86_64 hardware bring-up (GDT/TSS/IST/IDT/PAT/SMEP/SMAP/PIC/APIC/SYSCALL)
/// and execute a real hardware CPL3 `IRETQ -> SYSCALL(ClockRead) -> SYSRETQ -> SYSCALL(Done)` probe.
pub fn bringup_x86_64_and_verify_cpl3(
    boot_info: &KernelBootInfoV2,
    features: CpuFeatures,
) -> (X86_64Arch, Option<BootFramebufferDescV2>, u64) {
    let cr3_phys = read_cr3_phys();

    // SAFETY: Single-threaded BSP early boot before interrupts or APs are enabled; all static
    // descriptor tables & stacks live in `.bss` mapped permanently in the higher-half kernel.
    unsafe {
        let rsp0 = (&raw const SYSCALL_KSTACK as u64) + (KERN_KSTACK_SYSCALL_BYTES as u64);
        let ist1 = (&raw const IST1_DF_STACK as u64) + (KERN_KSTACK_IST_BYTES as u64);
        let ist2 = (&raw const IST2_NMI_STACK as u64) + (KERN_KSTACK_IST_BYTES as u64);
        let ist3 = (&raw const IST3_MC_STACK as u64) + (KERN_KSTACK_IST_BYTES as u64);
        let tss_ptr = &raw mut BOOT_TSS;
        let _ = (*tss_ptr).configure_stacks(rsp0, ist1, ist2, ist3);
        let tss_addr = tss_ptr as u64;
        let gdt_ptr = &raw mut BOOT_GDT;
        *gdt_ptr = GdtTable::build_for_tss_addr(tss_addr);
        (*gdt_ptr).load_gdt_and_tss();

        register_trap_handlers(baremetal_syscall_handler, baremetal_trap_handler);
        let idt_ptr = &raw mut BOOT_IDT;
        install_default_isr_stubs(&mut *idt_ptr);
        (*idt_ptr).load();

        let _ = enable_cpu_security_and_pat(features);
        remap_and_disable_8259_pic();

        let percpu_ptr = &raw mut BOOT_PERCPU;
        (*percpu_ptr).kernel_rsp = rsp0;
        (*percpu_ptr).active_pml4_phys = cr3_phys;
        if let Ok(msr_cfg) = SyscallMsrConfig::build(syscall_entry_addr(), &*percpu_ptr) {
            msr_cfg.program_hardware();
        }
        if let Ok(lapic) = LocalApic::select_mode(features, None) {
            lapic.init_hardware();
        }
    }

    // Real CPL0 -> CPL3 (`IRETQ`) -> `SYSCALL(ClockRead)` -> `SYSRETQ` -> `SYSCALL(Done)` probe!
    // SAFETY: `os-boot-uefi` mapped immutable W^X CPL3 probe at `KERN_CPL3_SELFTEST_CODE_VA`.
    let cpl3_tick = unsafe {
        enter_cpl3_selftest(
            KERN_CPL3_SELFTEST_CODE_VA,
            KERN_CPL3_SELFTEST_STACK_TOP_VA,
            KERN_USER_RFLAGS_DEFAULT,
        )
    };

    let fb_desc = if (boot_info.boot_flags & KERN_BOOT_FLAG_HAS_FRAMEBUFFER) != 0
        && boot_info.framebuffer_desc_phys != 0
    {
        let fb_va = boot_info
            .hhdm_offset
            .wrapping_add(boot_info.framebuffer_desc_phys);
        // SAFETY: Bootloader sealed `BootFramebufferDescV2` inside HHDM-mapped `boot_info` page.
        let candidate = unsafe { core::ptr::read(fb_va as *const BootFramebufferDescV2) };
        if candidate.validate().is_ok() && candidate.virt_base == KERN_FB_BASE_VA {
            Some(candidate)
        } else {
            None
        }
    } else {
        None
    };

    let arch = X86_64Arch::new(boot_info.hhdm_offset, cr3_phys, None, None, features);
    (arch, fb_desc, cpl3_tick)
}

/// Launch hardware-isolated Ring 1 `SYSD.ELF` (`CR3 #1`) + Ring 2 `CONSOLE.ELF` (`CR3 #2`).
///
/// # Safety
/// Both descriptors must have been SHA-256 measured, W^X audited, and mapped into disjoint PML4s
/// sharing higher-half kernel mappings by `os-boot-uefi`.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller passes SHA-256 measured, W^X-audited PML4 descriptors on single-BSP boot.
pub unsafe fn launch_dual_cpl3(
    sysd_desc: &InitUserProcessDescV2,
    console_desc: &InitUserProcessDescV2,
) -> u64 {
    let kernel_pml4 = read_cr3_phys();
    let percpu_ptr = &raw mut BOOT_PERCPU;
    // SAFETY: Single-BSP transition to audited Dual-CPL3 page tables.
    unsafe {
        let percpu = &mut *percpu_ptr;
        if !dual_cpl3::prepare_dual_cpl3(kernel_pml4, sysd_desc, console_desc, percpu) {
            return u64::MAX;
        }
        let init_pcid = if CpuFeatures::detect().has_pcid() {
            sysd_desc.asid.max(1)
        } else {
            0
        };
        write_cr3_with_pcid(sysd_desc.page_table_root_phys, init_pcid, false);
        let exit_reason = enter_cpl3_user_process(
            sysd_desc.entry_vaddr,
            sysd_desc.stack_top_vaddr,
            KERN_USER_RFLAGS_DEFAULT,
            sysd_desc.shm_portal_vaddr,
        );
        dual_cpl3::finish_dual_cpl3(percpu);
        exit_reason
    }
}
