//! Bare-metal x86_64 CPL0 hardware bring-up (`GDT/TSS/IST`, `IDT`, `IA32_PAT WC`, `SMEP/SMAP/UMIP`,
//! 8259 PIC mask, `LocalApic`, `SYSCALL/SYSRETQ`, and real CPL3 `IRETQ->SYSCALL->SYSRETQ` probe).

#![cfg(target_os = "none")]

use core::arch::asm;
use core::mem::MaybeUninit;

use os_abi::boot_info::KernelBootInfo;
use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::console_shm::KERN_USER_EXIT_SYSCALL_OP;
use os_abi::constants::{
    KERN_BOOT_FLAG_HAS_FRAMEBUFFER, KERN_CPL3_SELFTEST_CODE_VA, KERN_CPL3_SELFTEST_STACK_TOP_VA,
    KERN_FB_BASE_VA, KERN_KSTACK_IST_BYTES, KERN_KSTACK_SYSCALL_BYTES,
    KERN_TAG_KERNEL_TRAP_UNHANDLED, KERN_USER_RFLAGS_DEFAULT, KERN_USER_RFLAGS_IRQ_ENABLED,
};
use os_abi::display_abi::BootFramebufferDesc;
use os_arch_x86_64::apic::{
    LAPIC_DIVIDE_BY_16, LAPIC_TIMER_VECTOR, LAPIC_TLB_SHOOTDOWN_VECTOR, LapicTimerConfig,
    LocalApic, remap_and_disable_8259_pic,
};
use os_arch_x86_64::cpu::{
    CpuClockInfo, CpuFeatures, GdtTable, IdtTable256, PerCpuArea, SyscallMsrConfig, Tss64,
    enable_cpu_security_and_pat, write_cr3_with_pcid,
};
use os_arch_x86_64::trap::{
    CPL3_SELFTEST_OP_DONE, TrapFrame, enter_cpl3_selftest, enter_cpl3_user_process,
    install_default_isr_stubs, register_trap_handlers, signal_cpl3_selftest_complete,
    syscall_entry_addr,
};
use os_arch_x86_64::{Uart16550, X86_64Arch};
use os_kernel::ClosedSyscallOp;

use crate::proc::context_switch as dual_cpl3;

pub const MAX_SMP_CPUS: usize = 4;

#[repr(C, align(16))]
struct AlignedStack<const N: usize>([u8; N]);

const ZERO_PERCPU: PerCpuArea = PerCpuArea {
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

const _: () = {
    assert!(core::mem::offset_of!(PerCpuArea, cpu_id) == 32);
};

static mut CPU_IST1_DF_STACKS: [AlignedStack<KERN_KSTACK_IST_BYTES>; MAX_SMP_CPUS] =
    [const { AlignedStack([0; KERN_KSTACK_IST_BYTES]) }; MAX_SMP_CPUS];
static mut CPU_IST2_NMI_STACKS: [AlignedStack<KERN_KSTACK_IST_BYTES>; MAX_SMP_CPUS] =
    [const { AlignedStack([0; KERN_KSTACK_IST_BYTES]) }; MAX_SMP_CPUS];
static mut CPU_IST3_MC_STACKS: [AlignedStack<KERN_KSTACK_IST_BYTES>; MAX_SMP_CPUS] =
    [const { AlignedStack([0; KERN_KSTACK_IST_BYTES]) }; MAX_SMP_CPUS];
static mut CPU_SYSCALL_KSTACKS: [AlignedStack<KERN_KSTACK_SYSCALL_BYTES>; MAX_SMP_CPUS] =
    [const { AlignedStack([0; KERN_KSTACK_SYSCALL_BYTES]) }; MAX_SMP_CPUS];
static mut CPU_TSS: [MaybeUninit<Tss64>; MAX_SMP_CPUS] =
    [const { MaybeUninit::zeroed() }; MAX_SMP_CPUS];
static mut CPU_GDT: [MaybeUninit<GdtTable>; MAX_SMP_CPUS] =
    [const { MaybeUninit::zeroed() }; MAX_SMP_CPUS];
static mut PERCPU_AREAS: [PerCpuArea; MAX_SMP_CPUS] = [ZERO_PERCPU; MAX_SMP_CPUS];
static mut BOOT_IDT: IdtTable256 = IdtTable256::new();
static mut BOOT_LAPIC_READY: bool = false;
static mut BOOT_LAPIC: MaybeUninit<LocalApic> = MaybeUninit::zeroed();
static mut TIMER_USE_TSC_DEADLINE: bool = false;
static mut TIMER_TSC_DELTA: u64 = 0;
static mut TIMER_LAPIC_INIT: u32 = 0;
static mut TIMER_ARMED: bool = false;
static mut TIMER_IDLE_BACKOFF: bool = false;

/// Emit a kernel serial diagnostic tag on COM1 via one shared cold stub (saves per-site stack setup).
#[cold]
#[inline(never)]
pub fn log_com1(msg: &str) {
    Uart16550::com1().write_str(msg);
}

/// Returns `true` iff the hardware LAPIC preemption timer is currently armed.
#[inline]
pub fn is_timer_armed() -> bool {
    let p = &raw const TIMER_ARMED;
    // SAFETY: CPL0 read of `.bss` timer state flag.
    unsafe { *p }
}

/// Enable/disable 3x TSC-Deadline Tickless idle backoff (`5 ms <-> 15 ms`) when Ring 2 is voluntarily idle.
#[inline]
pub fn set_timer_idle_backoff(idle: bool) {
    let p = &raw mut TIMER_IDLE_BACKOFF;
    // SAFETY: Single-BSP CPL0 write to `.bss` timer backoff toggle.
    unsafe { *p = idle };
}

/// Read the active CPU's logical ID directly from `GS:[32]` (`PerCpuArea::cpu_id`).
#[inline]
pub fn current_cpu_id() -> u32 {
    let id: u32;
    // SAFETY: CPL0 invariant guarantees `IA32_GS_BASE` points to this CPU's `PerCpuArea` (`cpu_id` @ +32).
    unsafe {
        asm!("mov {:e}, dword ptr gs:[32]", out(reg) id, options(nomem, nostack, preserves_flags));
    }
    id
}

/// Return the validated 16-byte-aligned higher-half kernel stack top for logical CPU `cpu_id`.
pub fn cpu_kstack_top(cpu_id: usize) -> u64 {
    let idx = cpu_id.min(MAX_SMP_CPUS - 1);
    let base =
        (&raw const CPU_SYSCALL_KSTACKS as u64) + (idx as u64) * (KERN_KSTACK_SYSCALL_BYTES as u64);
    base + (KERN_KSTACK_SYSCALL_BYTES as u64)
}

/// Return a reference to the validated Local APIC handle initialized at boot.
pub fn boot_lapic() -> Option<&'static LocalApic> {
    let ready = &raw const BOOT_LAPIC_READY;
    // SAFETY: `BOOT_LAPIC` is written once on BSP before APs start and never mutated afterward.
    unsafe {
        if *ready {
            Some(&*(&raw const BOOT_LAPIC).cast::<LocalApic>())
        } else {
            None
        }
    }
}

/// Initialize per-CPU GDT/TSS/IST/PAT/SMEP/SMAP/GS_BASE/SYSCALL MSRs for `cpu_id` (`0..MAX_SMP_CPUS`).
///
/// # Safety
/// Must execute at CPL0 on logical CPU `cpu_id` with its own exclusive slot in `.bss`.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
#[inline(never)]
// SAFETY: Caller invokes once on CPU `cpu_id` with exclusive per-CPU TSS/GDT/PerCpuArea slots.
pub unsafe fn init_cpu_local_hardware(cpu_id: usize, cr3_phys: u64, features: CpuFeatures) -> bool {
    if cpu_id >= MAX_SMP_CPUS {
        return false;
    }
    let rsp0 = cpu_kstack_top(cpu_id);
    let off = ((cpu_id + 1) as u64) * (KERN_KSTACK_IST_BYTES as u64);
    let ist1 = (&raw const CPU_IST1_DF_STACKS as u64) + off;
    let ist2 = (&raw const CPU_IST2_NMI_STACKS as u64) + off;
    let ist3 = (&raw const CPU_IST3_MC_STACKS as u64) + off;
    // SAFETY: `cpu_id` owns its disjoint per-CPU TSS, GDT, stacks, and `PerCpuArea` slot in `.bss`.
    unsafe {
        let tss =
            (*(&raw mut CPU_TSS).cast::<MaybeUninit<Tss64>>().add(cpu_id)).write(Tss64::new());
        let _ = tss.configure_stacks(rsp0, ist1, ist2, ist3);
        let tss_addr = (tss as *const Tss64) as u64;
        let gdt = (*(&raw mut CPU_GDT)
            .cast::<MaybeUninit<GdtTable>>()
            .add(cpu_id))
        .write(GdtTable::build_for_tss_addr(tss_addr));
        gdt.load_gdt_and_tss();
        let _ = enable_cpu_security_and_pat(features);
        let percpu_ptr = (&raw mut PERCPU_AREAS).cast::<PerCpuArea>().add(cpu_id);
        (*percpu_ptr).cpu_id = cpu_id as u32;
        (*percpu_ptr).kernel_rsp = rsp0;
        (*percpu_ptr).active_pml4_phys = cr3_phys;
        if let Ok(msr_cfg) = SyscallMsrConfig::build(syscall_entry_addr(), &*percpu_ptr) {
            msr_cfg.program_hardware();
        }
    }
    true
}

/// Complete AP-side hardware initialization (per-CPU GDT/TSS/GS_BASE + shared IDT + Local APIC).
///
/// # Safety
/// Must execute once on AP logical CPU `cpu_id > 0` after BSP has populated `BOOT_IDT` and `BOOT_LAPIC`.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
// SAFETY: Invoked exclusively by AP `cpu_id` after BSP initialized shared IDT and LAPIC configuration.
pub unsafe fn init_ap_cpu_hardware(cpu_id: usize, features: CpuFeatures) -> bool {
    let cr3_phys = read_cr3_phys();
    // SAFETY: AP `cpu_id` exclusively initializes its own GDT/TSS/PerCpuArea, loads read-only IDT & LAPIC.
    unsafe {
        if !init_cpu_local_hardware(cpu_id, cr3_phys, features) {
            return false;
        }
        let idt_ptr = &raw const BOOT_IDT;
        (*idt_ptr).load();
        if let Some(lapic) = boot_lapic() {
            lapic.init_hardware();
        }
    }
    true
}

pub fn read_cr3_phys() -> u64 {
    let cr3: u64;
    // SAFETY: Reading `CR3` at CPL0 has no side effects.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3 & 0x000F_FFFF_FFFF_F000
}

fn baremetal_syscall_handler(frame: &mut TrapFrame) {
    let cpu_idx = (current_cpu_id() as usize).min(MAX_SMP_CPUS - 1);
    // SAFETY: Each CPU accesses exclusively its own `PERCPU_AREAS[cpu_idx]` slot while at CPL0.
    let percpu = unsafe { &mut *(&raw mut PERCPU_AREAS).cast::<PerCpuArea>().add(cpu_idx) };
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
    if op == CPL3_SELFTEST_OP_DONE || op == KERN_USER_EXIT_SYSCALL_OP {
        // SAFETY: Inside `os_arch_syscall_rust_entry` with active `PerCpuArea`.
        unsafe {
            signal_cpl3_selftest_complete(frame.rdi);
        }
        return;
    }
    frame.rax = u64::MAX;
}

#[cold]
fn write_hex_u64(serial: &Uart16550, mut v: u64) {
    log_com1(" 0x");
    for _ in 0..16 {
        let n = ((v >> 60) & 0xF) as u8;
        v <<= 4;
        serial.write_byte(if n < 10 { b'0' + n } else { b'A' + (n - 10) });
    }
}

fn baremetal_trap_handler(frame: &mut TrapFrame) {
    if frame.vector == 255 {
        return;
    }
    let cpu_idx = (current_cpu_id() as usize).min(MAX_SMP_CPUS - 1);
    // SAFETY: Each CPU accesses exclusively its own `PERCPU_AREAS[cpu_idx]` slot inside IDT gate.
    let percpu = unsafe { &mut *(&raw mut PERCPU_AREAS).cast::<PerCpuArea>().add(cpu_idx) };
    if frame.vector == u64::from(LAPIC_TLB_SHOOTDOWN_VECTOR) {
        crate::boot::smp::on_tlb_shootdown_ipi(cpu_idx as u16);
        if let Some(lapic) = boot_lapic() {
            // SAFETY: Hardware LAPIC EOI at CPL0 inside Vector `0xFE` interrupt gate.
            unsafe { lapic.send_eoi() };
        }
        return;
    }
    if frame.vector == u64::from(LAPIC_TIMER_VECTOR) {
        // SAFETY: Hardware LAPIC timer IRQ at CPL0; ACK EOI first, re-arm TSC-Deadline if active.
        unsafe {
            if let Some(lapic) = boot_lapic() {
                lapic.send_eoi();
                if TIMER_ARMED && TIMER_USE_TSC_DEADLINE {
                    let delta = if TIMER_IDLE_BACKOFF {
                        TIMER_TSC_DELTA.wrapping_mul(3)
                    } else {
                        TIMER_TSC_DELTA
                    };
                    let next = core::arch::x86_64::_rdtsc().wrapping_add(delta);
                    let _ = lapic.arm_tsc_deadline(next);
                }
            }
        }
        if frame.from_user_mode() {
            dual_cpl3::on_hardware_timer_irq(frame, percpu);
        }
        return;
    }
    if dual_cpl3::contain_cpl3_fault(frame, percpu) {
        return;
    }
    unhandled_trap_halt(frame);
}

#[cold]
fn unhandled_trap_halt(frame: &TrapFrame) -> ! {
    let serial = Uart16550::com1();
    let cr2: u64;
    // SAFETY: Reading `CR2` at CPL0 inside exception handler has no side effects.
    unsafe {
        asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    log_com1(KERN_TAG_KERNEL_TRAP_UNHANDLED);
    for val in [frame.vector, frame.error_code, frame.rip, frame.rsp, cr2] {
        write_hex_u64(&serial, val);
    }
    log_com1("\r\n");
    loop {
        // SAFETY: Halting CPU on unexpected early hardware fault at CPL0.
        unsafe {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

/// Complete real x86_64 hardware bring-up (GDT/TSS/IST/IDT/PAT/SMEP/SMAP/PIC/APIC/SYSCALL)
/// and execute a real hardware CPL3 `IRETQ -> SYSCALL(ClockRead) -> SYSRETQ -> SYSCALL(Done)` probe.
#[cold]
#[inline(never)]
pub fn bringup_x86_64_and_verify_cpl3(
    boot_info: &KernelBootInfo,
    features: CpuFeatures,
    lapic_phys_base: u64,
) -> (X86_64Arch, Option<BootFramebufferDesc>, u64) {
    let cr3_phys = read_cr3_phys();

    let xapic_va =
        (lapic_phys_base != 0).then(|| boot_info.hhdm_offset.wrapping_add(lapic_phys_base));
    // SAFETY: Single-threaded BSP early boot before interrupts or APs are enabled; all static
    // descriptor tables & stacks live in `.bss` mapped permanently in the higher-half kernel.
    unsafe {
        let _ = init_cpu_local_hardware(0, cr3_phys, features);
        register_trap_handlers(baremetal_syscall_handler, baremetal_trap_handler);
        let idt_ptr = &raw mut BOOT_IDT;
        install_default_isr_stubs(&mut *idt_ptr);
        (*idt_ptr).load();
        remap_and_disable_8259_pic();
        if let Ok(lapic) = LocalApic::select_mode(features, xapic_va) {
            lapic.init_hardware();
            let q = CpuClockInfo::detect(features).compute_quantum(features, 5);
            (&raw mut BOOT_LAPIC).cast::<LocalApic>().write(lapic);
            BOOT_LAPIC_READY = true;
            TIMER_USE_TSC_DEADLINE = q.use_tsc_deadline;
            TIMER_TSC_DELTA = q.tsc_delta;
            TIMER_LAPIC_INIT = q.lapic_periodic_init;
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
        // SAFETY: Bootloader sealed `BootFramebufferDesc` inside HHDM-mapped `boot_info` page.
        let candidate = unsafe { core::ptr::read(fb_va as *const BootFramebufferDesc) };
        if candidate.validate().is_ok() && candidate.virt_base == KERN_FB_BASE_VA {
            Some(candidate)
        } else {
            None
        }
    } else {
        None
    };

    let arch = X86_64Arch::new(boot_info.hhdm_offset, cr3_phys, xapic_va, None, features);
    (arch, fb_desc, cpl3_tick)
}

/// Launch hardware-isolated Ring 1 `SYSD.ELF` (`CR3 #1`) + Ring 2 `CONSOLE.ELF` (`CR3 #2`).
///
/// # Safety
/// Both descriptors must have been SHA-256 measured, W^X audited, and mapped into disjoint PML4s
/// sharing higher-half kernel mappings by `os-boot-uefi`.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
#[inline(never)]
// SAFETY: Caller passes SHA-256 measured, W^X-audited PML4 descriptors on single-BSP boot.
pub unsafe fn launch_dual_cpl3(
    sysd_desc: &InitUserProcessDesc,
    console_desc: &InitUserProcessDesc,
    blkdrv_desc: Option<&InitUserProcessDesc>,
    features: CpuFeatures,
) -> u64 {
    let kernel_pml4 = read_cr3_phys();
    // SAFETY: BSP (CPU 0) transition to audited Multi-CPL3 page tables.
    unsafe {
        let percpu = &mut *(&raw mut PERCPU_AREAS).cast::<PerCpuArea>();
        if !dual_cpl3::prepare_dual_cpl3(
            kernel_pml4,
            sysd_desc,
            console_desc,
            blkdrv_desc,
            features,
            percpu,
        ) {
            return u64::MAX;
        }
        let init_pcid = if features.has_pcid() {
            sysd_desc.asid.max(1)
        } else {
            0
        };
        write_cr3_with_pcid(sysd_desc.page_table_root_phys, init_pcid, false);
        if let Some(lapic) = boot_lapic() {
            TIMER_ARMED = true;
            if !TIMER_USE_TSC_DEADLINE
                || lapic
                    .configure_timer(LapicTimerConfig::TscDeadline {
                        target_tsc: core::arch::x86_64::_rdtsc().saturating_add(TIMER_TSC_DELTA),
                    })
                    .is_err()
            {
                TIMER_USE_TSC_DEADLINE = false;
                let _ = lapic.configure_timer(LapicTimerConfig::Periodic {
                    initial_count: TIMER_LAPIC_INIT,
                    divide_cfg: LAPIC_DIVIDE_BY_16,
                });
            }
        }
        let exit_reason = enter_cpl3_user_process(
            sysd_desc.entry_vaddr,
            sysd_desc.stack_top_vaddr,
            KERN_USER_RFLAGS_IRQ_ENABLED,
            sysd_desc.shm_portal_vaddr,
        );
        TIMER_ARMED = false;
        if let Some(lapic) = boot_lapic() {
            let _ = lapic.configure_timer(LapicTimerConfig::Disarmed);
        }
        dual_cpl3::finish_dual_cpl3(percpu);
        exit_reason
    }
}
