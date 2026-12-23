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

use crate::proc::context_switch as multi_cpl3;

pub const MAX_SMP_CPUS: usize = 4;

#[repr(C, align(16))]
struct AlignedStack<const N: usize>([u8; N]);

const _: () = assert!(core::mem::offset_of!(PerCpuArea, cpu_id) == 32);

struct CpuStaticStorage {
    ist1_df: [AlignedStack<KERN_KSTACK_IST_BYTES>; MAX_SMP_CPUS],
    ist2_nmi: [AlignedStack<KERN_KSTACK_IST_BYTES>; MAX_SMP_CPUS],
    ist3_mc: [AlignedStack<KERN_KSTACK_IST_BYTES>; MAX_SMP_CPUS],
    syscall_kstacks: [AlignedStack<KERN_KSTACK_SYSCALL_BYTES>; MAX_SMP_CPUS],
    tss: [MaybeUninit<Tss64>; MAX_SMP_CPUS],
    gdt: [MaybeUninit<GdtTable>; MAX_SMP_CPUS],
    percpu: [MaybeUninit<PerCpuArea>; MAX_SMP_CPUS],
}

static mut CPU_HW: CpuStaticStorage = CpuStaticStorage {
    ist1_df: [const { AlignedStack([0; KERN_KSTACK_IST_BYTES]) }; MAX_SMP_CPUS],
    ist2_nmi: [const { AlignedStack([0; KERN_KSTACK_IST_BYTES]) }; MAX_SMP_CPUS],
    ist3_mc: [const { AlignedStack([0; KERN_KSTACK_IST_BYTES]) }; MAX_SMP_CPUS],
    syscall_kstacks: [const { AlignedStack([0; KERN_KSTACK_SYSCALL_BYTES]) }; MAX_SMP_CPUS],
    tss: [const { MaybeUninit::zeroed() }; MAX_SMP_CPUS],
    gdt: [const { MaybeUninit::zeroed() }; MAX_SMP_CPUS],
    percpu: [const { MaybeUninit::zeroed() }; MAX_SMP_CPUS],
};
struct BootApicTimerState {
    lapic_ready: bool,
    use_tsc_deadline: bool,
    timer_armed: bool,
    idle_backoff: bool,
    lapic_periodic_init: u32,
    tsc_delta: u64,
    lapic: MaybeUninit<LocalApic>,
}

static mut BOOT_IDT: IdtTable256 = IdtTable256::new();
static mut BOOT_TIMER: BootApicTimerState = BootApicTimerState {
    lapic_ready: false,
    use_tsc_deadline: false,
    timer_armed: false,
    idle_backoff: false,
    lapic_periodic_init: 0,
    tsc_delta: 0,
    lapic: MaybeUninit::zeroed(),
};

/// Emit a kernel serial diagnostic tag on COM1 via one shared cold stub.
#[cold]
#[inline(never)]
pub fn log_com1(msg: &str) {
    Uart16550::com1().write_str(msg);
}

#[inline]
pub fn is_timer_armed() -> bool {
    // SAFETY: CPL0 read of `.bss` timer state flag.
    unsafe { (*(&raw const BOOT_TIMER)).timer_armed }
}

#[inline]
pub fn set_timer_idle_backoff(idle: bool) {
    // SAFETY: Single-BSP CPL0 write to `.bss` timer backoff toggle.
    unsafe { (*(&raw mut BOOT_TIMER)).idle_backoff = idle };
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
    let base = (&raw const CPU_HW as u64)
        + (core::mem::offset_of!(CpuStaticStorage, syscall_kstacks) as u64)
        + (idx as u64) * (KERN_KSTACK_SYSCALL_BYTES as u64);
    base + (KERN_KSTACK_SYSCALL_BYTES as u64)
}

/// Return a reference to the validated Local APIC handle initialized at boot.
pub fn boot_lapic() -> Option<&'static LocalApic> {
    let state_ptr = &raw const BOOT_TIMER;
    // SAFETY: `BOOT_TIMER.lapic` is written once on BSP before APs start and never mutated afterward.
    unsafe {
        if (*state_ptr).lapic_ready {
            Some((*state_ptr).lapic.assume_init_ref())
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
    let hw_base = &raw const CPU_HW as u64;
    let ist1 = hw_base + (core::mem::offset_of!(CpuStaticStorage, ist1_df) as u64) + off;
    let ist2 = hw_base + (core::mem::offset_of!(CpuStaticStorage, ist2_nmi) as u64) + off;
    let ist3 = hw_base + (core::mem::offset_of!(CpuStaticStorage, ist3_mc) as u64) + off;
    // SAFETY: `cpu_id` owns its disjoint per-CPU TSS, GDT, stacks, and `PerCpuArea` slot in `.bss`.
    unsafe {
        let hw = &raw mut CPU_HW;
        let tss = (*core::ptr::addr_of_mut!((*hw).tss)
            .cast::<MaybeUninit<Tss64>>()
            .add(cpu_id))
        .write(Tss64::new());
        let _ = tss.configure_stacks(rsp0, ist1, ist2, ist3);
        let tss_addr = (tss as *const Tss64) as u64;
        let gdt = (*core::ptr::addr_of_mut!((*hw).gdt)
            .cast::<MaybeUninit<GdtTable>>()
            .add(cpu_id))
        .write(GdtTable::build_for_tss_addr(tss_addr));
        gdt.load_gdt_and_tss();
        let _ = enable_cpu_security_and_pat(features);
        let percpu_ptr = core::ptr::addr_of_mut!((*hw).percpu)
            .cast::<PerCpuArea>()
            .add(cpu_id);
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
    cr3 & os_abi::constants::ABI_PAGE_FRAME_MASK_52
}

#[inline]
fn percpu_slot_mut(cpu_idx: usize) -> &'static mut PerCpuArea {
    // SAFETY: Each CPU accesses exclusively its own zero-initialized `CPU_HW.percpu[cpu_idx]` slot at CPL0.
    unsafe {
        &mut *core::ptr::addr_of_mut!((*(&raw mut CPU_HW)).percpu)
            .cast::<PerCpuArea>()
            .add(cpu_idx)
    }
}

fn baremetal_syscall_handler(frame: &mut TrapFrame) {
    let cpu_idx = (current_cpu_id() as usize).min(MAX_SMP_CPUS - 1);
    let percpu = percpu_slot_mut(cpu_idx);
    if multi_cpl3::handle_multi_cpl3_syscall(frame, percpu) {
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

fn baremetal_trap_handler(frame: &mut TrapFrame) {
    if frame.vector == 255 {
        return;
    }
    let cpu_idx = (current_cpu_id() as usize).min(MAX_SMP_CPUS - 1);
    let percpu = percpu_slot_mut(cpu_idx);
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
            let timer_state = &*(&raw const BOOT_TIMER);
            if let Some(lapic) = boot_lapic() {
                lapic.send_eoi();
                if timer_state.timer_armed && timer_state.use_tsc_deadline {
                    let delta = if timer_state.idle_backoff {
                        timer_state.tsc_delta.wrapping_mul(3)
                    } else {
                        timer_state.tsc_delta
                    };
                    let next = core::arch::x86_64::_rdtsc().wrapping_add(delta);
                    let _ = lapic.arm_tsc_deadline(next);
                }
            }
        }
        if frame.from_user_mode() {
            multi_cpl3::on_hardware_timer_irq(frame, percpu);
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
    log_com1(KERN_TAG_KERNEL_TRAP_UNHANDLED);
    for &val in &[frame.vector, frame.error_code, frame.rip, frame.rsp, cr2] {
        crate::ipc::rescue_io::write_com1_u64(" 0x", val, 16);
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
            let quantum = CpuClockInfo::detect(features).compute_quantum(features, 5);
            let timer_state = &mut *(&raw mut BOOT_TIMER);
            timer_state.lapic.write(lapic);
            timer_state.lapic_ready = true;
            timer_state.use_tsc_deadline = quantum.use_tsc_deadline;
            timer_state.tsc_delta = quantum.tsc_delta;
            timer_state.lapic_periodic_init = quantum.lapic_periodic_init;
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
        // SAFETY: Bootloader sealed 64 B `BootFramebufferDesc` (`crc32c` @ 60) inside HHDM `boot_info`.
        let (c, crc) = unsafe {
            let c = core::ptr::read(fb_va as *const BootFramebufferDesc);
            let crc = crate::ipc::shm_io::crc32c_raw_prefix(
                core::ptr::from_ref(&c).cast::<u8>(),
                core::mem::offset_of!(BootFramebufferDesc, crc32c),
            );
            (c, crc)
        };
        (c.magic == os_abi::constants::ABI_FB_DESC_MAGIC
            && c.abi_version == os_abi::constants::ABI_VERSION
            && c.width != 0
            && c.height != 0
            && c.stride_pixels >= c.width
            && c.virt_base == KERN_FB_BASE_VA
            && crc == c.crc32c)
            .then_some(c)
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
pub unsafe fn launch_multi_cpl3(
    sysd_desc: &InitUserProcessDesc,
    console_desc: &InitUserProcessDesc,
    blkdrv_desc: Option<&InitUserProcessDesc>,
    features: CpuFeatures,
) -> u64 {
    let kernel_pml4 = read_cr3_phys();
    // SAFETY: BSP (CPU 0) transition to audited Multi-CPL3 page tables.
    unsafe {
        let percpu =
            &mut *core::ptr::addr_of_mut!((*(&raw mut CPU_HW)).percpu).cast::<PerCpuArea>();
        if !multi_cpl3::prepare_multi_cpl3(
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
            let timer_state = &mut *(&raw mut BOOT_TIMER);
            timer_state.timer_armed = true;
            if !timer_state.use_tsc_deadline
                || lapic
                    .configure_timer(LapicTimerConfig::TscDeadline {
                        target_tsc: core::arch::x86_64::_rdtsc()
                            .saturating_add(timer_state.tsc_delta),
                    })
                    .is_err()
            {
                timer_state.use_tsc_deadline = false;
                let _ = lapic.configure_timer(LapicTimerConfig::Periodic {
                    initial_count: timer_state.lapic_periodic_init,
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
        (*(&raw mut BOOT_TIMER)).timer_armed = false;
        if let Some(lapic) = boot_lapic() {
            let _ = lapic.configure_timer(LapicTimerConfig::Disarmed);
        }
        multi_cpl3::finish_multi_cpl3(percpu);
        exit_reason
    }
}
