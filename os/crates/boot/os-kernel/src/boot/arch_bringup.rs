//! Bare-metal x86_64 CPL0 hardware bring-up (`GDT/TSS/IST`, `IDT`, `IA32_PAT WC`, `SMEP/SMAP/UMIP`,
//! 8259 PIC mask, `LocalApic`, `SYSCALL/SYSRETQ`, and real CPL3 `IRETQ->SYSCALL->SYSRETQ` probe).

#![cfg(target_os = "none")]

use core::arch::asm;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};

use os_abi::boot_info::KernelBootInfo;
use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::constants::{
    KERN_BOOT_FLAG_HAS_FRAMEBUFFER, KERN_CPL3_SELFTEST_CODE_VA, KERN_CPL3_SELFTEST_STACK_TOP_VA,
    KERN_FB_BASE_VA, KERN_KSTACK_IST_BYTES, KERN_KSTACK_SYSCALL_BYTES, KERN_USER_RFLAGS_DEFAULT,
    KERN_USER_RFLAGS_IRQ_ENABLED,
};
use os_abi::display_abi::BootFramebufferDesc;
use os_arch_x86_64::Uart16550;
use os_arch_x86_64::apic::{
    LAPIC_DIVIDE_BY_16, LAPIC_IRQ_PS2_VECTOR, LapicTimerConfig, LocalApic, ioapic_route_irq,
    remap_and_disable_8259_pic,
};
use os_arch_x86_64::cpu::{
    CpuClockInfo, CpuFeatures, GdtTable, IdtTable256, PerCpuArea, SyscallMsrConfig, Tss64,
    enable_cpu_security_and_pat, write_cr3_with_pcid,
};
use os_arch_x86_64::trap::{
    enter_cpl3_selftest, enter_cpl3_user_process, install_default_isr_stubs,
    register_trap_handlers, syscall_entry_addr,
};

use crate::boot::trap_entry::{baremetal_syscall_handler, baremetal_trap_handler};
use crate::proc::context_switch as multi_cpl3;

pub const MAX_SMP_CPUS: usize = 4;

#[repr(C, align(16))]
struct AlignedStack<const N: usize>([u8; N]);

const _: () = assert!(core::mem::offset_of!(PerCpuArea, cpu_id) == 32);

struct CpuStaticStorage {
    ist_stacks: [[AlignedStack<KERN_KSTACK_IST_BYTES>; MAX_SMP_CPUS]; 3],
    syscall_kstacks: [AlignedStack<KERN_KSTACK_SYSCALL_BYTES>; MAX_SMP_CPUS],
    tss: [MaybeUninit<Tss64>; MAX_SMP_CPUS],
    gdt: [MaybeUninit<GdtTable>; MAX_SMP_CPUS],
    percpu: [MaybeUninit<PerCpuArea>; MAX_SMP_CPUS],
}

static mut CPU_HW: CpuStaticStorage = CpuStaticStorage {
    ist_stacks: [const { [const { AlignedStack([0; KERN_KSTACK_IST_BYTES]) }; MAX_SMP_CPUS] }; 3],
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
    tsc_khz: u32,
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
    tsc_khz: 0,
    lapic_periodic_init: 0,
    tsc_delta: 0,
    lapic: MaybeUninit::zeroed(),
};

static COM2_READY: AtomicBool = AtomicBool::new(false);
/// `[0]=boot_gen_full, [1]=com2_tx_drops, [2]=gpu_ring_drops, [3]=input_ring_drops` (0 B `.data`).
pub(crate) static KERNEL_TELEM_ATOMICS: [core::sync::atomic::AtomicU32; 4] = [
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
    core::sync::atomic::AtomicU32::new(0),
];

/// Probe and initialize optional COM2 (`0x2F8`) dedicated `GOS1` binary telemetry UART.
#[cold]
pub fn init_com2_telemetry() {
    COM2_READY.store(Uart16550::com2().probe_and_init(), Ordering::Release);
}

#[inline(always)]
pub fn store_boot_gen(seed_xor_tsc: u32) {
    KERNEL_TELEM_ATOMICS[0].store(seed_xor_tsc | 1, Ordering::Release);
}

#[inline(always)]
pub fn boot_gen_full() -> u32 {
    KERNEL_TELEM_ATOMICS[0].load(Ordering::Relaxed) | 1
}

#[inline(always)]
pub fn is_com2_ready() -> bool {
    COM2_READY.load(Ordering::Acquire)
}

/// Shared cold UART byte emitter (`com2 == false` -> COM1 `0x3F8`; `com2 == true` -> COM2 `0x2F8`).
#[cold]
#[inline(never)]
pub fn write_uart_port(com2: bool, bytes: &[u8]) -> bool {
    if com2 && !COM2_READY.load(Ordering::Acquire) {
        KERNEL_TELEM_ATOMICS[1].fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let uart = if com2 {
        Uart16550::com2()
    } else {
        Uart16550::com1()
    };
    for &b in bytes {
        uart.write_byte(b);
    }
    true
}

/// Write a byte slice strictly to COM1 (`0x3F8`) console/rescue UART.
#[cold]
#[inline(never)]
pub fn write_uart_bytes(bytes: &[u8]) {
    let _ = write_uart_port(false, bytes);
}

/// Emit a kernel serial diagnostic tag on COM1 via the shared cold UART stub.
#[inline(always)]
pub fn log_com1(msg: &str) {
    write_uart_bytes(msg.as_bytes());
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

#[inline]
pub fn boot_tsc_khz_raw() -> u32 {
    // SAFETY: Read-only after BSP `bringup_x86_64_and_verify_cpl3` initializes `BOOT_TIMER`.
    unsafe { (*(&raw const BOOT_TIMER)).tsc_khz }
}

/// Return calibrated LAPIC periodic initial count for AP active scheduling ticks (~20 ms).
#[inline]
pub fn ap_periodic_timer_init() -> u32 {
    // SAFETY: Read-only after BSP `bringup_x86_64_and_verify_cpl3` initializes `BOOT_TIMER`.
    unsafe { (*(&raw const BOOT_TIMER)).lapic_periodic_init }
        .saturating_mul(4)
        .max(100_000)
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
    let ist_base = hw_base + (core::mem::offset_of!(CpuStaticStorage, ist_stacks) as u64) + off;
    let ist_stride = (MAX_SMP_CPUS * KERN_KSTACK_IST_BYTES) as u64;
    // SAFETY: `cpu_id` owns its disjoint per-CPU TSS, GDT, stacks, and `PerCpuArea` slot in `.bss`.
    unsafe {
        let hw = &raw mut CPU_HW;
        let tss = core::ptr::addr_of_mut!((*hw).tss)
            .cast::<Tss64>()
            .add(cpu_id);
        (*tss).iomap_base = 104;
        (*tss).rsp[0] = rsp0;
        (*tss).ist[0] = ist_base;
        (*tss).ist[1] = ist_base + ist_stride;
        (*tss).ist[2] = ist_base + ist_stride * 2;
        let gdt = &mut *core::ptr::addr_of_mut!((*hw).gdt)
            .cast::<GdtTable>()
            .add(cpu_id);
        gdt.init_for_tss_addr(tss as u64);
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

#[cold]
#[inline(never)]
pub fn read_cr3_phys() -> u64 {
    let cr3: u64;
    // SAFETY: Reading `CR3` at CPL0 has no side effects.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3 & os_abi::constants::ABI_PAGE_FRAME_MASK_52
}

#[inline(always)]
pub(crate) fn percpu_slot_ptr(cpu_idx: usize) -> *mut PerCpuArea {
    // SAFETY: Projects raw pointer into `.bss` `CPU_HW.percpu[cpu_idx]` without aliasing.
    unsafe {
        core::ptr::addr_of_mut!((*(&raw mut CPU_HW)).percpu)
            .cast::<PerCpuArea>()
            .add(cpu_idx)
    }
}

#[inline(always)]
pub(crate) fn on_lapic_timer_eoi_and_rearm() {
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
}

/// Complete real x86_64 hardware bring-up (GDT/TSS/IST/IDT/PAT/SMEP/SMAP/PIC/APIC/SYSCALL)
/// and execute a real hardware CPL3 `IRETQ -> SYSCALL(ClockRead) -> SYSRETQ -> SYSCALL(Done)` probe.
#[cold]
#[inline(never)]
pub fn bringup_x86_64_and_verify_cpl3(
    boot_info: &KernelBootInfo,
    features: CpuFeatures,
    lapic_phys_base: u64,
    ioapic_phys_base: u64,
) -> (Option<&'static BootFramebufferDesc>, u64) {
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
            let clock_info = CpuClockInfo::detect(features);
            let quantum = clock_info.compute_quantum(features, 5);
            let timer_state = &mut *(&raw mut BOOT_TIMER);
            timer_state.lapic.write(lapic);
            timer_state.lapic_ready = true;
            timer_state.tsc_khz = clock_info.tsc_khz;
            timer_state.use_tsc_deadline = quantum.use_tsc_deadline;
            timer_state.tsc_delta = quantum.tsc_delta;
            timer_state.lapic_periodic_init = quantum.lapic_periodic_init;
            // Route IOAPIC IRQ 1 (PS/2) after LAPIC is enabled and drain any stale firmware OBF byte.
            if ioapic_phys_base != 0
                && ioapic_phys_base < crate::boot::boot_discovery::HHDM_MAPPED_PHYS_LIMIT
            {
                let ioapic_va = boot_info.hhdm_offset.wrapping_add(ioapic_phys_base);
                let _ = ioapic_route_irq(ioapic_va, 1, LAPIC_IRQ_PS2_VECTOR, 0, false);
                let mut drain = 0u8;
                while drain < 16 && os_arch_x86_64::try_read_ps2_scancode().is_some() {
                    drain += 1;
                }
            }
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
        // SAFETY: Bootloader sealed immutable 64 B `BootFramebufferDesc` (`crc32c` @ 60) inside HHDM `boot_info`.
        let (c, hdr_ok) = unsafe {
            let c = &*(fb_va as *const BootFramebufferDesc);
            let ok = crate::ipc::shm_io::verify_magic_ver_crc(
                fb_va as *const u8,
                os_abi::constants::ABI_FB_DESC_MAGIC,
                core::mem::offset_of!(BootFramebufferDesc, crc32c),
            );
            (c, ok)
        };
        (hdr_ok
            && c.width != 0
            && c.height != 0
            && c.stride_pixels >= c.width
            && c.virt_base == KERN_FB_BASE_VA)
            .then_some(c)
    } else {
        None
    };

    (fb_desc, cpl3_tick)
}

// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
// SAFETY: Single-BSP CPL0 timer arm/disarm around CPL3 loop with valid LAPIC.
unsafe fn set_boot_timer(arm: bool) {
    // SAFETY: Single-BSP CPL0 timer arm/disarm around CPL3 loop.
    unsafe {
        let timer_state = &mut *(&raw mut BOOT_TIMER);
        timer_state.timer_armed = arm;
        let Some(lapic) = boot_lapic() else {
            return;
        };
        if !arm {
            let _ = lapic.configure_timer(LapicTimerConfig::Disarmed);
            return;
        }
        if !timer_state.use_tsc_deadline
            || lapic
                .configure_timer(LapicTimerConfig::TscDeadline {
                    target_tsc: core::arch::x86_64::_rdtsc().saturating_add(timer_state.tsc_delta),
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
        let percpu = &mut *percpu_slot_ptr(0);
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
        set_boot_timer(true);
        let exit_reason = enter_cpl3_user_process(
            sysd_desc.entry_vaddr,
            sysd_desc.stack_top_vaddr,
            KERN_USER_RFLAGS_IRQ_ENABLED,
            sysd_desc.shm_portal_vaddr,
        );
        set_boot_timer(false);
        multi_cpl3::finish_multi_cpl3(percpu);
        exit_reason
    }
}
