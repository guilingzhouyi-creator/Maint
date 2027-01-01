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

// ── Consolidated Bare-Metal Kernel Entry (`_start` & Boot Orchestration) ─────
#[cfg(target_os = "none")]
pub mod baremetal_entry {
    use core::arch::asm;

    use os_abi::boot_info::KernelBootInfo;
    use os_abi::compositor_abi::InitUserProcessDesc;
    use os_abi::console_shm::{KERN_USER_EXIT_POWER_HALT, KERN_USER_EXIT_SELFCHECK_OK};
    use os_abi::constants::*;
    use os_arch_x86_64::acpi::BootAcpiSummary;
    use os_arch_x86_64::cpu::{X86_CR0_WP, X86_EFER_NXE, X86_MSR_IA32_EFER};
    use os_arch_x86_64::{CpuFeatures, Uart16550};

    use crate::boot::arch_bringup::{bringup_x86_64_and_verify_cpl3, launch_multi_cpl3, log_com1};
    use crate::boot::boot_discovery::{HHDM_MAPPED_PHYS_LIMIT, scan_usable_mem};
    use crate::ipc::portal_bridge::{init_bridge, init_facts_ptr};

    unsafe extern "C" {
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_start: u8;
        static __rodata_end: u8;
        static __data_start: u8;
        static __bss_end: u8;
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn halt_forever() -> ! {
        loop {
            // SAFETY: Halting CPU cleanly at CPL0.
            unsafe {
                asm!("cli", "hlt", options(nomem, nostack));
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn qemu_debug_exit(code: u32) -> ! {
        os_arch_x86_64::Uart16550::com1().flush_tx();
        if crate::boot::arch_bringup::is_com2_ready() {
            os_arch_x86_64::Uart16550::com2().flush_tx();
        }
        // SAFETY: QEMU `isa-debug-exit` (`iobase=0xf4,iosize=0x04`) exits headless VM cleanly.
        unsafe {
            asm!(
                "out dx, eax",
                in("dx") KERN_QEMU_DEBUG_EXIT_PORT,
                in("eax") code,
                options(nomem, nostack)
            );
        }
        halt_forever()
    }

    #[cold]
    #[inline(never)]
    fn fail_boot(tag: &str, code: u32) -> ! {
        log_com1(tag);
        qemu_debug_exit(code);
    }

    const BOOT_FAILS: [(&str, u32); 7] = [
        (
            KERN_TAG_KERNEL_BOOT_NULL_INFO,
            KERN_EXIT_CODE_KERNEL_NULL_INFO,
        ),
        (KERN_TAG_KERNEL_WX_FAIL, KERN_EXIT_CODE_KERNEL_WX_FAIL),
        (
            KERN_TAG_KERNEL_CPU_SEC_FAIL,
            KERN_EXIT_CODE_KERNEL_SEC_BITS_FAIL,
        ),
        (
            KERN_TAG_KERNEL_BOOT_INVALID,
            KERN_EXIT_CODE_KERNEL_INVALID_INFO,
        ),
        (
            KERN_TAG_KERNEL_HW_CAPS_MISMATCH,
            KERN_EXIT_CODE_KERNEL_HW_CAPS_FAIL,
        ),
        (
            KERN_TAG_KERNEL_TSC_NONMONOTONIC,
            KERN_EXIT_CODE_KERNEL_TSC_FAIL,
        ),
        (KERN_TAG_KERNEL_CPL3_FAIL, KERN_EXIT_CODE_KERNEL_CPL3_FAIL),
    ];

    #[cold]
    #[inline(never)]
    fn fail_if(cond: bool, idx: usize) {
        if cond && let Some(&(tag, code)) = BOOT_FAILS.get(idx) {
            fail_boot(tag, code);
        }
    }

    const BOOT_LOGS: [&str; 7] = [
        KERN_TAG_KERNEL_CPL3_SYSCALL_OK,
        KERN_TAG_KERNEL_GOP_READY,
        KERN_TAG_KERNEL_ACPI_PCIE_OK,
        KERN_TAG_KERNEL_DUAL_CPL3_LAUNCH,
        KERN_TAG_KERNEL_USER_CONSOLE_LAUNCH,
        KERN_TAG_KERNEL_INTERACTIVE_READY,
        KERN_TAG_USER_CONSOLE_SELFCHECK_OK,
    ];

    #[cold]
    #[inline(never)]
    fn log_if(cond: bool, idx: usize) {
        if cond && let Some(&tag) = BOOT_LOGS.get(idx) {
            log_com1(tag);
        }
    }

    fn verify_linker_wx_boundaries() -> bool {
        let (ts, te, rs, re, ds, be) = (
            (&raw const __text_start) as u64,
            (&raw const __text_end) as u64,
            (&raw const __rodata_start) as u64,
            (&raw const __rodata_end) as u64,
            (&raw const __data_start) as u64,
            (&raw const __bss_end) as u64,
        );
        let mask = (ABI_PAGE_BYTES as u64) - 1;
        ((ts | te | rs | re | ds | be) & mask) == 0
            && rs >= os_abi::constants::KERN_HIGHER_HALF_VMA
            && rs < re
            && re <= ts
            && ts < te
            && te <= ds
            && ds <= be
    }

    fn verify_cpu_wp_and_nxe() -> bool {
        let cr0: u64;
        let efer_lo: u32;
        let efer_hi: u32;
        // SAFETY: Reading `CR0` and `IA32_EFER` at CPL0 has no side effects.
        unsafe {
            asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            asm!(
                "rdmsr",
                in("ecx") X86_MSR_IA32_EFER,
                out("eax") efer_lo,
                out("edx") efer_hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        let _ = efer_hi;
        ((cr0 as u32 & X86_CR0_WP as u32) != 0) && ((efer_lo & X86_EFER_NXE as u32) != 0)
    }

    /// Compact bare-metal 16-bit `boot_flags` & descriptor helper (`-40 B` in `_start`).
    #[cold]
    #[inline(never)]
    fn read_opt_user_desc(flags: u64, bit: u64, va: u64) -> Option<&'static InitUserProcessDesc> {
        if (flags & bit) == 0 || va == 0 {
            return None;
        }
        // SAFETY: Bootloader sealed immutable `InitUserProcessDesc` (`#[repr(C)]`, 128 B, `crc32c` @ 124).
        let d = unsafe { &*(va as *const InitUserProcessDesc) };
        // SAFETY: `d` is valid initialized 128 B `#[repr(C)]` memory; prefix `[0..124)` precedes `crc32c`.
        let hdr_ok = unsafe {
            crate::ipc::shm_io::verify_magic_ver_crc(
                (d as *const InitUserProcessDesc).cast::<u8>(),
                os_abi::constants::ABI_INIT_USER_MAGIC,
                core::mem::offset_of!(InitUserProcessDesc, crc32c),
            )
        };
        if !hdr_ok
            || d.entry_vaddr == 0
            || d.shm_portal_vaddr == 0
            || d.shm_portal_phys == 0
            || d.image_bytes == 0
        {
            qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
        }
        Some(d)
    }

    #[cold]
    #[inline(never)]
    fn verify_boot_and_cpu(
        boot_info_ptr: *const KernelBootInfo,
    ) -> (&'static KernelBootInfo, CpuFeatures) {
        Uart16550::com1().init();
        crate::boot::arch_bringup::init_com2_telemetry();
        fail_if(boot_info_ptr.is_null(), 0);
        fail_if(!verify_linker_wx_boundaries(), 1);
        fail_if(!verify_cpu_wp_and_nxe(), 2);
        // SAFETY: Bootloader passes a non-null aligned pointer to a validated `KernelBootInfo`.
        let boot_info = unsafe { &*boot_info_ptr };
        // SAFETY: `KernelBootInfo` is `#[repr(C)]` 192 B with `header_crc32c` at offset 184.
        let hdr_ok = unsafe {
            crate::ipc::shm_io::verify_magic_ver_crc(
                boot_info_ptr.cast::<u8>(),
                os_abi::constants::ABI_BOOT_MAGIC,
                core::mem::offset_of!(KernelBootInfo, header_crc32c),
            )
        };
        let req = os_abi::constants::KERN_BOOT_FLAG_ZERO_PTY
            | os_abi::constants::KERN_BOOT_FLAG_STRICT_ABI;
        let valid = hdr_ok
            && (boot_info.boot_flags & req) == req
            && boot_info.mem_map_phys_addr != 0
            && boot_info.mem_map_entries != 0
            && !os_abi::codec::is_all_zero(&boot_info.entropy_seed);
        fail_if(!valid, 3);
        let features = CpuFeatures::detect();
        let cpu_caps = (features.bits() & u64::from(KERN_HW_CAP_ALL)) as u8;
        fail_if(cpu_caps != boot_info.hw_caps_flags, 4);
        // SAFETY: Two consecutive RDTSC reads verify real hardware monotonic TSC progression.
        let (r0, r1) = unsafe { (core::arch::x86_64::_rdtsc(), core::arch::x86_64::_rdtsc()) };
        fail_if(r1 < r0, 5);
        crate::boot::arch_bringup::store_boot_gen(
            u32::from_le_bytes([
                boot_info.entropy_seed[0],
                boot_info.entropy_seed[1],
                boot_info.entropy_seed[2],
                boot_info.entropy_seed[3],
            ]) ^ (r1 as u32),
        );
        log_com1(KERN_TAG_KERNEL_HW_SELFCHECK_OK);
        log_com1(KERN_TAG_KERNEL_HIGHER_HALF_OK);
        (boot_info, features)
    }

    #[cold]
    // SAFETY: Unique bare-metal ELF64 kernel `_start` symbol placed in `.text._start` by linker script.
    #[unsafe(no_mangle)]
    // SAFETY: Linker script `x86_64-kernel.ld` requires `_start` in `.text._start` at kernel entry VA.
    #[unsafe(link_section = ".text._start")]
    pub extern "sysv64" fn _start(boot_info_ptr: *const KernelBootInfo) -> ! {
        let (boot_info, features) = verify_boot_and_cpu(boot_info_ptr);

        let boot_va = boot_info_ptr as u64;
        let mut empty_acpi = core::mem::MaybeUninit::<BootAcpiSummary>::uninit();
        let acpi: &BootAcpiSummary = if (boot_info.boot_flags & KERN_BOOT_FLAG_HAS_ACPI_SUMMARY)
            != 0
        {
            // SAFETY: Bootloader wrote validated `BootAcpiSummary` (`<= 256 B`) at `boot_info + 1536`.
            unsafe {
                &*(boot_va.wrapping_add(KERN_BOOT_INFO_ACPI_SUMMARY_OFF) as *const BootAcpiSummary)
            }
        } else {
            // SAFETY: Zero-initializing `MaybeUninit<BootAcpiSummary>` yields exact `BootAcpiSummary::empty()`.
            unsafe {
                core::ptr::write_bytes(empty_acpi.as_mut_ptr(), 0, 1);
                empty_acpi.assume_init_ref()
            }
        };
        let lapic_phys =
            if acpi.lapic_phys_base != 0 && acpi.lapic_phys_base < HHDM_MAPPED_PHYS_LIMIT {
                acpi.lapic_phys_base
            } else {
                os_arch_x86_64::apic::LAPIC_DEFAULT_PHYS_BASE
            };

        // Bring up real GDT/TSS/IST/IDT/PAT-WC/SMEP/SMAP/APIC/SYSCALL + verify real CPL3 roundtrip!
        let (fb_desc, cpl3_tick) =
            bringup_x86_64_and_verify_cpl3(boot_info, features, lapic_phys, acpi.ioapic_phys_base);
        fail_if(cpl3_tick == 0, 6);
        log_if(true, 0);
        log_if(fb_desc.is_some(), 1);

        // Read validated init console descriptor early so PCIe/ACPI discovery populates Domain A Page 0 in 1 pass.
        let init_desc_opt = read_opt_user_desc(
            boot_info.boot_flags,
            KERN_BOOT_FLAG_HAS_INIT_CONSOLE,
            if boot_info.init_bundle_phys != 0 {
                boot_info
                    .hhdm_offset
                    .wrapping_add(boot_info.init_bundle_phys)
            } else {
                0
            },
        );
        let portal_hhdm_opt =
            init_desc_opt.map(|d| boot_info.hhdm_offset.wrapping_add(d.shm_portal_phys));

        // Populate real hardware & firmware inventories directly into Domain A Page 0 (`+0 B` RAM).
        let (hw_ptr, fw_ptr) = match portal_hhdm_opt {
            Some(p_va) => (
                p_va.wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_OFF as u64)
                    as *mut os_abi::hw_inventory_snapshot::HardwareInventorySnapshot<
                        { os_abi::constants::KERN_CONSOLE_SHM_HW_INVENTORY_MAX_DEVS },
                    >,
                p_va.wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_OFF as u64)
                    as *mut os_abi::firmware_abi::KernelFirmwareSnapshot<
                        { os_abi::constants::KERN_CONSOLE_SHM_FW_SNAPSHOT_MAX_NODES },
                    >,
            ),
            None => (core::ptr::null_mut(), core::ptr::null_mut()),
        };
        let (verified_devs, online_devs, pcie_found, hw_topology_epoch) =
            crate::boot::boot_discovery::discover_platform_and_pcie(
                boot_info.hhdm_offset,
                fb_desc,
                acpi,
                hw_ptr,
            );
        let acpi_flags = crate::boot::fw_snapshot::populate_firmware_snapshot(acpi, fw_ptr);
        log_if(acpi.rsdp_valid && acpi.xsdt_valid && pcie_found > 0, 2);

        // Seed reusable Ring 0 buddy memory domains and bring up real SMP AP cores (`-smp N`).
        let mut usable_zones = crate::boot::boot_discovery::UsableZoneTable::EMPTY;
        let (usable_pages, tramp_phys) = scan_usable_mem(boot_info, &mut usable_zones);
        crate::mm::mem_domain::init_kernel_memory_domains(
            boot_info.hhdm_offset,
            &usable_zones,
            usable_pages,
        );
        let online_cpus = crate::boot::smp::bringup_smp_and_verify(
            boot_info.hhdm_offset,
            tramp_phys,
            features,
            acpi,
        );

        // Handoff to measured Ring 2 CPL3 fullscreen console (`\EFI\OS\CONSOLE.ELF`) if staged!
        if let (Some(init_desc), Some(portal_hhdm)) = (init_desc_opt, portal_hhdm_opt) {
            let sysd_desc = read_opt_user_desc(
                boot_info.boot_flags,
                KERN_BOOT_FLAG_HAS_SYSD,
                boot_va.wrapping_add(KERN_BOOT_INFO_SYSD_OFF),
            );
            let blkdrv_desc = read_opt_user_desc(
                boot_info.boot_flags,
                KERN_BOOT_FLAG_HAS_BLKDRV,
                boot_va.wrapping_add(KERN_BOOT_INFO_BLKDRV_OFF),
            );
            let dual_active = sysd_desc.is_some();
            let mut b = init_desc.image_bytes;
            if let Some(d) = sysd_desc {
                b += d.image_bytes;
            }
            if let Some(d) = blkdrv_desc {
                b += d.image_bytes;
            }
            let blk_shm_hhdm = blkdrv_desc.map_or(0u64, |d| {
                boot_info.hhdm_offset.wrapping_add(d.shm_portal_phys)
            });
            let committed_pages =
                (u64::from(init_desc.shm_total_bytes) + u64::from(b) + 4095) >> 12;
            let disks_online = crate::drivers::vtd_blk::init_vtd_blk_authority(
                boot_info.hhdm_offset,
                blkdrv_desc.map_or(0, |d| d.page_table_root_phys),
                blk_shm_hhdm,
                acpi,
            );
            let fb = features.bits() as u32;
            let cpu_sec_flags =
                (((fb >> 1) & 0x3) | ((fb >> 7) & 0xC) | ((fb >> 10) & 0x10) | ((fb >> 18) & 0x20))
                    as u8;
            // Truthful live process count: Ring 0 kernel (1) + staged CPL3 domains (SYSD/CONSOLE/BLKDRV).
            let live_procs = 1u16 + u16::from(dual_active) + u16::from(blkdrv_desc.is_some()) + 1;
            // SAFETY: Single-BSP initialization prior to `init_bridge` and CPL3 launch.
            let bridge_ok = unsafe {
                let f = &mut *init_facts_ptr();
                (
                    f.fb_desc,
                    f.portal_hhdm_va,
                    f.multi_cpl3_active,
                    f.active_procs,
                ) = (fb_desc, portal_hhdm, dual_active, live_procs);
                (f.devices_discovered, f.devices_online, f.fw_nodes_verified) = (
                    verified_devs,
                    online_devs.wrapping_add(disks_online),
                    acpi.tables_verified,
                );
                (f.disks_online, f.pcie_devices_found, f.online_cpus) =
                    (disks_online, pcie_found as u16, online_cpus);
                (f.iommu_units, f.acpi_flags, f.cpu_sec_flags) =
                    (acpi.dmar_unit_count, acpi_flags, cpu_sec_flags);
                (
                    f.hw_topology_epoch,
                    f.mem_committed_pages,
                    f.mem_total_pages,
                ) = (hw_topology_epoch, committed_pages, usable_pages);
                let ok = init_bridge();
                if ok {
                    let clk_va = portal_hhdm
                        .wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_CLOCK_STATE_OFF as u64);
                    // SAFETY: `portal_hhdm` is 4 KiB-aligned (`+ 3840` is 64 B-aligned), mapped
                    // RW inside Domain A Page 0 `[3840..3904)`, and initialized once on BSP boot.
                    (&*(clk_va as *const os_abi::clock_abi::AuthoritativeClockState))
                        .init_from_boot(
                            core::arch::x86_64::_rdtsc(),
                            crate::boot::arch_bringup::boot_tsc_khz_raw(),
                            boot_info.boot_epoch_secs,
                            (boot_info.boot_flags
                                & os_abi::constants::KERN_BOOT_FLAG_RTC_UTC_VALID)
                                != 0,
                        );
                }
                ok
            };
            if !bridge_ok {
                qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
            }
            log_if(dual_active, 3);
            log_if(true, 4);
            log_if(
                (boot_info.boot_flags & KERN_BOOT_FLAG_INTERACTIVE_CONSOLE) != 0,
                5,
            );
            let exit_reason = match sysd_desc {
                // SAFETY: `sysd`, `init_desc`, and optional `blkdrv_desc` were W^X audited by UEFI.
                Some(sysd) => unsafe { launch_multi_cpl3(sysd, init_desc, blkdrv_desc, features) },
                None => u64::MAX,
            };
            if exit_reason == KERN_USER_EXIT_SELFCHECK_OK {
                log_if(true, 6);
                fail_boot(KERN_TAG_KERNEL_LOOP_OK, KERN_EXIT_CODE_OK);
            }
            if exit_reason == KERN_USER_EXIT_POWER_HALT {
                fail_boot(KERN_TAG_USER_CONSOLE_HALT_REQ, KERN_EXIT_CODE_OK);
            }
            qemu_debug_exit(KERN_EXIT_CODE_KERNEL_USER_CONSOLE_FAIL);
        }
        fail_boot(KERN_TAG_KERNEL_LOOP_OK, KERN_EXIT_CODE_OK);
    }

    #[panic_handler]
    fn kernel_panic(_info: &core::panic::PanicInfo<'_>) -> ! {
        fail_boot(KERN_TAG_KERNEL_PANIC, KERN_EXIT_CODE_KERNEL_PANIC);
    }
}
