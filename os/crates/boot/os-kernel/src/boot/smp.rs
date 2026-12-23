//! Stage Q4 bare-metal SMP AP bring-up, Vector `0xFE` TLB shootdown (`os_tcb::sched::tlb_shootdown`),
//! and cross-core hybrid work-stealing (`TopologySmpScheduler::try_steal_work_hybrid`).
//!
//! Static lock ordering invariant (strictly acyclic):
//! `ProcessTable -> VSpace -> FrameAlloc -> RunQueue -> Serial`.

#![cfg(target_os = "none")]

use core::arch::asm;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

use os_abi::arch_port::{FrameId, PagePerms, VSpaceId};
use os_abi::constants::{
    KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
    KERN_TAG_KERNEL_SMP_AP_ONLINE_OK, KERN_TAG_KERNEL_SMP_STEAL_OK,
    KERN_TAG_KERNEL_TLB_SHOOTDOWN_OK,
};
use os_abi::thread_abi::TaskPlacementClass;
use os_abi::topology::CoreTopologyTable;
use os_arch_x86_64::X86_64Arch;
use os_arch_x86_64::acpi::AcpiDiscoveryReport;
use os_arch_x86_64::apic::{LapicIpiKind, build_ap_trampoline_page};
use os_arch_x86_64::cpu::CpuFeatures;
use os_arch_x86_64::mm::pcid::{INVPCID_TYPE_INDIVIDUAL_ADDR, invpcid_hw};
use os_arch_x86_64::paging::invalidate_page;
use os_tcb::sched::{
    PerCpuRunQueue, TlbShootdownAck, TlbShootdownBatcher, TopologySmpScheduler, VSpaceActiveMask,
};

use crate::boot::arch_bringup::{
    MAX_SMP_CPUS, boot_lapic, cpu_kstack_top, current_cpu_id, init_ap_cpu_hardware, log_com1,
    read_cr3_phys,
};
use crate::drivers::vtd_blk::{alloc_kernel_frame, map_4k_with_alloc, unmap_4k_page};

const SMP_TLB_PROBE_VA: u64 = 0xFFFF_FFFF_9000_0000;
const TLB_SENTINEL_PRE: u64 = 0x5A5A_4C42_2026_0001;
const TLB_SENTINEL_POST: u64 = 0xA5A5_544C_4200_0002;
const PHASE_LOAD_TLB: u32 = 1;
const PHASE_VERIFY_TLB: u32 = 2;
const PHASE_STEAL_WORK: u32 = 3;
const PHASE_ACTIVE_SCHED: u32 = 4;

static AP_ONLINE_MASK: AtomicU64 = AtomicU64::new(0);
static AP_ACTIVE_SCHED_TICKS: AtomicU64 = AtomicU64::new(0);
static BSP_FEATURES_BITS: AtomicU64 = AtomicU64::new(0);
static SMP_PHASE: AtomicU32 = AtomicU32::new(0);
static SMP_AP_ACK: AtomicU32 = AtomicU32::new(0);
static TLB_SHOOTDOWN_ACK: TlbShootdownAck = TlbShootdownAck::new();
static TLB_TARGET_VA: AtomicU64 = AtomicU64::new(0);
static TLB_SHOOTDOWN_HITS: AtomicU64 = AtomicU64::new(0);
static AP_TLB_PRE_VAL: AtomicU64 = AtomicU64::new(0);
static AP_TLB_POST_VAL: AtomicU64 = AtomicU64::new(0);
static AP_STOLEN_PACKED: AtomicU64 = AtomicU64::new(0);
static RQ_LOCK: AtomicBool = AtomicBool::new(false);

static CPU_APIC_IDS: [AtomicU32; MAX_SMP_CPUS] = [const { AtomicU32::new(0) }; MAX_SMP_CPUS];
static CPU_CORE_TYPES: [AtomicU8; MAX_SMP_CPUS] = [const { AtomicU8::new(0) }; MAX_SMP_CPUS];
struct SmpWorkState {
    sched: MaybeUninit<TopologySmpScheduler<MAX_SMP_CPUS>>,
    rqs: MaybeUninit<[PerCpuRunQueue<4>; 2]>,
    affinities: [u64; 4],
    classes: MaybeUninit<[TaskPlacementClass; 4]>,
}

static mut SMP_WORK: SmpWorkState = SmpWorkState {
    sched: MaybeUninit::zeroed(),
    rqs: MaybeUninit::zeroed(),
    affinities: [0; 4],
    classes: MaybeUninit::zeroed(),
};

/// Hardware IDT Vector `0xFE` TLB shootdown handler (zero heap, zero locks, zero serial I/O).
pub fn on_tlb_shootdown_ipi(cpu_id: u16) {
    let va = TLB_TARGET_VA.load(Ordering::Acquire);
    if va != 0 {
        // SAFETY: CPL0 inside Vector `0xFE` interrupt gate with canonical kernel scratch `va`.
        if unsafe { invpcid_hw(INVPCID_TYPE_INDIVIDUAL_ADDR, 0, va) }.is_err() {
            invalidate_page(va);
        }
    }
    TLB_SHOOTDOWN_HITS.fetch_add(1, Ordering::Relaxed);
    TLB_SHOOTDOWN_ACK.ack_cpu(cpu_id);
}

#[cold]
fn spin_delay_tsc(delta: u64) {
    // SAFETY: `RDTSC` is architecturally available on x86_64 with no memory side effects.
    let start = unsafe { core::arch::x86_64::_rdtsc() };
    for _ in 0..5_000_000u32 {
        // SAFETY: `RDTSC` monotonic poll for bounded Intel SDM INIT/SIPI delay.
        if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) >= delta {
            break;
        }
        core::hint::spin_loop();
    }
}

/// Compact bare-metal CPUID topology leaf sampler (`x2APIC ID` via leaf `0x0B`/leaf `1` +
/// Intel `CPUID.1AH` P/E hybrid core type byte, compiled at `opt-level = "z"`).
#[cold]
#[inline(never)]
fn sample_cpu_id_and_type(logical_id: u16, has_hybrid: bool) -> (u32, u8) {
    let max_leaf = core::arch::x86_64::__cpuid(0).eax;
    let x2apic_id = if max_leaf >= 0x0B {
        core::arch::x86_64::__cpuid_count(0x0B, 0).edx
    } else if max_leaf >= 1 {
        (core::arch::x86_64::__cpuid(1).ebx >> 24) & 0xFF
    } else {
        u32::from(logical_id)
    };
    let core_type = if max_leaf >= 0x1A && has_hybrid {
        ((core::arch::x86_64::__cpuid(0x1A).eax >> 24) & 0xFF) as u8
    } else {
        0
    };
    (x2apic_id, core_type)
}

#[cold]
extern "sysv64" fn ap_rust_entry(cpu_id: u32) -> ! {
    let idx = (cpu_id as usize).min(MAX_SMP_CPUS - 1);
    let features = CpuFeatures::from_bits(BSP_FEATURES_BITS.load(Ordering::Acquire));
    // SAFETY: AP `idx` exclusively initializes its own GDT/TSS/PerCpuArea, IDT, and Local APIC.
    if !unsafe { init_ap_cpu_hardware(idx, features) } {
        loop {
            // SAFETY: Halting uninitialized AP cleanly at CPL0.
            unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
        }
    }
    let (apic_id, core_type) = sample_cpu_id_and_type(idx as u16, features.has_hybrid());
    CPU_APIC_IDS[idx].store(apic_id, Ordering::Relaxed);
    CPU_CORE_TYPES[idx].store(core_type, Ordering::Relaxed);
    AP_ONLINE_MASK.fetch_or(1u64 << idx, Ordering::Release);
    // SAFETY: AP IDT, GDT/TSS, GS_BASE, and Local APIC are fully initialized.
    unsafe { asm!("sti", options(nomem, nostack)) };

    let mut last_done = 0u32;
    loop {
        let phase = SMP_PHASE.load(Ordering::Acquire);
        if idx == 1 && phase > last_done {
            match phase {
                PHASE_LOAD_TLB | PHASE_VERIFY_TLB => {
                    // SAFETY: BSP mapped/remapped `SMP_TLB_PROBE_VA` RW+NX prior to advancing `SMP_PHASE`.
                    let v = unsafe { core::ptr::read_volatile(SMP_TLB_PROBE_VA as *const u64) };
                    if phase == PHASE_LOAD_TLB {
                        AP_TLB_PRE_VAL.store(v, Ordering::Release);
                    } else {
                        AP_TLB_POST_VAL.store(v, Ordering::Release);
                    }
                    last_done = phase;
                    SMP_AP_ACK.store(phase, Ordering::Release);
                }
                PHASE_STEAL_WORK => {
                    while RQ_LOCK
                        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                        .is_err()
                    {
                        core::hint::spin_loop();
                    }
                    // SAFETY: Protected by `RQ_LOCK` (`Acquire`/`Release`); BSP initialized `SMP_WORK`.
                    let stolen = unsafe {
                        let work = &mut *(&raw mut SMP_WORK);
                        work.sched.assume_init_ref().try_steal_work_hybrid(
                            idx as u16,
                            work.rqs.assume_init_mut(),
                            &work.affinities,
                            work.classes.assume_init_ref(),
                        )
                    };
                    RQ_LOCK.store(false, Ordering::Release);
                    if let Some((tcb_idx, _, _, _)) = stolen {
                        let packed = ((u64::from(current_cpu_id())) << 32) | u64::from(tcb_idx);
                        AP_STOLEN_PACKED.store(packed, Ordering::Release);
                    }
                    last_done = PHASE_STEAL_WORK;
                    SMP_AP_ACK.store(PHASE_STEAL_WORK, Ordering::Release);
                }
                _ => last_done = PHASE_ACTIVE_SCHED,
            }
        }
        if phase >= PHASE_ACTIVE_SCHED {
            AP_ACTIVE_SCHED_TICKS.fetch_add(1, Ordering::Relaxed);
            // SAFETY: AP sleeps cleanly with `IF=1`, waking immediately on timer/wakeup/TLB IPIs.
            unsafe { asm!("hlt", options(nomem, nostack)) };
        } else {
            core::hint::spin_loop();
        }
    }
}

#[cold]
#[inline(never)]
fn map_kpage(hhdm: u64, pml4: u64, va: u64, frame: FrameId, perms: PagePerms) -> bool {
    map_4k_with_alloc(hhdm, pml4, va, frame, perms, false).is_ok()
}

#[cold]
#[inline(never)]
fn shootdown_probe_va(arch: &mut X86_64Arch, active: VSpaceActiveMask) -> bool {
    let mut batcher: TlbShootdownBatcher<4> = TlbShootdownBatcher::new();
    batcher.queue_range(SMP_TLB_PROBE_VA, 4096).is_ok()
        && matches!(
            batcher.flush_batch(0, active, arch, &TLB_SHOOTDOWN_ACK, 20_000_000),
            Ok(rep) if rep.remote_ipis_sent >= 1
        )
}

/// Bring up real AP cores via ACPI MADT + dynamic `< 1 MiB` trampoline, verify Vector `0xFE`
/// cross-core TLB shootdown (`os_tcb::sched::tlb_shootdown`), and execute hybrid work-stealing.
/// Returns the live online logical CPU count (`>= 1`).
#[cold]
#[inline(never)]
pub fn bringup_smp_and_verify(
    hhdm: u64,
    tramp_phys: u64,
    bsp_features: CpuFeatures,
    acpi: &AcpiDiscoveryReport,
    arch: &mut X86_64Arch,
) -> u8 {
    BSP_FEATURES_BITS.store(bsp_features.bits(), Ordering::Release);
    let (bsp_apic_id, bsp_core_type) = sample_cpu_id_and_type(0, bsp_features.has_hybrid());
    CPU_APIC_IDS[0].store(bsp_apic_id, Ordering::Relaxed);
    CPU_CORE_TYPES[0].store(bsp_core_type, Ordering::Relaxed);
    AP_ONLINE_MASK.store(1u64, Ordering::Release);
    arch.set_cpu_apic_id(0, bsp_apic_id);

    let madt_n = usize::from(acpi.lapic_count).min(acpi.lapic_ids.len());
    let kernel_pml4 = read_cr3_phys();
    let mut online_cpus = 1usize;
    if let Some(lapic) = boot_lapic()
        && madt_n > 1
        && tramp_phys != 0
        && map_kpage(
            hhdm,
            kernel_pml4,
            tramp_phys,
            FrameId(tramp_phys),
            PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC),
        )
    {
        for &apic_id in &acpi.lapic_ids[..madt_n] {
            if apic_id == bsp_apic_id || online_cpus >= MAX_SMP_CPUS {
                continue;
            }
            let logical_id = online_cpus;
            arch.set_cpu_apic_id(logical_id, apic_id);
            // SAFETY: `hhdm + tramp_phys` is a validated `< 1 MiB` usable WB-RAM page owned exclusively by BSP.
            let Ok(vec_page) = (unsafe {
                let dst = &mut *(hhdm.wrapping_add(tramp_phys) as *mut [u8; 4096]);
                build_ap_trampoline_page(
                    tramp_phys,
                    kernel_pml4,
                    cpu_kstack_top(logical_id),
                    ap_rust_entry as *const () as usize as u64,
                    logical_id as u32,
                    dst,
                )
            }) else {
                break;
            };
            core::sync::atomic::fence(Ordering::SeqCst);
            // SAFETY: Validated trampoline staged at `tramp_phys` and mapped RX in `kernel_pml4`.
            unsafe {
                lapic.send_ipi(apic_id, LapicIpiKind::Init);
                spin_delay_tsc(10_000_000);
            }
            let bit = 1u64 << logical_id;
            'sipi: for _ in 0..2u8 {
                // SAFETY: Intel SDM SIPI launch targeting validated `< 1 MiB` trampoline page.
                unsafe {
                    lapic.send_ipi(
                        apic_id,
                        LapicIpiKind::Startup {
                            vector_page: vec_page,
                        },
                    );
                }
                for _ in 0..15_000_000u32 {
                    if (AP_ONLINE_MASK.load(Ordering::Acquire) & bit) != 0 {
                        online_cpus += 1;
                        break 'sipi;
                    }
                    core::hint::spin_loop();
                }
            }
        }
        let _ = unmap_4k_page(hhdm, kernel_pml4, tramp_phys);
    }
    if online_cpus < 2 {
        return online_cpus.max(1) as u8;
    }
    log_com1(KERN_TAG_KERNEL_SMP_AP_ONLINE_OK);
    if verify_cross_cpu_tlb_shootdown(hhdm, kernel_pml4, arch) {
        log_com1(KERN_TAG_KERNEL_TLB_SHOOTDOWN_OK);
    }
    if verify_cross_cpu_hybrid_steal(online_cpus) {
        log_com1(KERN_TAG_KERNEL_SMP_STEAL_OK);
    }
    SMP_PHASE.store(PHASE_ACTIVE_SCHED, Ordering::Release);
    online_cpus as u8
}

#[cold]
#[inline(never)]
fn wait_ap_ack(expected: u32) -> bool {
    for _ in 0..30_000_000u32 {
        if SMP_AP_ACK.load(Ordering::Acquire) >= expected {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

#[cold]
fn verify_cross_cpu_tlb_shootdown(hhdm: u64, kernel_pml4: u64, arch: &mut X86_64Arch) -> bool {
    let (Ok(frame_pre), Ok(frame_post)) = (alloc_kernel_frame(), alloc_kernel_frame()) else {
        return false;
    };
    let rw_perms = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    // SAFETY: `frame_pre` and `frame_post` are freshly allocated WB-RAM frames accessed via HHDM.
    unsafe {
        core::ptr::write_volatile(hhdm.wrapping_add(frame_pre.0) as *mut u64, TLB_SENTINEL_PRE);
        core::ptr::write_volatile(
            hhdm.wrapping_add(frame_post.0) as *mut u64,
            TLB_SENTINEL_POST,
        );
    }
    if !map_kpage(hhdm, kernel_pml4, SMP_TLB_PROBE_VA, frame_pre, rw_perms) {
        return false;
    }
    SMP_PHASE.store(PHASE_LOAD_TLB, Ordering::Release);
    let mut ok = false;
    let mut active = VSpaceActiveMask::new(VSpaceId(1), 0);
    let _ = active.mark_cpu_active(0);
    let _ = active.mark_cpu_active(1);
    if wait_ap_ack(PHASE_LOAD_TLB)
        && AP_TLB_PRE_VAL.load(Ordering::Acquire) == TLB_SENTINEL_PRE
        && unmap_4k_page(hhdm, kernel_pml4, SMP_TLB_PROBE_VA)
        && map_kpage(hhdm, kernel_pml4, SMP_TLB_PROBE_VA, frame_post, rw_perms)
    {
        TLB_TARGET_VA.store(SMP_TLB_PROBE_VA, Ordering::Release);
        let flush_ok = shootdown_probe_va(arch, active);
        SMP_PHASE.store(PHASE_VERIFY_TLB, Ordering::Release);
        ok = flush_ok
            && wait_ap_ack(PHASE_VERIFY_TLB)
            && AP_TLB_POST_VAL.load(Ordering::Acquire) == TLB_SENTINEL_POST
            && TLB_SHOOTDOWN_HITS.load(Ordering::Acquire) >= 1;
    }
    let _ = unmap_4k_page(hhdm, kernel_pml4, SMP_TLB_PROBE_VA);
    let _ = shootdown_probe_va(arch, active);
    ok
}

#[cold]
fn verify_cross_cpu_hybrid_steal(online_cpus: usize) -> bool {
    let table: CoreTopologyTable<MAX_SMP_CPUS> =
        CoreTopologyTable::new_symmetric(online_cpus.min(MAX_SMP_CPUS));
    // SAFETY: `RQ_LOCK` not yet contended by AP (AP awaits `PHASE_STEAL_WORK`).
    unsafe {
        let work = &mut *(&raw mut SMP_WORK);
        work.sched.write(TopologySmpScheduler::new(table));
        let rqs_ptr = work.rqs.as_mut_ptr().cast::<PerCpuRunQueue<4>>();
        for i in 0..2usize {
            core::ptr::write(rqs_ptr.add(i), PerCpuRunQueue::new(i as u16));
        }
        work.affinities[1] = 0b01;
        work.affinities[2] = 0b11;
        work.classes
            .write([TaskPlacementClass::ThroughputCompute; 4]);
        let _ = (*rqs_ptr).enqueue(1, 20, work.affinities[1], 0);
        let _ = (*rqs_ptr).enqueue(2, 10, work.affinities[2], 1);
    }
    SMP_PHASE.store(PHASE_STEAL_WORK, Ordering::Release);
    if !wait_ap_ack(PHASE_STEAL_WORK) {
        return false;
    }
    let packed = AP_STOLEN_PACKED.load(Ordering::Acquire);
    // SAFETY: AP finished stealing and released `RQ_LOCK` prior to `SMP_AP_ACK == PHASE_STEAL_WORK`.
    let epoch = unsafe {
        (*(&raw const SMP_WORK))
            .sched
            .assume_init_ref()
            .steal_epoch(1)
    };
    (packed >> 32) == 1 && (packed & 0xFFFF) == 2 && epoch >= 1
}

/// Fill live SMP telemetry words directly into `KernelRuntimeTelemetry` (zero stack buffer).
#[inline]
pub fn store_smp_telemetry(rt: &os_abi::runtime_telemetry::KernelRuntimeTelemetry) {
    let online = AP_ONLINE_MASK.load(Ordering::Relaxed) | 1u64;
    let (mut p_mask, mut e_mask, mut apics, mut types) = (0u64, 0u64, 0u64, 0u64);
    let mut cpu = 0usize;
    while cpu < MAX_SMP_CPUS {
        if ((online >> cpu) & 1) != 0 {
            let shift = cpu * 8;
            let apic = u64::from(CPU_APIC_IDS[cpu].load(Ordering::Relaxed) & 0xFF);
            let raw_t = CPU_CORE_TYPES[cpu].load(Ordering::Relaxed);
            // Intel CPUID.1AH: 0x20 = Atom (Efficiency=2), 0x40 = Core (Performance=1), 0 = Symmetric.
            let class_u8: u8 = if raw_t == 0x20 {
                e_mask |= 1u64 << cpu;
                2
            } else {
                p_mask |= 1u64 << cpu;
                u8::from(raw_t == 0x40)
            };
            apics |= apic << shift;
            types |= u64::from(class_u8) << shift;
        }
        cpu += 1;
    }
    rt.store_word(3, TLB_SHOOTDOWN_HITS.load(Ordering::Relaxed));
    rt.store_word(4, AP_ACTIVE_SCHED_TICKS.load(Ordering::Relaxed));
    rt.store_word(5, online);
    rt.store_word(7, p_mask);
    rt.store_word(8, e_mask);
    rt.store_word(9, apics);
    rt.store_word(10, types);
}
