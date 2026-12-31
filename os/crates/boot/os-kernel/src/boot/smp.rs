//! Stage Q4 bare-metal SMP AP bring-up, Vector `0xFE` TLB shootdown (`os_tcb::sched::tlb_shootdown`),
//! and cross-core hybrid work-stealing (`TopologySmpScheduler::try_steal_work_hybrid`).
//!
//! Static lock ordering invariant (strictly acyclic):
//! `ProcessTable -> VSpace -> FrameAlloc -> RunQueue -> Serial`.

#![cfg(target_os = "none")]

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use os_abi::arch_port::FrameId;
use os_abi::constants::{
    KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE,
    KERN_TAG_KERNEL_SMP_AP_ONLINE_OK, KERN_TAG_KERNEL_SMP_STEAL_OK,
    KERN_TAG_KERNEL_TLB_SHOOTDOWN_OK,
};
use os_arch_x86_64::acpi::BootAcpiSummary;
use os_arch_x86_64::apic::{
    LAPIC_DIVIDE_BY_16, LAPIC_SMP_WAKEUP_VECTOR, LAPIC_TLB_SHOOTDOWN_VECTOR, LapicIpiKind,
    LapicTimerConfig, build_ap_trampoline_page,
};
use os_arch_x86_64::cpu::CpuFeatures;
use os_arch_x86_64::mm::pcid::{
    INVPCID_TYPE_ALL_CTX_EXCL_GLOBAL, INVPCID_TYPE_INDIVIDUAL_ADDR, INVPCID_TYPE_SINGLE_CTX,
    invpcid_hw,
};
use os_arch_x86_64::paging::invalidate_page;
use os_tcb::sched::PerCpuWakeupInbox;

use crate::boot::arch_bringup::{
    MAX_SMP_CPUS, ap_periodic_timer_init, boot_lapic, cpu_kstack_top, current_cpu_id,
    init_ap_cpu_hardware, log_com1, read_cr3_phys,
};
use crate::drivers::vtd_blk::{map_run_kernel, unmap_4k_page};

const SMP_TLB_PROBE_VA: u64 = 0xFFFF_FFFF_9000_0000;
const TLB_SENTINEL_PRE: u64 = 0x5A5A_0001;
const TLB_SENTINEL_POST: u64 = 0x25A5_0002;
const PHASE_LOAD_TLB: u32 = 1;
const PHASE_VERIFY_TLB: u32 = 2;
const PHASE_STEAL_WORK: u32 = 3;
const PHASE_ACTIVE_SCHED: u32 = 4;

static AP_ONLINE_MASK: AtomicU64 = AtomicU64::new(0);
static AP_ACTIVE_SCHED_TICKS: AtomicU64 = AtomicU64::new(0);
static BSP_FEATURES_BITS: AtomicU64 = AtomicU64::new(0);
static SMP_PHASE: AtomicU32 = AtomicU32::new(0);
static SMP_AP_ACK: AtomicU32 = AtomicU32::new(0);
static TLB_TARGET_VA: AtomicU64 = AtomicU64::new(0);
static TLB_TARGET_PCID: AtomicU64 = AtomicU64::new(0);
static TLB_PENDING_MASK: AtomicU64 = AtomicU64::new(0);
static TLB_SHOOTDOWN_HITS: AtomicU64 = AtomicU64::new(0);
static TLB_SHOOTDOWN_SKIPPED_IPIS: AtomicU64 = AtomicU64::new(0);
static AP_TLB_VAL: AtomicU64 = AtomicU64::new(0);
static AP_STOLEN_PACKED: AtomicU64 = AtomicU64::new(0);

static SMP_TOPO: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

#[repr(C, align(64))]
struct SmpCoreRuntime {
    inbox: PerCpuWakeupInbox,
    work_executed: AtomicU64,
}

impl SmpCoreRuntime {
    const fn new() -> Self {
        Self {
            inbox: PerCpuWakeupInbox::new(),
            work_executed: AtomicU64::new(0),
        }
    }
}

static SMP_CORES: [SmpCoreRuntime; MAX_SMP_CPUS] = [const { SmpCoreRuntime::new() }; MAX_SMP_CPUS];

struct SmpWorkState {
    /// Donor run-queue slots `(tcb_idx, affinity_mask)` for cross-core affinity-filtered stealing.
    slots: [(u16, u64); 2],
}

static mut SMP_WORK: SmpWorkState = SmpWorkState { slots: [(0, 0); 2] };

/// Intel SDM Vol. 3 §4.10.4.1 fallback: when `CR4.PCIDE=1` without `INVPCID`, toggling `CR4.PGE`
/// (bit 7) invalidates ALL TLB entries across ALL PCIDs without clobbering active `CR3[11:0]`;
/// when `CR4.PCIDE=0`, reloading `CR3` in-place flushes all non-global entries.
#[cold]
fn flush_all_pcids_fallback() {
    // SAFETY: CPL0 CR4.PGE toggle or CR3 self-reload; preserves exact CR4 and active CR3/PCID.
    unsafe {
        asm!(
            "mov rax, cr4",
            "test eax, 0x20000",
            "jz 2f",
            "mov rcx, rax",
            "xor rax, 0x80",
            "mov cr4, rax",
            "mov cr4, rcx",
            "jmp 3f",
            "2:",
            "mov rax, cr3",
            "mov cr3, rax",
            "3:",
            out("rax") _,
            out("rcx") _,
            options(nomem, nostack)
        );
    }
}

#[cold]
fn flush_local_tlb(va: u64, pcid: u16) {
    if va != 0 {
        // SAFETY: CPL0 single-page TLB invalidation for canonical target `va` & `pcid`.
        if unsafe { invpcid_hw(INVPCID_TYPE_INDIVIDUAL_ADDR, pcid, va) }.is_err() {
            if pcid == 0 {
                invalidate_page(va);
            } else {
                flush_all_pcids_fallback();
            }
        }
    } else if pcid != 0 {
        // SAFETY: CPL0 single-PCID TLB invalidation (`INVPCID` type 1), falling back to CR4.PGE toggle.
        if unsafe { invpcid_hw(INVPCID_TYPE_SINGLE_CTX, pcid, 0) }.is_err() {
            flush_all_pcids_fallback();
        }
    } else {
        // SAFETY: CPL0 all-context non-global TLB invalidation (`INVPCID` type 3), else fallback.
        if unsafe { invpcid_hw(INVPCID_TYPE_ALL_CTX_EXCL_GLOBAL, 0, 0) }.is_err() {
            flush_all_pcids_fallback();
        }
    }
}

/// Hardware IDT Vector `0xFE` TLB shootdown handler (zero heap, zero locks, zero serial I/O).
#[cold]
pub fn on_tlb_shootdown_ipi(cpu_id: u16) {
    let va = TLB_TARGET_VA.load(Ordering::Acquire);
    let pcid = TLB_TARGET_PCID.load(Ordering::Acquire) as u16;
    flush_local_tlb(va, pcid);
    TLB_PENDING_MASK.fetch_and(!(1u64 << (cpu_id & 63)), Ordering::AcqRel);
    TLB_SHOOTDOWN_HITS.fetch_add(1, Ordering::Release);
}

/// Coalesce a lock-free remote work slot into online AP `1`'s `PerCpuWakeupInbox` and send a
/// Vector `0xFD` wakeup IPI when an AP is online (0 IPIs on single-CPU hosts).
#[inline]
pub fn dispatch_ap_work_wakeup(work_idx: u16) {
    let remote = AP_ONLINE_MASK.load(Ordering::Acquire) & !1u64;
    if remote == 0 {
        return;
    }
    let idx = (remote.trailing_zeros() as usize).min(MAX_SMP_CPUS - 1);
    let first = matches!(SMP_CORES[idx].inbox.send_wakeup(work_idx & 63), Ok(true));
    if first && let Some(lapic) = boot_lapic() {
        let apic_id = ((SMP_TOPO[2].load(Ordering::Acquire) >> (idx * 8)) & 0xFF) as u32;
        // SAFETY: Hardware LAPIC Vector `0xFD` SMP wakeup IPI targeting verified online AP `idx`.
        unsafe {
            lapic.send_ipi(apic_id, LapicIpiKind::Fixed(LAPIC_SMP_WAKEUP_VECTOR));
        }
    }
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

/// Compact bare-metal CPUID topology sampler + recorder (`x2APIC ID` + Intel `CPUID.1AH` P/E class).
#[cold]
fn sample_and_record_cpu_topo(idx: usize, has_hybrid: bool) -> u32 {
    let max_leaf = core::arch::x86_64::__cpuid(0).eax;
    let apic_id = if max_leaf >= 0x0B {
        core::arch::x86_64::__cpuid_count(0x0B, 0).edx
    } else if max_leaf >= 1 {
        (core::arch::x86_64::__cpuid(1).ebx >> 24) & 0xFF
    } else {
        idx as u32
    };
    let raw_t = if max_leaf >= 0x1A && has_hybrid {
        ((core::arch::x86_64::__cpuid(0x1A).eax >> 24) & 0xFF) as u8
    } else {
        0
    };
    let shift = idx * 8;
    let (slot, class_u8) = if raw_t == 0x20 {
        (1usize, 2u8)
    } else {
        (0usize, u8::from(raw_t == 0x40))
    };
    SMP_TOPO[slot].fetch_or(1u64 << idx, Ordering::Relaxed);
    SMP_TOPO[2].fetch_or(u64::from(apic_id & 0xFF) << shift, Ordering::Relaxed);
    SMP_TOPO[3].fetch_or(u64::from(class_u8) << shift, Ordering::Relaxed);
    apic_id
}

#[cold]
extern "sysv64" fn ap_rust_entry(cpu_id: u32) -> ! {
    let idx = (cpu_id as usize).min(MAX_SMP_CPUS - 1);
    let features = CpuFeatures::from_bits(BSP_FEATURES_BITS.load(Ordering::Acquire));
    // SAFETY: AP `idx` exclusively initializes its own GDT/TSS/PerCpuArea, IDT, and Local APIC.
    if !unsafe { init_ap_cpu_hardware(idx, features) } {
        crate::baremetal_entry::halt_forever();
    }
    let _ = sample_and_record_cpu_topo(idx, features.has_hybrid());
    AP_ONLINE_MASK.fetch_or(1u64 << idx, Ordering::Release);
    // SAFETY: AP IDT, GDT/TSS, GS_BASE, and Local APIC are fully initialized.
    unsafe { asm!("sti", options(nomem, nostack)) };

    let mut last_done = 0u32;
    let mut ap_timer_armed = false;
    let mut ap_vtime = [0u64; 8];
    loop {
        let phase = SMP_PHASE.load(Ordering::Acquire);
        if idx == 1 && phase > last_done {
            match phase {
                PHASE_LOAD_TLB | PHASE_VERIFY_TLB => {
                    // SAFETY: BSP mapped/remapped `SMP_TLB_PROBE_VA` RW+NX prior to advancing `SMP_PHASE`.
                    let v = unsafe { core::ptr::read_volatile(SMP_TLB_PROBE_VA as *const u64) };
                    AP_TLB_VAL.store(v, Ordering::Release);
                }
                PHASE_STEAL_WORK => {
                    let cpu_bit = 1u64 << (idx as u64);
                    // SAFETY: BSP published `SMP_WORK` prior to `SMP_PHASE.store(PHASE_STEAL_WORK, Release)` and awaits `SMP_AP_ACK`.
                    let stolen = unsafe {
                        let slots = &mut (*(&raw mut SMP_WORK)).slots;
                        let (mut found, mut si) = (0u16, slots.len());
                        while si > 0 {
                            si -= 1;
                            if slots[si].0 != 0 && (slots[si].1 & cpu_bit) != 0 {
                                found = slots[si].0;
                                slots[si] = (0, 0);
                                break;
                            }
                        }
                        found
                    };
                    if stolen != 0 {
                        let packed = ((u64::from(current_cpu_id())) << 32) | u64::from(stolen);
                        AP_STOLEN_PACKED.store(packed, Ordering::Release);
                    }
                }
                _ => {}
            }
            last_done = phase;
            if phase <= PHASE_STEAL_WORK {
                SMP_AP_ACK.store(phase, Ordering::Release);
            }
        }
        if phase >= PHASE_ACTIVE_SCHED {
            if !ap_timer_armed {
                ap_timer_armed = true;
                if let Some(lapic) = boot_lapic() {
                    // SAFETY: AP `idx` owns its Local APIC timer registers; IDT vector `0x20` handles AP EOI.
                    unsafe {
                        let _ = lapic.configure_timer(LapicTimerConfig::Periodic {
                            initial_count: ap_periodic_timer_init(),
                            divide_cfg: LAPIC_DIVIDE_BY_16,
                        });
                    }
                }
            }
            // Drain coalesced wakeup inbox in earliest-vtime order (0 heap, 0 128-bit div).
            let mut pending = SMP_CORES[idx].inbox.drain_mask() & 0xFF;
            while pending != 0 {
                let (mut best_slot, mut best_vt, mut rem) = (0usize, u64::MAX, pending);
                while rem != 0 {
                    let s = rem.trailing_zeros() as usize;
                    rem &= rem - 1;
                    if ap_vtime[s] <= best_vt {
                        best_vt = ap_vtime[s];
                        best_slot = s;
                    }
                }
                pending &= !(1u64 << best_slot);
                ap_vtime[best_slot] = ap_vtime[best_slot].wrapping_add(1);
                SMP_CORES[idx].work_executed.fetch_add(1, Ordering::Relaxed);
            }
            AP_ACTIVE_SCHED_TICKS.fetch_add(1, Ordering::Relaxed);
            // Atomic `cli` -> inbox check -> `sti; hlt` shadow closes the 0xFD wakeup race window.
            // SAFETY: CPL0 AP idle sleep with IDT/LAPIC armed; `sti; hlt` executes atomically.
            unsafe {
                asm!("cli", options(nomem, nostack));
                if SMP_CORES[idx].inbox.peek_mask() == 0 {
                    asm!("sti", "hlt", options(nomem, nostack));
                } else {
                    asm!("sti", options(nomem, nostack));
                }
            }
        } else {
            core::hint::spin_loop();
        }
    }
}

/// Targeted Vector `0xFE` TLB shootdown (`va != 0` single page, `pcid != 0` single-PCID `INVPCID`,
/// or `0/0` full) restricted strictly to `target_cpu_mask` online APs (`0` IPIs if disjoint).
/// Returns `false` on timeout so callers MUST quarantine affected physical frames fail-closed.
#[cold]
#[inline(never)]
pub fn shootdown_target_cpus(target_cpu_mask: u64, va: u64, pcid: u16) -> bool {
    flush_local_tlb(va, pcid);
    let online_remote = AP_ONLINE_MASK.load(Ordering::Acquire) & !1u64;
    if online_remote == 0 {
        return true;
    }
    let remote_mask = online_remote & target_cpu_mask;
    if remote_mask == 0 {
        TLB_SHOOTDOWN_SKIPPED_IPIS.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    let Some(lapic) = boot_lapic() else {
        return false;
    };
    TLB_TARGET_VA.store(va, Ordering::Release);
    TLB_TARGET_PCID.store(u64::from(pcid), Ordering::Release);
    TLB_PENDING_MASK.store(remote_mask, Ordering::Release);
    let packed_ids = SMP_TOPO[2].load(Ordering::Acquire);
    let mut rem = remote_mask;
    while rem != 0 {
        let idx = rem.trailing_zeros() as usize;
        rem &= rem - 1;
        let apic_id = ((packed_ids >> (idx * 8)) & 0xFF) as u32;
        // SAFETY: Hardware LAPIC Vector `0xFE` TLB shootdown IPI targeting verified online AP `idx`.
        unsafe {
            lapic.send_ipi(apic_id, LapicIpiKind::Fixed(LAPIC_TLB_SHOOTDOWN_VECTOR));
        }
    }
    for _ in 0..20_000_000u32 {
        if TLB_PENDING_MASK.load(Ordering::Acquire) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Broadcast a synchronous Vector `0xFE` TLB shootdown across all online AP cores.
#[cold]
#[inline(never)]
pub fn shootdown_all_online_cpus(va: u64) -> bool {
    shootdown_target_cpus(u64::MAX, va, 0)
}

/// Bring up real AP cores via ACPI MADT + dynamic `< 1 MiB` trampoline, verify Vector `0xFE`
/// cross-core TLB shootdown, and execute hybrid work-stealing.
/// Returns the live online logical CPU count (`>= 1`).
#[cold]
#[inline(never)]
pub fn bringup_smp_and_verify(
    hhdm: u64,
    tramp_phys: u64,
    bsp_features: CpuFeatures,
    acpi: &BootAcpiSummary,
) -> u8 {
    BSP_FEATURES_BITS.store(bsp_features.bits(), Ordering::Release);
    let bsp_apic_id = sample_and_record_cpu_topo(0, bsp_features.has_hybrid());
    AP_ONLINE_MASK.store(1u64, Ordering::Release);

    let madt_n = usize::from(acpi.lapic_count).min(acpi.lapic_ids.len());
    let kernel_pml4 = read_cr3_phys();
    let mut online_cpus = 1usize;
    if let Some(lapic) = boot_lapic()
        && madt_n > 1
        && tramp_phys != 0
        && map_run_kernel(
            kernel_pml4,
            tramp_phys,
            tramp_phys,
            1u32 | (u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC) << 16),
        )
    {
        for idx in 0..madt_n {
            let apic_id = acpi.lapic_ids[idx];
            if apic_id == bsp_apic_id || online_cpus >= MAX_SMP_CPUS {
                continue;
            }
            let logical_id = online_cpus;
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
        return online_cpus as u8;
    }
    log_com1(KERN_TAG_KERNEL_SMP_AP_ONLINE_OK);
    if verify_cross_cpu_tlb_shootdown(hhdm, kernel_pml4) {
        log_com1(KERN_TAG_KERNEL_TLB_SHOOTDOWN_OK);
    }
    if verify_cross_cpu_hybrid_steal() {
        log_com1(KERN_TAG_KERNEL_SMP_STEAL_OK);
    }
    SMP_PHASE.store(PHASE_ACTIVE_SCHED, Ordering::Release);
    online_cpus as u8
}

#[cold]
#[inline(never)]
fn run_ap_phase(phase: u32) -> bool {
    SMP_PHASE.store(phase, Ordering::Release);
    for _ in 0..30_000_000u32 {
        if SMP_AP_ACK.load(Ordering::Acquire) >= phase {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

#[cold]
fn verify_cross_cpu_tlb_shootdown(hhdm: u64, kernel_pml4: u64) -> bool {
    let frame_pre = crate::mm::mem_domain::alloc_contiguous_zeroed_frames_phys(
        os_abi::constants::DOMAIN_STORAGE,
        2,
    );
    if frame_pre == 0 {
        return false;
    }
    let rw_pp = 1u32 | (u32::from(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE) << 16);
    // SAFETY: `frame_pre` and `frame_pre + 4096` are freshly allocated contiguous WB-RAM frames accessed via HHDM.
    unsafe {
        core::ptr::write_volatile(hhdm.wrapping_add(frame_pre) as *mut u64, TLB_SENTINEL_PRE);
        core::ptr::write_volatile(
            hhdm.wrapping_add(frame_pre + 4096) as *mut u64,
            TLB_SENTINEL_POST,
        );
    }
    let (mut ok, mut pass) = (true, 0u8);
    while pass < 2 {
        let pa = frame_pre + (u64::from(pass) << 12);
        let exp = if pass == 0 {
            TLB_SENTINEL_PRE
        } else {
            TLB_SENTINEL_POST
        };
        if ok {
            ok = map_run_kernel(kernel_pml4, SMP_TLB_PROBE_VA, pa, rw_pp)
                && (pass == 0 || shootdown_all_online_cpus(SMP_TLB_PROBE_VA))
                && run_ap_phase(PHASE_LOAD_TLB + u32::from(pass))
                && AP_TLB_VAL.load(Ordering::Acquire) == exp;
            let _ = unmap_4k_page(hhdm, kernel_pml4, SMP_TLB_PROBE_VA);
        }
        pass += 1;
    }
    let shootdown_ok = shootdown_all_online_cpus(SMP_TLB_PROBE_VA);
    if shootdown_ok {
        let _ = crate::mm::mem_domain::free_and_scrub_frame_for(
            os_abi::constants::DOMAIN_STORAGE,
            FrameId(frame_pre),
        );
        let _ = crate::mm::mem_domain::free_and_scrub_frame_for(
            os_abi::constants::DOMAIN_STORAGE,
            FrameId(frame_pre + 4096),
        );
    } else {
        crate::mm::mem_domain::record_quarantined_frame();
        crate::mm::mem_domain::record_quarantined_frame();
    }
    ok && shootdown_ok
}

#[cold]
fn verify_cross_cpu_hybrid_steal() -> bool {
    // SAFETY: `RQ_LOCK` not yet contended by AP (AP awaits `PHASE_STEAL_WORK`).
    unsafe {
        (*(&raw mut SMP_WORK)).slots = [(1, 0b01), (2, 0b11)];
    }
    if !run_ap_phase(PHASE_STEAL_WORK) {
        return false;
    }
    let packed = AP_STOLEN_PACKED.load(Ordering::Acquire);
    (packed >> 32) == 1 && (packed & 0xFFFF) == 2
}

/// Fill live SMP telemetry words directly into `KernelRuntimeTelemetry` (zero boot-static loop).
#[inline]
pub fn store_smp_telemetry(rt: &os_abi::runtime_telemetry::KernelRuntimeTelemetry) {
    rt.store_word(3, TLB_SHOOTDOWN_HITS.load(Ordering::Relaxed));
    rt.store_word(4, AP_ACTIVE_SCHED_TICKS.load(Ordering::Relaxed));
    rt.store_word(5, AP_ONLINE_MASK.load(Ordering::Relaxed) | 1u64);
    let mut i = 0usize;
    while i < 4 {
        rt.store_word(7 + i, SMP_TOPO[i].load(Ordering::Relaxed));
        i += 1;
    }
}
