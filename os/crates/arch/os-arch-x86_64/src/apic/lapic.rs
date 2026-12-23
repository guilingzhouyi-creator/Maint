//! Unified x2APIC (MSR) / xAPIC (MMIO) Local APIC & TSC-Deadline timer driver (`apic` budget).

use os_abi::error::KernelErrorCode;

use crate::cpu::CpuFeatures;
#[cfg(target_os = "none")]
use crate::cpu::msr::{
    X86_APIC_BASE_GLOBAL_ENABLE, X86_APIC_BASE_X2APIC_ENABLE, X86_MSR_IA32_APIC_BASE,
    X86_MSR_IA32_TSC_DEADLINE, X86_MSR_X2APIC_EOI, X86_MSR_X2APIC_ICR, X86_MSR_X2APIC_LVT_TIMER,
    X86_MSR_X2APIC_SVR, X86_MSR_X2APIC_TIMER_DIV, X86_MSR_X2APIC_TIMER_INIT,
};

pub const LAPIC_TIMER_VECTOR: u8 = 0x20;
pub const LAPIC_TLB_SHOOTDOWN_VECTOR: u8 = 0xFE;
/// Default x86_64 Local APIC physical MMIO base when ACPI MADT omits an override.
pub const LAPIC_DEFAULT_PHYS_BASE: u64 = 0xFEE0_0000;
pub const LAPIC_SPURIOUS_VECTOR: u8 = 0xFF;
pub const LAPIC_SVR_SW_ENABLE: u32 = 1 << 8;
pub const LAPIC_LVT_TIMER_PERIODIC: u32 = 1 << 17;
pub const LAPIC_LVT_TIMER_TSC_DEADLINE: u32 = 2 << 17;
pub const LAPIC_LVT_MASKED: u32 = 1 << 16;
pub const LAPIC_DIVIDE_BY_16: u32 = 0b0011;
const LAPIC_ICR_DELIVERY_STATUS: u32 = 1 << 12;

/// Local APIC Inter-Processor Interrupt kind for [`LocalApic::send_ipi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LapicIpiKind {
    /// Fixed interrupt vector (`>= 0x20`, e.g., `LAPIC_TLB_SHOOTDOWN_VECTOR = 0xFE`).
    Fixed(u8),
    /// INIT IPI (Delivery Mode `0b101`, Level Assert) for SMP AP reset.
    Init,
    /// Startup IPI (SIPI, Delivery Mode `0b110`) launching AP at physical page `vector_page << 12`.
    Startup { vector_page: u8 },
}

impl LapicIpiKind {
    /// Encode the low 32 bits of the Local APIC ICR register (fail-closed on reserved vectors).
    pub const fn encode_icr_lo(self) -> Result<u32, KernelErrorCode> {
        match self {
            Self::Fixed(vector) if vector >= 0x20 => Ok(0x0000_4000u32 | (vector as u32)),
            Self::Init => Ok(0x0000_4500u32),
            Self::Startup { vector_page } if vector_page != 0 => {
                Ok(0x0000_4600u32 | (vector_page as u32))
            }
            _ => Err(KernelErrorCode::InvalidField),
        }
    }
}

/// Active Local APIC transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalApicMode {
    X2ApicMsr,
    XApicMmio { virt_base: u64 },
}

/// Local APIC hardware timer programming command for [`LocalApic::configure_timer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LapicTimerConfig {
    Disarmed,
    Periodic { initial_count: u32, divide_cfg: u32 },
    TscDeadline { target_tsc: u64 },
}

/// Unified Local APIC controller supporting MSR-based x2APIC and HHDM-mapped xAPIC MMIO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalApic {
    mode: LocalApicMode,
    tsc_deadline_supported: bool,
}

impl LocalApic {
    /// Select optimal Local APIC mode from CPUID features and optional HHDM-mapped xAPIC base.
    pub const fn select_mode(
        features: CpuFeatures,
        xapic_mmio_va: Option<u64>,
    ) -> Result<Self, KernelErrorCode> {
        if features.has_x2apic() {
            return Ok(Self {
                mode: LocalApicMode::X2ApicMsr,
                tsc_deadline_supported: features.has_tsc_deadline(),
            });
        }
        match xapic_mmio_va {
            Some(virt_base) if virt_base != 0 && virt_base.is_multiple_of(4096) => Ok(Self {
                mode: LocalApicMode::XApicMmio { virt_base },
                tsc_deadline_supported: features.has_tsc_deadline(),
            }),
            _ => Err(KernelErrorCode::UnsupportedArch),
        }
    }

    #[must_use]
    pub const fn mode(&self) -> LocalApicMode {
        self.mode
    }

    #[must_use]
    pub const fn has_tsc_deadline(&self) -> bool {
        self.tsc_deadline_supported
    }

    /// Encode LVT Timer register value (`TSC-Deadline` when supported, else masked one-shot).
    #[must_use]
    pub const fn encode_lvt_timer(&self, masked: bool) -> u32 {
        let mut v = LAPIC_TIMER_VECTOR as u32;
        if self.tsc_deadline_supported {
            v |= LAPIC_LVT_TIMER_TSC_DEADLINE;
        }
        if masked {
            v |= LAPIC_LVT_MASKED;
        }
        v
    }

    /// Enable Local APIC hardware (`IA32_APIC_BASE`, Spurious Vector `0xFF`, masked LVT Timer).
    ///
    /// # Safety
    /// Must execute at CPL0 after 8259 PIC is masked and IDT is loaded.
    #[cold]
    #[cfg(target_os = "none")]
    pub unsafe fn init_hardware(&self) {
        let svr = LAPIC_SVR_SW_ENABLE | u32::from(LAPIC_SPURIOUS_VECTOR);
        let lvt_masked = self.encode_lvt_timer(true);
        // SAFETY: CPL0 APIC initialization via CPUID-verified x2APIC MSRs or HHDM-mapped xAPIC MMIO.
        unsafe {
            match self.mode {
                LocalApicMode::X2ApicMsr => {
                    let lo: u32;
                    let hi: u32;
                    core::arch::asm!(
                        "rdmsr",
                        in("ecx") X86_MSR_IA32_APIC_BASE,
                        out("eax") lo,
                        out("edx") hi,
                        options(nomem, nostack, preserves_flags)
                    );
                    let base = ((u64::from(hi) << 32) | u64::from(lo))
                        | X86_APIC_BASE_GLOBAL_ENABLE
                        | X86_APIC_BASE_X2APIC_ENABLE;
                    core::arch::asm!(
                        "wrmsr",
                        in("ecx") X86_MSR_IA32_APIC_BASE,
                        in("eax") base as u32,
                        in("edx") (base >> 32) as u32,
                        options(nomem, nostack, preserves_flags)
                    );
                    for (msr, val) in [
                        (X86_MSR_X2APIC_SVR, svr),
                        (X86_MSR_X2APIC_LVT_TIMER, lvt_masked),
                        (X86_MSR_X2APIC_TIMER_INIT, 0),
                    ] {
                        core::arch::asm!(
                            "wrmsr",
                            in("ecx") msr,
                            in("eax") val,
                            in("edx") 0u32,
                            options(nomem, nostack, preserves_flags)
                        );
                    }
                }
                LocalApicMode::XApicMmio { virt_base } => {
                    core::ptr::write_volatile((virt_base + 0xF0) as *mut u32, svr);
                    core::ptr::write_volatile((virt_base + 0x320) as *mut u32, lvt_masked);
                    core::ptr::write_volatile((virt_base + 0x380) as *mut u32, 0);
                }
            }
        }
    }

    /// Program Local APIC timer mode (`Disarmed`, hardware `Periodic`, or `TscDeadline`) on vector `0x20`.
    ///
    /// # Safety
    /// Must execute at CPL0 after `init_hardware()` with an interrupt gate installed on vector `0x20`.
    // ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
    #[allow(clippy::unnecessary_safety_comment)]
    #[cold]
    #[cfg(target_os = "none")]
    // SAFETY: Caller executes at CPL0 after `init_hardware()` with IDT vector `0x20` installed.
    pub unsafe fn configure_timer(&self, cfg: LapicTimerConfig) -> Result<(), KernelErrorCode> {
        let mut writes: [(u32, u64, u32); 3] = [(0, 0, 0); 3];
        let count: usize;
        let mut deadline = 0u64;
        match cfg {
            LapicTimerConfig::Disarmed => {
                writes[0] = (
                    X86_MSR_X2APIC_LVT_TIMER,
                    0x320,
                    u32::from(LAPIC_TIMER_VECTOR) | LAPIC_LVT_MASKED,
                );
                writes[1] = (X86_MSR_X2APIC_TIMER_INIT, 0x380, 0);
                count = 2;
            }
            LapicTimerConfig::Periodic {
                initial_count,
                divide_cfg,
            } => {
                writes[0] = (X86_MSR_X2APIC_TIMER_DIV, 0x3E0, divide_cfg);
                writes[1] = (
                    X86_MSR_X2APIC_LVT_TIMER,
                    0x320,
                    u32::from(LAPIC_TIMER_VECTOR) | LAPIC_LVT_TIMER_PERIODIC,
                );
                writes[2] = (X86_MSR_X2APIC_TIMER_INIT, 0x380, initial_count.max(1));
                count = 3;
            }
            LapicTimerConfig::TscDeadline { target_tsc } => {
                if !self.tsc_deadline_supported || target_tsc == 0 {
                    return Err(KernelErrorCode::Unsupported);
                }
                writes[0] = (
                    X86_MSR_X2APIC_LVT_TIMER,
                    0x320,
                    u32::from(LAPIC_TIMER_VECTOR) | LAPIC_LVT_TIMER_TSC_DEADLINE,
                );
                count = 1;
                deadline = target_tsc;
            }
        }
        // SAFETY: CPL0 APIC timer register programming via validated x2APIC MSR or HHDM xAPIC MMIO.
        unsafe {
            for &(msr, off, val) in &writes[..count] {
                match self.mode {
                    LocalApicMode::X2ApicMsr => {
                        core::arch::asm!(
                            "wrmsr",
                            in("ecx") msr,
                            in("eax") val,
                            in("edx") 0u32,
                            options(nomem, nostack, preserves_flags)
                        );
                    }
                    LocalApicMode::XApicMmio { virt_base } => {
                        core::ptr::write_volatile((virt_base + off) as *mut u32, val);
                    }
                }
            }
            if deadline != 0 {
                core::arch::asm!(
                    "lfence",
                    "wrmsr",
                    in("ecx") X86_MSR_IA32_TSC_DEADLINE,
                    in("eax") deadline as u32,
                    in("edx") (deadline >> 32) as u32,
                    options(nomem, nostack, preserves_flags)
                );
            }
        }
        Ok(())
    }

    /// Arm a one-shot absolute `TSC-Deadline` timer interrupt via `IA32_TSC_DEADLINE`.
    ///
    /// # Safety
    /// Must execute at CPL0 after `init_hardware()` on a CPU with `has_tsc_deadline() == true`.
    #[cfg(target_os = "none")]
    pub unsafe fn arm_tsc_deadline(&self, target_tsc: u64) -> Result<(), KernelErrorCode> {
        if !self.tsc_deadline_supported || target_tsc == 0 {
            return Err(KernelErrorCode::Unsupported);
        }
        // SAFETY: `IA32_TSC_DEADLINE` MSR write after LVT Timer deadline mode activation.
        unsafe {
            core::arch::asm!(
                "lfence",
                "wrmsr",
                in("ecx") X86_MSR_IA32_TSC_DEADLINE,
                in("eax") target_tsc as u32,
                in("edx") (target_tsc >> 32) as u32,
                options(nomem, nostack, preserves_flags)
            );
        }
        Ok(())
    }

    /// Signal End-Of-Interrupt to Local APIC (x2APIC MSR or xAPIC MMIO).
    ///
    /// # Safety
    /// Must execute at CPL0 with valid mapped APIC registers.
    pub unsafe fn send_eoi(&self) {
        // SAFETY: Writing 0 to x2APIC EOI MSR or xAPIC EOI MMIO (`base + 0xB0`) acknowledges IRQ.
        unsafe {
            match self.mode {
                LocalApicMode::X2ApicMsr => {
                    #[cfg(target_os = "none")]
                    core::arch::asm!(
                        "wrmsr",
                        in("ecx") X86_MSR_X2APIC_EOI,
                        in("eax") 0u32,
                        in("edx") 0u32,
                        options(nomem, nostack, preserves_flags)
                    );
                }
                LocalApicMode::XApicMmio { virt_base } => {
                    core::ptr::write_volatile((virt_base + 0xB0) as *mut u32, 0u32);
                }
            }
        }
    }

    /// Send a Fixed, INIT, or Startup (SIPI) IPI to `target_apic_id` (0 new `apic` unsafe tokens).
    ///
    /// # Safety
    /// Must execute at CPL0 with valid mapped APIC; for `Fixed(v)`, IDT vector `v` must be installed;
    /// for `Startup { vector_page }`, a validated AP trampoline must be staged at `vector_page << 12`.
    // ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
    #[allow(clippy::unnecessary_safety_comment)]
    // SAFETY: Caller guarantees CPL0 APIC mapping, installed IDT vector, or staged trampoline page.
    pub unsafe fn send_ipi(&self, target_apic_id: u32, kind: LapicIpiKind) {
        let Ok(icr_lo) = kind.encode_icr_lo() else {
            return;
        };
        // SAFETY: Issues validated IPI via x2APIC ICR MSR or HHDM-mapped xAPIC ICR registers at CPL0.
        unsafe {
            match self.mode {
                LocalApicMode::X2ApicMsr => {
                    #[cfg(target_os = "none")]
                    core::arch::asm!(
                        "mfence",
                        "wrmsr",
                        in("ecx") X86_MSR_X2APIC_ICR,
                        in("eax") icr_lo,
                        in("edx") target_apic_id,
                        options(nomem, nostack, preserves_flags)
                    );
                }
                LocalApicMode::XApicMmio { virt_base } => {
                    if target_apic_id >= 256 {
                        return;
                    }
                    let icr_lo_ptr = (virt_base + 0x300) as *mut u32;
                    for _ in 0..65_536u32 {
                        if (core::ptr::read_volatile(icr_lo_ptr) & LAPIC_ICR_DELIVERY_STATUS) == 0 {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                    core::ptr::write_volatile(
                        (virt_base + 0x310) as *mut u32,
                        target_apic_id << 24,
                    );
                    core::ptr::write_volatile(icr_lo_ptr, icr_lo);
                    for _ in 0..65_536u32 {
                        if (core::ptr::read_volatile(icr_lo_ptr) & LAPIC_ICR_DELIVERY_STATUS) == 0 {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                }
            }
        }
    }
}
