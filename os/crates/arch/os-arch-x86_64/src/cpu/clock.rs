//! Zero-unsafe x86_64 `CPUID` clock discovery (`0x4000_0010` / `0x15` / `0x16`) and
//! deterministic LAPIC / `TSC-Deadline` quantum calibration (`0` unsafe, `#![no_std]`).

use super::CpuFeatures;

/// Default conservative TSC frequency fallback (`2 GHz`) if CPUID reports `0 kHz`.
pub const DEFAULT_FALLBACK_TSC_KHZ: u32 = 2_000_000;
/// Default x86 hypervisor / QEMU TCG LAPIC bus clock (`1 GHz`, divided by 16 -> `62.5 MHz`).
pub const DEFAULT_FALLBACK_APIC_BUS_KHZ: u32 = 1_000_000;
/// Default LAPIC timer divisor used with [`crate::apic::LAPIC_DIVIDE_BY_16`].
pub const LAPIC_TIMER_DIVISOR_16: u64 = 16;

/// Hardware clock frequencies discovered from architectural and hypervisor `CPUID` leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuClockInfo {
    pub hypervisor_present: bool,
    pub invariant_tsc: bool,
    pub tsc_khz: u32,
    pub apic_bus_khz: u32,
}

/// Calibrated timer parameters for one Ring 0 preemption tick quantum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerQuantumConfig {
    pub use_tsc_deadline: bool,
    pub tsc_delta: u64,
    pub lapic_periodic_init: u32,
}

impl CpuClockInfo {
    /// Query `CPUID` timing leaves (`0x4000_0010`, `0x15`, `0x16`) with zero `unsafe`.
    #[cold]
    #[must_use]
    pub fn detect(features: CpuFeatures) -> Self {
        let mut info = Self {
            hypervisor_present: false,
            invariant_tsc: features.has_invariant_tsc(),
            tsc_khz: 0,
            apic_bus_khz: 0,
        };
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            let max_leaf = CpuFeatures::cpuid_leaf(0, 0).0 as u32;
            if max_leaf >= 1 && ((CpuFeatures::cpuid_leaf(1, 0).1 as u32) & (1 << 31)) != 0 {
                info.hypervisor_present = true;
                if (CpuFeatures::cpuid_leaf(0x4000_0000, 0).0 as u32) >= 0x4000_0010 {
                    let ab = CpuFeatures::cpuid_leaf(0x4000_0010, 0).0;
                    info.tsc_khz = ab as u32;
                    info.apic_bus_khz = (ab >> 32) as u32;
                }
            }
            if info.tsc_khz == 0 && max_leaf >= 0x15 {
                let (ab, cd) = CpuFeatures::cpuid_leaf(0x15, 0);
                let (eax, ebx, ecx) = (ab as u32, (ab >> 32) as u32, cd as u32);
                if eax != 0 && ebx != 0 && ecx != 0 {
                    let khz = (u64::from(ecx) * u64::from(ebx)) / (u64::from(eax) * 1000);
                    if khz != 0 && (khz >> 32) == 0 {
                        info.tsc_khz = khz as u32;
                    }
                }
            }
            if info.tsc_khz == 0 && max_leaf >= 0x16 {
                let base_mhz = (CpuFeatures::cpuid_leaf(0x16, 0).0 as u32) & 0xFFFF;
                if base_mhz != 0 {
                    info.tsc_khz = base_mhz * 1000;
                }
            }
        }
        info
    }

    /// Derive bounded `TSC-Deadline` delta and LAPIC periodic initial count (`div 16`) for `quantum_ms`.
    ///
    /// Selects one-shot `TSC-Deadline` ONLY when CPUID confirms `TSC_DEADLINE`, `INVARIANT_TSC`,
    /// AND a calibrated non-zero `tsc_khz`; otherwise selects LAPIC Periodic Timer (`div 16`),
    /// which runs deterministically on both real xAPIC/x2APIC hardware and QEMU TCG.
    #[must_use]
    pub const fn compute_quantum(
        &self,
        features: CpuFeatures,
        quantum_ms: u32,
    ) -> TimerQuantumConfig {
        let ms = if quantum_ms == 0 { 1 } else { quantum_ms };
        let eff_tsc_khz = if self.tsc_khz != 0 {
            self.tsc_khz
        } else {
            DEFAULT_FALLBACK_TSC_KHZ
        };
        let eff_apic_khz = if self.apic_bus_khz != 0 {
            self.apic_bus_khz
        } else {
            DEFAULT_FALLBACK_APIC_BUS_KHZ
        };
        let raw_tsc = (eff_tsc_khz as u64) * (ms as u64);
        let tsc_delta = if raw_tsc < 500_000 {
            500_000
        } else if raw_tsc > 200_000_000 {
            200_000_000
        } else {
            raw_tsc
        };
        let raw_apic = ((eff_apic_khz as u64) * (ms as u64)) / LAPIC_TIMER_DIVISOR_16;
        let lapic_periodic_init = if raw_apic < 10_000 {
            10_000
        } else if raw_apic > 100_000_000 {
            100_000_000
        } else {
            raw_apic as u32
        };
        let use_tsc_deadline =
            features.has_tsc_deadline() && self.invariant_tsc && self.tsc_khz != 0;
        TimerQuantumConfig {
            use_tsc_deadline,
            tsc_delta,
            lapic_periodic_init,
        }
    }
}
