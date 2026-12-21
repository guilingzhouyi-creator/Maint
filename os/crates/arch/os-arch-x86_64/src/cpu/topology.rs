//! x86_64 heterogeneous P-core / E-core / LP-E / SMT / LLC / NUMA hardware topology discovery
//! (`CPUID.1AH`, `CPUID.1FH` / `0x0B`, `CPUID.06H`, `#![no_std]`, ZERO `unsafe`).

use os_abi::constants::{
    ABI_HW_TOPO_MAGIC, ABI_VERSION, KERN_ARCH_X86_64, KERN_HW_CAP_HFI, KERN_HW_CAP_HYBRID,
};
use os_abi::error::KernelErrorCode;
use os_abi::topology::{
    CPU_CORE_FLAG_HAS_HFI, CPU_CORE_FLAG_HAS_WAITPKG, CPU_CORE_FLAG_ONLINE, CoreTopologyTable,
    CpuCoreClass, CpuCoreDescV2, FULL_CORE_CAPACITY_1024, HwTopologyDescV2, MAX_LLC_CLUSTERS,
    MAX_NUMA_NODES, MAX_TOPOLOGY_CPUS,
};

use super::features::CpuFeatures;

/// Intel `CPUID.1AH:EAX[31:24]` core type byte for Performance (Golden/Raptor/Lion Cove) cores.
pub const CPUID_CORE_TYPE_P_CORE: u8 = 0x40;
/// Intel `CPUID.1AH:EAX[31:24]` core type byte for Efficiency (Gracemont/Crestmont/Skymont) cores.
pub const CPUID_CORE_TYPE_E_CORE: u8 = 0x20;
/// Synthetic / explicit LP-E island core type marker for deterministic SoC island builders.
pub const CPUID_CORE_TYPE_LPE_CORE: u8 = 0x10;

/// Raw per-CPU `CPUID` topology sample collected on BSP / each AP during SMP bring-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuLeafSample {
    pub logical_id: u16,
    pub x2apic_id: u32,
    pub core_type_byte: u8,
    pub smt_shift: u8,
    pub core_shift: u8,
    pub llc_shift: u8,
    pub numa_node_id: u8,
    pub low_power_island: bool,
    pub has_hfi: bool,
    pub has_waitpkg: bool,
    pub capacity_override: u16,
    pub efficiency_override: u16,
}

/// Map x86_64 `CPUID.1AH` core type byte + island flag to arch-neutral `(CpuCoreClass, capacity_1024, efficiency_1024)`.
#[inline]
#[must_use]
pub const fn classify_core_type(
    core_type_byte: u8,
    low_power_island: bool,
) -> (CpuCoreClass, u16, u16) {
    match core_type_byte {
        CPUID_CORE_TYPE_P_CORE => (CpuCoreClass::Performance, FULL_CORE_CAPACITY_1024, 700),
        CPUID_CORE_TYPE_E_CORE if low_power_island => (CpuCoreClass::LowPowerEfficiency, 384, 1024),
        CPUID_CORE_TYPE_E_CORE => (CpuCoreClass::Efficiency, 576, 920),
        CPUID_CORE_TYPE_LPE_CORE => (CpuCoreClass::LowPowerEfficiency, 384, 1024),
        _ => (
            CpuCoreClass::Performance,
            FULL_CORE_CAPACITY_1024,
            FULL_CORE_CAPACITY_1024,
        ),
    }
}

#[cold]
#[cfg(all(target_arch = "x86_64", not(miri)))]
fn fill_cpuid_topology(features: CpuFeatures, sample: &mut CpuLeafSample) {
    let max_leaf = core::arch::x86_64::__cpuid(0).eax;
    let topo_leaf = if max_leaf >= 0x1F {
        0x1F
    } else if max_leaf >= 0x0B {
        0x0B
    } else {
        0
    };
    if topo_leaf != 0 {
        let mut sub = 0u32;
        while sub < 8 {
            let res = core::arch::x86_64::__cpuid_count(topo_leaf, sub);
            let level_type = (res.ecx >> 8) & 0xFF;
            if level_type == 0 {
                break;
            }
            let shift = (res.eax & 0x1F) as u8;
            sample.x2apic_id = res.edx;
            match level_type {
                1 => sample.smt_shift = shift,
                2 => sample.core_shift = shift,
                _ => sample.llc_shift = shift,
            }
            sub += 1;
        }
        if sample.llc_shift == 0 {
            sample.llc_shift = sample.core_shift.max(sample.smt_shift);
        }
    } else if max_leaf >= 1 {
        let leaf1 = core::arch::x86_64::__cpuid(1);
        sample.x2apic_id = (leaf1.ebx >> 24) & 0xFF;
    }
    if max_leaf >= 0x1A && features.has_hybrid() {
        let leaf1a = core::arch::x86_64::__cpuid(0x1A);
        sample.core_type_byte = ((leaf1a.eax >> 24) & 0xFF) as u8;
    }
}

#[cfg(not(all(target_arch = "x86_64", not(miri))))]
fn fill_cpuid_topology(_features: CpuFeatures, _sample: &mut CpuLeafSample) {}

/// Probe the currently executing CPU's `CPUID.1FH` (fallback `0x0B`), `1AH`, and `06H` leaves.
#[cold]
#[must_use]
pub fn probe_current_cpu_leaf(logical_id: u16) -> CpuLeafSample {
    let features = CpuFeatures::detect();
    let mut sample = CpuLeafSample {
        logical_id,
        has_hfi: features.has_hfi(),
        has_waitpkg: features.has_waitpkg(),
        ..CpuLeafSample::default()
    };
    fill_cpuid_topology(features, &mut sample);
    sample
}

/// Build an arch-neutral `CoreTopologyTable<64>` deterministically from collected `CpuLeafSample`s.
pub fn build_hybrid_topology_from_samples(
    samples: &[CpuLeafSample],
) -> Result<CoreTopologyTable<64>, KernelErrorCode> {
    if samples.is_empty() || samples.len() > MAX_TOPOLOGY_CPUS {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut table: CoreTopologyTable<64> = CoreTopologyTable::new();
    let mut seen_llc_tags = [u32::MAX; MAX_LLC_CLUSTERS];
    let mut llc_count = 0usize;

    for s in samples {
        if usize::from(s.logical_id) >= MAX_TOPOLOGY_CPUS {
            return Err(KernelErrorCode::InvalidField);
        }
        let (class, default_cap, default_eff) =
            classify_core_type(s.core_type_byte, s.low_power_island);
        let smt_shift = s.smt_shift.min(15);
        let smt_mask = if smt_shift == 0 {
            0
        } else {
            (1u32 << smt_shift) - 1
        };
        let smt_rank = (s.x2apic_id & smt_mask).min(255) as u8;

        let llc_shift = s.llc_shift.min(31);
        let raw_llc_tag = s.x2apic_id >> llc_shift;
        let mut llc_id = 0u8;
        let mut found = false;
        let mut idx = 0usize;
        while idx < llc_count {
            if seen_llc_tags[idx] == raw_llc_tag {
                llc_id = idx as u8;
                found = true;
                break;
            }
            idx += 1;
        }
        if !found {
            if llc_count < MAX_LLC_CLUSTERS {
                seen_llc_tags[llc_count] = raw_llc_tag;
                llc_id = llc_count as u8;
                llc_count += 1;
            } else {
                llc_id = (raw_llc_tag as usize % MAX_LLC_CLUSTERS) as u8;
            }
        }

        let numa_id = (usize::from(s.numa_node_id) % MAX_NUMA_NODES) as u8;
        let mut flags = CPU_CORE_FLAG_ONLINE;
        if s.has_hfi {
            flags |= CPU_CORE_FLAG_HAS_HFI;
        }
        if s.has_waitpkg {
            flags |= CPU_CORE_FLAG_HAS_WAITPKG;
        }
        let capacity_1024 = if s.capacity_override > 0 {
            s.capacity_override.min(FULL_CORE_CAPACITY_1024)
        } else {
            default_cap
        };
        let efficiency_1024 = if s.efficiency_override > 0 {
            s.efficiency_override.min(FULL_CORE_CAPACITY_1024)
        } else {
            default_eff
        };

        table.register_core(CpuCoreDescV2 {
            logical_id: s.logical_id,
            flags,
            hw_cpu_id: s.x2apic_id,
            core_class: class as u8,
            smt_rank,
            llc_cluster_id: llc_id,
            numa_node_id: numa_id,
            capacity_1024,
            efficiency_1024,
        })?;
    }
    Ok(table)
}

/// Probe the current CPU and construct a valid 1-CPU topology table (safe on BSP and host tests).
#[must_use]
pub fn detect_current_topology_single_cpu() -> CoreTopologyTable<64> {
    let sample = probe_current_cpu_leaf(0);
    build_hybrid_topology_from_samples(&[sample])
        .unwrap_or_else(|_| CoreTopologyTable::new_symmetric(1))
}

/// Produce a sealed 64 B `HwTopologyDescV2` header summarizing `table` for boot handoff / syscall query.
#[must_use]
pub fn summarize_hw_topology(
    table: &CoreTopologyTable<64>,
    base_freq_khz: u64,
    total_ram_bytes: u64,
    iommu_count: u16,
    base_hw_caps: u32,
    cpu_table_phys: u64,
) -> HwTopologyDescV2 {
    let cpu_count = (table.online_mask().count_ones() as u16).max(1);
    let p_core_count = table.p_core_mask().count_ones() as u16;
    let e_core_count = table.e_core_mask().count_ones() as u16;
    let lpe_core_count = table.lpe_core_mask().count_ones() as u16;

    let mut llc_cluster_count = 0u8;
    let mut c = 0u8;
    while (c as usize) < MAX_LLC_CLUSTERS {
        if table.llc_cluster_mask(c) != 0 {
            llc_cluster_count = llc_cluster_count.saturating_add(1);
        }
        c += 1;
    }
    let mut numa_node_count = 0u8;
    let mut n = 0u8;
    while (n as usize) < MAX_NUMA_NODES {
        if table.numa_node_mask(n) != 0 {
            numa_node_count = numa_node_count.saturating_add(1);
        }
        n += 1;
    }
    let mut hw_caps_flags = base_hw_caps;
    if table.is_heterogeneous() {
        hw_caps_flags |= KERN_HW_CAP_HYBRID;
    }
    if let Some(bsp) = table.core(0)
        && (bsp.flags & CPU_CORE_FLAG_HAS_HFI) != 0
    {
        hw_caps_flags |= KERN_HW_CAP_HFI;
    }

    HwTopologyDescV2 {
        magic: ABI_HW_TOPO_MAGIC,
        abi_version: ABI_VERSION,
        arch_id: KERN_ARCH_X86_64,
        cpu_count,
        p_core_count,
        hw_caps_flags,
        base_freq_khz: base_freq_khz.max(1),
        total_ram_bytes: total_ram_bytes.max(4096),
        iommu_count,
        e_core_count,
        lpe_core_count,
        llc_cluster_count: llc_cluster_count.max(1),
        numa_node_count: numa_node_count.max(1),
        crc32c: 0,
        reserved0: 0,
        cpu_table_phys,
        reserved1: 0,
    }
    .seal()
}
