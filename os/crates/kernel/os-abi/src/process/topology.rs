//! Architecture-neutral heterogeneous multi-core topology ABI (`CpuCoreDesc`, `CoreTopologyTable`).
//!
//! Captures P-core / E-core / LP-E core classes, SMT sibling rank, L3 LLC cluster masks,
//! NUMA node masks, and normalized compute capacity (`capacity_1024`) with `O(1)` bitmask queries.

use crate::codec::{crc32c_abi, crc32c_update, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ABI_HW_TOPO_MAGIC, ABI_VERSION, KERN_ARCH_AARCH64, KERN_ARCH_RISCV64, KERN_ARCH_X86_64,
    KERN_HW_CAP_ALL,
};
use crate::error::KernelErrorCode;

/// Maximum logical CPUs represented in one 64-bit hardware topology table.
pub const MAX_TOPOLOGY_CPUS: usize = 64;
/// Maximum distinct LLC (last-level cache) clusters tracked in O(1) bitmasks.
pub const MAX_LLC_CLUSTERS: usize = 8;
/// Maximum distinct NUMA proximity domains tracked in O(1) bitmasks.
pub const MAX_NUMA_NODES: usize = 4;
/// Reference full P-core normalized compute capacity (fixed-point `1024 == 1.0`).
pub const FULL_CORE_CAPACITY_1024: u16 = 1024;

/// Heterogeneous processor core microarchitecture class (arch-neutral).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CpuCoreClass {
    #[default]
    Unknown = 0,
    Performance = 1,
    Efficiency = 2,
    LowPowerEfficiency = 3,
}

impl CpuCoreClass {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Unknown),
            1 => Some(Self::Performance),
            2 => Some(Self::Efficiency),
            3 => Some(Self::LowPowerEfficiency),
            _ => None,
        }
    }
}

/// Core descriptor flags.
pub const CPU_CORE_FLAG_ONLINE: u16 = 1 << 0;
pub const CPU_CORE_FLAG_HAS_HFI: u16 = 1 << 1;
pub const CPU_CORE_FLAG_HAS_WAITPKG: u16 = 1 << 2;
pub const CPU_CORE_FLAG_ALL: u16 = 0x0007;

/// 16-byte per-logical-CPU topology descriptor (4 cores per 64 B cache line).
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuCoreDesc {
    pub logical_id: u16,
    pub flags: u16,
    pub hw_cpu_id: u32,
    pub core_class: u8,
    pub smt_rank: u8,
    pub llc_cluster_id: u8,
    pub numa_node_id: u8,
    pub capacity_1024: u16,
    pub efficiency_1024: u16,
}

const _: () = {
    assert!(core::mem::size_of::<CpuCoreDesc>() == 16);
    assert!(core::mem::align_of::<CpuCoreDesc>() == 16);
};

impl CpuCoreDesc {
    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if (self.logical_id as usize) >= MAX_TOPOLOGY_CPUS
            || CpuCoreClass::from_u8(self.core_class).is_none()
            || (self.llc_cluster_id as usize) >= MAX_LLC_CLUSTERS
            || (self.numa_node_id as usize) >= MAX_NUMA_NODES
            || self.capacity_1024 == 0
            || self.capacity_1024 > FULL_CORE_CAPACITY_1024
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.flags & !CPU_CORE_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub const fn class(&self) -> CpuCoreClass {
        match CpuCoreClass::from_u8(self.core_class) {
            Some(c) => c,
            None => CpuCoreClass::Unknown,
        }
    }
}

/// Cache-line-aligned precomputed O(1) heterogeneous core topology table (zero heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct CoreTopologyTable<const MAX_CPUS: usize = 64> {
    online_mask: u64,
    p_core_mask: u64,
    e_core_mask: u64,
    lpe_core_mask: u64,
    primary_smt_mask: u64,
    llc_cluster_masks: [u64; MAX_LLC_CLUSTERS],
    numa_node_masks: [u64; MAX_NUMA_NODES],
    cores: [CpuCoreDesc; MAX_CPUS],
}

const _: () = {
    assert!(core::mem::align_of::<CoreTopologyTable<64>>() == 64);
};

impl<const MAX_CPUS: usize> Default for CoreTopologyTable<MAX_CPUS> {
    fn default() -> Self {
        Self::new()
    }
}

const EMPTY_CORE_DESC: CpuCoreDesc = CpuCoreDesc {
    logical_id: 0,
    flags: 0,
    hw_cpu_id: 0,
    core_class: 0,
    smt_rank: 0,
    llc_cluster_id: 0,
    numa_node_id: 0,
    capacity_1024: 0,
    efficiency_1024: 0,
};

const DEFAULT_CORE_DESC: CpuCoreDesc = CpuCoreDesc {
    capacity_1024: FULL_CORE_CAPACITY_1024,
    efficiency_1024: FULL_CORE_CAPACITY_1024,
    ..EMPTY_CORE_DESC
};

impl<const MAX_CPUS: usize> CoreTopologyTable<MAX_CPUS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cores: [DEFAULT_CORE_DESC; MAX_CPUS],
            ..Self::new_zeroed()
        }
    }

    /// All-zero `.bss` constructor (zero `.data`); call [`Self::init_symmetric`] before use.
    #[must_use]
    pub const fn new_zeroed() -> Self {
        assert!(MAX_CPUS > 0 && MAX_CPUS <= MAX_TOPOLOGY_CPUS);
        Self {
            online_mask: 0,
            p_core_mask: 0,
            e_core_mask: 0,
            lpe_core_mask: 0,
            primary_smt_mask: 0,
            llc_cluster_masks: [0u64; MAX_LLC_CLUSTERS],
            numa_node_masks: [0u64; MAX_NUMA_NODES],
            cores: [EMPTY_CORE_DESC; MAX_CPUS],
        }
    }

    /// Initialize `self` in place as a symmetric `count`-core P-core topology (zero stack copy).
    pub const fn init_symmetric(&mut self, count: usize) {
        let n = if count > MAX_CPUS { MAX_CPUS } else { count };
        let mask = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
        (self.online_mask, self.p_core_mask, self.primary_smt_mask) = (mask, mask, mask);
        (self.e_core_mask, self.lpe_core_mask) = (0, 0);
        self.llc_cluster_masks = [0u64; MAX_LLC_CLUSTERS];
        self.numa_node_masks = [0u64; MAX_NUMA_NODES];
        self.llc_cluster_masks[0] = mask;
        self.numa_node_masks[0] = mask;
        let mut i = 0usize;
        while i < n {
            self.cores[i] = CpuCoreDesc {
                logical_id: i as u16,
                flags: CPU_CORE_FLAG_ONLINE,
                hw_cpu_id: i as u32,
                core_class: CpuCoreClass::Performance as u8,
                ..DEFAULT_CORE_DESC
            };
            i += 1;
        }
    }

    /// Construct a symmetric multi-core topology where all `count` cores are full P-cores.
    #[must_use]
    pub const fn new_symmetric(count: usize) -> Self {
        let mut tbl = Self::new();
        tbl.init_symmetric(count);
        tbl
    }

    /// Register or update a logical CPU descriptor and refresh all precomputed bitmasks.
    #[cold]
    pub fn register_core(&mut self, desc: CpuCoreDesc) -> Result<(), KernelErrorCode> {
        desc.validate()?;
        let idx = usize::from(desc.logical_id);
        if idx >= MAX_CPUS {
            return Err(KernelErrorCode::InvalidField);
        }
        let bit = 1u64 << idx;
        let prev = self.cores[idx];
        self.online_mask &= !bit;
        self.p_core_mask &= !bit;
        self.e_core_mask &= !bit;
        self.lpe_core_mask &= !bit;
        self.primary_smt_mask &= !bit;
        self.llc_cluster_masks[usize::from(prev.llc_cluster_id) & (MAX_LLC_CLUSTERS - 1)] &= !bit;
        self.numa_node_masks[usize::from(prev.numa_node_id) & (MAX_NUMA_NODES - 1)] &= !bit;
        self.cores[idx] = desc;
        if (desc.flags & CPU_CORE_FLAG_ONLINE) != 0 {
            self.online_mask |= bit;
            match desc.class() {
                CpuCoreClass::Performance | CpuCoreClass::Unknown => self.p_core_mask |= bit,
                CpuCoreClass::Efficiency => self.e_core_mask |= bit,
                CpuCoreClass::LowPowerEfficiency => self.lpe_core_mask |= bit,
            }
            if desc.smt_rank == 0 {
                self.primary_smt_mask |= bit;
            }
            self.llc_cluster_masks[usize::from(desc.llc_cluster_id)] |= bit;
            self.numa_node_masks[usize::from(desc.numa_node_id)] |= bit;
        }
        Ok(())
    }

    #[inline(always)]
    #[must_use]
    pub const fn online_mask(&self) -> u64 {
        self.online_mask
    }
    #[inline(always)]
    #[must_use]
    pub const fn p_core_mask(&self) -> u64 {
        self.p_core_mask
    }
    #[inline(always)]
    #[must_use]
    pub const fn e_core_mask(&self) -> u64 {
        self.e_core_mask
    }
    #[inline(always)]
    #[must_use]
    pub const fn lpe_core_mask(&self) -> u64 {
        self.lpe_core_mask
    }
    #[inline(always)]
    #[must_use]
    pub const fn primary_smt_mask(&self) -> u64 {
        self.primary_smt_mask
    }
    #[inline(always)]
    #[must_use]
    pub const fn llc_cluster_mask(&self, cluster_id: u8) -> u64 {
        let idx = cluster_id as usize;
        if idx < MAX_LLC_CLUSTERS {
            self.llc_cluster_masks[idx]
        } else {
            0
        }
    }
    #[inline(always)]
    #[must_use]
    pub const fn numa_node_mask(&self, node_id: u8) -> u64 {
        let idx = node_id as usize;
        if idx < MAX_NUMA_NODES {
            self.numa_node_masks[idx]
        } else {
            0
        }
    }
    #[inline(always)]
    #[must_use]
    pub const fn core(&self, cpu_id: u16) -> Option<&CpuCoreDesc> {
        let idx = cpu_id as usize;
        if idx < MAX_CPUS && ((self.online_mask >> idx) & 1) != 0 {
            Some(&self.cores[idx])
        } else {
            None
        }
    }
    #[inline(always)]
    #[must_use]
    pub const fn core_capacity_1024(&self, cpu_id: u16) -> u16 {
        let idx = cpu_id as usize;
        if idx < MAX_CPUS && ((self.online_mask >> idx) & 1) != 0 {
            self.cores[idx].capacity_1024
        } else {
            FULL_CORE_CAPACITY_1024
        }
    }
    #[inline(always)]
    #[must_use]
    pub const fn llc_cluster_of(&self, cpu_id: u16) -> u8 {
        let idx = cpu_id as usize;
        if idx < MAX_CPUS {
            self.cores[idx].llc_cluster_id
        } else {
            0
        }
    }
    #[inline(always)]
    #[must_use]
    pub const fn is_heterogeneous(&self) -> bool {
        (self.e_core_mask | self.lpe_core_mask) != 0 && self.p_core_mask != 0
    }
}

/// 64 B hardware topology descriptor (reuses prior reserved bytes for hybrid P/E/LP-E counts).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwTopologyDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub arch_id: u16,
    pub cpu_count: u16,
    pub p_core_count: u16,
    pub hw_caps_flags: u32,
    pub base_freq_khz: u64,
    pub total_ram_bytes: u64,
    pub iommu_count: u16,
    pub e_core_count: u16,
    pub lpe_core_count: u16,
    pub llc_cluster_count: u8,
    pub numa_node_count: u8,
    pub crc32c: u32,
    pub reserved0: u32,
    pub cpu_table_phys: u64,
    pub reserved1: u64,
}

const _: () = {
    assert!(core::mem::size_of::<HwTopologyDesc>() == 64);
    assert!(core::mem::align_of::<HwTopologyDesc>() == 8);
    assert!(core::mem::offset_of!(HwTopologyDesc, crc32c) == 40);
};

impl HwTopologyDesc {
    #[must_use]
    const fn encode_raw_unsealed(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.arch_id.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.cpu_count.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.p_core_count.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.hw_caps_flags.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.base_freq_khz.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.total_ram_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.iommu_count.to_le_bytes());
        let _ = write_bytes(&mut out, 34, &self.e_core_count.to_le_bytes());
        let _ = write_bytes(&mut out, 36, &self.lpe_core_count.to_le_bytes());
        let _ = write_bytes(
            &mut out,
            38,
            &[self.llc_cluster_count, self.numa_node_count],
        );
        let _ = write_bytes(&mut out, 44, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.cpu_table_phys.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved1.to_le_bytes());
        out
    }

    #[inline]
    const fn compute_crc(raw: &[u8; 64]) -> u32 {
        let (head, rest) = raw.split_at(40);
        crc32c_update(crc32c_abi(head), rest.split_at(4).1)
    }

    #[must_use]
    pub const fn seal(mut self) -> Self {
        let raw = self.encode_raw_unsealed();
        self.crc32c = Self::compute_crc(&raw);
        self
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = self.encode_raw_unsealed();
        let crc = Self::compute_crc(&out);
        let _ = write_bytes(&mut out, 40, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            arch_id: read_u16_le(buf, 6),
            cpu_count: read_u16_le(buf, 8),
            p_core_count: read_u16_le(buf, 10),
            hw_caps_flags: read_u32_le(buf, 12),
            base_freq_khz: read_u64_le(buf, 16),
            total_ram_bytes: read_u64_le(buf, 24),
            iommu_count: read_u16_le(buf, 32),
            e_core_count: read_u16_le(buf, 34),
            lpe_core_count: read_u16_le(buf, 36),
            llc_cluster_count: buf[38],
            numa_node_count: buf[39],
            crc32c: read_u32_le(buf, 40),
            reserved0: read_u32_le(buf, 44),
            cpu_table_phys: read_u64_le(buf, 48),
            reserved1: read_u64_le(buf, 56),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_HW_TOPO_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        let valid_arch = matches!(
            self.arch_id,
            KERN_ARCH_X86_64 | KERN_ARCH_AARCH64 | KERN_ARCH_RISCV64
        );
        let hybrid_sum = u32::from(self.p_core_count)
            + u32::from(self.e_core_count)
            + u32::from(self.lpe_core_count);
        if !valid_arch
            || self.cpu_count == 0
            || hybrid_sum > u32::from(self.cpu_count)
            || self.base_freq_khz == 0
            || self.total_ram_bytes == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.hw_caps_flags & !KERN_HW_CAP_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if Self::compute_crc(&self.encode_raw_unsealed()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

// ── Consolidated Submodule: `boot` ─────────────────────────────────────
/// Strict V2 boot handoff, memory map, boot ring/CNode descriptors, hardware topology,
/// and firmware attestation descriptors (CRC32C sealed, zero-trust validation).
pub mod boot {
    use crate::codec::{
        Crc32cHasher, crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes,
    };
    use crate::constants::{
        KERN_MEM_TYPE_ACPI_RECLAIM, KERN_MEM_TYPE_FW_RESERVED, KERN_MEM_TYPE_KERNEL_IMAGE,
        KERN_MEM_TYPE_MMIO, KERN_MEM_TYPE_RESERVED, KERN_MEM_TYPE_USABLE,
    };
    use crate::error::KernelErrorCode;

    /// 48 B memory-map entry.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MemoryMapEntry {
        pub base_phys: u64,
        pub len_bytes: u64,
        pub mem_type: u8,
        pub flags: u8,
        pub reserved0: u16,
        pub entry_crc32c: u32,
        pub reserved1: [u8; 24],
    }

    const _: () = {
        assert!(core::mem::size_of::<MemoryMapEntry>() == 48);
        assert!(core::mem::align_of::<MemoryMapEntry>() == 8);
    };

    impl MemoryMapEntry {
        #[inline]
        const fn compute_crc(&self) -> u32 {
            let mut h = Crc32cHasher::new();
            h.write_u64(self.base_phys);
            h.write_u64(self.len_bytes);
            h.write_u8_u8_u16(self.mem_type, self.flags, self.reserved0);
            h.finish()
        }

        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 48] {
            let mut out = [0u8; 48];
            let _ = write_bytes(&mut out, 0, &self.base_phys.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.len_bytes.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &[self.mem_type, self.flags]);
            let _ = write_bytes(&mut out, 18, &self.reserved0.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.reserved1);
            let crc = self.compute_crc();
            let _ = write_bytes(&mut out, 20, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 48]) -> Self {
            let mut reserved1 = [0u8; 24];
            let _ = write_bytes(&mut reserved1, 0, &buf[24..48]);
            Self {
                base_phys: read_u64_le(buf, 0),
                len_bytes: read_u64_le(buf, 8),
                mem_type: *buf.get(16).unwrap_or(&0),
                flags: *buf.get(17).unwrap_or(&0),
                reserved0: read_u16_le(buf, 18),
                entry_crc32c: read_u32_le(buf, 20),
                reserved1,
            }
        }

        #[cold]
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.base_phys == 0 || self.len_bytes == 0 || self.flags != 0 || self.reserved0 != 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.base_phys.checked_add(self.len_bytes).is_none() {
                return Err(KernelErrorCode::InvalidLength);
            }
            if !matches!(
                self.mem_type,
                KERN_MEM_TYPE_USABLE
                    | KERN_MEM_TYPE_RESERVED
                    | KERN_MEM_TYPE_ACPI_RECLAIM
                    | KERN_MEM_TYPE_KERNEL_IMAGE
                    | KERN_MEM_TYPE_MMIO
                    | KERN_MEM_TYPE_FW_RESERVED
            ) {
                return Err(KernelErrorCode::InvalidField);
            }
            let r = &self.reserved1;
            let nonzero_r = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]])
                | u64::from_le_bytes([r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]])
                | u64::from_le_bytes([r[16], r[17], r[18], r[19], r[20], r[21], r[22], r[23]]);
            if nonzero_r != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if self.compute_crc() != self.entry_crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 32 B boot ring table descriptor.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BootRingTable {
        pub ring_table_phys: u64,
        pub ring_count: u16,
        pub slot_bytes: u16,
        pub flags: u16,
        pub reserved0: u16,
        pub crc32c: u32,
        pub reserved_pad0: u32,
        pub reserved1: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<BootRingTable>() == 32);
        assert!(core::mem::align_of::<BootRingTable>() == 8);
        assert!(core::mem::offset_of!(BootRingTable, crc32c) == 16);
    };

    impl BootRingTable {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 32] {
            let mut out = [0u8; 32];
            let _ = write_bytes(&mut out, 0, &self.ring_table_phys.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.ring_count.to_le_bytes());
            let _ = write_bytes(&mut out, 10, &self.slot_bytes.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 14, &self.reserved0.to_le_bytes());
            let _ = write_bytes(&mut out, 20, &self.reserved_pad0.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.reserved1.to_le_bytes());
            let crc = crc32c_abi(&out[..16]);
            let _ = write_bytes(&mut out, 16, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
            Self {
                ring_table_phys: read_u64_le(buf, 0),
                ring_count: read_u16_le(buf, 8),
                slot_bytes: read_u16_le(buf, 10),
                flags: read_u16_le(buf, 12),
                reserved0: read_u16_le(buf, 14),
                crc32c: read_u32_le(buf, 16),
                reserved_pad0: read_u32_le(buf, 20),
                reserved1: read_u64_le(buf, 24),
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.ring_table_phys == 0 || self.ring_count == 0 || self.ring_count > 64 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.slot_bytes < 32 || !self.slot_bytes.is_power_of_two() {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.flags != 0
                || self.reserved0 != 0
                || self.reserved_pad0 != 0
                || self.reserved1 != 0
            {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..16]) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }

    /// 32 B boot root CNode descriptor.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BootCNodeDesc {
        pub root_cnode_phys: u64,
        pub radix_bits: u8,
        pub guard_bits: u8,
        pub reserved0: u16,
        pub slot_count: u32,
        pub flags: u16,
        pub reserved1: u16,
        pub crc32c: u32,
        pub reserved2: u64,
    }

    const _: () = {
        assert!(core::mem::size_of::<BootCNodeDesc>() == 32);
        assert!(core::mem::align_of::<BootCNodeDesc>() == 8);
        assert!(core::mem::offset_of!(BootCNodeDesc, crc32c) == 20);
    };

    impl BootCNodeDesc {
        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 32] {
            let mut out = [0u8; 32];
            let _ = write_bytes(&mut out, 0, &self.root_cnode_phys.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &[self.radix_bits, self.guard_bits]);
            let _ = write_bytes(&mut out, 10, &self.reserved0.to_le_bytes());
            let _ = write_bytes(&mut out, 12, &self.slot_count.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 18, &self.reserved1.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.reserved2.to_le_bytes());
            let crc = crc32c_abi(&out[..20]);
            let _ = write_bytes(&mut out, 20, &crc.to_le_bytes());
            out
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
            Self {
                root_cnode_phys: read_u64_le(buf, 0),
                radix_bits: *buf.get(8).unwrap_or(&0),
                guard_bits: *buf.get(9).unwrap_or(&0),
                reserved0: read_u16_le(buf, 10),
                slot_count: read_u32_le(buf, 12),
                flags: read_u16_le(buf, 16),
                reserved1: read_u16_le(buf, 18),
                crc32c: read_u32_le(buf, 20),
                reserved2: read_u64_le(buf, 24),
            }
        }

        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.root_cnode_phys == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.radix_bits == 0 || self.radix_bits > 16 || self.guard_bits > 32 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.slot_count < 2 || self.slot_count > 65_536 || !self.slot_count.is_power_of_two()
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.flags != 0 || self.reserved0 != 0 || self.reserved1 != 0 || self.reserved2 != 0
            {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            let bytes = self.to_le_bytes();
            if crc32c_abi(&bytes[..20]) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }
}
