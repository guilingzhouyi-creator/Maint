//! Static zero-alloc ACPI `MADT` (incl. x2APIC Type 9), `MCFG`, `DMAR`, and `SRAT` table parsers (zero unsafe).

use os_abi::boot_handoff::validate_acpi_sdt_table;
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
use os_abi::constants::{
    ACPI_SDT_HEADER_BYTES, ACPI_SIG_DMAR, ACPI_SIG_MADT, ACPI_SIG_MCFG, ACPI_SIG_SRAT,
};
use os_abi::error::KernelErrorCode;

/// Parsed ACPI `APIC` (MADT) interrupt controller topology (supports both xAPIC Type 0 and x2APIC Type 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MadtInfo {
    pub lapic_phys_base: u64,
    pub ioapic_phys_base: Option<u64>,
    pub ioapic_gsi_base: u32,
    pub lapic_ids: [u32; 64],
    pub lapic_count: usize,
    pub x2apic_present: bool,
}

/// Parse an ACPI `MADT` (`"APIC"`) table after strict SDT checksum & signature verification.
#[cold]
pub fn parse_madt(raw: &[u8]) -> Result<MadtInfo, KernelErrorCode> {
    validate_acpi_sdt_table(raw, ACPI_SIG_MADT)?;
    if raw.len() < ACPI_SDT_HEADER_BYTES + 8 {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut info = MadtInfo {
        lapic_phys_base: u64::from(read_u32_le(raw, ACPI_SDT_HEADER_BYTES)),
        ioapic_phys_base: None,
        ioapic_gsi_base: 0,
        lapic_ids: [0; 64],
        lapic_count: 0,
        x2apic_present: false,
    };
    let mut off = ACPI_SDT_HEADER_BYTES + 8;
    while off + 2 <= raw.len() {
        let rec_type = raw[off];
        let rec_len = usize::from(raw[off + 1]);
        if rec_len < 2 || off + rec_len > raw.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        match rec_type {
            0 if rec_len >= 8 => {
                let apic_id = u32::from(raw[off + 3]);
                let flags = read_u32_le(raw, off + 4);
                if (flags & 1) != 0 && info.lapic_count < info.lapic_ids.len() {
                    info.lapic_ids[info.lapic_count] = apic_id;
                    info.lapic_count += 1;
                }
            }
            1 if rec_len >= 12 && info.ioapic_phys_base.is_none() => {
                info.ioapic_phys_base = Some(u64::from(read_u32_le(raw, off + 4)));
                info.ioapic_gsi_base = read_u32_le(raw, off + 8);
            }
            5 if rec_len >= 12 => {
                info.lapic_phys_base = read_u64_le(raw, off + 4);
            }
            9 if rec_len >= 16 => {
                let x2apic_id = read_u32_le(raw, off + 4);
                let flags = read_u32_le(raw, off + 8);
                if (flags & 1) != 0 && info.lapic_count < info.lapic_ids.len() {
                    info.lapic_ids[info.lapic_count] = x2apic_id;
                    info.lapic_count += 1;
                    info.x2apic_present = true;
                }
            }
            _ => {}
        }
        off += rec_len;
    }
    Ok(info)
}

/// One PCIe Enhanced Configuration Access Mechanism (ECAM) segment from ACPI `MCFG`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct McfgSegment {
    pub ecam_base_phys: u64,
    pub segment_group: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

/// Parse up to `out.len()` PCIe ECAM segments from a validated ACPI `MCFG` table.
#[cold]
pub fn parse_mcfg(raw: &[u8], out: &mut [McfgSegment]) -> Result<usize, KernelErrorCode> {
    validate_acpi_sdt_table(raw, ACPI_SIG_MCFG)?;
    if raw.len() < ACPI_SDT_HEADER_BYTES + 8 {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut off = ACPI_SDT_HEADER_BYTES + 8;
    let mut count = 0usize;
    while off + 16 <= raw.len() && count < out.len() {
        let ecam_base_phys = read_u64_le(raw, off);
        let segment_group = read_u16_le(raw, off + 8);
        let start_bus = raw[off + 10];
        let end_bus = raw[off + 11];
        if ecam_base_phys == 0 || end_bus < start_bus {
            return Err(KernelErrorCode::InvalidField);
        }
        out[count] = McfgSegment {
            ecam_base_phys,
            segment_group,
            start_bus,
            end_bus,
        };
        count += 1;
        off += 16;
    }
    Ok(count)
}

/// One Intel VT-d DMA Remapping Hardware Unit Definition (`DRHD`) from ACPI `DMAR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DmarDrhdUnit {
    pub flags: u8,
    pub segment: u16,
    pub register_base_phys: u64,
}

/// One Intel VT-d DRHD `DeviceScope` binding a specific PCI endpoint/bridge BDF to a DRHD unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DmarDeviceScope {
    pub unit_idx: u8,
    pub scope_type: u8,
    pub segment: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmarInfo {
    pub host_addr_width_bits: u8,
    pub flags: u8,
    pub units: [DmarDrhdUnit; 8],
    pub unit_count: usize,
    pub scopes: [DmarDeviceScope; 32],
    pub scope_count: usize,
}

impl DmarInfo {
    /// Resolve the authoritative VT-d DRHD unit index owning PCI `(segment, bus, dev, func)`.
    ///
    /// Checks explicit `DeviceScope` endpoint/bridge matches first, then falls back to any DRHD
    /// unit on the same PCI segment with `INCLUDE_PCI_ALL` (`flags & 1 != 0`).
    #[must_use]
    pub const fn resolve_iommu_unit_for_bdf(
        &self,
        segment: u16,
        bus: u8,
        dev: u8,
        func: u8,
    ) -> Option<u8> {
        self.resolve_iommu_unit_with_bridge_path(segment, bus, dev, func, &[])
    }

    /// Resolve the owning VT-d DRHD unit for PCI `(segment, bus, dev, func)` with optional
    /// upstream PCIe bridge path `(bus, dev, func)` ordered closest-bridge-first.
    ///
    /// Precedence (Intel VT-d Spec §8.3.1):
    /// 1. Exact PCI Endpoint (`scope_type == 1`) or direct match on `(segment, bus, dev, func)`.
    /// 2. Ancestor PCI Sub-hierarchy / Bridge (`scope_type == 2`) in `upstream_bridges`.
    /// 3. Segment-local `INCLUDE_PCI_ALL` (`flags & 1 != 0`) DRHD unit.
    #[must_use]
    pub const fn resolve_iommu_unit_with_bridge_path(
        &self,
        segment: u16,
        bus: u8,
        dev: u8,
        func: u8,
        upstream_bridges: &[(u8, u8, u8)],
    ) -> Option<u8> {
        let mut i = 0usize;
        while i < self.scope_count && i < self.scopes.len() {
            let sc = self.scopes[i];
            if sc.segment == segment && sc.bus == bus && sc.dev == dev && sc.func == func {
                return Some(sc.unit_idx);
            }
            i += 1;
        }
        let mut b = 0usize;
        while b < upstream_bridges.len() {
            let (bb, bd, bf) = upstream_bridges[b];
            let mut s = 0usize;
            while s < self.scope_count && s < self.scopes.len() {
                let sc = self.scopes[s];
                if sc.scope_type == 2
                    && sc.segment == segment
                    && sc.bus == bb
                    && sc.dev == bd
                    && sc.func == bf
                {
                    return Some(sc.unit_idx);
                }
                s += 1;
            }
            b += 1;
        }
        let mut u = 0usize;
        while u < self.unit_count && u < self.units.len() {
            let unit = self.units[u];
            if unit.segment == segment && (unit.flags & 1) != 0 {
                return Some(u as u8);
            }
            u += 1;
        }
        None
    }
}

/// Parse Intel VT-d `DMAR` table and extract up to 8 `DRHD` units and 32 `DeviceScope` entries.
#[cold]
pub fn parse_dmar(raw: &[u8]) -> Result<DmarInfo, KernelErrorCode> {
    validate_acpi_sdt_table(raw, ACPI_SIG_DMAR)?;
    if raw.len() < ACPI_SDT_HEADER_BYTES + 12 {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut info = DmarInfo {
        host_addr_width_bits: raw[ACPI_SDT_HEADER_BYTES].saturating_add(1),
        flags: raw[ACPI_SDT_HEADER_BYTES + 1],
        units: [DmarDrhdUnit::default(); 8],
        unit_count: 0,
        scopes: [DmarDeviceScope::default(); 32],
        scope_count: 0,
    };
    let mut off = ACPI_SDT_HEADER_BYTES + 12;
    while off + 4 <= raw.len() {
        let remapping_type = read_u16_le(raw, off);
        let remapping_len = usize::from(read_u16_le(raw, off + 2));
        if remapping_len < 4 || off + remapping_len > raw.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if remapping_type == 0 && remapping_len >= 16 && info.unit_count < info.units.len() {
            let register_base_phys = read_u64_le(raw, off + 8);
            if register_base_phys == 0 || !register_base_phys.is_multiple_of(4096) {
                return Err(KernelErrorCode::InvalidField);
            }
            let unit_idx = info.unit_count as u8;
            let seg = read_u16_le(raw, off + 6);
            info.units[info.unit_count] = DmarDrhdUnit {
                flags: raw[off + 4],
                segment: seg,
                register_base_phys,
            };
            info.unit_count += 1;
            let mut s_off = off + 16;
            let end_off = off + remapping_len;
            while s_off + 8 <= end_off && info.scope_count < info.scopes.len() {
                let s_type = raw[s_off];
                let s_len = usize::from(raw[s_off + 1]);
                if s_len < 8 || s_off + s_len > end_off {
                    break;
                }
                let start_bus = raw[s_off + 5];
                let dev = raw[s_off + 6];
                let func = raw[s_off + 7];
                info.scopes[info.scope_count] = DmarDeviceScope {
                    unit_idx,
                    scope_type: s_type,
                    segment: seg,
                    bus: start_bus,
                    dev,
                    func,
                };
                info.scope_count += 1;
                s_off += s_len;
            }
        }
        off += remapping_len;
    }
    Ok(info)
}

/// CPU-to-NUMA proximity domain entry parsed from ACPI `SRAT` (Type 0 LAPIC or Type 2 x2APIC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SratCpuAffinity {
    pub hw_apic_id: u32,
    pub proximity_domain: u32,
}

/// Physical RAM range-to-NUMA proximity domain entry parsed from ACPI `SRAT` (Type 1 Memory).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SratMemAffinity {
    pub base_phys: u64,
    pub len_bytes: u64,
    pub proximity_domain: u32,
}

/// Bounded zero-alloc ACPI `SRAT` NUMA topology summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SratInfo {
    pub cpus: [SratCpuAffinity; 64],
    pub cpu_count: usize,
    pub mem_ranges: [SratMemAffinity; 16],
    pub mem_count: usize,
}

/// Parse ACPI `SRAT` (`"SRAT"`) NUMA CPU/Memory proximity domains after SDT checksum verification.
#[cold]
pub fn parse_srat(raw: &[u8]) -> Result<SratInfo, KernelErrorCode> {
    validate_acpi_sdt_table(raw, ACPI_SIG_SRAT)?;
    // ACPI SRAT header: 36 B SDT + 12 B reserved = 48 B.
    if raw.len() < ACPI_SDT_HEADER_BYTES + 12 {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut info = SratInfo {
        cpus: [SratCpuAffinity::default(); 64],
        cpu_count: 0,
        mem_ranges: [SratMemAffinity::default(); 16],
        mem_count: 0,
    };
    let mut off = ACPI_SDT_HEADER_BYTES + 12;
    while off + 2 <= raw.len() {
        let rec_type = raw[off];
        let rec_len = usize::from(raw[off + 1]);
        if rec_len < 2 || off + rec_len > raw.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        match rec_type {
            // Type 0: Processor Local APIC/SAPIC Affinity (len 16)
            0 if rec_len >= 16 => {
                let flags = read_u32_le(raw, off + 4);
                if (flags & 1) != 0 && info.cpu_count < info.cpus.len() {
                    let dom = u32::from(raw[off + 2])
                        | (u32::from(raw[off + 9]) << 8)
                        | (u32::from(raw[off + 10]) << 16)
                        | (u32::from(raw[off + 11]) << 24);
                    info.cpus[info.cpu_count] = SratCpuAffinity {
                        hw_apic_id: u32::from(raw[off + 3]),
                        proximity_domain: dom,
                    };
                    info.cpu_count += 1;
                }
            }
            // Type 1: Memory Affinity (len 40)
            1 if rec_len >= 40 => {
                let flags = read_u32_le(raw, off + 28);
                if (flags & 1) != 0 && info.mem_count < info.mem_ranges.len() {
                    let dom = read_u32_le(raw, off + 2);
                    let base = read_u64_le(raw, off + 8);
                    let len = read_u64_le(raw, off + 16);
                    if len == 0 {
                        return Err(KernelErrorCode::InvalidField);
                    }
                    info.mem_ranges[info.mem_count] = SratMemAffinity {
                        base_phys: base,
                        len_bytes: len,
                        proximity_domain: dom,
                    };
                    info.mem_count += 1;
                }
            }
            // Type 2: Processor Local x2APIC Affinity (len 24)
            2 if rec_len >= 24 => {
                let flags = read_u32_le(raw, off + 12);
                if (flags & 1) != 0 && info.cpu_count < info.cpus.len() {
                    info.cpus[info.cpu_count] = SratCpuAffinity {
                        hw_apic_id: read_u32_le(raw, off + 8),
                        proximity_domain: read_u32_le(raw, off + 4),
                    };
                    info.cpu_count += 1;
                }
            }
            _ => {}
        }
        off += rec_len;
    }
    Ok(info)
}
