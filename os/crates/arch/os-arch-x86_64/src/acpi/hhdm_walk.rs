//! Bounded HHDM ACPI 2.0 `RSDP -> XSDT -> MADT/MCFG/DMAR/SRAT/FADT/HPET` hardware walker.
//!
//! Isolates the single physical-memory read inside [`HhdmPhysReader`] (`acpi_time` unsafe budget),
//! keeping 100% of table checksum validation and dispatch pure safe Rust (`PhysMemReader`).

use os_abi::boot_handoff::{validate_acpi_rsdp_v2, validate_acpi_sdt_table};
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
use os_abi::constants::{
    ACPI_SDT_HEADER_BYTES, ACPI_SIG_DMAR, ACPI_SIG_FADT, ACPI_SIG_HPET, ACPI_SIG_MADT,
    ACPI_SIG_MCFG, ACPI_SIG_SRAT, ACPI_SIG_XSDT,
};

use super::firmware::{FadtInfo, HpetInfo, parse_fadt, parse_hpet};
use super::tables::{DmarInfo, McfgSegment, parse_dmar, parse_madt, parse_mcfg};

const MAX_ACPI_TABLE_BYTES: usize = 4096;
const MAX_XSDT_BYTES: usize = 1024;
const MIN_VALID_PHYS_ADDR: u64 = 4096;

/// Abstract read-only physical memory reader (allows 0-unsafe host testing of ACPI table walks).
pub trait PhysMemReader {
    fn read_bytes(&self, phys: u64, dst: &mut [u8]) -> bool;
}

/// Bounds-checked HHDM physical memory reader (`[MIN_VALID_PHYS_ADDR, max_phys_excl)`).
#[derive(Debug, Clone, Copy)]
pub struct HhdmPhysReader {
    hhdm_offset: u64,
    max_phys_excl: u64,
}

impl HhdmPhysReader {
    /// Construct a bounded HHDM reader covering `[0, max_phys_excl)` mapped at `hhdm_offset`.
    ///
    /// # Safety
    /// Caller guarantees `[hhdm_offset + 4096, hhdm_offset + max_phys_excl)` is readable under
    /// the active page tables without triggering faults.
    // ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
    #[allow(clippy::unnecessary_safety_comment)]
    #[must_use]
    // SAFETY: Caller guarantees `[hhdm_offset + 4096, hhdm_offset + max_phys_excl)` is readable HHDM.
    pub const unsafe fn new(hhdm_offset: u64, max_phys_excl: u64) -> Self {
        Self {
            hhdm_offset,
            max_phys_excl,
        }
    }

    #[cold]
    fn slice(&self, phys: u64, len: usize) -> Option<&[u8]> {
        if len == 0 || phys < MIN_VALID_PHYS_ADDR {
            return None;
        }
        let end = phys.checked_add(len as u64)?;
        if end > self.max_phys_excl {
            return None;
        }
        let va = self.hhdm_offset.checked_add(phys)?;
        // SAFETY: `HhdmPhysReader::new` guarantees `[hhdm_offset + 4096, hhdm_offset + max_phys_excl)`
        // is mapped readable; `phys >= 4096` and `end <= max_phys_excl` prevent null/overflow reads.
        Some(unsafe { core::slice::from_raw_parts(va as *const u8, len) })
    }
}

impl PhysMemReader for HhdmPhysReader {
    fn read_bytes(&self, phys: u64, dst: &mut [u8]) -> bool {
        let Some(src) = self.slice(phys, dst.len()) else {
            return false;
        };
        dst.copy_from_slice(src);
        true
    }
}

/// Compact zero-alloc summary produced by [`discover_acpi_tables`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcpiDiscoveryReport {
    pub rsdp_valid: bool,
    pub xsdt_valid: bool,
    pub tables_verified: u16,
    pub lapic_phys_base: u64,
    pub ioapic_phys_base: Option<u64>,
    pub lapic_ids: [u32; 8],
    pub lapic_count: u16,
    pub x2apic_present: bool,
    pub mcfg_segments: [McfgSegment; 4],
    pub mcfg_count: usize,
    pub dmar_present: bool,
    pub dmar_info: Option<DmarInfo>,
    pub srat_present: bool,
    pub fadt: Option<FadtInfo>,
    pub hpet: Option<HpetInfo>,
}

impl AcpiDiscoveryReport {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            rsdp_valid: false,
            xsdt_valid: false,
            tables_verified: 0,
            lapic_phys_base: 0,
            ioapic_phys_base: None,
            lapic_ids: [0; 8],
            lapic_count: 0,
            x2apic_present: false,
            mcfg_segments: [McfgSegment {
                ecam_base_phys: 0,
                segment_group: 0,
                start_bus: 0,
                end_bus: 0,
            }; 4],
            mcfg_count: 0,
            dmar_present: false,
            dmar_info: None,
            srat_present: false,
            fadt: None,
            hpet: None,
        }
    }
}

#[cold]
fn read_validated_sdt<R: PhysMemReader>(
    reader: &R,
    phys: u64,
    buf: &mut [u8; MAX_ACPI_TABLE_BYTES],
) -> Option<(u8, usize)> {
    let mut hdr = [0u8; ACPI_SDT_HEADER_BYTES];
    if !reader.read_bytes(phys, &mut hdr) {
        return None;
    }
    let len = read_u32_le(&hdr, 4) as usize;
    if !(ACPI_SDT_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&len) {
        return None;
    }
    let sig = [hdr[0], hdr[1], hdr[2], hdr[3]];
    let kind = match &sig {
        s if s == ACPI_SIG_MADT => 1u8,
        s if s == ACPI_SIG_MCFG => 2,
        s if s == ACPI_SIG_DMAR => 3,
        s if s == ACPI_SIG_SRAT => 4,
        s if s == ACPI_SIG_FADT => 5,
        s if s == ACPI_SIG_HPET => 6,
        _ => return None,
    };
    reader
        .read_bytes(phys, &mut buf[..len])
        .then_some((kind, len))
}

#[cold]
fn discover_acpi_tables_mode<R: PhysMemReader, const PARSE_FW: bool>(
    reader: &R,
    rsdp_phys: u64,
) -> AcpiDiscoveryReport {
    let mut report = AcpiDiscoveryReport::empty();
    let mut rsdp_buf = [0u8; 36];
    if !reader.read_bytes(rsdp_phys, &mut rsdp_buf) {
        return report;
    }
    let Ok(xsdt_phys) = validate_acpi_rsdp_v2(&rsdp_buf) else {
        return report;
    };
    report.rsdp_valid = true;

    let mut xsdt_hdr = [0u8; ACPI_SDT_HEADER_BYTES];
    if !reader.read_bytes(xsdt_phys, &mut xsdt_hdr) {
        return report;
    }
    let xsdt_len = read_u32_le(&xsdt_hdr, 4) as usize;
    if !(ACPI_SDT_HEADER_BYTES..=MAX_XSDT_BYTES).contains(&xsdt_len) {
        return report;
    }
    let mut xsdt_buf = [0u8; MAX_XSDT_BYTES];
    if !reader.read_bytes(xsdt_phys, &mut xsdt_buf[..xsdt_len]) {
        return report;
    }
    if validate_acpi_sdt_table(&xsdt_buf[..xsdt_len], ACPI_SIG_XSDT).is_err() {
        return report;
    }
    report.xsdt_valid = true;
    report.tables_verified = 1;

    let mut sdt_buf = [0u8; MAX_ACPI_TABLE_BYTES];
    let mut off = ACPI_SDT_HEADER_BYTES;
    while off + 8 <= xsdt_len {
        let entry_phys = read_u64_le(&xsdt_buf, off);
        off += 8;
        let Some((kind, len)) = read_validated_sdt(reader, entry_phys, &mut sdt_buf) else {
            continue;
        };
        let raw = &sdt_buf[..len];
        let verified = match kind {
            1 => parse_madt(raw)
                .map(|madt| {
                    report.lapic_phys_base = madt.lapic_phys_base;
                    report.ioapic_phys_base = madt.ioapic_phys_base;
                    let n = madt.lapic_count.min(report.lapic_ids.len());
                    report.lapic_ids[..n].copy_from_slice(&madt.lapic_ids[..n]);
                    report.lapic_count = madt.lapic_count as u16;
                    report.x2apic_present = madt.x2apic_present;
                })
                .is_ok(),
            2 => {
                let rem = report.mcfg_segments.len().saturating_sub(report.mcfg_count);
                rem > 0
                    && parse_mcfg(raw, &mut report.mcfg_segments[report.mcfg_count..])
                        .map(|n| report.mcfg_count = report.mcfg_count.saturating_add(n))
                        .is_ok()
            }
            3 => parse_dmar(raw)
                .map(|dmar| {
                    report.dmar_present = true;
                    report.dmar_info = Some(dmar);
                })
                .is_ok(),
            4 => validate_acpi_sdt_table(raw, ACPI_SIG_SRAT)
                .map(|_| report.srat_present = true)
                .is_ok(),
            5 if PARSE_FW => parse_fadt(raw).map(|f| report.fadt = Some(f)).is_ok(),
            6 if PARSE_FW => parse_hpet(raw).map(|h| report.hpet = Some(h)).is_ok(),
            _ => false,
        };
        if verified {
            report.tables_verified = report.tables_verified.saturating_add(1);
        }
    }
    report
}

/// Walk validated ACPI 2.0 `RSDP -> XSDT` and parse `MADT`, `MCFG`, `DMAR`, `SRAT`, `FADT`, `HPET`.
#[cold]
pub fn discover_acpi_tables<R: PhysMemReader>(reader: &R, rsdp_phys: u64) -> AcpiDiscoveryReport {
    discover_acpi_tables_mode::<R, true>(reader, rsdp_phys)
}

/// Convenience HHDM entrypoint for bare-metal Ring 0 bring-up.
///
/// # Safety
/// Caller guarantees `[hhdm_offset + 4096, hhdm_offset + max_phys_excl)` is HHDM-mapped readable.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller guarantees `[hhdm_offset + 4096, hhdm_offset + max_phys_excl)` is readable HHDM.
pub unsafe fn discover_acpi_tables_hhdm(
    rsdp_phys: u64,
    hhdm_offset: u64,
    max_phys_excl: u64,
) -> AcpiDiscoveryReport {
    // SAFETY: Caller guarantees HHDM mapping over `[4096, max_phys_excl)`.
    let reader = unsafe { HhdmPhysReader::new(hhdm_offset, max_phys_excl) };
    discover_acpi_tables(&reader, rsdp_phys)
}

/// Compact multi-DRHD descriptor carried inside [`BootAcpiSummary`] (`16 B` each, up to 4 units).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BootDmarUnit {
    pub register_base_phys: u64,
    pub segment: u16,
    pub flags: u8,
    pub reserved: u8,
}

/// Maximum compact DRHD units carried in [`BootAcpiSummary`].
pub const BOOT_ACPI_MAX_DRHD: usize = 4;

/// Minimal Ring 0 boot ACPI summary (`<= 256 B`, handed off from `os-boot-uefi` at `boot_info + 1536`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootAcpiSummary {
    pub rsdp_valid: bool,
    pub xsdt_valid: bool,
    pub tables_verified: u16,
    pub lapic_phys_base: u64,
    pub ioapic_phys_base: u64,
    pub lapic_ids: [u32; 8],
    pub lapic_count: u16,
    pub mcfg_segments: [McfgSegment; 4],
    pub mcfg_count: u8,
    pub dmar_present: bool,
    pub dmar_unit_count: u8,
    pub dmar_units: [BootDmarUnit; BOOT_ACPI_MAX_DRHD],
    pub srat_present: bool,
}

const _: () = {
    assert!(core::mem::size_of::<BootAcpiSummary>() <= 256);
};

impl BootAcpiSummary {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            rsdp_valid: false,
            xsdt_valid: false,
            tables_verified: 0,
            lapic_phys_base: 0,
            ioapic_phys_base: 0,
            lapic_ids: [0; 8],
            lapic_count: 0,
            mcfg_segments: [McfgSegment {
                ecam_base_phys: 0,
                segment_group: 0,
                start_bus: 0,
                end_bus: 0,
            }; 4],
            mcfg_count: 0,
            dmar_present: false,
            dmar_unit_count: 0,
            dmar_units: [BootDmarUnit {
                register_base_phys: 0,
                segment: 0,
                flags: 0,
                reserved: 0,
            }; BOOT_ACPI_MAX_DRHD],
            srat_present: false,
        }
    }

    /// Physical MMIO register base of DRHD unit 0 (`0` if no DMAR unit is present).
    #[must_use]
    pub const fn dmar_unit0_base(&self) -> u64 {
        self.dmar_units[0].register_base_phys
    }

    /// Resolve the owning DRHD MMIO register base for PCI `segment`: prefers a segment-matching
    /// `INCLUDE_PCI_ALL` (`flags & 1 != 0`) unit, then any segment-matching unit, else unit 0.
    /// Returns `0` when no DMAR unit is available.
    #[must_use]
    pub const fn resolve_dmar_base_for_segment(&self, segment: u16) -> u64 {
        let mut base = 0u64;
        let mut i = 0usize;
        while i < BOOT_ACPI_MAX_DRHD && i < self.dmar_unit_count as usize {
            let u = self.dmar_units[i];
            if u.register_base_phys != 0 {
                if u.segment == segment && (u.flags & 1) != 0 {
                    return u.register_base_phys;
                }
                if base == 0 || u.segment == segment {
                    base = u.register_base_phys;
                }
            }
            i += 1;
        }
        base
    }
}

#[cold]
fn parse_boot_sdt_inplace(report: &mut BootAcpiSummary, raw: &[u8]) {
    if raw.len() < ACPI_SDT_HEADER_BYTES {
        return;
    }
    let sig = [raw[0], raw[1], raw[2], raw[3]];
    if validate_acpi_sdt_table(raw, &sig).is_err() {
        return;
    }
    let ok = if sig == *ACPI_SIG_MADT && raw.len() >= ACPI_SDT_HEADER_BYTES + 8 {
        report.lapic_phys_base = u64::from(read_u32_le(raw, ACPI_SDT_HEADER_BYTES));
        let mut off = ACPI_SDT_HEADER_BYTES + 8;
        let mut cnt = 0usize;
        while off + 2 <= raw.len() {
            let ty = raw[off];
            let rl = usize::from(raw[off + 1]);
            if rl < 2 || off + rl > raw.len() {
                return;
            }
            if ty == 0 && rl >= 8 && (read_u32_le(raw, off + 4) & 1) != 0 && cnt < 8 {
                report.lapic_ids[cnt] = u32::from(raw[off + 3]);
                cnt += 1;
            } else if ty == 1 && rl >= 12 && report.ioapic_phys_base == 0 {
                report.ioapic_phys_base = u64::from(read_u32_le(raw, off + 4));
            } else if ty == 5 && rl >= 12 {
                report.lapic_phys_base = read_u64_le(raw, off + 4);
            } else if ty == 9 && rl >= 16 && (read_u32_le(raw, off + 8) & 1) != 0 && cnt < 8 {
                report.lapic_ids[cnt] = read_u32_le(raw, off + 4);
                cnt += 1;
            }
            off += rl;
        }
        report.lapic_count = cnt as u16;
        true
    } else if sig == *ACPI_SIG_MCFG && raw.len() >= ACPI_SDT_HEADER_BYTES + 8 {
        let mut off = ACPI_SDT_HEADER_BYTES + 8;
        let mut cnt = usize::from(report.mcfg_count);
        while off + 16 <= raw.len() && cnt < report.mcfg_segments.len() {
            let base = read_u64_le(raw, off);
            let sb = raw[off + 10];
            let eb = raw[off + 11];
            if base == 0 || eb < sb {
                return;
            }
            report.mcfg_segments[cnt] = McfgSegment {
                ecam_base_phys: base,
                segment_group: read_u16_le(raw, off + 8),
                start_bus: sb,
                end_bus: eb,
            };
            cnt += 1;
            off += 16;
        }
        report.mcfg_count = cnt as u8;
        true
    } else if sig == *ACPI_SIG_DMAR && raw.len() >= ACPI_SDT_HEADER_BYTES + 12 {
        let mut off = ACPI_SDT_HEADER_BYTES + 12;
        let mut units = 0u8;
        while off + 4 <= raw.len() {
            let rlen = usize::from(read_u16_le(raw, off + 2));
            if rlen < 4 || off + rlen > raw.len() {
                return;
            }
            if read_u16_le(raw, off) == 0 && rlen >= 16 && units < 8 {
                let base = read_u64_le(raw, off + 8);
                if base == 0 || !base.is_multiple_of(4096) {
                    return;
                }
                if (units as usize) < BOOT_ACPI_MAX_DRHD {
                    report.dmar_units[units as usize] = BootDmarUnit {
                        register_base_phys: base,
                        segment: read_u16_le(raw, off + 6),
                        flags: raw[off + 4],
                        reserved: 0,
                    };
                }
                units += 1;
            }
            off += rlen;
        }
        report.dmar_present = true;
        report.dmar_unit_count = units;
        true
    } else if sig == *ACPI_SIG_SRAT {
        report.srat_present = true;
        true
    } else {
        false
    };
    if ok {
        report.tables_verified = report.tables_verified.saturating_add(1);
    }
}

/// Compact zero-copy Ring 0 boot HHDM walker parsing `MADT`, `MCFG`, `DMAR`, and `SRAT`
/// directly into [`BootAcpiSummary`] (zero `DmarInfo` / 5 KiB stack copies).
///
/// # Safety
/// Caller guarantees `[hhdm_offset + 4096, hhdm_offset + max_phys_excl)` is HHDM-mapped readable.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check on added `unsafe fn`.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
// SAFETY: Caller guarantees `[hhdm_offset + 4096, hhdm_offset + max_phys_excl)` is readable HHDM.
pub unsafe fn discover_acpi_boot_tables_hhdm(
    rsdp_phys: u64,
    hhdm_offset: u64,
    max_phys_excl: u64,
) -> BootAcpiSummary {
    let mut report = BootAcpiSummary::empty();
    // SAFETY: Caller guarantees HHDM mapping over `[4096, max_phys_excl)`.
    let reader = unsafe { HhdmPhysReader::new(hhdm_offset, max_phys_excl) };
    let Some(rsdp) = reader.slice(rsdp_phys, 36) else {
        return report;
    };
    let Ok(xsdt_phys) = validate_acpi_rsdp_v2(rsdp) else {
        return report;
    };
    report.rsdp_valid = true;
    let Some(xsdt_hdr) = reader.slice(xsdt_phys, ACPI_SDT_HEADER_BYTES) else {
        return report;
    };
    let xsdt_len = read_u32_le(xsdt_hdr, 4) as usize;
    if xsdt_len.wrapping_sub(ACPI_SDT_HEADER_BYTES) > (MAX_XSDT_BYTES - ACPI_SDT_HEADER_BYTES) {
        return report;
    }
    let Some(xsdt) = reader.slice(xsdt_phys, xsdt_len) else {
        return report;
    };
    if validate_acpi_sdt_table(xsdt, ACPI_SIG_XSDT).is_err() {
        return report;
    }
    report.xsdt_valid = true;
    report.tables_verified = 1;
    let mut off = ACPI_SDT_HEADER_BYTES;
    while off + 8 <= xsdt_len {
        let entry_phys = read_u64_le(xsdt, off);
        off += 8;
        let Some(hdr) = reader.slice(entry_phys, ACPI_SDT_HEADER_BYTES) else {
            continue;
        };
        let len = read_u32_le(hdr, 4) as usize;
        if len.wrapping_sub(ACPI_SDT_HEADER_BYTES) > (MAX_ACPI_TABLE_BYTES - ACPI_SDT_HEADER_BYTES)
        {
            continue;
        }
        if let Some(raw) = reader.slice(entry_phys, len) {
            parse_boot_sdt_inplace(&mut report, raw);
        }
    }
    report
}

// ── Consolidated Submodule: `firmware` ─────────────────────────────────────
/// Zero-unsafe read-only ACPI firmware table parsers (`FADT`, `HPET`, `TPM2`) and sealed
/// `FirmwareNodeDesc` projection for Ring 1 non-TCB firmware drivers.
pub mod firmware {
    use os_abi::boot_handoff::validate_acpi_sdt_table;
    use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
    use os_abi::constants::{
        ACPI_SDT_HEADER_BYTES, ACPI_SIG_FADT, ACPI_SIG_HPET, ACPI_SIG_TPM2, SVC_COMPAT_ACPI_POWER,
        SVC_COMPAT_TPM2_TIS, SVC_FW_FLAG_NON_TCB_DELEGABLE, SVC_FW_FLAG_READ_ONLY,
        SVC_FW_FLAG_REQUIRES_ATTEST, SVC_FW_NODE_ACPI_POWER, SVC_FW_NODE_HPET_TIMER,
        SVC_FW_NODE_TPM2_TIS,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::firmware_abi::FirmwareNodeDesc;

    /// Parsed ACPI `FACP` (FADT) power-management & SCI interrupt summary (`0` unsafe).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct FadtInfo {
        pub sci_interrupt: u16,
        pub pm1a_cnt_blk: u32,
        pub pm_tmr_blk: u32,
        pub flags: u32,
        pub low_power_s0_idle: bool,
    }

    /// Parse ACPI `FACP` (`FADT`) after strict SDT checksum & signature verification.
    pub fn parse_fadt(raw: &[u8]) -> Result<FadtInfo, KernelErrorCode> {
        validate_acpi_sdt_table(raw, ACPI_SIG_FADT)?;
        // Minimum FADT v1+ length covering flags at offset 112..116.
        if raw.len() < 116 {
            return Err(KernelErrorCode::InvalidLength);
        }
        let sci_interrupt = read_u16_le(raw, 46);
        let pm1a_cnt_blk = read_u32_le(raw, 64);
        let pm_tmr_blk = read_u32_le(raw, 76);
        let flags = read_u32_le(raw, 112);
        Ok(FadtInfo {
            sci_interrupt,
            pm1a_cnt_blk,
            pm_tmr_blk,
            flags,
            low_power_s0_idle: (flags & (1 << 21)) != 0,
        })
    }

    /// Parsed ACPI `HPET` high-precision timer block summary (`0` unsafe).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct HpetInfo {
        pub event_timer_block_id: u32,
        pub base_addr_phys: u64,
        pub hpet_number: u8,
        pub min_clock_tick: u16,
        pub comparator_count: u8,
    }

    /// Parse ACPI `HPET` table after strict SDT checksum & signature verification.
    pub fn parse_hpet(raw: &[u8]) -> Result<HpetInfo, KernelErrorCode> {
        validate_acpi_sdt_table(raw, ACPI_SIG_HPET)?;
        if raw.len() < 56 {
            return Err(KernelErrorCode::InvalidLength);
        }
        let event_timer_block_id = read_u32_le(raw, ACPI_SDT_HEADER_BYTES);
        let base_addr_phys = read_u64_le(raw, ACPI_SDT_HEADER_BYTES + 8);
        if base_addr_phys == 0 || !base_addr_phys.is_multiple_of(4096) {
            return Err(KernelErrorCode::InvalidField);
        }
        let hpet_number = raw[ACPI_SDT_HEADER_BYTES + 16];
        let min_clock_tick = read_u16_le(raw, ACPI_SDT_HEADER_BYTES + 17);
        let comparator_count = (((event_timer_block_id >> 8) & 0x1F) as u8).saturating_add(1);
        Ok(HpetInfo {
            event_timer_block_id,
            base_addr_phys,
            hpet_number,
            min_clock_tick,
            comparator_count,
        })
    }

    /// Parsed ACPI `TPM2` Trusted Platform Module control-area descriptor (`0` unsafe).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Tpm2Info {
        pub platform_class: u16,
        pub control_area_phys: u64,
        pub start_method: u32,
    }

    /// Parse ACPI `TPM2` table after strict SDT checksum & signature verification.
    pub fn parse_tpm2(raw: &[u8]) -> Result<Tpm2Info, KernelErrorCode> {
        validate_acpi_sdt_table(raw, ACPI_SIG_TPM2)?;
        if raw.len() < 52 {
            return Err(KernelErrorCode::InvalidLength);
        }
        let platform_class = read_u16_le(raw, ACPI_SDT_HEADER_BYTES);
        let control_area_phys = read_u64_le(raw, ACPI_SDT_HEADER_BYTES + 4);
        let start_method = read_u32_le(raw, ACPI_SDT_HEADER_BYTES + 12);
        if control_area_phys == 0 || !control_area_phys.is_multiple_of(4096) || start_method == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Tpm2Info {
            platform_class,
            control_area_phys,
            start_method,
        })
    }

    /// Project validated ACPI firmware summaries into sealed read-only `FirmwareNodeDesc` records.
    pub fn emit_firmware_nodes(
        fadt: Option<&FadtInfo>,
        hpet: Option<&HpetInfo>,
        tpm2: Option<&Tpm2Info>,
        start_uid: u32,
        out: &mut [FirmwareNodeDesc],
    ) -> Result<usize, KernelErrorCode> {
        if start_uid == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut written = 0usize;
        let mut next_uid = start_uid;
        if let Some(f) = fadt
            && written < out.len()
        {
            out[written] = FirmwareNodeDesc {
                node_uid: next_uid,
                node_kind: SVC_FW_NODE_ACPI_POWER,
                flags: SVC_FW_FLAG_READ_ONLY | SVC_FW_FLAG_NON_TCB_DELEGABLE,
                irq_hint: f.sci_interrupt,
                acpi_sig: *ACPI_SIG_FADT,
                compat_hash: SVC_COMPAT_ACPI_POWER,
                reg_base_phys: u64::from(f.pm1a_cnt_blk),
                reg_len: u64::from(f.pm_tmr_blk != 0) * 4,
                aux_meta: u64::from(f.flags),
                ..FirmwareNodeDesc::empty()
            }
            .seal();
            written += 1;
            next_uid = next_uid
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
        }
        if let Some(h) = hpet
            && written < out.len()
        {
            out[written] = FirmwareNodeDesc {
                node_uid: next_uid,
                node_kind: SVC_FW_NODE_HPET_TIMER,
                flags: SVC_FW_FLAG_READ_ONLY,
                acpi_sig: *ACPI_SIG_HPET,
                reg_base_phys: h.base_addr_phys,
                reg_len: 4096,
                aux_meta: u64::from(h.comparator_count) | (u64::from(h.min_clock_tick) << 16),
                ..FirmwareNodeDesc::empty()
            }
            .seal();
            written += 1;
            next_uid = next_uid
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
        }
        if let Some(t) = tpm2
            && written < out.len()
        {
            out[written] = FirmwareNodeDesc {
                node_uid: next_uid,
                node_kind: SVC_FW_NODE_TPM2_TIS,
                flags: SVC_FW_FLAG_READ_ONLY
                    | SVC_FW_FLAG_REQUIRES_ATTEST
                    | SVC_FW_FLAG_NON_TCB_DELEGABLE,
                acpi_sig: *ACPI_SIG_TPM2,
                compat_hash: SVC_COMPAT_TPM2_TIS,
                reg_base_phys: t.control_area_phys,
                reg_len: 4096,
                aux_meta: u64::from(t.start_method) | (u64::from(t.platform_class) << 32),
                ..FirmwareNodeDesc::empty()
            }
            .seal();
            written += 1;
        }
        Ok(written)
    }
}
