//! Bounded HHDM ACPI 2.0 `RSDP -> XSDT -> MADT/MCFG/DMAR/SRAT/FADT/HPET` hardware walker.
//!
//! Isolates the single physical-memory read inside [`HhdmPhysReader`] (`acpi_time` unsafe budget),
//! keeping 100% of table checksum validation and dispatch pure safe Rust (`PhysMemReader`).

use os_abi::boot_handoff::{validate_acpi_rsdp_v2, validate_acpi_sdt_table};
use os_abi::codec::{read_u32_le, read_u64_le};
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
}

impl PhysMemReader for HhdmPhysReader {
    fn read_bytes(&self, phys: u64, dst: &mut [u8]) -> bool {
        if dst.is_empty() || phys < MIN_VALID_PHYS_ADDR {
            return false;
        }
        let Some(end) = phys.checked_add(dst.len() as u64) else {
            return false;
        };
        if end > self.max_phys_excl {
            return false;
        }
        let Some(va) = self.hhdm_offset.checked_add(phys) else {
            return false;
        };
        // SAFETY: `HhdmPhysReader::new` guarantees `[hhdm_offset + 4096, hhdm_offset + max_phys_excl)`
        // is mapped readable; `phys >= 4096` and `end <= max_phys_excl` prevent null/overflow reads.
        unsafe {
            core::ptr::copy_nonoverlapping(va as *const u8, dst.as_mut_ptr(), dst.len());
        }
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

fn read_validated_sdt<R: PhysMemReader>(
    reader: &R,
    phys: u64,
    buf: &mut [u8; MAX_ACPI_TABLE_BYTES],
) -> Option<([u8; 4], usize)> {
    let mut hdr = [0u8; ACPI_SDT_HEADER_BYTES];
    if !reader.read_bytes(phys, &mut hdr) {
        return None;
    }
    let len = read_u32_le(&hdr, 4) as usize;
    if !(ACPI_SDT_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&len) {
        return None;
    }
    let sig = [hdr[0], hdr[1], hdr[2], hdr[3]];
    let interesting = &sig == ACPI_SIG_MADT
        || &sig == ACPI_SIG_MCFG
        || &sig == ACPI_SIG_DMAR
        || &sig == ACPI_SIG_SRAT
        || &sig == ACPI_SIG_FADT
        || &sig == ACPI_SIG_HPET;
    if !interesting {
        return None;
    }
    if !reader.read_bytes(phys, &mut buf[..len]) {
        return None;
    }
    Some((sig, len))
}

/// Walk validated ACPI 2.0 `RSDP -> XSDT` and parse `MADT`, `MCFG`, `DMAR`, `SRAT`, `FADT`, `HPET`.
#[cold]
#[inline(never)]
pub fn discover_acpi_tables<R: PhysMemReader>(reader: &R, rsdp_phys: u64) -> AcpiDiscoveryReport {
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
        let Some((sig, len)) = read_validated_sdt(reader, entry_phys, &mut sdt_buf) else {
            continue;
        };
        let raw = &sdt_buf[..len];
        if &sig == ACPI_SIG_MADT {
            if let Ok(madt) = parse_madt(raw) {
                report.lapic_phys_base = madt.lapic_phys_base;
                report.ioapic_phys_base = madt.ioapic_phys_base;
                report.lapic_count = madt.lapic_count as u16;
                report.x2apic_present = madt.x2apic_present;
                report.tables_verified = report.tables_verified.saturating_add(1);
            }
        } else if &sig == ACPI_SIG_MCFG {
            let rem = report.mcfg_segments.len().saturating_sub(report.mcfg_count);
            if rem > 0
                && let Ok(n) = parse_mcfg(raw, &mut report.mcfg_segments[report.mcfg_count..])
            {
                report.mcfg_count = report.mcfg_count.saturating_add(n);
                report.tables_verified = report.tables_verified.saturating_add(1);
            }
        } else if &sig == ACPI_SIG_DMAR {
            if let Ok(dmar) = parse_dmar(raw) {
                report.dmar_present = true;
                report.dmar_info = Some(dmar);
                report.tables_verified = report.tables_verified.saturating_add(1);
            }
        } else if &sig == ACPI_SIG_SRAT {
            if validate_acpi_sdt_table(raw, ACPI_SIG_SRAT).is_ok() {
                report.srat_present = true;
                report.tables_verified = report.tables_verified.saturating_add(1);
            }
        } else if &sig == ACPI_SIG_FADT {
            if let Ok(fadt) = parse_fadt(raw) {
                report.fadt = Some(fadt);
                report.tables_verified = report.tables_verified.saturating_add(1);
            }
        } else if &sig == ACPI_SIG_HPET
            && let Ok(hpet) = parse_hpet(raw)
        {
            report.hpet = Some(hpet);
            report.tables_verified = report.tables_verified.saturating_add(1);
        }
    }
    report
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
