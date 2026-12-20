//! Host contract tests for HHDM ACPI 2.0 `RSDP -> XSDT -> MADT/MCFG/FADT/HPET` walker.

use os_arch_x86_64::acpi::{PhysMemReader, discover_acpi_tables};
use os_arch_x86_64::cpu::{CpuClockInfo, CpuFeatures};

struct SlicePhysReader<'a> {
    ram: &'a [u8],
}

impl PhysMemReader for SlicePhysReader<'_> {
    fn read_bytes(&self, phys: u64, dst: &mut [u8]) -> bool {
        let Ok(off) = usize::try_from(phys) else {
            return false;
        };
        let Some(src) = self.ram.get(off..off.saturating_add(dst.len())) else {
            return false;
        };
        dst.copy_from_slice(src);
        true
    }
}

fn finalize_sdt(buf: &mut [u8], sig: &[u8; 4]) {
    let len_bytes = (buf.len() as u32).to_le_bytes();
    buf[0..4].copy_from_slice(sig);
    buf[4..8].copy_from_slice(&len_bytes);
    buf[9] = 0;
    let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    buf[9] = 0u8.wrapping_sub(sum);
}

fn write_rsdp_v2(ram: &mut [u8], phys: usize, xsdt_phys: u64) {
    let r = &mut ram[phys..phys + 36];
    r.fill(0);
    r[0..8].copy_from_slice(b"RSD PTR ");
    r[15] = 2; // ACPI 2.0+
    r[20..24].copy_from_slice(&36u32.to_le_bytes());
    r[24..32].copy_from_slice(&xsdt_phys.to_le_bytes());
    let s1 = r[0..20].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    r[8] = 0u8.wrapping_sub(s1);
    let s2 = r[0..36].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    r[32] = 0u8.wrapping_sub(s2);
}

#[test]
fn discovers_madt_and_mcfg_from_synthetic_rsdp_xsdt() {
    let mut ram = vec![0u8; 0x8000];
    let rsdp_phys = 0x1000usize;
    let xsdt_phys = 0x2000usize;
    let madt_phys = 0x3000usize;
    let mcfg_phys = 0x4000usize;

    // Build MADT with 1 enabled xAPIC CPU (id=0) + IOAPIC at 0xFEC0_0000
    let mut madt = [0u8; 36 + 8 + 8 + 12];
    madt[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
    // Type 0: Processor LAPIC (len 8, acpi_id=0, apic_id=0, flags=1)
    madt[44] = 0;
    madt[45] = 8;
    madt[47] = 0;
    madt[48..52].copy_from_slice(&1u32.to_le_bytes());
    // Type 1: IOAPIC (len 12, addr=0xFEC0_0000, gsi_base=0)
    madt[52] = 1;
    madt[53] = 12;
    madt[56..60].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
    finalize_sdt(&mut madt, b"APIC");
    ram[madt_phys..madt_phys + madt.len()].copy_from_slice(&madt);

    // Build MCFG with 1 PCIe ECAM segment at 0xB000_0000 (bus 0..=255)
    let mut mcfg = [0u8; 36 + 8 + 16];
    mcfg[44..52].copy_from_slice(&0xB000_0000u64.to_le_bytes());
    mcfg[52..54].copy_from_slice(&0u16.to_le_bytes());
    mcfg[54] = 0;
    mcfg[55] = 255;
    finalize_sdt(&mut mcfg, b"MCFG");
    ram[mcfg_phys..mcfg_phys + mcfg.len()].copy_from_slice(&mcfg);

    // Build XSDT referencing MADT + MCFG
    let mut xsdt = [0u8; 36 + 16];
    xsdt[36..44].copy_from_slice(&(madt_phys as u64).to_le_bytes());
    xsdt[44..52].copy_from_slice(&(mcfg_phys as u64).to_le_bytes());
    finalize_sdt(&mut xsdt, b"XSDT");
    ram[xsdt_phys..xsdt_phys + xsdt.len()].copy_from_slice(&xsdt);

    write_rsdp_v2(&mut ram, rsdp_phys, xsdt_phys as u64);

    let rep = discover_acpi_tables(&SlicePhysReader { ram: &ram }, rsdp_phys as u64);
    assert!(rep.rsdp_valid);
    assert!(rep.xsdt_valid);
    assert_eq!(rep.tables_verified, 3);
    assert_eq!(rep.lapic_phys_base, 0xFEE0_0000);
    assert_eq!(rep.ioapic_phys_base, Some(0xFEC0_0000));
    assert_eq!(rep.lapic_count, 1);
    assert_eq!(rep.mcfg_count, 1);
    assert_eq!(rep.mcfg_segments[0].ecam_base_phys, 0xB000_0000);
    assert_eq!(rep.mcfg_segments[0].end_bus, 255);
}

#[test]
fn rejects_corrupted_rsdp_and_xsdt_checksums() {
    let mut ram = vec![0u8; 0x4000];
    write_rsdp_v2(&mut ram, 0x1000, 0x2000);
    ram[0x1005] ^= 0xFF; // corrupt RSDP signature & checksum
    let bad_rsdp = discover_acpi_tables(&SlicePhysReader { ram: &ram }, 0x1000);
    assert!(!bad_rsdp.rsdp_valid);
    assert!(!bad_rsdp.xsdt_valid);
    assert_eq!(bad_rsdp.tables_verified, 0);

    // Restore valid RSDP, put corrupted XSDT checksum
    write_rsdp_v2(&mut ram, 0x1000, 0x2000);
    let mut xsdt = [0u8; 36];
    finalize_sdt(&mut xsdt, b"XSDT");
    xsdt[9] ^= 0x01;
    ram[0x2000..0x2000 + 36].copy_from_slice(&xsdt);
    let bad_xsdt = discover_acpi_tables(&SlicePhysReader { ram: &ram }, 0x1000);
    assert!(bad_xsdt.rsdp_valid);
    assert!(!bad_xsdt.xsdt_valid);
    assert_eq!(bad_xsdt.tables_verified, 0);
}

#[test]
fn clock_calibration_selects_tsc_deadline_vs_periodic_fallback() {
    let f_tsc = CpuFeatures::from_bits(CpuFeatures::TSC_DEADLINE | CpuFeatures::INVARIANT_TSC);
    let calibrated = CpuClockInfo {
        hypervisor_present: true,
        invariant_tsc: true,
        tsc_khz: 2_400_000,
        apic_bus_khz: 1_000_000,
    };
    let q_tsc = calibrated.compute_quantum(f_tsc, 5);
    assert!(q_tsc.use_tsc_deadline);
    assert_eq!(q_tsc.tsc_delta, 12_000_000);
    assert_eq!(q_tsc.lapic_periodic_init, 312_500);

    // QEMU TCG reports tsc_khz == 0 -> must select LAPIC periodic timer fallback (312_500 @ div16 = 5 ms)
    let tcg = CpuClockInfo {
        hypervisor_present: true,
        invariant_tsc: false,
        tsc_khz: 0,
        apic_bus_khz: 0,
    };
    let q_tcg = tcg.compute_quantum(f_tsc, 5);
    assert!(!q_tcg.use_tsc_deadline);
    assert_eq!(q_tcg.lapic_periodic_init, 312_500);
}
