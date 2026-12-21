//! Host contract tests for Stage Q4 LAPIC IPI encoding & dynamic `< 1 MiB` AP trampoline builder.

use os_abi::boot::MemoryMapEntryV2;
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
use os_abi::constants::{KERN_MEM_TYPE_RESERVED, KERN_MEM_TYPE_USABLE};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::apic::{
    AP_TRAMP_OFF_GDT, AP_TRAMP_OFF_GDTR, AP_TRAMP_OFF_PARAMS, LAPIC_TLB_SHOOTDOWN_VECTOR,
    LapicIpiKind, build_ap_trampoline_page, select_ap_trampoline_page,
};

#[test]
fn lapic_ipi_kind_encodes_fixed_init_and_sipi_fail_closed() {
    assert_eq!(
        LapicIpiKind::Fixed(LAPIC_TLB_SHOOTDOWN_VECTOR).encode_icr_lo(),
        Ok(0x0000_40FE)
    );
    assert_eq!(
        LapicIpiKind::Fixed(0x1F).encode_icr_lo(),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(LapicIpiKind::Init.encode_icr_lo(), Ok(0x0000_4500));
    assert_eq!(
        LapicIpiKind::Startup { vector_page: 0x10 }.encode_icr_lo(),
        Ok(0x0000_4610)
    );
    assert_eq!(
        LapicIpiKind::Startup { vector_page: 0 }.encode_icr_lo(),
        Err(KernelErrorCode::InvalidField)
    );
}

fn sealed_mem_entry(base_phys: u64, len_bytes: u64, mem_type: u8) -> MemoryMapEntryV2 {
    let raw = MemoryMapEntryV2 {
        base_phys,
        len_bytes,
        mem_type,
        flags: 0,
        reserved0: 0,
        entry_crc32c: 0,
        reserved1: [0u8; 24],
    };
    MemoryMapEntryV2::from_le_bytes(&raw.to_le_bytes())
}

#[test]
fn select_ap_trampoline_page_picks_dynamic_usable_low_page() {
    let reserved = sealed_mem_entry(0x0000_0000, 0x0002_0000, KERN_MEM_TYPE_RESERVED);
    let usable_low = sealed_mem_entry(0x0002_3000, 0x0004_0000, KERN_MEM_TYPE_USABLE);
    let high_only = sealed_mem_entry(0x0020_0000, 0x0400_0000, KERN_MEM_TYPE_USABLE);

    assert_eq!(select_ap_trampoline_page(&[reserved, high_only]), None);
    assert_eq!(
        select_ap_trampoline_page(&[reserved, usable_low, high_only]),
        Some(0x0002_3000)
    );
}

#[test]
fn build_ap_trampoline_page_validates_and_links_real_pm_lm_stubs() {
    let mut page = [0xAAu8; 4096];
    let tramp_phys = 0x0002_3000u64;
    let cr3_phys = 0x0040_0000u64;
    let stack_top = 0xFFFF_FFFF_8002_0000u64;
    let entry_rip = 0xFFFF_FFFF_8000_1234u64;

    assert_eq!(
        build_ap_trampoline_page(tramp_phys, cr3_phys, stack_top, entry_rip, 1, &mut page),
        Ok(0x23)
    );

    // 16-bit Real Mode entry starts with `cli; cld; mov ax, cs` and jumps to `tramp_phys + 0x40`.
    assert_eq!(&page[0..4], &[0xFA, 0xFC, 0x8C, 0xC8]);
    assert_eq!(read_u32_le(&page, 26), (tramp_phys as u32) + 0x40);
    assert_eq!(read_u16_le(&page, 30), 0x0008);

    // 32-bit Protected Mode stub loads `cr3_phys` from `tramp_phys + 0x140` and jumps to `+0x90`.
    assert_eq!(read_u32_le(&page, 0x40 + 20), (tramp_phys as u32) + 0x140);
    assert_eq!(read_u32_le(&page, 0x40 + 53), (tramp_phys as u32) + 0x90);
    assert_eq!(read_u16_le(&page, 0x40 + 57), 0x0018);

    // GDTR, GDT, and parameter block offsets.
    assert_eq!(read_u16_le(&page, AP_TRAMP_OFF_GDTR), 31);
    assert_eq!(
        read_u32_le(&page, AP_TRAMP_OFF_GDTR + 2),
        (tramp_phys as u32) + (AP_TRAMP_OFF_GDT as u32)
    );
    assert_eq!(read_u64_le(&page, AP_TRAMP_OFF_PARAMS), cr3_phys);
    assert_eq!(read_u64_le(&page, AP_TRAMP_OFF_PARAMS + 8), stack_top);
    assert_eq!(read_u64_le(&page, AP_TRAMP_OFF_PARAMS + 16), entry_rip);
    assert_eq!(read_u32_le(&page, AP_TRAMP_OFF_PARAMS + 24), 1);

    // Reject unaligned, above-1MiB, unaligned stack, or lower-half entry RIP.
    assert_eq!(
        build_ap_trampoline_page(0x0010_0000, cr3_phys, stack_top, entry_rip, 1, &mut page),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        build_ap_trampoline_page(tramp_phys, cr3_phys, stack_top + 8, entry_rip, 1, &mut page),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        build_ap_trampoline_page(tramp_phys, cr3_phys, stack_top, 0x0000_1000, 1, &mut page),
        Err(KernelErrorCode::InvalidField)
    );
}
