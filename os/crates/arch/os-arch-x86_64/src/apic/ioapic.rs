//! IOAPIC redirection entry encoder & default-masked MMIO programmer (`apic` unsafe budget).

use os_abi::error::KernelErrorCode;

pub const IOAPIC_REDIR_MASKED: u64 = 1 << 16;
/// Standard x86_64 LAPIC physical MSI target window (Intel SDM Vol. 3 §10.11).
pub const X86_MSI_ADDR_BASE: u64 = super::lapic::LAPIC_DEFAULT_PHYS_BASE;

/// Pure host-testable x86_64 edge-triggered Fixed-delivery PCIe MSI/MSI-X `(msg_addr, msg_data)` encoder.
pub const fn encode_x86_msi_msg(
    dest_apic_id: u8,
    vector: u8,
) -> Result<(u64, u32), KernelErrorCode> {
    if vector < 0x20 || vector >= 0xF0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let addr = X86_MSI_ADDR_BASE | ((dest_apic_id as u64) << 12);
    let data = vector as u32;
    Ok((addr, data))
}

/// Pure host-testable 64-bit IOAPIC Redirection Table Entry (RTE) encoder.
pub const fn encode_ioapic_redir(
    vector: u8,
    dest_apic_id: u8,
    masked: bool,
) -> Result<u64, KernelErrorCode> {
    if vector < 0x20 {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut rte = (vector as u64) | ((dest_apic_id as u64) << 56);
    if masked {
        rte |= IOAPIC_REDIR_MASKED;
    }
    Ok(rte)
}

/// Program one IOAPIC IRQ redirection entry (`0..24`, edge-triggered physical destination).
///
/// # Safety
/// Caller guarantees `ioapic_virt_base` is a valid HHDM-mapped IOAPIC MMIO page at CPL0 and
/// IDT `vector` is installed before unmasking (`masked == false`).
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: Caller passes validated HHDM IOAPIC MMIO base and installed IDT vector at CPL0.
pub unsafe fn ioapic_route_irq(
    ioapic_virt_base: u64,
    irq: u16,
    vector: u8,
    dest_apic_id: u8,
    masked: bool,
) -> Result<(), KernelErrorCode> {
    if irq >= 24 {
        return Err(KernelErrorCode::InvalidField);
    }
    if ioapic_virt_base == 0 || !ioapic_virt_base.is_multiple_of(16) {
        return Err(KernelErrorCode::UnsupportedArch);
    }
    let rte = encode_ioapic_redir(vector, dest_apic_id, masked)?;
    let reg_win = ioapic_virt_base
        .checked_add(0x10)
        .ok_or(KernelErrorCode::InvalidField)?;
    let reg_lo = u32::from(irq) * 2 + 0x10;
    // SAFETY: Caller guarantees valid HHDM IOAPIC MMIO window; writes high dword before unmasking low dword.
    unsafe {
        core::ptr::write_volatile(ioapic_virt_base as *mut u32, reg_lo + 1);
        core::ptr::write_volatile(reg_win as *mut u32, (rte >> 32) as u32);
        core::ptr::write_volatile(ioapic_virt_base as *mut u32, reg_lo);
        core::ptr::write_volatile(reg_win as *mut u32, rte as u32);
    }
    Ok(())
}

/// Mask a single IOAPIC IRQ line via its HHDM-mapped MMIO window (`reg_sel`/`reg_win`).
///
/// # Safety
/// Caller guarantees `ioapic_virt_base` is a valid HHDM-mapped IOAPIC MMIO page at CPL0.
pub unsafe fn ioapic_mask_irq(ioapic_virt_base: u64, irq: u16) -> Result<(), KernelErrorCode> {
    if irq >= 24 {
        return Err(KernelErrorCode::InvalidField);
    }
    if ioapic_virt_base == 0 || !ioapic_virt_base.is_multiple_of(16) {
        return Err(KernelErrorCode::UnsupportedArch);
    }
    let reg_win = ioapic_virt_base
        .checked_add(0x10)
        .ok_or(KernelErrorCode::InvalidField)?;
    let entry = u32::from(irq) * 2 + 0x10;
    // SAFETY: Caller guarantees valid HHDM-mapped IOAPIC MMIO window; sets mask bit 16.
    unsafe {
        core::ptr::write_volatile(ioapic_virt_base as *mut u32, entry);
        let low = core::ptr::read_volatile(reg_win as *const u32);
        core::ptr::write_volatile(reg_win as *mut u32, low | (1 << 16));
    }
    Ok(())
}
