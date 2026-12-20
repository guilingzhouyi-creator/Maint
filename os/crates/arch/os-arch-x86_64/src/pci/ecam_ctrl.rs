//! Capability-scoped PCIe Command register control (`pci` unsafe bucket: +1 -> 2/2)
//! and pure-safe 64-bit BAR & PCI Vendor-Specific (`0x09`) capability decoding.

use os_abi::constants::{
    PCI_SPEC_BAR_IS_IO, PCI_SPEC_BAR_MEM_ADDR_MASK, PCI_SPEC_BAR_TYPE_64BIT,
    PCI_SPEC_CAP_ID_VENDOR, PCI_SPEC_CFG_BAR0, PCI_SPEC_CFG_CAP_PTR, PCI_SPEC_CFG_COMMAND,
    PCI_SPEC_MAX_CAP_HOPS, PCI_SPEC_STATUS_CAP_LIST, PCI_SPEC_STD_HEADER_BYTES,
};
use os_abi::error::KernelErrorCode;

use super::ecam::{EcamReadWindow, PciEcamReadPort};

/// Restricted PCIe ECAM Command-register controller (NEVER writes any register other than `0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcamControlWindow {
    read_win: EcamReadWindow,
}

impl EcamControlWindow {
    #[must_use]
    pub const fn new(read_win: EcamReadWindow) -> Self {
        Self { read_win }
    }

    #[must_use]
    pub const fn read_window(&self) -> &EcamReadWindow {
        &self.read_win
    }

    /// Atomically read-modify-write ONLY the 16-bit PCI Command register (`0x04`) for `(bus, dev, func)`.
    /// Preserves PCI Status bits (`0x06`, write-1-to-clear) by writing strictly 16 bits at offset `0x04`.
    pub fn set_command_bits(
        &self,
        bus: u8,
        dev: u8,
        func: u8,
        set_bits: u16,
        clear_bits: u16,
    ) -> Result<u16, KernelErrorCode> {
        let cur_dword = self
            .read_win
            .read_u32(bus, dev, func, PCI_SPEC_CFG_COMMAND as u16)?;
        let cur_cmd = (cur_dword & 0xFFFF) as u16;
        let next_cmd = (cur_cmd | set_bits) & !clear_bits;
        let addr = self
            .read_win
            .checked_addr(bus, dev, func, PCI_SPEC_CFG_COMMAND as u16)?;
        // SAFETY: `checked_addr` verified `(bus, dev, func)` lies inside a validated ACPI MCFG
        // ECAM window and `offset == 0x04` (2-byte aligned PCI Command register). Writing 16 bits
        // modifies ONLY the PCI Command register without disturbing write-1-to-clear Status bits.
        unsafe {
            core::ptr::write_volatile(addr as *mut u16, next_cmd);
        }
        Ok(next_cmd)
    }
}

#[inline]
fn cfg_r32<R: PciEcamReadPort>(
    reader: &R,
    bus: u8,
    dev: u8,
    func: u8,
    off: u16,
) -> Result<u32, KernelErrorCode> {
    reader.read_u32(bus, dev, func, off)
}

/// Read a 32-bit or 64-bit MMIO BAR physical base address for `bar_idx in 0..6` (0 unsafe).
#[cold]
#[inline(never)]
pub fn read_bar64_phys<R: PciEcamReadPort>(
    reader: &R,
    bus: u8,
    dev: u8,
    func: u8,
    bar_idx: u8,
) -> Result<u64, KernelErrorCode> {
    if bar_idx >= 6 {
        return Err(KernelErrorCode::InvalidField);
    }
    let off = (PCI_SPEC_CFG_BAR0 + usize::from(bar_idx) * 4) as u16;
    let raw_lo = cfg_r32(reader, bus, dev, func, off)?;
    if raw_lo == 0 || (raw_lo & PCI_SPEC_BAR_IS_IO) != 0 {
        return Err(KernelErrorCode::Unsupported);
    }
    let lo = u64::from(raw_lo & PCI_SPEC_BAR_MEM_ADDR_MASK);
    let is_64 = (raw_lo & 0x06) == PCI_SPEC_BAR_TYPE_64BIT;
    let hi = if is_64 {
        if bar_idx >= 5 {
            return Err(KernelErrorCode::InvalidField);
        }
        u64::from(cfg_r32(reader, bus, dev, func, off + 4)?)
    } else {
        0
    };
    let phys = lo | (hi << 32);
    if phys == 0 {
        return Err(KernelErrorCode::ResourceNotFound);
    }
    Ok(phys)
}

/// Decoded PCI-SIG Vendor-Specific Capability (`cap_id == 0x09`) header + extended fields.
/// Matches standard VirtIO 1.2 PCI capability layout (`cfg_type`, `bar`, `offset`, `length`,
/// plus optional `notify_off_multiplier` when `cap_len >= 20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PciVendorCapInfo {
    pub cap_offset: u8,
    pub cap_len: u8,
    pub cfg_type: u8,
    pub bar: u8,
    pub bar_offset: u32,
    pub length: u32,
    pub extra_u32: u32,
}

/// Walk the standard PCI capability linked list (`<= 48` hops) and extract all Vendor-Specific
/// (`0x09`) capabilities into `out` (0 unsafe, 0 heap).
#[cold]
#[inline(never)]
pub fn scan_pci_vendor_caps<R: PciEcamReadPort>(
    reader: &R,
    bus: u8,
    dev: u8,
    func: u8,
    out: &mut [PciVendorCapInfo],
) -> Result<usize, KernelErrorCode> {
    let cmd_status = cfg_r32(reader, bus, dev, func, PCI_SPEC_CFG_COMMAND as u16)?;
    let status = ((cmd_status >> 16) & 0xFFFF) as u16;
    if (status & PCI_SPEC_STATUS_CAP_LIST) == 0 {
        return Ok(0);
    }
    let cap_word = cfg_r32(reader, bus, dev, func, PCI_SPEC_CFG_CAP_PTR as u16)?;
    let mut ptr = (cap_word & 0xFC) as usize;
    let mut hops = 0u8;
    let mut count = 0usize;

    while ptr >= 0x40
        && ptr + 16 <= PCI_SPEC_STD_HEADER_BYTES
        && hops < PCI_SPEC_MAX_CAP_HOPS
        && count < out.len()
    {
        let w0 = cfg_r32(reader, bus, dev, func, ptr as u16)?;
        let cap_id = (w0 & 0xFF) as u8;
        let next = ((w0 >> 8) & 0xFC) as usize;
        let cap_len = ((w0 >> 16) & 0xFF) as u8;
        let cfg_type = ((w0 >> 24) & 0xFF) as u8;

        if cap_id == PCI_SPEC_CAP_ID_VENDOR && usize::from(cap_len) >= 16 {
            let w1 = cfg_r32(reader, bus, dev, func, (ptr + 4) as u16)?;
            let bar = (w1 & 0xFF) as u8;
            let bar_offset = cfg_r32(reader, bus, dev, func, (ptr + 8) as u16)?;
            let length = cfg_r32(reader, bus, dev, func, (ptr + 12) as u16)?;
            let extra_u32 = if usize::from(cap_len) >= 20 && ptr + 20 <= PCI_SPEC_STD_HEADER_BYTES {
                cfg_r32(reader, bus, dev, func, (ptr + 16) as u16)?
            } else {
                0
            };
            out[count] = PciVendorCapInfo {
                cap_offset: ptr as u8,
                cap_len,
                cfg_type,
                bar,
                bar_offset,
                length,
                extra_u32,
            };
            count += 1;
        }
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
        hops += 1;
    }
    Ok(count)
}
