//! Read-only validated PCIe ECAM configuration header, BAR, MSI-X, and ACS capability parser.
//!
//! Strictly adheres to PCI-SIG standard offsets (`os_abi::constants::pci_spec::PCI_SPEC_*`).
//! Ring 0 NEVER writes PCIe MMIO or decodes vendor-specific product logic during discovery.

use os_abi::arch_port::BusRootScanPort;
use os_abi::codec::{read_u16_le, read_u32_le};
use os_abi::constants::{
    BUS_KIND_PCIE_ECAM, PCI_SPEC_BAR_IS_IO, PCI_SPEC_BAR_MEM_ADDR_MASK, PCI_SPEC_BAR_TYPE_64BIT,
    PCI_SPEC_CAP_ID_MSIX, PCI_SPEC_CFG_BAR0, PCI_SPEC_CFG_BRIDGE_BUS_NUMS, PCI_SPEC_CFG_CAP_PTR,
    PCI_SPEC_CFG_DEVICE_ID, PCI_SPEC_CFG_HEADER_TYPE, PCI_SPEC_CFG_IRQ_LINE,
    PCI_SPEC_CFG_REV_CLASS, PCI_SPEC_CFG_STATUS, PCI_SPEC_CFG_VENDOR_ID, PCI_SPEC_ECAM_FUNC_BYTES,
    PCI_SPEC_ECAP_BASE, PCI_SPEC_ECAP_ID_ACS, PCI_SPEC_ECAP_ID_PASID, PCI_SPEC_ECAP_ID_SRIOV,
    PCI_SPEC_HEADER_MULTIFUNC, PCI_SPEC_HEADER_TYPE_BRIDGE, PCI_SPEC_HEADER_TYPE_MASK,
    PCI_SPEC_MAX_CAP_HOPS, PCI_SPEC_STATUS_CAP_LIST, PCI_SPEC_STD_HEADER_BYTES,
    PCI_SPEC_VENDOR_INVALID, SVC_DEV_FLAG_ACS_ISOLATED, SVC_DEV_FLAG_IOMMU_PROTECTED,
    SVC_DEV_FLAG_MSIX_CAPABLE, SVC_DEV_FLAG_PASID_CAPABLE, SVC_DEV_FLAG_SRIOV_CAPABLE,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::error::KernelErrorCode;

use crate::acpi::McfgSegment;

/// Pack `(bus, device, function)` into canonical 16-bit PCIe BDF encoding.
#[inline(always)]
#[must_use]
pub const fn encode_bdf(bus: u8, dev: u8, func: u8) -> u16 {
    ((bus as u16) << 8) | (((dev as u16) & 0x1F) << 3) | ((func as u16) & 0x07)
}

/// Architecture-neutral read-only PCIe ECAM configuration reader (0 write operations).
pub trait PciEcamReadPort {
    fn read_u32(&self, bus: u8, dev: u8, func: u8, offset: u16) -> Result<u32, KernelErrorCode>;
}

/// Bounds-checked read-only PCIe ECAM window derived from a validated ACPI `MCFG` segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcamReadWindow {
    hhdm_base: u64,
    segment: McfgSegment,
}

impl EcamReadWindow {
    /// Construct a validated read-only ECAM window mapped via the kernel's higher-half direct map.
    pub const fn new(hhdm_offset: u64, segment: McfgSegment) -> Result<Self, KernelErrorCode> {
        if segment.ecam_base_phys == 0 || segment.end_bus < segment.start_bus {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(hhdm_base) = hhdm_offset.checked_add(segment.ecam_base_phys) else {
            return Err(KernelErrorCode::InvalidField);
        };
        Ok(Self { hhdm_base, segment })
    }

    #[inline(always)]
    #[must_use]
    pub const fn segment(&self) -> McfgSegment {
        self.segment
    }

    /// Compute the exact 4-byte-aligned ECAM offset within this segment, failing closed on bounds.
    #[inline]
    pub const fn checked_addr(
        &self,
        bus: u8,
        dev: u8,
        func: u8,
        offset: u16,
    ) -> Result<u64, KernelErrorCode> {
        if bus < self.segment.start_bus
            || bus > self.segment.end_bus
            || dev >= 32
            || func >= 8
            || (offset as usize) + 4 > PCI_SPEC_ECAM_FUNC_BYTES
            || (offset & 0x3) != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let rel_bus = (bus - self.segment.start_bus) as u64;
        let byte_off =
            (rel_bus << 20) | ((dev as u64) << 15) | ((func as u64) << 12) | (offset as u64);
        match self.hhdm_base.checked_add(byte_off) {
            Some(addr) => Ok(addr),
            None => Err(KernelErrorCode::InvalidField),
        }
    }
}

impl PciEcamReadPort for EcamReadWindow {
    #[cold]
    #[inline(never)]
    fn read_u32(&self, bus: u8, dev: u8, func: u8, offset: u16) -> Result<u32, KernelErrorCode> {
        let addr = self.checked_addr(bus, dev, func, offset)?;
        // SAFETY: `checked_addr` verified `bus` lies in validated ACPI `MCFG` `[start_bus..=end_bus]`,
        // `dev < 32`, `func < 8`, `offset` is 4-byte aligned and `< 4096`. Read-only volatile access
        // performs zero MMIO writes and returns a plain `u32` value without escaping any pointer.
        Ok(unsafe { core::ptr::read_volatile(addr as *const u32) })
    }
}

/// Parsed read-only metadata for one discovered PCIe function (`0` unsafe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcieParsedFunction {
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
    pub header_type: u8,
    pub multi_function: bool,
    pub bar_count: u8,
    pub bar0_phys: u64,
    pub irq_line: u8,
    pub has_msix: bool,
    pub has_acs: bool,
}

/// Walk standard PCI capability list (`<= 48` hops) to detect MSI-X (`PCI_SPEC_CAP_ID_MSIX`).
#[must_use]
pub fn decode_msix_cap(cfg: &[u8]) -> bool {
    if cfg.len() < PCI_SPEC_STD_HEADER_BYTES {
        return false;
    }
    let status = read_u16_le(cfg, PCI_SPEC_CFG_STATUS);
    if (status & PCI_SPEC_STATUS_CAP_LIST) == 0 {
        return false;
    }
    let mut ptr = usize::from(cfg[PCI_SPEC_CFG_CAP_PTR] & !0x3);
    let mut hops = 0u8;
    while ptr >= 0x40 && ptr + 2 <= PCI_SPEC_STD_HEADER_BYTES && hops < 48 {
        if cfg[ptr] == PCI_SPEC_CAP_ID_MSIX {
            return true;
        }
        let next = usize::from(cfg[ptr + 1] & !0x3);
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
        hops += 1;
    }
    false
}

/// Walk PCIe extended capability list (`0x100..0x1000`, `<= 48` hops) to detect ACS (`0x000D`).
#[must_use]
pub fn decode_pcie_acs_cap(cfg: &[u8]) -> bool {
    if cfg.len() < PCI_SPEC_ECAM_FUNC_BYTES {
        return false;
    }
    let mut ptr = PCI_SPEC_ECAP_BASE;
    let mut hops = 0u8;
    while ptr >= PCI_SPEC_ECAP_BASE && ptr + 4 <= cfg.len() && hops < 48 {
        let hdr = read_u32_le(cfg, ptr);
        if hdr == 0 || hdr == u32::MAX {
            break;
        }
        let cap_id = (hdr & 0xFFFF) as u16;
        if cap_id == PCI_SPEC_ECAP_ID_ACS {
            return true;
        }
        let next = ((hdr >> 20) & 0x0FFC) as usize;
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
        hops += 1;
    }
    false
}

/// Parse a validated 256-byte or 4096-byte PCIe configuration slice (`0` unsafe).
pub fn parse_pcie_config_function(
    cfg: &[u8],
) -> Result<Option<PcieParsedFunction>, KernelErrorCode> {
    if cfg.len() < PCI_SPEC_STD_HEADER_BYTES {
        return Err(KernelErrorCode::InvalidLength);
    }
    let vendor_id = read_u16_le(cfg, PCI_SPEC_CFG_VENDOR_ID);
    if vendor_id == PCI_SPEC_VENDOR_INVALID || vendor_id == 0 {
        return Ok(None);
    }
    let device_id = read_u16_le(cfg, PCI_SPEC_CFG_DEVICE_ID);
    let rev_class = read_u32_le(cfg, PCI_SPEC_CFG_REV_CLASS);
    let revision = (rev_class & 0xFF) as u8;
    let prog_if = ((rev_class >> 8) & 0xFF) as u8;
    let subclass = ((rev_class >> 16) & 0xFF) as u8;
    let class_code = ((rev_class >> 24) & 0xFF) as u8;
    let raw_hdr = cfg[PCI_SPEC_CFG_HEADER_TYPE];
    let header_type = raw_hdr & PCI_SPEC_HEADER_TYPE_MASK;
    let multi_function = (raw_hdr & PCI_SPEC_HEADER_MULTIFUNC) != 0;
    let irq_line = cfg[PCI_SPEC_CFG_IRQ_LINE];

    let max_bars = if header_type == 0 { 6usize } else { 2usize };
    let mut bar_count = 0u8;
    let mut bar0_phys = 0u64;
    let mut i = 0usize;
    while i < max_bars {
        let raw = read_u32_le(cfg, PCI_SPEC_CFG_BAR0 + i * 4);
        if raw != 0 {
            bar_count = bar_count.saturating_add(1);
            let is_mem = (raw & PCI_SPEC_BAR_IS_IO) == 0;
            let is_64 = is_mem && ((raw & 0x06) == PCI_SPEC_BAR_TYPE_64BIT);
            if i == 0 && is_mem {
                let lo = u64::from(raw & PCI_SPEC_BAR_MEM_ADDR_MASK);
                let hi = if is_64 && i + 1 < max_bars {
                    u64::from(read_u32_le(cfg, PCI_SPEC_CFG_BAR0 + (i + 1) * 4))
                } else {
                    0
                };
                bar0_phys = lo | (hi << 32);
            }
            if is_64 {
                i += 2;
                continue;
            }
        }
        i += 1;
    }

    Ok(Some(PcieParsedFunction {
        vendor_id,
        device_id,
        class_code,
        subclass,
        prog_if,
        revision,
        header_type,
        multi_function,
        bar_count,
        bar0_phys,
        irq_line,
        has_msix: decode_msix_cap(cfg),
        has_acs: decode_pcie_acs_cap(cfg),
    }))
}

/// PCIe extended capabilities (`0x100..0x1000`) decoded directly via `PciEcamReadPort` (0 stack copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PcieExtCaps {
    pub has_acs: bool,
    pub has_pasid: bool,
    pub has_sriov: bool,
}

/// Walk PCIe extended capability list (`0x100..0x1000`, `<= 48` hops) directly via `PciEcamReadPort`.
pub fn walk_pcie_ecaps_port<R: PciEcamReadPort>(
    reader: &R,
    bus: u8,
    dev: u8,
    func: u8,
) -> PcieExtCaps {
    let mut caps = PcieExtCaps::default();
    let mut ptr = PCI_SPEC_ECAP_BASE;
    let mut hops = 0u8;
    while ptr >= PCI_SPEC_ECAP_BASE
        && ptr + 4 <= PCI_SPEC_ECAM_FUNC_BYTES
        && hops < PCI_SPEC_MAX_CAP_HOPS
    {
        let Ok(hdr) = reader.read_u32(bus, dev, func, ptr as u16) else {
            break;
        };
        if hdr == 0 || hdr == u32::MAX {
            break;
        }
        let cap_id = (hdr & 0xFFFF) as u16;
        if cap_id == PCI_SPEC_ECAP_ID_ACS {
            caps.has_acs = true;
        } else if cap_id == PCI_SPEC_ECAP_ID_PASID {
            caps.has_pasid = true;
        } else if cap_id == PCI_SPEC_ECAP_ID_SRIOV {
            caps.has_sriov = true;
        }
        let next = ((hdr >> 20) & 0x0FFC) as usize;
        if next == 0 || next == ptr {
            break;
        }
        ptr = next;
        hops += 1;
    }
    caps
}

/// Bridge-pruned read-only scan of an ACPI `MCFG` PCIe segment via `PciEcamReadPort`.
///
/// Tracks Type 1 PCI-to-PCI bridge `[secondary..=subordinate]` bus ranges in a 256-bit bitmap so
/// unpopulated bus numbers are skipped in 0 MMIO reads, and walks live PCIe extended capabilities
/// (`0x100..0x1000`) directly via `reader` for real ACS, PASID, and SR-IOV detection.
#[cold]
#[inline(never)]
pub fn scan_mcfg_segment_readonly<R: PciEcamReadPort>(
    reader: &R,
    segment: McfgSegment,
    iommu_unit_idx: u8,
    iommu_protected: bool,
    start_uid: u32,
    out: &mut [DeviceDesc],
) -> Result<usize, KernelErrorCode> {
    if segment.end_bus < segment.start_bus || start_uid == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut count = 0usize;
    let mut next_uid = start_uid;
    let mut cfg = [0u8; PCI_SPEC_STD_HEADER_BYTES];
    let mut active_buses = [0u64; 4];
    active_buses[usize::from(segment.start_bus >> 6)] |= 1u64 << (segment.start_bus & 63);

    let mut bus = segment.start_bus;
    loop {
        if ((active_buses[usize::from(bus >> 6)] >> (bus & 63)) & 1) != 0 {
            for dev in 0u8..32 {
                let id0 = reader.read_u32(bus, dev, 0, 0)?;
                let vendor0 = (id0 & 0xFFFF) as u16;
                if vendor0 == PCI_SPEC_VENDOR_INVALID || vendor0 == 0 {
                    continue;
                }
                let hdr_word = reader.read_u32(bus, dev, 0, 0x0C)?;
                let hdr_byte = ((hdr_word >> 16) & 0xFF) as u8;
                let max_func = if (hdr_byte & PCI_SPEC_HEADER_MULTIFUNC) != 0 {
                    8u8
                } else {
                    1u8
                };
                for func in 0u8..max_func {
                    if count >= out.len() {
                        return Ok(count);
                    }
                    let id = reader.read_u32(bus, dev, func, 0)?;
                    let v = (id & 0xFFFF) as u16;
                    if v == PCI_SPEC_VENDOR_INVALID || v == 0 {
                        continue;
                    }
                    let mut off = 0u16;
                    while usize::from(off) < PCI_SPEC_STD_HEADER_BYTES {
                        let word = reader.read_u32(bus, dev, func, off)?;
                        let dst = usize::from(off);
                        cfg[dst..dst + 4].copy_from_slice(&word.to_le_bytes());
                        off += 4;
                    }
                    let Some(parsed) = parse_pcie_config_function(&cfg)? else {
                        continue;
                    };
                    if parsed.header_type == PCI_SPEC_HEADER_TYPE_BRIDGE {
                        let bus_nums = read_u32_le(&cfg, PCI_SPEC_CFG_BRIDGE_BUS_NUMS);
                        let sec = ((bus_nums >> 8) & 0xFF) as u8;
                        let sub = ((bus_nums >> 16) & 0xFF) as u8;
                        if sec > bus && sec <= sub {
                            let lo = sec.max(segment.start_bus);
                            let hi = sub.min(segment.end_bus);
                            let mut b = lo;
                            while b <= hi {
                                active_buses[usize::from(b >> 6)] |= 1u64 << (b & 63);
                                if b == u8::MAX {
                                    break;
                                }
                                b += 1;
                            }
                        }
                    }
                    let ecaps = walk_pcie_ecaps_port(reader, bus, dev, func);
                    let mut flags = 0u16;
                    if parsed.has_msix {
                        flags |= SVC_DEV_FLAG_MSIX_CAPABLE;
                    }
                    if iommu_protected {
                        flags |= SVC_DEV_FLAG_IOMMU_PROTECTED;
                    }
                    if parsed.has_acs || ecaps.has_acs {
                        flags |= SVC_DEV_FLAG_ACS_ISOLATED;
                    }
                    if ecaps.has_pasid {
                        flags |= SVC_DEV_FLAG_PASID_CAPABLE;
                    }
                    if ecaps.has_sriov {
                        flags |= SVC_DEV_FLAG_SRIOV_CAPABLE;
                    }
                    let bdf = encode_bdf(bus, dev, func);
                    out[count] = DeviceDesc {
                        device_uid: next_uid,
                        bus_kind: BUS_KIND_PCIE_ECAM,
                        segment: segment.segment_group,
                        bus_addr_bdf: u32::from(bdf),
                        vendor_id: parsed.vendor_id,
                        device_id: parsed.device_id,
                        class_code: parsed.class_code,
                        subclass: parsed.subclass,
                        prog_if: parsed.prog_if,
                        revision: parsed.revision,
                        bar_count: parsed.bar_count,
                        iommu_unit_idx,
                        irq_hint: u16::from(parsed.irq_line),
                        compat_hash: 0,
                        bar0_phys: parsed.bar0_phys,
                        bar0_len: if parsed.bar0_phys != 0 { 4096 } else { 0 },
                        acs_group_id: u32::from(bdf),
                        flags,
                        ..DeviceDesc::empty()
                    }
                    .seal();
                    count += 1;
                    next_uid = next_uid
                        .checked_add(1)
                        .ok_or(KernelErrorCode::QuotaExceeded)?;
                }
            }
        }
        if bus == segment.end_bus {
            break;
        }
        bus += 1;
    }
    Ok(count)
}

/// High-cohesion Ring 0 PCIe ECAM root bus scanner adapter implementing `os_abi::BusRootScanPort`.
pub struct McfgBusScanner<'a, R: PciEcamReadPort> {
    pub reader: &'a R,
    pub segment: McfgSegment,
    pub iommu_unit_idx: u8,
    pub iommu_protected: bool,
}

impl<R: PciEcamReadPort> BusRootScanPort for McfgBusScanner<'_, R> {
    fn scan_root_devices(
        &self,
        start_uid: u32,
        out: &mut [DeviceDesc],
    ) -> Result<usize, KernelErrorCode> {
        scan_mcfg_segment_readonly(
            self.reader,
            self.segment,
            self.iommu_unit_idx,
            self.iommu_protected,
            start_uid,
            out,
        )
    }
}

// ── Consolidated Submodule: `ecam_ctrl` ─────────────────────────────────────
/// Capability-scoped PCIe Command register control (`pci` unsafe bucket: +1 -> 2/2)
/// and pure-safe 64-bit BAR & PCI Vendor-Specific (`0x09`) capability decoding.
pub mod ecam_ctrl {
    use os_abi::constants::{
        PCI_SPEC_BAR_IS_IO, PCI_SPEC_BAR_MEM_ADDR_MASK, PCI_SPEC_BAR_TYPE_64BIT,
        PCI_SPEC_CAP_ID_VENDOR, PCI_SPEC_CFG_BAR0, PCI_SPEC_CFG_CAP_PTR, PCI_SPEC_CFG_COMMAND,
        PCI_SPEC_MAX_CAP_HOPS, PCI_SPEC_STATUS_CAP_LIST, PCI_SPEC_STD_HEADER_BYTES,
    };
    use os_abi::error::KernelErrorCode;

    use super::super::ecam::{EcamReadWindow, PciEcamReadPort};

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
                let mut words = [0u32; 4];
                let count_w = if usize::from(cap_len) >= 20 && ptr + 20 <= PCI_SPEC_STD_HEADER_BYTES
                {
                    4usize
                } else {
                    3usize
                };
                for (k, slot) in words.iter_mut().take(count_w).enumerate() {
                    *slot = cfg_r32(reader, bus, dev, func, (ptr + 4 + k * 4) as u16)?;
                }
                out[count] = PciVendorCapInfo {
                    cap_offset: ptr as u8,
                    cap_len,
                    cfg_type,
                    bar: (words[0] & 0xFF) as u8,
                    bar_offset: words[1],
                    length: words[2],
                    extra_u32: words[3],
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
}

// ── Consolidated Submodule: `enumerator` ─────────────────────────────────────
/// Unified DMAR-bound PCIe ECAM hardware enumerator (`EcamTopologyEnumerator`, `0` unsafe,
/// `#![no_std]`, zero heap).
///
/// Combines bridge-pruned ECAM discovery with ACPI DMAR DRHD scope resolution and deterministic
/// `stable_device_uid` assignment, implementing `os_abi::ports::HardwareEnumeratorPort`.
pub mod enumerator {
    use os_abi::constants::{BUS_KIND_PCIE_ECAM, SVC_DEV_FLAG_IOMMU_PROTECTED};
    use os_abi::device_abi::{BusKind, DeviceDesc};
    use os_abi::error::KernelErrorCode;
    use os_abi::hw_inventory_snapshot::stable_device_uid;
    use os_abi::ports::HardwareEnumeratorPort;

    use crate::acpi::{DmarInfo, McfgSegment};
    use crate::pci::ecam::{PciEcamReadPort, scan_mcfg_segment_readonly};

    /// DMAR-aware bridge-pruned PCIe segment scan assigning deterministic `stable_device_uid`s and
    /// authoritative per-BDF `iommu_unit_idx` + `SVC_DEV_FLAG_IOMMU_PROTECTED` flags (`0` unsafe).
    #[cold]
    #[inline(never)]
    pub fn scan_mcfg_segment_with_dmar<R: PciEcamReadPort>(
        reader: &R,
        segment: McfgSegment,
        dmar: Option<&DmarInfo>,
        out: &mut [DeviceDesc],
    ) -> Result<usize, KernelErrorCode> {
        let count = scan_mcfg_segment_readonly(reader, segment, 0, false, 1, out)?;
        for desc in &mut out[..count] {
            let bdf = desc.bus_addr_bdf as u16;
            let bus = (bdf >> 8) as u8;
            let dev = ((bdf >> 3) & 0x1F) as u8;
            let func = (bdf & 0x07) as u8;
            desc.device_uid = stable_device_uid(
                BUS_KIND_PCIE_ECAM,
                segment.segment_group,
                desc.bus_addr_bdf,
                desc.vendor_id,
                desc.device_id,
                desc.revision,
            );
            if let Some(unit_idx) = dmar
                .and_then(|d| d.resolve_iommu_unit_for_bdf(segment.segment_group, bus, dev, func))
            {
                desc.iommu_unit_idx = unit_idx;
                desc.flags |= SVC_DEV_FLAG_IOMMU_PROTECTED;
            } else {
                desc.iommu_unit_idx = 0;
                desc.flags &= !SVC_DEV_FLAG_IOMMU_PROTECTED;
            }
            *desc = desc.seal();
        }
        Ok(count)
    }

    /// Unified `HardwareEnumeratorPort` adapter binding an `MCFG` ECAM window and optional `DMAR` info.
    pub struct EcamTopologyEnumerator<'a, R: PciEcamReadPort> {
        pub reader: &'a R,
        pub segment: McfgSegment,
        pub dmar: Option<&'a DmarInfo>,
        pub epoch: u32,
    }

    impl<'a, R: PciEcamReadPort> EcamTopologyEnumerator<'a, R> {
        #[must_use]
        pub const fn new(
            reader: &'a R,
            segment: McfgSegment,
            dmar: Option<&'a DmarInfo>,
            epoch: u32,
        ) -> Self {
            Self {
                reader,
                segment,
                dmar,
                epoch,
            }
        }
    }

    impl<R: PciEcamReadPort> HardwareEnumeratorPort for EcamTopologyEnumerator<'_, R> {
        fn bus_kind(&self) -> BusKind {
            BusKind::PCIE_ECAM
        }

        fn topology_epoch(&self) -> u32 {
            self.epoch
        }

        fn enumerate_devices(&self, out: &mut [DeviceDesc]) -> usize {
            scan_mcfg_segment_with_dmar(self.reader, self.segment, self.dmar, out).unwrap_or(0)
        }
    }
}
