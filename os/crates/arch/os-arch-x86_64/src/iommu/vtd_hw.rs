//! Real Intel VT-d hardware DMA Remapping Table engine (`iommu` unsafe bucket: +4 -> 6/14).
//!
//! Enforces `SYSTEM_ARCHITECTURE.md §6.3`:
//! - Default-deny DMA: unattached PCIe BDFs and unmapped IOVAs fault closed in VT-d hardware.
//! - Dynamically inspects `CAP_REG.SAGAW` (supports both 39-bit 3-level QEMU default and
//!   48-bit 4-level silicon) and `ECAP_REG.IRO` (dynamic IOTLB register offset).
//! - Strict 4 KiB alignment, W^X (never sets execute bits on DMA SL PTEs), synchronous IOTLB flush.

use os_abi::arch_port::FrameId;
use os_abi::error::KernelErrorCode;

use super::vtd::{
    VTD_ADDR_MASK, VTD_CCMD_GLOBAL, VTD_CCMD_ICC, VTD_GCMD_SRTP, VTD_GCMD_TE, VTD_GSTS_CMD_MASK,
    VTD_GSTS_RTPS, VTD_GSTS_TES, VTD_IOTLB_DOMAIN, VTD_IOTLB_DR, VTD_IOTLB_DW, VTD_IOTLB_GLOBAL,
    VTD_IOTLB_IVT, VTD_POLL_SPINS, VTD_REG_CAP, VTD_REG_CCMD, VTD_REG_ECAP, VTD_REG_GCMD,
    VTD_REG_GSTS, VTD_REG_RTADDR, VTD_SL_READ, VTD_SL_WRITE,
};
use crate::paging::{PAGE_BYTES, phys_to_hhdm, zero_frame};

const MAX_DOMAINS: usize = 8;

/// Hardware-supported Second-Level Adjusted Guest Address Width selected from `CAP_REG.SAGAW`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtdAddressWidth {
    /// 39-bit 3-level SLPT (`PDPT -> PD -> PT`; QEMU default `intel-iommu` `aw-bits=39`).
    Bits39Level3 = 1,
    /// 48-bit 4-level SLPT (`PML4 -> PDPT -> PD -> PT`).
    Bits48Level4 = 2,
}

impl VtdAddressWidth {
    #[must_use]
    pub const fn max_iova_excl(self) -> u64 {
        match self {
            Self::Bits39Level3 => 1u64 << 39,
            Self::Bits48Level4 => 1u64 << 48,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct DomainSlptSlot {
    domain_id: u16,
    slpt_root_phys: u64,
}

/// Real hardware Intel VT-d DMA Remapping controller managing Root, Context, and SLPT frames.
#[derive(Debug, Clone, Copy)]
pub struct VtdHwController {
    hhdm_offset: u64,
    drhd_va: u64,
    iotlb_reg_off: usize,
    aw_is_48: bool,
    root_table_phys: u64,
    domains: [DomainSlptSlot; MAX_DOMAINS],
    enabled: bool,
    iotlb_flushes: u64,
}

#[cold]
#[inline(never)]
fn vtd_mmio_read(drhd_va: u64, off: usize, is_64: bool) -> u64 {
    let addr = drhd_va.wrapping_add(off as u64);
    // SAFETY: `drhd_va` is a validated 4 KiB-aligned UC HHDM alias of an ACPI DMAR DRHD unit.
    unsafe {
        if is_64 {
            core::ptr::read_volatile(addr as *const u64)
        } else {
            u64::from(core::ptr::read_volatile(addr as *const u32))
        }
    }
}

#[cold]
#[inline(never)]
fn vtd_mmio_write(drhd_va: u64, off: usize, val: u64, is_64: bool) {
    let addr = drhd_va.wrapping_add(off as u64);
    // SAFETY: `drhd_va` is a validated 4 KiB-aligned UC HHDM alias of an ACPI DMAR DRHD unit.
    unsafe {
        if is_64 {
            core::ptr::write_volatile(addr as *mut u64, val);
        } else {
            core::ptr::write_volatile(addr as *mut u32, val as u32);
        }
    }
}

#[cold]
fn slpt_ptr(hhdm: u64, table_phys: u64, idx: usize) -> Result<*mut u64, KernelErrorCode> {
    if idx >= 512 {
        return Err(KernelErrorCode::InvalidField);
    }
    let addr = phys_to_hhdm(hhdm, table_phys)?
        .checked_add((idx as u64) * 8)
        .ok_or(KernelErrorCode::InternalCorruption)?;
    Ok(addr as *mut u64)
}

#[cold]
#[inline(never)]
fn slpt_read_u64(hhdm: u64, table_phys: u64, idx: usize) -> Result<u64, KernelErrorCode> {
    let ptr = slpt_ptr(hhdm, table_phys, idx)?;
    // SAFETY: `table_phys` is a validated 4 KiB physical VT-d table frame mapped via HHDM.
    Ok(unsafe { core::ptr::read_volatile(ptr) })
}

#[cold]
#[inline(never)]
fn slpt_write_u64(hhdm: u64, table_phys: u64, idx: usize, val: u64) -> Result<(), KernelErrorCode> {
    let ptr = slpt_ptr(hhdm, table_phys, idx)?;
    // SAFETY: `table_phys` is a validated 4 KiB physical VT-d table frame mapped via HHDM.
    unsafe { core::ptr::write_volatile(ptr, val) };
    Ok(())
}

impl VtdHwController {
    /// All-zero `.bss` initializer (`0 B` `.data`); call [`Self::init_from_drhd_in_place`] before use.
    #[must_use]
    pub const fn new_zeroed() -> Self {
        const EMPTY_SLOT: DomainSlptSlot = DomainSlptSlot {
            domain_id: 0,
            slpt_root_phys: 0,
        };
        Self {
            hhdm_offset: 0,
            drhd_va: 0,
            iotlb_reg_off: 0,
            aw_is_48: false,
            root_table_phys: 0,
            domains: [EMPTY_SLOT; MAX_DOMAINS],
            enabled: false,
            iotlb_flushes: 0,
        }
    }

    /// Probe a live ACPI DMAR DRHD unit in place (zero 192 B stack copy).
    #[cold]
    pub fn init_from_drhd_in_place<F: FnMut() -> Result<FrameId, KernelErrorCode>>(
        &mut self,
        hhdm_offset: u64,
        drhd_reg_base_phys: u64,
        alloc_frame: &mut F,
    ) -> Result<(), KernelErrorCode> {
        if hhdm_offset == 0
            || !hhdm_offset.is_multiple_of(PAGE_BYTES)
            || drhd_reg_base_phys == 0
            || !drhd_reg_base_phys.is_multiple_of(PAGE_BYTES)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let drhd_va = phys_to_hhdm(hhdm_offset, drhd_reg_base_phys)?;
        let cap = vtd_mmio_read(drhd_va, VTD_REG_CAP, true);
        let ecap = vtd_mmio_read(drhd_va, VTD_REG_ECAP, true);
        if cap == 0 || cap == u64::MAX {
            return Err(KernelErrorCode::Unsupported);
        }
        let sagaw = (cap >> 8) & 0x1F;
        let aw_is_48 = if (sagaw & (1 << 2)) != 0 {
            true
        } else if (sagaw & (1 << 1)) != 0 {
            false
        } else {
            return Err(KernelErrorCode::Unsupported);
        };
        let iotlb_reg_off = (((ecap >> 8) & 0x3FF) as usize) * 16 + 0x08;
        if iotlb_reg_off + 8 > PAGE_BYTES as usize {
            return Err(KernelErrorCode::Unsupported);
        }
        let root_frame = alloc_frame()?;
        zero_frame(hhdm_offset, root_frame)?;
        self.domains = [DomainSlptSlot {
            domain_id: 0,
            slpt_root_phys: 0,
        }; MAX_DOMAINS];
        self.enabled = false;
        self.iotlb_flushes = 0;
        (
            self.hhdm_offset,
            self.drhd_va,
            self.iotlb_reg_off,
            self.aw_is_48,
            self.root_table_phys,
        ) = (hhdm_offset, drhd_va, iotlb_reg_off, aw_is_48, root_frame.0);
        Ok(())
    }

    /// Probe a live ACPI DMAR DRHD unit via UC HHDM and allocate its empty default-deny Root Table.
    #[cold]
    pub fn init_from_drhd<F: FnMut() -> Result<FrameId, KernelErrorCode>>(
        hhdm_offset: u64,
        drhd_reg_base_phys: u64,
        alloc_frame: &mut F,
    ) -> Result<Self, KernelErrorCode> {
        let mut ctrl = Self::new_zeroed();
        ctrl.init_from_drhd_in_place(hhdm_offset, drhd_reg_base_phys, alloc_frame)?;
        Ok(ctrl)
    }

    #[must_use]
    pub const fn address_width(&self) -> VtdAddressWidth {
        if self.aw_is_48 {
            VtdAddressWidth::Bits48Level4
        } else {
            VtdAddressWidth::Bits39Level3
        }
    }
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }
    #[must_use]
    pub const fn iotlb_flushes(&self) -> u64 {
        self.iotlb_flushes
    }

    #[cold]
    #[inline(never)]
    fn find_or_alloc_domain_slpt(
        &mut self,
        domain_id: u16,
        alloc_frame: Option<&mut dyn FnMut() -> Result<FrameId, KernelErrorCode>>,
    ) -> Result<u64, KernelErrorCode> {
        if domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut free_idx = MAX_DOMAINS;
        let mut i = 0usize;
        while i < MAX_DOMAINS {
            let slot = self.domains[i];
            if slot.domain_id == domain_id {
                return Ok(slot.slpt_root_phys);
            }
            if slot.domain_id == 0 && free_idx == MAX_DOMAINS {
                free_idx = i;
            }
            i += 1;
        }
        let Some(af) = alloc_frame else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if free_idx >= MAX_DOMAINS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slpt_root = af()?;
        zero_frame(self.hhdm_offset, slpt_root)?;
        self.domains[free_idx] = DomainSlptSlot {
            domain_id,
            slpt_root_phys: slpt_root.0,
        };
        Ok(slpt_root.0)
    }

    /// Attach a PCIe `(bus, dev, func)` BDF exclusively to `domain_id`'s Second-Level Page Table.
    #[cold]
    pub fn attach_bdf_domain<F: FnMut() -> Result<FrameId, KernelErrorCode>>(
        &mut self,
        bdf: u16,
        domain_id: u16,
        alloc_frame: &mut F,
    ) -> Result<(), KernelErrorCode> {
        let slpt_root_phys = self.find_or_alloc_domain_slpt(domain_id, Some(alloc_frame))?;
        let (bus, devfn) = (usize::from((bdf >> 8) & 0xFF), usize::from(bdf & 0xFF));
        let root_lo = slpt_read_u64(self.hhdm_offset, self.root_table_phys, bus * 2)?;
        let ctx_phys = if (root_lo & 1) != 0 {
            root_lo & VTD_ADDR_MASK
        } else {
            let ctx_frame = alloc_frame()?;
            zero_frame(self.hhdm_offset, ctx_frame)?;
            slpt_write_u64(self.hhdm_offset, self.root_table_phys, bus * 2 + 1, 0)?;
            slpt_write_u64(
                self.hhdm_offset,
                self.root_table_phys,
                bus * 2,
                (ctx_frame.0 & VTD_ADDR_MASK) | 1,
            )?;
            ctx_frame.0
        };
        let ctx_lo = (slpt_root_phys & VTD_ADDR_MASK) | 1;
        let ctx_hi = (u64::from(domain_id) << 8) | u64::from(self.address_width() as u8);
        slpt_write_u64(self.hhdm_offset, ctx_phys, devfn * 2 + 1, ctx_hi)?;
        slpt_write_u64(self.hhdm_offset, ctx_phys, devfn * 2, ctx_lo)?;
        if self.enabled {
            self.invalidate_global_context_and_iotlb()?;
        }
        Ok(())
    }

    #[cold]
    fn ensure_sl_child(
        &self,
        table_phys: u64,
        idx: usize,
        alloc_frame: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
    ) -> Result<u64, KernelErrorCode> {
        let cur = slpt_read_u64(self.hhdm_offset, table_phys, idx)?;
        if (cur & (VTD_SL_READ | VTD_SL_WRITE)) != 0 {
            return Ok(cur & VTD_ADDR_MASK);
        }
        let child = alloc_frame()?;
        zero_frame(self.hhdm_offset, child)?;
        let entry = (child.0 & VTD_ADDR_MASK) | VTD_SL_READ | VTD_SL_WRITE;
        slpt_write_u64(self.hhdm_offset, table_phys, idx, entry)?;
        Ok(child.0 & VTD_ADDR_MASK)
    }

    #[cold]
    #[inline(never)]
    fn update_domain_4k(
        &mut self,
        domain_id: u16,
        iova: u64,
        leaf_val: Option<u64>,
        mut alloc_frame: Option<&mut dyn FnMut() -> Result<FrameId, KernelErrorCode>>,
    ) -> Result<(), KernelErrorCode> {
        if domain_id == 0
            || iova == 0
            || !iova.is_multiple_of(PAGE_BYTES)
            || iova >= self.address_width().max_iova_excl()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut table = match alloc_frame {
            Some(ref mut af) => self.find_or_alloc_domain_slpt(domain_id, Some(*af)),
            None => self.find_or_alloc_domain_slpt(domain_id, None),
        }?;
        let mut sh = if self.aw_is_48 { 39u8 } else { 30u8 };
        while sh >= 21 {
            let idx = ((iova >> sh) & 0x1FF) as usize;
            table = if let Some(ref mut af) = alloc_frame {
                self.ensure_sl_child(table, idx, *af)?
            } else {
                let e = slpt_read_u64(self.hhdm_offset, table, idx)?;
                if (e & VTD_SL_READ) == 0 {
                    return Err(KernelErrorCode::ResourceNotFound);
                }
                e & VTD_ADDR_MASK
            };
            sh -= 9;
        }
        let i1 = ((iova >> 12) & 0x1FF) as usize;
        let present =
            (slpt_read_u64(self.hhdm_offset, table, i1)? & (VTD_SL_READ | VTD_SL_WRITE)) != 0;
        let new_entry = match leaf_val {
            Some(v) => {
                if present {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                v
            }
            None => {
                if !present {
                    return Err(KernelErrorCode::ResourceNotFound);
                }
                0
            }
        };
        slpt_write_u64(self.hhdm_offset, table, i1, new_entry)?;
        if self.enabled {
            self.invalidate_domain_iotlb(domain_id)?;
        }
        Ok(())
    }

    /// Map one 4 KiB IOVA page -> `frame_phys` inside `domain_id` (no EXEC, rejects overlap).
    #[cold]
    pub fn map_domain_4k<F: FnMut() -> Result<FrameId, KernelErrorCode>>(
        &mut self,
        domain_id: u16,
        iova: u64,
        frame_phys: u64,
        writable: bool,
        alloc_frame: &mut F,
    ) -> Result<(), KernelErrorCode> {
        if frame_phys == 0 || !frame_phys.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        let leaf =
            (frame_phys & VTD_ADDR_MASK) | VTD_SL_READ | if writable { VTD_SL_WRITE } else { 0 };
        self.update_domain_4k(domain_id, iova, Some(leaf), Some(alloc_frame))
    }

    #[cold]
    pub fn unmap_domain_4k(&mut self, domain_id: u16, iova: u64) -> Result<(), KernelErrorCode> {
        self.update_domain_4k(domain_id, iova, None, None)
    }

    #[cold]
    #[inline(never)]
    fn set_gcmd_bit(&self, cmd_bit: u32, sts_bit: u32) -> Result<(), KernelErrorCode> {
        let cur = (vtd_mmio_read(self.drhd_va, VTD_REG_GSTS, false) as u32) & VTD_GSTS_CMD_MASK;
        vtd_mmio_write(self.drhd_va, VTD_REG_GCMD, u64::from(cur | cmd_bit), false);
        for _ in 0..VTD_POLL_SPINS {
            if ((vtd_mmio_read(self.drhd_va, VTD_REG_GSTS, false) as u32) & sts_bit) != 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(KernelErrorCode::Overrun)
    }

    #[cold]
    #[inline(never)]
    fn wait_reg64_clear(&self, off: usize, mask: u64) -> Result<(), KernelErrorCode> {
        for _ in 0..VTD_POLL_SPINS {
            if (vtd_mmio_read(self.drhd_va, off, true) & mask) == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(KernelErrorCode::Overrun)
    }

    #[cold]
    fn issue_iotlb_inv(&mut self, cmd: u64) -> Result<(), KernelErrorCode> {
        vtd_mmio_write(self.drhd_va, self.iotlb_reg_off, cmd, true);
        self.wait_reg64_clear(self.iotlb_reg_off, VTD_IOTLB_IVT)?;
        self.iotlb_flushes = self.iotlb_flushes.saturating_add(1);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn invalidate_global_context_and_iotlb(&mut self) -> Result<(), KernelErrorCode> {
        let gcmd = VTD_CCMD_ICC | VTD_CCMD_GLOBAL;
        vtd_mmio_write(self.drhd_va, VTD_REG_CCMD, gcmd, true);
        self.wait_reg64_clear(VTD_REG_CCMD, VTD_CCMD_ICC)?;
        self.issue_iotlb_inv(VTD_IOTLB_IVT | VTD_IOTLB_GLOBAL | VTD_IOTLB_DR | VTD_IOTLB_DW)
    }

    #[cold]
    pub fn invalidate_domain_iotlb(&mut self, domain_id: u16) -> Result<(), KernelErrorCode> {
        if domain_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let base = VTD_IOTLB_IVT | VTD_IOTLB_DOMAIN | VTD_IOTLB_DR | VTD_IOTLB_DW;
        self.issue_iotlb_inv(base | (u64::from(domain_id) << 32))
    }

    /// Program `RTADDR_REG`, flush context & IOTLB caches, and enable VT-d DMA Remapping (`GCMD.TE`).
    #[cold]
    pub fn enable_translation(&mut self) -> Result<(), KernelErrorCode> {
        vtd_mmio_write(self.drhd_va, VTD_REG_RTADDR, self.root_table_phys, true);
        self.set_gcmd_bit(VTD_GCMD_SRTP, VTD_GSTS_RTPS)?;
        self.invalidate_global_context_and_iotlb()?;
        self.set_gcmd_bit(VTD_GCMD_TE, VTD_GSTS_TES)?;
        self.enabled = true;
        Ok(())
    }
}
