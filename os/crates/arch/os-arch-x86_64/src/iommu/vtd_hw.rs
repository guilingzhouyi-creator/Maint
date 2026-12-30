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
use crate::paging::{PAGE_BYTES, phys_to_hhdm, zero_frame_ok};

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

/// Plain function-pointer frame allocator for bare-metal Ring 0 (zero vtable / fat-pointer overhead).
pub type VtdFrameAllocFn = fn() -> Result<FrameId, KernelErrorCode>;

trait VtdAlloc {
    fn alloc_frame(&mut self) -> Result<FrameId, KernelErrorCode>;
}

impl VtdAlloc for VtdFrameAllocFn {
    #[inline(always)]
    fn alloc_frame(&mut self) -> Result<FrameId, KernelErrorCode> {
        self()
    }
}

impl<F: FnMut() -> Result<FrameId, KernelErrorCode> + ?Sized> VtdAlloc for &mut F {
    #[inline(always)]
    fn alloc_frame(&mut self) -> Result<FrameId, KernelErrorCode> {
        (**self)()
    }
}

#[cold]
fn alloc_zero_vtd_frame<A: VtdAlloc>(hhdm: u64, alloc_frame: &mut A) -> u64 {
    let Ok(f) = alloc_frame.alloc_frame() else {
        return 0;
    };
    if zero_frame_ok(hhdm, f) {
        f.0 & VTD_ADDR_MASK
    } else {
        0
    }
}

use crate::paging::{read_pte as slpt_read_u64, write_pte as slpt_write_u64};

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

    /// Probe a live ACPI DMAR DRHD unit in place using a plain function pointer (zero vtable overhead).
    #[cold]
    pub fn init_from_drhd_in_place_fn(
        &mut self,
        hhdm_offset: u64,
        drhd_reg_base_phys: u64,
        mut alloc_frame: VtdFrameAllocFn,
    ) -> Result<(), KernelErrorCode> {
        self.init_from_drhd_inner(hhdm_offset, drhd_reg_base_phys, &mut alloc_frame)
    }

    /// Probe a live ACPI DMAR DRHD unit in place (zero 192 B stack copy).
    #[cold]
    pub fn init_from_drhd_in_place<F: FnMut() -> Result<FrameId, KernelErrorCode>>(
        &mut self,
        hhdm_offset: u64,
        drhd_reg_base_phys: u64,
        mut alloc_frame: &mut F,
    ) -> Result<(), KernelErrorCode> {
        self.init_from_drhd_inner(hhdm_offset, drhd_reg_base_phys, &mut alloc_frame)
    }

    #[cold]
    fn init_from_drhd_inner<A: VtdAlloc>(
        &mut self,
        hhdm_offset: u64,
        drhd_reg_base_phys: u64,
        alloc_frame: &mut A,
    ) -> Result<(), KernelErrorCode> {
        if hhdm_offset == 0
            || drhd_reg_base_phys == 0
            || ((hhdm_offset | drhd_reg_base_phys) & (PAGE_BYTES - 1)) != 0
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
        if (sagaw & 6) == 0 {
            return Err(KernelErrorCode::Unsupported);
        }
        let aw_is_48 = (sagaw & 4) != 0;
        let iotlb_reg_off = (((ecap >> 8) & 0x3FF) as usize) * 16 + 0x08;
        if iotlb_reg_off + 8 > PAGE_BYTES as usize {
            return Err(KernelErrorCode::Unsupported);
        }
        let root_phys = alloc_zero_vtd_frame(hhdm_offset, alloc_frame);
        if root_phys == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let mut i = 0usize;
        while i < 8 {
            self.domains[i] = DomainSlptSlot {
                domain_id: 0,
                slpt_root_phys: 0,
            };
            i += 1;
        }
        (
            self.hhdm_offset,
            self.drhd_va,
            self.iotlb_reg_off,
            self.aw_is_48,
            self.root_table_phys,
            self.enabled,
            self.iotlb_flushes,
        ) = (
            hhdm_offset,
            drhd_va,
            iotlb_reg_off,
            aw_is_48,
            root_phys,
            false,
            0,
        );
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
    fn find_or_alloc_domain_slpt<A: VtdAlloc>(
        &mut self,
        domain_id: u16,
        alloc_frame: Option<&mut A>,
    ) -> u64 {
        if domain_id == 0 {
            return 0;
        }
        let mut free_idx = MAX_DOMAINS;
        for (i, slot) in self.domains.iter().enumerate() {
            if slot.domain_id == domain_id {
                return slot.slpt_root_phys;
            }
            if slot.domain_id == 0 && free_idx == MAX_DOMAINS {
                free_idx = i;
            }
        }
        let Some(af) = alloc_frame else {
            return 0;
        };
        if free_idx >= MAX_DOMAINS {
            return 0;
        }
        let slpt_root = alloc_zero_vtd_frame(self.hhdm_offset, af);
        if slpt_root != 0 {
            self.domains[free_idx] = DomainSlptSlot {
                domain_id,
                slpt_root_phys: slpt_root,
            };
        }
        slpt_root
    }

    /// Attach a PCIe `(bus, dev, func)` BDF exclusively to `domain_id` using a plain function pointer.
    #[cold]
    #[inline(never)]
    pub fn attach_bdf_domain_fn(
        &mut self,
        bdf: u16,
        domain_id: u16,
        mut alloc_frame: VtdFrameAllocFn,
    ) -> Result<(), KernelErrorCode> {
        self.attach_bdf_domain_inner(bdf, domain_id, &mut alloc_frame)
    }

    /// Attach a PCIe `(bus, dev, func)` BDF exclusively to `domain_id`'s Second-Level Page Table.
    #[cold]
    #[inline(never)]
    pub fn attach_bdf_domain_dyn(
        &mut self,
        bdf: u16,
        domain_id: u16,
        mut alloc_frame: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
    ) -> Result<(), KernelErrorCode> {
        self.attach_bdf_domain_inner(bdf, domain_id, &mut alloc_frame)
    }

    #[cold]
    fn attach_bdf_domain_inner<A: VtdAlloc>(
        &mut self,
        bdf: u16,
        domain_id: u16,
        alloc_frame: &mut A,
    ) -> Result<(), KernelErrorCode> {
        let slpt_root_phys = self.find_or_alloc_domain_slpt(domain_id, Some(alloc_frame));
        if slpt_root_phys == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let (bus, devfn) = (usize::from((bdf >> 8) & 0xFF), usize::from(bdf & 0xFF));
        let root_lo = slpt_read_u64(self.hhdm_offset, self.root_table_phys, bus * 2);
        let ctx_phys = if (root_lo & 1) != 0 {
            root_lo & VTD_ADDR_MASK
        } else {
            let cf = alloc_zero_vtd_frame(self.hhdm_offset, alloc_frame);
            if cf == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            slpt_write_u64(self.hhdm_offset, self.root_table_phys, bus * 2 + 1, 0);
            slpt_write_u64(self.hhdm_offset, self.root_table_phys, bus * 2, cf | 1);
            cf
        };
        let ctx_hi = (u64::from(domain_id) << 8) | u64::from(self.address_width() as u8);
        slpt_write_u64(self.hhdm_offset, ctx_phys, devfn * 2 + 1, ctx_hi);
        slpt_write_u64(self.hhdm_offset, ctx_phys, devfn * 2, slpt_root_phys | 1);
        if self.enabled && !self.invalidate_global_context_and_iotlb() {
            return Err(KernelErrorCode::Overrun);
        }
        Ok(())
    }

    /// Attach a PCIe `(bus, dev, func)` BDF exclusively to `domain_id`'s Second-Level Page Table.
    #[cold]
    #[inline]
    pub fn attach_bdf_domain<F: FnMut() -> Result<FrameId, KernelErrorCode>>(
        &mut self,
        bdf: u16,
        domain_id: u16,
        alloc_frame: &mut F,
    ) -> Result<(), KernelErrorCode> {
        self.attach_bdf_domain_dyn(bdf, domain_id, alloc_frame)
    }

    #[cold]
    #[inline(never)]
    fn update_domain_4k_opt_flush<A: VtdAlloc>(
        &mut self,
        domain_id: u16,
        iova: u64,
        leaf_val: u64,
        mut alloc_frame: Option<&mut A>,
        flush_iotlb: bool,
    ) -> bool {
        let max_shift = if self.aw_is_48 { 48u32 } else { 39u32 };
        if domain_id == 0 || iova == 0 || (iova & (PAGE_BYTES - 1)) != 0 || (iova >> max_shift) != 0
        {
            return false;
        }
        let mut table = self.find_or_alloc_domain_slpt(domain_id, alloc_frame.as_deref_mut());
        if table == 0 {
            return false;
        }
        let mut sh = if self.aw_is_48 { 39u8 } else { 30u8 };
        while sh >= 21 {
            let idx = ((iova >> sh) & 0x1FF) as usize;
            let cur = slpt_read_u64(self.hhdm_offset, table, idx);
            table = if (cur & (VTD_SL_READ | VTD_SL_WRITE)) != 0 {
                cur & VTD_ADDR_MASK
            } else if let Some(ref mut af) = alloc_frame {
                let child = alloc_zero_vtd_frame(self.hhdm_offset, *af);
                if child == 0 {
                    return false;
                }
                slpt_write_u64(
                    self.hhdm_offset,
                    table,
                    idx,
                    child | VTD_SL_READ | VTD_SL_WRITE,
                );
                child
            } else {
                return false;
            };
            sh -= 9;
        }
        let i1 = ((iova >> 12) & 0x1FF) as usize;
        let present =
            (slpt_read_u64(self.hhdm_offset, table, i1) & (VTD_SL_READ | VTD_SL_WRITE)) != 0;
        if (leaf_val != 0) == present {
            return false;
        }
        slpt_write_u64(self.hhdm_offset, table, i1, leaf_val);
        !flush_iotlb || !self.enabled || self.invalidate_domain_iotlb(domain_id).is_ok()
    }

    #[cold]
    #[inline(never)]
    fn update_domain_4k<A: VtdAlloc>(
        &mut self,
        domain_id: u16,
        iova: u64,
        leaf_val: u64,
        alloc_frame: Option<&mut A>,
    ) -> bool {
        self.update_domain_4k_opt_flush(domain_id, iova, leaf_val, alloc_frame, true)
    }

    /// Map a contiguous `pages`-page physical run into `domain_id` with ONE batched IOTLB flush.
    #[cold]
    #[inline(never)]
    pub fn map_domain_range_4k_fn(
        &mut self,
        domain_id: u16,
        base_iova: u64,
        base_phys: u64,
        pages: usize,
        writable: bool,
        mut alloc_frame: VtdFrameAllocFn,
    ) -> Result<(), KernelErrorCode> {
        if pages == 0
            || base_phys == 0
            || !base_phys.is_multiple_of(PAGE_BYTES)
            || !base_iova.is_multiple_of(PAGE_BYTES)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let perm = VTD_SL_READ | if writable { VTD_SL_WRITE } else { 0 };
        let mut i = 0usize;
        while i < pages {
            let off = (i as u64) << 12;
            let leaf = ((base_phys + off) & VTD_ADDR_MASK) | perm;
            if !self.update_domain_4k_opt_flush(
                domain_id,
                base_iova + off,
                leaf,
                Some(&mut alloc_frame),
                false,
            ) {
                let _ = self.unmap_domain_range_4k(domain_id, base_iova, i);
                return Err(KernelErrorCode::InvalidField);
            }
            i += 1;
        }
        if self.enabled {
            self.invalidate_domain_iotlb(domain_id)?;
        }
        Ok(())
    }

    /// Unmap `pages` contiguous 4 KiB IOVA pages from `domain_id` with ONE batched IOTLB flush.
    #[cold]
    #[inline(never)]
    pub fn unmap_domain_range_4k(
        &mut self,
        domain_id: u16,
        base_iova: u64,
        pages: usize,
    ) -> Result<(), KernelErrorCode> {
        let mut ok = true;
        let mut i = 0usize;
        while i < pages {
            ok &= self.update_domain_4k_opt_flush::<VtdFrameAllocFn>(
                domain_id,
                base_iova + ((i as u64) << 12),
                0,
                None,
                false,
            );
            i += 1;
        }
        if self.enabled {
            self.invalidate_domain_iotlb(domain_id)?;
        }
        if ok {
            Ok(())
        } else {
            Err(KernelErrorCode::ResourceNotFound)
        }
    }

    /// Map one 4 KiB IOVA page -> `frame_phys` inside `domain_id` using a plain function pointer.
    #[cold]
    pub fn map_domain_4k_fn(
        &mut self,
        domain_id: u16,
        iova: u64,
        frame_phys: u64,
        writable: bool,
        mut alloc_frame: VtdFrameAllocFn,
    ) -> Result<(), KernelErrorCode> {
        if frame_phys == 0 || !frame_phys.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        let leaf =
            (frame_phys & VTD_ADDR_MASK) | VTD_SL_READ | if writable { VTD_SL_WRITE } else { 0 };
        if self.update_domain_4k(domain_id, iova, leaf, Some(&mut alloc_frame)) {
            Ok(())
        } else {
            Err(KernelErrorCode::InvalidField)
        }
    }

    /// Map one 4 KiB IOVA page -> `frame_phys` inside `domain_id` (no EXEC, rejects overlap).
    #[cold]
    pub fn map_domain_4k<F: FnMut() -> Result<FrameId, KernelErrorCode>>(
        &mut self,
        domain_id: u16,
        iova: u64,
        frame_phys: u64,
        writable: bool,
        mut alloc_frame: &mut F,
    ) -> Result<(), KernelErrorCode> {
        if frame_phys == 0 || !frame_phys.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        let leaf =
            (frame_phys & VTD_ADDR_MASK) | VTD_SL_READ | if writable { VTD_SL_WRITE } else { 0 };
        if self.update_domain_4k(domain_id, iova, leaf, Some(&mut alloc_frame)) {
            Ok(())
        } else {
            Err(KernelErrorCode::InvalidField)
        }
    }

    #[cold]
    pub fn unmap_domain_4k(&mut self, domain_id: u16, iova: u64) -> Result<(), KernelErrorCode> {
        if self.update_domain_4k::<VtdFrameAllocFn>(domain_id, iova, 0, None) {
            Ok(())
        } else {
            Err(KernelErrorCode::ResourceNotFound)
        }
    }

    #[cold]
    fn set_gcmd_bit(&self, cmd_bit: u32, sts_bit: u32) -> bool {
        let cur = (vtd_mmio_read(self.drhd_va, VTD_REG_GSTS, false) as u32) & VTD_GSTS_CMD_MASK;
        vtd_mmio_write(self.drhd_va, VTD_REG_GCMD, u64::from(cur | cmd_bit), false);
        for _ in 0..VTD_POLL_SPINS {
            if ((vtd_mmio_read(self.drhd_va, VTD_REG_GSTS, false) as u32) & sts_bit) != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    #[cold]
    fn write_and_wait_bit63(&self, off: usize, cmd: u64) -> bool {
        const _: () = assert!(VTD_CCMD_ICC == (1u64 << 63) && VTD_IOTLB_IVT == (1u64 << 63));
        vtd_mmio_write(self.drhd_va, off, cmd, true);
        for _ in 0..VTD_POLL_SPINS {
            if (vtd_mmio_read(self.drhd_va, off, true) as i64) >= 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    #[cold]
    fn issue_iotlb_inv(&mut self, cmd: u64) -> bool {
        if self.write_and_wait_bit63(self.iotlb_reg_off, cmd) {
            self.iotlb_flushes = self.iotlb_flushes.wrapping_add(1);
            true
        } else {
            false
        }
    }

    #[cold]
    fn invalidate_global_context_and_iotlb(&mut self) -> bool {
        self.write_and_wait_bit63(VTD_REG_CCMD, VTD_CCMD_ICC | VTD_CCMD_GLOBAL)
            && self.issue_iotlb_inv(VTD_IOTLB_IVT | VTD_IOTLB_GLOBAL | VTD_IOTLB_DR | VTD_IOTLB_DW)
    }

    #[cold]
    pub fn invalidate_domain_iotlb(&mut self, domain_id: u16) -> Result<(), KernelErrorCode> {
        let base = VTD_IOTLB_IVT | VTD_IOTLB_DOMAIN | VTD_IOTLB_DR | VTD_IOTLB_DW;
        if domain_id != 0 && self.issue_iotlb_inv(base | (u64::from(domain_id) << 32)) {
            Ok(())
        } else {
            Err(KernelErrorCode::Overrun)
        }
    }

    /// Program `RTADDR_REG`, flush context & IOTLB caches, and enable VT-d DMA Remapping (`GCMD.TE`).
    #[cold]
    pub fn enable_translation(&mut self) -> Result<(), KernelErrorCode> {
        vtd_mmio_write(self.drhd_va, VTD_REG_RTADDR, self.root_table_phys, true);
        if self.set_gcmd_bit(VTD_GCMD_SRTP, VTD_GSTS_RTPS)
            && self.invalidate_global_context_and_iotlb()
            && self.set_gcmd_bit(VTD_GCMD_TE, VTD_GSTS_TES)
        {
            self.enabled = true;
            Ok(())
        } else {
            Err(KernelErrorCode::Overrun)
        }
    }
}
