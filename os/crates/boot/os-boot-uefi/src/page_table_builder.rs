//! Zero-unsafe x86_64 4-level page-table builder & independent strict W^X/security auditor.
//!
//! Abstracted over [`PageFrameSink`] so both bare-metal UEFI physical frames and host unit tests
//! execute the exact same 4-level PML4 -> PDPT -> PD -> PT construction and audit logic.

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::constants::{KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::paging::{
    PAGE_BYTES, PTE_NX, PTE_PCD, PTE_PRESENT, PTE_PWT, PTE_USER, PTE_WRITE, is_canonical_vaddr,
    leaf_pte, leaf_pte_for_vaddr,
};

const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const PTE_HUGE_2M_ADDR_MASK: u64 = 0x000F_FFFF_FFE0_0000;
const PTE_HUGE_2M_RESERVED_BITS: u64 = 0x0000_0000_001F_F000;
const PTE_HUGE: u64 = 1 << 7;
const HIGHER_HALF_MIN: u64 = 0xFFFF_8000_0000_0000;

/// 2 MiB x86_64 PD huge-page size (`512 * 4 KiB`).
pub const HUGE_PAGE_2M_BYTES: u64 = 2 * 1024 * 1024;

/// Abstract physical 4 KiB page-table backing store (zero unsafe in builder/auditor).
pub trait PageFrameSink {
    /// Allocate and zero a fresh 4 KiB-aligned page-table frame, returning its physical address.
    fn alloc_zeroed_table(&mut self) -> Result<u64, KernelErrorCode>;
    /// Read entry `index` (`0..512`) from table at physical address `table_phys`.
    fn read_entry(&self, table_phys: u64, index: usize) -> Result<u64, KernelErrorCode>;
    /// Write entry `index` (`0..512`) into table at physical address `table_phys`.
    fn write_entry(
        &mut self,
        table_phys: u64,
        index: usize,
        value: u64,
    ) -> Result<(), KernelErrorCode>;
}

/// Summary produced by [`audit_page_tables_strict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PageTableAuditSummary {
    pub leaf_pages: usize,
    pub huge_2m_pages: usize,
    pub exec_pages: usize,
    pub writable_pages: usize,
    pub readonly_nx_pages: usize,
    pub tables_walked: usize,
}

#[inline]
const fn pml4_idx(va: u64) -> usize {
    ((va >> 39) & 0x1FF) as usize
}
#[inline]
const fn pdpt_idx(va: u64) -> usize {
    ((va >> 30) & 0x1FF) as usize
}
#[inline]
const fn pd_idx(va: u64) -> usize {
    ((va >> 21) & 0x1FF) as usize
}
#[inline]
const fn pt_idx(va: u64) -> usize {
    ((va >> 12) & 0x1FF) as usize
}

/// Zero-unsafe 4-level x86_64 page-table builder enforcing W^X and unmapped null page `0x0`.
pub struct PageTableBuilder<'a, S: PageFrameSink> {
    sink: &'a mut S,
    pml4_phys: u64,
    mapped_pages: usize,
}

impl<'a, S: PageFrameSink> PageTableBuilder<'a, S> {
    pub fn new(sink: &'a mut S) -> Result<Self, KernelErrorCode> {
        let pml4_phys = sink.alloc_zeroed_table()?;
        if pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            sink,
            pml4_phys,
            mapped_pages: 0,
        })
    }

    /// Create an isolated CPL3 PML4 sharing ONLY higher-half supervisor entries `[256..512]`
    /// from `kernel_pml4_phys` while leaving the entire lower canonical half `[0..256]` unmapped.
    pub fn clone_higher_half(
        sink: &'a mut S,
        kernel_pml4_phys: u64,
    ) -> Result<Self, KernelErrorCode> {
        let pml4_phys = sink.alloc_zeroed_table()?;
        if pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        for i4 in 256..512usize {
            let entry = sink.read_entry(kernel_pml4_phys, i4)?;
            if (entry & PTE_PRESENT) != 0 {
                sink.write_entry(pml4_phys, i4, entry)?;
            }
        }
        Ok(Self {
            sink,
            pml4_phys,
            mapped_pages: 0,
        })
    }

    /// Attach to an already-allocated PML4 root physical address to append additional mappings.
    #[must_use]
    pub fn from_existing(sink: &'a mut S, pml4_phys: u64) -> Self {
        Self {
            sink,
            pml4_phys,
            mapped_pages: 0,
        }
    }

    #[must_use]
    pub const fn pml4_phys(&self) -> u64 {
        self.pml4_phys
    }

    #[must_use]
    pub const fn mapped_pages(&self) -> usize {
        self.mapped_pages
    }

    fn ensure_next_table(
        &mut self,
        table_phys: u64,
        index: usize,
        allow_user: bool,
    ) -> Result<u64, KernelErrorCode> {
        let existing = self.sink.read_entry(table_phys, index)?;
        if (existing & PTE_PRESENT) != 0 {
            if (existing & PTE_HUGE) != 0 {
                return Err(KernelErrorCode::Unsupported);
            }
            if allow_user && (existing & PTE_USER) == 0 {
                self.sink
                    .write_entry(table_phys, index, existing | PTE_USER)?;
            }
            return Ok(existing & PTE_ADDR_MASK);
        }
        let child_phys = self.sink.alloc_zeroed_table()?;
        let mut flags = PTE_PRESENT | PTE_WRITE;
        if allow_user {
            flags |= PTE_USER;
        }
        self.sink
            .write_entry(table_phys, index, (child_phys & PTE_ADDR_MASK) | flags)?;
        Ok(child_phys)
    }

    fn insert_leaf_4k(
        &mut self,
        vaddr: u64,
        leaf: u64,
        is_user: bool,
    ) -> Result<(), KernelErrorCode> {
        let pdpt = self.ensure_next_table(self.pml4_phys, pml4_idx(vaddr), is_user)?;
        let pd = self.ensure_next_table(pdpt, pdpt_idx(vaddr), is_user)?;
        let pt = self.ensure_next_table(pd, pd_idx(vaddr), is_user)?;
        let idx = pt_idx(vaddr);
        if (self.sink.read_entry(pt, idx)? & PTE_PRESENT) != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.sink.write_entry(pt, idx, leaf)?;
        self.mapped_pages = self.mapped_pages.saturating_add(1);
        Ok(())
    }

    /// Map a single 4 KiB page at `vaddr -> phys` with strict W^X, non-null guard, and no overwrite.
    pub fn map_page_4k(
        &mut self,
        vaddr: u64,
        phys: u64,
        perms: PagePerms,
    ) -> Result<(), KernelErrorCode> {
        if vaddr == 0
            || !vaddr.is_multiple_of(PAGE_BYTES)
            || !is_canonical_vaddr(vaddr)
            || phys == 0
            || !phys.is_multiple_of(PAGE_BYTES)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let leaf = leaf_pte_for_vaddr(vaddr, perms, FrameId(phys))?;
        self.insert_leaf_4k(vaddr, leaf, (leaf & PTE_USER) != 0)
    }

    /// Identity-map a single 4 KiB CPL0 transition trampoline page as strict `R|X` with
    /// `PTE_USER == 0` so `CR4.SMEP` permits supervisor execution across the `CR3` switch.
    pub fn map_kernel_trampoline_4k(&mut self, phys: u64) -> Result<(), KernelErrorCode> {
        if phys == 0 || !phys.is_multiple_of(PAGE_BYTES) || !is_canonical_vaddr(phys) {
            return Err(KernelErrorCode::InvalidField);
        }
        let leaf = leaf_pte(
            PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC),
            FrameId(phys),
        )?;
        self.insert_leaf_4k(phys, leaf, false)
    }

    fn map_huge_2m_flags(
        &mut self,
        vaddr: u64,
        phys: u64,
        extra_flags: u64,
        allow_existing: bool,
    ) -> Result<(), KernelErrorCode> {
        if vaddr < HIGHER_HALF_MIN
            || !is_canonical_vaddr(vaddr)
            || !vaddr.is_multiple_of(HUGE_PAGE_2M_BYTES)
            || !phys.is_multiple_of(HUGE_PAGE_2M_BYTES)
            || (phys & !PTE_HUGE_2M_ADDR_MASK) != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let pdpt = self.ensure_next_table(self.pml4_phys, pml4_idx(vaddr), false)?;
        let pd = self.ensure_next_table(pdpt, pdpt_idx(vaddr), false)?;
        let idx = pd_idx(vaddr);
        if (self.sink.read_entry(pd, idx)? & PTE_PRESENT) != 0 {
            return if allow_existing {
                Ok(())
            } else {
                Err(KernelErrorCode::InvalidRequest)
            };
        }
        let leaf = (phys & PTE_HUGE_2M_ADDR_MASK) | PTE_PRESENT | PTE_HUGE | PTE_NX | extra_flags;
        self.sink.write_entry(pd, idx, leaf)?;
        self.mapped_pages = self.mapped_pages.saturating_add(1);
        Ok(())
    }

    /// Map one supervisor 2 MiB huge page in the higher-half direct map (`PTE_HUGE | PTE_NX`, `PTE_USER == 0`).
    pub fn map_huge_2m_nx(
        &mut self,
        vaddr: u64,
        phys: u64,
        writable: bool,
    ) -> Result<(), KernelErrorCode> {
        self.map_huge_2m_flags(vaddr, phys, if writable { PTE_WRITE } else { 0 }, false)
    }

    /// Map one supervisor 2 MiB huge page with `IA32_PAT` Entry 1 Write-Combining (`PTE_PWT | PTE_NX`).
    pub fn map_huge_2m_wc(&mut self, vaddr: u64, phys: u64) -> Result<(), KernelErrorCode> {
        self.map_huge_2m_flags(vaddr, phys, PTE_WRITE | PTE_PWT, false)
    }

    /// Idempotently map `[phys_start, phys_start + len_bytes)` into HHDM via 2 MiB NX huge pages,
    /// marking the x86 APIC/IOAPIC window `[0xFEC0_0000, 0xFF00_0000)` UC (`PTE_PCD | PTE_PWT`).
    #[cold]
    #[inline(never)]
    pub fn ensure_hhdm_2m_range(
        &mut self,
        hhdm_offset: u64,
        phys_start: u64,
        len_bytes: u64,
    ) -> Result<(), KernelErrorCode> {
        let mut cur = phys_start & !(HUGE_PAGE_2M_BYTES - 1);
        let end = phys_start.saturating_add(len_bytes.max(1));
        while cur < end {
            let uc = if (0xFEC0_0000..0xFF00_0000).contains(&cur) {
                PTE_PCD | PTE_PWT
            } else {
                0
            };
            let va = hhdm_offset
                .checked_add(cur)
                .ok_or(KernelErrorCode::InvalidField)?;
            self.map_huge_2m_flags(va, cur, PTE_WRITE | uc, true)?;
            let Some(next) = cur.checked_add(HUGE_PAGE_2M_BYTES) else {
                break;
            };
            cur = next;
        }
        Ok(())
    }

    /// Map a contiguous `len_bytes` (4 KiB multiple) range with strict W^X permissions.
    #[cold]
    #[inline(never)]
    pub fn map_range_4k(
        &mut self,
        vaddr_start: u64,
        phys_start: u64,
        len_bytes: u64,
        perms: PagePerms,
    ) -> Result<usize, KernelErrorCode> {
        if len_bytes == 0 || !len_bytes.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        let pages = len_bytes / PAGE_BYTES;
        for i in 0..pages {
            let off = i
                .checked_mul(PAGE_BYTES)
                .ok_or(KernelErrorCode::InvalidField)?;
            let va = vaddr_start
                .checked_add(off)
                .ok_or(KernelErrorCode::InvalidField)?;
            let pa = phys_start
                .checked_add(off)
                .ok_or(KernelErrorCode::InvalidField)?;
            self.map_page_4k(va, pa, perms)?;
        }
        Ok(pages as usize)
    }
}

/// Resolve a virtual address in `pml4_phys`, returning `Ok(Some(leaf_pte))` if mapped or `Ok(None)`.
#[inline(never)]
pub fn lookup_leaf_pte<S: PageFrameSink>(
    sink: &S,
    pml4_phys: u64,
    vaddr: u64,
) -> Result<Option<u64>, KernelErrorCode> {
    if !is_canonical_vaddr(vaddr) {
        return Err(KernelErrorCode::InvalidField);
    }
    let e4 = sink.read_entry(pml4_phys, pml4_idx(vaddr))?;
    if (e4 & PTE_PRESENT) == 0 {
        return Ok(None);
    }
    let e3 = sink.read_entry(e4 & PTE_ADDR_MASK, pdpt_idx(vaddr))?;
    if (e3 & PTE_PRESENT) == 0 {
        return Ok(None);
    }
    if (e3 & PTE_HUGE) != 0 {
        return Ok(Some(e3));
    }
    let e2 = sink.read_entry(e3 & PTE_ADDR_MASK, pd_idx(vaddr))?;
    if (e2 & PTE_PRESENT) == 0 {
        return Ok(None);
    }
    if (e2 & PTE_HUGE) != 0 {
        return Ok(Some(e2));
    }
    let e1 = sink.read_entry(e2 & PTE_ADDR_MASK, pt_idx(vaddr))?;
    Ok(((e1 & PTE_PRESENT) != 0).then_some(e1))
}

#[inline]
const fn canonical_va(i4: usize, i3: usize, i2: usize, i1: usize) -> u64 {
    let raw = ((i4 as u64) << 39) | ((i3 as u64) << 30) | ((i2 as u64) << 21) | ((i1 as u64) << 12);
    if i4 >= 256 {
        raw | 0xFFFF_0000_0000_0000
    } else {
        raw
    }
}

/// Independent strict page-table auditor run BEFORE `ExitBootServices` / `CR3` switch.
/// Fails closed on mapped null/guard pages, non-`R|X` kernel entry, W+X leaves, or higher-half `PTE_USER`.
pub fn audit_page_tables_strict<S: PageFrameSink>(
    sink: &S,
    pml4_phys: u64,
    kernel_entry_vaddr: u64,
    stack_guard_vaddr: u64,
) -> Result<PageTableAuditSummary, KernelErrorCode> {
    if lookup_leaf_pte(sink, pml4_phys, 0)?.is_some() {
        return Err(KernelErrorCode::PermissionDenied);
    }
    if stack_guard_vaddr != 0 && lookup_leaf_pte(sink, pml4_phys, stack_guard_vaddr)?.is_some() {
        return Err(KernelErrorCode::PermissionDenied);
    }
    let Some(entry_pte) = lookup_leaf_pte(sink, pml4_phys, kernel_entry_vaddr)? else {
        return Err(KernelErrorCode::ResourceNotFound);
    };
    if (entry_pte & PTE_WRITE) != 0 || (entry_pte & PTE_NX) != 0 || (entry_pte & PTE_USER) != 0 {
        return Err(KernelErrorCode::PermissionDenied);
    }

    let mut summary = PageTableAuditSummary {
        tables_walked: 1,
        ..PageTableAuditSummary::default()
    };
    for i4 in 0..512usize {
        let e4 = sink.read_entry(pml4_phys, i4)?;
        if (e4 & PTE_PRESENT) == 0 {
            continue;
        }
        let pdpt_phys = e4 & PTE_ADDR_MASK;
        summary.tables_walked += 1;
        for i3 in 0..512usize {
            let e3 = sink.read_entry(pdpt_phys, i3)?;
            if (e3 & PTE_PRESENT) == 0 {
                continue;
            }
            if (e3 & PTE_HUGE) != 0 {
                return Err(KernelErrorCode::Unsupported);
            }
            let pd_phys = e3 & PTE_ADDR_MASK;
            summary.tables_walked += 1;
            for i2 in 0..512usize {
                let e2 = sink.read_entry(pd_phys, i2)?;
                if (e2 & PTE_PRESENT) == 0 {
                    continue;
                }
                if (e2 & PTE_HUGE) != 0 {
                    let va = canonical_va(i4, i3, i2, 0);
                    // 2 MiB huge pages are permitted ONLY for higher-half supervisor NX mappings.
                    if va < HIGHER_HALF_MIN
                        || (e2 & PTE_NX) == 0
                        || (e2 & PTE_USER) != 0
                        || (e2 & PTE_HUGE_2M_RESERVED_BITS) != 0
                        || (stack_guard_vaddr != 0
                            && stack_guard_vaddr >= va
                            && stack_guard_vaddr < va.saturating_add(HUGE_PAGE_2M_BYTES))
                    {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    summary.huge_2m_pages += 1;
                    if (e2 & PTE_WRITE) != 0 {
                        summary.writable_pages += 1;
                    } else {
                        summary.readonly_nx_pages += 1;
                    }
                    continue;
                }
                let pt_phys = e2 & PTE_ADDR_MASK;
                summary.tables_walked += 1;
                for i1 in 0..512usize {
                    let e1 = sink.read_entry(pt_phys, i1)?;
                    if (e1 & PTE_PRESENT) == 0 {
                        continue;
                    }
                    let va = canonical_va(i4, i3, i2, i1);
                    let (writable, nx) = ((e1 & PTE_WRITE) != 0, (e1 & PTE_NX) != 0);
                    if va == 0
                        || (writable && !nx)
                        || (va >= HIGHER_HALF_MIN && (e1 & PTE_USER) != 0)
                    {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    summary.leaf_pages += 1;
                    if !nx {
                        summary.exec_pages += 1;
                    } else if writable {
                        summary.writable_pages += 1;
                    } else {
                        summary.readonly_nx_pages += 1;
                    }
                }
            }
        }
    }
    Ok(summary)
}
