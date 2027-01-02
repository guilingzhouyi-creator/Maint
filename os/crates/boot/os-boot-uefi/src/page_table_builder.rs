//! Zero-unsafe x86_64 4-level page-table builder & independent strict W^X/security auditor.

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::constants::*;
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::paging::{
    PAGE_BYTES, PTE_HUGE, PTE_NX, PTE_PCD, PTE_PRESENT, PTE_PWT, PTE_USER, PTE_WRITE,
    is_canonical_vaddr, leaf_pte, leaf_pte_for_vaddr,
};

/// 2 MiB x86_64 PD huge-page size (`512 * 4 KiB`).
pub const HUGE_PAGE_2M_BYTES: u64 = ABI_HUGE_2M_BYTES;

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
            return Ok(existing & ABI_PAGE_FRAME_MASK_52);
        }
        let child_phys = self.sink.alloc_zeroed_table()?;
        let mut flags = PTE_PRESENT | PTE_WRITE;
        if allow_user {
            flags |= PTE_USER;
        }
        self.sink.write_entry(
            table_phys,
            index,
            (child_phys & ABI_PAGE_FRAME_MASK_52) | flags,
        )?;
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
        if vaddr < KERN_HIGHER_HALF_MIN
            || !is_canonical_vaddr(vaddr)
            || !vaddr.is_multiple_of(HUGE_PAGE_2M_BYTES)
            || !phys.is_multiple_of(HUGE_PAGE_2M_BYTES)
            || (phys & !ABI_HUGE_2M_MASK_52) != 0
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
        let leaf = (phys & ABI_HUGE_2M_MASK_52) | PTE_PRESENT | PTE_HUGE | PTE_NX | extra_flags;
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
            let uc = if (KERN_MMIO_UC_WINDOW_START..KERN_MMIO_UC_WINDOW_END).contains(&cur) {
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
    let e3 = sink.read_entry(e4 & ABI_PAGE_FRAME_MASK_52, pdpt_idx(vaddr))?;
    if (e3 & PTE_PRESENT) == 0 {
        return Ok(None);
    }
    if (e3 & PTE_HUGE) != 0 {
        return Ok(Some(e3));
    }
    let e2 = sink.read_entry(e3 & ABI_PAGE_FRAME_MASK_52, pd_idx(vaddr))?;
    if (e2 & PTE_PRESENT) == 0 {
        return Ok(None);
    }
    if (e2 & PTE_HUGE) != 0 {
        return Ok(Some(e2));
    }
    let e1 = sink.read_entry(e2 & ABI_PAGE_FRAME_MASK_52, pt_idx(vaddr))?;
    Ok(((e1 & PTE_PRESENT) != 0).then_some(e1))
}

#[inline]
const fn canonical_va(i4: usize, i3: usize, i2: usize, i1: usize) -> u64 {
    let raw = ((i4 as u64) << 39) | ((i3 as u64) << 30) | ((i2 as u64) << 21) | ((i1 as u64) << 12);
    if i4 >= 256 {
        raw | ABI_CANONICAL_UPPER_SIGN_BITS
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
        let pdpt_phys = e4 & ABI_PAGE_FRAME_MASK_52;
        summary.tables_walked += 1;
        for i3 in 0..512usize {
            let e3 = sink.read_entry(pdpt_phys, i3)?;
            if (e3 & PTE_PRESENT) == 0 {
                continue;
            }
            if (e3 & PTE_HUGE) != 0 {
                return Err(KernelErrorCode::Unsupported);
            }
            let pd_phys = e3 & ABI_PAGE_FRAME_MASK_52;
            summary.tables_walked += 1;
            for i2 in 0..512usize {
                let e2 = sink.read_entry(pd_phys, i2)?;
                if (e2 & PTE_PRESENT) == 0 {
                    continue;
                }
                if (e2 & PTE_HUGE) != 0 {
                    let va = canonical_va(i4, i3, i2, 0);
                    // 2 MiB huge pages are permitted ONLY for higher-half supervisor NX mappings.
                    if va < KERN_HIGHER_HALF_MIN
                        || (e2 & PTE_NX) == 0
                        || (e2 & PTE_USER) != 0
                        || (e2 & ABI_HUGE_2M_RESERVED_MASK) != 0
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
                let pt_phys = e2 & ABI_PAGE_FRAME_MASK_52;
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
                        || (va >= KERN_HIGHER_HALF_MIN && (e1 & PTE_USER) != 0)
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

// ── Consolidated Submodule: `elf64` ─────────────────────────────────────
/// Pure-Rust `#![no_std]` zero-unsafe ELF64 header & `PT_LOAD` parser with strict W^X enforcement.
pub mod elf64 {
    use os_abi::boot_handoff::{ELF_PF_W, ELF_PF_X, ElfSegmentDesc, validate_elf_wx_segments};
    use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
    use os_abi::constants::{
        ABI_PAGE_BYTES_U64, KERN_DAEMON_MAX_END_VA, KERN_DAEMON_MIN_BASE_VA, KERN_DRV_BLK_BASE_VA,
        KERN_DRV_BLK_STACK_GUARD_VA, KERN_DRV_GPU_BASE_VA, KERN_DRV_GPU_STACK_GUARD_VA,
        KERN_DRV_INPUT_BASE_VA, KERN_DRV_INPUT_STACK_GUARD_VA, KERN_HIGHER_HALF_MIN,
        KERN_RING1_SYSD_BASE_VA, KERN_USER_CONSOLE_BASE_VA, USER_LOWER_HALF_MAX,
    };
    use os_abi::error::KernelErrorCode;

    const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const EV_CURRENT_U8: u8 = 1;
    const ET_EXEC: u16 = 2;
    const EM_X86_64: u16 = 62;
    const EV_CURRENT_U32: u32 = 1;
    const ELF64_EHDR_MIN_BYTES: u16 = 64;
    const PT_LOAD: u32 = 1;
    const HIGHER_HALF_MIN: u64 = KERN_HIGHER_HALF_MIN;

    /// Validated ELF64 image summary ready for UEFI loader W^X mapping.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Elf64ParsedImage {
        pub entry_vaddr: u64,
        pub load_segments: [ElfSegmentDesc; 8],
        pub file_offsets: [u64; 8],
        pub load_count: usize,
    }

    /// Parse raw ELF64 bytes and verify x86_64 magic, higher-half entry, bounds, and strict W^X PHDRs.
    pub fn parse_and_validate_elf64(raw: &[u8]) -> Result<Elf64ParsedImage, KernelErrorCode> {
        parse_and_validate_elf64_range(raw, HIGHER_HALF_MIN, u64::MAX)
    }

    /// Parse raw lower-half Ring 1 system daemon ELF64 bytes (`\EFI\OS\SYSD.ELF`).
    pub fn parse_and_validate_sysd_elf64(raw: &[u8]) -> Result<Elf64ParsedImage, KernelErrorCode> {
        parse_and_validate_elf64_range(raw, KERN_RING1_SYSD_BASE_VA, KERN_USER_CONSOLE_BASE_VA)
    }

    /// Parse raw lower-half user ELF64 bytes (`\EFI\OS\CONSOLE.ELF`) enforcing strict user W^X bounds.
    pub fn parse_and_validate_user_elf64(raw: &[u8]) -> Result<Elf64ParsedImage, KernelErrorCode> {
        parse_and_validate_elf64_range(raw, KERN_USER_CONSOLE_BASE_VA, USER_LOWER_HALF_MAX)
    }

    /// Parse raw isolated CPL3 block driver ELF64 bytes (`\EFI\OS\BLKDRV.ELF`) with strict W^X bounds.
    pub fn parse_and_validate_blkdrv_elf64(
        raw: &[u8],
    ) -> Result<Elf64ParsedImage, KernelErrorCode> {
        parse_and_validate_elf64_range(raw, KERN_DRV_BLK_BASE_VA, KERN_DRV_BLK_STACK_GUARD_VA)
    }

    /// Parse raw isolated CPL3 input driver ELF64 bytes (`\EFI\OS\INPUTDRV.ELF`) with strict W^X bounds.
    pub fn parse_and_validate_inputdrv_elf64(
        raw: &[u8],
    ) -> Result<Elf64ParsedImage, KernelErrorCode> {
        parse_and_validate_elf64_range(raw, KERN_DRV_INPUT_BASE_VA, KERN_DRV_INPUT_STACK_GUARD_VA)
    }

    /// Parse raw isolated CPL3 GPU driver ELF64 bytes (`\EFI\OS\GPUDRV.ELF`) with strict W^X bounds.
    pub fn parse_and_validate_gpudrv_elf64(
        raw: &[u8],
    ) -> Result<Elf64ParsedImage, KernelErrorCode> {
        parse_and_validate_elf64_range(raw, KERN_DRV_GPU_BASE_VA, KERN_DRV_GPU_STACK_GUARD_VA)
    }

    /// Parse raw isolated Ring 1 `SystemDaemon` ELF64 bytes (`STORAGED`/`LOGD`/`COMPD`) enforcing
    /// the dedicated `[KERN_DAEMON_MIN_BASE_VA, KERN_DAEMON_MAX_END_VA)` virtual window.
    pub fn parse_and_validate_daemon_elf64(
        raw: &[u8],
    ) -> Result<Elf64ParsedImage, KernelErrorCode> {
        parse_and_validate_elf64_range(raw, KERN_DAEMON_MIN_BASE_VA, KERN_DAEMON_MAX_END_VA)
    }

    #[inline(never)]
    fn parse_and_validate_elf64_range(
        raw: &[u8],
        min_vaddr: u64,
        max_vaddr: u64,
    ) -> Result<Elf64ParsedImage, KernelErrorCode> {
        if raw.len() < 64 {
            return Err(KernelErrorCode::InvalidLength);
        }
        if raw[0..4] != ELF_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if raw[4] != ELFCLASS64 || raw[5] != ELFDATA2LSB || raw[6] != EV_CURRENT_U8 {
            return Err(KernelErrorCode::UnsupportedArch);
        }
        let e_type = read_u16_le(raw, 16);
        let machine = read_u16_le(raw, 18);
        let e_version = read_u32_le(raw, 20);
        if machine != EM_X86_64 {
            return Err(KernelErrorCode::UnsupportedArch);
        }
        let entry_vaddr = read_u64_le(raw, 24);
        let phoff = read_u64_le(raw, 32);
        let ehsize = read_u16_le(raw, 52);
        let phentsize = read_u16_le(raw, 54);
        let phnum = read_u16_le(raw, 56);
        if e_type != ET_EXEC
            || e_version != EV_CURRENT_U32
            || ehsize < ELF64_EHDR_MIN_BYTES
            || entry_vaddr < min_vaddr
            || entry_vaddr >= max_vaddr
            || phentsize < 56
            || phnum == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let phent_bytes = usize::from(phentsize);
        let mut load_segments = [ElfSegmentDesc {
            vaddr: 0,
            mem_len: 0,
            file_len: 0,
            flags: 0,
        }; 8];
        let mut file_offsets = [0u64; 8];
        let mut load_count = 0usize;

        for idx in 0..usize::from(phnum) {
            let Some(stride_off) = (idx as u64).checked_mul(u64::from(phentsize)) else {
                return Err(KernelErrorCode::InvalidLength);
            };
            let Some(off_u64) = phoff.checked_add(stride_off) else {
                return Err(KernelErrorCode::InvalidLength);
            };
            let Ok(off) = usize::try_from(off_u64) else {
                return Err(KernelErrorCode::InvalidLength);
            };
            let Some(phdr_end) = off.checked_add(phent_bytes) else {
                return Err(KernelErrorCode::InvalidLength);
            };
            if phdr_end > raw.len() {
                return Err(KernelErrorCode::InvalidLength);
            }
            let p_type = read_u32_le(raw, off);
            if p_type != PT_LOAD {
                continue;
            }
            if load_count >= load_segments.len() {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let flags = read_u32_le(raw, off + 4);
            let p_offset = read_u64_le(raw, off + 8);
            let vaddr = read_u64_le(raw, off + 16);
            let file_len = read_u64_le(raw, off + 32);
            let mem_len = read_u64_le(raw, off + 40);
            let p_align = read_u64_le(raw, off + 48);
            if p_align > 1
                && (!p_align.is_power_of_two()
                    || (vaddr & (p_align - 1)) != (p_offset & (p_align - 1)))
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let Some(seg_end) = vaddr.checked_add(mem_len) else {
                return Err(KernelErrorCode::InvalidLength);
            };
            if vaddr < min_vaddr || seg_end > max_vaddr {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let Some(file_end) = p_offset.checked_add(file_len) else {
                return Err(KernelErrorCode::InvalidLength);
            };
            if file_end > raw.len() as u64 {
                return Err(KernelErrorCode::InvalidLength);
            }
            load_segments[load_count] = ElfSegmentDesc {
                vaddr,
                mem_len,
                file_len,
                flags,
            };
            file_offsets[load_count] = p_offset;
            load_count += 1;
        }

        if load_count == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        validate_elf_wx_segments(&load_segments[..load_count], ABI_PAGE_BYTES_U64)?;
        let entry_in_exec_file_bytes = load_segments[..load_count].iter().any(|seg| {
            let is_exec_only = (seg.flags & ELF_PF_X) != 0 && (seg.flags & ELF_PF_W) == 0;
            let Some(file_vaddr_end) = seg.vaddr.checked_add(seg.file_len) else {
                return false;
            };
            is_exec_only && entry_vaddr >= seg.vaddr && entry_vaddr < file_vaddr_end
        });
        if !entry_in_exec_file_bytes {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(Elf64ParsedImage {
            entry_vaddr,
            load_segments,
            file_offsets,
            load_count,
        })
    }
}
