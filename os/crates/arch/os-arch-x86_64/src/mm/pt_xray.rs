//! Read-only 4-level x86_64 page-table X-Ray walker (`walk_4level_readonly`, `0` unsafe,
//! `#![no_std]`, zero heap, zero TLB/PTE mutation).
//!
//! Uses `PhysMemReader` (HHDM on bare metal or synthetic byte backing in host tests) to decode
//! `PML4 -> PDPT -> PD -> PT` entries and produce an arch-neutral `PageTableWalkTrace`.

use os_abi::ports::{PageTableInspectorPort, PageTableWalkTrace};

use crate::acpi::PhysMemReader;
use crate::paging::{
    PAGE_BYTES, PTE_ADDR_MASK, PTE_HUGE, PTE_NX, PTE_PRESENT, PTE_USER, PTE_WRITE,
    is_canonical_vaddr,
};

const PTE_HUGE_BIT: u64 = PTE_HUGE;
const PTE_PHYS_MASK: u64 = PTE_ADDR_MASK;

fn read_u64_phys<R: PhysMemReader>(reader: &R, phys: u64) -> Option<u64> {
    let mut buf = [0u8; 8];
    reader
        .read_bytes(phys, &mut buf)
        .then(|| u64::from_le_bytes(buf))
}

/// Walk 4-level x86_64 page tables rooted at `pml4_phys` for `vaddr` without mutating any PTE.
#[must_use]
pub fn walk_4level_readonly<R: PhysMemReader>(
    reader: &R,
    pml4_phys: u64,
    vaddr: u64,
) -> PageTableWalkTrace {
    let mut trace = PageTableWalkTrace::ZERO;
    if pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_BYTES) || !is_canonical_vaddr(vaddr) {
        return trace;
    }
    let indices = [
        (vaddr >> 39) & 0x1FF,
        (vaddr >> 30) & 0x1FF,
        (vaddr >> 21) & 0x1FF,
        (vaddr >> 12) & 0x1FF,
    ];
    let mut table_phys = pml4_phys & PTE_PHYS_MASK;
    let mut eff_write = true;
    let mut eff_user = true;
    let mut eff_nx = false;

    let mut lvl = 0usize;
    while lvl < 4 {
        let Some(entry_phys) = table_phys.checked_add(indices[lvl] * 8) else {
            trace.stop_level = (4 - lvl) as u8;
            return trace;
        };
        let Some(entry) = read_u64_phys(reader, entry_phys) else {
            trace.stop_level = (4 - lvl) as u8;
            return trace;
        };
        trace.level_entries[lvl] = entry;
        trace.stop_level = (4 - lvl) as u8;
        if (entry & PTE_PRESENT) == 0 {
            return trace;
        }
        eff_write &= (entry & PTE_WRITE) != 0;
        eff_user &= (entry & PTE_USER) != 0;
        eff_nx |= (entry & PTE_NX) != 0;
        let is_huge = (lvl == 1 || lvl == 2) && (entry & PTE_HUGE_BIT) != 0;
        if lvl == 3 || is_huge {
            trace.leaf_present = 1;
            trace.leaf_writable = u8::from(eff_write);
            trace.leaf_user = u8::from(eff_user);
            trace.leaf_no_exec = u8::from(eff_nx);
            return trace;
        }
        table_phys = entry & PTE_PHYS_MASK;
        lvl += 1;
    }
    trace
}

/// Walk 4-level x86_64 page tables rooted at `pml4_phys` for `vaddr` using `read_u64(phys)` and
/// return the raw leaf or terminating PTE (`0` on invalid root/address or out-of-range read).
#[must_use]
pub fn walk_leaf_pte_with(
    pml4_phys: u64,
    vaddr: u64,
    mut read_u64: impl FnMut(u64) -> Option<u64>,
) -> u64 {
    if pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_BYTES) || !is_canonical_vaddr(vaddr) {
        return 0;
    }
    let mut table_phys = pml4_phys & PTE_PHYS_MASK;
    let mut shift = 39u8;
    loop {
        let Some(entry_phys) = table_phys.checked_add(((vaddr >> shift) & 0x1FF) << 3) else {
            return 0;
        };
        let Some(entry) = read_u64(entry_phys) else {
            return 0;
        };
        if (entry & PTE_PRESENT) == 0 || shift == 12 || (shift < 39 && (entry & PTE_HUGE_BIT) != 0)
        {
            return entry;
        }
        table_phys = entry & PTE_PHYS_MASK;
        shift -= 9;
    }
}

/// Zero-unsafe adapter implementing `PageTableInspectorPort` over any `PhysMemReader`.
pub struct X86PageTableInspector<'a, R: PhysMemReader> {
    reader: &'a R,
}

impl<'a, R: PhysMemReader> X86PageTableInspector<'a, R> {
    #[must_use]
    pub const fn new(reader: &'a R) -> Self {
        Self { reader }
    }
}

impl<R: PhysMemReader> PageTableInspectorPort for X86PageTableInspector<'_, R> {
    fn inspect_translation(&self, root_table_phys: u64, vaddr: u64) -> PageTableWalkTrace {
        walk_4level_readonly(self.reader, root_table_phys, vaddr)
    }
}
