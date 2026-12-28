//! Ultra-compact zero-copy dynamic CPL3 user VSpace builder & Ring 1 window unmapper.

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::boot_image_catalog::BootImageEntry;
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ,
    KERN_PAGE_PERM_WRITE, KERN_USER_CONSOLE_SHM_VA,
};
use os_abi::error::KernelErrorCode;

use crate::paging::{copy_kernel_upper_half_pml4, map_page_4k_dyn, unmap_page_4k};

const RO: u8 = KERN_PAGE_PERM_READ;
const RX: u8 = KERN_PAGE_PERM_READ | KERN_PAGE_PERM_EXEC;
const RW: u8 = KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE;

/// Compact `(start_pg, count_or_0_for_surf, r2_perms_or_0, r1_perms)` portal layout tables.
const PORTAL_MAP: [(u8, u8, u8, u8); 7] = [
    (0, 1, RO, RO),
    (1, 1, 0, RW),
    (2, 1, RO, RO),
    (3, 1, RW, RW),
    (4, 1, RW, RO),
    (5, 11, RO, RW),
    (16, 0, RW, 0),
];
const DAEMON_MAP: [(u8, u8, u8, u8); 4] = [
    (0, 1, RO, RO),
    (1, 1, RO, RW),
    (2, 1, RW, RO),
    (3, 1, RW, RW),
];

#[cold]
#[inline(never)]
pub fn map_run(
    hhdm_pml4: &[u64; 2],
    va: u64,
    phys: u64,
    pages_and_perms: u32,
    alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
) -> Result<(), KernelErrorCode> {
    let pages = (pages_and_perms & 0xFFFF) as usize;
    let perms = PagePerms(((pages_and_perms >> 16) & 0xFF) as u8);
    let allow_mmio = (perms.bits() & KERN_PAGE_PERM_DEVICE) != 0;
    let mut pg = 0usize;
    while pg < pages {
        let off = (pg as u64) << 12;
        let f = if phys != 0 {
            FrameId(phys + off)
        } else {
            alloc()?
        };
        map_page_4k_dyn(
            hhdm_pml4[0],
            hhdm_pml4[1],
            va + off,
            f,
            perms,
            allow_mmio,
            alloc,
        )?;
        pg += 1;
    }
    Ok(())
}

/// Explicit portal mapping layout selector (replaces fragile `priv_pages == 3` heuristics).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalMapLayout {
    /// Ring 2 GUI client portal (`>= 14` private pages + 2 Domain A/B header pages).
    GuiClient = 0,
    /// Headless Ring 1 `SystemDaemon` 4-page (`GDM1`, 1 Domain A + 3 private) portal.
    HeadlessDaemon = 1,
}

/// Zero-overhead typed private portal specification packing `(layout, priv_pages)` into one register.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortalPrivSpec(usize);

impl PortalPrivSpec {
    const DAEMON_BIT: usize = 1usize << 31;

    /// Build a typed Ring 2 GUI client portal specification (`priv_pages >= 14`).
    #[inline(always)]
    #[must_use]
    pub const fn gui_client(priv_pages: usize) -> Self {
        Self(priv_pages & !Self::DAEMON_BIT)
    }

    /// Build a typed headless Ring 1 `SystemDaemon` (`GDM1`, 3 private + 1 Domain A) specification.
    #[inline(always)]
    #[must_use]
    pub const fn headless_daemon(priv_pages: usize) -> Self {
        Self((priv_pages & !Self::DAEMON_BIT) | Self::DAEMON_BIT)
    }

    #[inline(always)]
    #[must_use]
    pub const fn layout(self) -> PortalMapLayout {
        if (self.0 & Self::DAEMON_BIT) != 0 {
            PortalMapLayout::HeadlessDaemon
        } else {
            PortalMapLayout::GuiClient
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn priv_pages(self) -> usize {
        self.0 & !Self::DAEMON_BIT
    }
}

/// Build an isolated lower-half CPL3 PML4 from a pre-verified [`BootImageEntry`].
///
/// `child_alloc` supplies frames owned by the spawned process (freed on reap), whereas
/// `sysd_pt_alloc` supplies permanent intermediate page-table frames inside `sysd_pml4`
/// (NEVER tracked in the child's ledger, eliminating intermediate PT use-after-free on slot reuse).
#[cold]
#[inline(never)]
// ALLOW_REASON: bare-metal zero-heap VSpace builder takes explicit HHDM/template/allocator params.
#[allow(clippy::too_many_arguments)]
pub fn spawn_user_image_vspace(
    hhdm: u64,
    kernel_pml4: u64,
    sysd_pml4: u64,
    domain_a_phys: u64,
    priv_phys: u64,
    priv_spec: PortalPrivSpec,
    r1_va: u64,
    e: &BootImageEntry,
    child_alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
    sysd_pt_alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
) -> Result<(u64, u64), KernelErrorCode> {
    let is_daemon = priv_spec.layout() == PortalMapLayout::HeadlessDaemon;
    let priv_pages = priv_spec.priv_pages();
    if e.ro_pages == 0
        || e.rx_pages == 0
        || e.stack_pages == 0
        || (is_daemon && priv_pages != 3)
        || (!is_daemon && priv_pages < 14)
    {
        return Err(KernelErrorCode::InvalidField);
    }
    let pml4 = child_alloc()?.0;
    copy_kernel_upper_half_pml4(hhdm, kernel_pml4, pml4)?;

    let dst = [hhdm, pml4];
    let r1_dst = [hhdm, sysd_pml4];
    let stack_base = e.stack_guard_va.wrapping_add(ABI_PAGE_BYTES_U64);
    map_run(
        &dst,
        e.ro_vaddr,
        e.ro_phys,
        u32::from(e.ro_pages) | (u32::from(RO) << 16),
        child_alloc,
    )?;
    map_run(
        &dst,
        e.rx_vaddr,
        e.rx_phys,
        u32::from(e.rx_pages) | (u32::from(RX) << 16),
        child_alloc,
    )?;
    map_run(
        &dst,
        e.rw_vaddr,
        0,
        u32::from(e.rw_pages) | (u32::from(RW) << 16),
        child_alloc,
    )?;
    map_run(
        &dst,
        stack_base,
        0,
        u32::from(e.stack_pages) | (u32::from(RW) << 16),
        child_alloc,
    )?;

    let (table, dom_a_pgs): (&[(u8, u8, u8, u8)], u8) = if is_daemon {
        (&DAEMON_MAP, 1)
    } else {
        (&PORTAL_MAP, 2)
    };
    let surf_pages = priv_pages.saturating_sub(14) as u32;
    let mut pi = 0usize;
    while pi < table.len() {
        let (pg0, raw_cnt, r2_p, r1_p) = table[pi];
        let cnt = if raw_cnt == 0 {
            surf_pages
        } else {
            u32::from(raw_cnt)
        };
        let off = u64::from(pg0) << 12;
        let phys = if pg0 < dom_a_pgs {
            domain_a_phys + off
        } else {
            priv_phys + off - (u64::from(dom_a_pgs) << 12)
        };
        if r2_p != 0 {
            map_run(
                &dst,
                KERN_USER_CONSOLE_SHM_VA + off,
                phys,
                cnt | (u32::from(r2_p) << 16),
                child_alloc,
            )?;
        }
        if sysd_pml4 != 0 && r1_va != 0 && r1_p != 0 {
            map_run(
                &r1_dst,
                r1_va + off,
                phys,
                cnt | (u32::from(r1_p) << 16),
                sysd_pt_alloc,
            )?;
        }
        pi += 1;
    }
    Ok((pml4, stack_base + (u64::from(e.stack_pages) << 12) - 16))
}

/// Unmap a dynamic Ring 2 client's portal window from `sysd_pml4_phys` prior to Zero-on-Free reclamation.
#[cold]
pub fn unmap_ring1_client_portal(hhdm: u64, sysd_pml4: u64, r1_va: u64, total_pages: usize) {
    if hhdm == 0 || sysd_pml4 == 0 || r1_va == 0 {
        return;
    }
    for pg in 0..total_pages {
        let _ = unmap_page_4k(hhdm, sysd_pml4, r1_va + (pg as u64) * ABI_PAGE_BYTES_U64);
    }
}
