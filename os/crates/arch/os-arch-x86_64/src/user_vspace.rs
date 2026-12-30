//! Ultra-compact zero-copy dynamic CPL3 user VSpace builder & Ring 1 window unmapper.

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::boot_image_catalog::BootImageEntry;
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, KERN_DRV_GPU_SHM_VA, KERN_DRV_INPUT_SHM_VA, KERN_PAGE_PERM_DEVICE,
    KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE, KERN_USER_CONSOLE_SHM_VA,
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
const DRIVER_INPUT_MAP: [(u8, u8, u8, u8); 1] = [(0, 1, RW, 0)];

#[cold]
pub fn map_run_fn(
    hhdm_pml4: &[u64; 2],
    va: u64,
    phys: u64,
    pages_and_perms: u32,
    alloc: fn() -> Result<FrameId, KernelErrorCode>,
) -> bool {
    let pages = (pages_and_perms & 0xFFFF) as usize;
    let perms = PagePerms(((pages_and_perms >> 16) & 0xFF) as u8);
    let allow_mmio = (perms.bits() & KERN_PAGE_PERM_DEVICE) != 0;
    let mut f_alloc = alloc;
    let mut pg = 0usize;
    while pg < pages {
        let off = (pg as u64) << 12;
        let f = if phys != 0 {
            FrameId(phys + off)
        } else {
            let Ok(a) = alloc() else { return false };
            a
        };
        if map_page_4k_dyn(
            hhdm_pml4[0],
            hhdm_pml4[1],
            va + off,
            f,
            perms,
            allow_mmio,
            &mut f_alloc,
        )
        .is_err()
        {
            return false;
        }
        pg += 1;
    }
    true
}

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
    /// Isolated CPL3 `DriverHost` (`INPUTDRV.ELF`, 1 private `InputDrvPortal` page).
    DriverInput = 2,
    /// Isolated CPL3 `DriverHost` (`GPUDRV.ELF`, 1 private `GpuDrvPortal` page).
    DriverGpu = 3,
}

/// Zero-overhead typed private portal specification packing `(layout, priv_pages)` into one register.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortalPrivSpec(usize);

impl PortalPrivSpec {
    const LAYOUT_SHIFT: u32 = 30;
    const PAGES_MASK: usize = (1usize << Self::LAYOUT_SHIFT) - 1;

    /// Build a typed Ring 2 GUI client portal specification (`priv_pages >= 14`).
    #[inline(always)]
    #[must_use]
    pub const fn gui_client(priv_pages: usize) -> Self {
        Self(priv_pages & Self::PAGES_MASK)
    }

    /// Build a typed headless Ring 1 `SystemDaemon` (`GDM1`, 3 private + 1 Domain A) specification.
    #[inline(always)]
    #[must_use]
    pub const fn headless_daemon(priv_pages: usize) -> Self {
        Self(
            (priv_pages & Self::PAGES_MASK)
                | ((PortalMapLayout::HeadlessDaemon as usize) << Self::LAYOUT_SHIFT),
        )
    }

    /// Build a typed isolated `INPUTDRV.ELF` 1-page `InputDrvPortal` specification.
    #[inline(always)]
    #[must_use]
    pub const fn driver_input() -> Self {
        Self(1usize | ((PortalMapLayout::DriverInput as usize) << Self::LAYOUT_SHIFT))
    }

    /// Build a typed isolated `GPUDRV.ELF` 1-page `GpuDrvPortal` specification.
    #[inline(always)]
    #[must_use]
    pub const fn driver_gpu() -> Self {
        Self(1usize | ((PortalMapLayout::DriverGpu as usize) << Self::LAYOUT_SHIFT))
    }

    #[inline(always)]
    #[must_use]
    pub const fn layout(self) -> PortalMapLayout {
        match self.0 >> Self::LAYOUT_SHIFT {
            1 => PortalMapLayout::HeadlessDaemon,
            2 => PortalMapLayout::DriverInput,
            3 => PortalMapLayout::DriverGpu,
            _ => PortalMapLayout::GuiClient,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn raw(self) -> usize {
        self.0
    }

    #[inline(always)]
    #[must_use]
    pub const fn priv_pages(self) -> usize {
        self.0 & Self::PAGES_MASK
    }
}

/// Compact bare-metal core of [`spawn_user_image_vspace`] (4 register args, returns `pml4` or `0`).
/// `cfg = [hhdm, kernel_pml4, sysd_pml4, domain_a_phys, priv_phys, priv_spec.raw() as u64, r1_va]`.
#[cold]
#[inline(never)]
pub fn spawn_user_image_vspace_raw(
    cfg: &[u64; 7],
    e: &BootImageEntry,
    child_alloc: fn() -> Result<FrameId, KernelErrorCode>,
    sysd_pt_alloc: fn() -> Result<FrameId, KernelErrorCode>,
) -> u64 {
    let [
        hhdm,
        kernel_pml4,
        sysd_pml4,
        domain_a_phys,
        priv_phys,
        raw_spec,
        r1_va,
    ] = *cfg;
    let priv_spec = PortalPrivSpec(raw_spec as usize);
    let layout = priv_spec.layout();
    let priv_pages = priv_spec.priv_pages();
    let ok_pages = match layout {
        PortalMapLayout::GuiClient => priv_pages >= 14,
        PortalMapLayout::HeadlessDaemon => priv_pages == 3,
        PortalMapLayout::DriverInput | PortalMapLayout::DriverGpu => priv_pages == 1,
    };
    if e.ro_pages == 0 || e.rx_pages == 0 || e.stack_pages == 0 || !ok_pages {
        return 0;
    }
    let Ok(pml4_f) = child_alloc() else {
        return 0;
    };
    let pml4 = pml4_f.0;
    if copy_kernel_upper_half_pml4(hhdm, kernel_pml4, pml4).is_err() {
        return 0;
    }
    let dst = [hhdm, pml4];
    let r1_dst = [hhdm, sysd_pml4];
    let stack_base = e.stack_guard_va.wrapping_add(ABI_PAGE_BYTES_U64);
    if !map_run_fn(
        &dst,
        e.ro_vaddr,
        e.ro_phys,
        u32::from(e.ro_pages) | (u32::from(RO) << 16),
        child_alloc,
    ) || !map_run_fn(
        &dst,
        e.rx_vaddr,
        e.rx_phys,
        u32::from(e.rx_pages) | (u32::from(RX) << 16),
        child_alloc,
    ) || !map_run_fn(
        &dst,
        e.rw_vaddr,
        0,
        u32::from(e.rw_pages) | (u32::from(RW) << 16),
        child_alloc,
    ) || !map_run_fn(
        &dst,
        stack_base,
        0,
        u32::from(e.stack_pages) | (u32::from(RW) << 16),
        child_alloc,
    ) {
        return 0;
    }
    let (table, dom_a_pgs, user_shm_va): (&[_], u8, u64) = match layout {
        PortalMapLayout::HeadlessDaemon => (&DAEMON_MAP, 1, KERN_USER_CONSOLE_SHM_VA),
        PortalMapLayout::DriverInput => (&DRIVER_INPUT_MAP, 0, KERN_DRV_INPUT_SHM_VA),
        PortalMapLayout::DriverGpu => (&DRIVER_INPUT_MAP, 0, KERN_DRV_GPU_SHM_VA),
        PortalMapLayout::GuiClient => (&PORTAL_MAP, 2, KERN_USER_CONSOLE_SHM_VA),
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
        if (r2_p != 0
            && !map_run_fn(
                &dst,
                user_shm_va + off,
                phys,
                cnt | (u32::from(r2_p) << 16),
                child_alloc,
            ))
            || (sysd_pml4 != 0
                && r1_va != 0
                && r1_p != 0
                && !map_run_fn(
                    &r1_dst,
                    r1_va + off,
                    phys,
                    cnt | (u32::from(r1_p) << 16),
                    sysd_pt_alloc,
                ))
        {
            return 0;
        }
        pi += 1;
    }
    pml4
}

#[cold]
#[inline(never)]
fn spawn_user_image_vspace_dyn(
    cfg: &[u64; 7],
    e: &BootImageEntry,
    child_alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
    sysd_pt_alloc: &mut dyn FnMut() -> Result<FrameId, KernelErrorCode>,
) -> u64 {
    let [
        hhdm,
        kernel_pml4,
        sysd_pml4,
        domain_a_phys,
        priv_phys,
        raw_spec,
        r1_va,
    ] = *cfg;
    let priv_spec = PortalPrivSpec(raw_spec as usize);
    let layout = priv_spec.layout();
    let priv_pages = priv_spec.priv_pages();
    let ok_pages = match layout {
        PortalMapLayout::GuiClient => priv_pages >= 14,
        PortalMapLayout::HeadlessDaemon => priv_pages == 3,
        PortalMapLayout::DriverInput | PortalMapLayout::DriverGpu => priv_pages == 1,
    };
    if e.ro_pages == 0 || e.rx_pages == 0 || e.stack_pages == 0 || !ok_pages {
        return 0;
    }
    let Ok(pml4_f) = child_alloc() else {
        return 0;
    };
    let pml4 = pml4_f.0;
    if copy_kernel_upper_half_pml4(hhdm, kernel_pml4, pml4).is_err() {
        return 0;
    }
    let dst = [hhdm, pml4];
    let r1_dst = [hhdm, sysd_pml4];
    let stack_base = e.stack_guard_va.wrapping_add(ABI_PAGE_BYTES_U64);
    if map_run(
        &dst,
        e.ro_vaddr,
        e.ro_phys,
        u32::from(e.ro_pages) | (u32::from(RO) << 16),
        child_alloc,
    )
    .is_err()
        || map_run(
            &dst,
            e.rx_vaddr,
            e.rx_phys,
            u32::from(e.rx_pages) | (u32::from(RX) << 16),
            child_alloc,
        )
        .is_err()
        || map_run(
            &dst,
            e.rw_vaddr,
            0,
            u32::from(e.rw_pages) | (u32::from(RW) << 16),
            child_alloc,
        )
        .is_err()
        || map_run(
            &dst,
            stack_base,
            0,
            u32::from(e.stack_pages) | (u32::from(RW) << 16),
            child_alloc,
        )
        .is_err()
    {
        return 0;
    }
    let (table, dom_a_pgs, user_shm_va): (&[_], u8, u64) = match layout {
        PortalMapLayout::HeadlessDaemon => (&DAEMON_MAP, 1, KERN_USER_CONSOLE_SHM_VA),
        PortalMapLayout::DriverInput => (&DRIVER_INPUT_MAP, 0, KERN_DRV_INPUT_SHM_VA),
        PortalMapLayout::DriverGpu => (&DRIVER_INPUT_MAP, 0, KERN_DRV_GPU_SHM_VA),
        PortalMapLayout::GuiClient => (&PORTAL_MAP, 2, KERN_USER_CONSOLE_SHM_VA),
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
        if (r2_p != 0
            && map_run(
                &dst,
                user_shm_va + off,
                phys,
                cnt | (u32::from(r2_p) << 16),
                child_alloc,
            )
            .is_err())
            || (sysd_pml4 != 0
                && r1_va != 0
                && r1_p != 0
                && map_run(
                    &r1_dst,
                    r1_va + off,
                    phys,
                    cnt | (u32::from(r1_p) << 16),
                    sysd_pt_alloc,
                )
                .is_err())
        {
            return 0;
        }
        pi += 1;
    }
    pml4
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
    let pml4 = spawn_user_image_vspace_dyn(
        &[
            hhdm,
            kernel_pml4,
            sysd_pml4,
            domain_a_phys,
            priv_phys,
            priv_spec.raw() as u64,
            r1_va,
        ],
        e,
        child_alloc,
        sysd_pt_alloc,
    );
    if pml4 == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let stack_top = e
        .stack_guard_va
        .wrapping_add((u64::from(e.stack_pages) + 1) << 12)
        - 16;
    Ok((pml4, stack_top))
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
