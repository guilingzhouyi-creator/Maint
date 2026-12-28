//! Regression contract for Bug K0 (`sysd_pml4` intermediate PT use-after-free):
//! proves `spawn_user_image_vspace` routes `sysd_pml4` intermediate page tables strictly through
//! `sysd_pt_alloc` (disjoint from `child_alloc`), so reaping & zero-scrubbing a Ring 2 child's
//! entire frame ledger NEVER zeroes `sysd_pml4` intermediate PTs across Slot 3 -> Slot 5 -> Slot 3.

use os_abi::arch_port::FrameId;
use os_abi::boot_image_catalog::BootImageEntry;
use os_abi::constants::{
    ABI_PAGE_BYTES, ABI_PAGE_BYTES_U64, DOMAIN_CONSOLE, KERN_RING1_CLIENT_PORTAL_BASE_VA,
    KERN_RING1_CLIENT_PORTAL_STRIDE, RING1_CLIENT_PORTAL_ALIAS_PAGES,
};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::paging::{PTE_ADDR_MASK, PTE_NX, PTE_PRESENT, PTE_WRITE, lookup_leaf_pte_hhdm};
use os_arch_x86_64::user_vspace::{
    PortalPrivSpec, spawn_user_image_vspace, unmap_ring1_client_portal,
};

const ARENA_PAGES: usize = 256;

struct FakeHhdmArena {
    _raw: Vec<u8>,
    aligned_base: usize,
    next_page: usize,
}

impl FakeHhdmArena {
    fn new() -> Self {
        let raw = vec![0u8; (ARENA_PAGES + 1) * ABI_PAGE_BYTES];
        let base_addr = raw.as_ptr() as usize;
        let aligned = (base_addr + ABI_PAGE_BYTES - 1) & !(ABI_PAGE_BYTES - 1);
        Self {
            _raw: raw,
            aligned_base: aligned,
            next_page: 1, // reserve offset 0 so phys != 0
        }
    }

    fn hhdm_base(&self) -> u64 {
        self.aligned_base as u64
    }

    fn alloc_page(&mut self) -> Result<FrameId, KernelErrorCode> {
        if self.next_page >= ARENA_PAGES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let phys = (self.next_page as u64) * ABI_PAGE_BYTES_U64;
        self.next_page += 1;
        self.zero_page(phys);
        Ok(FrameId(phys))
    }

    fn zero_page(&mut self, phys: u64) {
        let off = phys as usize;
        assert!(off + ABI_PAGE_BYTES <= ARENA_PAGES * ABI_PAGE_BYTES);
        // SAFETY: `[aligned_base + off, aligned_base + off + 4096)` lies inside owned `_raw`.
        unsafe {
            core::ptr::write_bytes((self.aligned_base + off) as *mut u8, 0, ABI_PAGE_BYTES);
        }
    }
}

fn sample_image(ro_phys: u64, rx_phys: u64) -> BootImageEntry {
    BootImageEntry {
        image_id: 2,
        domain_id: DOMAIN_CONSOLE,
        ro_pages: 1,
        rx_pages: 1,
        rw_pages: 1,
        stack_pages: 1,
        entry_vaddr: 0x0040_1000,
        ro_vaddr: 0x0040_0000,
        rx_vaddr: 0x0040_1000,
        rw_vaddr: 0x0040_2000,
        stack_guard_va: 0x0050_0000,
        ro_phys,
        rx_phys,
        ..BootImageEntry::EMPTY
    }
}

#[test]
fn spawn_reap_respawn_keeps_sysd_intermediate_pts_disjoint_from_child_ledger() {
    let mut arena = FakeHhdmArena::new();
    let hhdm = arena.hhdm_base();
    let alloc_ok = |a: &mut FakeHhdmArena| -> u64 {
        let r = a.alloc_page();
        assert!(r.is_ok());
        r.map_or(0, |f| f.0)
    };
    let kernel_pml4 = alloc_ok(&mut arena);
    let sysd_pml4 = alloc_ok(&mut arena);
    let domain_a_phys = alloc_ok(&mut arena);
    let ro_phys = alloc_ok(&mut arena);
    let rx_phys = alloc_ok(&mut arena);
    let img = sample_image(ro_phys, rx_phys);

    let priv_pages = 15usize;
    let alloc_priv = |a: &mut FakeHhdmArena| -> u64 {
        let base = alloc_ok(a);
        for _ in 1..priv_pages {
            let _ = alloc_ok(a);
        }
        base
    };
    let priv_s3_a = alloc_priv(&mut arena);
    let priv_s5 = alloc_priv(&mut arena);
    let priv_s3_b = alloc_priv(&mut arena);

    let r1_slot3 = KERN_RING1_CLIENT_PORTAL_BASE_VA + 3 * KERN_RING1_CLIENT_PORTAL_STRIDE;
    let r1_slot5 = KERN_RING1_CLIENT_PORTAL_BASE_VA + 5 * KERN_RING1_CLIENT_PORTAL_STRIDE;

    // 1. Spawn Slot 3 tracking child frames vs permanent sysd_pml4 intermediate PT frames.
    let mut child_s3_frames = Vec::<u64>::new();
    let mut sysd_pt_frames = Vec::<u64>::new();
    let arena_ptr = &mut arena as *mut FakeHhdmArena;
    let spawn_res = spawn_user_image_vspace(
        hhdm,
        kernel_pml4,
        sysd_pml4,
        domain_a_phys,
        priv_s3_a,
        PortalPrivSpec::gui_client(priv_pages),
        r1_slot3,
        &img,
        &mut || {
            // SAFETY: Single-threaded host test callback; disjoint borrows of frame vectors.
            let f = unsafe { (*arena_ptr).alloc_page()? };
            child_s3_frames.push(f.0);
            Ok(f)
        },
        &mut || {
            // SAFETY: Single-threaded host test callback; disjoint borrows of frame vectors.
            let f = unsafe { (*arena_ptr).alloc_page()? };
            sysd_pt_frames.push(f.0);
            Ok(f)
        },
    );
    assert!(spawn_res.is_ok());
    let Ok((pml4_s3_a, _)) = spawn_res else {
        return;
    };

    assert_ne!(pml4_s3_a, 0);
    assert!(
        !sysd_pt_frames.is_empty(),
        "sysd_pml4 must allocate intermediate PTs via sysd_pt_alloc"
    );
    for pt in &sysd_pt_frames {
        assert!(
            !child_s3_frames.contains(pt),
            "Bug K0 regression: sysd_pml4 intermediate PT 0x{pt:x} leaked into child frame ledger!"
        );
    }

    // Verify Slot 3 alias page 2 resolves to priv_s3_a in sysd_pml4.
    let pte_s3_a = lookup_leaf_pte_hhdm(hhdm, sysd_pml4, r1_slot3 + 2 * ABI_PAGE_BYTES_U64);
    assert_ne!(pte_s3_a & PTE_PRESENT, 0);
    assert_eq!(pte_s3_a & PTE_ADDR_MASK, priv_s3_a);

    // 2. Reap Slot 3: unmap its Ring 1 portal window and ZERO-SCRUB every child frame!
    unmap_ring1_client_portal(
        hhdm,
        sysd_pml4,
        r1_slot3,
        usize::from(RING1_CLIENT_PORTAL_ALIAS_PAGES),
    );
    for &phys in &child_s3_frames {
        arena.zero_page(phys);
    }
    assert_eq!(
        lookup_leaf_pte_hhdm(hhdm, sysd_pml4, r1_slot3 + 2 * ABI_PAGE_BYTES_U64) & PTE_PRESENT,
        0
    );

    // 3. Spawn Slot 5 (Desktop re-enter) AND respawn Slot 3 (new windowed Terminal):
    //    both share the surviving sysd_pml4 PDPT/PD hierarchy with ZERO UAF!
    let arena_ptr = &mut arena as *mut FakeHhdmArena;
    let alloc_from_ptr = || -> Result<FrameId, KernelErrorCode> {
        // SAFETY: Single-threaded host test callback invoking sequential page allocation on owned arena.
        unsafe { (*arena_ptr).alloc_page() }
    };
    let mut a1 = alloc_from_ptr;
    let mut a2 = alloc_from_ptr;
    assert!(
        spawn_user_image_vspace(
            hhdm,
            kernel_pml4,
            sysd_pml4,
            domain_a_phys,
            priv_s5,
            PortalPrivSpec::gui_client(priv_pages),
            r1_slot5,
            &img,
            &mut a1,
            &mut a2,
        )
        .is_ok()
    );
    assert!(
        spawn_user_image_vspace(
            hhdm,
            kernel_pml4,
            sysd_pml4,
            domain_a_phys,
            priv_s3_b,
            PortalPrivSpec::gui_client(priv_pages),
            r1_slot3,
            &img,
            &mut a1,
            &mut a2,
        )
        .is_ok()
    );

    let pte_s5 = lookup_leaf_pte_hhdm(hhdm, sysd_pml4, r1_slot5 + 2 * ABI_PAGE_BYTES_U64);
    let pte_s3_b = lookup_leaf_pte_hhdm(hhdm, sysd_pml4, r1_slot3 + 2 * ABI_PAGE_BYTES_U64);
    assert_ne!(pte_s5 & PTE_PRESENT, 0);
    assert_eq!(pte_s5 & PTE_ADDR_MASK, priv_s5);
    assert_ne!(pte_s3_b & PTE_PRESENT, 0);
    assert_eq!(pte_s3_b & PTE_ADDR_MASK, priv_s3_b);
}

#[test]
fn headless_daemon_layout_enforces_exact_gdm1_pte_permissions_and_rejects_mismatch() {
    let mut arena = FakeHhdmArena::new();
    let hhdm = arena.hhdm_base();
    let alloc_ok = |a: &mut FakeHhdmArena| -> u64 { a.alloc_page().map_or(0, |f| f.0) };
    let kernel_pml4 = alloc_ok(&mut arena);
    let sysd_pml4 = alloc_ok(&mut arena);
    let domain_a_phys = alloc_ok(&mut arena);
    let ro_phys = alloc_ok(&mut arena);
    let rx_phys = alloc_ok(&mut arena);
    let priv_phys = alloc_ok(&mut arena);
    let _ = alloc_ok(&mut arena);
    let _ = alloc_ok(&mut arena);
    let img = sample_image(ro_phys, rx_phys);
    let r1_slot4 = KERN_RING1_CLIENT_PORTAL_BASE_VA + 4 * KERN_RING1_CLIENT_PORTAL_STRIDE;

    let arena_ptr = &mut arena as *mut FakeHhdmArena;
    let mut alloc_cb = || -> Result<FrameId, KernelErrorCode> {
        // SAFETY: Single-threaded host test callback invoking sequential page allocation.
        unsafe { (*arena_ptr).alloc_page() }
    };
    let mut alloc_cb2 = || -> Result<FrameId, KernelErrorCode> {
        // SAFETY: Single-threaded host test callback invoking sequential page allocation.
        unsafe { (*arena_ptr).alloc_page() }
    };
    // Mismatched priv_pages for HeadlessDaemon must fail closed.
    assert_eq!(
        spawn_user_image_vspace(
            hhdm,
            kernel_pml4,
            sysd_pml4,
            domain_a_phys,
            priv_phys,
            PortalPrivSpec::headless_daemon(4),
            r1_slot4,
            &img,
            &mut alloc_cb,
            &mut alloc_cb2,
        ),
        Err(KernelErrorCode::InvalidField)
    );
    // Exact 3 private pages -> 4-page GDM1 layout: (RO/RO, RO/RW, RW/RO, RW/RW), all NX.
    let res = spawn_user_image_vspace(
        hhdm,
        kernel_pml4,
        sysd_pml4,
        domain_a_phys,
        priv_phys,
        PortalPrivSpec::headless_daemon(3),
        r1_slot4,
        &img,
        &mut alloc_cb,
        &mut alloc_cb2,
    );
    assert!(res.is_ok());
    let Ok((daemon_pml4, _)) = res else { return };
    let expected = [(false, false), (false, true), (true, false), (true, true)];
    for (pg, (d_w, r1_w)) in expected.iter().enumerate() {
        let off = (pg as u64) * ABI_PAGE_BYTES_U64;
        let d_pte = lookup_leaf_pte_hhdm(
            hhdm,
            daemon_pml4,
            os_abi::constants::KERN_USER_CONSOLE_SHM_VA + off,
        );
        let r_pte = lookup_leaf_pte_hhdm(hhdm, sysd_pml4, r1_slot4 + off);
        assert_ne!(d_pte & PTE_PRESENT, 0);
        assert_ne!(d_pte & PTE_NX, 0);
        assert_eq!((d_pte & PTE_WRITE) != 0, *d_w);
        assert_ne!(r_pte & PTE_PRESENT, 0);
        assert_ne!(r_pte & PTE_NX, 0);
        assert_eq!((r_pte & PTE_WRITE) != 0, *r1_w);
    }
}
