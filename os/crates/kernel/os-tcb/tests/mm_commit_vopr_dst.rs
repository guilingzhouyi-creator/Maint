//! Contract tests & 200-seed deterministic VOPR/DST conservation fuzzing for two-phase
//! Private / Committed / Shared memory accounting (`MemoryCommitController`).

use os_abi::arch_port::PagePerms;
use os_abi::constants::{KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
use os_abi::error::KernelErrorCode;
use os_tcb::mm::{CommitPolicy, MemoryClass, MemoryCommitController};

#[test]
fn two_phase_reserve_commit_cow_shared_and_reclaim_contracts() {
    let rw = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    let ro = PagePerms(KERN_PAGE_PERM_READ);
    let rwx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_EXEC);

    // 1. StrictNoOvercommit: Phase 1 Reserve = 0 physical pages; W^X & overlap fail closed.
    let mut ctrl: MemoryCommitController<8, 32, 16> =
        match MemoryCommitController::new(64, CommitPolicy::StrictNoOvercommit) {
            Ok(c) => c,
            Err(_) => std::process::exit(101),
        };
    assert!(ctrl.register_domain(10, 32, 16, 32).is_ok());
    assert!(ctrl.register_domain(20, 32, 8, 32).is_ok());
    assert_eq!(
        ctrl.reserve_vma(10, 0x10_0000, 16, MemoryClass::Private, rwx),
        Err(KernelErrorCode::InvalidField)
    );
    let Ok(v_priv) = ctrl.reserve_vma(10, 0x10_0000, 40, MemoryClass::Private, rw) else {
        std::process::exit(101);
    };
    assert_eq!(
        ctrl.reserve_vma(10, 0x10_4000, 4, MemoryClass::Private, rw),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert_eq!(ctrl.snapshot_accounting().total_committed_pages(), 0);
    assert_eq!(ctrl.snapshot_accounting().total_reserved_virtual_pages, 40);

    // Phase 2 Commit respects domain max_private (32).
    assert_eq!(ctrl.commit_pages(v_priv, 20), Ok(20));
    assert_eq!(
        ctrl.commit_pages(v_priv, 16),
        Err(KernelErrorCode::BudgetExhausted)
    );
    assert_eq!(ctrl.decommit_pages(v_priv, 5), Ok(15));

    // CoW breaks charge PrivateCommit and fail closed on private quota overflow.
    let Ok(v_cow) = ctrl.reserve_vma(10, 0x20_0000, 20, MemoryClass::PrivateCow, rw) else {
        std::process::exit(101);
    };
    assert_eq!(ctrl.cow_break_page(v_cow, 10), Ok(10));
    assert_eq!(
        ctrl.domain_ledger(10).map(|l| l.private_committed_pages),
        Some(25)
    );
    assert_eq!(
        ctrl.cow_break_page(v_cow, 8),
        Err(KernelErrorCode::BudgetExhausted)
    );

    // Shared backing region: charged ONCE globally, 0 private charge on attaching domains.
    // Regression: cumulative shared regions created by one domain MUST respect max_shared_pages (32).
    let Ok(sh) = ctrl.create_shared_region(10, 16) else {
        std::process::exit(101);
    };
    assert_eq!(
        ctrl.create_shared_region(10, 20),
        Err(KernelErrorCode::BudgetExhausted)
    );
    assert_eq!(ctrl.snapshot_accounting().total_shared_pages, 16);
    let Ok(sh_v1) = ctrl.attach_shared_vma(sh, 10, 0x30_0000, ro) else {
        std::process::exit(101);
    };
    let Ok(sh) = ctrl.attach_shared_vma(sh, 20, 0x30_0000, ro) else {
        std::process::exit(101);
    };
    // Still only 16 shared pages globally; domain 20 private_committed remains 0!
    assert_eq!(ctrl.snapshot_accounting().total_shared_pages, 16);
    assert_eq!(
        ctrl.domain_ledger(20).map(|l| l.private_committed_pages),
        Some(0)
    );
    assert_eq!(
        ctrl.domain_ledger(20).map(|l| l.shared_mapped_pages),
        Some(16)
    );

    // Release domain 10: shared backing stays alive because domain 20 still holds `sh`!
    assert!(ctrl.release_vma(sh_v1).is_ok());
    assert!(ctrl.release_domain_all(10).is_ok());
    assert_eq!(ctrl.snapshot_accounting().total_shared_pages, 16);
    // Releasing domain 20 drops last shared ref -> 100% physical conservation!
    assert_eq!(ctrl.release_vma(sh), Ok(16));
    assert!(ctrl.release_domain_all(20).is_ok());
    let snap = ctrl.snapshot_accounting();
    assert!(snap.is_conserved());
    assert_eq!(snap.free_physical_pages, 64);
    assert_eq!(snap.total_reserved_virtual_pages, 0);

    // 2. BoundedReclaimable sheds ReclaimableCache cleanly while protecting Pinned frames.
    let mut rec: MemoryCommitController<8, 32, 16> =
        match MemoryCommitController::new(32, CommitPolicy::BoundedReclaimable) {
            Ok(c) => c,
            Err(_) => std::process::exit(101),
        };
    assert!(rec.register_domain(1, 32, 16, 16).is_ok());
    let Ok(v_pin) = rec.reserve_vma(1, 0x10_0000, 12, MemoryClass::Pinned, rw) else {
        std::process::exit(101);
    };
    let Ok(v_cache) = rec.reserve_vma(1, 0x20_0000, 16, MemoryClass::ReclaimableCache, rw) else {
        std::process::exit(101);
    };
    let Ok(v_priv2) = rec.reserve_vma(1, 0x30_0000, 16, MemoryClass::Private, rw) else {
        std::process::exit(101);
    };
    assert_eq!(rec.commit_pages(v_pin, 12), Ok(12));
    assert_eq!(rec.commit_pages(v_cache, 16), Ok(16));
    // Free = 4 pages, Reclaimable = 16 pages. Committing 12 Private pages sheds 8 cache pages!
    assert_eq!(rec.commit_pages(v_priv2, 12), Ok(12));
    let s2 = rec.snapshot_accounting();
    assert!(s2.is_conserved());
    assert_eq!(s2.total_pinned_pages, 12);
    assert_eq!(s2.total_private_pages, 12);
    assert_eq!(s2.total_reclaimable_pages, 8);
    assert!(s2.total_reclaimed_events >= 1);
    assert!(rec.release_domain_all(1).is_ok());
    assert_eq!(rec.snapshot_accounting().free_physical_pages, 32);
}

#[test]
fn mm_commit_200_seed_vopr_dst_zero_overcommit_and_zero_leak() {
    let rw = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    let ro = PagePerms(KERN_PAGE_PERM_READ);

    for seed in 1u64..=200 {
        let policy = if seed % 2 == 0 {
            CommitPolicy::StrictNoOvercommit
        } else {
            CommitPolicy::BoundedReclaimable
        };
        let total_phys = 64 + (seed % 64);
        let Ok(mut ctrl) = MemoryCommitController::<8, 64, 16>::new(total_phys, policy) else {
            std::process::exit(101);
        };
        for d in 1u32..=4 {
            assert!(ctrl.register_domain(d, 48, 24, 32).is_ok());
        }
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A;
        let mut next_rng = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let mut vmas = Vec::new();
        let mut shared_regs = Vec::new();
        let mut next_va = [0x1000_0000u64; 5];

        for _ in 0..80 {
            let op = next_rng() % 8;
            let dom = ((next_rng() % 4) + 1) as u32;
            match op {
                0 | 1 => {
                    let pages = (next_rng() % 8) + 1;
                    let cls = match next_rng() % 4 {
                        0 => MemoryClass::Private,
                        1 => MemoryClass::PrivateCow,
                        2 => MemoryClass::Pinned,
                        _ => MemoryClass::ReclaimableCache,
                    };
                    let va = next_va[dom as usize];
                    next_va[dom as usize] += (pages + 2) * 4096;
                    if let Ok(h) = ctrl.reserve_vma(dom, va, pages, cls, rw) {
                        vmas.push((h, cls));
                    }
                }
                2 => {
                    if !vmas.is_empty() {
                        let i = (next_rng() as usize) % vmas.len();
                        let (h, cls) = vmas[i];
                        let n = (next_rng() % 4) + 1;
                        if cls == MemoryClass::PrivateCow {
                            let _ = ctrl.cow_break_page(h, n);
                        } else {
                            let _ = ctrl.commit_pages(h, n);
                        }
                    }
                }
                3 => {
                    if !vmas.is_empty() {
                        let i = (next_rng() as usize) % vmas.len();
                        let (h, _) = vmas[i];
                        let _ = ctrl.decommit_pages(h, (next_rng() % 3) + 1);
                    }
                }
                4 => {
                    let pages = (next_rng() % 6) + 1;
                    if let Ok(sh) = ctrl.create_shared_region(dom, pages) {
                        shared_regs.push(sh);
                    }
                }
                5 => {
                    if !shared_regs.is_empty() {
                        let sh = shared_regs[(next_rng() as usize) % shared_regs.len()];
                        let va = next_va[dom as usize];
                        next_va[dom as usize] += 16 * 4096;
                        if let Ok(h) = ctrl.attach_shared_vma(sh, dom, va, ro) {
                            vmas.push((h, MemoryClass::Shared));
                        }
                    }
                }
                _ => {
                    if !vmas.is_empty() {
                        let i = (next_rng() as usize) % vmas.len();
                        let (h, _) = vmas.swap_remove(i);
                        let _ = ctrl.release_vma(h);
                    }
                }
            }
            let snap = ctrl.snapshot_accounting();
            assert!(
                snap.is_conserved(),
                "Conservation violated on seed={seed}: {snap:?}"
            );
            assert!(snap.total_committed_pages() <= total_phys);
        }

        // Full teardown MUST reclaim 100% of physical pages and 100% of reserved VA!
        for d in 1u32..=4 {
            assert!(ctrl.release_domain_all(d).is_ok());
        }
        let end = ctrl.snapshot_accounting();
        assert!(end.is_conserved());
        assert_eq!(end.free_physical_pages, total_phys);
        assert_eq!(end.total_committed_pages(), 0);
        assert_eq!(end.total_reserved_virtual_pages, 0);
    }
}
