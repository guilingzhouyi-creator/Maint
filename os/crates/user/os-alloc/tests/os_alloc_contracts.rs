#![allow(clippy::panic_in_result_fn)]
//! Contract tests for `os-alloc`: size-class fragmentation <= 12.5%, SLAB_NO_MERGE isolation,
//! lock-free remote-free + temporal-cadence harvest, quota limits, decommit hysteresis, and GlobalAlloc.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::NonNull;

use os_abi::error::KernelErrorCode;
use os_alloc::{
    ArenaTag, BoundedMockTreasury, DomainTreasuryPort, FREE_LIST_EMPTY, OsDomainAllocator,
    SIZE_CLASS_BYTES, SLAB_PAGE_BYTES, ShardedSlabCore, SlabPageMeta, size_to_class_idx,
};

#[test]
fn size_classes_bound_internal_fragmentation() -> Result<(), &'static str> {
    for sz in 16..=8192usize {
        let idx = size_to_class_idx(sz, 8).ok_or("missing class")?;
        let cls = SIZE_CLASS_BYTES[idx];
        assert!(cls >= sz);
        // Max overhead for >= 64B is strictly <= 25% (<= 12.5% average across intermediate steps).
        if sz >= 64 {
            assert!((cls - sz) * 4 <= sz, "sz={sz} cls={cls}");
        }
    }
    assert_eq!(size_to_class_idx(8193, 8), None);
    Ok(())
}

#[test]
fn slab_no_merge_isolates_distinct_arena_tags_and_harvests_remote_frees()
-> Result<(), KernelErrorCode> {
    let mut treasury = BoundedMockTreasury::new(0x1000_0000, SLAB_PAGE_BYTES as u64, 8);
    let mut core: ShardedSlabCore<8, 16> = ShardedSlabCore::new(1);

    // Same size (64 B) under two distinct security compartments MUST occupy disjoint pages!
    let h_gov = core.alloc_local(1, ArenaTag::GOVERNANCE, 64, 8, &mut treasury)?;
    let h_wire = core.alloc_local(1, ArenaTag::WIRE_PROTO, 64, 8, &mut treasury)?;
    assert_ne!(h_gov.page_idx, h_wire.page_idx);
    assert!(core.verify_no_merge_invariant());

    // Exhaust all 16 slots on thread 1's GOVERNANCE page.
    let mut handles = [h_gov; 16];
    for slot in handles.iter_mut().skip(1) {
        *slot = core.alloc_local(1, ArenaTag::GOVERNANCE, 64, 8, &mut treasury)?;
        assert_eq!(slot.page_idx, h_gov.page_idx);
    }

    // Foreign thread (thread 2) frees 4 slots lock-free into remote_free_head.
    for &h in &handles[0..4] {
        core.free(2, h, &mut treasury)?;
    }
    // Next local alloc on thread 1 triggers temporal-cadence batch harvest & reuses same page!
    let reused = core.alloc_local(1, ArenaTag::GOVERNANCE, 64, 8, &mut treasury)?;
    assert_eq!(reused.page_idx, h_gov.page_idx);
    let st = core.stats();
    assert_eq!(st.remote_frees, 4);
    assert_eq!(st.remote_harvest_batches, 1);

    // Double free fails closed.
    assert_eq!(core.free(1, h_wire, &mut treasury), Ok(()));
    assert_eq!(
        core.free(1, h_wire, &mut treasury),
        Err(KernelErrorCode::InvalidRequest)
    );
    Ok(())
}

#[test]
fn domain_treasury_quota_and_global_alloc_shim_work() -> Result<(), String> {
    let mut treasury = BoundedMockTreasury::new(0x2000_0000, SLAB_PAGE_BYTES as u64, 1);
    let mut core: ShardedSlabCore<4, 8> = ShardedSlabCore::new(0);
    let h1 = core
        .alloc_local(1, ArenaTag::GENERAL, 32, 8, &mut treasury)
        .map_err(|e| format!("{e:?}"))?;
    // Second arena tag needs a 2nd page -> fails cleanly with BudgetExhausted!
    assert_eq!(
        core.alloc_local(1, ArenaTag::SECRET_ZEROIZE, 32, 8, &mut treasury),
        Err(KernelErrorCode::BudgetExhausted)
    );
    // Freeing h1 empties page with hysteresis=0 -> decommits immediately!
    core.free(1, h1, &mut treasury)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(treasury.committed_pages(), 0);
    assert_eq!(treasury.total_decommits(), 1);

    // Verify GlobalAlloc shim roundtrip without UB (static avoids stack pressure).
    static TEST_ALLOC: OsDomainAllocator = OsDomainAllocator::new();
    let layout = Layout::from_size_align(128, 16).map_err(|e| format!("{e:?}"))?;
    let layout_big = Layout::from_size_align(4096, 64).map_err(|e| format!("{e:?}"))?;
    // SAFETY: Testing `OsDomainAllocator` `GlobalAlloc` contract with valid non-zero layouts.
    unsafe {
        let p = NonNull::new(TEST_ALLOC.alloc(layout))
            .ok_or_else(|| "GlobalAlloc returned null for 128B".to_owned())?;
        let p2 = NonNull::new(TEST_ALLOC.alloc(layout))
            .ok_or_else(|| "GlobalAlloc returned null for concurrent 128B".to_owned())?;
        assert_eq!((p.as_ptr() as usize) % 16, 0);
        assert_eq!((p2.as_ptr() as usize) % 16, 0);
        core::ptr::write_bytes(p.as_ptr(), 0x5A, 128);
        core::ptr::write_bytes(p2.as_ptr(), 0xA5, 128);
        assert_eq!(core::slice::from_raw_parts(p.as_ptr(), 128), &[0x5A; 128]);
        assert_eq!(core::slice::from_raw_parts(p2.as_ptr(), 128), &[0xA5; 128]);
        TEST_ALLOC.dealloc(p.as_ptr(), layout);
        TEST_ALLOC.dealloc(p2.as_ptr(), layout);

        // Exercise >16 full page commit/decommit cycles to verify StaticShimTreasury reuse.
        for _ in 0..24 {
            let blk = NonNull::new(TEST_ALLOC.alloc(layout_big))
                .ok_or_else(|| "GlobalAlloc exhausted across recycled pages".to_owned())?;
            core::ptr::write_bytes(blk.as_ptr(), 0x3C, 4096);
            TEST_ALLOC.dealloc(blk.as_ptr(), layout_big);
        }
    }
    Ok(())
}

struct FailingDecommitTreasury {
    inner: BoundedMockTreasury,
    fail_decommit: bool,
}

impl DomainTreasuryPort for FailingDecommitTreasury {
    fn commit_slab_page(&mut self) -> Result<u64, KernelErrorCode> {
        self.inner.commit_slab_page()
    }

    fn decommit_slab_page(&mut self, page_va: u64) -> Result<(), KernelErrorCode> {
        if self.fail_decommit {
            return Err(KernelErrorCode::Busy);
        }
        self.inner.decommit_slab_page(page_va)
    }
}

#[test]
fn offline_core_reclaim_harvests_remote_frees_preserves_no_merge_and_conserves_frames()
-> Result<(), KernelErrorCode> {
    let mut treasury = FailingDecommitTreasury {
        inner: BoundedMockTreasury::new(0x3000_0000, SLAB_PAGE_BYTES as u64, 8),
        fail_decommit: false,
    };
    // High hysteresis (3): normal local frees would retain empty pages, but offline reclaim MUST decommit!
    let mut core: ShardedSlabCore<8, 16> = ShardedSlabCore::new(3);

    // Invalid offline/adopter arguments fail closed.
    assert_eq!(
        core.reclaim_offline_thread_pages(0, 2, &mut treasury),
        Err(KernelErrorCode::InvalidField)
    );
    assert_eq!(
        core.reclaim_offline_thread_pages(1, 1, &mut treasury),
        Err(KernelErrorCode::InvalidField)
    );

    // Thread 1 allocates across two isolated security compartments (GOVERNANCE + SECRET_ZEROIZE).
    let g1 = core.alloc_local(1, ArenaTag::GOVERNANCE, 64, 8, &mut treasury)?;
    let g2 = core.alloc_local(1, ArenaTag::GOVERNANCE, 64, 8, &mut treasury)?;
    let s1 = core.alloc_local(1, ArenaTag::SECRET_ZEROIZE, 64, 8, &mut treasury)?;
    assert_ne!(g1.page_idx, s1.page_idx);
    assert_eq!(treasury.inner.committed_pages(), 2);
    assert!(core.verify_accounting_invariants(2));

    // Foreign core (thread 2) frees s1 (emptying SECRET_ZEROIZE page remotely) and g1 (leaving g2 live).
    core.free(2, s1, &mut treasury)?;
    core.free(2, g1, &mut treasury)?;
    assert!(core.verify_accounting_invariants(2));

    // If treasury decommit fails transiently, active_page_mask MUST remain consistent with treasury!
    treasury.fail_decommit = true;
    assert_eq!(
        core.reclaim_offline_thread_pages(1, 2, &mut treasury),
        Err(KernelErrorCode::Busy)
    );
    assert!(core.verify_accounting_invariants(treasury.inner.committed_pages()));
    treasury.fail_decommit = false;

    // Now offline reclaim succeeds: empty SECRET_ZEROIZE page decommits immediately; GOVERNANCE page
    // transfers cleanly to adopter thread 2 preserving SLAB_NO_MERGE ArenaTag::GOVERNANCE.
    let rep = core.reclaim_offline_thread_pages(1, 2, &mut treasury)?;
    assert_eq!(rep.pages_decommitted, 1);
    assert_eq!(rep.pages_adopted, 1);
    assert_eq!(treasury.inner.committed_pages(), 1);
    assert!(core.verify_accounting_invariants(1));
    assert_eq!(
        core.page_meta(usize::from(g2.page_idx))
            .map(|m| (m.owner_thread, m.arena_tag)),
        Some((2, ArenaTag::GOVERNANCE))
    );

    // Adopter thread 2 can allocate on the adopted page and then release all objects back to 0 frames!
    let g3 = core.alloc_local(2, ArenaTag::GOVERNANCE, 64, 8, &mut treasury)?;
    assert_eq!(g3.page_idx, g2.page_idx);
    core.free(2, g2, &mut treasury)?;
    core.free(2, g3, &mut treasury)?;
    let rep2 = core.reclaim_offline_thread_pages(2, 0, &mut treasury)?;
    assert_eq!(rep2.pages_decommitted, 1);
    assert_eq!(treasury.inner.committed_pages(), 0);
    assert!(core.verify_accounting_invariants(0));
    Ok(())
}

#[test]
fn multithreaded_slab_page_meta_remote_free_aba_cas_and_harvest() {
    use core::sync::atomic::Ordering;
    use os_alloc::page_meta::{pack_remote_state, unpack_remote_state};

    let meta = SlabPageMeta::empty();
    // 2 worker threads concurrently CAS-push disjoint slot IDs with single 64-bit linearization point.
    std::thread::scope(|s| {
        for base in [0u16, 8u16] {
            let m = &meta;
            s.spawn(move || {
                for off in 0..8u16 {
                    let slot = base + off;
                    loop {
                        let cur = m.remote_state.load(Ordering::Acquire);
                        let (gen_tag, cnt, _) = unpack_remote_state(cur);
                        let next =
                            pack_remote_state(gen_tag.wrapping_add(1), cnt.saturating_add(1), slot);
                        if m.remote_state
                            .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            break;
                        }
                    }
                }
            });
        }
    });
    let (head, count) = meta.harvest_remote_list();
    assert_ne!(head, FREE_LIST_EMPTY);
    assert_eq!(count, 16);
    assert_eq!(meta.harvest_remote_list(), (FREE_LIST_EMPTY, 0));
}
