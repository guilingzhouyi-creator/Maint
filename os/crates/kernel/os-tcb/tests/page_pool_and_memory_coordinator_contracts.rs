//! Wave P1 contract tests: `PagePoolController` O(1) 2-level bitmap allocation, rescue reserve
//! floor, double-free rejection, `MemoryCoordinator` demand-paging allocation, cache pressure
//! reclamation (`BlockCachePort`), and atomic Zero-on-Free domain teardown.

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::constants::{ABI_PAGE_BYTES_U64, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
use os_abi::error::KernelErrorCode;
use os_abi::ports::{BlockCachePort, MemoryPressureLevel};
use os_tcb::mm::{
    MemoryCoordinator, PF_ERR_USER, PF_ERR_WRITE, POOL_RESCUE_DOMAIN_ID, PagePoolController,
};

struct MockTieredCache {
    clean_r1_blocks: usize,
    dirty_r2_blocks: usize,
}

impl BlockCachePort for MockTieredCache {
    fn lookup_block(&mut self, _block_key: u64) -> Option<usize> {
        None
    }

    fn insert_block(
        &mut self,
        _block_key: u64,
        _purpose_tier: u8,
        _dirty: bool,
    ) -> Result<(usize, Option<u64>), KernelErrorCode> {
        Ok((0, None))
    }

    fn reclaim_under_pressure(&mut self, level: MemoryPressureLevel, max_blocks: usize) -> usize {
        if level == MemoryPressureLevel::Normal {
            return 0;
        }
        // Only clean R1 blocks may be reclaimed; dirty R2 blocks stay strictly protected.
        let take = self.clean_r1_blocks.min(max_blocks);
        self.clean_r1_blocks -= take;
        take
    }
}

#[test]
fn page_pool_enforces_domain_quotas_rescue_reserve_and_double_free_audit() {
    let mut pool: PagePoolController<2, 8> = PagePoolController::new_zero();
    // 128 x 4 KiB pages = 512 KiB
    assert_eq!(pool.init_range(0x0100_0000, 0x0108_0000), 128);
    assert_eq!(pool.pressure_level(), MemoryPressureLevel::Normal);

    // Reserve 16 pages for rescue domain (1); non-rescue domain 2 can allocate at most 112 pages.
    let mut allocated = [FrameId(0); 112];
    for slot in &mut allocated {
        let res = pool.alloc_frame_for(2);
        assert!(res.is_ok());
        if let Ok((frame, needs_scrub)) = res {
            assert!(!needs_scrub);
            *slot = frame;
        }
    }
    assert_eq!(pool.free_pages(), 16);
    assert_eq!(pool.pressure_level(), MemoryPressureLevel::Critical);

    // Non-rescue domain 2 is blocked at the rescue reserve floor; rescue domain 1 still succeeds!
    assert_eq!(
        pool.alloc_frame_for(2).err(),
        Some(KernelErrorCode::QuotaExceeded)
    );
    let rescue_res = pool.alloc_frame_for(POOL_RESCUE_DOMAIN_ID);
    assert!(rescue_res.is_ok());
    if let Ok((rescue_frame, _)) = rescue_res {
        assert!(pool.free_frame_for(POOL_RESCUE_DOMAIN_ID, rescue_frame, true));
    }

    // Free dirty frame, detect double-free, and verify background batch scrubbing clears dirty bit.
    assert!(pool.free_frame_for(2, allocated[0], false));
    assert!(!pool.free_frame_for(2, allocated[0], false));
    assert_eq!(pool.stats().double_free_rejects, 1);
    assert_eq!(pool.stats().dirty_scrub_pending, 1);

    let mut zeroed_count = 0usize;
    let scrubbed = pool.scrub_dirty_batch(4, |_| zeroed_count += 1);
    assert_eq!(scrubbed, 1);
    assert_eq!(zeroed_count, 1);
    assert_eq!(pool.stats().dirty_scrub_pending, 0);
}

#[test]
fn memory_coordinator_integrates_demand_fault_pressure_reclaim_and_teardown() {
    let mut coord: MemoryCoordinator<1, 8, 4, 4, 32> = MemoryCoordinator::new_zero();
    // 64 pages = 256 KiB
    assert_eq!(
        coord.page_pool_mut().init_range(0x0200_0000, 0x0204_0000),
        64
    );
    coord.page_pool_mut().set_rescue_reserve_pages(8);

    let vma_base = 0x0000_0080_0064_0000u64;
    let rw_perms = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    assert!(
        coord
            .demand_paging_mut()
            .register_vma(2, vma_base, 32 * ABI_PAGE_BYTES_U64, rw_perms, 7)
            .is_ok()
    );

    let mut zero_ops = 0usize;
    for page_idx in 0u64..16 {
        let fault_va = vma_base + page_idx * ABI_PAGE_BYTES_U64;
        let alloc = coord.fault_and_alloc_page(2, fault_va, PF_ERR_USER | PF_ERR_WRITE, |_| {
            zero_ops += 1;
        });
        assert!(alloc.is_ok());
    }
    assert_eq!(zero_ops, 16);
    assert_eq!(coord.total_demand_allocs(), 16);
    assert_eq!(coord.pool_stats().used_pages, 16);

    // Push pressure to Elevated (free <= 25% => >= 48 used) via domain 3 allocations
    for _ in 0..34 {
        assert!(coord.page_pool_mut().alloc_frame_for(3).is_ok());
    }
    assert_eq!(coord.pool_stats().pressure, MemoryPressureLevel::Elevated);

    let mut cache = MockTieredCache {
        clean_r1_blocks: 12,
        dirty_r2_blocks: 5,
    };
    let reclaim = coord.reclaim_under_pressure(&mut cache, 8, 4, |_| {});
    assert_eq!(reclaim.cache_blocks_reclaimed, 8);
    assert_eq!(cache.clean_r1_blocks, 4);
    assert_eq!(cache.dirty_r2_blocks, 5); // Dirty R2 strictly untouched!

    // Teardown slot 2 atomically unmaps, scrubs Zero-on-Free, and returns all 16 pages to pool
    let mut unmapped = 0usize;
    let mut scrubbed = 0usize;
    let td = coord.teardown_slot_memory(2, |_| unmapped += 1, |_| scrubbed += 1);
    assert_eq!(td.pages_unmapped, 16);
    assert_eq!(td.frames_scrubbed, 16);
    assert_eq!(td.frames_returned, 16);
    assert_eq!(unmapped, 16);
    assert_eq!(scrubbed, 16);
    assert_eq!(coord.pool_stats().used_pages, 34);
}
