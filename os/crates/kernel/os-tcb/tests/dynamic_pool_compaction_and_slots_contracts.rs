//! Regression contracts for hardware-probed `DynamicZonePool` (>1024 pages across non-contiguous
//! zones), overflow-chained `ProcessPageLedger` (>384 frames), `DemandPagingController::fold_zero_pages`
//! and `MemoryCompactionEngine`, 64-bit `ProcessSlotController<16>` masks (`slots >= 8`), and
//! `KernelJobQuotaTree` orphan subtree reaping.

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::constants::{
    ABI_INIT_USER_MAGIC, ABI_PAGE_BYTES_U64, ABI_VERSION, DOMAIN_CONSOLE, KERN_PAGE_PERM_READ,
    KERN_PAGE_PERM_WRITE,
};
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::MemoryPressureLevel;
use os_tcb::mm::{
    DemandPagingController, DynamicZonePool, LEDGER_OVERFLOW_ENTRIES_PER_PAGE,
    LedgerOverflowAccess, MemoryCompactionEngine, PF_ERR_USER, PF_ERR_WRITE, ProcessPageLedger,
    ZoneBitmapAccess, derive_domain_quota, required_bitmap_words,
};
use os_tcb::sched::{
    KernelJobQuotaTree, MAX_PROCESS_SLOTS, ProcessSlotController, ProcessSlotState,
};

struct VecZoneBitmap {
    zones: Vec<Vec<u64>>,
}

impl VecZoneBitmap {
    fn new(zone_pages: &[u32]) -> Self {
        Self {
            zones: zone_pages
                .iter()
                .map(|&p| vec![0u64; required_bitmap_words(p) as usize])
                .collect(),
        }
    }
}

impl ZoneBitmapAccess for VecZoneBitmap {
    fn word_load(&self, zone_idx: usize, word_idx: usize) -> u64 {
        self.zones[zone_idx][word_idx]
    }
    fn word_store(&mut self, zone_idx: usize, word_idx: usize, val: u64) {
        self.zones[zone_idx][word_idx] = val;
    }
}

struct MapOverflowAccess {
    pages: std::collections::BTreeMap<u64, [u64; 512]>,
}

impl MapOverflowAccess {
    fn new() -> Self {
        Self {
            pages: std::collections::BTreeMap::new(),
        }
    }
}

impl LedgerOverflowAccess for MapOverflowAccess {
    fn read_word(&self, page_phys: u64, word_idx: usize) -> u64 {
        self.pages
            .get(&page_phys)
            .map_or(0, |words| words[word_idx])
    }
    fn write_word(&mut self, page_phys: u64, word_idx: usize, val: u64) {
        self.pages.entry(page_phys).or_insert([0u64; 512])[word_idx] = val;
    }
}

#[test]
fn dynamic_zone_pool_exceeds_1024_pages_across_zones_and_enforces_conservation() {
    let mut pool = DynamicZonePool::<4, 8>::new_zero();
    let z0_base = 0x0100_0000u64;
    let z1_base = 0x1000_0000u64;
    assert_eq!(pool.register_zone(z0_base, 800), Ok(0));
    // Reject overlapping zone fail-closed.
    assert_eq!(
        pool.register_zone(z0_base + 0x1000, 64),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert_eq!(pool.register_zone(z1_base, 800), Ok(1));
    assert_eq!(pool.total_pages(), 1_600);
    assert_eq!(pool.zone_count(), 2);

    let dyn_q = derive_domain_quota(pool.total_pages(), 625, 128);
    assert!(dyn_q >= 1_000);
    assert!(pool.set_domain_quota(DOMAIN_CONSOLE, 1_200).is_ok());

    let mut bm = VecZoneBitmap::new(&[800, 800]);
    let mut allocated = Vec::new();
    // Allocate 1,100 frames (> legacy 1,024-page hard ceiling) spanning both zones!
    for _ in 0..1_100 {
        let res = pool.alloc_contiguous_for(&mut bm, DOMAIN_CONSOLE, 1);
        assert!(res.is_ok(), "expected allocation success, got {res:?}");
        if let Ok(f) = res {
            allocated.push(f);
        }
    }
    assert_eq!(pool.used_pages(), 1_100);
    assert!(allocated.iter().any(|f| f.0 >= z1_base));
    let st = pool.stats();
    assert_eq!(
        st.used_pages + st.free_pages + st.quarantined_pages,
        st.total_pages
    );
    assert!(pool.fragmentation_permille(&bm) <= 1_000);

    // Unscrubbed free MUST be rejected fail-closed!
    assert!(!pool.free_frame_for(&mut bm, DOMAIN_CONSOLE, allocated[0], false));
    // Scrubbed free succeeds once; second free triggers double-free rejection.
    assert!(pool.free_frame_for(&mut bm, DOMAIN_CONSOLE, allocated[0], true));
    assert!(!pool.free_frame_for(&mut bm, DOMAIN_CONSOLE, allocated[0], true));
    assert_eq!(pool.stats().double_free_rejects, 1);

    // Quarantine decrements free pool permanently without losing conservation.
    pool.record_quarantine();
    let st2 = pool.stats();
    assert_eq!(st2.quarantined_pages, 1);
    assert_eq!(
        st2.used_pages + st2.free_pages + st2.quarantined_pages,
        st2.total_pages
    );
}

#[test]
fn process_page_ledger_chains_overflow_beyond_384_and_reclaims_all_frames_and_meta() {
    let mut ledger = ProcessPageLedger::<8>::new_zero();
    ledger.domain_id = DOMAIN_CONSOLE;
    ledger.set_contiguous_range(0x0200_0000, 16);

    let mut acc = MapOverflowAccess::new();
    let mut next_meta_phys = 0x0800_0000u64;
    let mut meta_pages_allocated = 0usize;
    let total_dynamic = LEDGER_OVERFLOW_ENTRIES_PER_PAGE + 120; // > 384 and spans 2 overflow pages

    for i in 0..total_dynamic {
        let f = FrameId(0x0300_0000 + (i as u64) * ABI_PAGE_BYTES_U64);
        assert!(
            ledger
                .push_chained(f, &mut acc, |_dom| {
                    let p = next_meta_phys;
                    next_meta_phys += ABI_PAGE_BYTES_U64;
                    meta_pages_allocated += 1;
                    Ok(FrameId(p))
                })
                .is_ok()
        );
    }
    assert_eq!(meta_pages_allocated, 2);
    assert_eq!(ledger.len(), total_dynamic + 16 + meta_pages_allocated);

    let mut freed_set = std::collections::BTreeSet::new();
    let freed = ledger.drain_all_chained(&acc, |dom, f| {
        assert_eq!(dom, DOMAIN_CONSOLE);
        freed_set.insert(f.0)
    });
    assert_eq!(freed, total_dynamic + 16 + meta_pages_allocated);
    assert_eq!(freed_set.len(), total_dynamic + 16 + meta_pages_allocated);
    assert!(ledger.is_empty());
    assert_eq!(ledger.overflow_head_phys, 0);
}

#[test]
fn demand_paging_fold_zero_pages_and_compaction_engine_pressure_edges() {
    let mut ctrl = DemandPagingController::<4, 4, 16>::new();
    let rw = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE);
    assert!(
        ctrl.register_vma(1, 0x0080_0000, 8 * ABI_PAGE_BYTES_U64, rw, DOMAIN_CONSOLE)
            .is_ok()
    );

    // Fault and map 4 pages: even indices are all-zero, odd indices hold non-zero payload.
    for i in 0..4u64 {
        let va = 0x0080_0000 + i * ABI_PAGE_BYTES_U64;
        let act_res = ctrl.classify_page_fault(1, va + 0x40, PF_ERR_USER | PF_ERR_WRITE);
        assert!(act_res.is_ok(), "valid VMA write fault");
        let Ok(act) = act_res else { return };
        assert_eq!(act.page_va, va);
        assert!(
            ctrl.record_mapped_page(
                1,
                act.page_va,
                FrameId(0x0500_0000 + i * ABI_PAGE_BYTES_U64),
                act.mem_domain_id,
            )
            .is_ok()
        );
    }
    assert_eq!(ctrl.committed_pages(1), 4);

    let mut folded_vaddrs = Vec::new();
    let folded = ctrl.fold_zero_pages(1, 8, |va, _dom, frame| {
        let idx = (frame.0 - 0x0500_0000) / ABI_PAGE_BYTES_U64;
        if idx.is_multiple_of(2) {
            folded_vaddrs.push(va);
            true
        } else {
            false
        }
    });
    assert_eq!(folded, 2);
    assert_eq!(ctrl.committed_pages(1), 2);
    assert_eq!(folded_vaddrs, vec![0x0080_0000, 0x0080_2000]);

    // VMA remains intact: future fault on folded VA succeeds cleanly!
    assert!(
        ctrl.classify_page_fault(1, 0x0080_0000, PF_ERR_USER | PF_ERR_WRITE)
            .is_ok()
    );

    // Compaction engine fires upcall only on upward escalation edge and clears after recovery.
    let mut eng = MemoryCompactionEngine::new_zero();
    assert!(!eng.check_pressure_escalation(MemoryPressureLevel::Normal));
    assert!(eng.check_pressure_escalation(MemoryPressureLevel::Elevated));
    assert!(!eng.check_pressure_escalation(MemoryPressureLevel::Elevated));
    assert!(eng.check_pressure_escalation(MemoryPressureLevel::Critical));
    eng.record_pass(2, MemoryPressureLevel::Normal);
    assert_eq!(eng.total_compaction_passes, 1);
    assert_eq!(eng.total_zero_pages_folded, 2);
    assert!(eng.check_pressure_escalation(MemoryPressureLevel::Elevated));
}

#[test]
fn process_slot_controller_64bit_masks_slots_ge_8_and_job_tree_orphan_subtree_kill() {
    const { assert!(MAX_PROCESS_SLOTS == 32) };
    let mut ctrl = ProcessSlotController::<MAX_PROCESS_SLOTS>::new_zero();
    let desc = InitUserProcessDesc {
        magic: ABI_INIT_USER_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        entry_vaddr: 0x0040_0000,
        stack_top_vaddr: 0x0050_0000,
        stack_guard_vaddr: 0x004E_0000,
        shm_portal_vaddr: 0x0060_0000,
        shm_portal_phys: 0x0200_0000,
        shm_total_bytes: 65_536,
        image_bytes: 32_768,
        domain_id: u32::from(DOMAIN_CONSOLE),
        reserved0: 0,
        image_sha256: [0; 32],
        page_table_root_phys: 0x0041_0000,
        asid: 12,
        realm: ProcessRealm::UserApplication as u8,
        pid: 22,
        reserved1: [0; 4],
        crc32c: 0,
    };
    // Verify high slot 31 (top boundary of 32-slot table) works and slot 32 (OOB) fails closed.
    let top_slot = MAX_PROCESS_SLOTS - 1;
    assert!(!ctrl.install_slot(
        MAX_PROCESS_SLOTS,
        &desc,
        22,
        ProcessRealm::UserApplication,
        ProcessSlotState::Runnable,
    ));
    let high_slot = top_slot;
    assert!(ctrl.install_slot(
        high_slot,
        &desc,
        22,
        ProcessRealm::UserApplication,
        ProcessSlotState::Runnable,
    ));
    let slot_gen = ctrl.exit_latch.slot_generation(high_slot);
    assert!(slot_gen >= 1);
    assert!(ctrl.latch_slot_exit_flag(high_slot, 22, u32::from(DOMAIN_CONSOLE), 0, 0, 42));
    assert_ne!(ctrl.exit_latch.pending_mask & (1u64 << high_slot), 0);

    // Stale generation teardown MUST fail without clearing the slot!
    assert_eq!(
        ctrl.teardown_slot(high_slot, slot_gen.wrapping_add(1)),
        None
    );
    assert_eq!(ctrl.hot[high_slot].pid, 22);

    // Exact generation teardown succeeds and arms high bit (>= 8) in 64-bit flush_slot_mask.
    assert_eq!(
        ctrl.teardown_slot(high_slot, slot_gen),
        Some((22, 0x0041_0000))
    );
    assert_ne!(ctrl.flush_slot_mask & (1u64 << high_slot), 0);
    assert_eq!(ctrl.exit_latch.pending_mask & (1u64 << high_slot), 0);

    // Hierarchical job tree kills orphaned child/grandchild subtree atomically.
    let mut jobs = KernelJobQuotaTree::<16>::new();
    let root_res = jobs.create_root_job(ProcessRealm::UserSession, 8, 512);
    assert!(root_res.is_ok());
    let Ok(root) = root_res else { return };
    let child_res = jobs.create_child_job(root, ProcessRealm::UserApplication, 4, 256);
    assert!(child_res.is_ok());
    let Ok(child) = child_res else { return };
    let grand_res = jobs.create_child_job(child, ProcessRealm::UserApplication, 2, 128);
    assert!(grand_res.is_ok());
    let Ok(grand) = grand_res else { return };
    assert!(jobs.charge_resources(grand, 1, 64).is_ok());
    let kill_res = jobs.kill_job_subtree(root);
    assert!(kill_res.is_ok());
    let Ok(report) = kill_res else { return };
    assert_eq!(report.killed_jobs, 3);
    assert!(report.affected_procs >= 1);
    assert!(report.affected_pages >= 64);
    assert!(jobs.inspect(grand).is_some_and(|n| n.killed));
}
