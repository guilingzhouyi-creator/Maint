//! Kani bounded formal proofs for Wave T0–R5 circuit breaker, demand paging, S3-FIFO cache,
//! dual-tier system log, DMA epoch table, and `DriverAdapterHost` (`#![forbid(unsafe_code)]`, `<= 450` L).

use os_abi::arch_port::{FrameId, PagePerms};
use os_abi::circuit_breaker::{
    CircuitBreakerCell, CircuitBreakerPolicy, CircuitFaultOutcome, CircuitState,
};
use os_abi::constants::{
    ABI_DRIVER_GRANT_MAGIC, ABI_VERSION, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ,
    KERN_PAGE_PERM_WRITE,
};
use os_abi::device_abi::{BusKind, DriverClassId};
use os_abi::driver_grant::{
    DRIVER_GRANT_FLAG_HAS_DMA, DRIVER_GRANT_FLAG_HAS_IRQ, DRIVER_GRANT_FLAG_HAS_MMIO,
    DriverGrantBundle,
};
use os_abi::driver_loop::DriverHostPort;
use os_abi::error::KernelErrorCode;
use os_abi::passthrough_abi::DmaWindowTable;
use os_abi::ports::{BlockCachePort, EventLogSinkPort, LogSeverity, MemoryPressureLevel};
use os_abi::sys_log::DualTierSystemLog;
use os_drv_core::{
    DmaCoherencyPolicy, DriverAdapterHost, DriverCapabilityManifest, HardwareDriverAdapter,
};
use os_svc_storage::{CACHE_TIER_R1_RECLAIMABLE, CACHE_TIER_R2_DURABLE, S3FifoBlockCache};
use os_tcb::mm::{
    DemandPagingController, PF_ERR_INSTR_FETCH, PF_ERR_PRESENT, PF_ERR_USER, PF_ERR_WRITE,
};

fn stub_drv_crc32c_abi(bytes: &[u8]) -> u32 {
    let mut h = 0x517C_C1B7u32 ^ (bytes.len() as u32);
    if let Some(&b0) = bytes.first() {
        h ^= u32::from(b0);
    }
    if let Some(&bl) = bytes.last() {
        h ^= u32::from(bl) << 8;
    }
    h
}

/// 7. `CircuitBreakerCell` enforces valid 4-state `Closed -> Open -> HalfOpen -> Quarantined`
///    FSM transitions, bounded backoff, and explicit operator reset.
#[kani::proof]
#[kani::unwind(6)]
pub fn proof_circuit_breaker_4state_fsm_and_bounded_backoff() {
    let now: u64 = kani::any();
    let seed: u64 = kani::any();
    let fault_code: u16 = kani::any();
    kani::assume(now <= 10_000);

    let policy = CircuitBreakerPolicy {
        failure_threshold: 2,
        cooldown_base_ticks: 10,
        cooldown_max_ticks: 80,
        backoff_shift_max: 3,
        jitter_pct: 20,
        half_open_success_threshold: 1,
        quarantine_trip_limit: 2,
        success_reset_ticks: 100,
    };
    assert!(policy.validate().is_ok());

    let mut cell = CircuitBreakerCell::new();
    assert_eq!(cell.state(), CircuitState::Closed);
    assert!(cell.allows_execution());

    let r1 = cell.record_fault(now, fault_code, seed, &policy);
    assert!(matches!(
        r1,
        CircuitFaultOutcome::RemainedClosed {
            consecutive_failures: 1
        }
    ));
    let r2 = cell.record_fault(now, fault_code, seed, &policy);
    let retry_at = match r2 {
        CircuitFaultOutcome::TrippedOpen {
            trip_count: 1,
            backoff_ticks,
            retry_at_tick,
        } => {
            assert!((8..=12).contains(&backoff_ticks));
            assert_eq!(retry_at_tick, now + backoff_ticks);
            retry_at_tick
        }
        _ => panic!("expected TrippedOpen"),
    };
    assert!(!cell.allows_execution());
    assert_eq!(cell.poll_tick(retry_at - 1, &policy), CircuitState::Open);
    assert_eq!(cell.poll_tick(retry_at, &policy), CircuitState::HalfOpen);
    assert!(cell.allows_execution());

    let r3 = cell.record_fault(retry_at, fault_code, seed, &policy);
    assert!(matches!(
        r3,
        CircuitFaultOutcome::EnteredQuarantine { trip_count: 2 }
    ));
    assert_eq!(cell.state(), CircuitState::Quarantined);
    assert!(!cell.allows_execution());
    assert_eq!(
        cell.record_success(retry_at + 50, &policy),
        CircuitState::Quarantined
    );
    assert!(cell.operator_reset(retry_at + 60).is_ok());
    assert_eq!(cell.state(), CircuitState::Closed);
    assert!(cell.allows_execution());
}

/// 8. `DemandPagingController` rejects W+X VMAs, present/kernel/permission-violating faults,
///    and quota breaches, while reclaiming 100% of mapped pages on teardown.
#[kani::proof]
#[kani::unwind(6)]
pub fn proof_demand_paging_wx_rejection_and_teardown_conservation() {
    let mut ctrl = DemandPagingController::<2, 2, 4>::new();
    let wx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_EXEC);
    assert_eq!(
        ctrl.register_vma(0, 0x20_0000, 4096, wx, 1),
        Err(KernelErrorCode::InvalidPolicy)
    );

    let ro = PagePerms(KERN_PAGE_PERM_READ);
    assert!(ctrl.register_vma(0, 0x20_0000, 2 * 4096, ro, 3).is_ok());
    assert!(ctrl.set_slot_quota(0, 1).is_ok());

    // Present, kernel-mode, write-to-RO, exec-on-NX, and out-of-VMA faults MUST all fail closed.
    assert_eq!(
        ctrl.classify_page_fault(0, 0x20_0000, PF_ERR_PRESENT | PF_ERR_USER),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        ctrl.classify_page_fault(0, 0x20_0000, 0),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        ctrl.classify_page_fault(0, 0x20_0000, PF_ERR_USER | PF_ERR_WRITE),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        ctrl.classify_page_fault(0, 0x20_0000, PF_ERR_USER | PF_ERR_INSTR_FETCH),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        ctrl.classify_page_fault(0, 0x30_0000, PF_ERR_USER),
        Err(KernelErrorCode::ResourceNotFound)
    );

    let act = ctrl.classify_page_fault(0, 0x20_0123, PF_ERR_USER).unwrap();
    assert_eq!(act.page_va, 0x20_0000);
    assert_eq!(act.mem_domain_id, 3);
    assert_eq!(
        ctrl.record_mapped_page(0, act.page_va, FrameId(0x50_0000), 3),
        Ok(1)
    );
    assert_eq!(
        ctrl.classify_page_fault(0, 0x20_1000, PF_ERR_USER),
        Err(KernelErrorCode::QuotaExceeded)
    );

    let mut freed_count = 0usize;
    let td = ctrl.teardown_slot(0, |_, _, _| freed_count += 1);
    assert_eq!(td, 1);
    assert_eq!(freed_count, 1);
    assert_eq!(ctrl.committed_pages(0), 0);
}

/// 9. `S3FifoBlockCache` maintains capacity conservation and protects dirty R2 blocks
///    under Critical memory pressure reclamation.
#[kani::proof]
#[kani::unwind(10)]
pub fn proof_s3_fifo_cache_capacity_and_dirty_r2_protection() {
    let key_r2: u64 = kani::any();
    let key_r1a: u64 = kani::any();
    let key_r1b: u64 = kani::any();
    kani::assume(key_r2 >= 1 && key_r1a >= 1 && key_r1b >= 1);
    kani::assume(key_r2 != key_r1a && key_r2 != key_r1b && key_r1a != key_r1b);

    let mut cache = S3FifoBlockCache::<8>::new_zero();
    assert!(
        cache
            .insert_block(key_r2, CACHE_TIER_R2_DURABLE, true)
            .is_ok()
    );
    assert!(
        cache
            .insert_block(key_r1a, CACHE_TIER_R1_RECLAIMABLE, false)
            .is_ok()
    );
    assert!(
        cache
            .insert_block(key_r1b, CACHE_TIER_R1_RECLAIMABLE, false)
            .is_ok()
    );

    let reclaimed = cache.reclaim_under_pressure(MemoryPressureLevel::Critical, 8);
    assert!(reclaimed >= 2);
    assert_eq!(cache.stats().dirty_count, 1);
    assert!(cache.lookup_block(key_r2).is_some());
    assert!(usize::from(cache.stats().live_small + cache.stats().live_main) <= 8);

    assert!(cache.mark_flushed(key_r2));
    assert_eq!(cache.stats().dirty_count, 0);
}

/// 10. `DualTierSystemLog` naturally evicts normal logs on rollover while deduplicating
///     and retaining sticky anomalies immune to normal log storms.
#[kani::proof]
#[kani::unwind(8)]
// ALLOW_REASON: Sound deterministic CRC32C stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(
    os_abi::codec::Crc32cHasher::write_u32_words,
    crate::stub_hasher_write_u32_words
)]
// ALLOW_REASON: Sound deterministic CRC32C step stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(os_abi::codec::crc32c_step_u32, crate::stub_crc32c_step_u32)]
pub fn proof_dual_tier_log_normal_eviction_and_anomaly_dedup() {
    let subsys: u16 = kani::any();
    let err_code: u16 = kani::any();
    let site: u32 = kani::any();

    let mut log = DualTierSystemLog::<4, 4>::new_zero();
    log.record_event(LogSeverity::Error, subsys, err_code, site, 1, 0x1000, 10);
    log.record_event(LogSeverity::Critical, subsys, err_code, site, 1, 0x2000, 20);

    let mut tick = 30u64;
    while tick < 36 {
        log.record_event(LogSeverity::Info, 1, 0, tick as u32, 0, 0, tick);
        tick += 1;
    }

    let st = log.stats();
    assert_eq!(st.active_normal_count, 4);
    assert_eq!(st.evicted_normal_rollover, 2);
    assert_eq!(st.active_anomaly_count, 1);
    assert_eq!(st.deduplicated_anomalies, 1);
    assert_eq!(log.anomalies()[0].repeat_count, 2);
    assert_eq!(log.anomalies()[0].severity, LogSeverity::Critical as u8);
}

/// 11. `DmaWindowTable` rejects overlapping IOVA windows and `revoke_epoch` isolates
///     revocation strictly to the targeted epoch with exact byte accounting.
#[kani::proof]
#[kani::unwind(6)]
pub fn proof_dma_window_table_epoch_isolation_and_non_overlap() {
    let p1: u64 = kani::any();
    let p2: u64 = kani::any();
    kani::assume((1..=8).contains(&p1) && (1..=8).contains(&p2));
    let iova1 = p1 * 4096;
    let iova2 = p2 * 4096;

    let mut tbl = DmaWindowTable::<4>::new();
    assert!(tbl.grant_with_epoch(iova1, 4096, true, 1).is_ok());
    let r2 = tbl.grant_with_epoch(iova2, 4096, false, 2);
    if p1 == p2 {
        assert_eq!(r2, Err(KernelErrorCode::ProviderConflict));
        assert_eq!(tbl.live_count(), 1);
    } else {
        assert!(r2.is_ok());
        assert_eq!(tbl.live_count(), 2);
        assert_eq!(tbl.granted_bytes(), 8192);
        assert_eq!(tbl.revoke_epoch(1), 1);
        assert_eq!(tbl.live_count(), 1);
        assert_eq!(tbl.granted_bytes(), 4096);
        assert!(tbl.is_authorized(iova2, 4096, false));
        assert!(!tbl.is_authorized(iova1, 4096, true));
    }
}

struct ProofDummyAdapter {
    quiesced: u16,
}

impl HardwareDriverAdapter for ProofDummyAdapter {
    type Request = u32;
    type Completion = u32;

    fn manifest(&self) -> DriverCapabilityManifest {
        DriverCapabilityManifest {
            class_id: DriverClassId::BLOCK,
            bus_kind: BusKind::PCIE_ECAM,
            abi_version: ABI_VERSION,
            max_queue_depth: 4,
            max_dma_windows: 2,
            required_grant_flags: 0,
            coherency: DmaCoherencyPolicy::HardwareCoherent,
            supports_polling: true,
            supports_irq: true,
            poll_spins_budget: 2,
            driver_name: "proof-blk",
        }
    }

    fn empty_request() -> Self::Request {
        0
    }

    fn probe_and_bind(&mut self, _grant: &DriverGrantBundle) -> Result<(), KernelErrorCode> {
        Ok(())
    }

    fn submit_request(
        &mut self,
        _req: Self::Request,
        _now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }

    fn poll_completion(
        &mut self,
        _now_tick: u64,
    ) -> Result<Option<Self::Completion>, KernelErrorCode> {
        Ok(Some(1))
    }

    fn quiesce_and_reset(&mut self, fault_code: u16) {
        self.quiesced = fault_code;
    }
}

/// 12. `DriverAdapterHost` rejects unbound dispatch, trips & quarantines via unified
///     `CircuitBreakerCell`, blocks quarantined intake, and restores only on `operator_recover`.
#[kani::proof]
#[kani::unwind(10)]
// ALLOW_REASON: Sound deterministic CRC32C stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(os_abi::codec::crc32c_abi, stub_drv_crc32c_abi)]
// ALLOW_REASON: Sound deterministic CRC32C hasher stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(
    os_abi::codec::Crc32cHasher::write_u32_words,
    crate::stub_hasher_write_u32_words
)]
// ALLOW_REASON: Sound deterministic CRC32C step stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(os_abi::codec::crc32c_step_u32, crate::stub_crc32c_step_u32)]
pub fn proof_driver_adapter_host_fault_circuit_quarantine() {
    let fault_code: u16 = kani::any();
    kani::assume(fault_code > 0);

    let mut host: DriverAdapterHost<ProofDummyAdapter, 4> =
        DriverAdapterHost::new(ProofDummyAdapter { quiesced: 0 });
    assert_eq!(
        host.enqueue_request(1, 7),
        Err(KernelErrorCode::PermissionDenied)
    );

    let policy = CircuitBreakerPolicy {
        failure_threshold: 1,
        cooldown_base_ticks: 5,
        cooldown_max_ticks: 20,
        backoff_shift_max: 2,
        jitter_pct: 0,
        half_open_success_threshold: 1,
        quarantine_trip_limit: 1,
        success_reset_ticks: 50,
    };
    assert!(host.set_circuit_policy(policy).is_ok());

    let mut grant = DriverGrantBundle {
        magic: ABI_DRIVER_GRANT_MAGIC,
        abi_version: ABI_VERSION,
        pcie_bdf: 0x0018,
        driver_domain_id: 5,
        driver_generation: 1,
        acs_group_id: 1,
        irq_line: 48,
        bus_kind: BusKind::PCIE_ECAM.0,
        irq_signal_bit: 0,
        grant_flags: DRIVER_GRANT_FLAG_HAS_MMIO
            | DRIVER_GRANT_FLAG_HAS_IRQ
            | DRIVER_GRANT_FLAG_HAS_DMA,
        mmio_bar_phys: 0xFEB0_0000,
        mmio_bar_len: 4096,
        iommu_domain_id: 1,
        dma_budget_bytes: 4096,
        bar_cap_slot: 1,
        bar_cap_gen: 1,
        irq_cap_slot: 2,
        irq_cap_gen: 1,
        iommu_cap_slot: 3,
        iommu_cap_gen: 1,
        shm_cap_slot: 4,
        notif_cap_slot: 5,
        reserved1: 0,
        bundle_crc32c: 0,
    };
    grant.bundle_crc32c = stub_drv_crc32c_abi(&grant.to_le_bytes_unsealed());
    assert!(host.probe_and_bind(&grant).is_ok());
    assert!(host.enqueue_request(1, 42).is_ok());

    let out = host.report_fault(10, fault_code, 99);
    assert!(matches!(out, CircuitFaultOutcome::EnteredQuarantine { .. }));
    assert_eq!(host.circuit_state(), CircuitState::Quarantined);
    assert_eq!(host.adapter().quiesced, fault_code);
    assert_eq!(
        host.enqueue_request(1, 43),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        host.intake_and_submit(2, 1),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(host.operator_recover(20).is_ok());
    assert_eq!(host.circuit_state(), CircuitState::Closed);
}
