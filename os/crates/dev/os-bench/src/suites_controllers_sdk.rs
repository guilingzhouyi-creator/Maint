//! Wave P0–P5 zero-alloc benchmarks for unified core controllers and `os-drv-core` SDK:
//! 1. `ring0_page_pool_2level_alloc_free`
//! 2. `ring0_mem_coordinator_fault_reclaim_teardown`
//! 3. `ring0_circuit_breaker_trip_halfopen_recover`
//! 4. `ring0_fault_circuit_driver_quarantine`
//! 5. `ring0_thread_controller_spawn_block_wake_pick`
//! 6. `ring0_process_slot_controller_eevdf_snapshot`
//! 7. `drv_core_adapter_host_submit_harvest_napi`
//! 8. `abi_ps2_emergency_decoder_scancode_wheel`

use std::hint::black_box;

use os_abi::arch_port::PagePerms;
use os_abi::async_abi::WaitInterestMask;
use os_abi::circuit_breaker::{CircuitBreakerCell, CircuitBreakerPolicy, CircuitState};
use os_abi::compositor_abi::InitUserProcessDesc;
use os_abi::constants::{
    ABI_PAGE_BYTES_U64, ABI_VERSION, DOMAIN_CONSOLE, DOMAIN_STORAGE, KERN_PAGE_PERM_READ,
    KERN_PAGE_PERM_WRITE,
};
use os_abi::device_abi::{BusKind, DriverClassId};
use os_abi::driver_grant::{
    DRIVER_GRANT_FLAG_ALL, DRIVER_GRANT_FLAG_HAS_DMA, DRIVER_GRANT_FLAG_HAS_MMIO, DriverGrantBundle,
};
use os_abi::driver_loop::DriverHostPort;
use os_abi::error::KernelErrorCode;
use os_abi::fixed_ring::FixedRing;
use os_abi::operation_abi::ProcessRealm;
use os_abi::ports::{BlockCachePort, MemoryPressureLevel};
use os_abi::proc_snapshot::KernelProcessTableSnapshot;
use os_abi::ps2_emergency::Ps2EmergencyDecoder;
use os_abi::rescue_diag::{RescueDiagClass, RescueLayer};
use os_abi::sys_log::DualTierSystemLog;
use os_abi::thread_abi::{SchedBand, TaskPlacementClass, ThreadSpawnDesc};
use os_abi::topology::{
    CPU_CORE_FLAG_ONLINE, CoreTopologyTable, CpuCoreClass, CpuCoreDesc, FULL_CORE_CAPACITY_1024,
};
use os_drv_core::{
    DmaCoherencyPolicy, DmaTransferPort, DmaWindowGuard, DriverAdapterHost,
    DriverCapabilityManifest, HardwareDriverAdapter,
};
use os_tcb::mm::{MemoryCoordinator, PagePoolController};
use os_tcb::runtime::fault_circuit::FaultCircuitController;
use os_tcb::sched::{
    ProcessSlotController, ProcessSlotState, SLOT_CONSOLE, SLOT_EXPLORER, SLOT_SYSD,
    ThreadController,
};

use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

struct BenchBlockCache {
    reclaimable_blocks: usize,
}

impl BlockCachePort for BenchBlockCache {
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

    fn reclaim_under_pressure(
        &mut self,
        _pressure: MemoryPressureLevel,
        max_blocks: usize,
    ) -> usize {
        let taken = self.reclaimable_blocks.min(max_blocks);
        self.reclaimable_blocks -= taken;
        taken
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct BenchNetReq {
    iova: u64,
    len_bytes: u32,
}

struct BenchNetAdapter {
    dma: DmaWindowGuard<8>,
    completions: FixedRing<u32, 16>,
}

impl BenchNetAdapter {
    const fn new() -> Self {
        Self {
            dma: DmaWindowGuard::new(DmaCoherencyPolicy::HardwareCoherent, 65_536),
            completions: FixedRing::new_filled(0),
        }
    }
}

impl HardwareDriverAdapter for BenchNetAdapter {
    type Request = BenchNetReq;
    type Completion = u32;

    fn manifest(&self) -> DriverCapabilityManifest {
        DriverCapabilityManifest {
            class_id: DriverClassId::NET,
            bus_kind: BusKind::PCIE_ECAM,
            abi_version: ABI_VERSION,
            max_queue_depth: 16,
            max_dma_windows: 8,
            required_grant_flags: DRIVER_GRANT_FLAG_HAS_MMIO | DRIVER_GRANT_FLAG_HAS_DMA,
            coherency: DmaCoherencyPolicy::HardwareCoherent,
            supports_polling: true,
            supports_irq: true,
            poll_spins_budget: 4,
            driver_name: "bench-net",
        }
    }

    fn empty_request() -> Self::Request {
        BenchNetReq {
            iova: 0,
            len_bytes: 0,
        }
    }

    fn probe_and_bind(&mut self, grant: &DriverGrantBundle) -> Result<(), KernelErrorCode> {
        self.dma.set_budget_bytes(grant.dma_budget_bytes);
        Ok(())
    }

    fn submit_request(
        &mut self,
        req: Self::Request,
        _now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        self.dma
            .validate_iova_range(req.iova, req.len_bytes, true)?;
        self.completions.push(req.len_bytes)
    }

    fn poll_completion(
        &mut self,
        _now_tick: u64,
    ) -> Result<Option<Self::Completion>, KernelErrorCode> {
        Ok(self.completions.pop())
    }

    fn quiesce_and_reset(&mut self, _fault_code: u16) {
        self.dma.revoke_all();
        self.completions.clear();
    }
}

fn bench_user_desc(root_phys: u64, pid: u8, realm: ProcessRealm) -> InitUserProcessDesc {
    InitUserProcessDesc {
        magic: os_abi::constants::ABI_INIT_USER_MAGIC,
        abi_version: ABI_VERSION,
        flags: 0,
        entry_vaddr: 0x0040_0000,
        stack_top_vaddr: 0x0050_0000,
        stack_guard_vaddr: 0x004E_0000,
        shm_portal_vaddr: 0x0060_0000,
        shm_portal_phys: 0x0200_0000,
        shm_total_bytes: 65_536,
        image_bytes: 32_768,
        domain_id: u32::from(pid),
        reserved0: 0,
        image_sha256: [0; 32],
        page_table_root_phys: root_phys,
        asid: u16::from(pid),
        realm: realm as u8,
        pid,
        reserved1: [0; 4],
        crc32c: 0,
    }
}

pub fn append_controllers_sdk_benchmarks(out: &mut Vec<MetricSample>) -> Result<(), String> {
    // 1. PagePoolController O(1) 2-level TZCNT alloc + free
    let mut pool: PagePoolController<8, 16> = PagePoolController::new_zero();
    let _ = pool.init_range(0x0100_0000, 0x0100_0000 + 512 * ABI_PAGE_BYTES_U64);
    out.push(measure_7_rounds(
        "ring0_page_pool_2level_alloc_free",
        200_000,
        60.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok((frame, _)) = pool.alloc_frame_for(black_box(DOMAIN_CONSOLE))
                    && pool.free_frame_for(DOMAIN_CONSOLE, frame, true)
                {
                    black_box(frame.0);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 2. MemoryCoordinator demand-fault + pressure reclaim + zero-on-free teardown
    let mut mem_coord: MemoryCoordinator<8, 16, 4, 4, 32> = MemoryCoordinator::new_zero();
    let _ = mem_coord
        .page_pool_mut()
        .init_range(0x0200_0000, 0x0200_0000 + 256 * ABI_PAGE_BYTES_U64);
    let mut cache = BenchBlockCache {
        reclaimable_blocks: 0,
    };
    out.push(measure_7_rounds(
        "ring0_mem_coordinator_fault_reclaim_teardown",
        50_000,
        300.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                cache.reclaimable_blocks = 8;
                let vma_ok = mem_coord.demand_paging_mut().register_vma(
                    1,
                    0x0080_0000,
                    16 * ABI_PAGE_BYTES_U64,
                    PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE),
                    DOMAIN_CONSOLE,
                );
                let alloc = mem_coord.fault_and_alloc_page(1, 0x0080_0000, 0x06, |frame| {
                    black_box(frame.0);
                });
                let reclaim = mem_coord.reclaim_under_pressure(&mut cache, 4, 4, |frame| {
                    black_box(frame.0);
                });
                let td = mem_coord.teardown_slot_memory(
                    1,
                    |va| {
                        black_box(va);
                    },
                    |frame| {
                        black_box(frame.0);
                    },
                );
                if vma_ok.is_ok()
                    && alloc.is_ok()
                    && td.frames_returned == 1
                    && reclaim.dirty_frames_scrubbed <= 4
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 3. CircuitBreakerCell 4-state FSM trip -> HalfOpen -> recover
    let cb_policy = CircuitBreakerPolicy {
        failure_threshold: 1,
        cooldown_base_ticks: 10,
        cooldown_max_ticks: 40,
        backoff_shift_max: 2,
        jitter_pct: 10,
        half_open_success_threshold: 1,
        quarantine_trip_limit: 0,
        success_reset_ticks: 100,
    };
    let mut cell = CircuitBreakerCell::new();
    out.push(measure_7_rounds(
        "ring0_circuit_breaker_trip_halfopen_recover",
        200_000,
        60.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            let mut tick = 100u64;
            for i in 0..iters {
                let _ = cell.record_fault(tick, 14, i, &cb_policy);
                let retry = cell.open_until_tick();
                let allowed = cell.allow_dispatch(retry, &cb_policy);
                let closed = cell.record_success(retry + 1, &cb_policy);
                tick = retry + 200;
                if allowed && closed == CircuitState::Closed {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 4. FaultCircuitController escalation + DualTierSystemLog anomaly + operator reset
    let mut fault_ctrl: FaultCircuitController<8> = FaultCircuitController::new_zero();
    let strict_policy = CircuitBreakerPolicy {
        failure_threshold: 1,
        cooldown_base_ticks: 5,
        cooldown_max_ticks: 20,
        backoff_shift_max: 1,
        jitter_pct: 0,
        half_open_success_threshold: 1,
        quarantine_trip_limit: 2,
        success_reset_ticks: 100,
    };
    let _ = fault_ctrl.set_slot_policy(2, strict_policy);
    let mut sys_log: DualTierSystemLog<16, 16> = DualTierSystemLog::new_zero();
    out.push(measure_7_rounds(
        "ring0_fault_circuit_driver_quarantine",
        40_000,
        450.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            let mut tick = 10u64;
            for i in 0..iters {
                let r1 = fault_ctrl.on_subsystem_fault(
                    2,
                    RescueLayer::Driver,
                    RescueDiagClass::DriverCrash,
                    DOMAIN_STORAGE,
                    3,
                    0x14,
                    0x1000,
                    tick,
                    i,
                    &mut sys_log,
                );
                let _ = fault_ctrl.allow_dispatch(2, tick + 10);
                let r2 = fault_ctrl.on_subsystem_fault(
                    2,
                    RescueLayer::Driver,
                    RescueDiagClass::DriverCrash,
                    DOMAIN_STORAGE,
                    3,
                    0x14,
                    0x1000,
                    tick + 11,
                    i + 1,
                    &mut sys_log,
                );
                let reset = fault_ctrl.operator_reset_slot(2, tick + 12);
                tick += 20;
                if r1.is_ok() && r2.is_ok() && reset.is_ok() {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 5. ThreadController spawn -> schedule -> block -> waitset wake -> pick
    let mut topo: CoreTopologyTable<4> = CoreTopologyTable::new();
    for cpu in 0..4u16 {
        let class = if cpu < 2 {
            CpuCoreClass::Performance
        } else {
            CpuCoreClass::Efficiency
        };
        let _ = topo.register_core(CpuCoreDesc {
            logical_id: cpu,
            flags: CPU_CORE_FLAG_ONLINE,
            hw_cpu_id: u32::from(cpu),
            core_class: class as u8,
            smt_rank: 0,
            llc_cluster_id: 0,
            numa_node_id: 0,
            capacity_1024: if cpu < 2 {
                FULL_CORE_CAPACITY_1024
            } else {
                640
            },
            efficiency_1024: if cpu < 2 { 640 } else { 1024 },
        });
    }
    let mut thread_ctrl: ThreadController<4, 16, 16> = ThreadController::new(topo);
    let spawn_desc = ThreadSpawnDesc {
        owner_pid: 2,
        owner_gen: 1,
        entry_rip: 0x0040_1000,
        stack_top: 0x0050_0000,
        tls_fs_base: 0,
        ipc_buffer_vaddr: 0,
        affinity_mask: 0b1111,
        home_sc_idx: 0,
        home_cpu: 0,
        prio: 8,
        nice_idx: 20,
        placement_class: TaskPlacementClass::InteractiveForeground as u8,
        sched_band: SchedBand::FairEevdf as u8,
        flags: 0,
        slice_ticks: 4,
        ..ThreadSpawnDesc::default()
    };
    let placed = thread_ctrl
        .spawn_and_enqueue(&spawn_desc)
        .map_err(|e| format!("thread spawn: {e:?}"))?;
    let _ = thread_ctrl.schedule_next_on_cpu(placed.target_cpu);
    out.push(measure_7_rounds(
        "ring0_thread_controller_spawn_block_wake_pick",
        100_000,
        200.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let blocked =
                    thread_ctrl.block_on_waitset(placed.handle, WaitInterestMask::INPUT, i + 100);
                let woken = thread_ctrl.wake_by_event(WaitInterestMask::INPUT, 64);
                let picked = thread_ctrl
                    .schedule_next_on_cpu(0)
                    .or_else(|| thread_ctrl.schedule_next_on_cpu(1));
                if blocked.is_ok() && woken == 1 && picked.is_some() {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 6. ProcessSlotController EEVDF pick + KernelProcessTableSnapshot publish
    let mut proc_ctrl: ProcessSlotController<8> = ProcessSlotController::new_zero();
    let d_sysd = bench_user_desc(0x0100_0000, 1, ProcessRealm::GovernanceControl);
    let d_con = bench_user_desc(0x0200_0000, 2, ProcessRealm::UserSession);
    let d_exp = bench_user_desc(0x0300_0000, 4, ProcessRealm::UserSession);
    proc_ctrl.install_slot(
        SLOT_SYSD,
        &d_sysd,
        1,
        ProcessRealm::GovernanceControl,
        ProcessSlotState::Runnable,
    );
    proc_ctrl.install_slot(
        SLOT_CONSOLE,
        &d_con,
        2,
        ProcessRealm::UserSession,
        ProcessSlotState::Runnable,
    );
    proc_ctrl.install_slot(
        SLOT_EXPLORER,
        &d_exp,
        4,
        ProcessRealm::UserSession,
        ProcessSlotState::Runnable,
    );
    let snap_ring = KernelProcessTableSnapshot::new();
    out.push(measure_7_rounds(
        "ring0_process_slot_controller_eevdf_snapshot",
        50_000,
        350.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                if let Some(next_slot) = proc_ctrl.pick_next_eevdf_user_slot(proc_ctrl.active_slot)
                {
                    let _ = proc_ctrl.record_switch_to(next_slot);
                    proc_ctrl.publish_process_snapshot(i, &snap_ring);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 7. DriverAdapterHost submit + harvest + NAPI moderation + 64B telemetry snapshot
    let mut drv_host: DriverAdapterHost<BenchNetAdapter, 16> =
        DriverAdapterHost::new(BenchNetAdapter::new());
    let grant = DriverGrantBundle {
        magic: 0,
        abi_version: ABI_VERSION,
        pcie_bdf: 0x0018,
        driver_domain_id: 24,
        driver_generation: 1,
        acs_group_id: 1,
        irq_line: 11,
        bus_kind: BusKind::PCIE_ECAM.0,
        irq_signal_bit: 2,
        grant_flags: DRIVER_GRANT_FLAG_ALL,
        mmio_bar_phys: 0xFE00_0000,
        mmio_bar_len: 16_384,
        iommu_domain_id: 4,
        dma_budget_bytes: 65_536,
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
    }
    .new_sealed();
    drv_host
        .probe_and_bind(&grant)
        .map_err(|e| format!("drv_host bind: {e:?}"))?;
    let _ = drv_host
        .adapter_mut()
        .dma
        .register_window(0x2000_0000, 8192, true, 1);
    out.push(measure_7_rounds(
        "drv_core_adapter_host_submit_harvest_napi",
        150_000,
        120.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let req = BenchNetReq {
                    iova: 0x2000_0000,
                    len_bytes: 1500,
                };
                if drv_host.enqueue_request(1, black_box(req)).is_ok()
                    && drv_host.intake_and_submit(4, 1).unwrap_or(0) == 1
                    && drv_host.harvest_completions(i).unwrap_or(0) == 1
                {
                    let snap = drv_host.telemetry_snapshot();
                    black_box(snap.completed_total);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 8. Ps2EmergencyDecoder Set-1 Shift+Key + 4-byte AUX wheel decode
    let mut ps2 = Ps2EmergencyDecoder::new_zero();
    ps2.configure_aux_wheel(true);
    out.push(measure_7_rounds(
        "abi_ps2_emergency_decoder_scancode_wheel",
        200_000,
        60.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let _ = ps2.decode_set1_scancode(black_box(0x2A));
                let key = ps2.decode_set1_scancode(black_box(0x1E));
                let _ = ps2.decode_set1_scancode(black_box(0xAA));
                let _ = ps2.decode_aux_byte(0x08);
                let _ = ps2.decode_aux_byte(0);
                let _ = ps2.decode_aux_byte(0);
                let wheel = ps2.decode_aux_byte(0xFE);
                if key.is_some() && wheel.is_some() {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    Ok(())
}
