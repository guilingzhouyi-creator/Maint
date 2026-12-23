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

    // 9. Ring 0 Domain A KernelRuntimeTelemetry lock-free Seqlock consistent read
    let rt_telem = os_abi::runtime_telemetry::KernelRuntimeTelemetry::new_zero();
    let rt_init = os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot {
        timer_irq_count: 1024,
        online_cpu_mask: 0b0011,
        p_core_mask: 0b0001,
        e_core_mask: 0b0010,
        pool_total_pages: 4096,
        pool_free_pages: 3584,
        vtd_enforced: 1,
        ..os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot::default()
    };
    rt_telem.publish(&rt_init);
    out.push(measure_7_rounds(
        "ring0_runtime_telemetry_seqlock_read",
        250_000,
        80.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some(snap) = black_box(&rt_telem).read_consistent() {
                    black_box(snap.timer_irq_count ^ snap.online_cpu_mask);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 10. Ring 0 Domain A HardwareInventorySnapshot<24> CRC32C consistent read
    let mut hw_inv = os_abi::hw_inventory_snapshot::HardwareInventorySnapshot::<24>::new_zero();
    let sample_devs = [
        os_abi::device_abi::DeviceDesc {
            device_uid: 0x0001_03F8,
            bus_kind: os_abi::constants::BUS_KIND_ACPI_PLATFORM,
            bus_addr_bdf: 0x03F8,
            class_code: 0x07,
            irq_hint: 4,
            ..os_abi::device_abi::DeviceDesc::default()
        },
        os_abi::device_abi::DeviceDesc {
            device_uid: 0x0010_0020,
            bus_kind: os_abi::constants::BUS_KIND_PCIE_ECAM,
            bus_addr_bdf: 0x0020,
            vendor_id: os_abi::constants::VIRTIO_SPEC_PCI_VENDOR_ID,
            device_id: os_abi::constants::VIRTIO_SPEC_DEV_BLK_MODERN,
            class_code: 0x01,
            irq_hint: 11,
            flags: os_abi::constants::SVC_DEV_FLAG_IOMMU_PROTECTED,
            ..os_abi::device_abi::DeviceDesc::default()
        },
    ];
    let _ = hw_inv.publish_batch(&sample_devs, 2);
    let mut hw_out = [os_abi::device_abi::DeviceDesc::default(); 24];
    out.push(measure_7_rounds(
        "ring0_hw_inventory_24_read_consistent",
        150_000,
        250.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok((cnt, ep)) = black_box(&hw_inv).read_consistent(None, &mut hw_out) {
                    black_box((cnt, ep, hw_out[0].device_uid));
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 11. Ring 1 real hardware inventory projection (`dev.list` 8-column IdlResultTable build)
    let dev_cols = [
        os_abi::idl::IdlColumnDesc::new("UID", 10),
        os_abi::idl::IdlColumnDesc::new("BUS", 6),
        os_abi::idl::IdlColumnDesc::new("ADDR", 10),
        os_abi::idl::IdlColumnDesc::new("VID:DID", 10),
        os_abi::idl::IdlColumnDesc::new("CLASS", 10),
        os_abi::idl::IdlColumnDesc::new("IRQ", 4),
        os_abi::idl::IdlColumnDesc::new("IOMMU", 9),
        os_abi::idl::IdlColumnDesc::new("STATE", 10),
    ];
    let mut dev_tbl = os_abi::idl::IdlResultTable::new("");
    out.push(measure_7_rounds(
        "ring1_dev_list_real_inventory_query",
        50_000,
        1_200.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                dev_tbl.reset_with_columns(b"LIVE HARDWARE DEVICE INVENTORY (dev.list)", &dev_cols);
                for dev in black_box(&sample_devs) {
                    let bus = if dev.bus_kind == os_abi::constants::BUS_KIND_PCIE_ECAM {
                        "pcie"
                    } else {
                        "acpi"
                    };
                    let mut ab = [0u8; 16];
                    let ap = os_abi::ascii_fmt::write_hex32_upper(&mut ab, 0, dev.bus_addr_bdf);
                    let _ = dev_tbl.push_row(&[
                        os_abi::idl::IdlCell::Hex32(dev.device_uid),
                        os_abi::idl::IdlCell::from_str_trunc(bus),
                        os_abi::idl::IdlCell::from_str_trunc(os_abi::utf8::str_from_fixed(&ab, ap)),
                        os_abi::idl::IdlCell::Hex32(
                            (u32::from(dev.vendor_id) << 16) | u32::from(dev.device_id),
                        ),
                        os_abi::idl::IdlCell::from_str_trunc("storage"),
                        os_abi::idl::IdlCell::U64(u64::from(dev.irq_hint)),
                        os_abi::idl::IdlCell::from_str_trunc("vtd"),
                        os_abi::idl::IdlCell::from_str_trunc("bound"),
                    ]);
                }
                if dev_tbl.row_count == 2 {
                    black_box(dev_tbl.row_count);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 12. Ring 1 live `sched.stats --view cpus` real SMP telemetry projection
    let cpu_cols = [
        os_abi::idl::IdlColumnDesc::new("CPU", 4),
        os_abi::idl::IdlColumnDesc::new("APIC", 6),
        os_abi::idl::IdlColumnDesc::new("CLASS", 12),
        os_abi::idl::IdlColumnDesc::new("ROLE", 8),
        os_abi::idl::IdlColumnDesc::new("STATUS", 8),
    ];
    let mut sched_tbl = os_abi::idl::IdlResultTable::new("");
    out.push(measure_7_rounds(
        "ring1_sched_stats_real_telemetry_query",
        50_000,
        800.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some(snap) = black_box(&rt_telem).read_consistent() {
                    sched_tbl.reset_with_columns(
                        b"ONLINE SMP CPU TOPOLOGY (sched.stats --view cpus)",
                        &cpu_cols,
                    );
                    let mask = snap.online_cpu_mask.max(1);
                    for cpu in 0..8usize {
                        if ((mask >> cpu) & 1) == 0 {
                            continue;
                        }
                        let cls = match snap.core_type_for_cpu(cpu) {
                            1 => "performance",
                            2 => "efficiency",
                            _ => "symmetric",
                        };
                        let _ = sched_tbl.push_row(&[
                            os_abi::idl::IdlCell::U64(cpu as u64),
                            os_abi::idl::IdlCell::U64(u64::from(snap.apic_id_for_cpu(cpu))),
                            os_abi::idl::IdlCell::from_str_trunc(cls),
                            os_abi::idl::IdlCell::from_str_trunc(if cpu == 0 {
                                "bsp"
                            } else {
                                "ap"
                            }),
                            os_abi::idl::IdlCell::from_str_trunc("online"),
                        ]);
                    }
                    if sched_tbl.row_count == 2 {
                        black_box(sched_tbl.row_count);
                        ok += 1;
                    } else {
                        err += 1;
                    }
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 13. Ring 1 SessionActivationTable 3-key dedup + lease issue + release hot cycle
    let mut act_table = os_svc_procmgr::SessionActivationTable::<4, 8, 4>::new();
    let act_key = os_svc_procmgr::SessionInstanceKey {
        service_id: 101,
        image_sha256_prefix: 0xAA55,
        session_gen: 1,
        workspace_gen: 1,
        scope_hash: 0xCAFE,
        policy_epoch: 1,
        isolation_owner_or_group: 7,
        shared: true,
    };
    let init_req = os_svc_procmgr::ActivationRequest {
        dedup: os_svc_procmgr::CreateReqDedupKey {
            caller_channel_gen: 1,
            req_seq: 1,
            canonical_args_hash: 1,
        },
        instance_key: act_key,
        target_realm: os_abi::operation_abi::ProcessRealm::UserApplication,
        principal_id: 10,
        allowed_ops_mask: 1,
        lease_ttl_ticks: 100,
        idle_ttl_ticks: 50,
        common_budget_pages: 64,
        flags: os_svc_procmgr::ACT_FLAG_ALLOW_SHARED,
        now_tick: 1,
    };
    if let Ok(os_svc_procmgr::ActivationOutcome::WaiterQueued {
        instance_slot,
        instance_gen,
        ..
    }) = act_table.request_activation(&init_req)
    {
        let mut init_leases = [os_svc_procmgr::SessionLeaseHandle::default(); 2];
        let _ = act_table.mark_ready(
            usize::from(instance_slot),
            instance_gen,
            2,
            &mut init_leases,
        );
    }
    out.push(measure_7_rounds(
        "ring1_session_activation_dedup_lease_cycle",
        200_000,
        250.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            let mut req = init_req;
            for i in 0..iters {
                req.dedup.req_seq = ((i & 0xFFFF) as u32).saturating_add(10);
                req.now_tick = i + 10;
                if let Ok(os_svc_procmgr::ActivationOutcome::LeaseIssued { lease, .. }) =
                    act_table.request_activation(black_box(&req))
                    && act_table.release_lease(lease, i + 11).is_ok()
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 14. Ring 1 SystemProcManager stale vs live generation HeartbeatFrame ingest check
    struct BenchNoopCtrl(u16);
    impl os_abi::procmgr_abi::ProcControlPort for BenchNoopCtrl {
        fn spawn_process(
            &mut self,
            _req: &os_abi::procmgr_abi::ProcSpawnRequest,
        ) -> Result<os_abi::bitset_pool::GenHandle, os_abi::error::KernelErrorCode> {
            self.0 = self.0.saturating_add(1);
            Ok(os_abi::bitset_pool::GenHandle::new(self.0, 1))
        }
        fn bind_channel(
            &mut self,
            _proc_handle: os_abi::bitset_pool::GenHandle,
            _desc: &os_abi::service_channel::ServiceChannelDesc,
        ) -> Result<(), os_abi::error::KernelErrorCode> {
            Ok(())
        }
        fn teardown_cascade(
            &mut self,
            proc_handle: os_abi::bitset_pool::GenHandle,
            exit_code: i32,
        ) -> Result<os_abi::procmgr_abi::ProcExitNotify, os_abi::error::KernelErrorCode> {
            Ok(os_abi::procmgr_abi::ProcExitNotify {
                pid: proc_handle.slot,
                generation: proc_handle.generation,
                exit_code,
                ..os_abi::procmgr_abi::ProcExitNotify::default()
            })
        }
    }
    let mut pm = os_svc_procmgr::SystemProcManager::<8>::new();
    let mut pctrl = BenchNoopCtrl(0);
    let _ = pm.register_unit(&os_svc_procmgr::ManagedUnitSpec {
        unit_id: 1,
        unit_kind: os_abi::procmgr_abi::ManagedUnitKind::DRIVER,
        domain_id: u32::from(DOMAIN_STORAGE),
        service_id: 10,
        dep_mask: 0,
        heartbeat_timeout_ticks: 100,
        spec_fingerprint: 1,
        spawn_req: os_abi::procmgr_abi::ProcSpawnRequest {
            unit_kind: os_abi::constants::SVC_UNIT_KIND_DRIVER,
            unit_id: 1,
            domain_id: u32::from(DOMAIN_STORAGE),
            service_id: 10,
            vspace_id: 1,
            page_table_root_phys: 0x0010_0000,
            affinity_mask: 1,
            asid: 1,
            home_cpu: 0,
            prio: 4,
            placement_class: os_abi::thread_abi::TaskPlacementClass::RtLatencyPinned as u8,
            policy_epoch: 1,
            ..os_abi::procmgr_abi::ProcSpawnRequest::default()
        }
        .seal(),
        circuit_policy: CircuitBreakerPolicy::STANDARD,
        default_channel: None,
    });
    let _ = pm.reconcile_spawn(0, &mut pctrl, None, 10);
    let live_hb = os_abi::procmgr_abi::HeartbeatFrame::new(
        u32::from(DOMAIN_STORAGE),
        1,
        os_abi::constants::DRV_LOOP_RUNNING,
        1,
        0,
        0,
        12,
    );
    out.push(measure_7_rounds(
        "ring1_procmgr_reconcile_heartbeat_gen_check",
        300_000,
        120.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if pm.ingest_heartbeat(black_box(&live_hb)).is_ok() {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 15. Ring 0 ProcessSlotController L0 exit latch + exact-gen ack + re-arm cycle
    let mut l0_ctrl = ProcessSlotController::<8>::new_zero();
    let l0_desc = os_abi::compositor_abi::InitUserProcessDesc {
        magic: os_abi::constants::ABI_INIT_USER_MAGIC,
        abi_version: os_abi::constants::ABI_VERSION,
        flags: 0,
        entry_vaddr: 0x0040_0000,
        stack_top_vaddr: 0x0050_0000,
        stack_guard_vaddr: 0x004E_0000,
        shm_portal_vaddr: 0x0060_0000,
        shm_portal_phys: 0x0200_0000,
        shm_total_bytes: 65_536,
        image_bytes: 32_768,
        domain_id: u32::from(os_abi::constants::DOMAIN_CONSOLE),
        reserved0: 0,
        image_sha256: [0; 32],
        page_table_root_phys: 0x0040_0000,
        asid: 2,
        realm: os_abi::operation_abi::ProcessRealm::UserSession as u8,
        pid: 2,
        reserved1: [0; 4],
        crc32c: 0,
    };
    let _ = l0_ctrl.install_slot(
        os_tcb::sched::SLOT_CONSOLE,
        &l0_desc,
        2,
        os_abi::operation_abi::ProcessRealm::UserSession,
        os_tcb::sched::ProcessSlotState::Runnable,
    );
    out.push(measure_7_rounds(
        "ring0_process_slot_l0_exit_latch_and_ack",
        300_000,
        100.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let g = l0_ctrl
                    .exit_latch
                    .slot_generation(os_tcb::sched::SLOT_CONSOLE);
                if l0_ctrl.latch_slot_exit_flag(
                    os_tcb::sched::SLOT_CONSOLE,
                    2,
                    u32::from(os_abi::constants::DOMAIN_CONSOLE),
                    0,
                    0,
                    black_box(i),
                ) && l0_ctrl
                    .exit_latch
                    .ack_exit(os_tcb::sched::SLOT_CONSOLE, g)
                    .is_some()
                    && l0_ctrl
                        .exit_latch
                        .arm_slot_generation(os_tcb::sched::SLOT_CONSOLE)
                        .is_some()
                {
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
