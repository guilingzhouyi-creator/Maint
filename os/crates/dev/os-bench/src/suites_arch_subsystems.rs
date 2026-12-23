//! Track T1–T6 zero-alloc subsystem benchmarks:
//! - Unified DMAR-bound ECAM inventory & stable device UID
//! - Heterogeneous big.LITTLE + SMT + HFI thread placement optimizer & budget tree conservation
//! - Multi-engine GPU PASID/ACS scheduler + VirtIO-GPU 2D encoder + FramePacer occlusion culling
//! - Scan-resistant zero-heap SoA S3-FIFO block cache & exact 256-slot dirty-extent recovery
//! - 4-level read-only page-table X-Ray walk, dual-tier system log, and affine hardware leases

use std::hint::black_box;

use os_abi::constants::{ABI_DEVICE_DESC_MAGIC, ABI_VERSION, BUS_KIND_PCIE_ECAM};
use os_abi::device_abi::DeviceDesc;
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::gpudrv_shm::GpuEngineClass;
use os_abi::hw_inventory_snapshot::{HardwareInventorySnapshot, stable_device_uid};
use os_abi::policy::BudgetContextDesc;
use os_abi::ports::{
    BlockCachePort, EventLogSinkPort, GpuQueuePort, LogSeverity, PageTableInspectorPort,
    RenderBackendPort, SchedulerPolicyPort,
};
use os_abi::pt_xray::{VmaFaultVerdict, classify_pt_fault};
use os_abi::sys_log::DualTierSystemLog;
use os_abi::thread_abi::TaskPlacementClass;
use os_abi::topology::{
    CPU_CORE_FLAG_HAS_HFI, CPU_CORE_FLAG_ONLINE, CoreTopologyTable, CpuCoreClass, CpuCoreDesc,
    FULL_CORE_CAPACITY_1024,
};
use os_arch_x86_64::acpi::{PhysMemReader, parse_dmar};
use os_arch_x86_64::mm::pt_xray::X86PageTableInspector;
use os_arch_x86_64::paging::{PTE_NX, PTE_PRESENT, PTE_USER, PTE_WRITE};
use os_drv_accel::{MultiEngineGpuScheduler, VirtioGpu2dEncoder};
use os_svc_compositor::FramePacer;
use os_svc_storage::{
    BlockMediaProfileId, CACHE_TIER_R1_RECLAIMABLE, CACHE_TIER_R2_DURABLE, NativeStoragePool,
    S3FifoBlockCache,
};
use os_tcb::objects::{BudgetContext, PassthroughDoorbellToken, SurfaceLeaseToken};
use os_tcb::sched::{MIN_CACHE_HOT_TICKS, ThreadPlacementOptimizer};

use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

struct BenchPhysMem {
    pages: Box<[[u8; 4096]]>,
}

impl BenchPhysMem {
    fn new_mapped_4level() -> Self {
        let mut s = Self {
            pages: vec![[0u8; 4096]; 6].into_boxed_slice(),
        };
        let write_entry = |pages: &mut [[u8; 4096]], page_idx: usize, entry_idx: usize, v: u64| {
            let off = entry_idx * 8;
            pages[page_idx][off..off + 8].copy_from_slice(&v.to_le_bytes());
        };
        // PML4 at 0x1000, PDPT at 0x2000, PD at 0x3000, PT at 0x4000 -> leaf 0x5000 (RO+NX+USER)
        write_entry(
            &mut s.pages,
            1,
            1,
            0x2000 | PTE_PRESENT | PTE_WRITE | PTE_USER,
        );
        write_entry(
            &mut s.pages,
            2,
            0,
            0x3000 | PTE_PRESENT | PTE_WRITE | PTE_USER,
        );
        write_entry(
            &mut s.pages,
            3,
            0,
            0x4000 | PTE_PRESENT | PTE_WRITE | PTE_USER,
        );
        write_entry(&mut s.pages, 4, 0, 0x5000 | PTE_PRESENT | PTE_USER | PTE_NX);
        s
    }
}

impl PhysMemReader for BenchPhysMem {
    fn read_bytes(&self, phys: u64, dst: &mut [u8]) -> bool {
        let page = (phys / 4096) as usize;
        let off = (phys % 4096) as usize;
        if page >= self.pages.len() || off + dst.len() > 4096 {
            return false;
        }
        dst.copy_from_slice(&self.pages[page][off..off + dst.len()]);
        true
    }
}

struct BenchScanoutBackend;

impl RenderBackendPort for BenchScanoutBackend {
    fn backend_kind(&self) -> u8 {
        1
    }

    fn present_dirty_rects(
        &mut self,
        _band_y_origin: u16,
        _stride_px: u16,
        _pixels: &[u32],
        rects: &[DirtyRect],
    ) -> Result<u64, KernelErrorCode> {
        let mut px = 0u64;
        for r in rects {
            px += u64::from(r.width) * u64::from(r.height);
        }
        Ok(px)
    }

    fn flush_frame(&mut self, _frame_seq: u64) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

pub fn append_arch_subsystem_benchmarks(out: &mut Vec<MetricSample>) -> Result<(), String> {
    // 1. Unified DMAR scope resolution + stable device UID + snapshot Seqlock publish/read
    let mut dmar_raw = [0u8; 36 + 12 + 24 + 16];
    let dmar_len = dmar_raw.len() as u32;
    dmar_raw[0..4].copy_from_slice(b"DMAR");
    dmar_raw[4..8].copy_from_slice(&dmar_len.to_le_bytes());
    dmar_raw[8] = 1;
    dmar_raw[36] = 38;
    // Unit 0: explicit DeviceScope bus=0 dev=4 func=0
    dmar_raw[48..50].copy_from_slice(&0u16.to_le_bytes());
    dmar_raw[50..52].copy_from_slice(&24u16.to_le_bytes());
    dmar_raw[52] = 0;
    dmar_raw[54..56].copy_from_slice(&0u16.to_le_bytes());
    dmar_raw[56..64].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
    dmar_raw[64] = 1;
    dmar_raw[65] = 8;
    dmar_raw[69] = 0;
    dmar_raw[70] = 4;
    dmar_raw[71] = 0;
    // Unit 1: INCLUDE_PCI_ALL fallback
    dmar_raw[72..74].copy_from_slice(&0u16.to_le_bytes());
    dmar_raw[74..76].copy_from_slice(&16u16.to_le_bytes());
    dmar_raw[76] = 1;
    dmar_raw[78..80].copy_from_slice(&0u16.to_le_bytes());
    dmar_raw[80..88].copy_from_slice(&0xFED9_1000u64.to_le_bytes());
    let sum = dmar_raw.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    dmar_raw[9] = 0u8.wrapping_sub(sum);
    let dmar = parse_dmar(&dmar_raw).map_err(|e| format!("dmar: {e:?}"))?;

    let mut snap: HardwareInventorySnapshot<16> = HardwareInventorySnapshot::new_zero();
    let sample_dev = DeviceDesc {
        magic: ABI_DEVICE_DESC_MAGIC,
        abi_version: ABI_VERSION,
        device_uid: stable_device_uid(BUS_KIND_PCIE_ECAM, 0, 0x0020, 0x1AF4, 0x1042, 0x01),
        bus_kind: BUS_KIND_PCIE_ECAM,
        segment: 0,
        bus_addr_bdf: 0x0020,
        vendor_id: 0x1AF4,
        device_id: 0x1042,
        class_code: 0x01,
        ..DeviceDesc::default()
    }
    .seal();
    snap.publish_batch(&[sample_dev], 2)
        .map_err(|e| format!("snap publish: {e:?}"))?;
    out.push(measure_7_rounds(
        "arch_ecam_dmar_unified_enum",
        100_000,
        120.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            let mut buf = [DeviceDesc::default(); 4];
            for i in 0..iters {
                let dev = if (i & 1) == 0 { 4u8 } else { 3u8 };
                let bdf = u32::from(dev) << 3;
                let unit = dmar.resolve_iommu_unit_for_bdf(0, 0, dev, 0);
                let uid = stable_device_uid(BUS_KIND_PCIE_ECAM, 0, bdf, 0x1AF4, 0x1042, 0x01);
                if unit.is_some()
                    && uid != 0
                    && snap.read_consistent(None, black_box(&mut buf)).is_ok()
                {
                    black_box(uid);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 2. Heterogeneous big.LITTLE + SMT sibling-idle + HFI thread placement optimizer
    let mut topo: CoreTopologyTable<8> = CoreTopologyTable::new();
    for i in 0u16..8 {
        let (class, cap, eff, smt) = match i {
            0..=3 => (
                CpuCoreClass::Performance,
                FULL_CORE_CAPACITY_1024,
                700,
                (i & 1) as u8,
            ),
            4..=5 => (CpuCoreClass::Efficiency, 576, 920, 0),
            _ => (CpuCoreClass::LowPowerEfficiency, 384, 1024, 0),
        };
        let _ = topo.register_core(CpuCoreDesc {
            logical_id: i,
            flags: CPU_CORE_FLAG_ONLINE | CPU_CORE_FLAG_HAS_HFI,
            hw_cpu_id: u32::from(i),
            core_class: class as u8,
            smt_rank: smt,
            llc_cluster_id: (i / 4) as u8,
            numa_node_id: 0,
            capacity_1024: cap,
            efficiency_1024: eff,
        });
    }
    let mut opt = ThreadPlacementOptimizer::new(topo);
    let _ = opt.smp().set_cpu_idle(0, false);
    let _ = opt.smp().update_run_load(0, 1);
    out.push(measure_7_rounds(
        "ring0_thread_opt_hfi_smt_select",
        100_000,
        140.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                if (i & 63) == 0 {
                    let cap = if (i & 64) == 0 { 1024 } else { 420 };
                    let _ = opt.on_capacity_shift(2, cap, 600);
                }
                let cls = if (i & 1) == 0 {
                    TaskPlacementClass::InteractiveForeground
                } else {
                    TaskPlacementClass::BackgroundMaintenance
                };
                if let Some(cpu) = opt.select_cpu_optimized(cls, 0xFF, 1, MIN_CACHE_HOT_TICKS) {
                    black_box(cpu);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 3. BudgetContext conservation tree derive + charge + reclaim cycle
    let raw_budget = BudgetContextDesc {
        magic: os_abi::ABI_BUDGET_CTX_MAGIC,
        abi_version: os_abi::ABI_VERSION,
        flags: 0,
        id: 1,
        generation: 1,
        owner_domain_id: 1,
        parent_id: 0,
        parent_generation: 0,
        reserved0: 0,
        epoch: 1,
        max_targets: 1000,
        max_bytes: 1_000_000,
        max_deletes: 100,
        max_subprocesses: 0,
        reserved1: 0,
        time_quota_ticks: 1000,
        consumed_targets: 0,
        consumed_bytes: 0,
        consumed_deletes: 0,
        consumed_subprocesses: 0,
        reserved2: 0,
        reserved3: 0,
        crc32c: 0,
        reserved4: 0,
    };
    let sealed_budget = BudgetContextDesc::from_le_bytes(&raw_budget.to_le_bytes());
    let mut root_budget =
        BudgetContext::from_desc(&sealed_budget).map_err(|e| format!("budget: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring0_budget_tree_conserve_derive_reclaim",
        100_000,
        90.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                root_budget.consumed_targets = 0;
                root_budget.consumed_bytes = 0;
                root_budget.consumed_deletes = 0;
                if let Ok(mut child) =
                    root_budget.derive_child((i as u32).wrapping_add(2), 1, 50, 5000, 5)
                    && child.charge(10, 1000, 1, 0).is_ok()
                    && root_budget.reclaim_child(&mut child).is_ok()
                    && root_budget.is_conserved()
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 4. Multi-engine GPU scheduler PASID/ACS submit + VirtIO-GPU 2D command encode + complete
    let mut gpu_sched: MultiEngineGpuScheduler<4> = MultiEngineGpuScheduler::new(100);
    gpu_sched
        .register_context(10, 1, true, GpuEngineClass::Render, 1 << 20)
        .map_err(|e| format!("gpu ctx: {e:?}"))?;
    let mut gpu_enc = VirtioGpu2dEncoder::new();
    out.push(measure_7_rounds(
        "drv_gpu_multi_engine_sched_tdr",
        100_000,
        150.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 1..=iters {
                if let Ok(fence) =
                    gpu_sched.submit_command_batch(10, GpuEngineClass::Render as u8, 1, 4096, i)
                    && let Ok(pair) = gpu_enc.build_transfer_and_flush(1, 0, 0, 1280, 64, fence)
                    && gpu_sched.signal_completion(10, 1, fence, 4096).is_ok()
                {
                    black_box(pair[1].opcode);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 5. Compositor FramePacer deadline pacing + Z-order multi-window occlusion culling
    let mut pacer = FramePacer::new(16);
    let mut scanout = BenchScanoutBackend;
    let damage = [DirtyRect {
        x: 0,
        y: 0,
        width: 1280,
        height: 720,
    }];
    let occluders = [
        DirtyRect {
            x: 100,
            y: 100,
            width: 300,
            height: 200,
        },
        DirtyRect {
            x: 600,
            y: 250,
            width: 240,
            height: 180,
        },
    ];
    out.push(measure_7_rounds(
        "ring1_compositor_frame_pacer_occlude",
        50_000,
        240.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            let mut tick = 0u64;
            for _ in 0..iters {
                pacer.mark_surface_dirty(tick, false);
                tick += 16;
                if let Ok(px) = pacer.present_band_if_due(
                    tick,
                    0,
                    1280,
                    &[],
                    black_box(&damage),
                    black_box(&occluders),
                    &mut scanout,
                ) && px > 0
                {
                    black_box(px);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 6. Zero-heap SoA S3-FIFO block cache hit + scan-resistant admission/eviction
    let mut s3: S3FifoBlockCache<32> = S3FifoBlockCache::new_zero();
    for k in 1u64..=8 {
        let _ = s3.insert_block(k, CACHE_TIER_R2_DURABLE, false);
        let _ = s3.lookup_block(k);
    }
    out.push(measure_7_rounds(
        "ring1_cache_s3_fifo_hit_scan_resist",
        50_000,
        260.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let hot_k = (i & 7) + 1;
                let scan_k = 10_000 + i;
                if s3.lookup_block(black_box(hot_k)).is_some()
                    && s3
                        .insert_block(scan_k, CACHE_TIER_R1_RECLAIMABLE, false)
                        .is_ok()
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 7. Exact 256-slot non-colliding dirty-extent mark & reconnect replay
    let mut pool: NativeStoragePool<4, 8, 16> = NativeStoragePool::new();
    pool.attach_device(1, 10, BlockMediaProfileId::CONVENTIONAL, 1000)
        .map_err(|e| format!("pool dev1: {e:?}"))?;
    pool.attach_device(2, 20, BlockMediaProfileId::FDP_HINTED, 2000)
        .map_err(|e| format!("pool dev2: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring1_storage_exact_256_dirty_reconnect",
        25_000,
        350.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                if pool.offline_device(2).is_ok()
                    && pool.mark_offline_dirty_extent(2, 5).is_ok()
                    && pool.mark_offline_dirty_extent(2, 69).is_ok()
                    && pool.mark_offline_dirty_extent(2, 133).is_ok()
                    && let Ok(rep) = pool.reconnect_device(2, i + 2)
                    && rep.resynced_extents == 3
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 8. 4-level read-only page-table X-Ray walk + VMA fault verdict classification
    let pt_mem = BenchPhysMem::new_mapped_4level();
    let inspector = X86PageTableInspector::new(&pt_mem);
    let fault_va = 0x0000_0080_0000_0000u64;
    out.push(measure_7_rounds(
        "arch_pt_4level_readonly_xray_walk",
        100_000,
        140.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let walk = inspector.inspect_translation(0x1000, black_box(fault_va));
                let verdict = classify_pt_fault(1 | 2 | 4, &walk);
                if verdict == VmaFaultVerdict::WriteOnReadOnly {
                    black_box(walk.level_entries[3]);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 9. Dual-tier zero-heap system log: normal rollover eviction + sticky deduplicated anomalies
    let mut syslog: DualTierSystemLog<32, 8> = DualTierSystemLog::new_zero();
    out.push(measure_7_rounds(
        "ring0_dual_log_normal_evict_anomaly_retain",
        100_000,
        120.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                if (i & 15) == 0 {
                    syslog.record_event(LogSeverity::Error, 3, 49, 0xDEAD_0001, 2, 0x80_0000, i);
                } else {
                    syslog.record_event(LogSeverity::Info, 1, 0, i as u32, 1, 0, i);
                }
                if syslog.stats().active_anomaly_count >= 1 {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 10. Affine hardware lease tokens (PassthroughDoorbellToken + SurfaceLeaseToken)
    out.push(measure_7_rounds(
        "ring0_affine_hardware_lease_cycle",
        200_000,
        40.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 1..=iters {
                if let Ok(db) = PassthroughDoorbellToken::issue(0x0208, (i as u32) | 1, 0x80_0000)
                    && let Ok(sf) = SurfaceLeaseToken::issue(1, 2, (i as u32) | 1)
                {
                    black_box(db.quiesce_and_release());
                    black_box(sf.revoke_and_reclaim());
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
