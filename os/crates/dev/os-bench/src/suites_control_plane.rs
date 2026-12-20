//! Closed-loop Ring 0 tick, device inventory, Ring 1 procmgr DAG, devmgr 64-rule SoA matcher,
//! fault quarantine/rebind, and specialized Block/Accel CPL3 driver loop benchmarks (metrics 41..=48).

use core::hint::black_box;

use os_abi::accel_grant::TimelineFenceV2;
use os_abi::arch_port::{ArchStub, IommuDomainId};
use os_abi::bitset_pool::GenHandle;
use os_abi::constants::*;
use os_abi::device_abi::{
    BusKind, DeviceDescV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_loop::{DriverDomainLoop, DriverTickBudget};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2};
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::topology::CpuCoreClass;
use os_drv_accel::{AccelClassManager, AccelDriverHost, AccelJobReq, default_accel_match_rules};
use os_drv_block::{BlockDriverHost, DriverBlockIoReq, IsolatedBlockDomain};
use os_svc_devmgr::{DriverMatchTable, DriverOrchestrator};
use os_svc_governance::{DeviceClassPolicyRule, DevicePolicyAdmission};
use os_svc_procmgr::BitDependencyDag;
use os_tcb::ipc::Notification;
use os_tcb::objects::{DeviceInventoryTable, DriverAuthorityTable};
use os_tcb::sched::{KernelTickCoordinator, KernelTickInput, SharedEpochTracker, ThreadArena};

use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

struct BenchProcCtrl;

impl ProcControlPort for BenchProcCtrl {
    fn spawn_process(&mut self, _: &ProcSpawnRequestV2) -> Result<GenHandle, KernelErrorCode> {
        Ok(GenHandle::new(1, 1))
    }
    fn bind_channel(
        &mut self,
        _: GenHandle,
        _: &ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }
    fn teardown_cascade(
        &mut self,
        h: GenHandle,
        ec: i32,
    ) -> Result<ProcExitNotifyV2, KernelErrorCode> {
        Ok(ProcExitNotifyV2 {
            pid: h.slot,
            generation: h.generation,
            exit_code: ec,
            ..ProcExitNotifyV2::default()
        })
    }
}

pub fn append_closed_loop_benchmarks(out: &mut Vec<MetricSample>) -> Result<(), String> {
    // 41. Ring 0 KernelTickCoordinator idle tick (0 alloc, 0 IRQ, QSBR + E-core scrub decision)
    let mut coord_idle = KernelTickCoordinator::new(64);
    let mut drv_tbl: DriverAuthorityTable<8> = DriverAuthorityTable::new();
    let mut notifs: [Notification; 0] = [];
    let mut arch = ArchStub;
    let qsbr = SharedEpochTracker::<64>::new();
    let mut threads: ThreadArena<16> = ThreadArena::new();
    out.push(measure_7_rounds(
        "ring0_kernel_loop_tick_idle",
        300_000,
        40.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 1..=iters {
                let inp = KernelTickInput {
                    cpu_id: 0,
                    online_cpu_mask: 1,
                    core_class: CpuCoreClass::Performance,
                    has_waitpkg: true,
                    active_tick: i,
                    sleep_tick: i,
                    pending_irqs: &[],
                    faults_pending: 0,
                    sqes_pumped: 0,
                    runnable_threads: 0,
                    active_procs: 3,
                    inventory_devs: 4,
                    procmgr_heartbeat_seen: true,
                    rescue_frame_pending: false,
                };
                if let Ok(r) = coord_idle.step_tick(
                    black_box(&inp),
                    &mut drv_tbl,
                    &mut notifs,
                    &mut arch,
                    &qsbr,
                    &mut threads,
                ) {
                    black_box(r.idle_action as u8);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 42. Ring 0 KernelTickCoordinator active batch-16 tick
    let mut coord_busy = KernelTickCoordinator::new(64);
    out.push(measure_7_rounds(
        "ring0_kernel_loop_tick_batch16",
        300_000,
        60.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 1..=iters {
                let inp = KernelTickInput {
                    cpu_id: 0,
                    online_cpu_mask: 0xF,
                    core_class: CpuCoreClass::Performance,
                    has_waitpkg: true,
                    active_tick: i,
                    sleep_tick: i,
                    pending_irqs: &[],
                    faults_pending: 0,
                    sqes_pumped: 16,
                    runnable_threads: 4,
                    active_procs: 6,
                    inventory_devs: 4,
                    procmgr_heartbeat_seen: true,
                    rescue_frame_pending: false,
                };
                if let Ok(r) = coord_busy.step_tick(
                    black_box(&inp),
                    &mut drv_tbl,
                    &mut notifs,
                    &mut arch,
                    &qsbr,
                    &mut threads,
                ) {
                    black_box(r.sqes_accounted);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 43. Ring 0 DeviceInventoryTable<32>::get_by_uid O(live) read-only lookup
    let mut inv: DeviceInventoryTable<32> = DeviceInventoryTable::new();
    for i in 1..=16u32 {
        let dev = DeviceDescV2 {
            device_uid: i,
            bus_kind: BUS_KIND_PCIE_ECAM,
            bus_addr_bdf: i << 3,
            class_code: PCI_SPEC_CLASS_MASS_STORAGE,
            ..DeviceDescV2::default()
        }
        .seal();
        let _ = inv.register_boot_device(dev);
    }
    inv.seal_boot_inventory();
    out.push(measure_7_rounds(
        "ring0_device_inventory_lookup",
        500_000,
        25.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let uid = ((i & 15) as u32) + 1;
                if let Some(d) = inv.get_by_uid(black_box(uid)) {
                    black_box(d.bus_addr_bdf);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 44. Ring 1 BitDependencyDag<64> O(1) runnable_mask dispatch across 16 services
    let mut dag: BitDependencyDag<64> = BitDependencyDag::new();
    let _ = dag.set_node(0, 0);
    for idx in 1..16usize {
        let _ = dag.set_node(idx, 1u64 << (idx - 1));
    }
    out.push(measure_7_rounds(
        "ring1_procmgr_dag_dispatch",
        500_000,
        25.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let ready = (1u64 << ((i & 15) as u32)).wrapping_sub(1);
                let mask = dag.runnable_mask(black_box(ready));
                if mask != 0 {
                    black_box(mask);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 45. Ring 1 SoA DriverMatchTable<64>::match_device specificity scan across 64 rules
    let mut match_tbl: DriverMatchTable<64> = DriverMatchTable::new();
    for idx in 0..64u32 {
        let rule = DriverMatchRuleV2 {
            rule_id: idx + 1,
            class_id: DRV_CLASS_BLOCK,
            bus_kind: BUS_KIND_PCIE_ECAM,
            match_mask: if idx == 47 {
                SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE
            } else {
                SVC_MATCH_BUS | SVC_MATCH_CLASS | SVC_MATCH_SUBCLASS
            },
            vendor_id: if idx == 47 { 0x1AF4 } else { 0x8086 },
            device_id: if idx == 47 { 0x1042 } else { idx as u16 },
            class_code: PCI_SPEC_CLASS_MASS_STORAGE,
            subclass: PCI_SPEC_SUBCLASS_NVME,
            driver_image_hash_prefix: 0xAA00_0001,
            priority: (idx as u16) & 0x7F,
            max_dma_budget_mb: 64,
            ..DriverMatchRuleV2::default()
        }
        .seal();
        let _ = match_tbl.register_rule(rule);
    }
    let probe_dev = DeviceDescV2 {
        device_uid: 1,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: 0x1AF4,
        device_id: 0x1042,
        class_code: PCI_SPEC_CLASS_MASS_STORAGE,
        subclass: PCI_SPEC_SUBCLASS_NVME,
        flags: SVC_DEV_FLAG_ACS_ISOLATED,
        ..DeviceDescV2::default()
    }
    .seal();
    out.push(measure_7_rounds(
        "ring1_devmgr_match_rule_64",
        200_000,
        120.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some(m) = match_tbl.match_device(black_box(&probe_dev))
                    && m.rule.rule_id == 48
                {
                    black_box(m.specificity_score);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 46. Ring 1 DriverOrchestrator fault quarantine -> HalfOpen rebind cycle (zero heap)
    let mut orch: DriverOrchestrator<8> = DriverOrchestrator::new(1);
    let mut gov: DevicePolicyAdmission<8> = DevicePolicyAdmission::new(1);
    let _ = gov.add_rule(DeviceClassPolicyRule {
        active: true,
        bus_kind: BusKind::PCIE_ECAM,
        class_id: DriverClassId::ACCEL,
        require_acs: true,
        allow_dma: true,
        allow_pasid: true,
        max_dma_mb: 512,
        required_image_hash_prefix: 0xACCE_0001,
    });
    let mut arules: DriverMatchTable<8> = DriverMatchTable::new();
    for r in default_accel_match_rules(0xACCE_0001) {
        let _ = arules.register_rule(r);
    }
    let adev = DeviceDescV2 {
        device_uid: 9,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_code: PCI_SPEC_CLASS_PROCESSING_ACCEL,
        bar0_phys: 0xFEC0_0000,
        bar0_len: 4096,
        flags: SVC_DEV_FLAG_ACS_ISOLATED,
        ..DeviceDescV2::default()
    }
    .seal();
    let slot = orch
        .on_discovered(adev)
        .map_err(|e| format!("orch disc: {e:?}"))?;
    let mut amgr = AccelClassManager::<8>::new();
    let mut pctrl = BenchProcCtrl;
    {
        let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut amgr];
        let _ = orch.drive_slot_toward_online(slot, &arules, &mut gov, &mut mgrs, &mut pctrl);
    }
    out.push(measure_7_rounds(
        "ring1_devmgr_fault_quarantine_rebind",
        100_000,
        2_500.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut amgr];
                if orch.on_driver_fault(9, 1, &mut mgrs, &mut pctrl).is_ok()
                    && orch.request_rebind(9).is_ok()
                    && orch
                        .drive_slot_toward_online(slot, &arules, &mut gov, &mut mgrs, &mut pctrl)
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

    // 47. Ring 1 CPL3 BlockDriverHost + DriverDomainLoop batch-16 zero-alloc tick
    let mut bdom =
        IsolatedBlockDomain::<16>::new(DriverClassId::BLOCK, 1, IommuDomainId(1), 4096, 4096)
            .map_err(|e| format!("bdom: {e:?}"))?;
    bdom.grant_dma_window(0x10_0000, 65536, true)
        .map_err(|e| format!("dma win: {e:?}"))?;
    let mut bhost = BlockDriverHost::<32>::new(bdom);
    let mut bloop = DriverDomainLoop::new(501, 1, DriverTickBudget::default());
    bloop.arm_and_start().map_err(|e| format!("bloop: {e:?}"))?;
    let breq = DriverBlockIoReq {
        lba: 0,
        block_count: 1,
        dma_iova: 0x10_0000,
        len_bytes: 4096,
        is_write: true,
        fua_flush: false,
    };
    out.push(measure_7_rounds(
        "ring1_driver_loop_block_batch16",
        100_000,
        280.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 1..=iters {
                for _ in 0..16 {
                    let _ = bhost.enqueue_io(1, black_box(breq));
                }
                if let Ok(rep) = bloop.step_tick(&mut bhost, i)
                    && rep.completions_harvested == 16
                {
                    black_box(rep.completions_harvested);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 48. Ring 1 CPL3 AccelDriverHost zero-syscall doorbell + TimelineFenceV2 tick
    let fence = TimelineFenceV2::new(7, 801, 1);
    let mut ahost = AccelDriverHost::<16>::new(&fence, 64 * 1024 * 1024);
    let mut aloop = DriverDomainLoop::new(801, 1, DriverTickBudget::default());
    aloop.arm_and_start().map_err(|e| format!("aloop: {e:?}"))?;
    let mut mono_seq = 0u64;
    out.push(measure_7_rounds(
        "ring1_driver_loop_accel_fence_tick",
        200_000,
        90.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                mono_seq = mono_seq.saturating_add(1);
                let _ = ahost.enqueue_job(AccelJobReq {
                    revocation_epoch: 1,
                    vram_bytes: 4096,
                    submit_tick: mono_seq,
                });
                fence.signal_complete(mono_seq);
                if let Ok(rep) = aloop.step_tick(&mut ahost, mono_seq)
                    && rep.sqes_accepted == 1
                {
                    black_box(rep.sqes_accepted);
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
