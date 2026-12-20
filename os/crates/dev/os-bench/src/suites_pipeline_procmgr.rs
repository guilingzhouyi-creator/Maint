//! Benchmarks 77..=84: Ring 0 `UpcallRingV2` + zero-false-sharing `SharedEpochTracker` +
//! `MemoryCommitController::commit_batch` + Ring 1 O(1) `IdlSchemaRegistry` + Plan 9
//! `Plan9TypedPipeline` + Ring 2 `UserProcessManager` + `DriverOrchestrator` power SoA +
//! Ring 2 `parse_plan9_pipeline`.

use std::hint::black_box;

use os_abi::arch_port::PagePerms;
use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    BUS_KIND_PCIE_ECAM, DOMAIN_PROCMGR, DOMAIN_USER_PROCMGR, DRV_CLASS_BLOCK, KERN_CAP_RIGHT_ALL,
    SVC_MATCH_BUS, SVC_MATCH_VENDOR, SVC_TIER_MAX,
};
use os_abi::device_abi::{
    DeviceAdmissionPort, DeviceDescV2, DriverBindPlanV2, DriverClassId, DriverClassManagerPort,
    DriverMatchRuleV2,
};
use os_abi::driver_ports::DeviceAdmissionVerdictV2;
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlCellV2, IdlColumnDescV2, IdlResultTableV2};
use os_abi::pipeline_abi::{PipeCmpOp, UserSessionScopeV2};
use os_abi::procmgr_abi::{
    DeviceAdmissionReqV2, ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2,
};
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::shared_epoch::SharedEpochTracker;
use os_abi::upcall_abi::{KernelUpcallEventV2, KernelUpcallKind, UpcallRingV2};
use os_console::parse_plan9_pipeline;
use os_svc_bus::{IdlSchemaRegistry, PipeStageSpec, Plan9TypedPipeline};
use os_svc_devmgr::{DriverMatchTable, DriverOrchestrator};
use os_tcb::mm::{CommitPolicy, MemoryClass, MemoryCommitController};
use os_user_procmgr::{UserJobKind, UserJobSpawnSpec, UserProcessManager};

use crate::envelope::MetricSample;
use crate::suites::measure_7_rounds;

struct BenchGov;
impl DeviceAdmissionPort for BenchGov {
    fn evaluate_device_admission(
        &mut self,
        req: &DeviceAdmissionReqV2,
    ) -> Result<DeviceAdmissionVerdictV2, KernelErrorCode> {
        Ok(DeviceAdmissionVerdictV2 {
            admitted: 1,
            policy_epoch: req.policy_epoch,
            device_uid: req.device_uid,
            approved_dma_mb: 16,
            ..DeviceAdmissionVerdictV2::empty()
        }
        .seal())
    }
}

struct BenchProcCtrl(u16);
impl ProcControlPort for BenchProcCtrl {
    fn spawn_process(&mut self, _req: &ProcSpawnRequestV2) -> Result<GenHandle, KernelErrorCode> {
        self.0 += 1;
        Ok(GenHandle::new(self.0, 1))
    }
    fn bind_channel(
        &mut self,
        _handle: GenHandle,
        _channel: &ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }
    fn teardown_cascade(
        &mut self,
        _handle: GenHandle,
        exit_code: i32,
    ) -> Result<ProcExitNotifyV2, KernelErrorCode> {
        Ok(ProcExitNotifyV2 {
            exit_code,
            ..ProcExitNotifyV2::default()
        })
    }
}

struct BenchBlockMgr;
impl DriverClassManagerPort for BenchBlockMgr {
    fn class_id(&self) -> DriverClassId {
        DriverClassId::BLOCK
    }
    fn build_bind_plan(
        &mut self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        Ok(DriverBindPlanV2 {
            device_uid: dev.device_uid,
            rule_id: rule.rule_id,
            class_id: rule.class_id,
            domain_id: 20,
            service_id: 201,
            requested_dma_bytes: 4096,
            ..DriverBindPlanV2::empty()
        }
        .seal())
    }
    fn on_bound(
        &mut self,
        _device_uid: u32,
        _proc_handle: GenHandle,
        _channel: ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }
    fn on_fault_or_unplug(
        &mut self,
        _device_uid: u32,
        _reason_code: u16,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }
}

pub fn append_unification_pipeline_benchmarks(out: &mut Vec<MetricSample>) -> Result<(), String> {
    // 77. Ring 0 -> Ring 1 64 B KernelUpcallEventV2 push+pop via UpcallRingV2<64>
    let mut upcalls: UpcallRingV2<64> = UpcallRingV2::new();
    let base_ev = KernelUpcallEventV2 {
        kind: KernelUpcallKind::DomainFault as u16,
        target_domain_id: u32::from(DOMAIN_PROCMGR),
        source_domain_id: 9,
        subject_id: 1,
        detail_code: 42,
        epoch: 1,
        tick: 100,
        ..KernelUpcallEventV2::empty()
    };
    out.push(measure_7_rounds(
        "ring0_upcall_ring_v2_push_pop",
        200_000,
        120.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if upcalls.push(black_box(base_ev)).is_ok()
                    && let Some(ev) = upcalls.pop()
                {
                    black_box(ev.seq);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 78. Unified 64 B zero-false-sharing SharedEpochTracker<64> pin/unpin + enter_quiescent
    let epoch = SharedEpochTracker::<64>::new();
    out.push(measure_7_rounds(
        "ring0_shared_epoch_pin_unpin_uncontended",
        300_000,
        35.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                let wid = (i & 7) as usize;
                if let Ok(ep) = epoch.pin(wid)
                    && epoch.unpin(wid).is_ok()
                    && epoch.enter_quiescent(wid as u16).is_ok()
                {
                    black_box(ep);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 79. Ring 0 MemoryCommitController::commit_batch + decommit across 4 private VMAs
    let mut mm = MemoryCommitController::<8, 16, 4>::new(1024, CommitPolicy::StrictNoOvercommit)
        .map_err(|e| format!("mm new: {e:?}"))?;
    mm.register_domain(7, 512, 64, 64)
        .map_err(|e| format!("mm dom: {e:?}"))?;
    let mut vmas = [os_tcb::mm::VmaHandle {
        slot: 0,
        generation: 0,
        domain_id: 0,
    }; 4];
    for (i, slot) in vmas.iter_mut().enumerate() {
        *slot = mm
            .reserve_vma(
                7,
                0x1000_0000 + (i as u64) * 0x10_0000,
                8,
                MemoryClass::Private,
                PagePerms(PagePerms::READ.0 | PagePerms::WRITE.0),
            )
            .map_err(|e| format!("vma {i}: {e:?}"))?;
    }
    let reqs = [(vmas[0], 2), (vmas[1], 2), (vmas[2], 2), (vmas[3], 2)];
    out.push(measure_7_rounds(
        "ring0_mm_commit_batch_4vma",
        150_000,
        150.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if mm.commit_batch(black_box(&reqs)).is_ok() {
                    for &(h, p) in &reqs {
                        let _ = mm.decommit_pages(h, p);
                    }
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 80. Ring 1 IdlSchemaRegistry<32> O(1) FNV-1a open-addressing lookup hit
    let reg = IdlSchemaRegistry::<32>::with_builtins().map_err(|e| format!("reg: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring1_idl_dynamic_o1_lookup_hit",
        400_000,
        35.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Some(c) = reg.lookup_by_name(black_box("storage.cache.plan")) {
                    black_box(c.operation_id);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 81. Ring 1 Plan9TypedPipeline DOD 64-bit mask where + select over 8-row live table
    let mut table = IdlResultTableV2::new("BENCH TABLE");
    let _ = table.add_column(IdlColumnDescV2::new("METRIC", 16));
    let _ = table.add_column(IdlColumnDescV2::new("VALUE", 10));
    let _ = table.add_column(IdlColumnDescV2::new("DOMAIN", 14));
    for i in 0..8u64 {
        let dom = if (i & 1) == 0 {
            "ring1.devmgr"
        } else {
            "ring1.procmgr"
        };
        let _ = table.push_row(&[
            IdlCellV2::text("devices_online"),
            IdlCellV2::U64(i + 1),
            IdlCellV2::text(dom),
        ]);
    }
    let mut pipe = Plan9TypedPipeline::new();
    pipe.push_stage(PipeStageSpec::filter_where(
        "domain",
        PipeCmpOp::Eq,
        "ring1.devmgr",
        None,
    ))
    .map_err(|e| format!("pipe s0: {e:?}"))?;
    pipe.push_stage(PipeStageSpec::project_select(&["metric", "value"]))
        .map_err(|e| format!("pipe s1: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring1_plan9_typed_pipeline_where_select",
        50_000,
        900.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(res) = pipe.execute_table::<1, 1>(
                    black_box(&table),
                    None,
                    u32::from(DOMAIN_USER_PROCMGR),
                    1,
                ) && res.row_count == 4
                    && res.col_count == 2
                {
                    black_box(res.row_count);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 82. Ring 2 UserProcessManager<16, 4> zero-alloc spawn_job + finish_job roundtrip
    let mut upm: UserProcessManager<16, 4> = UserProcessManager::new();
    let scope = UserSessionScopeV2 {
        principal_kind: 1,
        max_tier: SVC_TIER_MAX,
        session_id: 1,
        max_rights_mask: KERN_CAP_RIGHT_ALL,
        session_badge: 1,
        ns_epoch: 1,
        max_mem_pages: 1024,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        ..UserSessionScopeV2::empty()
    }
    .seal();
    upm.register_session(scope)
        .map_err(|e| format!("upm sess: {e:?}"))?;
    let spec = UserJobSpawnSpec {
        session_id: 1,
        group_id: 0,
        kind: UserJobKind::INTERACTIVE_COMMAND,
        policy_flags: 0,
        foreground: true,
        target_user_domain: u32::from(DOMAIN_USER_PROCMGR),
        requested_tier: 0,
        requested_rights: 0,
        mem_pages_quota: 4,
        stage_count: 1,
        label: "sys.status",
    };
    out.push(measure_7_rounds(
        "ring2_user_procmgr_spawn_finish_job",
        200_000,
        120.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for i in 0..iters {
                if let Ok(jid) = upm.spawn_job(black_box(&spec), &mut (), i)
                    && upm.finish_job(jid, 0, i + 1).is_ok()
                {
                    black_box(jid);
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 83. Ring 1 DriverOrchestrator<16> hot SoA suspend_device + resume_device power transition
    let mut rules = DriverMatchTable::<8>::new();
    let rule = DriverMatchRuleV2 {
        rule_id: 1,
        class_id: DRV_CLASS_BLOCK,
        bus_kind: BUS_KIND_PCIE_ECAM,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR,
        vendor_id: 0x1AF4,
        driver_image_hash_prefix: 7,
        priority: 10,
        ..DriverMatchRuleV2::empty()
    }
    .seal();
    rules
        .register_rule(rule)
        .map_err(|e| format!("devmgr rule: {e:?}"))?;
    let mut orch = DriverOrchestrator::<16>::new(1);
    let dev = DeviceDescV2 {
        device_uid: 100,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: 0x1AF4,
        ..DeviceDescV2::empty()
    }
    .seal();
    let slot = orch
        .on_discovered(dev)
        .map_err(|e| format!("devmgr disc: {e:?}"))?;
    let mut gov = BenchGov;
    let mut pc = BenchProcCtrl(0);
    let mut blk = BenchBlockMgr;
    let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut blk];
    orch.drive_slot_toward_online(slot, &rules, &mut gov, &mut mgrs, &mut pc)
        .map_err(|e| format!("devmgr online: {e:?}"))?;
    let hb = os_abi::procmgr_abi::HeartbeatFrameV2::new(20, 1, 2, 1, 0, 0, 1);
    orch.on_driver_heartbeat(&hb)
        .map_err(|e| format!("devmgr hb: {e:?}"))?;
    out.push(measure_7_rounds(
        "ring1_devmgr_soa_power_suspend_resume",
        300_000,
        40.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if orch.suspend_device(black_box(100)).is_ok()
                    && orch.resume_device(black_box(100)).is_ok()
                {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        },
    ));

    // 84. Ring 2 os-console Plan 9 `|>` 3-stage pipeline parser (zero heap)
    out.push(measure_7_rounds(
        "ring2_console_plan9_pipe_parse_3stage",
        100_000,
        350.0,
        |iters| {
            let (mut ok, mut err) = (0u64, 0u64);
            for _ in 0..iters {
                if let Ok(parsed) = parse_plan9_pipeline(black_box(
                    "dev.list |> where domain == ring1.devmgr |> select metric value |> limit 4",
                )) && parsed.stages.stage_count() == 3
                {
                    black_box(parsed.source_end);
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
