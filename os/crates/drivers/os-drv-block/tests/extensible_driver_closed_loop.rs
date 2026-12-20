//! End-to-end 4-Domain & Multi-Driver Closed-Loop Integration Contract.
//!
//! Proves strict separation between Ring 1 control plane (`os-svc-devmgr`, `os-svc-governance`,
//! `os-svc-procmgr`) and isolated Ring 1 CPL3 driver domains (`os-drv-block`, `os-drv-accel`,
//! `os-drv-platform`, plus an external custom `BusKind(0x8001)` / `DriverClassId(0x8001)`).

use os_abi::accel_grant::TimelineFenceV2;
use os_abi::arch_port::IommuDomainId;
use os_abi::bitset_pool::GenHandle;
use os_abi::constants::*;
use os_abi::device_abi::{
    BusEnumeratorPort, BusKind, DeviceDescV2, DeviceLifecycleState, DriverBindPlanV2,
    DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_loop::{DriverControlCmd, DriverDomainLoop, DriverLoopState, DriverTickBudget};
use os_abi::error::KernelErrorCode;
use os_abi::firmware_abi::FirmwareNodeDescV2;
use os_abi::procmgr_abi::{
    HeartbeatFrameV2, ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2,
};
use os_abi::service_channel::ServiceChannelDescV2;
use os_abi::thread_abi::TaskPlacementClass;
use os_drv_accel::{AccelClassManager, AccelDriverHost, AccelJobReq, default_accel_match_rules};
use os_drv_block::{
    BlockClassManager, BlockDriverHost, DriverBlockIoReq, IsolatedBlockDomain,
    default_block_match_rules,
};
use os_drv_platform::{
    FirmwarePlatformReq, PlatformClassManager, PlatformDriverHost, PlatformOpId,
    default_fw_platform_match_rules,
};
use os_svc_devmgr::{
    DevMgrLoop, DeviceProber, DriverMatchTable, DriverOrchestrator, PlatformBusEnumerator,
    SliceBusEnumerator,
};
use os_svc_governance::{
    DeviceClassPolicyRule, DevicePolicyAdmission, default_fw_platform_policy_rule,
};

#[derive(Default)]
struct LoopProcControl {
    next_slot: u16,
    spawns: usize,
    binds: usize,
    teardowns: usize,
}

impl ProcControlPort for LoopProcControl {
    fn spawn_process(&mut self, req: &ProcSpawnRequestV2) -> Result<GenHandle, KernelErrorCode> {
        req.validate()?;
        self.next_slot = self.next_slot.saturating_add(1);
        self.spawns += 1;
        Ok(GenHandle::new(self.next_slot, 1))
    }

    fn bind_channel(
        &mut self,
        _proc_handle: GenHandle,
        desc: &ServiceChannelDescV2,
    ) -> Result<(), KernelErrorCode> {
        desc.validate()?;
        self.binds += 1;
        Ok(())
    }

    fn teardown_cascade(
        &mut self,
        proc_handle: GenHandle,
        exit_code: i32,
    ) -> Result<ProcExitNotifyV2, KernelErrorCode> {
        self.teardowns += 1;
        Ok(ProcExitNotifyV2 {
            pid: proc_handle.slot,
            generation: proc_handle.generation,
            exit_code,
            drivers_quarantined: 1,
            accel_quarantined: 1,
            threads_drained: 1,
            ..ProcExitNotifyV2::default()
        })
    }
}

/// Third-party external driver class manager proving ZERO kernel/devmgr edits are needed
/// to add future Net / Display / Input / USB / CXL classes!
struct ExternalCustomClassManager {
    class_id: DriverClassId,
    bound: usize,
    faulted: usize,
}

impl DriverClassManagerPort for ExternalCustomClassManager {
    fn class_id(&self) -> DriverClassId {
        self.class_id
    }

    fn build_bind_plan(
        &mut self,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        Ok(DriverBindPlanV2 {
            device_uid: dev.device_uid,
            rule_id: rule.rule_id,
            class_id: self.class_id.0,
            placement_class: TaskPlacementClass::InteractiveForeground as u8,
            requested_pasid_flag: 0,
            domain_id: 9000 + dev.device_uid,
            service_id: 9500 + dev.device_uid,
            irq_line: dev.irq_hint,
            requested_dma_bytes: 4 * 1024 * 1024,
            bar0_phys: dev.bar0_phys,
            bar0_len: u64::from(dev.bar0_len).max(4096),
            requested_pasid: 0,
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
        self.bound += 1;
        Ok(())
    }

    fn on_fault_or_unplug(
        &mut self,
        _device_uid: u32,
        _reason: u16,
    ) -> Result<(), KernelErrorCode> {
        self.faulted += 1;
        Ok(())
    }
}

#[test]
fn cpl3_zero_heap_block_domain_rejects_unmapped_and_revoked_dma_windows() {
    let Ok(mut drv) =
        IsolatedBlockDomain::<16>::new(DriverClassId::BLOCK, 1, IommuDomainId(3), 4096, 1024)
    else {
        std::process::exit(101);
    };
    assert_eq!(drv.grant_dma_window(0x10_0000, 8192, true), Ok(()));
    assert_eq!(drv.dma_window_count(), 1);
    let ok_req = DriverBlockIoReq {
        lba: 0,
        block_count: 2,
        dma_iova: 0x10_0000,
        len_bytes: 8192,
        is_write: false,
        fua_flush: true,
    };
    assert_eq!(drv.submit_block_io(&ok_req), Ok(1));
    assert_eq!(drv.stats(), (1, 1));

    // Unmapped DMA target fails closed.
    let bad_req = DriverBlockIoReq {
        dma_iova: 0x20_0000,
        ..ok_req
    };
    assert_eq!(
        drv.submit_block_io(&bad_req),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Revoking DMA window immediately blocks subsequent I/O.
    assert_eq!(drv.revoke_dma_window(0x10_0000), Ok(()));
    assert_eq!(
        drv.submit_block_io(&ok_req),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[test]
fn full_four_domain_three_builtin_and_external_driver_loops_close_cleanly() {
    let custom_bus = BusKind(BUS_KIND_EXT_BASE + 1);
    let custom_class = DriverClassId(DRV_CLASS_EXT_BASE + 1);

    // 1. Register declarative rules for Block, Accel, FirmwarePlatform, and External Custom (0 hardcoding!).
    let mut rules = DriverMatchTable::<64>::new();
    for r in default_block_match_rules(0xB10C_0001) {
        assert!(rules.register_rule(r).is_ok());
    }
    for r in default_accel_match_rules(0xACCE_0001) {
        assert!(rules.register_rule(r).is_ok());
    }
    for r in default_fw_platform_match_rules(0xF00D_0001) {
        assert!(rules.register_rule(r).is_ok());
    }
    let custom_rule = DriverMatchRuleV2 {
        rule_id: 9001,
        class_id: custom_class.0,
        bus_kind: custom_bus.0,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_COMPAT_HASH,
        compat_hash: 0xDEAD_BEEF_CAFE_0001,
        driver_image_hash_prefix: 0xC057_0001,
        priority: 80,
        max_dma_budget_mb: 16,
        service_id_hint: 9500,
        ..DriverMatchRuleV2::empty()
    }
    .seal();
    assert!(rules.register_rule(custom_rule).is_ok());

    // 2. Governance policy admits Block, Accel (PASID), FirmwarePlatform (0 MB DMA), and Custom.
    let mut gov = DevicePolicyAdmission::<16>::new(1);
    assert!(
        gov.add_rule(DeviceClassPolicyRule {
            active: true,
            bus_kind: BusKind(0),
            class_id: DriverClassId::BLOCK,
            require_acs: false,
            allow_dma: true,
            allow_pasid: false,
            max_dma_mb: 64,
            required_image_hash_prefix: 0xB10C_0001,
        })
        .is_ok()
    );
    assert!(
        gov.add_rule(DeviceClassPolicyRule {
            active: true,
            bus_kind: BusKind::PCIE_ECAM,
            class_id: DriverClassId::ACCEL,
            require_acs: true,
            allow_dma: true,
            allow_pasid: true,
            max_dma_mb: 512,
            required_image_hash_prefix: 0xACCE_0001,
        })
        .is_ok()
    );
    assert!(
        gov.add_rule(default_fw_platform_policy_rule(0xF00D_0001))
            .is_ok()
    );
    assert!(
        gov.add_rule(DeviceClassPolicyRule {
            active: true,
            bus_kind: custom_bus,
            class_id: custom_class,
            require_acs: false,
            allow_dma: true,
            allow_pasid: false,
            max_dma_mb: 16,
            required_image_hash_prefix: 0xC057_0001,
        })
        .is_ok()
    );

    // 3. Hardware & firmware descriptors across 4 buses (PCIe, VirtIO-MMIO, FirmwareTable, Custom).
    let nvme_dev = DeviceDescV2 {
        device_uid: 10,
        bus_kind: BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: 0x0010,
        class_code: PCI_SPEC_CLASS_MASS_STORAGE,
        subclass: PCI_SPEC_SUBCLASS_NVME,
        prog_if: PCI_SPEC_PROGIF_NVME,
        bar_count: 1,
        bar0_phys: 0xFEB0_0000,
        bar0_len: 4096,
        irq_hint: 32,
        acs_group_id: 1,
        flags: SVC_DEV_FLAG_ACS_ISOLATED | SVC_DEV_FLAG_IOMMU_PROTECTED,
        ..DeviceDescV2::empty()
    }
    .seal();
    let accel_dev = DeviceDescV2 {
        device_uid: 11,
        bus_kind: BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: 0x0020,
        class_code: PCI_SPEC_CLASS_PROCESSING_ACCEL,
        bar_count: 1,
        bar0_phys: 0xFEC0_0000,
        bar0_len: 4096,
        irq_hint: 33,
        acs_group_id: 2,
        flags: SVC_DEV_FLAG_ACS_ISOLATED | SVC_DEV_FLAG_IOMMU_PROTECTED,
        ..DeviceDescV2::empty()
    }
    .seal();
    let virtio_blk_dev = DeviceDescV2 {
        device_uid: 12,
        bus_kind: BUS_KIND_VIRTIO_MMIO,
        bus_addr_bdf: 0x0100,
        compat_hash: SVC_COMPAT_VIRTIO_BLK,
        bar_count: 1,
        bar0_phys: 0xFED0_0000,
        bar0_len: 4096,
        irq_hint: 34,
        ..DeviceDescV2::empty()
    }
    .seal();
    let tpm_fw_node = FirmwareNodeDescV2 {
        node_uid: 14,
        node_kind: SVC_FW_NODE_TPM2_TIS,
        acpi_sig: *ACPI_SIG_TPM2,
        compat_hash: SVC_COMPAT_TPM2_TIS,
        reg_base_phys: 0xFED4_0000,
        reg_len: 0x5000,
        ..FirmwareNodeDescV2::empty()
    }
    .seal();
    let fw_dev = tpm_fw_node.to_device_desc();
    let ext_dev = DeviceDescV2 {
        device_uid: 13,
        bus_kind: custom_bus.0,
        bus_addr_bdf: 0x0200,
        compat_hash: 0xDEAD_BEEF_CAFE_0001,
        bar_count: 1,
        bar0_phys: 0xFEE0_0000,
        bar0_len: 4096,
        ..DeviceDescV2::empty()
    }
    .seal();

    let pcie_snap = [nvme_dev, accel_dev];
    let mut pcie_enum = SliceBusEnumerator::new(BusKind::PCIE_ECAM, &pcie_snap);
    let mut virtio_enum = PlatformBusEnumerator::<4>::new(BusKind::VIRTIO_MMIO);
    assert!(virtio_enum.push_device(virtio_blk_dev).is_ok());
    let mut fw_enum = PlatformBusEnumerator::<4>::new(BusKind::FIRMWARE_TABLE);
    assert!(fw_enum.push_device(fw_dev).is_ok());
    let mut ext_enum = PlatformBusEnumerator::<4>::new(custom_bus);
    assert!(ext_enum.push_device(ext_dev).is_ok());

    let mut block_mgr = BlockClassManager::<8>::new();
    let mut accel_mgr = AccelClassManager::<8>::new();
    let mut fw_mgr = PlatformClassManager::<8>::new();
    let mut ext_mgr = ExternalCustomClassManager {
        class_id: custom_class,
        bound: 0,
        faulted: 0,
    };
    let mut prober = DeviceProber::<32>::new();
    let mut orch = DriverOrchestrator::<32>::new(1);
    let mut dev_loop = DevMgrLoop::new();
    let mut proc_ctrl = LoopProcControl::default();

    // 4. Single DevMgrLoop tick discovers all 5 devices across 4 buses -> matches -> admits -> binds!
    let mut buses: [&mut dyn BusEnumeratorPort; 4] = [
        &mut pcie_enum,
        &mut virtio_enum,
        &mut fw_enum,
        &mut ext_enum,
    ];
    let mut mgrs: [&mut dyn DriverClassManagerPort; 4] =
        [&mut block_mgr, &mut accel_mgr, &mut fw_mgr, &mut ext_mgr];
    let rep = dev_loop.step_tick::<32, 64, 8, 8, _, _>(
        &mut prober,
        &mut orch,
        &rules,
        &mut buses,
        &mut mgrs,
        None,
        None,
        &mut gov,
        &mut proc_ctrl,
        &[],
        &[],
    );
    assert!(rep.is_ok());
    if let Ok(r) = rep {
        assert_eq!(r.discovered, 5);
        assert_eq!(r.bindings_started, 5);
        assert_eq!(r.brought_online, 0);
        assert_eq!(r.quarantined, 0);
    }
    // Deliver first driver heartbeats for all 5 bound domains -> promotes Binding -> Online!
    let mut hbs = [HeartbeatFrameV2::new(1, 1, DRV_LOOP_RUNNING, 1, 0, 0, 1); 5];
    let mut hb_n = 0usize;
    for uid in [10u32, 11, 12, 13, 14] {
        if let Some(dom) = orch
            .record(uid)
            .and_then(|r| r.bind_plan)
            .map(|p| p.domain_id)
        {
            hbs[hb_n] = HeartbeatFrameV2::new(dom, 1, DRV_LOOP_RUNNING, 1, 0, 0, 2);
            hb_n += 1;
        }
    }
    let rep_online = dev_loop.step_tick::<32, 64, 8, 8, _, _>(
        &mut prober,
        &mut orch,
        &rules,
        &mut buses,
        &mut mgrs,
        None,
        None,
        &mut gov,
        &mut proc_ctrl,
        &hbs[..hb_n],
        &[],
    );
    assert_eq!(rep_online.map(|r| r.brought_online), Ok(5));
    assert_eq!(block_mgr.bound_count(), 2);
    assert_eq!(accel_mgr.bound_count(), 1);
    assert_eq!(fw_mgr.bound_count(), 1);
    assert_eq!(ext_mgr.bound, 1);
    assert_eq!(proc_ctrl.spawns, 5);

    // 5. Fault quarantine -> HalfOpen auto-rebind on NVMe device (uid=10).
    {
        let mut mgrs2: [&mut dyn DriverClassManagerPort; 4] =
            [&mut block_mgr, &mut accel_mgr, &mut fw_mgr, &mut ext_mgr];
        assert_eq!(
            orch.on_driver_fault(10, 0x001D, &mut mgrs2, &mut proc_ctrl),
            Ok(DeviceLifecycleState::Quarantined)
        );
    }
    assert_eq!(proc_ctrl.teardowns, 1);
    assert_eq!(block_mgr.bound_count(), 1);

    let mut buses2: [&mut dyn BusEnumeratorPort; 4] = [
        &mut pcie_enum,
        &mut virtio_enum,
        &mut fw_enum,
        &mut ext_enum,
    ];
    let mut mgrs3: [&mut dyn DriverClassManagerPort; 4] =
        [&mut block_mgr, &mut accel_mgr, &mut fw_mgr, &mut ext_mgr];
    let rebind_rep = dev_loop.step_tick::<32, 64, 8, 8, _, _>(
        &mut prober,
        &mut orch,
        &rules,
        &mut buses2,
        &mut mgrs3,
        None,
        None,
        &mut gov,
        &mut proc_ctrl,
        &[],
        &[10],
    );
    assert!(rebind_rep.is_ok());
    if let Ok(r) = rebind_rep {
        assert_eq!(r.rebinds_triggered, 1);
        assert_eq!(r.bindings_started, 1);
    }
    assert_eq!(block_mgr.bound_count(), 2);

    // 6. Exercise ALL THREE specialized CPL3 DriverDomainLoops (Block, Accel, FirmwarePlatform)!
    let Ok(mut blk_dom) =
        IsolatedBlockDomain::<16>::new(DriverClassId::BLOCK, 10, IommuDomainId(1), 4096, 1024)
    else {
        return;
    };
    assert!(blk_dom.grant_dma_window(0x10_0000, 8192, true).is_ok());
    let mut blk_host = BlockDriverHost::<16>::new(blk_dom);
    blk_host.set_poll_spins_budget(2);
    let mut blk_loop = DriverDomainLoop::new(510, 1, DriverTickBudget::default());
    assert!(blk_loop.arm_and_start().is_ok());
    let req = DriverBlockIoReq {
        lba: 0,
        block_count: 1,
        dma_iova: 0x10_0000,
        len_bytes: 4096,
        is_write: true,
        fua_flush: true,
    };
    assert!(blk_host.enqueue_io(1, req).is_ok());
    assert_eq!(
        blk_loop
            .step_tick(&mut blk_host, 10)
            .map(|r| r.completions_harvested),
        Ok(1)
    );
    // Cold-start wakes via IRQ, then hot burst switches to zero-IRQ adaptive short-poll!
    assert_eq!(blk_host.irq_acks_issued(), 1);
    assert!(blk_host.enqueue_io(1, req).is_ok());
    assert_eq!(
        blk_loop
            .step_tick(&mut blk_host, 11)
            .map(|r| r.completions_harvested),
        Ok(1)
    );
    assert_eq!(blk_host.irq_acks_issued(), 1);
    assert_eq!(blk_host.poll_completions(), 1);
    assert!(blk_host.last_heartbeat().is_some());

    // AccelDriverHost: submit batch -> 0-syscall doorbell -> TDR timeout triggers atomic fence poison!
    let fence = TimelineFenceV2::new(11, 811, 1);
    let mut acc_host = AccelDriverHost::<16>::new(&fence, 16 * 1024 * 1024);
    acc_host.set_tdr_timeout_ticks(5);
    let mut acc_loop = DriverDomainLoop::new(811, 1, DriverTickBudget::default());
    assert!(acc_loop.arm_and_start().is_ok());
    assert!(
        acc_host
            .enqueue_job(AccelJobReq {
                revocation_epoch: 1,
                vram_bytes: 4096,
                submit_tick: 1,
            })
            .is_ok()
    );
    assert!(acc_loop.step_tick(&mut acc_host, 2).is_ok());
    assert_eq!(acc_host.doorbell_kicks(), 1);
    assert!(!fence.is_poisoned());
    assert_eq!(
        acc_loop.step_tick(&mut acc_host, 7),
        Err(KernelErrorCode::Overrun)
    );
    assert!(fence.is_poisoned());
    assert_eq!(acc_loop.state(), DriverLoopState::Faulted);
    acc_host.push_control(DriverControlCmd::None);

    // PlatformDriverHost: thermal alert + TPM2 quote proxy + fail-closed HotUnplug quarantine!
    let mut fw_host = PlatformDriverHost::<16>::new(85_000, 64 * 1024);
    let mut fw_loop = DriverDomainLoop::new(1014, 1, DriverTickBudget::default());
    assert!(fw_loop.arm_and_start().is_ok());
    assert!(
        fw_host
            .enqueue_req(FirmwarePlatformReq {
                revocation_epoch: 1,
                op: PlatformOpId::READ_THERMAL_TELEMETRY,
                sample_value: 92_000,
                payload_bytes: 0,
            })
            .is_ok()
    );
    assert!(
        fw_host
            .enqueue_req(FirmwarePlatformReq {
                revocation_epoch: 1,
                op: PlatformOpId::TPM2_QUOTE_PROXY,
                sample_value: 0,
                payload_bytes: 256,
            })
            .is_ok()
    );
    assert_eq!(
        fw_loop.step_tick(&mut fw_host, 20).map(|r| r.sqes_accepted),
        Ok(2)
    );
    assert_eq!(fw_host.thermal_alerts(), 1);
    assert_eq!(fw_host.tpm_quotes_proxied(), 1);
    fw_host.push_control(DriverControlCmd::HotUnplug);
    assert!(matches!(
        fw_loop.step_tick(&mut fw_host, 21),
        Ok(r) if r.state == DriverLoopState::Stopped && r.should_park
    ));
    assert!(fw_host.is_quarantined());
    assert_eq!(fw_loop.state(), DriverLoopState::Stopped);
    assert_eq!(
        fw_host.enqueue_req(FirmwarePlatformReq {
            revocation_epoch: 1,
            op: PlatformOpId::READ_SMBIOS_INVENTORY,
            sample_value: 0,
            payload_bytes: 0,
        }),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[test]
fn accel_concurrent_bind_plans_reserve_unique_pasids_and_block_quarantine_is_explicit() {
    use os_abi::arch_port::IommuDomainId;
    use os_abi::driver_loop::DriverHostPort;

    let mut mgr = AccelClassManager::<8>::new();
    let rule = default_accel_match_rules(0xACCE_0001)[0];
    let dev_a = DeviceDescV2 {
        device_uid: 101,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_code: PCI_SPEC_CLASS_PROCESSING_ACCEL,
        bar0_phys: 0xFEC0_0000,
        bar0_len: 4096,
        flags: SVC_DEV_FLAG_ACS_ISOLATED,
        ..DeviceDescV2::empty()
    }
    .seal();
    let dev_b = DeviceDescV2 {
        device_uid: 102,
        ..dev_a
    }
    .seal();
    let Ok(plan_a1) = mgr.build_bind_plan(&dev_a, &rule) else {
        std::process::exit(101);
    };
    let Ok(plan_b) = mgr.build_bind_plan(&dev_b, &rule) else {
        std::process::exit(101);
    };
    let Ok(plan_a2) = mgr.build_bind_plan(&dev_a, &rule) else {
        std::process::exit(101);
    };
    assert_ne!(plan_a1.requested_pasid, plan_b.requested_pasid);
    assert_eq!(plan_a1.requested_pasid, plan_a2.requested_pasid);

    let Ok(mut dom) =
        IsolatedBlockDomain::<4>::new(DriverClassId::BLOCK, 50, IommuDomainId(1), 512, 1024)
    else {
        std::process::exit(101);
    };
    assert!(dom.grant_dma_window(0x10_0000, 4096, true).is_ok());
    let mut host = BlockDriverHost::<8, 4>::new(dom);
    // Fresh unstarted host is NOT quarantined!
    assert!(!host.health_snapshot().quarantined);
    assert!(
        host.enqueue_io(
            1,
            DriverBlockIoReq {
                lba: 0,
                block_count: 1,
                dma_iova: 0x10_0000,
                len_bytes: 512,
                is_write: false,
                fua_flush: false,
            },
        )
        .is_ok()
    );
    assert_eq!(host.intake_and_submit(4, 1), Ok(1));
    assert_eq!(host.harvest_completions(10), Ok(1));
    // After completions + explicit fault quarantine, quarantined MUST be true and submit denied!
    host.abort_and_quarantine(9);
    assert!(host.health_snapshot().quarantined);
    assert_eq!(
        host.intake_and_submit(4, 1),
        Err(KernelErrorCode::PermissionDenied)
    );
}
