//! Contracts for Ring 1 `DriverOrchestrator` SoA bitmasks, power states (`D0Active`/`D3Suspended`),
//! parent-child cascade hot-unplug, and `ClassManagerRegistry`.

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    BUS_KIND_PCIE_ECAM, DRV_CLASS_BLOCK, DRV_CLASS_EXT_BASE, SVC_MATCH_BUS, SVC_MATCH_VENDOR,
};
use os_abi::device_abi::{
    DeviceAdmissionPort, DeviceDescV2, DeviceLifecycleState, DriverBindPlanV2, DriverClassId,
    DriverClassManagerPort, DriverMatchRuleV2,
};
use os_abi::driver_ports::DeviceAdmissionVerdictV2;
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{
    DeviceAdmissionReqV2, ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2,
};
use os_abi::service_channel::ServiceChannelDescV2;
use os_svc_devmgr::{
    ClassManagerMeta, ClassManagerRegistry, DevicePowerState, DriverMatchTable, DriverOrchestrator,
};

struct AllowGov;
impl DeviceAdmissionPort for AllowGov {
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

struct StubProcCtrl {
    next_slot: u16,
    teardowns: usize,
}
impl ProcControlPort for StubProcCtrl {
    fn spawn_process(&mut self, _req: &ProcSpawnRequestV2) -> Result<GenHandle, KernelErrorCode> {
        self.next_slot += 1;
        Ok(GenHandle::new(self.next_slot, 1))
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
        self.teardowns += 1;
        Ok(ProcExitNotifyV2 {
            exit_code,
            ..ProcExitNotifyV2::default()
        })
    }
}

struct StubBlockMgr {
    unplug_events: usize,
}
impl DriverClassManagerPort for StubBlockMgr {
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
            service_id: 200 + dev.device_uid,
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
        self.unplug_events += 1;
        Ok(())
    }
}

#[test]
fn devmgr_power_states_parent_child_cascade_unplug_and_class_registry() {
    let mut reg = ClassManagerRegistry::<8>::new();
    assert!(
        reg.register(ClassManagerMeta {
            class_id: DriverClassId(DRV_CLASS_EXT_BASE + 1),
            owner_domain_id: 30,
            service_id: 300,
            flags: 0,
            bound_devices: 0,
        })
        .is_ok()
    );
    assert_eq!(
        reg.register(ClassManagerMeta {
            class_id: DriverClassId(DRV_CLASS_EXT_BASE + 1),
            owner_domain_id: 31,
            service_id: 301,
            flags: 0,
            bound_devices: 0,
        }),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert_eq!(reg.len(), 1);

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
    assert!(rules.register_rule(rule).is_ok());

    let mut orch = DriverOrchestrator::<16>::new(1);
    let parent = DeviceDescV2 {
        device_uid: 100,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: 0x1AF4,
        ..DeviceDescV2::empty()
    }
    .seal();
    let child_a = DeviceDescV2 {
        device_uid: 101,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: 0x1AF4,
        ..DeviceDescV2::empty()
    }
    .seal();
    let child_b = DeviceDescV2 {
        device_uid: 102,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: 0x1AF4,
        ..DeviceDescV2::empty()
    }
    .seal();

    let s0 = orch.on_discovered(parent).ok().unwrap_or(99);
    let s1 = orch
        .on_discovered_with_parent(child_a, 100)
        .ok()
        .unwrap_or(99);
    let s2 = orch
        .on_discovered_with_parent(child_b, 101)
        .ok()
        .unwrap_or(99);

    let mut gov = AllowGov;
    let mut pc = StubProcCtrl {
        next_slot: 0,
        teardowns: 0,
    };
    let mut blk = StubBlockMgr { unplug_events: 0 };
    for slot in [s0, s1, s2] {
        let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut blk];
        assert_eq!(
            orch.drive_slot_toward_online(slot, &rules, &mut gov, &mut mgrs, &mut pc),
            Ok(DeviceLifecycleState::Binding)
        );
    }
    // Promote Binding -> Online strictly via validated driver HeartbeatFrameV2!
    let hb = os_abi::procmgr_abi::HeartbeatFrameV2::new(20, 1, 2, 1, 0, 0, 10);
    assert_eq!(orch.on_driver_heartbeat(&hb), Ok(3));
    assert_eq!(orch.stats().online, 3);

    // Power suspend & resume on child_a.
    assert_eq!(orch.suspend_device(101), Ok(DevicePowerState::D3Suspended));
    assert_eq!(orch.stats().suspended, 1);
    assert_eq!(orch.power_state(101), Some(DevicePowerState::D3Suspended));
    assert_eq!(orch.resume_device(101), Ok(DevicePowerState::D0Active));
    assert_eq!(orch.stats().suspended, 0);

    // Hot-unplug parent (100) cascades leaves-first to child_b (102) -> child_a (101) -> parent (100).
    let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut blk];
    assert_eq!(orch.on_hot_unplug_cascade(100, &mut mgrs, &mut pc), Ok(3));
    assert_eq!(orch.live_count(), 0);
    assert_eq!(orch.stats().online, 0);
    assert_eq!(pc.teardowns, 3);
    assert_eq!(blk.unplug_events, 3);
}

#[test]
fn w4a_devmgr_ipc_proxy_parent_uid_heartbeat_and_dynamic_tree_labels() {
    use os_abi::constants::{BUS_KIND_EXT_BASE, SVC_MATCH_BUS};
    use os_abi::device_abi::{BusEnumeratorPort, BusKind};
    use os_abi::driver_ports::DriverIdAllocator;
    use os_abi::idl::IdlCellV2;
    use os_abi::procmgr_abi::HeartbeatFrameV2;
    use os_abi::thread_abi::TaskPlacementClass;
    use os_svc_devmgr::{
        ClassManagerIpcTransport, CompositeBindTable, DevMgrLoop, DeviceProber,
        IpcClassManagerProxy, export_device_tree_table,
    };

    const EXT_BUS: BusKind = BusKind(BUS_KIND_EXT_BASE + 9);
    const EXT_CLASS: DriverClassId = DriverClassId(DRV_CLASS_EXT_BASE + 9);

    struct ExtBus {
        devs: [DeviceDescV2; 2],
        count: usize,
        epoch: u64,
    }
    impl BusEnumeratorPort for ExtBus {
        fn bus_kind(&self) -> BusKind {
            EXT_BUS
        }
        fn display_name(&self) -> &'static str {
            "CXL-FABRIC"
        }
        fn current_epoch(&self) -> u64 {
            self.epoch
        }
        fn enumerate(&mut self, out: &mut [DeviceDescV2]) -> Result<usize, KernelErrorCode> {
            let n = self.count.min(out.len());
            out[..n].copy_from_slice(&self.devs[..n]);
            Ok(n)
        }
    }

    struct MockIpc {
        alloc: DriverIdAllocator,
        bound_channels: usize,
        last_channel_flags: u16,
        unplugs: usize,
    }
    impl ClassManagerIpcTransport for MockIpc {
        fn rpc_build_bind_plan(
            &mut self,
            _ep: u32,
            dev: &DeviceDescV2,
            rule: &DriverMatchRuleV2,
        ) -> Result<DriverBindPlanV2, KernelErrorCode> {
            Ok(DriverBindPlanV2 {
                device_uid: dev.device_uid,
                rule_id: rule.rule_id,
                class_id: EXT_CLASS.0,
                placement_class: TaskPlacementClass::BackgroundMaintenance as u8,
                domain_id: self.alloc.alloc_domain_id()?,
                service_id: self.alloc.alloc_service_id()?,
                requested_dma_bytes: 0,
                ..DriverBindPlanV2::empty()
            }
            .seal())
        }
        fn rpc_on_bound(
            &mut self,
            _ep: u32,
            _uid: u32,
            _ph: GenHandle,
            ch: ServiceChannelDescV2,
        ) -> Result<(), KernelErrorCode> {
            self.bound_channels += 1;
            self.last_channel_flags = ch.flags;
            Ok(())
        }
        fn rpc_on_fault_or_unplug(
            &mut self,
            _ep: u32,
            _uid: u32,
            _reason: u16,
        ) -> Result<(), KernelErrorCode> {
            self.unplugs += 1;
            Ok(())
        }
    }

    let parent = DeviceDescV2 {
        device_uid: 500,
        parent_uid: 0,
        bus_kind: EXT_BUS.0,
        ..DeviceDescV2::empty()
    }
    .seal();
    let child = DeviceDescV2 {
        device_uid: 501,
        parent_uid: 500,
        bus_kind: EXT_BUS.0,
        ..DeviceDescV2::empty()
    }
    .seal();

    let mut bus = ExtBus {
        devs: [parent, child],
        count: 2,
        epoch: 1,
    };
    let mut ipc = MockIpc {
        alloc: DriverIdAllocator::new(9000, 600, 700),
        bound_channels: 0,
        last_channel_flags: u16::MAX,
        unplugs: 0,
    };
    let mut proxy = IpcClassManagerProxy::new(EXT_CLASS, "CXL-MEM", 7, &mut ipc);

    let mut rules: DriverMatchTable<4> = DriverMatchTable::new();
    let rule = DriverMatchRuleV2 {
        rule_id: 9001,
        class_id: EXT_CLASS.0,
        bus_kind: EXT_BUS.0,
        match_mask: SVC_MATCH_BUS,
        driver_image_hash_prefix: 0xDEAD_BEEF,
        priority: 100,
        ..DriverMatchRuleV2::empty()
    }
    .seal();
    assert_eq!(rules.register_rule(rule), Ok(0));

    let mut reg: ClassManagerRegistry<4> = ClassManagerRegistry::new();
    let comp: CompositeBindTable<4> = CompositeBindTable::new();
    let mut prober: DeviceProber<8> = DeviceProber::new();
    let mut orch: DriverOrchestrator<8> = DriverOrchestrator::new(1);
    let mut gov = AllowGov;
    let mut pc = StubProcCtrl {
        next_slot: 0,
        teardowns: 0,
    };
    let mut lp = DevMgrLoop::new();

    // Tick 1: ClassManagerRegistry does NOT contain EXT_CLASS -> discovered only, 0 bindings!
    {
        let mut buses: [&mut dyn BusEnumeratorPort; 1] = [&mut bus];
        let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut proxy];
        let r1 = lp
            .step_tick(
                &mut prober,
                &mut orch,
                &rules,
                &mut buses,
                &mut mgrs,
                Some(&reg),
                Some(&comp),
                &mut gov,
                &mut pc,
                &[],
                &[],
            )
            .ok();
        assert_eq!(r1.map(|r| r.discovered), Some(2));
        assert_eq!(r1.map(|r| r.bindings_started), Some(0));
    }

    // Register EXT_CLASS dynamically -> Tick 2 binds both devices into Binding (0-DMA flag=0).
    assert!(
        reg.register(ClassManagerMeta {
            class_id: EXT_CLASS,
            owner_domain_id: 600,
            service_id: 700,
            flags: 0,
            bound_devices: 0,
        })
        .is_ok()
    );
    {
        let mut buses: [&mut dyn BusEnumeratorPort; 1] = [&mut bus];
        let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut proxy];
        let r2 = lp
            .step_tick(
                &mut prober,
                &mut orch,
                &rules,
                &mut buses,
                &mut mgrs,
                Some(&reg),
                Some(&comp),
                &mut gov,
                &mut pc,
                &[],
                &[],
            )
            .ok();
        assert_eq!(r2.map(|r| r.bindings_started), Some(2));
        assert_eq!(orch.stats().online, 0);
    }

    // Tick 3: Feed validated HeartbeatFrameV2 for both allocated domains -> promotes to Online.
    let d0 = orch
        .record(500)
        .and_then(|r| r.bind_plan)
        .map(|p| p.domain_id)
        .unwrap_or(0);
    let d1 = orch
        .record(501)
        .and_then(|r| r.bind_plan)
        .map(|p| p.domain_id)
        .unwrap_or(0);
    assert_ne!(d0, d1);
    let hbs = [
        HeartbeatFrameV2::new(d0, 1, 1, 1, 0, 0, 10),
        HeartbeatFrameV2::new(d1, 1, 1, 1, 0, 0, 10),
    ];
    {
        let mut buses: [&mut dyn BusEnumeratorPort; 1] = [&mut bus];
        let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut proxy];
        let r3 = lp
            .step_tick(
                &mut prober,
                &mut orch,
                &rules,
                &mut buses,
                &mut mgrs,
                Some(&reg),
                Some(&comp),
                &mut gov,
                &mut pc,
                &hbs,
                &[],
            )
            .ok();
        assert_eq!(r3.map(|r| r.brought_online), Some(2));
        assert_eq!(orch.stats().online, 2);
    }

    // Dynamic self-reported labels in export_device_tree_table (zero hardcoded bus/class matches).
    let tbl = export_device_tree_table(&orch, &[&bus], &[&proxy]);
    assert_eq!(tbl.row_count, 2);
    let r0 = tbl.row_slice(0);
    assert_eq!(r0.map(|r| r[1]), Some(IdlCellV2::text("CXL-FABRIC")));
    assert_eq!(r0.map(|r| r[2]), Some(IdlCellV2::text("CXL-MEM")));

    // Parent hot-unplug via desc.parent_uid automatically cascades child 501 too!
    {
        let mut mgrs: [&mut dyn DriverClassManagerPort; 1] = [&mut proxy];
        assert_eq!(orch.on_hot_unplug_cascade(500, &mut mgrs, &mut pc), Ok(2));
    }
    let _ = proxy;
    assert_eq!(ipc.bound_channels, 2);
    assert_eq!(ipc.last_channel_flags, 0);
    assert_eq!(ipc.unplugs, 2);
}
