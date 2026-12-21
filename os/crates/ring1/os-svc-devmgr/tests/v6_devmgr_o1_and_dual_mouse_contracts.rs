//! Stage V4 DevMgr O(1) `uid_lut`, `pending_bind_mask`, `topology_epoch` composite skip,
//! and dual USB-HID mouse discovery/hot-unplug regression contracts.

use os_abi::bitset_pool::GenHandle;
use os_abi::constants::{
    BUS_KIND_ACPI_PLATFORM, BUS_KIND_USB_XHCI_HID, DRV_CLASS_INPUT, PCI_SPEC_CLASS_INPUT,
};
use os_abi::device_abi::{
    BusKind, DeviceAdmissionPort, DeviceDescV2, DeviceLifecycleState, DriverClassId,
    DriverClassManagerPort,
};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{
    DeviceAdmissionReqV2, DeviceAdmissionVerdictV2, HeartbeatFrameV2, ProcControlPort,
    ProcExitNotifyV2, ProcSpawnRequestV2,
};
use os_abi::service_channel::ServiceChannelDescV2;
use os_drv_input::{InputClassManager, default_multi_input_match_rules};
use os_svc_devmgr::{
    CompositeBindTable, CompositeDeviceSpec, CompositeParentReq, DevMgrLoop, DeviceProber,
    DriverMatchTable, DriverOrchestrator, PlatformBusEnumerator,
};

struct AllowGov;
impl DeviceAdmissionPort for AllowGov {
    fn evaluate_device_admission(
        &mut self,
        req: &DeviceAdmissionReqV2,
    ) -> Result<DeviceAdmissionVerdictV2, KernelErrorCode> {
        Ok(DeviceAdmissionVerdictV2 {
            admitted: 1,
            device_uid: req.device_uid,
            policy_epoch: req.policy_epoch,
            ..DeviceAdmissionVerdictV2::empty()
        }
        .seal())
    }
}

struct MockProc(u16);
impl ProcControlPort for MockProc {
    fn spawn_process(&mut self, _req: &ProcSpawnRequestV2) -> Result<GenHandle, KernelErrorCode> {
        self.0 += 1;
        Ok(GenHandle::new(self.0, 1))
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
        _: GenHandle,
        _: i32,
    ) -> Result<ProcExitNotifyV2, KernelErrorCode> {
        Ok(ProcExitNotifyV2::default())
    }
}

#[test]
fn devmgr_o1_lut_pending_mask_composite_epoch_skip_and_dual_usb_mice() {
    let mut usb_bus: PlatformBusEnumerator<8> = PlatformBusEnumerator::new(BusKind::USB_XHCI_HID);
    let m1 = DeviceDescV2 {
        device_uid: 0x1001,
        bus_kind: BUS_KIND_USB_XHCI_HID,
        class_code: 0x03,
        ..DeviceDescV2::empty()
    }
    .seal();
    let m2 = DeviceDescV2 {
        device_uid: 0x1002,
        bus_kind: BUS_KIND_USB_XHCI_HID,
        class_code: 0x03,
        ..DeviceDescV2::empty()
    }
    .seal();
    assert!(usb_bus.push_device(m1).is_ok());
    assert!(usb_bus.push_device(m2).is_ok());

    let mut acpi_bus: PlatformBusEnumerator<4> = PlatformBusEnumerator::new(BusKind::ACPI_PLATFORM);
    let ps2_m = DeviceDescV2 {
        device_uid: 0x2001,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        class_code: PCI_SPEC_CLASS_INPUT,
        subclass: 0x02,
        ..DeviceDescV2::empty()
    }
    .seal();
    assert!(acpi_bus.push_device(ps2_m).is_ok());

    let mut rules: DriverMatchTable<8> = DriverMatchTable::new();
    for r in default_multi_input_match_rules(0xAA55_1234_5678_9000) {
        assert!(rules.register_rule(r).is_ok());
    }
    let mut comp: CompositeBindTable<4> = CompositeBindTable::new();
    let mut cspec = CompositeDeviceSpec::empty();
    cspec.composite_id = 7;
    cspec.target_class_id = DriverClassId::INPUT;
    cspec.parent_count = 2;
    cspec.parents[0] = CompositeParentReq {
        required_rule_id: 5004,
        required_class_id: DriverClassId(DRV_CLASS_INPUT),
        required_bus_kind: BUS_KIND_USB_XHCI_HID,
    };
    cspec.parents[1] = CompositeParentReq {
        required_rule_id: 5003,
        required_class_id: DriverClassId(DRV_CLASS_INPUT),
        required_bus_kind: BUS_KIND_ACPI_PLATFORM,
    };
    assert!(comp.register_spec(cspec).is_ok());

    let mut prober: DeviceProber<16> = DeviceProber::new();
    let mut orch: DriverOrchestrator<16> = DriverOrchestrator::new(1);
    let mut input_mgr = InputClassManager::<8>::new();
    let mut gov = AllowGov;
    let mut pm = MockProc(0);
    let mut dl = DevMgrLoop::new();

    // Tick 1: discovers & binds BOTH USB-HID mice, evaluates composite once, drains pending_bind_mask -> 0!
    let rep1 = dl
        .step_tick(
            &mut prober,
            &mut orch,
            &rules,
            &mut [&mut usb_bus, &mut acpi_bus],
            &mut [&mut input_mgr as &mut dyn DriverClassManagerPort],
            None::<&os_svc_devmgr::ClassManagerRegistry<4>>,
            Some(&comp),
            &mut gov,
            &mut pm,
            &[],
            &[],
        )
        .unwrap_or_default();
    assert_eq!(rep1.discovered, 3);
    assert_eq!(rep1.bindings_started, 3);
    assert_eq!(rep1.composites_resolved, 1);
    assert_eq!(orch.pending_bind_mask(), 0);
    assert_eq!(input_mgr.bound_count(), 3);

    // Promote both mice to Online via heartbeats.
    let d1 = orch
        .record(0x1001)
        .and_then(|r| r.bind_plan)
        .map_or(0, |p| p.domain_id);
    let d2 = orch
        .record(0x1002)
        .and_then(|r| r.bind_plan)
        .map_or(0, |p| p.domain_id);
    let hb1 = HeartbeatFrameV2::new(d1, 1, 2, 1, 0, 0, 10);
    let hb2 = HeartbeatFrameV2::new(d2, 1, 2, 1, 0, 0, 10);
    let rep2 = dl
        .step_tick(
            &mut prober,
            &mut orch,
            &rules,
            &mut [&mut usb_bus],
            &mut [&mut input_mgr as &mut dyn DriverClassManagerPort],
            None::<&os_svc_devmgr::ClassManagerRegistry<4>>,
            Some(&comp),
            &mut gov,
            &mut pm,
            &[hb1, hb2],
            &[],
        )
        .unwrap_or_default();
    assert_eq!(rep2.brought_online, 2);
    assert_eq!(
        orch.record(0x1001).map(|r| r.state),
        Some(DeviceLifecycleState::Online)
    );
    assert_eq!(
        orch.record(0x1002).map(|r| r.state),
        Some(DeviceLifecycleState::Online)
    );

    // Tick 3 (idle unchanged topology): O(1) epoch skip, 0 composite re-evaluation, should_park == true!
    let rep3 = dl
        .step_tick(
            &mut prober,
            &mut orch,
            &rules,
            &mut [&mut usb_bus],
            &mut [&mut input_mgr as &mut dyn DriverClassManagerPort],
            None::<&os_svc_devmgr::ClassManagerRegistry<4>>,
            Some(&comp),
            &mut gov,
            &mut pm,
            &[],
            &[],
        )
        .unwrap_or_default();
    assert_eq!(rep3.composites_resolved, 0);
    assert!(rep3.should_park);
    assert!(prober.epoch_skips() >= 1);

    // Hot-unplug Mouse #2 -> O(1) LUT rebuild leaves Mouse #1 intact and online!
    assert!(usb_bus.remove_device(0x1002).is_ok());
    let rep4 = dl
        .step_tick(
            &mut prober,
            &mut orch,
            &rules,
            &mut [&mut usb_bus],
            &mut [&mut input_mgr as &mut dyn DriverClassManagerPort],
            None::<&os_svc_devmgr::ClassManagerRegistry<4>>,
            Some(&comp),
            &mut gov,
            &mut pm,
            &[],
            &[],
        )
        .unwrap_or_default();
    assert_eq!(rep4.hot_unplugged, 1);
    assert!(orch.record(0x1002).is_none());
    assert_eq!(
        orch.record(0x1001).map(|r| r.state),
        Some(DeviceLifecycleState::Online)
    );
    assert_eq!(input_mgr.bound_count(), 2);
}
