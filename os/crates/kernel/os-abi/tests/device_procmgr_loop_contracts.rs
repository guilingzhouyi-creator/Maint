//! ABI v2 contracts for open device discovery, declarative driver matching,
//! process manager descriptors, FSM tables, and generic CPL3 `DriverDomainLoop`.

use os_abi::constants::*;
use os_abi::device_abi::{
    BusKind, DeviceDescV2, DeviceLifecycleState, DriverBindPlanV2, DriverClassId, DriverMatchRuleV2,
};
use os_abi::driver_loop::{
    DriverControlCmd, DriverDomainLoop, DriverHostPort, DriverLoopState, DriverTickBudget,
};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{
    DeviceAdmissionReqV2, DeviceAdmissionVerdictV2, HeartbeatFrameV2, KernelLoopTelemetryV2,
    ManagedUnitKind, ProcSpawnRequestV2,
};
use os_abi::state_machine::{CIRCUIT_FSM, DEVICE_FSM, DRIVER_LOOP_FSM};
use os_abi::thread_abi::TaskPlacementClass;

#[test]
fn open_ids_and_sealed_descriptors_validate_cleanly() {
    assert!(BusKind::PCIE_ECAM.is_valid() && !BusKind::PCIE_ECAM.is_external());
    assert!(BusKind(BUS_KIND_EXT_BASE + 1).is_external());
    assert!(DriverClassId::BLOCK.is_valid() && !DriverClassId::ACCEL.is_external());
    assert!(DriverClassId(DRV_CLASS_EXT_BASE + 7).is_external());
    assert!(ManagedUnitKind::DRIVER.is_valid());

    let dev = DeviceDescV2 {
        device_uid: 1,
        bus_kind: BUS_KIND_PCIE_ECAM,
        segment: 0,
        bus_addr_bdf: 0x0010,
        vendor_id: 0x1AF4,
        device_id: 0x1042,
        class_code: PCI_SPEC_CLASS_MASS_STORAGE,
        subclass: PCI_SPEC_SUBCLASS_NVME,
        prog_if: PCI_SPEC_PROGIF_NVME,
        flags: SVC_DEV_FLAG_ACS_ISOLATED | SVC_DEV_FLAG_IOMMU_PROTECTED,
        bar_count: 1,
        bar0_phys: 0xFEB0_0000,
        bar0_len: 4096,
        acs_group_id: 1,
        ..DeviceDescV2::default()
    }
    .seal();
    assert_eq!(dev.validate(), Ok(()));

    let mut tampered = dev;
    tampered.vendor_id ^= 1;
    assert_eq!(tampered.validate(), Err(KernelErrorCode::InvalidCrc));

    let rule = DriverMatchRuleV2 {
        rule_id: 10,
        class_id: DRV_CLASS_BLOCK,
        bus_kind: BUS_KIND_PCIE_ECAM,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS | SVC_MATCH_SUBCLASS | SVC_MATCH_PROGIF,
        class_code: PCI_SPEC_CLASS_MASS_STORAGE,
        subclass: PCI_SPEC_SUBCLASS_NVME,
        prog_if: PCI_SPEC_PROGIF_NVME,
        driver_image_hash_prefix: 0xCAFE_BABE_0000_0001,
        priority: 100,
        max_dma_budget_mb: 64,
        ..DriverMatchRuleV2::default()
    }
    .seal();
    assert_eq!(rule.validate(), Ok(()));

    let plan = DriverBindPlanV2 {
        device_uid: 1,
        rule_id: 10,
        class_id: DRV_CLASS_BLOCK,
        placement_class: TaskPlacementClass::RtLatencyPinned as u8,
        domain_id: u32::from(DOMAIN_STORAGE),
        service_id: 100,
        irq_line: 32,
        requested_dma_bytes: 16 * 1024 * 1024,
        bar0_phys: 0xFEB0_0000,
        bar0_len: 4096,
        ..DriverBindPlanV2::default()
    }
    .seal();
    assert_eq!(plan.validate(), Ok(()));

    let spawn = ProcSpawnRequestV2 {
        unit_kind: SVC_UNIT_KIND_DRIVER,
        unit_id: 1,
        domain_id: u32::from(DOMAIN_STORAGE),
        service_id: 100,
        vspace_id: 10,
        page_table_root_phys: 0x0020_0000,
        affinity_mask: 0xF,
        asid: 2,
        home_cpu: 0,
        prio: 4,
        placement_class: TaskPlacementClass::RtLatencyPinned as u8,
        policy_epoch: 1,
        ..ProcSpawnRequestV2::default()
    }
    .seal();
    assert_eq!(spawn.validate(), Ok(()));

    let req = DeviceAdmissionReqV2 {
        device_uid: 1,
        rule_id: 10,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_id: DRV_CLASS_BLOCK,
        driver_image_hash_prefix: 0xCAFE_BABE_0000_0001,
        requested_dma_bytes: 16 * 1024 * 1024,
        policy_epoch: 1,
        ..DeviceAdmissionReqV2::default()
    }
    .seal();
    assert_eq!(req.validate(), Ok(()));

    let verdict = DeviceAdmissionVerdictV2 {
        device_uid: 1,
        admitted: 1,
        policy_epoch: 1,
        approved_dma_mb: 64,
        audit_seq: 1,
        ..DeviceAdmissionVerdictV2::default()
    }
    .seal();
    assert_eq!(verdict.validate(), Ok(()));
    assert!(verdict.is_admitted());

    let tel = KernelLoopTelemetryV2 {
        ticks_executed: 8,
        active_procs: 3,
        inventory_devs: 2,
        ..KernelLoopTelemetryV2::default()
    }
    .seal();
    assert_eq!(tel.validate(), Ok(()));
}

#[test]
fn device_circuit_and_driver_loop_fsms_enforce_closed_transitions() {
    // Device cannot skip Admitted -> Online directly from Discovered.
    assert!(
        DEVICE_FSM
            .transition(
                DeviceLifecycleState::Discovered as u8,
                DeviceLifecycleState::Online as u8
            )
            .is_err()
    );
    assert!(DEVICE_FSM.is_terminal(DeviceLifecycleState::Detached as u8));
    assert_eq!(
        CIRCUIT_FSM.transition(SVC_CIRCUIT_CLOSED, SVC_CIRCUIT_OPEN),
        Ok(SVC_CIRCUIT_OPEN)
    );
    assert!(
        CIRCUIT_FSM
            .transition(SVC_CIRCUIT_CLOSED, SVC_CIRCUIT_HALF_OPEN)
            .is_err()
    );
    assert!(DRIVER_LOOP_FSM.is_terminal(DriverLoopState::Stopped as u8));
}

struct MockDriverHost {
    cmd: DriverControlCmd,
    pending_sqes: usize,
    in_flight: u16,
    heartbeats: usize,
    aborted: bool,
}

impl DriverHostPort for MockDriverHost {
    fn driver_class_id(&self) -> DriverClassId {
        DriverClassId::BLOCK
    }

    fn poll_control(&mut self) -> DriverControlCmd {
        let c = self.cmd;
        self.cmd = DriverControlCmd::None;
        c
    }

    fn intake_and_submit(
        &mut self,
        max_sqes: usize,
        _expected_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        let take = self.pending_sqes.min(max_sqes);
        self.pending_sqes -= take;
        self.in_flight = self.in_flight.saturating_add(take as u16);
        Ok(take)
    }

    fn harvest_completions(&mut self, _now_tick: u64) -> Result<usize, KernelErrorCode> {
        let done = usize::from(self.in_flight.min(2));
        self.in_flight -= done as u16;
        Ok(done)
    }

    fn in_flight_count(&self) -> u16 {
        self.in_flight
    }

    fn abort_and_quarantine(&mut self, _fault_code: u16) {
        self.aborted = true;
        self.in_flight = 0;
    }

    fn emit_heartbeat(&mut self, frame: HeartbeatFrameV2) {
        assert_eq!(frame.validate(), Ok(()));
        self.heartbeats += 1;
    }

    fn health_snapshot(&self) -> os_abi::driver_loop::DriverHostHealth {
        os_abi::driver_loop::DriverHostHealth {
            class_id: DriverClassId::BLOCK,
            in_flight: self.in_flight,
            irq_armed: self.in_flight == 0,
            quarantined: self.aborted,
            completed_total: 0,
        }
    }
}

#[test]
fn generic_driver_domain_loop_stops_accepting_sqes_on_quiesce_and_drains_cleanly() {
    let mut loop_eng = DriverDomainLoop::new(5, 1, DriverTickBudget::default());
    assert_eq!(loop_eng.arm_and_start(), Ok(()));

    let mut host = MockDriverHost {
        cmd: DriverControlCmd::None,
        pending_sqes: 4,
        in_flight: 0,
        heartbeats: 0,
        aborted: false,
    };

    let r1 = loop_eng.step_tick(&mut host, 1).ok();
    assert!(r1.is_some());
    assert_eq!(r1.map(|r| r.sqes_accepted), Some(4));
    assert_eq!(r1.map(|r| r.completions_harvested), Some(2));
    assert_eq!(r1.map(|r| r.in_flight_remaining), Some(2));
    assert_eq!(host.heartbeats, 1);

    // Issue EpochRevoke with more SQEs pending: MUST refuse new SQEs and drain in-flight to Stopped!
    host.pending_sqes = 10;
    host.cmd = DriverControlCmd::EpochRevoke { new_epoch: 2 };
    let r2 = loop_eng.step_tick(&mut host, 2).ok();
    assert_eq!(r2.map(|r| r.sqes_accepted), Some(0));
    assert_eq!(r2.map(|r| r.completions_harvested), Some(2));
    assert_eq!(r2.map(|r| r.state), Some(DriverLoopState::Stopped));
    assert_eq!(loop_eng.revocation_epoch(), 2);
    assert_eq!(host.pending_sqes, 10);
    assert!(!host.aborted);
}

#[test]
fn firmware_node_passthrough_grant_dma_window_and_driver_ring_contracts() {
    use os_abi::codec::ranges_overlap_u64;
    use os_abi::constants::{
        ACPI_SIG_TPM2, DRV_CLASS_BLOCK, SVC_COMPAT_TPM2_TIS, SVC_FW_FLAG_READ_ONLY,
        SVC_FW_NODE_TPM2_TIS, SVC_PASSTHROUGH_FLAG_FENCE_ENABLED,
        SVC_PASSTHROUGH_FLAG_PRE_PINNED_IOVA, SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL,
    };
    use os_abi::{
        BoundDeviceTable, CachePadded, DmaWindowTable, DriverPassthroughGrantV2,
        FirmwareNodeDescV2, FixedRing, GenHandle, NameBucketIndex128, ServiceChannelDescV2,
        SlotMask64, inline_prefix4, inline_prefix4_mask,
    };

    assert!(ranges_overlap_u64(0x1000, 0x2000, 0x2000, 0x1000));
    assert!(!ranges_overlap_u64(0x1000, 0x1000, 0x2000, 0x1000));
    assert!(ranges_overlap_u64(u64::MAX - 8, 16, 0x1000, 0x1000));

    let fw = FirmwareNodeDescV2 {
        node_uid: 77,
        node_kind: SVC_FW_NODE_TPM2_TIS,
        flags: SVC_FW_FLAG_READ_ONLY,
        acpi_sig: *ACPI_SIG_TPM2,
        compat_hash: SVC_COMPAT_TPM2_TIS,
        reg_base_phys: 0xFED4_0000,
        reg_len: 0x5000,
        ..FirmwareNodeDescV2::empty()
    }
    .seal();
    assert_eq!(fw.validate(), Ok(()));
    let projected = fw.to_device_desc();
    assert_eq!(projected.validate(), Ok(()));
    assert_eq!(projected.device_uid, 77);

    let grant = DriverPassthroughGrantV2 {
        device_uid: 10,
        domain_id: 500,
        class_id: DRV_CLASS_BLOCK,
        mode: SVC_PASSTHROUGH_MODE_ZERO_SYSCALL_DOORBELL,
        flags: SVC_PASSTHROUGH_FLAG_PRE_PINNED_IOVA | SVC_PASSTHROUGH_FLAG_FENCE_ENABLED,
        grant_gen: 1,
        revocation_epoch: 1,
        doorbell_page_phys: 0xFEB0_0000,
        fence_page_phys: 0x20_0000,
        dma_budget_bytes: 65536,
        ..DriverPassthroughGrantV2::empty()
    }
    .seal();
    assert_eq!(grant.validate(), Ok(()));

    let mut wins = DmaWindowTable::<4>::new();
    assert_eq!(wins.grant(0x10_0000, 0x4000, true), Ok(0));
    assert_eq!(
        wins.grant(0x10_2000, 0x2000, false),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert!(wins.is_authorized(0x10_0000, 4096, true));
    assert!(!wins.is_authorized(0x10_3000, 8192, false));
    assert_eq!(wins.revoke(0x10_0000), Ok(()));
    assert!(!wins.is_authorized(0x10_0000, 4096, false));

    let mut ring = FixedRing::<u32, 4>::new_filled(0);
    for v in 1..=4 {
        assert_eq!(ring.push(v), Ok(()));
    }
    assert_eq!(ring.push(5), Err(KernelErrorCode::BackpressureFull));
    assert_eq!(ring.pop(), Some(1));
    assert_eq!(ring.push(5), Ok(()));
    assert_eq!(ring.pop(), Some(2));
    assert_eq!(ring.pop(), Some(3));
    assert_eq!(ring.pop(), Some(4));
    assert_eq!(ring.pop(), Some(5));
    assert_eq!(ring.pop(), None);
    for v in 10..=13 {
        assert!(!ring.push_overwrite(v));
    }
    assert!(ring.push_overwrite(14));
    assert_eq!(ring.peek(), Some(&11));
    assert_eq!(ring.get(3), Some(&14));

    // CachePadded, SlotMask64, and NameBucketIndex128 zero-dep DOD contracts.
    let padded = CachePadded::new(42u32);
    assert_eq!(*padded, 42);
    assert_eq!(core::mem::align_of::<CachePadded<u32>>(), 64);

    let mut mask = SlotMask64::<4>::new();
    assert_eq!(mask.alloc(), Some(0));
    assert_eq!(mask.alloc(), Some(1));
    assert!(mask.clear(0));
    assert_eq!(mask.alloc(), Some(0));
    assert_eq!(mask.count(), 2);

    let mut idx = NameBucketIndex128::new();
    idx.insert(3, b"sys.status");
    assert_eq!(idx.lookup(b"sys.status", |s| s == 3), Some(3));
    assert_eq!(
        inline_prefix4(b"sys.status") & inline_prefix4_mask(3),
        inline_prefix4(b"sys")
    );

    let mut bound = BoundDeviceTable::<u32, 4>::new(0);
    assert_eq!(
        bound.bind(10, GenHandle::new(1, 1), ServiceChannelDescV2::empty(), 42),
        Ok(0)
    );
    assert_eq!(bound.bound_count(), 1);
    assert_eq!(bound.get(10).map(|(m, _, _)| m), Some(42));
    bound.unbind_on_fault(10);
    assert_eq!(bound.bound_count(), 0);
    assert_eq!(bound.fault_events(), 1);
}
