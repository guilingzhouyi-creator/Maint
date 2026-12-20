use os_abi::accel_grant::TimelineFenceV2;
use os_abi::arch_port::IommuDomainId;
use os_abi::constants::{
    BUS_KIND_ACPI_PLATFORM, BUS_KIND_PCIE_ECAM, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_DEVICE,
    SVC_MATCH_VENDOR,
};
use os_abi::device_abi::{DeviceDescV2, DriverClassId, DriverMatchRuleV2};
use os_abi::display_abi::DirtyRectV2;
use os_abi::driver_loop::{DriverHostPort, PollBudget};
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_abi::procmgr_abi::{ManagedUnitKind, ProcSpawnRequestV2};
use os_drv_accel::{AccelDriverHost, AccelJobReq};
use os_drv_block::{BlockDriverHost, DriverBlockIoReq, IsolatedBlockDomain};
use os_drv_display::{DisplayDamageReq, DisplayDriverHost};
use os_drv_input::InputDriverHost;
use os_drv_platform::{PlatformDriverHost, PlatformOpId};
use os_svc_devmgr::{
    CompositeBindTable, CompositeDeviceSpec, CompositeParentReq, DriverMatchTable,
    ResolvedComposite,
};
use os_svc_procmgr::{CircuitBreakerPolicy, ManagedUnitSpec, SystemProcManager};

fn exercise_driver_host<H: DriverHostPort>(host: &mut H, expected_class: DriverClassId) -> u16 {
    assert_eq!(host.driver_class_id(), expected_class);
    let budget = PollBudget {
        max_items: 8,
        irq_rearm_watermark: 1,
    };
    let serviced_res = host.service_rx_batch(budget, 1, 100);
    assert!(serviced_res.is_ok());
    let Ok(serviced) = serviced_res else {
        return 0;
    };
    let rearm = host.handle_irq_or_rearm(serviced);
    assert_eq!(
        rearm,
        serviced == 0 && host.health_snapshot().in_flight == 0
    );
    serviced
}

#[test]
fn all_five_driver_hosts_implement_unified_napi_driver_host_port() {
    let blk_dom_res =
        IsolatedBlockDomain::<8>::new(DriverClassId::BLOCK, 10, IommuDomainId(1), 512, 1024);
    assert!(blk_dom_res.is_ok());
    let Ok(mut blk_dom) = blk_dom_res else {
        return;
    };
    assert!(blk_dom.grant_dma_window(0x10_0000, 4096, true).is_ok());
    let mut blk = BlockDriverHost::<16, 8>::new(blk_dom);
    assert!(
        blk.enqueue_io(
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
    assert_eq!(exercise_driver_host(&mut blk, DriverClassId::BLOCK), 1);
    assert!(!blk.handle_irq_or_rearm(1));
    assert!(blk.handle_irq_or_rearm(0));

    let fence = TimelineFenceV2::new(1, 10, 1);
    let mut accel = AccelDriverHost::<16>::new(&fence, 65_536);
    assert!(
        accel
            .enqueue_job(AccelJobReq {
                revocation_epoch: 1,
                vram_bytes: 4096,
                submit_tick: 10,
            })
            .is_ok()
    );
    assert_eq!(exercise_driver_host(&mut accel, DriverClassId::ACCEL), 1);

    let mut disp = DisplayDriverHost::<16>::new(1024, 768);
    assert!(
        disp.enqueue_damage(DisplayDamageReq {
            revocation_epoch: 1,
            rect: DirtyRectV2 {
                x: 0,
                y: 0,
                width: 64,
                height: 32,
            },
        })
        .is_ok()
    );
    assert_eq!(exercise_driver_host(&mut disp, DriverClassId::DISPLAY), 1);

    let mut input = InputDriverHost::<32>::new();
    assert!(input.push_raw_scancode(0x1E).is_ok());
    assert_eq!(exercise_driver_host(&mut input, DriverClassId::INPUT), 1);

    let mut plat = PlatformDriverHost::<16>::new(85_000, 65_536);
    assert!(
        plat.enqueue_req(os_drv_platform::FirmwarePlatformReq {
            revocation_epoch: 1,
            op: PlatformOpId::READ_THERMAL_TELEMETRY,
            sample_value: 60_000,
            payload_bytes: 0,
        })
        .is_ok()
    );
    assert_eq!(
        exercise_driver_host(&mut plat, DriverClassId::FIRMWARE_PLATFORM),
        1
    );
}

#[test]
fn devmgr_rejects_equal_priority_conflict_and_resolves_dfv2_composite() {
    let mut rules = DriverMatchTable::<16>::new();
    let r_gpu = DriverMatchRuleV2 {
        rule_id: 1,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_id: DriverClassId::ACCEL.0,
        priority: 10,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
        vendor_id: 0x10DE,
        device_id: 0x2684,
        driver_image_hash_prefix: 0x1001,
        ..DriverMatchRuleV2::empty()
    }
    .seal();
    let r_conflict = DriverMatchRuleV2 {
        rule_id: 2,
        bus_kind: BUS_KIND_PCIE_ECAM,
        class_id: DriverClassId::DISPLAY.0,
        priority: 10,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
        vendor_id: 0x10DE,
        device_id: 0x2684,
        driver_image_hash_prefix: 0x1002,
        ..DriverMatchRuleV2::empty()
    }
    .seal();
    let r_power = DriverMatchRuleV2 {
        rule_id: 3,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        class_id: DriverClassId::FIRMWARE_PLATFORM.0,
        priority: 5,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
        class_code: 0x06,
        driver_image_hash_prefix: 0x1003,
        ..DriverMatchRuleV2::empty()
    }
    .seal();

    assert!(rules.register_rule(r_gpu).is_ok());
    assert_eq!(
        rules.register_rule(r_conflict),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert!(rules.register_rule(r_power).is_ok());

    let mut comp = CompositeBindTable::<8>::new();
    let mut spec = CompositeDeviceSpec::empty();
    spec.composite_id = 42;
    spec.target_class_id = DriverClassId::ACCEL;
    spec.parent_count = 2;
    spec.parents[0] = CompositeParentReq {
        required_rule_id: 1,
        required_class_id: DriverClassId::ACCEL,
        required_bus_kind: BUS_KIND_PCIE_ECAM,
    };
    spec.parents[1] = CompositeParentReq {
        required_rule_id: 3,
        required_class_id: DriverClassId::FIRMWARE_PLATFORM,
        required_bus_kind: BUS_KIND_ACPI_PLATFORM,
    };
    assert!(comp.register_spec(spec).is_ok());

    let dev_gpu = DeviceDescV2 {
        device_uid: 100,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: 0x10DE,
        device_id: 0x2684,
        ..DeviceDescV2::empty()
    }
    .seal();
    let dev_pwr = DeviceDescV2 {
        device_uid: 200,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        class_code: 0x06,
        ..DeviceDescV2::empty()
    }
    .seal();

    let mut resolved = [ResolvedComposite {
        composite_id: 0,
        target_class_id: DriverClassId(0),
        parent_count: 0,
        parent_device_uids: [0; 4],
    }; 4];
    assert_eq!(comp.evaluate_ready(&[dev_gpu], &rules, &mut resolved), 0);
    assert_eq!(
        comp.evaluate_ready(&[dev_gpu, dev_pwr], &rules, &mut resolved),
        1
    );
    assert_eq!(resolved[0].composite_id, 42);
    assert_eq!(resolved[0].parent_device_uids[..2], [100, 200]);
}

#[test]
fn system_procmgr_rejects_ring0_and_ring2_realms() {
    let mut pm = SystemProcManager::<8>::new();
    let spawn_req = ProcSpawnRequestV2 {
        unit_kind: ManagedUnitKind::SERVICE.0,
        unit_id: 10,
        domain_id: 20,
        service_id: 30,
        cspace_root_cap: 1,
        vspace_id: 20,
        page_table_root_phys: 0x20_0000,
        affinity_mask: 1,
        asid: 2,
        home_cpu: 0,
        prio: 5,
        placement_class: 1,
        policy_epoch: 1,
        ..ProcSpawnRequestV2::empty()
    }
    .seal();
    let spec = ManagedUnitSpec {
        unit_id: 10,
        unit_kind: ManagedUnitKind::SERVICE,
        domain_id: 20,
        service_id: 30,
        dep_mask: 0,
        heartbeat_timeout_ticks: 100,
        spec_fingerprint: 0xABCD,
        spawn_req,
        circuit_policy: CircuitBreakerPolicy::default(),
        default_channel: None,
    };

    assert_eq!(
        pm.register_unit_in_realm(ProcessRealm::KernelCore, &spec),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        pm.register_unit_in_realm(ProcessRealm::UserSession, &spec),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        pm.register_unit_in_realm(ProcessRealm::UserApplication, &spec),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert!(
        pm.register_unit_in_realm(ProcessRealm::SystemDaemon, &spec)
            .is_ok()
    );
}
