//! Wave V3 end-to-end contracts: zero-mock `dev.list`, `dev.tree`, `fw.list`,
//! `sched.stats --view summary|cpus|slots`, `mem.stats --detail`, `gov.policy.inspect --section`,
//! and `sys.status` backed strictly by Domain A Page 0 live telemetry & hardware/firmware snapshots.

use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply};
use os_abi::constants::{
    BUS_KIND_ACPI_PLATFORM, BUS_KIND_PCIE_ECAM, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE,
    DOMAIN_GOV, DOMAIN_MEMORY, DOMAIN_SCHED, KERN_CAP_RIGHT_ALL, OP_CONSOLE_STATUS,
    OP_DEVMGR_PROBE, OP_DEVMGR_TREE, OP_FW_TELEMETRY_READ, OP_GOV_INSPECT, OP_PROCMGR_MEM_STATS,
    OP_PROCMGR_SCHED_STATS, SVC_DEV_FLAG_ACS_ISOLATED, SVC_DEV_FLAG_IOMMU_PROTECTED,
    SVC_FW_FLAG_READ_ONLY, SVC_TIER_MAX, VIRTIO_SPEC_DEV_BLK_MODERN, VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::firmware_abi::{FirmwareNodeDesc, FirmwareNodeKind};
use os_abi::idl::{IdlCell, IdlPrimitiveType, IdlWireWriter};
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_abi::proc_snapshot::{
    KernelProcessTableSnapshot, ProcessSnapshotEntry, ProcessSnapshotState,
};
use os_abi::runtime_telemetry::{
    KernelRuntimeTelemetrySnapshot, RT_CPU_FLAG_HYBRID, RT_CPU_FLAG_PCID, RT_CPU_FLAG_SMAP,
    RT_CPU_FLAG_SMEP,
};
use os_sysd_bin::{SysdBootManifest, SysdRuntimeState};

fn peer() -> AuthenticatedPeer {
    AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: 13,
        caller_realm: ProcessRealm::UserSession as u8,
        session_max_tier: SVC_TIER_MAX,
        session_id: 1,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        focus_generation: 1,
        ..AuthenticatedPeer::default()
    }
}

fn wire_str(field_id: u16, val: &[u8]) -> ([u8; 48], usize) {
    let mut buf = [0u8; 48];
    let mut w = IdlWireWriter::new(&mut buf);
    assert!(
        w.write_bytes_field(field_id, IdlPrimitiveType::BoundedUtf8, val)
            .is_ok()
    );
    let len = w.bytes_written();
    (buf, len)
}

fn wire_bool(field_id: u16, val: bool) -> ([u8; 32], usize) {
    let mut buf = [0u8; 32];
    let mut w = IdlWireWriter::new(&mut buf);
    assert!(
        w.write_scalar(field_id, IdlPrimitiveType::Bool, u64::from(val))
            .is_ok()
    );
    let len = w.bytes_written();
    (buf, len)
}

fn make_req(
    state: &SysdRuntimeState,
    req_seq: u32,
    dom: u16,
    op: u32,
    wire: &[u8],
) -> ConsoleIpcRequest {
    let fp = state
        .registry
        .lookup_by_id(dom, op)
        .map_or(0, |c| c.schema_fingerprint());
    let mut req = ConsoleIpcRequest::empty();
    req.req_seq = req_seq;
    req.domain_id = dom;
    req.operation_id = op;
    req.schema_fingerprint = fp;
    req.wire_len = wire.len() as u16;
    req.wire_args[..wire.len()].copy_from_slice(wire);
    req
}

fn find_kv_cell(tt: &ConsoleTypedTableReply, key: &str) -> Option<IdlCell> {
    for row_idx in 0..usize::from(tt.table.row_count) {
        if let Some(row) = tt.table.row_slice(row_idx)
            && row.len() >= 2
            && row[0] == IdlCell::from_str_trunc(key)
        {
            return Some(row[1]);
        }
    }
    None
}

fn build_populated_state() -> Box<SysdRuntimeState> {
    let mut state = Box::new(SysdRuntimeState::new());
    assert!(state.init_from_manifest(&SysdBootManifest::EMPTY).is_ok());

    state.hw_devices[0] = DeviceDesc {
        device_uid: 0x0001_03F8,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        bus_addr_bdf: 0x03F8,
        device_id: 0x03F8,
        class_code: 0x07,
        irq_hint: 4,
        ..DeviceDesc::default()
    };
    state.hw_devices[1] = DeviceDesc {
        device_uid: 0x0002_0001,
        bus_kind: BUS_KIND_ACPI_PLATFORM,
        bus_addr_bdf: 0x0001,
        vendor_id: 0x1234,
        device_id: 0x1111,
        class_code: 0x03,
        ..DeviceDesc::default()
    };
    state.hw_devices[2] = DeviceDesc {
        device_uid: 0x0010_0020,
        bus_kind: BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: 0x0020,
        vendor_id: VIRTIO_SPEC_PCI_VENDOR_ID,
        device_id: VIRTIO_SPEC_DEV_BLK_MODERN,
        class_code: 0x01,
        irq_hint: 11,
        flags: SVC_DEV_FLAG_IOMMU_PROTECTED | SVC_DEV_FLAG_ACS_ISOLATED,
        ..DeviceDesc::default()
    };
    state.hw_devices[3] = DeviceDesc {
        device_uid: 0x0010_0000,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: 0x8086,
        device_id: 0x29C0,
        class_code: 0x06,
        flags: SVC_DEV_FLAG_IOMMU_PROTECTED,
        ..DeviceDesc::default()
    };
    state.hw_device_count = 4;
    state.hw_topology_epoch = 7;

    state.fw_nodes[0] = FirmwareNodeDesc {
        node_uid: 1,
        node_kind: FirmwareNodeKind::SMBIOS_SYS.0,
        flags: SVC_FW_FLAG_READ_ONLY,
        acpi_sig: *b"APIC",
        reg_base_phys: 0xFEE0_0000,
        aux_meta: 4,
        ..FirmwareNodeDesc::default()
    };
    state.fw_nodes[1] = FirmwareNodeDesc {
        node_uid: 2,
        node_kind: FirmwareNodeKind::UEFI_CAPSULE.0,
        flags: SVC_FW_FLAG_READ_ONLY,
        acpi_sig: *b"MCFG",
        reg_base_phys: 0xB000_0000,
        aux_meta: 256,
        ..FirmwareNodeDesc::default()
    };
    state.fw_nodes[2] = FirmwareNodeDesc {
        node_uid: 3,
        node_kind: FirmwareNodeKind::TPM2_TIS.0,
        flags: SVC_FW_FLAG_READ_ONLY,
        acpi_sig: *b"DMAR",
        reg_base_phys: 0xFED9_0000,
        aux_meta: 2,
        ..FirmwareNodeDesc::default()
    };
    state.fw_node_count = 3;

    state.runtime_telem = KernelRuntimeTelemetrySnapshot {
        timer_irq_count: 512,
        preempt_switches: 48,
        voluntary_yields: 120,
        tlb_shootdowns: 9,
        ap_sched_ticks: 310,
        online_cpu_mask: 0b0011,
        p_core_mask: 0b0001,
        e_core_mask: 0b0010,
        waitset_blocked_mask: 0b0100,
        pool_total_pages: 4096,
        pool_used_pages: 512,
        pool_free_pages: 3584,
        pool_peak_pages: 640,
        pool_rescue_floor_pages: 64,
        pool_scrubbed_pages: 32,
        pool_quota_rejects: 1,
        demand_mapped_pages: 24,
        demand_faults_resolved: 24,
        upcalls_published: 19,
        hw_topology_epoch: 7,
        blk_grant_epoch: 2,
        iommu_unit_count: 2,
        vtd_enforced: 1,
        pressure_level: 1,
        slots_running: 1,
        slots_runnable: 2,
        slots_blocked: 1,
        drivers_bound: 1,
        cpu_sec_flags: RT_CPU_FLAG_PCID | RT_CPU_FLAG_SMEP | RT_CPU_FLAG_SMAP | RT_CPU_FLAG_HYBRID,
        apic_ids_packed: 2u64 << 8,
        core_types_packed: 1u64 | (2u64 << 8),
        ..KernelRuntimeTelemetrySnapshot::default()
    };

    let pt = KernelProcessTableSnapshot::new();
    let entries = [
        ProcessSnapshotEntry {
            pid: 1,
            asid: 1,
            domain_id: 3,
            ring: 1,
            realm: ProcessRealm::GovernanceControl as u8,
            state: ProcessSnapshotState::Running as u8,
            committed_pages: 24,
            vtime_ticks: 420,
            reserved0: (10 << 8) | 6,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name("SYSD.ELF"),
        ProcessSnapshotEntry {
            pid: 2,
            asid: 2,
            domain_id: 13,
            ring: 2,
            realm: ProcessRealm::UserSession as u8,
            state: ProcessSnapshotState::Blocked as u8,
            committed_pages: 12,
            vtime_ticks: 95,
            reserved0: (8 << 8) | 8,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name("CONSOLE.ELF"),
    ];
    pt.publish(1, 1, 512, &entries);
    state.proc_snapshot = pt.read_consistent().unwrap_or_default().into();
    state
}

#[test]
fn dev_list_dev_tree_and_fw_list_project_real_domain_a_snapshots() {
    let mut state = build_populated_state();
    let telem = KernelFastStatusSnapshot {
        devices_online: 4,
        fw_nodes_verified: 3,
        freshness: DataFreshness::Live as u8,
        ..KernelFastStatusSnapshot::EMPTY
    };
    let mut reply = Box::new(ConsoleIpcReply::empty());
    let mut tt = Box::new(ConsoleTypedTableReply::empty());

    // 1. Full dev.list: 8 cols, 4 real rows, PCIe VirtIO-blk bound with vtd+acs.
    let req = make_req(&state, 1, DOMAIN_DEVMGR, OP_DEVMGR_PROBE, &[]);
    assert!(state.dispatch_request(&req, peer(), telem, 100, &[], &mut tt, &mut reply));
    assert_eq!(tt.table.col_count, 8);
    assert_eq!(tt.table.row_count, 4);
    assert_eq!(
        tt.table.row_slice(2).map(|r| (r[1], r[4], r[6], r[7])),
        Some((
            IdlCell::from_str_trunc("pcie"),
            IdlCell::from_str_trunc("storage"),
            IdlCell::from_str_trunc("vtd+acs"),
            IdlCell::from_str_trunc("bound"),
        ))
    );

    // 2. Filtered dev.list --bus pcie --bound true -> 2 rows.
    let mut wbuf = [0u8; 64];
    let mut w = IdlWireWriter::new(&mut wbuf);
    assert!(
        w.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"pcie")
            .is_ok()
    );
    assert!(w.write_scalar(2, IdlPrimitiveType::Bool, 1).is_ok());
    let wlen = w.bytes_written();
    let req_f = make_req(&state, 2, DOMAIN_DEVMGR, OP_DEVMGR_PROBE, &wbuf[..wlen]);
    assert!(state.dispatch_request(&req_f, peer(), telem, 101, &[], &mut tt, &mut reply));
    assert_eq!(tt.table.row_count, 2);

    // 3. Invalid --bus filter fails closed with InvalidField.
    let (wbad, wbad_len) = wire_str(1, b"bogus");
    let req_bad = make_req(&state, 3, DOMAIN_DEVMGR, OP_DEVMGR_PROBE, &wbad[..wbad_len]);
    assert!(!state.dispatch_request(&req_bad, peer(), telem, 102, &[], &mut tt, &mut reply));
    assert_eq!(reply.status, KernelErrorCode::InvalidField as u16);

    // 4. dev.tree --bus pcie shows drv.block and pcie.root with epoch 7.
    let (wt, wt_len) = wire_str(1, b"pcie");
    let req_t = make_req(&state, 4, DOMAIN_DEVMGR, OP_DEVMGR_TREE, &wt[..wt_len]);
    assert!(state.dispatch_request(&req_t, peer(), telem, 103, &[], &mut tt, &mut reply));
    assert_eq!(tt.table.col_count, 7);
    assert_eq!(tt.table.row_count, 2);
    assert_eq!(
        tt.table.row_slice(0).map(|r| (r[4], r[6])),
        Some((IdlCell::from_str_trunc("drv.block"), IdlCell::U64(7)))
    );

    // 5. fw.list --sig DMAR returns 1 row with base phys 0xFED90000 and aux 2.
    let (wf, wf_len) = wire_str(1, b"DMAR");
    let req_fw = make_req(
        &state,
        5,
        DOMAIN_FIRMWARE,
        OP_FW_TELEMETRY_READ,
        &wf[..wf_len],
    );
    assert!(state.dispatch_request(&req_fw, peer(), telem, 104, &[], &mut tt, &mut reply));
    assert_eq!(tt.table.col_count, 6);
    assert_eq!(tt.table.row_count, 1);
    assert_eq!(
        tt.table.row_slice(0).map(|r| (r[1], r[2], r[4])),
        Some((
            IdlCell::from_str_trunc("DMAR"),
            IdlCell::from_str_trunc("dmar_vtd"),
            IdlCell::U64(2),
        ))
    );
}

#[test]
fn sched_mem_gov_and_sys_status_reflect_live_runtime_telemetry() {
    let mut state = build_populated_state();
    let telem = KernelFastStatusSnapshot {
        online_cpus: 2,
        active_procs: 2,
        devices_online: 4,
        provider_ready_flags: 1,
        mem_committed_pages: 100,
        mem_total_pages: 8192,
        storage_epoch: 5,
        policy_epoch: 3,
        freshness: DataFreshness::Live as u8,
        ..KernelFastStatusSnapshot::EMPTY
    };
    let mut reply = Box::new(ConsoleIpcReply::empty());
    let mut tt = Box::new(ConsoleTypedTableReply::empty());

    // 1. sched.stats summary + --view cpus + --view slots.
    let req_s = make_req(&state, 10, DOMAIN_SCHED, OP_PROCMGR_SCHED_STATS, &[]);
    assert!(state.dispatch_request(&req_s, peer(), telem, 200, &[], &mut tt, &mut reply));
    assert_eq!(
        find_kv_cell(&tt, "timer_irq_count"),
        Some(IdlCell::U64(512))
    );
    assert_eq!(find_kv_cell(&tt, "slots_blocked"), Some(IdlCell::U64(1)));
    assert_eq!(find_kv_cell(&tt, "p_core_count"), Some(IdlCell::U64(1)));
    assert_eq!(find_kv_cell(&tt, "e_core_count"), Some(IdlCell::U64(1)));

    let (wc, wc_len) = wire_str(1, b"cpus");
    let req_cpus = make_req(
        &state,
        11,
        DOMAIN_SCHED,
        OP_PROCMGR_SCHED_STATS,
        &wc[..wc_len],
    );
    assert!(state.dispatch_request(&req_cpus, peer(), telem, 201, &[], &mut tt, &mut reply));
    assert_eq!(tt.table.col_count, 5);
    assert_eq!(tt.table.row_count, 2);
    assert_eq!(
        tt.table.row_slice(1).map(|r| (r[0], r[1], r[2], r[3])),
        Some((
            IdlCell::U64(1),
            IdlCell::U64(2),
            IdlCell::from_str_trunc("efficiency"),
            IdlCell::from_str_trunc("ap"),
        ))
    );

    let (ws, ws_len) = wire_str(1, b"slots");
    let req_slots = make_req(
        &state,
        12,
        DOMAIN_SCHED,
        OP_PROCMGR_SCHED_STATS,
        &ws[..ws_len],
    );
    assert!(state.dispatch_request(&req_slots, peer(), telem, 202, &[], &mut tt, &mut reply));
    assert_eq!(tt.table.col_count, 7);
    assert_eq!(tt.table.row_count, 2);
    assert_eq!(
        tt.table.row_slice(1).map(|r| (r[1], r[3], r[4])),
        Some((
            IdlCell::from_str_trunc("CONSOLE.ELF"),
            IdlCell::from_str_trunc("blocked"),
            IdlCell::from_str_trunc("8/8"),
        ))
    );

    // 2. mem.stats --detail true includes demand & rescue floor metrics.
    let (wm, wm_len) = wire_bool(1, true);
    let req_mem = make_req(
        &state,
        13,
        DOMAIN_MEMORY,
        OP_PROCMGR_MEM_STATS,
        &wm[..wm_len],
    );
    assert!(state.dispatch_request(&req_mem, peer(), telem, 203, &[], &mut tt, &mut reply));
    assert_eq!(
        find_kv_cell(&tt, "mem_pressure"),
        Some(IdlCell::from_str_trunc("elevated"))
    );
    assert_eq!(
        find_kv_cell(&tt, "demand_mapped_pages"),
        Some(IdlCell::U64(24))
    );
    assert_eq!(
        find_kv_cell(&tt, "pool_quota_rejects"),
        Some(IdlCell::U64(1))
    );

    // 3. gov.policy.inspect --section isolation shows VT-d + CPU features.
    let (wg, wg_len) = wire_str(1, b"isolation");
    let req_gov = make_req(&state, 14, DOMAIN_GOV, OP_GOV_INSPECT, &wg[..wg_len]);
    assert!(state.dispatch_request(&req_gov, peer(), telem, 204, &[], &mut tt, &mut reply));
    assert_eq!(find_kv_cell(&tt, "vtd_enforced"), Some(IdlCell::Bool(true)));
    assert_eq!(find_kv_cell(&tt, "iommu_units"), Some(IdlCell::U64(2)));
    assert_eq!(
        find_kv_cell(&tt, "cpu_hw_isolation"),
        Some(IdlCell::from_str_trunc("pcid+smep+smap+hybrid"))
    );

    // 4. sys.status reflects live online_cpus, mem_pressure, storage_epoch, vtd_enforced.
    let req_sys = make_req(&state, 15, DOMAIN_CONSOLE, OP_CONSOLE_STATUS, &[]);
    assert!(state.dispatch_request(&req_sys, peer(), telem, 205, &[], &mut tt, &mut reply));
    assert_eq!(find_kv_cell(&tt, "online_cpus"), Some(IdlCell::U64(2)));
    assert_eq!(
        find_kv_cell(&tt, "mem_pressure"),
        Some(IdlCell::from_str_trunc("elevated"))
    );
    assert_eq!(find_kv_cell(&tt, "storage_epoch"), Some(IdlCell::U64(5)));
    assert_eq!(find_kv_cell(&tt, "vtd_enforced"), Some(IdlCell::Bool(true)));

    // 5. Invalid --view and --section values fail closed.
    let (wv, wv_len) = wire_str(1, b"invalid");
    let req_bad_v = make_req(
        &state,
        16,
        DOMAIN_SCHED,
        OP_PROCMGR_SCHED_STATS,
        &wv[..wv_len],
    );
    assert!(!state.dispatch_request(&req_bad_v, peer(), telem, 206, &[], &mut tt, &mut reply));
    assert_eq!(reply.status, KernelErrorCode::InvalidField as u16);

    let req_bad_g = make_req(&state, 17, DOMAIN_GOV, OP_GOV_INSPECT, &wv[..wv_len]);
    assert!(!state.dispatch_request(&req_bad_g, peer(), telem, 207, &[], &mut tt, &mut reply));
    assert_eq!(reply.status, KernelErrorCode::InvalidField as u16);

    // 6. Regression (P1-3): mem_pressure_tier de-escalates cleanly from Tier 3 once free pages recover.
    state.mem_pressure_tier = 3;
    state.runtime_telem.pool_free_pages = 32_768;
    state.runtime_telem.pressure_level = 0;
    state.refresh_mem_pressure_tier();
    assert_eq!(state.mem_pressure_tier, 0);
}
