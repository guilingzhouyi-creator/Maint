//! Wave F5/F6 zero-mock production IDL contracts: `settings.{get,set,reset}`,
//! `drv.{list,bind,quarantine}`, `dev.inspect`, `input.status`, `display.info`,
//! `proc.{inspect,terminate}`, `sched.policy`, and `audit.tail`.

use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply};
use os_abi::constants::{
    BUS_KIND_PCIE_ECAM, DOMAIN_COMPOSITOR, DOMAIN_DEVMGR, DOMAIN_GOV, DOMAIN_INPUT, DOMAIN_PROCMGR,
    INPUT_TRANSPORT_FLAG_PS2_TIER0, INPUT_TRANSPORT_FLAG_VIRTIO_KBD,
    INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE, KERN_CAP_RIGHT_ALL, OP_COMPOSITOR_DISPLAY_INFO,
    OP_DEVMGR_BIND, OP_DEVMGR_DEV_INSPECT, OP_DEVMGR_DRV_LIST, OP_DEVMGR_QUARANTINE,
    OP_GOV_AUDIT_TAIL, OP_GOV_SETTINGS_GET, OP_GOV_SETTINGS_RESET, OP_GOV_SETTINGS_SET,
    OP_INPUT_DEVICE_STAT, OP_PROCMGR_PROC_INSPECT, OP_PROCMGR_PROC_TERMINATE,
    OP_PROCMGR_SCHED_POLICY, SVC_DEV_FLAG_IOMMU_PROTECTED, SVC_TIER_MAX,
    VIRTIO_SPEC_DEV_BLK_MODERN, VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlPrimitiveType, IdlWireWriter};
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_abi::proc_snapshot::{
    KernelProcessTableSnapshot, ProcessSnapshotEntry, ProcessSnapshotState,
};
use os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot;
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

fn status_1080p() -> KernelFastStatusSnapshot {
    KernelFastStatusSnapshot {
        ticks_executed: 4200,
        active_procs: 5,
        online_cpus: 2,
        devices_discovered: 2,
        devices_online: 2,
        policy_epoch: 3,
        fb_width: 1920,
        fb_height: 1080,
        freshness: DataFreshness::Live as u8,
        ..KernelFastStatusSnapshot::EMPTY
    }
}

fn setup_state() -> SysdRuntimeState {
    let mut state = SysdRuntimeState::new();
    assert!(state.init_from_manifest(&SysdBootManifest::EMPTY).is_ok());
    state.session.init_boot(true, false, 1, 2);
    if let Ok(cidx) = state.session.find_free_console_slot() {
        let _ = state.session.record_console_spawned(cidx, 3, 16, 1, true);
    }
    state.runtime_telem = KernelRuntimeTelemetrySnapshot {
        vtd_enforced: 1,
        input_transport_flags: INPUT_TRANSPORT_FLAG_PS2_TIER0
            | INPUT_TRANSPORT_FLAG_VIRTIO_KBD
            | INPUT_TRANSPORT_FLAG_VIRTIO_MOUSE,
        input_events_total: 128,
        hotkey_hits: 3,
        sched_wakeup_boosts: 7,
        ..KernelRuntimeTelemetrySnapshot::ZERO
    };
    state.hw_devices[0] = DeviceDesc {
        device_uid: 0x0100_0001,
        bus_kind: BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: 0x0018,
        vendor_id: VIRTIO_SPEC_PCI_VENDOR_ID,
        device_id: VIRTIO_SPEC_DEV_BLK_MODERN,
        class_code: 0x01,
        subclass: 0x00,
        irq_hint: 11,
        flags: SVC_DEV_FLAG_IOMMU_PROTECTED,
        bar0_phys: 0xFE00_0000,
        bar0_len: 0x4000,
        ..DeviceDesc::empty()
    };
    state.hw_devices[1] = DeviceDesc {
        device_uid: 0x0100_0002,
        bus_kind: BUS_KIND_PCIE_ECAM,
        bus_addr_bdf: 0x0020,
        vendor_id: VIRTIO_SPEC_PCI_VENDOR_ID,
        device_id: 0x1052,
        class_code: 0x09,
        subclass: 0x80,
        irq_hint: 12,
        flags: SVC_DEV_FLAG_IOMMU_PROTECTED,
        bar0_phys: 0xFE01_0000,
        bar0_len: 0x4000,
        ..DeviceDesc::empty()
    };
    state.hw_device_count = 2;
    state.hw_topology_epoch = 1;
    let snap = KernelProcessTableSnapshot::new();
    let entries = [
        ProcessSnapshotEntry {
            pid: 2,
            asid: 2,
            domain_id: 13,
            ring: 2,
            realm: ProcessRealm::UserSession as u8,
            state: ProcessSnapshotState::Running as u8,
            committed_pages: 64,
            vtime_ticks: 500,
            reserved0: (8 << 8) | 2,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name("desktop"),
        ProcessSnapshotEntry {
            pid: 16,
            asid: 3,
            domain_id: 13,
            ring: 2,
            realm: ProcessRealm::UserApplication as u8,
            state: ProcessSnapshotState::Runnable as u8,
            committed_pages: 48,
            vtime_ticks: 300,
            reserved0: (8 << 8) | 1,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name("console"),
    ];
    snap.publish(1, 1, 4200, &entries);
    if let Some(view) = snap.read_consistent() {
        state.proc_snapshot = view.into();
    }
    state
}

fn dispatch(
    state: &mut SysdRuntimeState,
    seq: u32,
    dom: u16,
    op: u32,
    wire: &[u8],
) -> (bool, ConsoleTypedTableReply, ConsoleIpcReply) {
    let fp = state
        .registry
        .lookup_by_id(dom, op)
        .map_or(0, |c| c.schema_fingerprint());
    let mut req = ConsoleIpcRequest::empty();
    req.req_seq = seq;
    req.domain_id = dom;
    req.operation_id = op;
    req.schema_fingerprint = fp;
    req.wire_len = wire.len() as u16;
    req.wire_args[..wire.len()].copy_from_slice(wire);
    let mut tbl = ConsoleTypedTableReply::empty();
    let mut rep = ConsoleIpcReply::empty();
    let ok = state.dispatch_request(
        &req,
        peer(),
        status_1080p(),
        5000 + u64::from(seq),
        os_sysd_bin::DEFAULT_BOOT_WORKSPACES,
        &mut tbl,
        &mut rep,
    );
    (ok, tbl, rep)
}

fn kv_find<'a>(tbl: &'a ConsoleTypedTableReply, key: &str) -> Option<&'a IdlCell> {
    tbl.table
        .rows
        .iter()
        .take(usize::from(tbl.table.row_count))
        .find(|row| row[0].as_text() == Some(key))
        .map(|row| &row[1])
}

#[test]
fn settings_set_get_reset_and_audit_tail_are_zero_mock() {
    let mut state = setup_state();
    let (ok, tbl, _) = dispatch(&mut state, 1, DOMAIN_GOV, OP_GOV_SETTINGS_GET, &[]);
    assert!(ok);
    assert_eq!(
        kv_find(&tbl, "theme").and_then(IdlCell::as_text),
        Some("slate-dark")
    );

    let mut wbuf = [0u8; 160];
    let mut w = IdlWireWriter::new(&mut wbuf);
    assert!(
        w.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"midnight")
            .is_ok()
    );
    assert!(
        w.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"alt+x")
            .is_ok()
    );
    assert!(
        w.write_bytes_field(3, IdlPrimitiveType::BoundedUtf8, b"dev")
            .is_ok()
    );
    assert!(w.write_scalar(4, IdlPrimitiveType::U16, 850).is_ok());
    assert!(
        w.write_bytes_field(5, IdlPrimitiveType::BoundedUtf8, b"on")
            .is_ok()
    );
    assert!(w.write_scalar(6, IdlPrimitiveType::Bool, 1).is_ok());
    let wlen = w.bytes_written();

    let (ok, _, rep) = dispatch(
        &mut state,
        2,
        DOMAIN_GOV,
        OP_GOV_SETTINGS_SET,
        &wbuf[..wlen],
    );
    assert!(ok && rep.receipt_id > 0);
    assert!(state.config.dirty_persist);
    assert_eq!(state.config.settings.theme_preset_id, 1);

    let (ok, tbl, _) = dispatch(&mut state, 3, DOMAIN_GOV, OP_GOV_SETTINGS_GET, &[]);
    assert!(ok);
    assert_eq!(
        kv_find(&tbl, "theme").and_then(IdlCell::as_text),
        Some("midnight")
    );
    assert_eq!(
        kv_find(&tbl, "quick_menu_hotkey").and_then(IdlCell::as_text),
        Some("alt+x")
    );
    assert_eq!(
        kv_find(&tbl, "command_profile").and_then(IdlCell::as_text),
        Some("dev")
    );
    assert_eq!(
        kv_find(&tbl, "compact_agent_output"),
        Some(&IdlCell::Bool(true))
    );
    assert_eq!(
        kv_find(&tbl, "canvas_ratio_permille"),
        Some(&IdlCell::U64(850))
    );

    let (ok, _, _) = dispatch(&mut state, 4, DOMAIN_GOV, OP_GOV_SETTINGS_RESET, &[]);
    assert!(ok);
    assert_eq!(state.config.settings.theme_preset_id, 0);

    let (ok, audit_tbl, _) = dispatch(&mut state, 5, DOMAIN_GOV, OP_GOV_AUDIT_TAIL, &[]);
    assert!(ok);
    assert!(audit_tbl.table.row_count >= 2);
}

#[test]
fn driver_cluster_ops_dev_inspect_input_display_proc_and_sched_policy() {
    let mut state = setup_state();
    let (ok, drv_tbl, _) = dispatch(&mut state, 10, DOMAIN_DEVMGR, OP_DEVMGR_DRV_LIST, &[]);
    assert!(ok);
    assert_eq!(drv_tbl.table.row_count, 2);

    // Filter by storage_block cluster -> exactly 1 row.
    let mut fbuf = [0u8; 48];
    let mut fw = IdlWireWriter::new(&mut fbuf);
    assert!(
        fw.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"storage_block")
            .is_ok()
    );
    let flen = fw.bytes_written();
    let (ok, filt_tbl, _) = dispatch(
        &mut state,
        11,
        DOMAIN_DEVMGR,
        OP_DEVMGR_DRV_LIST,
        &fbuf[..flen],
    );
    assert!(ok && filt_tbl.table.row_count == 1);

    // Quarantine then re-bind device 0x0100_0001.
    let mut ubuf = [0u8; 32];
    let mut uw = IdlWireWriter::new(&mut ubuf);
    assert!(
        uw.write_scalar(1, IdlPrimitiveType::U32, 0x0100_0001)
            .is_ok()
    );
    let ulen = uw.bytes_written();
    assert!(
        dispatch(
            &mut state,
            12,
            DOMAIN_DEVMGR,
            OP_DEVMGR_QUARANTINE,
            &ubuf[..ulen]
        )
        .0
    );
    assert!(dispatch(&mut state, 13, DOMAIN_DEVMGR, OP_DEVMGR_BIND, &ubuf[..ulen]).0);

    // dev.inspect returns real BAR/BDF/cluster metadata.
    let (ok, dev_tbl, _) = dispatch(
        &mut state,
        14,
        DOMAIN_DEVMGR,
        OP_DEVMGR_DEV_INSPECT,
        &ubuf[..ulen],
    );
    assert!(ok);
    assert_eq!(
        kv_find(&dev_tbl, "device_uid"),
        Some(&IdlCell::Hex32(0x0100_0001))
    );
    assert_eq!(
        kv_find(&dev_tbl, "cluster").and_then(IdlCell::as_text),
        Some("storage-blk")
    );

    // input.status + display.info reflect live 1920x1080 & VirtIO input transports.
    let (ok, in_tbl, _) = dispatch(&mut state, 15, DOMAIN_INPUT, OP_INPUT_DEVICE_STAT, &[]);
    assert!(ok);
    assert_eq!(
        kv_find(&in_tbl, "virtio_kbd_active"),
        Some(&IdlCell::Bool(true))
    );
    assert_eq!(kv_find(&in_tbl, "hotkey_hits"), Some(&IdlCell::U64(3)));

    let (ok, disp_tbl, _) = dispatch(
        &mut state,
        16,
        DOMAIN_COMPOSITOR,
        OP_COMPOSITOR_DISPLAY_INFO,
        &[],
    );
    assert!(ok);
    assert_eq!(kv_find(&disp_tbl, "fb_width_px"), Some(&IdlCell::U64(1920)));
    assert_eq!(
        kv_find(&disp_tbl, "fb_height_px"),
        Some(&IdlCell::U64(1080))
    );

    // proc.inspect PID 16 + proc.terminate PID 2 denied (desktop) + PID 16 allowed.
    let mut p16 = [0u8; 32];
    let mut pw = IdlWireWriter::new(&mut p16);
    assert!(pw.write_scalar(1, IdlPrimitiveType::U16, 16).is_ok());
    let p16_len = pw.bytes_written();
    let (ok, ptbl, _) = dispatch(
        &mut state,
        17,
        DOMAIN_PROCMGR,
        OP_PROCMGR_PROC_INSPECT,
        &p16[..p16_len],
    );
    assert!(ok);
    assert_eq!(
        kv_find(&ptbl, "unit").and_then(IdlCell::as_text),
        Some("console")
    );

    let mut p2 = [0u8; 32];
    let mut pw2 = IdlWireWriter::new(&mut p2);
    assert!(pw2.write_scalar(1, IdlPrimitiveType::U16, 2).is_ok());
    let p2_len = pw2.bytes_written();
    let (ok_desk, _, rep_desk) = dispatch(
        &mut state,
        18,
        DOMAIN_PROCMGR,
        OP_PROCMGR_PROC_TERMINATE,
        &p2[..p2_len],
    );
    assert!(!ok_desk && rep_desk.status == KernelErrorCode::PermissionDenied.as_u16());
    assert!(
        dispatch(
            &mut state,
            19,
            DOMAIN_PROCMGR,
            OP_PROCMGR_PROC_TERMINATE,
            &p16[..p16_len]
        )
        .0
    );

    // sched.policy updates live profile.
    let mut sbuf = [0u8; 48];
    let mut sw = IdlWireWriter::new(&mut sbuf);
    assert!(
        sw.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"low-latency")
            .is_ok()
    );
    let slen = sw.bytes_written();
    assert!(
        dispatch(
            &mut state,
            20,
            DOMAIN_PROCMGR,
            OP_PROCMGR_SCHED_POLICY,
            &sbuf[..slen]
        )
        .0
    );
    assert_eq!(state.config.settings.sched_profile, 1);
}
