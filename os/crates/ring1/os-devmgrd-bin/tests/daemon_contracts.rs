//! Contract tests for isolated Ring 1 `DEVMGRD.ELF` (`svc.devmgr`) daemon service.

use os_abi::constants::KERN_DAEMON_PORTAL_PAYLOAD_BYTES;
use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_DEVMGRD,
    DEVMGR_ENTRY_WIRE_BYTES, DEVMGRD_OP_BIND_DEVICE, DEVMGRD_OP_QUARANTINE_DEVICE,
    DEVMGRD_OP_QUERY_DIGEST, DEVMGRD_OP_QUERY_REGISTRY_TABLE, DEVMGRD_OP_RECORD_DRV_HEALTH,
    DEVMGRD_OP_SYNC_INVENTORY, DaemonCallFrame, decode_devmgr_entry_16,
};
use os_abi::device_abi::{DeviceDesc, DeviceLifecycleState};
use os_abi::error::KernelErrorCode;
use os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot;
use os_devmgrd_bin::DevmgrDaemonService;

fn call_devmgr(op: u16, wg: u32, seq: u32, args: [u64; 8]) -> DaemonCallFrame {
    DaemonCallFrame {
        service_kind: DAEMON_SERVICE_DEVMGRD,
        op_code: op,
        write_gen: wg,
        req_seq: seq,
        args,
        ..DaemonCallFrame::empty()
    }
    .seal()
}

#[test]
fn devmgrd_enforces_single_writer_gen_syncs_inventory_and_tracks_driver_health() {
    let mut svc = DevmgrDaemonService::ZERO;
    let rt = KernelRuntimeTelemetrySnapshot::ZERO;
    let mut payload = [0u8; KERN_DAEMON_PORTAL_PAYLOAD_BYTES];
    let devs = [
        DeviceDesc {
            device_uid: 0x1050_0001,
            bus_kind: 1,
            vendor_id: 0x1AF4,
            device_id: 0x1050,
            class_code: 0x03,
            ..DeviceDesc::empty()
        },
        DeviceDesc {
            device_uid: 0x1052_0002,
            bus_kind: 1,
            vendor_id: 0x1AF4,
            device_id: 0x1052,
            class_code: 0x09,
            ..DeviceDesc::empty()
        },
    ];

    // Ping allowed pre-activation; sync rejected pre-activation.
    let ping = svc.handle_portal_call(
        &call_devmgr(DAEMON_OP_PING, 0, 1, [0; 8]),
        Some(&devs),
        1,
        1,
        &rt,
        10,
        &mut payload,
    );
    assert_eq!(ping.status, 0);
    let rej = svc.handle_portal_call(
        &call_devmgr(DEVMGRD_OP_SYNC_INVENTORY, 1, 2, [0; 8]),
        Some(&devs),
        1,
        1,
        &rt,
        11,
        &mut payload,
    );
    assert_eq!(rej.status, KernelErrorCode::InvalidGeneration.as_u16());

    // Activate generation 2.
    let act = svc.handle_portal_call(
        &call_devmgr(DAEMON_OP_ACTIVATE_GEN, 2, 3, [0; 8]),
        Some(&devs),
        1,
        1,
        &rt,
        12,
        &mut payload,
    );
    assert_eq!(act.status, 0);
    assert_eq!(act.results[0], 2);

    // Sync hardware inventory & record drv.gpu (slot 8) health with 1 fault restart.
    let sync = svc.handle_portal_call(
        &call_devmgr(DEVMGRD_OP_SYNC_INVENTORY, 2, 4, [0; 8]),
        Some(&devs),
        7,
        1,
        &rt,
        13,
        &mut payload,
    );
    assert_eq!(sync.status, 0);
    assert_eq!(sync.results[0], 2);
    assert_eq!(sync.results[2], 7);

    let drv = svc.handle_portal_call(
        &call_devmgr(
            DEVMGRD_OP_RECORD_DRV_HEALTH,
            2,
            5,
            [8, 20, 0x01, 1, 0, 0, 0, 0],
        ),
        Some(&devs),
        7,
        1,
        &rt,
        14,
        &mut payload,
    );
    assert_eq!(drv.status, 0);
    assert_eq!(drv.results[0], 1);
    assert_eq!(drv.results[2], 1);

    // Authoritative bind + quarantine + Page-3 table export.
    let bnd = svc.handle_portal_call(
        &call_devmgr(
            DEVMGRD_OP_BIND_DEVICE,
            2,
            6,
            [0x1050_0001, 0, 0, 0, 0, 0, 0, 0],
        ),
        Some(&devs),
        7,
        1,
        &rt,
        15,
        &mut payload,
    );
    assert_eq!(bnd.status, 0);
    assert_eq!(bnd.results[0], 1);

    let quar = svc.handle_portal_call(
        &call_devmgr(
            DEVMGRD_OP_QUARANTINE_DEVICE,
            2,
            7,
            [0x1052_0002, 0, 0, 0, 0, 0, 0, 0],
        ),
        Some(&devs),
        7,
        1,
        &rt,
        16,
        &mut payload,
    );
    assert_eq!(quar.status, 0);

    // Transient seqlock read failure (None) must fail Busy without wiping quarantine state!
    let busy = svc.handle_portal_call(
        &call_devmgr(DEVMGRD_OP_SYNC_INVENTORY, 2, 8, [0; 8]),
        None,
        7,
        1,
        &rt,
        16,
        &mut payload,
    );
    assert_eq!(busy.status, KernelErrorCode::Busy.as_u16());

    let tbl = svc.handle_portal_call(
        &call_devmgr(DEVMGRD_OP_QUERY_REGISTRY_TABLE, 2, 9, [0; 8]),
        Some(&devs),
        7,
        1,
        &rt,
        17,
        &mut payload,
    );
    assert_eq!(tbl.status, 0);
    assert_eq!(tbl.results[0], 2);
    assert_eq!(tbl.payload_len as usize, 2 * DEVMGR_ENTRY_WIRE_BYTES);
    let e0 = decode_devmgr_entry_16(&payload[..16]).expect("entry 0");
    let e1 = decode_devmgr_entry_16(&payload[16..32]).expect("entry 1");
    assert_eq!(
        (e0.0, e0.1, e0.5, e0.7),
        (0x1050_0001, 1, DeviceLifecycleState::Online as u8, 0)
    );
    assert_eq!(
        (e1.0, e1.1, e1.5, e1.7),
        (0x1052_0002, 0, DeviceLifecycleState::Quarantined as u8, 1)
    );

    // Freeze blocks writes while permitting read-only digest queries.
    let frz = svc.handle_portal_call(
        &call_devmgr(DAEMON_OP_FREEZE_AND_DRAIN, 2, 10, [0; 8]),
        Some(&devs),
        7,
        1,
        &rt,
        18,
        &mut payload,
    );
    assert_eq!(frz.status, 0);
    let q = svc.handle_portal_call(
        &call_devmgr(DEVMGRD_OP_QUERY_DIGEST, 2, 11, [0; 8]),
        Some(&devs),
        7,
        1,
        &rt,
        19,
        &mut payload,
    );
    assert_eq!(q.status, 0);
    assert_eq!(
        (q.results[0], q.results[1], q.results[2], q.results[3]),
        (2, 1, 1, 1)
    );
}
