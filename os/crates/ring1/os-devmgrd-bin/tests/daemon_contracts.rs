//! Contract tests for isolated Ring 1 `DEVMGRD.ELF` (`svc.devmgr`) daemon service.

use os_abi::daemon_portal::{
    DAEMON_OP_ACTIVATE_GEN, DAEMON_OP_FREEZE_AND_DRAIN, DAEMON_OP_PING, DAEMON_SERVICE_DEVMGRD,
    DEVMGRD_OP_QUERY_DIGEST, DEVMGRD_OP_RECORD_DRV_HEALTH, DEVMGRD_OP_SYNC_INVENTORY,
    DaemonCallFrame,
};
use os_abi::device_abi::DeviceDesc;
use os_abi::error::KernelErrorCode;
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
    let devs = [
        DeviceDesc {
            bus_kind: 1,
            vendor_id: 0x1AF4,
            device_id: 0x1050,
            ..DeviceDesc::empty()
        },
        DeviceDesc {
            bus_kind: 1,
            vendor_id: 0x1AF4,
            device_id: 0x1052,
            ..DeviceDesc::empty()
        },
    ];

    // Ping allowed pre-activation; sync rejected pre-activation.
    let ping = svc.handle_portal_call(&call_devmgr(DAEMON_OP_PING, 0, 1, [0; 8]), &devs, 1, 1, 10);
    assert_eq!(ping.status, 0);
    let rej = svc.handle_portal_call(
        &call_devmgr(DEVMGRD_OP_SYNC_INVENTORY, 1, 2, [0; 8]),
        &devs,
        1,
        1,
        11,
    );
    assert_eq!(rej.status, KernelErrorCode::InvalidGeneration.as_u16());

    // Activate generation 2.
    let act = svc.handle_portal_call(
        &call_devmgr(DAEMON_OP_ACTIVATE_GEN, 2, 3, [0; 8]),
        &devs,
        1,
        1,
        12,
    );
    assert_eq!(act.status, 0);
    assert_eq!(act.results[0], 2);

    // Sync hardware inventory & record drv.gpu (slot 8) health with 1 fault restart.
    let sync = svc.handle_portal_call(
        &call_devmgr(DEVMGRD_OP_SYNC_INVENTORY, 2, 4, [0; 8]),
        &devs,
        7,
        1,
        13,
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
        &devs,
        7,
        1,
        14,
    );
    assert_eq!(drv.status, 0);
    assert_eq!(drv.results[0], 1);
    assert_eq!(drv.results[2], 1);

    // Freeze blocks writes while permitting read-only digest queries.
    let frz = svc.handle_portal_call(
        &call_devmgr(DAEMON_OP_FREEZE_AND_DRAIN, 2, 6, [0; 8]),
        &devs,
        7,
        1,
        15,
    );
    assert_eq!(frz.status, 0);
    let q = svc.handle_portal_call(
        &call_devmgr(DEVMGRD_OP_QUERY_DIGEST, 2, 7, [0; 8]),
        &devs,
        7,
        1,
        16,
    );
    assert_eq!(q.status, 0);
    assert_eq!(
        (q.results[0], q.results[1], q.results[2], q.results[3]),
        (2, 1, 1, 1)
    );
}
