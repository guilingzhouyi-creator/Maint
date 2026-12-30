//! M8-A Ring 1 clustered `svc.list` / `proc.list --cluster` + zero-heap `os-user-rt`
//! `ServiceClusterRow` SDK + `GEN` column projection contracts.

use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply};
use os_abi::constants::{
    DOMAIN_PROCMGR, KERN_CAP_RIGHT_ALL, OP_PROCMGR_INSPECT, OP_PROCMGR_SVC_LIST, SVC_TIER_MAX,
};
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlPrimitiveType, IdlWireWriter};
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_abi::proc_snapshot::{
    KernelProcessTableSnapshot, ProcessSnapshotEntry, ProcessSnapshotState,
};
use os_abi::service_identity::{
    CanonicalUnitId, ServiceCluster, UNIT_HEALTH_LEAK_SUSPECT, UNIT_HEALTH_READ_ONLY,
    UNIT_HEALTH_WRITER_ACTIVE,
};
use os_sysd_bin::{SysdBootManifest, SysdRuntimeState};
use os_user_rt::decode_svc_list_row;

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

fn make_req(state: &SysdRuntimeState, req_seq: u32, op: u32, wire: &[u8]) -> ConsoleIpcRequest {
    let fp = state
        .registry
        .lookup_by_id(DOMAIN_PROCMGR, op)
        .map_or(0, |c| c.schema_fingerprint());
    let mut req = ConsoleIpcRequest::empty();
    req.req_seq = req_seq;
    req.domain_id = DOMAIN_PROCMGR;
    req.operation_id = op;
    req.schema_fingerprint = fp;
    req.wire_len = wire.len() as u16;
    req.wire_args[..wire.len()].copy_from_slice(wire);
    req
}

fn build_clustered_state() -> Box<SysdRuntimeState> {
    let mut state = Box::new(SysdRuntimeState::new());
    assert!(state.init_from_manifest(&SysdBootManifest::EMPTY).is_ok());

    state.storaged_cutover.state = os_svc_procmgr::CutoverState::ActiveNewWriter;
    state.storaged_cutover.new_write_gen = 2;
    state.storage.catalog_state = os_svc_storage::CatalogRecoveryState::UnsupportedFormat;
    state.runtime_telem.blk_grant_epoch = 4;

    let pt = KernelProcessTableSnapshot::new();
    let entries = [
        ProcessSnapshotEntry {
            pid: 0,
            ring: 0,
            realm: ProcessRealm::KernelCore as u8,
            state: ProcessSnapshotState::Running as u8,
            committed_pages: 16,
            vtime_ticks: 1000,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name(CanonicalUnitId::CoreKernel.canonical_name())
        .with_identity(1, 0, CanonicalUnitId::CoreKernel, 0),
        ProcessSnapshotEntry {
            pid: 1,
            ring: 1,
            realm: ProcessRealm::GovernanceControl as u8,
            state: ProcessSnapshotState::Running as u8,
            committed_pages: 24,
            vtime_ticks: 500,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name(CanonicalUnitId::SysGovernance.canonical_name())
        .with_identity(1, 0, CanonicalUnitId::SysGovernance, 0),
        ProcessSnapshotEntry {
            pid: 17,
            ring: 1,
            realm: ProcessRealm::SystemDaemon as u8,
            state: ProcessSnapshotState::Runnable as u8,
            committed_pages: 18,
            vtime_ticks: 210,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name(CanonicalUnitId::SvcStoraged.canonical_name())
        .with_identity(2, 1, CanonicalUnitId::SvcStoraged, 0),
        ProcessSnapshotEntry {
            pid: 3,
            ring: 3,
            realm: ProcessRealm::DriverHost as u8,
            state: ProcessSnapshotState::Runnable as u8,
            committed_pages: 8,
            vtime_ticks: 40,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name(CanonicalUnitId::DrvBlock.canonical_name())
        .with_identity(1, 1, CanonicalUnitId::DrvBlock, 0),
        ProcessSnapshotEntry {
            pid: 2,
            ring: 2,
            realm: ProcessRealm::UserSession as u8,
            state: ProcessSnapshotState::Runnable as u8,
            committed_pages: 32,
            vtime_ticks: 300,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name(CanonicalUnitId::UiDesktop.canonical_name())
        .with_identity(1, 1, CanonicalUnitId::UiDesktop, 0),
        ProcessSnapshotEntry {
            pid: 20,
            ring: 2,
            realm: ProcessRealm::UserApplication as u8,
            state: ProcessSnapshotState::Runnable as u8,
            committed_pages: 40,
            vtime_ticks: 88,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name(CanonicalUnitId::AppTerminal.canonical_name())
        .with_identity(5, 2, CanonicalUnitId::AppTerminal, UNIT_HEALTH_LEAK_SUSPECT),
    ];
    pt.publish(1, 2, 1000, &entries);
    state.proc_snapshot = pt.read_consistent().unwrap_or_default().into();
    state
}

#[test]
fn svc_list_clusters_units_in_deterministic_order_and_decodes_via_sdk() {
    let mut state = build_clustered_state();
    let telem = KernelFastStatusSnapshot {
        active_procs: 6,
        freshness: DataFreshness::Live as u8,
        ..KernelFastStatusSnapshot::EMPTY
    };
    let mut reply = Box::new(ConsoleIpcReply::empty());
    let mut tt = Box::new(ConsoleTypedTableReply::empty());

    let req = make_req(&state, 1, OP_PROCMGR_SVC_LIST, &[]);
    assert!(state.dispatch_request(&req, peer(), telem, 200, &[], &mut tt, &mut reply));
    assert_eq!(tt.table.col_count, 8);
    assert_eq!(tt.table.row_count, 6);

    let r0 = decode_svc_list_row(&tt.table, 0);
    let r2 = decode_svc_list_row(&tt.table, 2);
    let r3 = decode_svc_list_row(&tt.table, 3);
    let r5 = decode_svc_list_row(&tt.table, 5);
    assert_eq!(
        r0.map(|r| (r.cluster, r.unit_name, r.pid, r.instance_gen)),
        Some((ServiceCluster::Core, "core.kernel", 0, 1))
    );
    assert_eq!(
        r2.map(|r| (r.cluster, r.unit_name, r.write_gen, r.health_flags)),
        Some((
            ServiceCluster::Daemon,
            "svc.storaged",
            2,
            UNIT_HEALTH_WRITER_ACTIVE | UNIT_HEALTH_READ_ONLY
        ))
    );
    assert_eq!(
        r3.map(|r| (r.cluster, r.unit_name, r.write_gen)),
        Some((ServiceCluster::Driver, "drv.block", 4))
    );
    assert_eq!(
        r5.map(|r| (r.cluster, r.unit_name, r.instance_gen, r.health_flags)),
        Some((
            ServiceCluster::App,
            "app.terminal",
            5,
            UNIT_HEALTH_LEAK_SUSPECT
        ))
    );

    // Filter `svc.list --cluster daemon` returns strictly daemon rows.
    let mut wbuf = [0u8; 32];
    let mut w = IdlWireWriter::new(&mut wbuf);
    assert!(
        w.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"daemon")
            .is_ok()
    );
    let wlen = w.bytes_written();
    let req_f = make_req(&state, 2, OP_PROCMGR_SVC_LIST, &wbuf[..wlen]);
    assert!(state.dispatch_request(&req_f, peer(), telem, 201, &[], &mut tt, &mut reply));
    assert_eq!(tt.table.row_count, 1);
    assert_eq!(
        decode_svc_list_row(&tt.table, 0).map(|r| r.unit_name),
        Some("svc.storaged")
    );

    // Filter `proc.list --cluster app` projects canonical UNIT + GEN + CLUSTER columns.
    let mut pbuf = [0u8; 32];
    let mut pw = IdlWireWriter::new(&mut pbuf);
    assert!(
        pw.write_bytes_field(3, IdlPrimitiveType::BoundedUtf8, b"app")
            .is_ok()
    );
    let plen = pw.bytes_written();
    let req_p = make_req(&state, 3, OP_PROCMGR_INSPECT, &pbuf[..plen]);
    assert!(state.dispatch_request(&req_p, peer(), telem, 202, &[], &mut tt, &mut reply));
    assert_eq!(tt.table.row_count, 1);
    assert_eq!(
        tt.table.row_slice(0).map(|r| (r[0], r[1], r[2], r[3])),
        Some((
            IdlCell::U64(20),
            IdlCell::from_str_trunc("app.terminal"),
            IdlCell::U64(5),
            IdlCell::from_str_trunc("app"),
        ))
    );
}
