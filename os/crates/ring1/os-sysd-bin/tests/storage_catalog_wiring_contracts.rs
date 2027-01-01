//! Stage S2 Ring 1 visual storage & catalog tree wiring contracts:
//! proves all 32/32 core IDL ops project online into `CatalogProjectionView`, and verifies
//! `disk.partitions`, `storage.list`, `storage.stat --tree`, `storage.collection.create`,
//! `storage.delete` / `--restore`, `Ctrl+P` preview zero-write semantics, and watch events.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply,
};
use os_abi::constants::{
    DOMAIN_STORAGE, KERN_CAP_RIGHT_ALL, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_DELETE,
    OP_STORAGE_DISK_PARTITIONS, OP_STORAGE_LIST, OP_STORAGE_SNAPSHOT, OP_STORAGE_STAT,
    SVC_TIER_MAX,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlPrimitiveType, IdlWireWriter};
use os_abi::operation_abi::{AuthenticatedPeer, CatalogEntryState, DataFreshness, ProcessRealm};
use os_abi::storage_fs_abi::{PartitionDesc, PartitionScheme, StorageWatchKind};
use os_svc_bus::{CORE_DOMAIN_CONTRACT_COUNT, project_registry_to_view_checked};
use os_sysd_bin::SysdRuntimeState;

fn admin_peer() -> AuthenticatedPeer {
    AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: os_abi::constants::DOMAIN_CONSOLE,
        caller_realm: ProcessRealm::UserSession as u8,
        session_id: 1,
        session_max_tier: SVC_TIER_MAX,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        ..AuthenticatedPeer::default()
    }
}

fn live_telem() -> KernelFastStatusSnapshot {
    KernelFastStatusSnapshot {
        active_procs: 5,
        mem_committed_pages: 128,
        mem_total_pages: 65_536,
        policy_epoch: 1,
        freshness: DataFreshness::Live as u8,
        provider_ready_flags: 1,
        ..KernelFastStatusSnapshot::EMPTY
    }
}

fn build_req(
    state: &SysdRuntimeState,
    seq: u32,
    op_id: u32,
    flags: u16,
    wire: &[u8],
) -> ConsoleIpcRequest {
    let fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, op_id)
        .map_or(0, |c| c.schema_fingerprint());
    let mut req = ConsoleIpcRequest {
        req_seq: seq,
        domain_id: DOMAIN_STORAGE,
        operation_id: op_id,
        request_flags: flags,
        schema_fingerprint: fp,
        wire_len: wire.len() as u16,
        ..ConsoleIpcRequest::empty()
    };
    req.wire_args[..wire.len()].copy_from_slice(wire);
    req
}

#[test]
fn s2_all_32_core_ops_project_online_into_catalog_view_32() {
    let mut state = SysdRuntimeState::new();
    assert_eq!(state.init_default(), Ok(()));
    assert_eq!(CORE_DOMAIN_CONTRACT_COUNT, 76);
    assert_eq!(state.registry.count(), 76);

    let mut view: CatalogProjectionView = CatalogProjectionView::new();
    let projected = project_registry_to_view_checked(
        &state.registry,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        u32::MAX,
        |dom, op| {
            state.query_routes.resolve(dom, op).is_some()
                || state.handler_routes.resolve(dom, op).is_some()
                || state.t2_routes.has_route(dom, op)
        },
        &mut view,
    );
    assert_eq!(projected, 76);
    for verb in [
        "disk.partitions",
        "storage.list",
        "storage.stat",
        "storage.collection.create",
        "storage.delete",
        "time.now",
        "time.status",
        "time.tz.set",
        "time.calibrate",
        "cursor.status",
        "cursor.size",
        "cursor.config",
        "cursor.conflicts",
    ] {
        let entry = view.lookup_by_name(verb);
        assert!(entry.is_some(), "missing catalog projection for `{verb}`");
        assert_eq!(
            entry.map(|e| e.entry_state),
            Some(CatalogEntryState::ExecutableNow),
            "`{verb}` must project ExecutableNow"
        );
    }
}

#[test]
fn s2_disk_partitions_returns_raw_fallback_and_probed_gpt_rows() {
    let mut state = SysdRuntimeState::new();
    assert_eq!(state.init_default(), Ok(()));

    let req = build_req(&state, 1, OP_STORAGE_DISK_PARTITIONS, 0, &[]);
    let mut reply = ConsoleIpcReply::empty();
    let mut tt = ConsoleTypedTableReply::empty();
    assert!(state.dispatch_request(
        &req,
        admin_peer(),
        live_telem(),
        10,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(tt.validate(1), Ok(()));
    assert_eq!(tt.table.row_count, 1);
    assert_eq!(tt.table.rows[0][1], IdlCell::text("raw-s0"));
    assert_eq!(tt.table.rows[0][4], IdlCell::text("no-disk"));

    // Populate a probed GPT partition entry into Ring 1 storage state and re-query.
    let mut p0 = PartitionDesc {
        index: 1,
        scheme: PartitionScheme::Gpt as u8,
        start_lba: 2048,
        sector_count: 8192,
        ..PartitionDesc::ZERO
    };
    let lbl = b"gateos-pool";
    p0.name[..lbl.len()].copy_from_slice(lbl);
    p0.name_len = lbl.len() as u8;
    state.storage.partitions[0] = p0;
    state.storage.partition_count = 1;
    state.storage.partition_scheme = PartitionScheme::Gpt;

    let req2 = build_req(&state, 2, OP_STORAGE_DISK_PARTITIONS, 0, &[]);
    assert!(state.dispatch_request(
        &req2,
        admin_peer(),
        live_telem(),
        11,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(tt.table.row_count, 1);
    assert_eq!(tt.table.rows[0][0], IdlCell::U64(1));
    assert_eq!(tt.table.rows[0][1], IdlCell::text("gpt"));
    assert_eq!(tt.table.rows[0][2], IdlCell::U64(2048));
    assert_eq!(tt.table.rows[0][3], IdlCell::Bytes(8192 * 512));
    assert_eq!(tt.table.rows[0][4], IdlCell::text("gateos-pool"));
}

#[test]
fn s2_storage_list_pagination_and_stat_with_tree_aggregation() {
    let mut state = SysdRuntimeState::new();
    assert_eq!(state.init_default(), Ok(()));

    let mut reply = ConsoleIpcReply::empty();
    let mut tt = ConsoleTypedTableReply::empty();
    let req_list = build_req(&state, 1, OP_STORAGE_LIST, 0, &[]);
    assert!(state.dispatch_request(
        &req_list,
        admin_peer(),
        live_telem(),
        20,
        &[],
        &mut tt,
        &mut reply,
    ));
    assert_eq!(tt.validate(1), Ok(()));
    assert_eq!(tt.table.row_count, 3, "seeded system, volumes, snapshots");
    assert_eq!(tt.table.rows[0][2], IdlCell::text("system"));
    assert_eq!(tt.table.rows[1][2], IdlCell::text("volumes"));
    assert_eq!(tt.table.rows[2][2], IdlCell::text("snapshots"));

    // Cursor pagination: offset=1, limit=1 with matching expected-epoch returns strictly `volumes`.
    let ep = state.storage.catalog.catalog_epoch();
    let mut wire = [0u8; 64];
    let mut w = IdlWireWriter::new(&mut wire);
    assert!(w.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(w.write_scalar(2, IdlPrimitiveType::U32, 1).is_ok());
    assert!(w.write_scalar(3, IdlPrimitiveType::U16, 1).is_ok());
    assert!(
        w.write_scalar(6, IdlPrimitiveType::U32, u64::from(ep))
            .is_ok()
    );
    let len = w.bytes_written();
    let req_page = build_req(&state, 2, OP_STORAGE_LIST, 0, &wire[..len]);
    assert!(state.dispatch_request(
        &req_page,
        admin_peer(),
        live_telem(),
        21,
        &[],
        &mut tt,
        &mut reply,
    ));
    assert_eq!(tt.table.row_count, 1);
    assert_eq!(tt.table.rows[0][2], IdlCell::text("volumes"));

    // `storage.stat --entry-id 1 --tree true` includes iterative subtree metrics.
    let mut sw = [0u8; 32];
    let mut sw_w = IdlWireWriter::new(&mut sw);
    assert!(sw_w.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(sw_w.write_scalar(2, IdlPrimitiveType::Bool, 1).is_ok());
    let sw_len = sw_w.bytes_written();
    let req_stat = build_req(&state, 3, OP_STORAGE_STAT, 0, &sw[..sw_len]);
    assert!(state.dispatch_request(
        &req_stat,
        admin_peer(),
        live_telem(),
        22,
        &[],
        &mut tt,
        &mut reply,
    ));
    assert_eq!(tt.table.row_count, 12, "7 base rows + 5 tree rows");
    assert_eq!(tt.table.rows[7][0], IdlCell::text("tree_entries"));
    assert_eq!(tt.table.rows[7][1], IdlCell::U64(5));
}

#[test]
fn s2_storage_create_quarantine_restore_preview_and_watch_events() {
    let mut state = SysdRuntimeState::new();
    assert_eq!(state.init_default(), Ok(()));
    assert_eq!(state.storage.catalog.live_count(), 5);

    let mut reply = ConsoleIpcReply::empty();
    let mut tt = ConsoleTypedTableReply::empty();
    let mut wire = [0u8; 96];
    let mut w = IdlWireWriter::new(&mut wire);
    assert!(w.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(
        w.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"projects")
            .is_ok()
    );
    assert!(
        w.write_bytes_field(3, IdlPrimitiveType::BoundedUtf8, b"collection")
            .is_ok()
    );
    let len = w.bytes_written();

    // 1. Ctrl+P preview performs 0 mutations and emits 0 watch events.
    let initial_live = state.storage.catalog.live_count();
    assert!(
        initial_live >= 5,
        "root + 3 collections + system/boot.manifest"
    );
    let req_prev = build_req(
        &state,
        10,
        OP_STORAGE_COLLECTION_CREATE,
        CONSOLE_IPC_FLAG_PREVIEW,
        &wire[..len],
    );
    assert!(state.dispatch_request(
        &req_prev,
        admin_peer(),
        live_telem(),
        30,
        &[],
        &mut tt,
        &mut reply
    ));
    assert!(tt.notice_str().contains("PREVIEW"));
    assert_eq!(state.storage.catalog.live_count(), initial_live);
    assert_eq!(state.storage.pending_watch_kind, 0);

    // 2. Commit creates `projects` and queues EntryCreated watch event.
    let req_create = build_req(&state, 11, OP_STORAGE_COLLECTION_CREATE, 0, &wire[..len]);
    assert!(state.dispatch_request(
        &req_create,
        admin_peer(),
        live_telem(),
        31,
        &[],
        &mut tt,
        &mut reply
    ));
    let created_id = state
        .storage
        .catalog
        .find_child_id_by_name(1, "projects")
        .unwrap_or(0);
    assert!(created_id >= 5);
    assert!(tt.notice_str().contains("CREATED id="));
    assert_eq!(state.storage.catalog.live_count(), initial_live + 1);
    assert_eq!(
        state.storage.pending_watch_kind,
        StorageWatchKind::EntryCreated as u8
    );

    // 3. Duplicate name and path traversal both fail closed.
    let req_dup = build_req(&state, 12, OP_STORAGE_COLLECTION_CREATE, 0, &wire[..len]);
    assert!(!state.dispatch_request(
        &req_dup,
        admin_peer(),
        live_telem(),
        32,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(reply.status, KernelErrorCode::ProviderConflict.as_u16());

    let mut bad_w = [0u8; 64];
    let mut bw = IdlWireWriter::new(&mut bad_w);
    assert!(bw.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(
        bw.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"../escape")
            .is_ok()
    );
    let blen = bw.bytes_written();
    let req_bad = build_req(&state, 13, OP_STORAGE_COLLECTION_CREATE, 0, &bad_w[..blen]);
    assert!(!state.dispatch_request(
        &req_bad,
        admin_peer(),
        live_telem(),
        33,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(reply.status, KernelErrorCode::InvalidUri.as_u16());

    // 4. Root deletion (id=1 < min_val=2) is strictly rejected before mutation.
    let mut root_del = [0u8; 32];
    let mut rdw = IdlWireWriter::new(&mut root_del);
    assert!(rdw.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    let rd_len = rdw.bytes_written();
    let req_root_del = build_req(&state, 14, OP_STORAGE_DELETE, 0, &root_del[..rd_len]);
    assert!(!state.dispatch_request(
        &req_root_del,
        admin_peer(),
        live_telem(),
        34,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(reply.status, KernelErrorCode::Overrun.as_u16());

    // 5. Quarantine delete is reversible and queues EntryQuarantined -> EntryRestored.
    let mut del_w = [0u8; 32];
    let mut dw = IdlWireWriter::new(&mut del_w);
    assert!(
        dw.write_scalar(1, IdlPrimitiveType::U64, created_id)
            .is_ok()
    );
    let dlen = dw.bytes_written();
    let req_del = build_req(&state, 15, OP_STORAGE_DELETE, 0, &del_w[..dlen]);
    assert!(state.dispatch_request(
        &req_del,
        admin_peer(),
        live_telem(),
        35,
        &[],
        &mut tt,
        &mut reply
    ));
    assert!(tt.notice_str().contains("QUARANTINED"));
    assert_eq!(
        state.storage.pending_watch_kind,
        StorageWatchKind::EntryQuarantined as u8
    );

    let mut res_w = [0u8; 32];
    let mut rw = IdlWireWriter::new(&mut res_w);
    assert!(
        rw.write_scalar(1, IdlPrimitiveType::U64, created_id)
            .is_ok()
    );
    assert!(rw.write_scalar(2, IdlPrimitiveType::Bool, 1).is_ok());
    let rlen = rw.bytes_written();
    let req_res = build_req(&state, 16, OP_STORAGE_DELETE, 0, &res_w[..rlen]);
    assert!(state.dispatch_request(
        &req_res,
        admin_peer(),
        live_telem(),
        36,
        &[],
        &mut tt,
        &mut reply
    ));
    assert!(tt.notice_str().contains("RESTORED"));
    assert_eq!(
        state.storage.pending_watch_kind,
        StorageWatchKind::EntryRestored as u8
    );

    // 6. Snapshot queues SnapshotCreated watch event.
    let req_snap = build_req(&state, 17, OP_STORAGE_SNAPSHOT, 0, &[]);
    assert!(state.dispatch_request(
        &req_snap,
        admin_peer(),
        live_telem(),
        37,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(
        state.storage.pending_watch_kind,
        StorageWatchKind::SnapshotCreated as u8
    );
}
