//! M3 end-to-end contracts: live 8-col `proc.list` with filters & domain split,
//! AI-Native structured `rescue.diag` + `RESCUE_EVT` single-line formatting,
//! real `storage.list` subtree aggregation + `--include-self` + `storage.object.write/read`
//! + `storage.entry.rename` + `<4 KiB` CRC32C catalog journal round-trip.

use os_abi::console_shm::{ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_MEMORY, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED, DOMAIN_STORAGE,
    KERN_CAP_RIGHT_ALL, OP_COMPOSITOR_FOCUS_SWITCH, OP_PROCMGR_INSPECT, OP_PROCMGR_MEM_STATS,
    OP_PROCMGR_SCHED_STATS, OP_RESCUE_DIAG, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_LIST,
    OP_STORAGE_READ, OP_STORAGE_RENAME, OP_STORAGE_WRITE_NEW_VERSION, SVC_TIER_MAX,
};
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlPrimitiveType, IdlWireWriter};
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm};
use os_abi::proc_snapshot::{
    KernelProcessTableSnapshot, ProcessSnapshotEntry, ProcessSnapshotState,
};
use os_abi::rescue_diag::{
    RESCUE_FLAG_RECOVERABLE, RescueDiagClass, RescueDiagnosticRecord, RescueDiagnosticRing,
    RescueHintCode, RescueLayer,
};
use os_svc_storage::CatalogTreeIndex;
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

#[test]
fn proc_list_renders_real_per_process_rows_and_distinct_domain_badges() {
    let mut state = Box::new(SysdRuntimeState::new());
    assert!(state.init_from_manifest(&SysdBootManifest::EMPTY).is_ok());

    let pt = KernelProcessTableSnapshot::new();
    let entries = [
        ProcessSnapshotEntry {
            pid: 0,
            asid: 0,
            domain_id: 0,
            ring: 0,
            realm: ProcessRealm::KernelCore as u8,
            state: ProcessSnapshotState::Running as u8,
            committed_pages: 16,
            vtime_ticks: 1000,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name("kernel"),
        ProcessSnapshotEntry {
            pid: 1,
            asid: 1,
            domain_id: 3,
            ring: 1,
            realm: ProcessRealm::GovernanceControl as u8,
            state: ProcessSnapshotState::Running as u8,
            committed_pages: 24,
            vtime_ticks: 420,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name("SYSD.ELF"),
        ProcessSnapshotEntry {
            pid: 2,
            asid: 2,
            domain_id: 13,
            ring: 2,
            realm: ProcessRealm::UserSession as u8,
            state: ProcessSnapshotState::Runnable as u8,
            committed_pages: 12,
            vtime_ticks: 88,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name("CONSOLE.ELF"),
        ProcessSnapshotEntry {
            pid: 3,
            asid: 3,
            domain_id: 5,
            ring: 3,
            realm: ProcessRealm::DriverHost as u8,
            state: ProcessSnapshotState::Runnable as u8,
            committed_pages: 8,
            vtime_ticks: 12,
            ..ProcessSnapshotEntry::EMPTY
        }
        .with_name("BLKDRV.ELF"),
    ];
    pt.publish(1, 1, 1000, &entries);
    state.proc_snapshot = pt.read_consistent().unwrap_or_default();

    let telem = KernelFastStatusSnapshot {
        active_procs: 4,
        freshness: DataFreshness::Live as u8,
        ..KernelFastStatusSnapshot::EMPTY
    };

    let mut reply = Box::new(ConsoleIpcReply::empty());
    let mut tt = Box::new(ConsoleTypedTableReply::empty());
    let req = make_req(&state, 1, DOMAIN_PROCMGR, OP_PROCMGR_INSPECT, &[]);
    assert!(state.handle_non_t2_with_typed_table(
        &req,
        peer(),
        telem,
        100,
        &[],
        Some(&mut tt),
        &mut reply,
    ));
    assert_eq!(tt.table.row_count, 4);
    assert_eq!(tt.table.col_count, 8);
    let mut badge_buf = [0u8; 32];
    let n = reply.origin_badge.format_prefix(&mut badge_buf);
    assert_eq!(&badge_buf[..n], b"[R1:proc]");

    // Verify mem.stats and sched.stats emit distinct domain badges ([R1:mm], [R1:sched]).
    let mem_req = make_req(&state, 2, DOMAIN_MEMORY, OP_PROCMGR_MEM_STATS, &[]);
    assert!(state.handle_non_t2_with_typed_table(
        &mem_req,
        peer(),
        telem,
        101,
        &[],
        Some(&mut tt),
        &mut reply,
    ));
    let n = reply.origin_badge.format_prefix(&mut badge_buf);
    assert_eq!(&badge_buf[..n], b"[R1:mm]");

    let sched_req = make_req(&state, 3, DOMAIN_SCHED, OP_PROCMGR_SCHED_STATS, &[]);
    assert!(state.handle_non_t2_with_typed_table(
        &sched_req,
        peer(),
        telem,
        102,
        &[],
        Some(&mut tt),
        &mut reply,
    ));
    let n = reply.origin_badge.format_prefix(&mut badge_buf);
    assert_eq!(&badge_buf[..n], b"[R1:sched]");
}

#[test]
fn rescue_diag_ring_and_online_query_emit_agent_parseable_records() {
    let ring = RescueDiagnosticRing::new();
    let sealed = ring.push_record(RescueDiagnosticRecord {
        layer: RescueLayer::Driver as u8,
        diag_class: RescueDiagClass::DriverCrash as u8,
        domain_id: DOMAIN_STORAGE,
        pid: 3,
        asid: 3,
        err_code: 44,
        fault_vector: 14,
        flags: RESCUE_FLAG_RECOVERABLE,
        tick: 999,
        stage_id: 1,
        detail_code: 0x04,
        subject_id: 2,
        fault_addr: 0xDEAD_BEEF,
        hint_code: RescueHintCode::RestartDriverSlot as u16,
        ..RescueDiagnosticRecord::EMPTY
    });
    let mut line = [0u8; 224];
    let n = sealed.format_rescue_event_line(&mut line);
    let text = core::str::from_utf8(&line[..n]).unwrap_or("");
    assert!(text.starts_with("RESCUE_EVT seq=1 layer=DR "));
    assert!(text.contains("cls=driver_crash"));
    assert!(text.contains("hint=restart_driver"));

    let mut state = Box::new(SysdRuntimeState::new());
    assert!(state.init_from_manifest(&SysdBootManifest::EMPTY).is_ok());
    state.rescue_diag_count = ring.snapshot_latest(&mut state.rescue_diags) as u8;
    let mut reply = Box::new(ConsoleIpcReply::empty());
    let mut tt = Box::new(ConsoleTypedTableReply::empty());
    let req = make_req(&state, 10, DOMAIN_RESCUE, OP_RESCUE_DIAG, &[]);
    assert!(state.handle_non_t2_with_typed_table(
        &req,
        peer(),
        KernelFastStatusSnapshot::EMPTY,
        1000,
        &[],
        Some(&mut tt),
        &mut reply,
    ));
    assert_eq!(tt.table.row_count, 1);
    let mut badge_buf = [0u8; 32];
    let bn = reply.origin_badge.format_prefix(&mut badge_buf);
    assert_eq!(&badge_buf[..bn], b"[R1:resc]");
}

#[test]
fn storage_list_real_aggregation_object_rw_rename_and_journal_roundtrip() {
    let mut state = Box::new(SysdRuntimeState::new());
    assert!(state.init_from_manifest(&SysdBootManifest::EMPTY).is_ok());
    state.storage.sync_online_blk0(16_384, 8_192, 2);

    // 1. `storage.list --include-self true` must show root id=1 + non-zero system & volumes subtrees.
    let mut wire = [0u8; 64];
    let mut w = IdlWireWriter::new(&mut wire);
    assert!(w.write_scalar(5, IdlPrimitiveType::Bool, 1).is_ok());
    let wl = w.bytes_written();
    let req = make_req(&state, 20, DOMAIN_STORAGE, OP_STORAGE_LIST, &wire[..wl]);
    let mut reply = Box::new(ConsoleIpcReply::empty());
    let mut tt = Box::new(ConsoleTypedTableReply::empty());
    assert!(state.handle_non_t2_with_typed_table(
        &req,
        peer(),
        KernelFastStatusSnapshot::EMPTY,
        200,
        &[],
        Some(&mut tt),
        &mut reply,
    ));
    assert!(tt.table.title_str().contains("[id=1 name=/ entries=3]"));
    assert!(tt.table.row_count >= 4);
    assert_eq!(tt.table.row_slice(0).map(|r| r[0]), Some(IdlCell::U64(1)));
    assert!(state.storage.catalog.subtree_logical_bytes(1) > 4096);

    // 2. Create object, write payload, read verified SHA-256 payload, rename it.
    let mut w2_buf = [0u8; 96];
    let mut w2 = IdlWireWriter::new(&mut w2_buf);
    assert!(w2.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(
        w2.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"notes.txt")
            .is_ok()
    );
    assert!(
        w2.write_bytes_field(3, IdlPrimitiveType::BoundedUtf8, b"object")
            .is_ok()
    );
    let w2l = w2.bytes_written();
    let create_req = make_req(
        &state,
        21,
        DOMAIN_STORAGE,
        OP_STORAGE_COLLECTION_CREATE,
        &w2_buf[..w2l],
    );
    assert!(state.handle_non_t2_with_typed_table(
        &create_req,
        peer(),
        KernelFastStatusSnapshot::EMPTY,
        201,
        &[],
        Some(&mut tt),
        &mut reply,
    ));
    assert!(
        reply.receipt_id > 0,
        "mutating T1 op must return receipt_id"
    );
    let obj_id = state
        .storage
        .catalog
        .find_child_id_by_name(1, "notes.txt")
        .unwrap_or(0);
    assert!(obj_id >= 2);

    let mut w3_buf = [0u8; 96];
    let mut w3 = IdlWireWriter::new(&mut w3_buf);
    assert!(w3.write_scalar(1, IdlPrimitiveType::U64, obj_id).is_ok());
    assert!(
        w3.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"gateos-real-payload")
            .is_ok()
    );
    let w3l = w3.bytes_written();
    let write_req = make_req(
        &state,
        22,
        DOMAIN_STORAGE,
        OP_STORAGE_WRITE_NEW_VERSION,
        &w3_buf[..w3l],
    );
    assert!(state.handle_non_t2_with_typed_table(
        &write_req,
        peer(),
        KernelFastStatusSnapshot::EMPTY,
        202,
        &[],
        Some(&mut tt),
        &mut reply,
    ));

    let mut w4_buf = [0u8; 32];
    let mut w4 = IdlWireWriter::new(&mut w4_buf);
    assert!(w4.write_scalar(1, IdlPrimitiveType::U64, obj_id).is_ok());
    let w4l = w4.bytes_written();
    let read_req = make_req(&state, 23, DOMAIN_STORAGE, OP_STORAGE_READ, &w4_buf[..w4l]);
    assert!(state.handle_non_t2_with_typed_table(
        &read_req,
        peer(),
        KernelFastStatusSnapshot::EMPTY,
        203,
        &[],
        Some(&mut tt),
        &mut reply,
    ));
    assert_eq!(tt.table.row_count, 6);
    assert_eq!(
        tt.table.row_slice(5).map(|r| r[1]),
        Some(IdlCell::text("gateos-real-payload"))
    );

    let mut w5_buf = [0u8; 64];
    let mut w5 = IdlWireWriter::new(&mut w5_buf);
    assert!(w5.write_scalar(1, IdlPrimitiveType::U64, obj_id).is_ok());
    assert!(
        w5.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"readme.txt")
            .is_ok()
    );
    let w5l = w5.bytes_written();
    let ren_req = make_req(
        &state,
        24,
        DOMAIN_STORAGE,
        OP_STORAGE_RENAME,
        &w5_buf[..w5l],
    );
    assert!(state.handle_non_t2_with_typed_table(
        &ren_req,
        peer(),
        KernelFastStatusSnapshot::EMPTY,
        204,
        &[],
        Some(&mut tt),
        &mut reply,
    ));
    assert_eq!(
        state.storage.catalog.find_child_id_by_name(1, "readme.txt"),
        Some(obj_id)
    );

    // 3. Serialize catalog to <4 KiB CRC32C journal and deserialize into fresh tree.
    let mut jbuf = [0u8; 4096];
    let jlen = state
        .storage
        .catalog
        .serialize_journal(&mut jbuf)
        .unwrap_or(0);
    assert!(jlen > 0 && jlen <= 4096);
    let mut recovered = CatalogTreeIndex::<64>::default();
    let cnt = recovered.deserialize_journal(&jbuf[..jlen]).unwrap_or(0);
    assert!(cnt >= 5);
    assert_eq!(
        recovered.find_child_id_by_name(1, "readme.txt"),
        Some(obj_id)
    );
    assert_eq!(
        recovered.subtree_logical_bytes(1),
        state.storage.catalog.subtree_logical_bytes(1)
    );

    // 4. `focus.switch --slot 3` bumps monotonic focus_gen and returns receipt_id.
    let before_gen = state.focus_gen;
    let mut wf_buf = [0u8; 32];
    let mut wf = IdlWireWriter::new(&mut wf_buf);
    assert!(wf.write_scalar(1, IdlPrimitiveType::U16, 3).is_ok());
    let wfl = wf.bytes_written();
    let focus_req = make_req(
        &state,
        25,
        DOMAIN_COMPOSITOR,
        OP_COMPOSITOR_FOCUS_SWITCH,
        &wf_buf[..wfl],
    );
    assert!(state.handle_non_t2_with_typed_table(
        &focus_req,
        peer(),
        KernelFastStatusSnapshot::EMPTY,
        205,
        &[],
        Some(&mut tt),
        &mut reply,
    ));
    assert_eq!(state.focus_gen, before_gen + 1);
    assert!(reply.receipt_id > 0);
}
