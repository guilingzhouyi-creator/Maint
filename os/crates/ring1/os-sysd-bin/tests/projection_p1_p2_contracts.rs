//! Wave A1 / CONSOLE_PROJECTION.md P1–P2 contracts:
//! - Machine `REPLY_FLAG_ACTION_COMMITTED` governs workspace activation (independent of notice wording/language)
//! - Per-source Domain A read failures degrade accurately to `Unavailable` (never seen) or `Stale` (seen once)
//! - `storage.list` returns 0 rows on empty collections (no fake `(no entries)` row), supports limit up to 24
//!   including `--include-self`, and sets `REPLY_FLAG_HAS_MORE_PAGES` when more children remain.

use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply,
    REPLY_FLAG_ACTION_COMMITTED, REPLY_FLAG_HAS_MORE_PAGES,
};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_NS, DOMAIN_PROCMGR, DOMAIN_STORAGE, KERN_CAP_RIGHT_ALL,
    OP_NS_WORKSPACE_ACTIVATE, OP_PROCMGR_INSPECT, OP_STORAGE_COLLECTION_CREATE, OP_STORAGE_LIST,
    SVC_TIER_MAX,
};
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlPrimitiveType, IdlWireWriter};
use os_abi::operation_abi::{AuthenticatedPeer, DataFreshness, ProcessRealm, ResourceKind};
use os_svc_bus::{WorkspaceDepSpec, WorkspaceManifest};
use os_sysd_bin::{BootVolumeSpec, SysdBootManifest, SysdRuntimeState};

fn peer() -> AuthenticatedPeer {
    AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: DOMAIN_CONSOLE,
        caller_realm: ProcessRealm::UserSession as u8,
        session_id: 1,
        session_max_tier: SVC_TIER_MAX,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        ..AuthenticatedPeer::default()
    }
}

fn live_telem() -> KernelFastStatusSnapshot {
    KernelFastStatusSnapshot {
        devices_discovered: 2,
        devices_online: 1,
        provider_ready_flags: 1,
        freshness: DataFreshness::Live as u8,
        policy_epoch: 1,
        ..KernelFastStatusSnapshot::EMPTY
    }
}

fn req_for(
    state: &SysdRuntimeState,
    seq: u32,
    dom: u16,
    op: u32,
    flags: u16,
    wire: &[u8],
) -> ConsoleIpcRequest {
    let fp = state
        .registry
        .lookup_by_id(dom, op)
        .map_or(0, |c| c.schema_fingerprint());
    let mut r = ConsoleIpcRequest {
        req_seq: seq,
        domain_id: dom,
        operation_id: op,
        request_flags: flags,
        schema_fingerprint: fp,
        wire_len: wire.len() as u16,
        ..ConsoleIpcRequest::empty()
    };
    r.wire_args[..wire.len()].copy_from_slice(wire);
    r
}

#[test]
fn workspace_activation_sets_machine_committed_flag_only_when_non_preview_and_runnable() {
    const VOLS: &[BootVolumeSpec] = &[BootVolumeSpec {
        volume_id: 20,
        generation: 2,
        alias: "dev-vol",
        read_only_media: false,
        needs_journal_replay: false,
    }];
    const DEPS: &[WorkspaceDepSpec] = &[WorkspaceDepSpec {
        kind: ResourceKind::Volume,
        resource_id: 20,
        generation: 2,
        requirement_tag: 1,
        required_interface_ver: 1,
        optional: false,
        label: "vol:dev",
    }];
    const WS: &[WorkspaceManifest<'_>] = &[WorkspaceManifest {
        name: "build-only",
        root_resource_id: 100,
        deps: DEPS,
    }];
    let mut state = Box::new(SysdRuntimeState::new());
    assert_eq!(
        state.init_from_manifest(&SysdBootManifest {
            volumes: VOLS,
            workspaces: WS,
        }),
        Ok(())
    );
    let mut wbuf = [0u8; 48];
    let mut w = IdlWireWriter::new(&mut wbuf);
    assert!(
        w.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"build-only")
            .is_ok()
    );
    let wlen = w.bytes_written();
    let mut reply = Box::new(ConsoleIpcReply::empty());
    let mut tt = Box::new(ConsoleTypedTableReply::empty());

    // 1. Preview ready MUST NOT set REPLY_FLAG_ACTION_COMMITTED.
    let preview_req = req_for(
        &state,
        1,
        DOMAIN_NS,
        OP_NS_WORKSPACE_ACTIVATE,
        CONSOLE_IPC_FLAG_PREVIEW,
        &wbuf[..wlen],
    );
    assert!(state.dispatch_request(
        &preview_req,
        peer(),
        live_telem(),
        10,
        WS,
        &mut tt,
        &mut reply
    ));
    assert_eq!(tt.flags & REPLY_FLAG_ACTION_COMMITTED, 0);

    // 2. Non-preview ready MUST set REPLY_FLAG_ACTION_COMMITTED.
    let commit_req = req_for(
        &state,
        2,
        DOMAIN_NS,
        OP_NS_WORKSPACE_ACTIVATE,
        0,
        &wbuf[..wlen],
    );
    assert!(state.dispatch_request(
        &commit_req,
        peer(),
        live_telem(),
        11,
        WS,
        &mut tt,
        &mut reply
    ));
    assert_ne!(tt.flags & REPLY_FLAG_ACTION_COMMITTED, 0);

    // 3. Replugging volume 20 bumps gen 2 -> 3: non-preview blocked MUST clear ACTION_COMMITTED.
    assert_eq!(state.volumes.replug_volume(20), Ok(3));
    let blocked_req = req_for(
        &state,
        3,
        DOMAIN_NS,
        OP_NS_WORKSPACE_ACTIVATE,
        0,
        &wbuf[..wlen],
    );
    assert!(state.dispatch_request(
        &blocked_req,
        peer(),
        live_telem(),
        12,
        WS,
        &mut tt,
        &mut reply
    ));
    assert_eq!(tt.flags & REPLY_FLAG_ACTION_COMMITTED, 0);
}

#[test]
fn per_source_freshness_degrades_to_unavailable_or_stale_and_storage_list_has_zero_fake_rows() {
    let mut state = Box::new(SysdRuntimeState::new());
    assert_eq!(state.init_default(), Ok(()));
    let mut reply = Box::new(ConsoleIpcReply::empty());
    let mut tt = Box::new(ConsoleTypedTableReply::empty());

    // 1. Proc table fails on first read -> reply freshness MUST be Unavailable even when fast_status is Live.
    state.source_freshness.proc_table.record(false);
    let proc_req = req_for(&state, 10, DOMAIN_PROCMGR, OP_PROCMGR_INSPECT, 0, &[]);
    assert!(state.dispatch_request(
        &proc_req,
        peer(),
        live_telem(),
        20,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(tt.freshness, DataFreshness::Unavailable as u8);

    // 2. Proc table succeeds once then fails -> reply freshness MUST be Stale (never faked Live).
    state.source_freshness.proc_table.record(true);
    state.source_freshness.proc_table.record(false);
    assert!(state.dispatch_request(
        &proc_req,
        peer(),
        live_telem(),
        21,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(tt.freshness, DataFreshness::Stale as u8);

    // 3. Empty collection returns strictly 0 data rows (no fake `(no entries)` placeholder).
    let mut cbuf = [0u8; 64];
    let mut cw = IdlWireWriter::new(&mut cbuf);
    assert!(cw.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(
        cw.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"empty_dir")
            .is_ok()
    );
    assert!(
        cw.write_bytes_field(3, IdlPrimitiveType::BoundedUtf8, b"collection")
            .is_ok()
    );
    let clen = cw.bytes_written();
    let create_req = req_for(
        &state,
        11,
        DOMAIN_STORAGE,
        OP_STORAGE_COLLECTION_CREATE,
        0,
        &cbuf[..clen],
    );
    assert!(state.dispatch_request(
        &create_req,
        peer(),
        live_telem(),
        22,
        &[],
        &mut tt,
        &mut reply
    ));
    let dir_id = state
        .storage
        .catalog
        .find_child_id_by_name(1, "empty_dir")
        .unwrap_or(0);
    assert!(dir_id >= 2);

    let mut lbuf = [0u8; 32];
    let mut lw = IdlWireWriter::new(&mut lbuf);
    assert!(lw.write_scalar(1, IdlPrimitiveType::U64, dir_id).is_ok());
    let llen = lw.bytes_written();
    let list_empty = req_for(
        &state,
        12,
        DOMAIN_STORAGE,
        OP_STORAGE_LIST,
        0,
        &lbuf[..llen],
    );
    assert!(state.dispatch_request(
        &list_empty,
        peer(),
        live_telem(),
        23,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(tt.table.row_count, 0, "empty collection must emit 0 rows");
    assert_eq!(tt.flags & REPLY_FLAG_HAS_MORE_PAGES, 0);

    // 4. Root collection with limit=2 & include_self=true emits 1 self + 1 child and sets HAS_MORE_PAGES.
    let mut pbuf = [0u8; 48];
    let mut pw = IdlWireWriter::new(&mut pbuf);
    assert!(pw.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(pw.write_scalar(3, IdlPrimitiveType::U16, 2).is_ok());
    assert!(pw.write_scalar(5, IdlPrimitiveType::Bool, 1).is_ok());
    let plen = pw.bytes_written();
    let list_paged = req_for(
        &state,
        13,
        DOMAIN_STORAGE,
        OP_STORAGE_LIST,
        0,
        &pbuf[..plen],
    );
    assert!(state.dispatch_request(
        &list_paged,
        peer(),
        live_telem(),
        24,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(tt.table.row_count, 2);
    assert_ne!(tt.flags & REPLY_FLAG_HAS_MORE_PAGES, 0);

    // 5. C3 pagination regression: include_self=true & limit=1 MUST emit at most 1 row
    //    and MUST NOT advance cursor past undelivered child 0.
    let mut p1 = [0u8; 48];
    let mut pw1 = IdlWireWriter::new(&mut p1);
    assert!(pw1.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(pw1.write_scalar(3, IdlPrimitiveType::U16, 1).is_ok());
    assert!(pw1.write_scalar(5, IdlPrimitiveType::Bool, 1).is_ok());
    let l1 = pw1.bytes_written();
    let list_one = req_for(&state, 14, DOMAIN_STORAGE, OP_STORAGE_LIST, 0, &p1[..l1]);
    assert!(state.dispatch_request(
        &list_one,
        peer(),
        live_telem(),
        25,
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(
        tt.table.row_count, 1,
        "include_self=true with limit=1 must emit exactly 1 row (self only)"
    );
    assert_ne!(tt.flags & REPLY_FLAG_HAS_MORE_PAGES, 0);
    let mut out_zero = [os_abi::storage_fs_abi::StorageDirEntry::ZERO; 4];
    let (w0, cur0) =
        state
            .storage
            .catalog
            .list_projection_page(1, 0, 0, None, false, false, &mut out_zero);
    assert_eq!(w0, 0);
    assert_eq!(cur0.next_cursor, 0, "limit=0 must not advance cursor");
    assert_eq!(cur0.has_more, 1);

    // 6. Snapshot-bound projection pagination matrix:
    //    `include_self in {false, true} x limit in {1, 2, 3, 16, 24}` (10 cases) MUST match full page.
    let extract_ids = |t: &os_abi::idl::IdlResultTable| -> Vec<u64> {
        (0..usize::from(t.row_count))
            .filter_map(|r| match t.row_slice(r)?.first()? {
                os_abi::idl::IdlCell::U64(v) => Some(*v),
                _ => None,
            })
            .collect()
    };
    let cur_epoch = state.storage.catalog.catalog_epoch();
    let mut seq = 15u32;
    for inc_self in [false, true] {
        let mut full_b = [0u8; 48];
        let mut fw = IdlWireWriter::new(&mut full_b);
        assert!(fw.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
        assert!(fw.write_scalar(3, IdlPrimitiveType::U16, 24).is_ok());
        assert!(
            fw.write_scalar(5, IdlPrimitiveType::Bool, u64::from(inc_self))
                .is_ok()
        );
        let fl = fw.bytes_written();
        let full_req = req_for(
            &state,
            seq,
            DOMAIN_STORAGE,
            OP_STORAGE_LIST,
            0,
            &full_b[..fl],
        );
        seq += 1;
        assert!(state.dispatch_request(
            &full_req,
            peer(),
            live_telem(),
            26,
            &[],
            &mut tt,
            &mut reply
        ));
        let full_ids = extract_ids(&tt.table);
        assert!(full_ids.len() >= 3);

        for limit in [1u16, 2, 3, 16, 24] {
            let mut paged_ids = Vec::new();
            let mut cursor = 0u32;
            for _step in 0u32..16 {
                let mut pb = [0u8; 96];
                let mut w = IdlWireWriter::new(&mut pb);
                assert!(w.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
                assert!(
                    w.write_scalar(2, IdlPrimitiveType::U32, u64::from(cursor))
                        .is_ok()
                );
                assert!(
                    w.write_scalar(3, IdlPrimitiveType::U16, u64::from(limit))
                        .is_ok()
                );
                assert!(
                    w.write_scalar(5, IdlPrimitiveType::Bool, u64::from(inc_self))
                        .is_ok()
                );
                if cursor > 0 {
                    assert!(
                        w.write_scalar(6, IdlPrimitiveType::U32, u64::from(cur_epoch))
                            .is_ok()
                    );
                }
                let pl = w.bytes_written();
                let req = req_for(&state, seq, DOMAIN_STORAGE, OP_STORAGE_LIST, 0, &pb[..pl]);
                seq += 1;
                assert!(state.dispatch_request(
                    &req,
                    peer(),
                    live_telem(),
                    u64::from(seq),
                    &[],
                    &mut tt,
                    &mut reply
                ));
                let rows = extract_ids(&tt.table);
                assert!(rows.len() <= usize::from(limit));
                cursor += rows.len() as u32;
                paged_ids.extend(rows);
                if (tt.flags & REPLY_FLAG_HAS_MORE_PAGES) == 0 {
                    break;
                }
            }
            assert_eq!(
                paged_ids, full_ids,
                "include_self={inc_self} limit={limit} must match full page"
            );
        }
    }

    // 7. Zero-compat fail-closed continuation: cursor > 0 without expected-epoch MUST fail with StalePolicyEpoch.
    let mut no_ep = [0u8; 48];
    let mut nw = IdlWireWriter::new(&mut no_ep);
    assert!(nw.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(nw.write_scalar(2, IdlPrimitiveType::U32, 1).is_ok());
    assert!(nw.write_scalar(3, IdlPrimitiveType::U16, 1).is_ok());
    let nlen = nw.bytes_written();
    let req_no_ep = req_for(
        &state,
        seq,
        DOMAIN_STORAGE,
        OP_STORAGE_LIST,
        0,
        &no_ep[..nlen],
    );
    seq += 1;
    assert!(!state.dispatch_request(
        &req_no_ep,
        peer(),
        live_telem(),
        u64::from(seq),
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(
        reply.status,
        os_abi::error::KernelErrorCode::StalePolicyEpoch.as_u16()
    );

    // 8. Mutating catalog advances catalog_epoch -> stale expected-epoch continuation fails with StalePolicyEpoch.
    assert!(
        state
            .storage
            .catalog
            .create_entry(
                1,
                "ep_bump",
                os_abi::storage_fs_abi::StorageEntryKind::Collection,
                1,
                0,
                0,
                99
            )
            .is_ok()
    );
    assert_ne!(state.storage.catalog.catalog_epoch(), cur_epoch);
    let mut stale_ep = [0u8; 64];
    let mut sw = IdlWireWriter::new(&mut stale_ep);
    assert!(sw.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(sw.write_scalar(2, IdlPrimitiveType::U32, 1).is_ok());
    assert!(sw.write_scalar(3, IdlPrimitiveType::U16, 1).is_ok());
    assert!(
        sw.write_scalar(6, IdlPrimitiveType::U32, u64::from(cur_epoch))
            .is_ok()
    );
    let slen = sw.bytes_written();
    let req_stale = req_for(
        &state,
        seq,
        DOMAIN_STORAGE,
        OP_STORAGE_LIST,
        0,
        &stale_ep[..slen],
    );
    assert!(!state.dispatch_request(
        &req_stale,
        peer(),
        live_telem(),
        u64::from(seq + 1),
        &[],
        &mut tt,
        &mut reply
    ));
    assert_eq!(
        reply.status,
        os_abi::error::KernelErrorCode::StalePolicyEpoch.as_u16()
    );
}
