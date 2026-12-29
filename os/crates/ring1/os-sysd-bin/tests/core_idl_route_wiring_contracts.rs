//! Phase 1 Stage F1 full-wiring contracts: all 27 core IDL ops routed (zero `ToolNotFound`),
//! honest disk telemetry (never aliases RAM), targeted `storage.unmount --target` + flush,
//! `storage.mount --mode rw` conditional approval detection, `idl.inspect`, `ns.mounts.stat`,
//! `storage.cache.plan`, `storage.object.snapshot`, T2 `Ctrl+P` preview (0 writes), real
//! `compositor.stats` counters, and honest `project_registry_to_view_checked` availability.

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcReply, ConsoleIpcRequest, ConsoleTypedTableReply,
};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_IDL_REGISTRY, DOMAIN_NS, DOMAIN_STORAGE, IDL_CONTRACT_LOCAL_RING2,
    KERN_CAP_RIGHT_ALL, OP_COMPOSITOR_STATS, OP_IDL_SCHEMA_INSPECT, OP_NS_STAT,
    OP_STORAGE_CACHE_PLAN, OP_STORAGE_DISK_FORMAT, OP_STORAGE_DISK_LIST, OP_STORAGE_GROWTH_QUERY,
    OP_STORAGE_MOUNT, OP_STORAGE_POOL_INSPECT, OP_STORAGE_SNAPSHOT, OP_STORAGE_UNMOUNT,
    SVC_TIER_MAX,
};
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlPrimitiveType, IdlWireWriter};
use os_abi::operation_abi::{AuthenticatedPeer, CatalogEntryState, DataFreshness, ProcessRealm};
use os_svc_bus::project_registry_to_view_checked;
use os_sysd_bin::providers::storage_query::PendingBlkOp;
use os_sysd_bin::services::mount_args_need_rw_approval;
use os_sysd_bin::{BootVolumeSpec, SysdBootManifest, SysdRuntimeState};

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

#[test]
fn f1_all_core_ops_have_live_routes_and_checked_catalog_marks_unrouted_offline() {
    let mut state = SysdRuntimeState::new();
    assert_eq!(state.init_default(), Ok(()));
    assert_eq!(
        state.registry.count(),
        os_svc_bus::CORE_DOMAIN_CONTRACT_COUNT
    );

    // Every non-local op registered in `CORE_DOMAIN_SERVICES` MUST be backed by one of the 3 route tables.
    let mut checked = 0usize;
    state
        .registry
        .for_each_scoped(SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, "", |c| {
            checked += 1;
            if (c.contract_flags & IDL_CONTRACT_LOCAL_RING2) != 0 {
                return true;
            }
            let has_route = state
                .query_routes
                .resolve(c.domain_id, c.operation_id)
                .is_some()
                || state
                    .handler_routes
                    .resolve(c.domain_id, c.operation_id)
                    .is_some()
                || state.t2_routes.has_route(c.domain_id, c.operation_id);
            assert!(
                has_route,
                "missing Ring 1 route for core IDL op `{}` ({:#x}:{:#x})",
                c.name_str(),
                c.domain_id,
                c.operation_id
            );
            true
        });
    assert_eq!(checked, os_svc_bus::CORE_DOMAIN_CONTRACT_COUNT);

    // Checked projection marks routed ops ExecutableNow, and marks an unrouted op Discoverable.
    let mut view: CatalogProjectionView = CatalogProjectionView::new();
    let _ = project_registry_to_view_checked(
        &state.registry,
        SVC_TIER_MAX,
        KERN_CAP_RIGHT_ALL,
        u32::MAX,
        |_, op_id| op_id != OP_STORAGE_CACHE_PLAN,
        &mut view,
    );
    assert_eq!(
        view.lookup_by_name("storage.cache.plan")
            .map(|e| e.entry_state),
        Some(CatalogEntryState::Discoverable)
    );
    assert_eq!(
        view.lookup_by_name("disk.list").map(|e| e.entry_state),
        Some(CatalogEntryState::ExecutableNow)
    );
}

#[test]
fn f1_missing_5_ops_honest_disk_targeted_unmount_and_compositor_stats() {
    const VOLS: &[BootVolumeSpec] = &[
        BootVolumeSpec {
            volume_id: 1,
            generation: 1,
            alias: "blk0-pool",
            read_only_media: false,
            needs_journal_replay: false,
        },
        BootVolumeSpec {
            volume_id: 2,
            generation: 1,
            alias: "aux-pool",
            read_only_media: false,
            needs_journal_replay: false,
        },
    ];
    let mut state = SysdRuntimeState::new();
    assert_eq!(
        state.init_from_manifest(&SysdBootManifest {
            volumes: VOLS,
            workspaces: &[],
        }),
        Ok(())
    );
    let peer = admin_peer();
    let telem = live_telem();
    let mut reply = ConsoleIpcReply::empty();
    let mut typed = ConsoleTypedTableReply::empty();

    // 1. `disk.list` reports honest NO-DISK (never aliases RAM pages!), then real disk after sync.
    let disk_fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, OP_STORAGE_DISK_LIST)
        .map_or(0, |c| c.schema_fingerprint());
    let disk_req = ConsoleIpcRequest {
        req_seq: 1,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_DISK_LIST,
        schema_fingerprint: disk_fp,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&disk_req, peer, telem, 10, &[], &mut typed, &mut reply));
    assert_eq!(typed.validate(1), Ok(()));
    assert_eq!(typed.table.rows[0][2], IdlCell::Bytes(0));

    state.storage.sync_online_blk0(4096, 8192, 5);
    assert!(state.dispatch_request(&disk_req, peer, telem, 11, &[], &mut typed, &mut reply));
    assert_eq!(typed.table.rows[0][2], IdlCell::Bytes(8192));
    assert_eq!(typed.table.rows[0][3], IdlCell::Bytes(4096 * 4096));

    // 2. `idl.inspect --name storage.mount` returns schema + SHA-256 table.
    let idl_fp = state
        .registry
        .lookup_by_id(DOMAIN_IDL_REGISTRY, OP_IDL_SCHEMA_INSPECT)
        .map_or(0, |c| c.schema_fingerprint());
    let mut ibuf = [0u8; 256];
    let mut iw = IdlWireWriter::new(&mut ibuf);
    assert!(
        iw.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"storage.mount")
            .is_ok()
    );
    let idl_req = ConsoleIpcRequest {
        req_seq: 2,
        domain_id: DOMAIN_IDL_REGISTRY,
        operation_id: OP_IDL_SCHEMA_INSPECT,
        schema_fingerprint: idl_fp,
        wire_len: iw.bytes_written() as u16,
        wire_args: ibuf,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&idl_req, peer, telem, 12, &[], &mut typed, &mut reply));
    assert_eq!(reply.status, 0);
    assert!(typed.table.row_count >= 5);

    // 3. `storage.pool.inspect`, `storage.growth`, `storage.cache.plan` all execute cleanly.
    for (seq, op_id) in [
        (3u32, OP_STORAGE_POOL_INSPECT),
        (4, OP_STORAGE_GROWTH_QUERY),
        (5, OP_STORAGE_CACHE_PLAN),
    ] {
        let fp = state
            .registry
            .lookup_by_id(DOMAIN_STORAGE, op_id)
            .map_or(0, |c| c.schema_fingerprint());
        let req = ConsoleIpcRequest {
            req_seq: seq,
            domain_id: DOMAIN_STORAGE,
            operation_id: op_id,
            schema_fingerprint: fp,
            ..ConsoleIpcRequest::empty()
        };
        assert!(state.dispatch_request(
            &req,
            peer,
            telem,
            13 + u64::from(seq),
            &[],
            &mut typed,
            &mut reply,
        ));
        assert_eq!(reply.status, 0);
        assert!(typed.table.row_count >= 2);
    }

    // 4. `storage.object.snapshot` preview (0 writes) -> commit increments snapshot_count.
    let snap_fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, OP_STORAGE_SNAPSHOT)
        .map_or(0, |c| c.schema_fingerprint());
    let snap_preview = ConsoleIpcRequest {
        req_seq: 6,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_SNAPSHOT,
        request_flags: CONSOLE_IPC_FLAG_PREVIEW,
        schema_fingerprint: snap_fp,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&snap_preview, peer, telem, 20, &[], &mut typed, &mut reply));
    assert_eq!(state.storage.snapshot_count, 0);
    assert!(typed.notice_str().contains("PREVIEW"));

    let snap_commit = ConsoleIpcRequest {
        req_seq: 7,
        request_flags: 0,
        ..snap_preview
    };
    assert!(state.dispatch_request(&snap_commit, peer, telem, 21, &[], &mut typed, &mut reply));
    assert_eq!(state.storage.snapshot_count, 1);
    assert!(typed.notice_str().contains("COMMITTED"));

    // 5. `storage.disk.format` with `CONSOLE_IPC_FLAG_PREVIEW` returns safe T2 preview (0 side effects).
    let fmt_fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT)
        .map_or(0, |c| c.schema_fingerprint());
    let mut fbuf = [0u8; 256];
    let mut fw = IdlWireWriter::new(&mut fbuf);
    assert!(fw.write_scalar(1, IdlPrimitiveType::U16, 1).is_ok());
    let fmt_preview = ConsoleIpcRequest {
        req_seq: 8,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_DISK_FORMAT,
        request_flags: CONSOLE_IPC_FLAG_PREVIEW,
        schema_fingerprint: fmt_fp,
        wire_len: fw.bytes_written() as u16,
        wire_args: fbuf,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&fmt_preview, peer, telem, 22, &[], &mut typed, &mut reply));
    assert!(typed.notice_str().contains("PREVIEW (0 writes"));

    // 6. Targeted `storage.unmount --target` only removes matching mount, leaves sibling intact, and queues flush.
    let mount_fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, OP_STORAGE_MOUNT)
        .map_or(0, |c| c.schema_fingerprint());
    for (seq, vid, target) in [(9u32, 1u64, b"/alpha".as_slice()), (10, 2, b"/beta")] {
        let mut mbuf = [0u8; 256];
        let mut mw = IdlWireWriter::new(&mut mbuf);
        assert!(mw.write_scalar(1, IdlPrimitiveType::U64, vid).is_ok());
        assert!(
            mw.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, target)
                .is_ok()
        );
        let mreq = ConsoleIpcRequest {
            req_seq: seq,
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_MOUNT,
            schema_fingerprint: mount_fp,
            wire_len: mw.bytes_written() as u16,
            wire_args: mbuf,
            ..ConsoleIpcRequest::empty()
        };
        assert!(state.dispatch_request(
            &mreq,
            peer,
            telem,
            25 + u64::from(seq),
            &[],
            &mut typed,
            &mut reply,
        ));
    }
    assert_eq!(state.volumes.active_mount_count(), 2);

    // Check conditional RW approval detection helper.
    let mut rw_buf = [0u8; 256];
    let mut rww = IdlWireWriter::new(&mut rw_buf);
    assert!(rww.write_scalar(1, IdlPrimitiveType::U64, 1).is_ok());
    assert!(
        rww.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"/rw")
            .is_ok()
    );
    assert!(
        rww.write_bytes_field(3, IdlPrimitiveType::BoundedUtf8, b"rw")
            .is_ok()
    );
    let rw_len = rww.bytes_written();
    assert!(mount_args_need_rw_approval(
        DOMAIN_STORAGE,
        OP_STORAGE_MOUNT,
        mount_fp,
        &rw_buf[..rw_len]
    ));

    let umount_fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, OP_STORAGE_UNMOUNT)
        .map_or(0, |c| c.schema_fingerprint());
    let mut ubuf = [0u8; 256];
    let mut uw = IdlWireWriter::new(&mut ubuf);
    assert!(
        uw.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"/alpha")
            .is_ok()
    );
    let ureq = ConsoleIpcRequest {
        req_seq: 11,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_UNMOUNT,
        schema_fingerprint: umount_fp,
        wire_len: uw.bytes_written() as u16,
        wire_args: ubuf,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&ureq, peer, telem, 40, &[], &mut typed, &mut reply));
    assert_eq!(state.volumes.active_mount_count(), 1);
    // RO unmount MUST perform zero disk flush and honestly report `ro detached)`.
    assert_eq!(state.storage.pending_op, PendingBlkOp::None);
    assert!(typed.notice_str().contains("ro detached)"));
    assert!(!typed.notice_str().contains("flushed)"));

    // RW mount -> RW unmount MUST queue FlushBlk0 and honestly report `flush queued)`.
    let rw_target = os_abi::path_name::MountTargetPath::parse_strict("/rw_honest")
        .unwrap_or(os_abi::path_name::MountTargetPath::ZERO);
    let rw_plan = state.volumes.preview_mount_path(
        "blk0-pool",
        rw_target.candidate_hash_u64(),
        &rw_target,
        os_abi::operation_abi::MountAccessMode::ReadWrite,
        os_abi::operation_abi::MountLifetime::Session,
        peer.session_id.max(1),
        DOMAIN_STORAGE,
    );
    assert!(rw_plan.is_ok());
    if let Ok(plan) = rw_plan {
        assert!(state.volumes.commit_mount(&plan, true).is_ok());
    }
    let mut rw_ubuf = [0u8; 256];
    let mut rw_uw = IdlWireWriter::new(&mut rw_ubuf);
    assert!(
        rw_uw
            .write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"/rw_honest")
            .is_ok()
    );
    let rw_ureq = ConsoleIpcRequest {
        req_seq: 110,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_UNMOUNT,
        schema_fingerprint: umount_fp,
        wire_len: rw_uw.bytes_written() as u16,
        wire_args: rw_ubuf,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&rw_ureq, peer, telem, 40, &[], &mut typed, &mut reply));
    assert_eq!(state.storage.pending_op, PendingBlkOp::FlushBlk0);
    assert!(typed.notice_str().contains("flush queued)"));
    assert!(!typed.notice_str().contains("flushed)"));
    state
        .storage
        .record_flush_result(Err(os_abi::error::KernelErrorCode::InvalidTransfer));
    assert!(state.storage.pending_flush_failed);
    assert_eq!(
        state.storage.last_flush_err,
        os_abi::error::KernelErrorCode::InvalidTransfer.as_u16()
    );

    // `ns.mounts.stat` lists the sole remaining `/beta` mount accurately.
    let ns_fp = state
        .registry
        .lookup_by_id(DOMAIN_NS, OP_NS_STAT)
        .map_or(0, |c| c.schema_fingerprint());
    let ns_req = ConsoleIpcRequest {
        req_seq: 12,
        domain_id: DOMAIN_NS,
        operation_id: OP_NS_STAT,
        schema_fingerprint: ns_fp,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&ns_req, peer, telem, 41, &[], &mut typed, &mut reply));
    assert_eq!(typed.table.row_count, 1);
    assert_eq!(typed.table.rows[0][1], IdlCell::U64(2));

    // 7. `compositor.stats` reports real direct-blit & L2 occlusion deltas + `active_layers`.
    state.compositor.record_l0_direct_blit_delta(3);
    state.compositor.record_l2_approval_occlusion();
    let comp_fp = state
        .registry
        .lookup_by_id(DOMAIN_COMPOSITOR, OP_COMPOSITOR_STATS)
        .map_or(0, |c| c.schema_fingerprint());
    let comp_req = ConsoleIpcRequest {
        req_seq: 13,
        domain_id: DOMAIN_COMPOSITOR,
        operation_id: OP_COMPOSITOR_STATS,
        schema_fingerprint: comp_fp,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&comp_req, peer, telem, 42, &[], &mut typed, &mut reply));
    assert_eq!(typed.table.row_count, 9);
    assert_eq!(typed.table.rows[0][1], IdlCell::U64(4)); // 3 direct + 1 occlusion
    assert_eq!(typed.table.rows[2][1], IdlCell::U64(1)); // layer2_occlusions == 1
    assert_eq!(typed.table.rows[4][0].as_text(), Some("frames_submitted"));
    assert_eq!(typed.table.rows[5][0].as_text(), Some("frames_flush_acked"));
    assert_eq!(typed.table.rows[6][0].as_text(), Some("frames_presented"));
    assert_eq!(typed.table.rows[7][0].as_text(), Some("buffers_released"));
    assert_eq!(typed.table.rows[8][0].as_text(), Some("deadline_misses"));
}
