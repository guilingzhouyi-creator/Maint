//! Stage Q5 Ring 1 contract tests: 6-layer Operation IR validation, Preview vs Commit
//! separation (0 writes on preview), generation drift (`Stale`), independent Ring 1 approval for
//! RW mounts, live `WorkspaceActivateHandler` readiness probes, honest telemetry provenance, and
//! same-principal scoped `Ctrl+C` cancellation (`OperationReceiptLedger`).

use os_abi::bus_payload::ElicitationRespondPayload;
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_CANCEL_JOB, CONSOLE_IPC_FLAG_PREVIEW, ConsoleIpcReply, ConsoleIpcRequest,
    ConsoleTypedTableReply,
};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_NS, DOMAIN_STORAGE, KERN_CAP_RIGHT_ALL, OP_CONSOLE_STATUS,
    OP_NS_WORKSPACE_ACTIVATE, OP_STORAGE_MOUNT, SVC_APPROVAL_DECISION_APPROVE, SVC_TIER_MAX,
    SVC_TIER_T0_READ_ONLY,
};
use os_abi::error::KernelErrorCode;
use os_abi::fast_status::KernelFastStatusSnapshot;
use os_abi::idl::{IdlCell, IdlPrimitiveType, IdlWireWriter};
use os_abi::native_bus::approval_action_sha256;
use os_abi::operation_abi::{
    AuthenticatedPeer, DataFreshness, PlanLifecyclePhase, ProcessRealm, ResourceKind,
};
use os_svc_bus::{IdempotencyScopeKey, WorkspaceDepSpec, WorkspaceManifest};
use os_svc_governance::StageApprovalSpec;
use os_sysd_bin::{BootVolumeSpec, SysdBootManifest, SysdRuntimeState};

fn peer_for(session_id: u32, max_tier: u8) -> AuthenticatedPeer {
    AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: DOMAIN_CONSOLE,
        caller_realm: ProcessRealm::UserSession as u8,
        session_id,
        session_max_tier: max_tier,
        session_rights_mask: KERN_CAP_RIGHT_ALL,
        ..AuthenticatedPeer::default()
    }
}

fn encode_mount_args(
    vol_id: u16,
    target: &str,
    mode: &str,
    expected_gen: Option<u32>,
    approval_id: Option<u64>,
) -> ([u8; 256], u16) {
    let mut buf = [0u8; 256];
    let mut w = IdlWireWriter::new(&mut buf);
    assert!(
        w.write_scalar(1, IdlPrimitiveType::U64, u64::from(vol_id))
            .is_ok()
    );
    assert!(
        w.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, target.as_bytes())
            .is_ok()
    );
    assert!(
        w.write_bytes_field(3, IdlPrimitiveType::BoundedUtf8, mode.as_bytes())
            .is_ok()
    );
    if let Some(g) = expected_gen {
        assert!(
            w.write_scalar(4, IdlPrimitiveType::U32, u64::from(g))
                .is_ok()
        );
    }
    if let Some(aid) = approval_id {
        assert!(w.write_scalar(5, IdlPrimitiveType::U64, aid).is_ok());
    }
    let len = w.bytes_written() as u16;
    (buf, len)
}

#[test]
fn q5_storage_mount_preview_zero_writes_stale_gen_and_rw_independent_approval() {
    const VOLS: &[BootVolumeSpec] = &[BootVolumeSpec {
        volume_id: 10,
        generation: 7,
        alias: "work-vol",
        read_only_media: false,
        needs_journal_replay: false,
    }];
    let mut state = SysdRuntimeState::new();
    assert_eq!(
        state.init_from_manifest(&SysdBootManifest {
            volumes: VOLS,
            workspaces: &[],
        }),
        Ok(())
    );
    let fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, OP_STORAGE_MOUNT)
        .map_or(0, |c| c.schema_fingerprint());
    let peer = peer_for(11, SVC_TIER_MAX);
    let telem = KernelFastStatusSnapshot {
        policy_epoch: 3,
        freshness: DataFreshness::Live as u8,
        provider_ready_flags: 1,
        ..KernelFastStatusSnapshot::EMPTY
    };
    let mut reply = ConsoleIpcReply::empty();
    let mut typed = ConsoleTypedTableReply::empty();

    // 1. Preview (`CONSOLE_IPC_FLAG_PREVIEW`) performs STRICTLY 0 writes & 0 receipt creation.
    let (wargs, wlen) = encode_mount_args(10, "/work", "rw", Some(7), None);
    let preview_req = ConsoleIpcRequest {
        req_seq: 1,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_MOUNT,
        request_flags: CONSOLE_IPC_FLAG_PREVIEW,
        schema_fingerprint: fp,
        wire_len: wlen,
        wire_args: wargs,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&preview_req, peer, telem, 100, &[], &mut typed, &mut reply));
    assert_eq!(state.volumes.active_mount_count(), 0);
    assert_eq!(state.receipts.count(), 0);
    assert!(
        typed
            .notice_str()
            .contains("storage.mount PREVIEW: work-vol gen=7 mode=rw rw_req=1")
    );

    // 2. Operation IR Layer 2/3 checks: wrong fingerprint or insufficient tier rejected before mount.
    let bad_fp_req = ConsoleIpcRequest {
        req_seq: 2,
        schema_fingerprint: fp ^ 1,
        request_flags: 0,
        ..preview_req
    };
    assert!(!state.dispatch_request(&bad_fp_req, peer, telem, 101, &[], &mut typed, &mut reply));
    assert_eq!(reply.status, KernelErrorCode::StalePolicyEpoch.as_u16());
    let low_tier_req = ConsoleIpcRequest {
        req_seq: 3,
        request_flags: 0,
        ..preview_req
    };
    assert!(!state.dispatch_request(
        &low_tier_req,
        peer_for(11, SVC_TIER_T0_READ_ONLY),
        telem,
        102,
        &[],
        &mut typed,
        &mut reply,
    ));
    assert_eq!(reply.status, KernelErrorCode::PermissionDenied.as_u16());
    assert_eq!(state.volumes.active_mount_count(), 0);

    // 3. Commit RW without independent Ring 1 approval MUST return ApprovalRequired (no RO downgrade).
    let unapproved_rw = ConsoleIpcRequest {
        req_seq: 4,
        request_flags: 0,
        ..preview_req
    };
    assert!(!state.dispatch_request(
        &unapproved_rw,
        peer,
        telem,
        103,
        &[],
        &mut typed,
        &mut reply
    ));
    assert_eq!(reply.status, KernelErrorCode::ApprovalRequired.as_u16());
    assert_eq!(state.volumes.active_mount_count(), 0);

    // 4. Hot-replug bumps generation 7 -> 8: committing stale expected_gen=7 returns StalePolicyEpoch.
    assert_eq!(state.volumes.replug_volume(10), Ok(8));
    let stale_req = ConsoleIpcRequest {
        req_seq: 5,
        request_flags: 0,
        ..preview_req
    };
    assert!(!state.dispatch_request(&stale_req, peer, telem, 104, &[], &mut typed, &mut reply));
    assert_eq!(reply.status, KernelErrorCode::StalePolicyEpoch.as_u16());
    assert_eq!(state.volumes.active_mount_count(), 0);

    // 5. Independent Ring 1 approval bound to exact canonical mount args allows `/work` and
    //    rejects tampered `/other` even with the same permit ID and policy_epoch.
    let (pre_args, pre_len) = encode_mount_args(10, "/work", "rw", Some(8), None);
    let mut sha = os_abi::crypto::Sha256::new();
    sha.update(os_abi::constants::ABI_DOM_RING1_ARGS_V2);
    sha.update(&pre_args[..usize::from(pre_len)]);
    sha.update(&[]);
    let exact_args_sha = sha.finalize();
    let staged = state.approvals.stage_t2_plan(StageApprovalSpec {
        peer,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_MOUNT,
        policy_epoch: 3,
        bound_uri_sha256: [0x11; 32],
        bound_args_sha256: exact_args_sha,
        bound_profile_sha256: [0x33; 32],
        hw_nonce: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        now_tick: 105,
        ttl_ticks: 500,
    });
    assert!(staged.is_ok());
    let Ok(intent) = staged else { return };
    let resp = ElicitationRespondPayload {
        approval_id: intent.approval_id,
        policy_epoch: 3,
        session_badge: u64::from(peer.session_id),
        decision: SVC_APPROVAL_DECISION_APPROVE,
        reserved0: [0u8; 7],
        bound_action_sha256: approval_action_sha256(DOMAIN_STORAGE, OP_STORAGE_MOUNT),
        bound_uri_sha256: intent.bound_uri_sha256,
        bound_args_sha256: intent.bound_args_sha256,
        bound_profile_sha256: intent.bound_profile_sha256,
        nonce: intent.nonce,
        crc32c: 0,
        reserved1: 0,
    };
    assert!(
        state
            .approvals
            .verify_and_consume(&resp, DOMAIN_STORAGE, OP_STORAGE_MOUNT, 3, 106)
            .is_ok()
    );
    let (bad_args, bad_len) =
        encode_mount_args(10, "/other", "rw", Some(8), Some(intent.approval_id));
    let bad_req = ConsoleIpcRequest {
        req_seq: 5,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_MOUNT,
        schema_fingerprint: fp,
        wire_len: bad_len,
        wire_args: bad_args,
        ..ConsoleIpcRequest::empty()
    };
    assert!(!state.dispatch_request(&bad_req, peer, telem, 106, &[], &mut typed, &mut reply));
    assert_eq!(state.volumes.active_mount_count(), 0);
    let (rw_args, rw_len) = encode_mount_args(10, "/work", "rw", Some(8), Some(intent.approval_id));
    let commit_req = ConsoleIpcRequest {
        req_seq: 6,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_MOUNT,
        schema_fingerprint: fp,
        wire_len: rw_len,
        wire_args: rw_args,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&commit_req, peer, telem, 107, &[], &mut typed, &mut reply));
    assert_eq!(
        state.mount_effect_fsm.state,
        os_svc_bus::EffectReceiptState::Applied
    );
    assert_eq!(state.volumes.active_mount_count(), 1);
    assert!(
        typed
            .notice_str()
            .contains("storage.mount COMMITTED: work-vol (gen=8)")
    );

    // 6. Replay with same idempotency key (`req_seq=6`) & digest shares receipt without double mount.
    assert!(state.dispatch_request(&commit_req, peer, telem, 108, &[], &mut typed, &mut reply));
    assert_eq!(state.volumes.active_mount_count(), 1);
    assert!(typed.notice_str().contains("REPLAYED RECEIPT"));

    // 7. Indeterminate `Unknown` mount receipt fails closed (`Busy`) and is NEVER blindly reset;
    // explicit reconciliation (`reconcile_unknown(Failed)`) re-enables a fresh mount attempt.
    state.mount_effect_fsm = os_svc_bus::EffectReceiptFsm::ZERO;
    assert!(
        state
            .mount_effect_fsm
            .register(
                os_svc_bus::EffectKeyTriple {
                    create_key: 77,
                    instance_id: 1,
                    effect_key: u64::from(OP_STORAGE_MOUNT),
                },
                0xBEEF,
            )
            .is_ok()
    );
    assert!(state.mount_effect_fsm.begin_commit().is_ok());
    assert!(state.mount_effect_fsm.mark_unknown().is_ok());
    let blocked_req = ConsoleIpcRequest {
        req_seq: 78,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_MOUNT,
        schema_fingerprint: fp,
        wire_len: rw_len,
        wire_args: rw_args,
        ..ConsoleIpcRequest::empty()
    };
    assert!(!state.dispatch_request(&blocked_req, peer, telem, 109, &[], &mut typed, &mut reply));
    assert_eq!(reply.status, os_abi::error::KernelErrorCode::Busy.as_u16());
    assert_eq!(
        state.mount_effect_fsm.state,
        os_svc_bus::EffectReceiptState::Unknown
    );
    assert!(
        state
            .mount_effect_fsm
            .reconcile_unknown(os_svc_bus::EffectReconcileOutcome::Failed)
            .is_ok()
    );
    // After reconciliation to Failed, a different req_seq is no longer blocked by Busy.
    let retry_req = ConsoleIpcRequest {
        req_seq: 79,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_MOUNT,
        schema_fingerprint: fp,
        wire_len: rw_len,
        wire_args: rw_args,
        ..ConsoleIpcRequest::empty()
    };
    let _ = state.dispatch_request(&retry_req, peer, telem, 110, &[], &mut typed, &mut reply);
    assert_ne!(reply.status, os_abi::error::KernelErrorCode::Busy.as_u16());

    // 8. Deterministic unmount refusal MUST settle `mount_effect_fsm` to `Failed` (NEVER wedge it
    // in `Unknown` / permanent `Busy`), allowing subsequent unmount of `/work` to succeed cleanly.
    let u_fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, os_abi::constants::OP_STORAGE_UNMOUNT)
        .map_or(0, |m| m.schema_fingerprint());
    let mut bad_u_args = [0u8; 256];
    let mut bad_u_enc = IdlWireWriter::new(&mut bad_u_args);
    assert!(
        bad_u_enc
            .write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"/nonexistent")
            .is_ok()
    );
    let bad_u_len = bad_u_enc.bytes_written() as u16;
    let missing_unmount = ConsoleIpcRequest {
        req_seq: 80,
        domain_id: DOMAIN_STORAGE,
        operation_id: os_abi::constants::OP_STORAGE_UNMOUNT,
        schema_fingerprint: u_fp,
        wire_len: bad_u_len,
        wire_args: bad_u_args,
        ..ConsoleIpcRequest::empty()
    };
    assert!(!state.dispatch_request(
        &missing_unmount,
        peer,
        telem,
        111,
        &[],
        &mut typed,
        &mut reply
    ));
    assert_eq!(
        state.mount_effect_fsm.state,
        os_svc_bus::EffectReceiptState::Failed
    );
    let mut ok_u_args = [0u8; 256];
    let mut ok_u_enc = IdlWireWriter::new(&mut ok_u_args);
    assert!(
        ok_u_enc
            .write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"/work")
            .is_ok()
    );
    let ok_u_len = ok_u_enc.bytes_written() as u16;
    let clean_unmount = ConsoleIpcRequest {
        req_seq: 81,
        domain_id: DOMAIN_STORAGE,
        operation_id: os_abi::constants::OP_STORAGE_UNMOUNT,
        schema_fingerprint: u_fp,
        wire_len: ok_u_len,
        wire_args: ok_u_args,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(
        &clean_unmount,
        peer,
        telem,
        112,
        &[],
        &mut typed,
        &mut reply
    ));
    assert_eq!(state.volumes.active_mount_count(), 0);

    // 9. Post-STORAGED-cutover online blk0 (`blk_handle.attached == false`, hydrated `total_sectors`)
    // MUST queue `PendingBlkOp::PersistSnapshot` on `OP_STORAGE_SNAPSHOT` (`durable=blk0`).
    state.storage.blk_handle.total_sectors = 4096;
    state.storage.sync_online_blk0(512, 1, 0xCAFE);
    let snap_fp = state
        .registry
        .lookup_by_id(DOMAIN_STORAGE, os_abi::constants::OP_STORAGE_SNAPSHOT)
        .map_or(0, |m| m.schema_fingerprint());
    let snap_req = ConsoleIpcRequest {
        req_seq: 82,
        domain_id: DOMAIN_STORAGE,
        operation_id: os_abi::constants::OP_STORAGE_SNAPSHOT,
        schema_fingerprint: snap_fp,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(&snap_req, peer, telem, 113, &[], &mut typed, &mut reply));
    assert!(typed.notice_str().contains("durable=blk0"));
    assert!(matches!(
        state.storage.pending_op,
        os_sysd_bin::storage::state::PendingBlkOp::PersistSnapshot(_)
    ));
}

#[test]
fn q5_workspace_live_dependency_probes_honest_telemetry_and_scoped_cancel() {
    const VOLS: &[BootVolumeSpec] = &[BootVolumeSpec {
        volume_id: 20,
        generation: 2,
        alias: "dev-vol",
        read_only_media: false,
        needs_journal_replay: false,
    }];
    const DEPS_READY: &[WorkspaceDepSpec] = &[
        WorkspaceDepSpec {
            kind: ResourceKind::Volume,
            resource_id: 20,
            generation: 2,
            requirement_tag: 1,
            required_interface_ver: 1,
            optional: false,
            label: "vol:dev",
        },
        WorkspaceDepSpec {
            kind: ResourceKind::Device,
            resource_id: 1,
            generation: 1,
            requirement_tag: 1,
            required_interface_ver: 1,
            optional: false,
            label: "dev:blk0",
        },
    ];
    const WORKSPACES: &[WorkspaceManifest<'_>] = &[WorkspaceManifest {
        name: "rust-ws",
        root_resource_id: 100,
        deps: DEPS_READY,
    }];
    let mut state = SysdRuntimeState::new();
    assert_eq!(
        state.init_from_manifest(&SysdBootManifest {
            volumes: VOLS,
            workspaces: WORKSPACES,
        }),
        Ok(())
    );
    let peer = peer_for(21, SVC_TIER_MAX);
    let fp = state
        .registry
        .lookup_by_id(DOMAIN_NS, OP_NS_WORKSPACE_ACTIVATE)
        .map_or(0, |c| c.schema_fingerprint());
    let mut wsbuf = [0u8; 256];
    let mut w = IdlWireWriter::new(&mut wsbuf);
    assert!(
        w.write_bytes_field(1, IdlPrimitiveType::BoundedUtf8, b"rust-ws")
            .is_ok()
    );
    let wslen = w.bytes_written() as u16;
    let mut reply = ConsoleIpcReply::empty();
    let mut typed = ConsoleTypedTableReply::empty();

    // 1. Live telemetry with 1 online device + matching volume gen=2 -> READY!
    let live_telem = KernelFastStatusSnapshot {
        devices_discovered: 2,
        devices_online: 1,
        provider_ready_flags: 1,
        snapshot_seq: 9,
        req_seq: 1,
        freshness: DataFreshness::Live as u8,
        policy_epoch: 1,
        ..KernelFastStatusSnapshot::EMPTY
    };
    let req = ConsoleIpcRequest {
        req_seq: 1,
        domain_id: DOMAIN_NS,
        operation_id: OP_NS_WORKSPACE_ACTIVATE,
        request_flags: CONSOLE_IPC_FLAG_PREVIEW,
        schema_fingerprint: fp,
        wire_len: wslen,
        wire_args: wsbuf,
        ..ConsoleIpcRequest::empty()
    };
    assert!(state.dispatch_request(
        &req, peer, live_telem, 10, WORKSPACES, &mut typed, &mut reply
    ));
    assert!(typed.notice_str().contains("PREVIEW READY: rust-ws"));

    // 2. Replugging volume 20 bumps gen 2 -> 3: live probe MUST report BLOCKED with `first=stale`!
    assert_eq!(state.volumes.replug_volume(20), Ok(3));
    assert!(state.dispatch_request(
        &req, peer, live_telem, 11, WORKSPACES, &mut typed, &mut reply
    ));
    assert!(
        typed
            .notice_str()
            .contains("PREVIEW BLOCKED: rust-ws (blockers=1 first=stale)")
    );

    // 3. Unconnected device driver table (`provider_ready_flags=0, devices_online=0`) reports `unavailable`.
    let status_fp = state
        .registry
        .lookup_by_id(DOMAIN_CONSOLE, OP_CONSOLE_STATUS)
        .map_or(1, |c| c.schema_fingerprint());
    let status_req = ConsoleIpcRequest {
        req_seq: 2,
        domain_id: DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_STATUS,
        schema_fingerprint: status_fp,
        ..ConsoleIpcRequest::empty()
    };
    let offline_telem = KernelFastStatusSnapshot {
        devices_discovered: 5,
        devices_online: 0,
        provider_ready_flags: 0,
        snapshot_seq: 42,
        req_seq: 2,
        freshness: DataFreshness::BootSnapshot as u8,
        ..KernelFastStatusSnapshot::EMPTY
    };
    assert!(state.dispatch_request(
        &status_req,
        peer,
        offline_telem,
        12,
        &[],
        &mut typed,
        &mut reply
    ));
    let mut saw_unavail = false;
    let mut saw_snap = false;
    for r in 0..usize::from(typed.table.row_count) {
        let Some(row) = typed.table.row_slice(r) else {
            break;
        };
        if row[0].as_text() == Some("devices_online") && row[1].as_text() == Some("unavailable") {
            saw_unavail = true;
        }
        if row[0].as_text() == Some("snapshot_seq") && row[1] == IdlCell::U64(42) {
            saw_snap = true;
        }
    }
    assert!(saw_unavail && saw_snap);

    // 4. Scoped remote Ctrl+C cancellation: other principal denied, owner succeeds (`CancelRequested`).
    let reg = state.receipts.register_or_dedup(
        IdempotencyScopeKey {
            principal_id: 21,
            domain_id: DOMAIN_STORAGE,
            operation_id: OP_STORAGE_MOUNT,
            idempotency_key: 99,
        },
        99,
        [0x77; 32],
        PlanLifecyclePhase::CommitReady,
        15,
        100,
    );
    assert!(reg.is_ok());
    let Ok(os_svc_bus::LedgerRegisterOutcome::Created(rec)) = reg else {
        return;
    };
    assert!(
        state
            .receipts
            .transition(rec.receipt_id, PlanLifecyclePhase::Running, 0, 0, 0, 16)
            .is_ok()
    );
    let mut cancel_args = [0u8; 256];
    cancel_args[..8].copy_from_slice(&rec.receipt_id.to_le_bytes());
    let cancel_req = ConsoleIpcRequest {
        req_seq: 3,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_MOUNT,
        request_flags: CONSOLE_IPC_FLAG_CANCEL_JOB,
        wire_len: 8,
        wire_args: cancel_args,
        ..ConsoleIpcRequest::empty()
    };
    // Different principal (session 99) MUST be rejected with PermissionDenied!
    assert!(!state.dispatch_request(
        &cancel_req,
        peer_for(99, SVC_TIER_MAX),
        live_telem,
        17,
        &[],
        &mut typed,
        &mut reply
    ));
    assert_eq!(reply.status, KernelErrorCode::PermissionDenied.as_u16());
    // Same principal (session 21) transitions Running -> CancelRequested!
    assert!(state.dispatch_request(
        &cancel_req,
        peer,
        live_telem,
        18,
        &[],
        &mut typed,
        &mut reply
    ));
    assert_eq!(reply.status, 0);
    assert_eq!(
        state
            .receipts
            .query_for_principal(21, rec.receipt_id)
            .map(|r| r.phase),
        Ok(PlanLifecyclePhase::CancelRequested)
    );
}
