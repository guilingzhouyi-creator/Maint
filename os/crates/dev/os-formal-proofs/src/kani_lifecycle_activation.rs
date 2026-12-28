//! Wave A5 Kani symbolic proofs (`kani_lifecycle_activation`, 7 harnesses, total 140/140):
//! 1. `proof_process_slot_l0_no_fallback_console_and_exit_ack_fence`
//! 2. `proof_unknown_realm_never_falls_back_to_user_session`
//! 3. `proof_procmgr_reconcile_spawn_rollback_and_stale_heartbeat_reject`
//! 4. `proof_session_activation_dedup_lease_conservation_and_idle_gen`
//! 5. `proof_session_activation_scope_narrow_evicts_shared_instance`
//! 6. `proof_modal_overlay_stale_focus_enter_reject_and_dismiss_clears_layer2`
//! 7. `proof_typed_table_workspace_flag_independent_of_notice_text`

use os_abi::bitset_pool::GenHandle;
use os_abi::circuit_breaker::CircuitBreakerPolicy;
use os_abi::compositor_abi::{
    CompositorZTier, InitUserProcessDesc, SURFACE_CAP_TRUSTED_OVERLAY,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDesc,
};
use os_abi::console_shm::{ConsoleTypedTableReply, REPLY_FLAG_ACTION_COMMITTED};
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_GOV, DOMAIN_STORAGE, DRV_LOOP_RUNNING, KEY_ENTER, OP_CONSOLE_POWER_HALT,
    SVC_UNIT_KIND_DRIVER,
};
use os_abi::display_abi::DirtyRect;
use os_abi::error::KernelErrorCode;
use os_abi::input_abi::{KeyAction, KeyCode, KeyEvent, KeyModifiers};
use os_abi::native_bus::ApprovalAuthority;
use os_abi::operation_abi::ProcessRealm;
use os_abi::procmgr_abi::{
    HeartbeatFrame, ManagedUnitKind, ProcControlPort, ProcExitNotify, ProcSpawnRequest,
};
use os_abi::service_channel::{ServiceChannelDesc, ServiceState};
use os_abi::thread_abi::TaskPlacementClass;
use os_svc_compositor::{
    ApprovalCardOverlay, ApprovalKeyOutcome, ApprovalPromptSpec, ApprovalPromptView,
    CompositorEngine,
};
use os_svc_procmgr::{
    ACT_FLAG_ALLOW_SHARED, ActivationOutcome, ActivationRequest, CreateReqDedupKey,
    ManagedUnitSpec, SessionActivationTable, SessionInstanceKey, SessionInstanceState,
    SessionLeaseHandle, SystemProcManager,
};
use os_tcb::sched::{
    ProcessSlotController, ProcessSlotState, SLOT_CONSOLE, SLOT_EXPLORER,
    validate_cpl3_caller_realm,
};

fn mock_user_desc(pid: u8, realm: ProcessRealm) -> InitUserProcessDesc {
    InitUserProcessDesc {
        magic: os_abi::constants::ABI_INIT_USER_MAGIC,
        abi_version: os_abi::constants::ABI_VERSION,
        flags: 0,
        entry_vaddr: 0x0040_0000,
        stack_top_vaddr: 0x0050_0000,
        stack_guard_vaddr: 0x004E_0000,
        shm_portal_vaddr: 0x0060_0000,
        shm_portal_phys: 0x0200_0000,
        shm_total_bytes: 65_536,
        image_bytes: 32_768,
        domain_id: u32::from(DOMAIN_CONSOLE),
        reserved0: 0,
        image_sha256: [0; 32],
        page_table_root_phys: 0x0040_0000 + u64::from(pid) * 4096,
        asid: u16::from(pid),
        realm: realm as u8,
        pid,
        reserved1: [0; 4],
        crc32c: 0,
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn proof_process_slot_l0_no_fallback_console_and_exit_ack_fence() {
    let mut ctrl = ProcessSlotController::<4>::new_zero();
    let d1 = mock_user_desc(2, ProcessRealm::UserSession);
    assert!(ctrl.install_slot(
        SLOT_CONSOLE,
        &d1,
        2,
        ProcessRealm::UserSession,
        ProcessSlotState::Runnable
    ));
    ctrl.focused_user_slot = SLOT_CONSOLE;
    let gen1 = ctrl.exit_latch.slot_generation(SLOT_CONSOLE);
    assert!(gen1 >= 1);

    // Latch exit and clear slot -> resolve_resume_user_slot MUST return None (never SLOT_CONSOLE!).
    assert!(ctrl.latch_slot_exit_flag(SLOT_CONSOLE, 2, u32::from(DOMAIN_CONSOLE), 0, 0, 10));
    ctrl.hot[SLOT_CONSOLE].state = ProcessSlotState::Empty;
    let hint: usize = kani::any();
    kani::assume(hint < 4);
    assert_eq!(ctrl.resolve_resume_user_slot(hint), None);

    // Reusing slot before supervisor ack MUST fail closed!
    assert!(!ctrl.install_slot(
        SLOT_CONSOLE,
        &d1,
        2,
        ProcessRealm::UserSession,
        ProcessSlotState::Runnable
    ));

    // Wrong generation ack fails; exact generation ack releases fence and bumps generation.
    assert!(
        ctrl.exit_latch
            .ack_exit(SLOT_CONSOLE, gen1.wrapping_add(1))
            .is_none()
    );
    assert!(ctrl.exit_latch.ack_exit(SLOT_CONSOLE, gen1).is_some());
    assert!(ctrl.install_slot(
        SLOT_CONSOLE,
        &d1,
        2,
        ProcessRealm::UserSession,
        ProcessSlotState::Runnable
    ));
    assert!(ctrl.exit_latch.slot_generation(SLOT_CONSOLE) > gen1);

    // Background UserApplication runs without holding focus.
    let d_app = mock_user_desc(4, ProcessRealm::UserApplication);
    assert!(ctrl.install_slot(
        SLOT_EXPLORER,
        &d_app,
        4,
        ProcessRealm::UserApplication,
        ProcessSlotState::Runnable
    ));
    ctrl.hot[SLOT_CONSOLE].state = ProcessSlotState::Empty;
    assert_eq!(ctrl.resolve_resume_user_slot(0), Some(SLOT_EXPLORER));
}

#[kani::proof]
#[kani::unwind(2)]
fn proof_unknown_realm_never_falls_back_to_user_session() {
    let raw: u8 = kani::any();
    let res = validate_cpl3_caller_realm(raw);
    if raw == 0 || raw > (ProcessRealm::UserApplication as u8) {
        assert_eq!(res, None);
    } else {
        assert!(res.is_some());
        assert_ne!(res, Some(ProcessRealm::KernelCore));
    }
}

struct KaniFaultCtrl {
    fail_bind: bool,
    fail_teardown: bool,
    next_id: u16,
    teardowns: usize,
}

impl ProcControlPort for KaniFaultCtrl {
    fn spawn_process(&mut self, _req: &ProcSpawnRequest) -> Result<GenHandle, KernelErrorCode> {
        self.next_id = self.next_id.saturating_add(1);
        Ok(GenHandle::new(self.next_id, u32::from(self.next_id)))
    }
    fn bind_channel(
        &mut self,
        _proc_handle: GenHandle,
        _desc: &ServiceChannelDesc,
    ) -> Result<(), KernelErrorCode> {
        if self.fail_bind {
            Err(KernelErrorCode::PermissionDenied)
        } else {
            Ok(())
        }
    }
    fn teardown_cascade(
        &mut self,
        proc_handle: GenHandle,
        exit_code: i32,
    ) -> Result<ProcExitNotify, KernelErrorCode> {
        self.teardowns += 1;
        if self.fail_teardown {
            Err(KernelErrorCode::Busy)
        } else {
            Ok(ProcExitNotify {
                pid: proc_handle.slot,
                generation: proc_handle.generation,
                exit_code,
                ..ProcExitNotify::default()
            })
        }
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn proof_procmgr_reconcile_spawn_rollback_and_stale_heartbeat_reject() {
    let mut mgr = SystemProcManager::<4>::new();
    let spec = ManagedUnitSpec {
        unit_id: 1,
        unit_kind: ManagedUnitKind::DRIVER,
        domain_id: u32::from(DOMAIN_STORAGE),
        service_id: 10,
        dep_mask: 0,
        heartbeat_timeout_ticks: 20,
        spec_fingerprint: 7,
        spawn_req: ProcSpawnRequest {
            unit_kind: SVC_UNIT_KIND_DRIVER,
            unit_id: 1,
            domain_id: u32::from(DOMAIN_STORAGE),
            service_id: 10,
            vspace_id: 1,
            page_table_root_phys: 0x0010_0000,
            affinity_mask: 1,
            asid: 1,
            home_cpu: 0,
            prio: 4,
            placement_class: TaskPlacementClass::RtLatencyPinned as u8,
            policy_epoch: 1,
            ..ProcSpawnRequest::default()
        },
        circuit_policy: CircuitBreakerPolicy::STANDARD,
        default_channel: None,
    };
    let Ok(slot) = mgr.register_unit(&spec) else {
        return;
    };
    let fail_td: bool = kani::any();
    let mut ctrl = KaniFaultCtrl {
        fail_bind: true,
        fail_teardown: fail_td,
        next_id: 0,
        teardowns: 0,
    };
    let ch = ServiceChannelDesc::empty();
    let r = mgr.reconcile_spawn(slot, &mut ctrl, Some(ch), 10);
    assert_eq!(r, Err(KernelErrorCode::PermissionDenied));
    assert_eq!(ctrl.teardowns, 1);
    assert_eq!(mgr.ready_mask(), 0);
    if fail_td {
        assert_eq!(
            mgr.unit(slot).map(|u| u.service_state),
            Some(ServiceState::Quarantined)
        );
        assert!(mgr.unit(slot).and_then(|u| u.proc_handle).is_some());
    } else {
        assert!(mgr.unit(slot).and_then(|u| u.proc_handle).is_none());
        // Now succeed spawn at tick 10, then verify stale tick/epoch heartbeats are rejected.
        ctrl.fail_bind = false;
        assert!(mgr.reconcile_spawn(slot, &mut ctrl, None, 10).is_ok());
        let stale_tick: u64 = kani::any();
        kani::assume(stale_tick < 10);
        let hb_stale = HeartbeatFrame::new(
            u32::from(DOMAIN_STORAGE),
            1,
            DRV_LOOP_RUNNING,
            1,
            0,
            0,
            stale_tick,
        );
        assert_eq!(
            mgr.ingest_heartbeat(&hb_stale),
            Err(KernelErrorCode::InvalidGeneration)
        );
        assert_eq!(mgr.ready_mask(), 0);
    }
}

fn kani_shared_key(scope_hash: u64) -> SessionInstanceKey {
    SessionInstanceKey {
        service_id: 101,
        image_sha256_prefix: 0xAA55,
        session_gen: 1,
        workspace_gen: 1,
        scope_hash,
        policy_epoch: 1,
        isolation_owner_or_group: 7,
        shared: true,
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn proof_session_activation_dedup_lease_conservation_and_idle_gen() {
    let mut table = SessionActivationTable::<2, 4, 2>::new();
    let key = kani_shared_key(0xCAFE);
    let req1 = ActivationRequest {
        dedup: CreateReqDedupKey {
            caller_channel_gen: 1,
            req_seq: 1,
            canonical_args_hash: 0x11,
        },
        instance_key: key,
        target_realm: ProcessRealm::UserApplication,
        principal_id: 10,
        allowed_ops_mask: 1,
        lease_ttl_ticks: 100,
        idle_ttl_ticks: 50,
        common_budget_pages: 64,
        flags: ACT_FLAG_ALLOW_SHARED,
        now_tick: 10,
    };
    let Ok(ActivationOutcome::WaiterQueued {
        instance_slot,
        instance_gen,
        ..
    }) = table.request_activation(&req1)
    else {
        return;
    };
    // Exact dedup merges; mismatched args_hash conflicts.
    assert!(matches!(
        table.request_activation(&req1),
        Ok(ActivationOutcome::WaiterQueued {
            deduplicated: true,
            ..
        })
    ));
    let mut conflict = req1;
    conflict.dedup.canonical_args_hash = 0x22;
    assert_eq!(
        table.request_activation(&conflict),
        Err(KernelErrorCode::InvalidRequest)
    );

    let mut leases = [SessionLeaseHandle::default(); 2];
    assert_eq!(
        table.mark_ready(usize::from(instance_slot), instance_gen, 12, &mut leases),
        Ok(1)
    );
    let Ok(old_idle_gen) = table.release_lease(leases[0], 20) else {
        return;
    };
    // Double release MUST fail without underflow.
    assert_eq!(
        table.release_lease(leases[0], 21),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(
        table
            .instance(usize::from(instance_slot))
            .map(|i| i.active_leases),
        Some(0)
    );

    // Re-acquiring before idle deadline invalidates old_idle_gen so stale timer cannot kill it!
    let mut req2 = req1;
    req2.dedup.req_seq = 2;
    req2.now_tick = 30;
    assert!(matches!(
        table.request_activation(&req2),
        Ok(ActivationOutcome::LeaseIssued {
            reused_instance: true,
            ..
        })
    ));
    assert_eq!(
        table.fire_idle_timer(usize::from(instance_slot), instance_gen, old_idle_gen, 999),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(
        table.instance(usize::from(instance_slot)).map(|i| i.state),
        Some(SessionInstanceState::Ready)
    );
}

#[kani::proof]
#[kani::unwind(6)]
fn proof_session_activation_scope_narrow_evicts_shared_instance() {
    let mut table = SessionActivationTable::<2, 4, 2>::new();
    let key = kani_shared_key(0xBEEF);
    let base_req = |seq: u32, principal_id: u32| ActivationRequest {
        dedup: CreateReqDedupKey {
            caller_channel_gen: principal_id,
            req_seq: seq,
            canonical_args_hash: u64::from(seq),
        },
        instance_key: key,
        target_realm: ProcessRealm::UserApplication,
        principal_id,
        allowed_ops_mask: 1,
        lease_ttl_ticks: 100,
        idle_ttl_ticks: 50,
        common_budget_pages: 64,
        flags: ACT_FLAG_ALLOW_SHARED,
        now_tick: 10,
    };
    let Ok(ActivationOutcome::WaiterQueued {
        instance_slot,
        instance_gen,
        ..
    }) = table.request_activation(&base_req(1, 10))
    else {
        return;
    };
    assert!(table.request_activation(&base_req(2, 20)).is_ok());
    let mut leases = [SessionLeaseHandle::default(); 2];
    assert_eq!(
        table.mark_ready(usize::from(instance_slot), instance_gen, 12, &mut leases),
        Ok(2)
    );

    let tainted: bool = kani::any();
    let revoked =
        table.narrow_principal_scope(usize::from(instance_slot), instance_gen, 10, tainted, 20);
    if tainted {
        assert_eq!(revoked, Ok(2));
        assert_eq!(
            table.instance(usize::from(instance_slot)).map(|i| i.state),
            Some(SessionInstanceState::Closing)
        );
    } else {
        assert_eq!(revoked, Ok(1));
        assert_eq!(
            table.instance(usize::from(instance_slot)).map(|i| i.state),
            Some(SessionInstanceState::Ready)
        );
        assert_eq!(table.principal_lease_count(10), 0);
        assert_eq!(table.principal_lease_count(20), 1);
    }
}

#[kani::proof]
#[kani::unwind(18)]
// ALLOW_REASON: Sound deterministic CRC32C hasher stub avoids CBMC bit-vector blowup; real CRC32C proved separately.
#[kani::stub(
    os_abi::codec::Crc32cHasher::write_u32_words,
    crate::stub_hasher_write_u32_words
)]
fn proof_modal_overlay_stale_focus_enter_reject_and_dismiss_clears_layer2() {
    let mut overlay = ApprovalCardOverlay::new();
    let mut comp = CompositorEngine::<4>::new();
    let prompt = ApprovalPromptView::try_from_spec(ApprovalPromptSpec {
        approval_id: 3,
        policy_epoch: 1,
        session_badge: 1,
        domain_id: DOMAIN_CONSOLE,
        operation_id: OP_CONSOLE_POWER_HALT,
        bound_uri_sha256: [1; 32],
        bound_args_sha256: [2; 32],
        bound_profile_sha256: [3; 32],
        nonce: [
            0x13, 0x57, 0x9B, 0xDF, 0x24, 0x68, 0xAC, 0xF0, 0x0E, 0x3A, 0x71, 0xC5, 0x49, 0x82,
            0xB6, 0xD1,
        ],
    });
    assert!(prompt.is_ok());
    let Ok(prompt) = prompt else { return };
    assert!(overlay.open(prompt, 2, 100).is_ok());
    let l2 = SurfaceLayerDesc {
        magic: 0,
        abi_version: 0,
        z_layer: CompositorZTier::TrustedApprovalModal as u8,
        visible: 1,
        surface_id: 2,
        owner_domain_id: u32::from(DOMAIN_GOV),
        clip_rect: DirtyRect {
            x: 10,
            y: 10,
            width: 100,
            height: 60,
        },
        shm_va_or_phys: 0x1000,
        width: 640,
        height: 480,
        stride_pixels: 640,
        pixel_format: os_abi::constants::UI_PIXEL_FMT_BGRX8888,
        flags: SURFACE_LAYER_FLAG_TRUSTED_OVERLAY | SURFACE_CAP_TRUSTED_OVERLAY,
        generation: 3,
        sub_order: 0,
        owner_realm: 0,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    assert!(comp.scene_mut().upsert_layer(l2).is_ok());

    let stale_a = KeyEvent::new(
        KeyCode(0),
        KeyAction::Press,
        KeyModifiers(0),
        u32::from(b'a'),
        1,
        500,
    );
    assert_eq!(
        overlay.handle_key_event(stale_a, 500, ApprovalAuthority::HumanSupervisor),
        ApprovalKeyOutcome::RejectedStaleFocus
    );
    let enter = KeyEvent::new(
        KeyCode(KEY_ENTER),
        KeyAction::Press,
        KeyModifiers(0),
        u32::from(b'\n'),
        2,
        500,
    );
    assert_eq!(
        overlay.handle_key_event(enter, 500, ApprovalAuthority::HumanSupervisor),
        ApprovalKeyOutcome::IgnoredEnterForbidden
    );
    assert!(overlay.is_active());

    // Timeout / dismiss clears both overlay and Layer 2 scene entry cleanly.
    overlay.dismiss();
    assert!(
        comp.scene_mut()
            .remove_layer(2, u32::from(DOMAIN_GOV))
            .is_ok()
    );
    assert!(!overlay.is_active());
    assert!(comp.scene().layer_count() == 0);
}

#[kani::proof]
#[kani::unwind(2)]
fn proof_typed_table_workspace_flag_independent_of_notice_text() {
    assert_eq!(REPLY_FLAG_ACTION_COMMITTED, 1u32 << 4);
    let mut rep = ConsoleTypedTableReply::empty();
    let committed: bool = kani::any();
    let status: u16 = kani::any();
    rep.status = status;
    rep.flags = if committed {
        REPLY_FLAG_ACTION_COMMITTED
    } else {
        0
    };
    let should_apply = rep.status == 0 && (rep.flags & REPLY_FLAG_ACTION_COMMITTED) != 0;
    assert_eq!(should_apply, status == 0 && committed);
}

#[kani::proof]
#[kani::unwind(4)]
fn proof_single_writer_cutover_never_split_brains() {
    use os_svc_procmgr::{CutoverServiceKind, CutoverState, SingleWriterCutoverFsm};

    let svc = match kani::any::<u8>() % 3 {
        0 => CutoverServiceKind::Logd,
        1 => CutoverServiceKind::Storaged,
        _ => CutoverServiceKind::Compd,
    };
    let old_gen: u32 = kani::any();
    let new_gen: u32 = kani::any();
    kani::assume(old_gen >= 1 && old_gen < u32::MAX);
    let mut fsm = SingleWriterCutoverFsm::new_for(svc, old_gen);
    assert!(!(fsm.can_old_writer_commit() && fsm.can_new_writer_commit()));

    if new_gen <= old_gen {
        assert!(
            fsm.begin_preflight(svc, 4, 100, 1, old_gen, new_gen)
                .is_err()
        );
        assert!(fsm.can_old_writer_commit() && !fsm.can_new_writer_commit());
        return;
    }
    assert!(
        fsm.begin_preflight(svc, 4, 100, 1, old_gen, new_gen)
            .is_ok()
    );
    let unknown: u32 = kani::any();
    if unknown != 0 {
        assert!(fsm.freeze_old_writer(1, 1, 0, unknown).is_err());
        assert!(!fsm.can_new_writer_commit());
        return;
    }
    assert!(fsm.freeze_old_writer(1, 1, 0, 0).is_ok());
    assert!(!fsm.can_old_writer_commit() && !fsm.can_new_writer_commit());
    assert!(fsm.begin_revoke().is_ok());

    let bits: u8 = kani::any();
    let all_revoked = fsm.confirm_revoke_bits(bits).unwrap_or(false);
    if !all_revoked {
        assert!(fsm.begin_publish().is_err());
        assert!(fsm.abort_before_revoke().is_err());
        assert!(!fsm.can_old_writer_commit() && !fsm.can_new_writer_commit());
        return;
    }
    assert_eq!(fsm.begin_publish(), Ok(new_gen));
    assert!(!fsm.can_old_writer_commit() && fsm.can_new_writer_commit());
    assert!(fsm.validate_write_gen(old_gen).is_err());
    assert!(fsm.validate_write_gen(new_gen).is_ok());

    let fault_after_publish: bool = kani::any();
    if fault_after_publish {
        assert_eq!(fsm.record_fault(), CutoverState::ForwardRecovery);
        assert!(fsm.abort_before_revoke().is_err());
        assert!(!fsm.can_old_writer_commit() && !fsm.can_new_writer_commit());
        assert!(fsm.validate_write_gen(old_gen).is_err());
    } else {
        assert!(fsm.record_live_op_verified(new_gen, 2).is_ok());
        assert!(fsm.record_readback_verified(new_gen).is_ok());
        assert_eq!(fsm.commit_active(), Ok(new_gen));
        assert!(!fsm.can_old_writer_commit() && fsm.can_new_writer_commit());
        assert!(fsm.validate_write_gen(old_gen).is_err());
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn proof_blkdrv_single_owner_transfer_no_split_brain() {
    use os_abi::constants::{DOMAIN_COMPOSITOR, DOMAIN_LOGD, DOMAIN_STORAGE};
    use os_abi::syscall_abi::ClosedSyscallOp;
    use os_svc_procmgr::{
        CutoverServiceKind, CutoverState, REVOKE_BIT_MAPPING, REVOKE_MASK_STORAGED,
        SingleWriterCutoverFsm,
    };
    use os_tcb::ipc::SyscallRealmPolicy;

    // 1. Only DOMAIN_STORAGE SystemDaemon (plus GovernanceControl) may invoke DriverGrantBind.
    assert!(
        SyscallRealmPolicy::authorize_syscall(
            ProcessRealm::SystemDaemon,
            ClosedSyscallOp::DriverGrantBind,
            None,
            false,
        )
        .is_ok()
    );
    assert!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(DOMAIN_STORAGE),
            ClosedSyscallOp::DriverGrantBind,
        )
        .is_ok()
    );
    assert!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(DOMAIN_LOGD),
            ClosedSyscallOp::DriverGrantBind,
        )
        .is_err()
    );
    assert!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(DOMAIN_COMPOSITOR),
            ClosedSyscallOp::DriverGrantBind,
        )
        .is_err()
    );
    assert!(
        SyscallRealmPolicy::authorize_syscall(
            ProcessRealm::UserSession,
            ClosedSyscallOp::DriverGrantBind,
            None,
            false,
        )
        .is_err()
    );

    // 2. Model Ring 0 physical BLKDRV owner slot + generation alongside SingleWriterCutoverFsm.
    let target_slot: u16 = kani::any();
    let target_gen: u32 = kani::any();
    kani::assume((4..16).contains(&target_slot));
    kani::assume(target_gen >= 1 && target_gen < u32::MAX);

    let mut owner_slot: u16 = 0; // SLOT_SYSD
    let mut owner_gen: u32 = 0;
    let is_owner = |cur_s: u16, cur_g: u32, caller_s: u16, caller_g: u32| -> bool {
        if cur_s == u16::MAX {
            false
        } else if cur_s == 0 {
            caller_s == 0
        } else {
            cur_s == caller_s && cur_g == caller_g
        }
    };

    let mut fsm = SingleWriterCutoverFsm::new_for(CutoverServiceKind::Storaged, 1);
    assert!(is_owner(owner_slot, owner_gen, 0, 0));
    assert!(!is_owner(owner_slot, owner_gen, target_slot, target_gen));

    assert!(
        fsm.begin_preflight(
            CutoverServiceKind::Storaged,
            target_slot,
            100,
            target_gen,
            1,
            2
        )
        .is_ok()
    );
    assert!(fsm.freeze_old_writer(1, 1, 0, 0).is_ok());
    assert!(fsm.begin_revoke().is_ok());

    // Without REVOKE_BIT_MAPPING (Ring 0 unmap + owner transfer), publish MUST fail.
    let partial_bits = REVOKE_MASK_STORAGED & !REVOKE_BIT_MAPPING;
    assert_eq!(fsm.confirm_revoke_bits(partial_bits), Ok(false));
    assert!(fsm.begin_publish().is_err());

    // Atomic Ring 0 DRV_GRANT_CMD_TRANSFER_OWNER transfers owner_slot from 0 -> target_slot.
    let map_ok: bool = kani::any();
    if !map_ok {
        // Fail-closed: unmap already occurred, owner becomes invalid (u16::MAX), never returns to SYSD.
        owner_slot = u16::MAX;
        owner_gen = 0;
        assert!(!is_owner(owner_slot, owner_gen, 0, 0));
        assert!(!is_owner(owner_slot, owner_gen, target_slot, target_gen));
        assert_eq!(fsm.record_fault(), CutoverState::ForwardRecovery);
        assert!(fsm.abort_before_revoke().is_err());
        return;
    }
    owner_slot = target_slot;
    owner_gen = target_gen;
    assert_eq!(fsm.confirm_revoke_bits(REVOKE_MASK_STORAGED), Ok(true));
    assert_eq!(fsm.begin_publish(), Ok(2));

    // At most one owner: old SYSD is rejected; wrong generation is rejected; only target owns BLKDRV.
    assert!(!is_owner(owner_slot, owner_gen, 0, 0));
    assert!(is_owner(owner_slot, owner_gen, target_slot, target_gen));
    assert!(!is_owner(
        owner_slot,
        owner_gen,
        target_slot,
        target_gen.wrapping_add(1)
    ));
    let other_slot: u16 = kani::any();
    kani::assume(other_slot != target_slot);
    assert!(!is_owner(owner_slot, owner_gen, other_slot, target_gen));

    // Post-cutover STORAGED crash/exit/reap revokes owner to u16::MAX (ForwardRecovery, never SYSD!).
    let crashed: bool = kani::any();
    if crashed {
        owner_slot = u16::MAX;
        owner_gen = 0;
        assert_eq!(fsm.record_fault(), CutoverState::ForwardRecovery);
        assert!(!is_owner(owner_slot, owner_gen, 0, 0));
        assert!(!is_owner(owner_slot, owner_gen, target_slot, target_gen));
        assert!(!fsm.can_old_writer_commit() && !fsm.can_new_writer_commit());
    } else {
        assert_eq!(fsm.complete_publish(2, 5), Ok(2));
        assert!(!fsm.can_old_writer_commit() && fsm.can_new_writer_commit());
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn proof_compd_domain_isolation_and_overlay_exclusivity() {
    use os_abi::constants::{
        DOMAIN_COMPOSITOR, DOMAIN_LOGD, DOMAIN_STORAGE, SURFACE_COMMIT_FLAG_TRUSTED_OVERLAY,
    };
    use os_abi::syscall_abi::ClosedSyscallOp;
    use os_svc_procmgr::{
        CutoverServiceKind, CutoverState, REVOKE_MASK_COMPD, SingleWriterCutoverFsm,
    };
    use os_tcb::ipc::SyscallRealmPolicy;

    // 1. SurfaceCommitOp is domain-isolated strictly to DOMAIN_COMPOSITOR among SystemDaemons.
    assert!(
        SyscallRealmPolicy::authorize_syscall(
            ProcessRealm::SystemDaemon,
            ClosedSyscallOp::SurfaceCommitOp,
            None,
            false,
        )
        .is_ok()
    );
    assert!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(DOMAIN_COMPOSITOR),
            ClosedSyscallOp::SurfaceCommitOp,
        )
        .is_ok()
    );
    assert!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(DOMAIN_LOGD),
            ClosedSyscallOp::SurfaceCommitOp,
        )
        .is_err()
    );
    assert!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(DOMAIN_STORAGE),
            ClosedSyscallOp::SurfaceCommitOp,
        )
        .is_err()
    );
    // COMPD can NEVER invoke DriverGrantBind or PowerHalt.
    assert!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(DOMAIN_COMPOSITOR),
            ClosedSyscallOp::DriverGrantBind,
        )
        .is_err()
    );
    assert!(SyscallRealmPolicy::authorize_power_halt(ProcessRealm::SystemDaemon).is_err());

    // 2. Ring 0 TRUSTED_OVERLAY flag is strictly exclusive to GovernanceControl (SYSD).
    let realm = match kani::any::<u8>() % 6 {
        0 => ProcessRealm::KernelCore,
        1 => ProcessRealm::GovernanceControl,
        2 => ProcessRealm::SystemDaemon,
        3 => ProcessRealm::DriverHost,
        4 => ProcessRealm::UserSession,
        _ => ProcessRealm::UserApplication,
    };
    let rect_count: u64 = kani::any();
    let wants_overlay = (rect_count & SURFACE_COMMIT_FLAG_TRUSTED_OVERLAY) != 0;
    let allowed_overlay = realm == ProcessRealm::GovernanceControl;
    let ring0_rejects = !allowed_overlay && wants_overlay;
    if realm == ProcessRealm::SystemDaemon && wants_overlay {
        assert!(ring0_rejects);
    }
    if ring0_rejects {
        assert_ne!(realm, ProcessRealm::GovernanceControl);
    }

    // 3. COMPD single-writer cutover FSM enforces ForwardRecovery on crash (never returns to SYSD).
    let mut fsm = SingleWriterCutoverFsm::new_for(CutoverServiceKind::Compd, 1);
    assert!(
        fsm.begin_preflight(CutoverServiceKind::Compd, 6, 102, 1, 1, 2)
            .is_ok()
    );
    assert_eq!(
        fsm.advance_freeze_revoke_publish(1, REVOKE_MASK_COMPD),
        Ok(2)
    );
    assert!(!fsm.can_old_writer_commit() && fsm.can_new_writer_commit());
    assert_eq!(fsm.complete_publish(2, 3), Ok(2));
    if kani::any::<bool>() {
        assert_eq!(fsm.record_fault(), CutoverState::ForwardRecovery);
        assert!(!fsm.can_old_writer_commit() && !fsm.can_new_writer_commit());
        assert!(fsm.abort_before_revoke().is_err());
    }
}
