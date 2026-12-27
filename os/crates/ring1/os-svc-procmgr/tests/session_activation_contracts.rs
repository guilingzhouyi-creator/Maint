//! Wave A4 contracts covering all 8 counterexamples in `SERVICE_ACTIVATION.md §5`.

use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::ProcessRealm;
use os_svc_procmgr::{
    ACT_FLAG_ALLOW_SHARED, ACT_FLAG_PREVIEW_ONLY, ACT_FLAG_PRIVILEGED_UI, ActivationOutcome,
    ActivationRequest, CreateReqDedupKey, SessionActivationTable, SessionInstanceKey,
    SessionInstanceState, SessionLeaseHandle,
};

fn shared_index_key(session_gen: u32, scope_hash: u64) -> SessionInstanceKey {
    SessionInstanceKey {
        service_id: 101,
        image_sha256_prefix: 0xAA55_1234_5678_9ABC,
        session_gen,
        workspace_gen: 1,
        scope_hash,
        policy_epoch: 1,
        isolation_owner_or_group: 77,
        shared: true,
    }
}

fn make_req(
    chan_gen: u32,
    req_seq: u32,
    args_hash: u64,
    key: SessionInstanceKey,
    principal_id: u32,
    flags: u16,
    now_tick: u64,
) -> ActivationRequest {
    ActivationRequest {
        dedup: CreateReqDedupKey {
            caller_channel_gen: chan_gen,
            req_seq,
            canonical_args_hash: args_hash,
        },
        instance_key: key,
        target_realm: ProcessRealm::UserApplication,
        principal_id,
        allowed_ops_mask: 0b01,
        lease_ttl_ticks: 100,
        idle_ttl_ticks: 50,
        common_budget_pages: if key.shared { 64 } else { 0 },
        flags,
        now_tick,
    }
}

#[test]
fn counterexample_1_and_2_shared_index_dedup_isolation_and_preview_zero_side_effects() {
    let mut table = SessionActivationTable::<4, 8, 4>::new();
    let key = shared_index_key(1, 0xCAFE);

    // Counterexample #2: Preview MUST NOT create instances or leases.
    let prev = table.request_activation(&make_req(
        1,
        1,
        0x11,
        key,
        10,
        ACT_FLAG_ALLOW_SHARED | ACT_FLAG_PREVIEW_ONLY,
        10,
    ));
    assert_eq!(
        prev,
        Ok(ActivationOutcome::PreviewEligible { would_reuse: false })
    );
    assert_eq!(
        table.instance(0).map(|i| i.state),
        Some(SessionInstanceState::Absent)
    );
    assert_eq!(table.principal_lease_count(10), 0);

    // Counterexample #1: Editor (principal 10) + Terminal (principal 20) share ONE authorized index.
    let r_ed = table.request_activation(&make_req(1, 2, 0x11, key, 10, ACT_FLAG_ALLOW_SHARED, 10));
    assert!(matches!(r_ed, Ok(ActivationOutcome::WaiterQueued { .. })));
    let Ok(ActivationOutcome::WaiterQueued {
        instance_slot,
        instance_gen,
        ..
    }) = r_ed
    else {
        return;
    };
    // Duplicate same (channel_gen, req_seq, args_hash) merges idempotently; diff args conflicts!
    let dup = table.request_activation(&make_req(1, 2, 0x11, key, 10, ACT_FLAG_ALLOW_SHARED, 10));
    assert!(matches!(
        dup,
        Ok(ActivationOutcome::WaiterQueued {
            deduplicated: true,
            ..
        })
    ));
    let conflict =
        table.request_activation(&make_req(1, 2, 0x99, key, 10, ACT_FLAG_ALLOW_SHARED, 10));
    assert_eq!(conflict, Err(KernelErrorCode::InvalidRequest));

    let r_term =
        table.request_activation(&make_req(2, 1, 0x22, key, 20, ACT_FLAG_ALLOW_SHARED, 11));
    assert!(matches!(
        r_term,
        Ok(ActivationOutcome::WaiterQueued {
            instance_slot: s,
            deduplicated: false,
            ..
        }) if s == instance_slot
    ));

    let mut leases = [SessionLeaseHandle::default(); 4];
    assert_eq!(
        table.mark_ready(usize::from(instance_slot), instance_gen, 12, &mut leases),
        Ok(2)
    );
    assert_eq!(table.principal_lease_count(10), 1);
    assert_eq!(table.principal_lease_count(20), 1);

    // Different scope MUST NOT reuse private/other-scope index!
    let diff_scope = shared_index_key(1, 0xBEEF);
    let r_other = table.request_activation(&make_req(
        3,
        1,
        0x33,
        diff_scope,
        30,
        ACT_FLAG_ALLOW_SHARED,
        13,
    ));
    assert!(matches!(
        r_other,
        Ok(ActivationOutcome::WaiterQueued {
            instance_slot: s,
            ..
        }) if s != instance_slot
    ));

    // Closing terminal releases ONLY terminal's lease; editor continues serving!
    assert!(table.release_lease(leases[1], 20).is_ok());
    assert_eq!(table.principal_lease_count(20), 0);
    assert_eq!(table.principal_lease_count(10), 1);
    assert_eq!(
        table.instance(usize::from(instance_slot)).map(|i| i.state),
        Some(SessionInstanceState::Ready)
    );
}

#[test]
fn counterexample_3_and_4_reject_system_realm_or_ui_and_abort_when_all_waiters_cancel() {
    let mut table = SessionActivationTable::<4, 8, 4>::new();
    let key = shared_index_key(1, 0x1001);

    // Counterexample #3: Model/app requesting SystemDaemon or foreground UI/approval is rejected.
    let mut sys_req = make_req(1, 1, 0x11, key, 10, ACT_FLAG_ALLOW_SHARED, 10);
    sys_req.target_realm = ProcessRealm::SystemDaemon;
    assert_eq!(
        table.request_activation(&sys_req),
        Err(KernelErrorCode::PermissionDenied)
    );
    let ui_req = make_req(
        1,
        2,
        0x11,
        key,
        10,
        ACT_FLAG_ALLOW_SHARED | ACT_FLAG_PRIVILEGED_UI,
        10,
    );
    assert_eq!(
        table.request_activation(&ui_req),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Shared request without common workspace budget MUST fail closed.
    let mut no_budget = make_req(1, 3, 0x11, key, 10, ACT_FLAG_ALLOW_SHARED, 10);
    no_budget.common_budget_pages = 0;
    assert_eq!(
        table.request_activation(&no_budget),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Counterexample #4: Two concurrent waiters, first cancels (second unaffected), last cancels ->
    // Starting aborts to Closing, and late mark_ready MUST NOT republish!
    let r_w1 = table.request_activation(&make_req(1, 4, 0x11, key, 10, ACT_FLAG_ALLOW_SHARED, 10));
    assert!(matches!(r_w1, Ok(ActivationOutcome::WaiterQueued { .. })));
    let Ok(ActivationOutcome::WaiterQueued {
        instance_slot,
        instance_gen,
        waiter_slot: w1,
        ..
    }) = r_w1
    else {
        return;
    };
    let r_w2 = table.request_activation(&make_req(2, 4, 0x22, key, 20, ACT_FLAG_ALLOW_SHARED, 10));
    assert!(matches!(r_w2, Ok(ActivationOutcome::WaiterQueued { .. })));
    let Ok(ActivationOutcome::WaiterQueued {
        waiter_slot: w2, ..
    }) = r_w2
    else {
        return;
    };

    // Cancel w1: instance remains Starting for w2.
    assert_eq!(
        table.cancel_waiter(usize::from(w1), instance_gen),
        Ok(false)
    );
    assert_eq!(
        table.instance(usize::from(instance_slot)).map(|i| i.state),
        Some(SessionInstanceState::Starting)
    );
    // Cancel last waiter w2: instance transitions Starting -> Closing!
    assert_eq!(table.cancel_waiter(usize::from(w2), instance_gen), Ok(true));
    assert_eq!(
        table.instance(usize::from(instance_slot)).map(|i| i.state),
        Some(SessionInstanceState::Closing)
    );
    // Late ready notification MUST be rejected!
    let mut out = [SessionLeaseHandle::default(); 2];
    assert_eq!(
        table.mark_ready(usize::from(instance_slot), instance_gen, 15, &mut out),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(
        table.complete_reap(usize::from(instance_slot), instance_gen, true),
        Ok(SessionInstanceState::Reaped)
    );
}

#[test]
fn counterexample_5_6_7_8_queue_full_double_release_stale_idle_scope_evict_and_logout() {
    // Bounded waiter capacity = 2 -> 3rd waiter hits QuotaExceeded backpressure cleanly.
    let mut table = SessionActivationTable::<2, 4, 2>::new();
    let key = shared_index_key(1, 0x2002);
    let r_q1 = table.request_activation(&make_req(1, 1, 0x1, key, 10, ACT_FLAG_ALLOW_SHARED, 10));
    assert!(matches!(r_q1, Ok(ActivationOutcome::WaiterQueued { .. })));
    let Ok(ActivationOutcome::WaiterQueued {
        instance_slot,
        instance_gen,
        ..
    }) = r_q1
    else {
        return;
    };
    assert!(
        table
            .request_activation(&make_req(2, 1, 0x2, key, 20, ACT_FLAG_ALLOW_SHARED, 10))
            .is_ok()
    );
    assert_eq!(
        table.request_activation(&make_req(3, 1, 0x3, key, 30, ACT_FLAG_ALLOW_SHARED, 10)),
        Err(KernelErrorCode::QuotaExceeded)
    );

    let mut leases = [SessionLeaseHandle::default(); 2];
    assert_eq!(
        table.mark_ready(usize::from(instance_slot), instance_gen, 12, &mut leases),
        Ok(2)
    );

    // Double release MUST fail with InvalidGeneration and NEVER underflow active_leases.
    assert!(table.release_lease(leases[0], 20).is_ok());
    assert_eq!(
        table.release_lease(leases[0], 21),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(
        table
            .instance(usize::from(instance_slot))
            .map(|i| i.active_leases),
        Some(1)
    );

    // Release last lease -> arms idle_gen; new request before deadline invalidates old idle_gen!
    let rel_res = table.release_lease(leases[1], 30);
    assert!(rel_res.is_ok());
    let Ok(old_idle_gen) = rel_res else {
        return;
    };
    let reused = table.request_activation(&make_req(4, 1, 0x4, key, 10, ACT_FLAG_ALLOW_SHARED, 40));
    assert!(matches!(
        reused,
        Ok(ActivationOutcome::LeaseIssued {
            reused_instance: true,
            ..
        })
    ));
    // Stale idle timer firing MUST NOT kill the reused instance!
    assert_eq!(
        table.fire_idle_timer(usize::from(instance_slot), instance_gen, old_idle_gen, 999),
        Err(KernelErrorCode::InvalidGeneration)
    );
    assert_eq!(
        table.instance(usize::from(instance_slot)).map(|i| i.state),
        Some(SessionInstanceState::Ready)
    );

    // Scope narrowing (§4.1) with shared_data_tainted = true MUST immediately evict shared gen!
    let second_lease =
        table.request_activation(&make_req(5, 1, 0x5, key, 20, ACT_FLAG_ALLOW_SHARED, 45));
    assert!(matches!(
        second_lease,
        Ok(ActivationOutcome::LeaseIssued { .. })
    ));
    assert_eq!(
        table.narrow_principal_scope(usize::from(instance_slot), instance_gen, 10, true, 50),
        Ok(2)
    );
    assert_eq!(
        table.instance(usize::from(instance_slot)).map(|i| i.state),
        Some(SessionInstanceState::Closing)
    );
    // Teardown failure transitions Closing -> Quarantined (never silent leak or reuse).
    assert_eq!(
        table.complete_reap(usize::from(instance_slot), instance_gen, false),
        Ok(SessionInstanceState::Quarantined)
    );

    // Session logout closes ONLY target session_gen, leaving sibling session untouched.
    let key_s2 = shared_index_key(2, 0x3003);
    assert!(
        table
            .request_activation(&make_req(6, 1, 0x6, key_s2, 40, ACT_FLAG_ALLOW_SHARED, 60))
            .is_ok()
    );
    assert_eq!(table.logout_session(1), 0);
    assert_eq!(table.logout_session(2), 1);
}

#[test]
fn section_4_3_mark_ready_atomic_precheck_leaves_zero_partial_mutation_on_error() {
    let key = shared_index_key(1, 0x4343);

    // Case 1: BufferTooSmall (2 waiters queued, out_leases len == 1) -> ZERO state mutation.
    let mut t1 = SessionActivationTable::<2, 4, 4>::new();
    let r1 = t1.request_activation(&make_req(1, 1, 0x1, key, 10, ACT_FLAG_ALLOW_SHARED, 10));
    assert!(matches!(r1, Ok(ActivationOutcome::WaiterQueued { .. })));
    let Ok(ActivationOutcome::WaiterQueued {
        instance_slot,
        instance_gen,
        ..
    }) = r1
    else {
        return;
    };
    assert!(
        t1.request_activation(&make_req(2, 1, 0x2, key, 20, ACT_FLAG_ALLOW_SHARED, 10))
            .is_ok()
    );
    let mut small_out = [SessionLeaseHandle::default(); 1];
    assert_eq!(
        t1.mark_ready(usize::from(instance_slot), instance_gen, 12, &mut small_out),
        Err(KernelErrorCode::BufferTooSmall)
    );
    assert_eq!(
        t1.instance(usize::from(instance_slot))
            .map(|i| (i.state, i.active_leases)),
        Some((SessionInstanceState::Starting, 0))
    );
    assert_eq!(t1.principal_lease_count(10), 0);
    assert_eq!(t1.principal_lease_count(20), 0);
    // Retrying with sufficient buffer succeeds cleanly and drains both waiters!
    let mut full_out = [SessionLeaseHandle::default(); 2];
    assert_eq!(
        t1.mark_ready(usize::from(instance_slot), instance_gen, 12, &mut full_out),
        Ok(2)
    );
    assert_eq!(t1.principal_lease_count(10), 1);
    assert_eq!(t1.principal_lease_count(20), 1);

    // Case 2: QuotaExceeded (only 1 free lease slot for 2 waiters) -> ZERO partial leases issued.
    let mut t2 = SessionActivationTable::<2, 2, 4>::new();
    let key_b = shared_index_key(1, 0x5555);
    let rb = t2.request_activation(&make_req(10, 1, 0xA, key_b, 99, ACT_FLAG_ALLOW_SHARED, 10));
    assert!(matches!(rb, Ok(ActivationOutcome::WaiterQueued { .. })));
    let Ok(ActivationOutcome::WaiterQueued {
        instance_slot: sb,
        instance_gen: gb,
        ..
    }) = rb
    else {
        return;
    };
    let mut ob = [SessionLeaseHandle::default(); 1];
    assert_eq!(t2.mark_ready(usize::from(sb), gb, 11, &mut ob), Ok(1)); // consumes 1 of 2 leases
    let ra = t2.request_activation(&make_req(1, 1, 0x1, key, 10, ACT_FLAG_ALLOW_SHARED, 12));
    assert!(matches!(ra, Ok(ActivationOutcome::WaiterQueued { .. })));
    let Ok(ActivationOutcome::WaiterQueued {
        instance_slot: sa,
        instance_gen: ga,
        ..
    }) = ra
    else {
        return;
    };
    assert!(
        t2.request_activation(&make_req(2, 1, 0x2, key, 20, ACT_FLAG_ALLOW_SHARED, 12))
            .is_ok()
    );
    let mut oa = [SessionLeaseHandle::default(); 2];
    assert_eq!(
        t2.mark_ready(usize::from(sa), ga, 15, &mut oa),
        Err(KernelErrorCode::QuotaExceeded)
    );
    assert_eq!(
        t2.instance(usize::from(sa))
            .map(|i| (i.state, i.active_leases)),
        Some((SessionInstanceState::Starting, 0))
    );
    assert_eq!(t2.principal_lease_count(10), 0);
    assert_eq!(t2.principal_lease_count(20), 0);
}

#[test]
fn generation_pinned_reap_prevents_reused_pid_clobber() {
    let mut table = SessionActivationTable::<4, 8, 4>::new();
    assert!(table.activate_spawned_client(2, 42, 7, 1, 0xFF, 100));
    assert_eq!(table.active_counts(), (1, 1));

    // Stale generation reap for same PID MUST NOT reap the newer gen=7 instance.
    assert_eq!(table.release_and_reap_by_owner_gen(42, 6, true), 0);
    assert_eq!(table.active_counts(), (1, 1));

    // Matching (pid=42, gen=7) reap frees both instance and lease cleanly.
    assert_eq!(table.release_and_reap_by_owner_gen(42, 7, true), 1);
    assert_eq!(table.active_counts(), (0, 0));
}
