//! Contract tests for Ring 2 `os-user-procmgr`: capability attenuation envelope,
//! Ring 1 domain isolation, Focus-Free foreground/background rules, and `Ctrl+C` pipeline cancel.

use os_abi::constants::{
    DOMAIN_PROCMGR, KERN_CAP_RIGHT_INVOKE, KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE,
    SVC_PRINCIPAL_HUMAN_CLI, SVC_TIER_T0_READ_ONLY, SVC_TIER_T1_REVERSIBLE, SVC_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;
use os_abi::pipeline_abi::{UserJobStateV2, UserSessionScopeV2};
use os_user_procmgr::{
    JOB_FLAG_FORBID_FOREGROUND, SessionDrainReceipt, UserJobKind, UserJobSpawnSpec,
    UserProcBackendPort, UserProcessManager,
};

fn make_session(id: u32, badge: u64) -> UserSessionScopeV2 {
    UserSessionScopeV2 {
        principal_kind: SVC_PRINCIPAL_HUMAN_CLI,
        max_tier: SVC_TIER_T1_REVERSIBLE,
        session_id: id,
        max_rights_mask: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_INVOKE,
        session_badge: badge,
        ns_epoch: 1,
        max_mem_pages: 64,
        max_concurrent_jobs: 4,
        focus_window_id: 1,
        created_tick: 1,
        ..UserSessionScopeV2::empty()
    }
    .seal()
}

#[test]
fn user_procmgr_enforces_attenuation_ring1_isolation_and_focus_free() {
    let mut mgr = UserProcessManager::<16, 4>::new();
    assert_eq!(mgr.register_session(make_session(1, 0x1001)), Ok(0));

    // Reject touching Ring 1 system domain (1..=15).
    assert_eq!(
        mgr.spawn_job(
            &UserJobSpawnSpec {
                session_id: 1,
                group_id: 0,
                kind: UserJobKind::INTERACTIVE_COMMAND,
                policy_flags: 0,
                foreground: true,
                target_user_domain: u32::from(DOMAIN_PROCMGR),
                requested_tier: SVC_TIER_T0_READ_ONLY,
                requested_rights: KERN_CAP_RIGHT_READ,
                mem_pages_quota: 4,
                stage_count: 1,
                label: "bad.ring1",
            },
            &mut (),
            2,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Reject capability escalation beyond session envelope (T2 or WRITE).
    assert_eq!(
        mgr.spawn_job(
            &UserJobSpawnSpec {
                session_id: 1,
                group_id: 0,
                kind: UserJobKind::INTERACTIVE_COMMAND,
                policy_flags: 0,
                foreground: true,
                target_user_domain: 100,
                requested_tier: SVC_TIER_T2_ELEVATED,
                requested_rights: KERN_CAP_RIGHT_READ,
                mem_pages_quota: 4,
                stage_count: 1,
                label: "escalate.tier",
            },
            &mut (),
            2,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        mgr.spawn_job(
            &UserJobSpawnSpec {
                session_id: 1,
                group_id: 0,
                kind: UserJobKind::INTERACTIVE_COMMAND,
                policy_flags: 0,
                foreground: true,
                target_user_domain: 100,
                requested_tier: SVC_TIER_T1_REVERSIBLE,
                requested_rights: KERN_CAP_RIGHT_WRITE,
                mem_pages_quota: 4,
                stage_count: 1,
                label: "escalate.right",
            },
            &mut (),
            2,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Reject BACKGROUND_AGENT_TASK claiming foreground focus (Focus-Free invariant).
    assert_eq!(
        mgr.spawn_job(
            &UserJobSpawnSpec {
                session_id: 1,
                group_id: 0,
                kind: UserJobKind::BACKGROUND_AGENT_TASK,
                policy_flags: 0,
                foreground: true,
                target_user_domain: 101,
                requested_tier: SVC_TIER_T0_READ_ONLY,
                requested_rights: KERN_CAP_RIGHT_READ,
                mem_pages_quota: 4,
                stage_count: 1,
                label: "agent.steal_focus",
            },
            &mut (),
            2,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
}

#[test]
fn pipeline_job_group_interrupt_and_session_teardown_release_quotas() {
    let mut mgr = UserProcessManager::<16, 4>::new();
    assert!(mgr.register_session(make_session(1, 0x2001)).is_ok());
    let Ok(gid) = mgr.alloc_group_id() else {
        return;
    };

    let j1 = mgr.spawn_job(
        &UserJobSpawnSpec {
            session_id: 1,
            group_id: gid,
            kind: UserJobKind::TYPED_PIPELINE_GROUP,
            policy_flags: 0,
            foreground: true,
            target_user_domain: 100,
            requested_tier: SVC_TIER_T0_READ_ONLY,
            requested_rights: KERN_CAP_RIGHT_READ,
            mem_pages_quota: 16,
            stage_count: 3,
            label: "dev.list |> where",
        },
        &mut (),
        10,
    );
    let j2 = mgr.spawn_job(
        &UserJobSpawnSpec {
            session_id: 1,
            group_id: gid,
            kind: UserJobKind::TYPED_PIPELINE_GROUP,
            policy_flags: 0,
            foreground: false,
            target_user_domain: 101,
            requested_tier: SVC_TIER_T0_READ_ONLY,
            requested_rights: KERN_CAP_RIGHT_READ,
            mem_pages_quota: 16,
            stage_count: 3,
            label: "stage2.select",
        },
        &mut (),
        10,
    );
    assert!(j1.is_ok() && j2.is_ok());
    assert_eq!(mgr.sessions().used_mem_pages(1), Some(32));

    // Ctrl+C cancels entire foreground pipeline job group atomically and frees quota.
    assert_eq!(mgr.interrupt_foreground(1, &mut (), 15), 2);
    assert_eq!(mgr.sessions().used_mem_pages(1), Some(0));
    assert_eq!(
        j1.ok().and_then(|id| mgr.job(id)).map(|r| r.state),
        Some(UserJobStateV2::Cancelled)
    );
    let table = mgr.export_jobs_table(1);
    assert_eq!(table.row_count, 2);
    assert_eq!(mgr.teardown_session(1, &mut (), 20), Ok(0));
    assert_eq!(mgr.stats().live_sessions, 0);
}

#[derive(Default)]
struct SpyBackend {
    spawned: usize,
    cancelled: usize,
    pending_mounts: u32,
    pending_approvals: u32,
}

impl UserProcBackendPort for SpyBackend {
    fn on_job_spawned(
        &mut self,
        _job_id: u32,
        _session_id: u32,
        _domain_id: u32,
        _kind: UserJobKind,
    ) -> Result<(), KernelErrorCode> {
        self.spawned += 1;
        Ok(())
    }

    fn on_job_cancelled(
        &mut self,
        _job_id: u32,
        _session_id: u32,
        _domain_id: u32,
    ) -> Result<(), KernelErrorCode> {
        self.cancelled += 1;
        Ok(())
    }

    fn drain_session_resources(
        &mut self,
        _session_id: u32,
    ) -> Result<SessionDrainReceipt, KernelErrorCode> {
        Ok(SessionDrainReceipt {
            mounts_unmounted: 1,
            approvals_drained: 0,
            pending_mounts: self.pending_mounts,
            pending_approvals: self.pending_approvals,
        })
    }
}

#[test]
fn w3_open_job_kind_oldest_finished_eviction_and_backend_teardown_gate() {
    let mut mgr = UserProcessManager::<2, 2>::new();
    let mut backend = SpyBackend {
        pending_mounts: 1,
        ..SpyBackend::default()
    };
    assert!(mgr.register_session(make_session(1, 0x3001)).is_ok());

    // Open extension kind with JOB_FLAG_FORBID_FOREGROUND blocks foreground and allows background.
    let ext_kind = UserJobKind(UserJobKind::EXT_BASE + 9);
    let fg_ext = UserJobSpawnSpec {
        session_id: 1,
        group_id: 0,
        kind: ext_kind,
        policy_flags: JOB_FLAG_FORBID_FOREGROUND,
        foreground: true,
        target_user_domain: 120,
        requested_tier: SVC_TIER_T0_READ_ONLY,
        requested_rights: KERN_CAP_RIGHT_READ,
        mem_pages_quota: 4,
        stage_count: 1,
        label: "ext.bg.only",
    };
    assert_eq!(
        mgr.spawn_job(&fg_ext, &mut backend, 1),
        Err(KernelErrorCode::PermissionDenied)
    );
    let bg_ext = UserJobSpawnSpec {
        foreground: false,
        ..fg_ext
    };
    let j0 = mgr.spawn_job(&bg_ext, &mut backend, 1).ok().unwrap_or(0);
    let j1 = mgr.spawn_job(&bg_ext, &mut backend, 2).ok().unwrap_or(0);
    assert_eq!(backend.spawned, 2);

    // Finish j1 earlier (tick 10) than j0 (tick 50) -> 3rd job MUST evict j1 (oldest finished_tick)!
    assert_eq!(mgr.finish_job(j1, 0, 10), Ok(()));
    assert_eq!(mgr.finish_job(j0, 0, 50), Ok(()));
    let j2 = mgr.spawn_job(&bg_ext, &mut backend, 60).ok().unwrap_or(0);
    assert!(mgr.job(j2).is_some());
    assert!(mgr.job(j0).is_some(), "newer finished job j0 must remain");
    assert!(
        mgr.job(j1).is_none(),
        "oldest finished job j1 must be evicted"
    );

    // Teardown with pending_mounts > 0 cancels j2, notifies backend, and fails closed with Busy.
    assert_eq!(
        mgr.teardown_session(1, &mut backend, 70),
        Err(KernelErrorCode::Busy)
    );
    assert_eq!(backend.cancelled, 1);
    assert_eq!(mgr.stats().live_sessions, 1);
    backend.pending_mounts = 0;
    assert_eq!(mgr.teardown_session(1, &mut backend, 71), Ok(0));
    assert_eq!(mgr.stats().live_sessions, 0);
}

#[test]
fn w6_user_procmgr_out_of_order_finish_tick_evicts_oldest_and_errors_preserved() {
    let mut mgr = UserProcessManager::<3, 2>::new();
    assert!(mgr.register_session(make_session(1, 0x3010)).is_ok());

    let spec = UserJobSpawnSpec {
        session_id: 1,
        group_id: 0,
        kind: UserJobKind::INTERACTIVE_COMMAND,
        policy_flags: 0,
        foreground: false,
        target_user_domain: 120,
        requested_tier: SVC_TIER_T0_READ_ONLY,
        requested_rights: KERN_CAP_RIGHT_READ,
        mem_pages_quota: 2,
        stage_count: 1,
        label: "w6.job",
    };
    let j0 = mgr.spawn_job(&spec, &mut (), 1).ok().unwrap_or(0);
    let j1 = mgr.spawn_job(&spec, &mut (), 2).ok().unwrap_or(0);
    let j2 = mgr.spawn_job(&spec, &mut (), 3).ok().unwrap_or(0);

    // Out-of-order finish ticks force fallback scan; true oldest tick (tick=5 on j2) MUST be evicted.
    assert_eq!(mgr.finish_job(j0, 0, 40), Ok(()));
    assert_eq!(mgr.finish_job(j1, 0, 20), Ok(()));
    assert_eq!(mgr.finish_job(j2, 0, 5), Ok(()));
    assert_eq!(
        mgr.finish_job(j0, 0, 50),
        Err(KernelErrorCode::InvalidRequest)
    );
    assert_eq!(
        mgr.finish_job(999, 0, 50),
        Err(KernelErrorCode::ResourceNotFound)
    );

    let j3 = mgr.spawn_job(&spec, &mut (), 60).ok().unwrap_or(0);
    assert!(mgr.job(j3).is_some());
    assert!(
        mgr.job(j2).is_none(),
        "oldest finished_tick=5 (j2) must be evicted first"
    );
    assert!(mgr.job(j1).is_some());
    assert!(mgr.job(j0).is_some());

    // Simulate clock reset below high-water mark: new low-tick finishes MUST evict exact oldest.
    assert_eq!(mgr.finish_job(j3, 0, 1), Ok(()));
    let j4 = mgr.spawn_job(&spec, &mut (), 2).ok().unwrap_or(0);
    assert!(
        mgr.job(j3).is_none(),
        "post-reset oldest tick=1 (j3) must be evicted first"
    );
    assert_eq!(mgr.finish_job(j4, 0, 25), Ok(()));
    let j5 = mgr.spawn_job(&spec, &mut (), 30).ok().unwrap_or(0);
    assert!(
        mgr.job(j1).is_none(),
        "next oldest tick=20 (j1) must be evicted over 25 & 40"
    );
    assert!(mgr.job(j4).is_some());
    assert!(mgr.job(j0).is_some());
    assert!(mgr.job(j5).is_some());
}
