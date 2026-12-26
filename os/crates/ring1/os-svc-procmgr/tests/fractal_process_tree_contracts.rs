//! Fractal parent-child process tree, anti-escalation, monotonic quota attenuation,
//! children-first post-order subtree teardown, orphan reaping, and session parent lookup contracts.

use os_abi::error::KernelErrorCode;
use os_abi::op_dag::LifecycleFailureReason;
use os_abi::operation_abi::ProcessRealm;
use os_svc_procmgr::{
    FRACTAL_MAX_DEPTH, FractalProcRole, FractalProcState, FractalProcessTree,
    SystemSessionController,
};

#[test]
fn fractal_tree_enforces_depth_anti_escalation_quota_and_post_order_teardown() {
    let mut tree = FractalProcessTree::<16>::ZERO;
    assert!(tree.register_root(0, 1, 1, 512).is_ok());
    // Duplicate root PID rejected.
    assert_eq!(
        tree.register_root(0, 1, 2, 512),
        Err(KernelErrorCode::ProviderConflict)
    );

    // Depth 1: Desktop shell under ControlRoot.
    assert!(
        tree.spawn_child(
            1,
            1,
            1,
            2,
            1,
            ProcessRealm::UserSession,
            FractalProcRole::DesktopShell,
            256,
        )
        .is_ok()
    );
    assert!(tree.mark_running(2, 1).is_ok());

    // Anti-escalation: Ring 2 parent cannot spawn GovernanceControl, KernelCore, or DriverHost.
    for forbidden_realm in [
        ProcessRealm::KernelCore,
        ProcessRealm::GovernanceControl,
        ProcessRealm::SystemDaemon,
        ProcessRealm::DriverHost,
    ] {
        assert_eq!(
            tree.spawn_child(
                2,
                1,
                3,
                10,
                1,
                forbidden_realm,
                FractalProcRole::SystemDaemon,
                64,
            ),
            Err(KernelErrorCode::PermissionDenied)
        );
    }

    // Quota attenuation: child cannot exceed parent's 256 pages.
    assert_eq!(
        tree.spawn_child(
            2,
            1,
            3,
            10,
            1,
            ProcessRealm::UserApplication,
            FractalProcRole::WindowedApp,
            257,
        ),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );

    // Build depth 2 -> 3 -> 4 chain (up to FRACTAL_MAX_DEPTH == 4), reject depth 5.
    assert!(
        tree.spawn_child(
            2,
            1,
            3,
            3,
            1,
            ProcessRealm::UserApplication,
            FractalProcRole::WindowedApp,
            128,
        )
        .is_ok()
    );
    assert!(tree.mark_running(3, 1).is_ok());
    assert!(
        tree.spawn_child(
            3,
            1,
            4,
            4,
            1,
            ProcessRealm::UserApplication,
            FractalProcRole::BackgroundWorker,
            64,
        )
        .is_ok()
    );
    assert!(tree.mark_running(4, 1).is_ok());
    assert!(
        tree.spawn_child(
            4,
            1,
            5,
            5,
            1,
            ProcessRealm::UserApplication,
            FractalProcRole::BackgroundWorker,
            32,
        )
        .is_ok()
    );
    assert!(tree.mark_running(5, 1).is_ok());
    assert_eq!(
        tree.find_by_pid(5).map(|(_, n)| n.depth),
        Some(FRACTAL_MAX_DEPTH)
    );
    assert_eq!(
        tree.spawn_child(
            5,
            1,
            6,
            6,
            1,
            ProcessRealm::UserApplication,
            FractalProcRole::BackgroundWorker,
            16,
        ),
        Err(KernelErrorCode::Overrun)
    );
    assert_eq!(tree.parent_pid_of(5), 4);
    assert_eq!(tree.parent_pid_of(3), 2);
    assert_eq!(tree.live_count(), 5);

    // Post-order children-first teardown of Desktop (PID 2) yields: 5 -> 4 -> 3 -> 2.
    let plan = tree.plan_subtree_teardown(2, LifecycleFailureReason::NormalExit);
    let pids: Vec<u16> = plan.as_slice().iter().map(|e| e.pid).collect();
    assert_eq!(pids, vec![5, 4, 3, 2]);
    assert_eq!(
        plan.entries[0].reason,
        LifecycleFailureReason::ParentCascadeExit
    );
    assert_eq!(plan.entries[3].reason, LifecycleFailureReason::NormalExit);

    // Reap failure quarantines instead of dropping; successful reaps free slots cleanly.
    assert!(
        tree.commit_reaped(5, 1, false, LifecycleFailureReason::NormalExit)
            .is_ok()
    );
    assert_eq!(
        tree.find_by_pid(5).map(|(_, n)| n.state),
        Some(FractalProcState::Quarantined)
    );
    assert!(
        tree.commit_reaped(5, 1, true, LifecycleFailureReason::NormalExit)
            .is_ok()
    );
    assert!(tree.find_by_pid(5).is_none());
    for pid in [4u16, 3, 2] {
        assert!(
            tree.commit_reaped(pid, 1, true, LifecycleFailureReason::ParentCascadeExit)
                .is_ok()
        );
    }
    assert_eq!(tree.live_count(), 1);
    let (spawns, reaps, _orphans, quar) = tree.stats();
    assert_eq!(spawns, 5);
    assert_eq!(reaps, 4);
    assert_eq!(quar, 1);
}

#[test]
fn fractal_tree_detects_orphans_and_session_controller_reports_parents() {
    let mut tree = FractalProcessTree::<8>::ZERO;
    assert!(tree.register_root(0, 1, 1, 256).is_ok());
    assert!(
        tree.spawn_child(
            1,
            1,
            1,
            2,
            1,
            ProcessRealm::UserSession,
            FractalProcRole::DesktopShell,
            128,
        )
        .is_ok()
    );
    assert!(tree.mark_running(2, 1).is_ok());
    assert!(
        tree.spawn_child(
            2,
            1,
            3,
            5,
            1,
            ProcessRealm::UserApplication,
            FractalProcRole::WindowedApp,
            64,
        )
        .is_ok()
    );
    assert!(tree.mark_running(5, 1).is_ok());

    // Parent PID 2 vanishes before child PID 5 -> PID 5 is an orphan!
    assert!(
        tree.commit_reaped(2, 1, true, LifecycleFailureReason::PageFaultTrap)
            .is_ok()
    );
    let orphans = tree.collect_orphans();
    assert_eq!(orphans.count, 1);
    assert_eq!(orphans.entries[0].pid, 5);
    assert_eq!(
        orphans.entries[0].reason,
        LifecycleFailureReason::OrphanReaped
    );
    assert_eq!(tree.find_next_orphan(), Some((3, 5)));
    assert_eq!(tree.find_next_orphan(), None);

    // Session controller parent_pid_of & find_orphan_console mirror desktop->windowed hierarchy.
    let mut session = SystemSessionController::ZERO;
    session.init_boot(true, false, 1, 2);
    let idx = match session.find_free_console_slot() {
        Ok(i) => i,
        Err(e) => {
            assert_eq!(e, KernelErrorCode::InvalidField, "expected free slot");
            return;
        }
    };
    let _ = session.record_console_spawned(idx, 3, 5, 1, true);
    assert_eq!(session.parent_pid_of(2), 1);
    assert_eq!(session.parent_pid_of(5), 2);
    assert_eq!(session.find_orphan_console(), None);

    // If desktop dies unexpectedly while a windowed console still lingers, find_orphan_console finds it.
    session.desktop.active = false;
    assert_eq!(session.find_orphan_console(), Some((3, 5)));
}
