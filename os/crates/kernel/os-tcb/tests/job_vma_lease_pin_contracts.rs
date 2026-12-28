//! Stage 3 Ring 0 contracts: KernelJobQuotaTree, VmaRangeIndex, IpcLeaseTable,
//! SyscallRealmPolicy, PinnedChannelTable, and TerminalLifecycleAnchorTable.

use os_abi::arch_port::PagePerms;
use os_abi::constants::{DOMAIN_GOV, DOMAIN_STORAGE};
use os_abi::error::KernelErrorCode;
use os_abi::lease::{CallScopedLease, LEASE_FLAG_READ, LEASE_FLAG_WRITE};
use os_abi::operation_abi::{ProcessRealm, TerminalLifecycleAnchor};
use os_abi::syscall_abi::ClosedSyscallOp;
use os_abi::upcall_abi::{KernelUpcallKind, UpcallRing};
use os_tcb::ipc::{
    ChannelPinSpec, IpcLeaseTable, LeaseAccessReq, PinnedChannelTable, SyscallRealmPolicy,
    TerminalLifecycleAnchorTable,
};
use os_tcb::mm::{CommitPolicy, MemoryClass, MemoryCommitController, VmaRangeIndex};
use os_tcb::sched::KernelJobQuotaTree;

#[test]
fn job_quota_tree_enforces_hierarchy_anti_escalation_and_subtree_kill() {
    let mut tree = KernelJobQuotaTree::<32>::new();
    let root_res = tree.create_root_job(ProcessRealm::SystemDaemon, 8, 1024);
    assert!(root_res.is_ok());
    let Ok(root) = root_res else {
        return;
    };
    // Child exceeding parent quota fails closed.
    assert_eq!(
        tree.create_child_job(root, ProcessRealm::UserSession, 9, 512),
        Err(KernelErrorCode::PolicyDowngradeDenied)
    );
    let sess_res = tree.create_child_job(root, ProcessRealm::UserSession, 4, 512);
    assert!(sess_res.is_ok());
    let Ok(sess) = sess_res else {
        return;
    };
    // Ring 2 job cannot spawn a Ring 1 child job.
    assert_eq!(
        tree.create_child_job(sess, ProcessRealm::SystemDaemon, 2, 128),
        Err(KernelErrorCode::PermissionDenied)
    );
    let app_res = tree.create_child_job(sess, ProcessRealm::UserApplication, 2, 256);
    assert!(app_res.is_ok());
    let Ok(app) = app_res else {
        return;
    };

    // Depth limit (=4) enforced cleanly.
    let d3 = tree.create_child_job(app, ProcessRealm::UserApplication, 2, 128);
    assert!(d3.is_ok());
    let Ok(d3) = d3 else {
        return;
    };
    let d4 = tree.create_child_job(d3, ProcessRealm::UserApplication, 2, 64);
    assert!(d4.is_ok());
    let Ok(d4) = d4 else {
        return;
    };
    assert_eq!(
        tree.create_child_job(d4, ProcessRealm::UserApplication, 1, 32),
        Err(KernelErrorCode::Overrun)
    );

    // Atomic ancestor charging: charge 1 proc + 60 pages on d4 propagates up to root.
    assert_eq!(tree.charge_resources(d4, 1, 60), Ok(()));
    assert_eq!(tree.inspect(root).map(|n| n.committed_pages), Some(60));
    // Exceeding d4 ceiling fails without mutating any ancestor.
    assert_eq!(
        tree.charge_resources(d4, 0, 10),
        Err(KernelErrorCode::BudgetExhausted)
    );
    assert_eq!(tree.inspect(root).map(|n| n.committed_pages), Some(60));

    // Subtree kill marks sess + app + d3 + d4 = 4 jobs in O(K) iterative bitmap BFS.
    let kill_res = tree.kill_job_subtree(sess);
    assert!(kill_res.is_ok());
    let Ok(rep) = kill_res else {
        return;
    };
    assert_eq!(rep.killed_jobs, 4);
    assert_eq!(
        tree.charge_resources(app, 1, 1),
        Err(KernelErrorCode::CapRetired)
    );
}

#[test]
fn vma_range_index_matches_linear_overlap_and_supports_log_n_lookup() {
    let mut idx = VmaRangeIndex::<64>::new();
    // Insert non-contiguous intervals out of order across two domains.
    assert_eq!(idx.insert(2, 0x4000_0000, 0x4000_4000, 10), Ok(()));
    assert_eq!(idx.insert(1, 0x2000_0000, 0x2000_8000, 3), Ok(()));
    assert_eq!(idx.insert(1, 0x1000_0000, 0x1000_4000, 1), Ok(()));
    // Exact boundary adjacency allowed, overlap rejected.
    assert_eq!(idx.insert(1, 0x1000_4000, 0x1000_8000, 2), Ok(()));
    assert_eq!(
        idx.insert(1, 0x1000_3000, 0x1000_5000, 4),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert_eq!(idx.find_containing(1, 0x1000_0000), Some(1));
    assert_eq!(idx.find_containing(1, 0x1000_3FFF), Some(1));
    assert_eq!(idx.find_containing(1, 0x1000_4000), Some(2));
    assert_eq!(idx.find_containing(1, 0x1000_8000), None);
    assert_eq!(idx.find_containing(2, 0x4000_1234), Some(10));

    // End-to-end integration inside MemoryCommitController.
    let ctrl_res = MemoryCommitController::<8, 32, 8>::new(1024, CommitPolicy::StrictNoOvercommit);
    assert!(ctrl_res.is_ok());
    let Ok(mut ctrl) = ctrl_res else {
        return;
    };
    assert!(ctrl.register_domain(5, 256, 64, 128).is_ok());
    let h1_res = ctrl.reserve_vma(
        5,
        0x0080_0000_0000,
        4,
        MemoryClass::Private,
        PagePerms::READ,
    );
    assert!(h1_res.is_ok());
    let Ok(h1) = h1_res else {
        return;
    };
    assert_eq!(
        ctrl.reserve_vma(
            5,
            0x0080_0000_2000,
            2,
            MemoryClass::Private,
            PagePerms::READ
        ),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert_eq!(ctrl.lookup_vma_by_vaddr(5, 0x0080_0000_3FFF), Some(h1));
    assert_eq!(ctrl.lookup_vma_by_vaddr(5, 0x0080_0000_4000), None);
    assert!(ctrl.release_vma(h1).is_ok());
    assert_eq!(ctrl.lookup_vma_by_vaddr(5, 0x0080_0000_1000), None);
}

#[test]
fn ipc_leases_pinning_realm_policy_and_terminal_anchor_teardown() {
    // 1. SyscallRealmPolicy blocks Ring 2 privilege escalations & emits SecurityViolation upcall.
    let mut upcalls = UpcallRing::<16>::new();
    for op in [
        ClosedSyscallOp::DriverGrantBind,
        ClosedSyscallOp::DriverDmaControl,
        ClosedSyscallOp::DeviceInventoryQuery,
        ClosedSyscallOp::ServiceBindChannel,
        ClosedSyscallOp::IrqAckWait,
    ] {
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(ProcessRealm::UserSession, op, None, false),
            Err(KernelErrorCode::PermissionDenied)
        );
    }
    assert_eq!(
        SyscallRealmPolicy::authorize_syscall(
            ProcessRealm::UserSession,
            ClosedSyscallOp::InputQueueOp,
            None,
            true
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        SyscallRealmPolicy::authorize_power_halt(ProcessRealm::UserSession),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        SyscallRealmPolicy::authorize_power_halt(ProcessRealm::GovernanceControl),
        Ok(())
    );
    // Isolated DriverHost (CR3 #3) can ONLY ClockRead/UserWaitNotify/IrqAckWait — zero escalation.
    for forbidden in [
        ClosedSyscallOp::DriverGrantBind,
        ClosedSyscallOp::DriverDmaControl,
        ClosedSyscallOp::ServiceBindChannel,
        ClosedSyscallOp::SurfaceCommitOp,
        ClosedSyscallOp::IdlChannelCall,
        ClosedSyscallOp::AuditDrain,
        ClosedSyscallOp::ProcLifecycleOp,
    ] {
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(ProcessRealm::DriverHost, forbidden, None, false),
            Err(KernelErrorCode::PermissionDenied)
        );
    }
    assert_eq!(
        SyscallRealmPolicy::authorize_syscall(
            ProcessRealm::DriverHost,
            ClosedSyscallOp::UserWaitNotify,
            None,
            false
        ),
        Ok(())
    );
    assert_eq!(
        SyscallRealmPolicy::authorize_power_halt(ProcessRealm::DriverHost),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Isolated SystemDaemon (LOGD/STORAGED/COMPD) enforces strict least privilege:
    // denied ProcLifecycleOp, ServiceBindChannel, InputQueueOp, DriverDmaControl, and PowerHalt.
    for forbidden in [
        ClosedSyscallOp::ProcLifecycleOp,
        ClosedSyscallOp::ServiceBindChannel,
        ClosedSyscallOp::InputQueueOp,
        ClosedSyscallOp::DriverDmaControl,
        ClosedSyscallOp::IrqAckWait,
        ClosedSyscallOp::AuditDrain,
        ClosedSyscallOp::RescueProbe,
        ClosedSyscallOp::IdlChannelCall,
    ] {
        assert_eq!(
            SyscallRealmPolicy::authorize_syscall(
                ProcessRealm::SystemDaemon,
                forbidden,
                None,
                true
            ),
            Err(KernelErrorCode::PermissionDenied)
        );
    }
    assert_eq!(
        SyscallRealmPolicy::authorize_power_halt(ProcessRealm::SystemDaemon),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        SyscallRealmPolicy::authorize_syscall(
            ProcessRealm::SystemDaemon,
            ClosedSyscallOp::UserWaitNotify,
            None,
            false
        ),
        Ok(())
    );
    assert_eq!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(os_abi::constants::DOMAIN_LOGD),
            ClosedSyscallOp::DriverGrantBind,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(os_abi::constants::DOMAIN_STORAGE),
            ClosedSyscallOp::DriverGrantBind,
        ),
        Ok(())
    );
    assert_eq!(
        SyscallRealmPolicy::authorize_syscall(
            ProcessRealm::SystemDaemon,
            ClosedSyscallOp::SurfaceCommitOp,
            None,
            false
        ),
        Ok(())
    );
    assert_eq!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(os_abi::constants::DOMAIN_STORAGE),
            ClosedSyscallOp::SurfaceCommitOp,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(os_abi::constants::DOMAIN_LOGD),
            ClosedSyscallOp::SurfaceCommitOp,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        SyscallRealmPolicy::authorize_daemon_domain_op(
            ProcessRealm::SystemDaemon,
            u32::from(os_abi::constants::DOMAIN_COMPOSITOR),
            ClosedSyscallOp::SurfaceCommitOp,
        ),
        Ok(())
    );
    assert!(
        SyscallRealmPolicy::emit_violation_upcall(
            &mut upcalls,
            u32::from(DOMAIN_GOV),
            9,
            2,
            14,
            50
        )
        .is_ok()
    );
    assert_eq!(
        upcalls.pop().map(|e| e.kind),
        Some(KernelUpcallKind::SecurityViolation as u16)
    );

    // 2. PinnedChannelTable: Ring 2 cannot pin; Ring 1 pins; ABA fails closed.
    let mut chans = PinnedChannelTable::<16>::new();
    let spec = ChannelPinSpec {
        client_pid: 2,
        client_proc_gen: 7,
        client_domain_id: 9,
        client_realm: ProcessRealm::UserSession,
        service_domain_id: DOMAIN_STORAGE,
        session_id: 101,
        session_rights_mask: 0x3,
        session_max_tier: 1,
        principal_kind: 1,
        focus_generation: 3,
    };
    assert_eq!(
        chans.pin_channel(ProcessRealm::UserSession, spec),
        Err(KernelErrorCode::PermissionDenied)
    );
    let cid_res = chans.pin_channel(ProcessRealm::GovernanceControl, spec);
    assert!(cid_res.is_ok());
    let Ok(cid) = cid_res else {
        return;
    };
    assert!(
        chans
            .authenticate_call(cid, 2, 7, ProcessRealm::UserSession)
            .is_ok()
    );
    assert_eq!(
        chans.authenticate_call(cid, 2, 8, ProcessRealm::UserSession),
        Err(KernelErrorCode::IdentityMismatch)
    );

    // 3. IpcLeaseTable aliasing discipline + TerminalLifecycleAnchor atomic teardown.
    let mut leases = IpcLeaseTable::<16>::new();
    let rd = CallScopedLease {
        caller_domain_id: 9,
        caller_generation: 7,
        revocation_epoch: 1,
        base_vaddr: 0x0080_0010_0000,
        len: 4096,
        flags: LEASE_FLAG_READ,
        reserved: 0,
        cap_slot: 1,
        cap_generation: 1,
    };
    let l1_res = leases.grant_lease(2, DOMAIN_STORAGE, rd);
    assert!(l1_res.is_ok());
    let Ok(l1) = l1_res else {
        return;
    };
    // Overlapping read-only lease allowed; overlapping writable lease rejected.
    assert!(leases.grant_lease(2, DOMAIN_STORAGE, rd).is_ok());
    let mut wr = rd;
    wr.flags = LEASE_FLAG_READ | LEASE_FLAG_WRITE;
    assert_eq!(
        leases.grant_lease(2, DOMAIN_STORAGE, wr),
        Err(KernelErrorCode::ProviderConflict)
    );
    assert_eq!(
        leases.access_window(&LeaseAccessReq {
            lease_id: l1,
            borrower_domain_id: DOMAIN_STORAGE,
            caller_gen: 7,
            revocation_epoch: 1,
            offset: 64,
            sub_len: 128,
            write: false,
        }),
        Ok(0x0080_0010_0040)
    );
    assert_eq!(
        leases.access_window(&LeaseAccessReq {
            lease_id: l1,
            borrower_domain_id: DOMAIN_GOV,
            caller_gen: 7,
            revocation_epoch: 1,
            offset: 0,
            sub_len: 64,
            write: false,
        }),
        Err(KernelErrorCode::PermissionDenied)
    );

    let mut anchors = TerminalLifecycleAnchorTable::<8>::new();
    let anchor = TerminalLifecycleAnchor {
        pid: 2,
        domain_id: 9,
        job_slot: 1,
        active: 0,
        realm: ProcessRealm::UserSession as u8,
        proc_gen: 7,
        session_id: 101,
        surface_cap_slot: 10,
        input_cap_slot: 11,
        bus_channel_id: cid,
        stream_id: 5,
    };
    assert!(
        anchors
            .register_anchor(ProcessRealm::GovernanceControl, anchor)
            .is_ok()
    );
    let td_res = anchors.teardown_terminal_anchor(2, 7, &mut chans, &mut leases);
    assert!(td_res.is_ok());
    let Ok(td) = td_res else {
        return;
    };
    assert_eq!(td.channels_revoked, 1);
    assert_eq!(td.leases_revoked, 2);
    assert_eq!(chans.active_count(), 0);
    assert_eq!(leases.active_count(), 0);
}
