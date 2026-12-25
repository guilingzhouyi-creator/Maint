//! Contract tests proving Ring 0 `TerminalLifecycleAnchorTable` accepts BOTH `UserSession`
//! (Desktop / Standalone Console) and `UserApplication` (Windowed Desktop Terminal) while
//! failing closed on illegal realms and unauthorized brokers.

#![forbid(unsafe_code)]

use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{ProcessRealm, TerminalLifecycleAnchor};
use os_tcb::ipc::{IpcLeaseTable, PinnedChannelTable, TerminalLifecycleAnchorTable};

fn sample_anchor(pid: u16, realm: ProcessRealm) -> TerminalLifecycleAnchor {
    TerminalLifecycleAnchor {
        pid,
        domain_id: 9,
        job_slot: 1,
        active: 1,
        realm: realm as u8,
        proc_gen: 1,
        session_id: 1,
        surface_cap_slot: 1,
        input_cap_slot: 2,
        bus_channel_id: u32::from(pid),
        stream_id: u32::from(pid),
    }
}

#[test]
fn accepts_user_session_and_windowed_user_application_and_rejects_illegal_realms() {
    let mut tbl = TerminalLifecycleAnchorTable::<8>::new();

    assert!(
        tbl.register_anchor(
            ProcessRealm::GovernanceControl,
            sample_anchor(2, ProcessRealm::UserSession),
        )
        .is_ok()
    );
    assert!(
        tbl.register_anchor(
            ProcessRealm::GovernanceControl,
            sample_anchor(16, ProcessRealm::UserApplication),
        )
        .is_ok()
    );
    assert_eq!(tbl.active_count(), 2);

    // Non-broker callers MUST be rejected fail-closed.
    assert_eq!(
        tbl.register_anchor(
            ProcessRealm::UserSession,
            sample_anchor(17, ProcessRealm::UserApplication),
        ),
        Err(KernelErrorCode::PermissionDenied)
    );

    // KernelCore, DriverHost, SystemDaemon, and GovernanceControl cannot register as Ring 2 terminals.
    for bad in [
        ProcessRealm::KernelCore,
        ProcessRealm::DriverHost,
        ProcessRealm::SystemDaemon,
        ProcessRealm::GovernanceControl,
    ] {
        assert_eq!(
            tbl.register_anchor(ProcessRealm::GovernanceControl, sample_anchor(18, bad)),
            Err(KernelErrorCode::InvalidField)
        );
    }

    let mut channels = PinnedChannelTable::<8>::new();
    let mut leases = IpcLeaseTable::<8>::new();
    let rep = tbl.teardown_terminal_anchor(16, 1, &mut channels, &mut leases);
    assert!(rep.is_ok());
    assert_eq!(tbl.active_count(), 1);
}
