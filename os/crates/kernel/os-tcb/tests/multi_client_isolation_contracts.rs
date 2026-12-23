//! Wave A4 contracts: L1 multi-client pinned-channel/anchor physical isolation and 4-level
//! `KernelJobQuotaTree` (`session -> workspace -> shared_service -> request_job`) accounting.

use os_abi::constants::{DOMAIN_CONSOLE, DOMAIN_GOV};
use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{ProcessRealm, TerminalLifecycleAnchor};
use os_tcb::ipc::{ChannelPinSpec, PinnedChannelTable, TerminalLifecycleAnchorTable};
use os_tcb::sched::KernelJobQuotaTree;

#[test]
fn l1_dual_ring2_clients_have_isolated_channels_and_independent_teardown() {
    let mut channels = PinnedChannelTable::<4>::new();
    let mut anchors = TerminalLifecycleAnchorTable::<4>::new();

    // Pin Client A (CONSOLE.ELF, PID 2, gen 1, session 10) and Client B (EXPLORER.ELF, PID 4, gen 2, session 20).
    let cid_a = channels.pin_channel(
        ProcessRealm::GovernanceControl,
        ChannelPinSpec {
            client_pid: 2,
            client_proc_gen: 1,
            client_domain_id: DOMAIN_CONSOLE,
            client_realm: ProcessRealm::UserSession,
            service_domain_id: DOMAIN_GOV,
            session_id: 10,
            session_rights_mask: 0x00FF,
            session_max_tier: 1,
            principal_kind: 1,
            focus_generation: 1,
        },
    );
    assert!(cid_a.is_ok());
    let Ok(cid_a) = cid_a else { return };

    let cid_b = channels.pin_channel(
        ProcessRealm::GovernanceControl,
        ChannelPinSpec {
            client_pid: 4,
            client_proc_gen: 2,
            client_domain_id: DOMAIN_CONSOLE,
            client_realm: ProcessRealm::UserSession,
            service_domain_id: DOMAIN_GOV,
            session_id: 20,
            session_rights_mask: 0x000F,
            session_max_tier: 0,
            principal_kind: 1,
            focus_generation: 2,
        },
    );
    assert!(cid_b.is_ok());
    let Ok(cid_b) = cid_b else { return };
    assert_ne!(cid_a, cid_b);

    assert!(
        anchors
            .register_anchor(
                ProcessRealm::GovernanceControl,
                TerminalLifecycleAnchor {
                    pid: 2,
                    domain_id: DOMAIN_CONSOLE,
                    job_slot: 1,
                    active: 1,
                    realm: ProcessRealm::UserSession as u8,
                    proc_gen: 1,
                    session_id: 10,
                    surface_cap_slot: 1,
                    input_cap_slot: 1,
                    bus_channel_id: cid_a,
                    stream_id: 1,
                },
            )
            .is_ok()
    );
    assert!(
        anchors
            .register_anchor(
                ProcessRealm::GovernanceControl,
                TerminalLifecycleAnchor {
                    pid: 4,
                    domain_id: DOMAIN_CONSOLE,
                    job_slot: 2,
                    active: 1,
                    realm: ProcessRealm::UserSession as u8,
                    proc_gen: 2,
                    session_id: 20,
                    surface_cap_slot: 2,
                    input_cap_slot: 2,
                    bus_channel_id: cid_b,
                    stream_id: 2,
                },
            )
            .is_ok()
    );

    // Both clients authenticate independently to their own pinned peer credentials.
    let auth_a = channels.authenticate_client_call(2, ProcessRealm::UserSession);
    let auth_b = channels.authenticate_client_call(4, ProcessRealm::UserSession);
    assert_eq!(
        auth_a.map(|(_, p)| (p.channel_id, p.session_id)),
        Ok((cid_a, 10))
    );
    assert_eq!(
        auth_b.map(|(_, p)| (p.channel_id, p.session_id)),
        Ok((cid_b, 20))
    );

    // Client A terminates -> teardown_by_pid revokes ONLY Client A; Client B remains live!
    assert!(anchors.teardown_by_pid(2, &mut channels));
    assert_eq!(channels.active_count(), 1);
    assert_eq!(anchors.active_count(), 1);
    assert_eq!(
        channels.authenticate_client_call(2, ProcessRealm::UserSession),
        Err(KernelErrorCode::ResourceNotFound)
    );
    assert_eq!(
        channels
            .authenticate_client_call(4, ProcessRealm::UserSession)
            .map(|(_, p)| (p.channel_id, p.session_id, p.caller_proc_gen)),
        Ok((cid_b, 20, 2))
    );
}

#[test]
fn job_quota_tree_enforces_4_level_session_workspace_service_request_hierarchy() {
    let mut tree = KernelJobQuotaTree::<32>::new();
    // Depth 0: Session root -> Depth 1: Workspace -> Depth 2: Shared Service -> Depth 3: Request Job.
    let session_res = tree.create_root_job(ProcessRealm::UserSession, 16, 1024);
    assert!(session_res.is_ok());
    let Ok(session) = session_res else { return };
    let ws_res = tree.create_child_job(session, ProcessRealm::UserApplication, 8, 512);
    assert!(ws_res.is_ok());
    let Ok(workspace) = ws_res else { return };
    let svc_res = tree.create_child_job(workspace, ProcessRealm::UserApplication, 4, 256);
    assert!(svc_res.is_ok());
    let Ok(shared_svc) = svc_res else { return };
    let req_res = tree.create_child_job(shared_svc, ProcessRealm::UserApplication, 2, 64);
    assert!(req_res.is_ok());
    let Ok(req_job) = req_res else { return };
    // Depth 4 allowed as leaf, depth 5 MUST fail closed with Overrun.
    let leaf_res = tree.create_child_job(req_job, ProcessRealm::UserApplication, 1, 32);
    assert!(leaf_res.is_ok());
    let Ok(leaf) = leaf_res else { return };
    assert_eq!(
        tree.create_child_job(leaf, ProcessRealm::UserApplication, 1, 16),
        Err(KernelErrorCode::Overrun)
    );
    // Anti-escalation: Ring 2 session CANNOT spawn a Ring 1 SystemDaemon child job!
    assert_eq!(
        tree.create_child_job(workspace, ProcessRealm::SystemDaemon, 1, 16),
        Err(KernelErrorCode::PermissionDenied)
    );
}
