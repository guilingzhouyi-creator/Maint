//! Stage 4A Ring 1 Governance contracts: Ring1ApprovalChannel exact power.halt binding
//! and 3-level RenderLivenessWatchdog escalation & recovery.

use os_abi::bus_payload::ElicitationRespondPayload;
use os_abi::constants::{
    DOMAIN_CONSOLE, DOMAIN_STORAGE, OP_CONSOLE_POWER_HALT, OP_STORAGE_DISK_FORMAT,
    SVC_APPROVAL_DECISION_APPROVE,
};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::approval_action_sha256;
use os_abi::operation_abi::{AuthenticatedPeer, ProcessRealm};
use os_abi::stream_abi::{RenderWatchdogAction, RenderWatchdogState, StreamRenderHeartbeat};
use os_svc_governance::{
    RenderLivenessWatchdog, RenderWatchdogConfig, Ring1ApprovalChannel, StageApprovalSpec,
};

#[test]
fn approval_channel_prevents_replay_and_blocks_non_halt_t2_from_halting() {
    let mut chan = Ring1ApprovalChannel::<8>::new();
    let peer = AuthenticatedPeer {
        caller_pid: 2,
        caller_domain_id: 9,
        caller_realm: ProcessRealm::UserSession as u8,
        session_id: 42,
        ..AuthenticatedPeer::default()
    };
    let nonce = [
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let spec = StageApprovalSpec {
        peer,
        domain_id: DOMAIN_STORAGE,
        operation_id: OP_STORAGE_DISK_FORMAT,
        policy_epoch: 3,
        bound_uri_sha256: [0xA1; 32],
        bound_args_sha256: [0xB2; 32],
        bound_profile_sha256: [0xC3; 32],
        hw_nonce: nonce,
        now_tick: 100,
        ttl_ticks: 50,
    };
    let intent_res = chan.stage_t2_plan(spec);
    assert!(intent_res.is_ok());
    let Ok(intent) = intent_res else {
        return;
    };

    let raw = ElicitationRespondPayload {
        approval_id: intent.approval_id,
        policy_epoch: 3,
        session_badge: 42,
        decision: SVC_APPROVAL_DECISION_APPROVE,
        reserved0: [0; 7],
        bound_action_sha256: approval_action_sha256(DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT),
        bound_uri_sha256: spec.bound_uri_sha256,
        bound_args_sha256: spec.bound_args_sha256,
        bound_profile_sha256: spec.bound_profile_sha256,
        nonce,
        crc32c: 0,
        reserved1: 0,
    };
    let resp_res = ElicitationRespondPayload::parse(&raw.to_le_bytes());
    assert!(resp_res.is_ok());
    let Ok(resp) = resp_res else {
        return;
    };

    let permit_res = chan.verify_and_consume(&resp, DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT, 3, 120);
    assert!(permit_res.is_ok());
    let Ok(permit) = permit_res else {
        return;
    };
    // Replay of consumed approval fails closed.
    assert_eq!(
        chan.verify_and_consume(&resp, DOMAIN_STORAGE, OP_STORAGE_DISK_FORMAT, 3, 121),
        Err(KernelErrorCode::ApprovalConsumed)
    );
    // Approving storage.disk.format can NEVER authorize power.halt!
    assert_eq!(
        Ring1ApprovalChannel::<8>::verify_permit_binding(
            &permit,
            ProcessRealm::GovernanceControl,
            DOMAIN_CONSOLE,
            OP_CONSOLE_POWER_HALT,
        ),
        Err(KernelErrorCode::IdentityMismatch)
    );

    // Explicit power.halt permit succeeds only for Ring 1 governance/daemon, never Ring 2!
    let mut halt_spec = spec;
    halt_spec.domain_id = DOMAIN_CONSOLE;
    halt_spec.operation_id = OP_CONSOLE_POWER_HALT;
    let h_intent = chan.stage_t2_plan(halt_spec);
    assert!(h_intent.is_ok());
    let Ok(h_intent) = h_intent else {
        return;
    };
    let h_raw = ElicitationRespondPayload {
        approval_id: h_intent.approval_id,
        bound_action_sha256: approval_action_sha256(DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT),
        ..raw
    };
    let h_resp = ElicitationRespondPayload::parse(&h_raw.to_le_bytes());
    assert!(h_resp.is_ok());
    let Ok(h_resp) = h_resp else {
        return;
    };
    let h_permit = chan.verify_and_consume(&h_resp, DOMAIN_CONSOLE, OP_CONSOLE_POWER_HALT, 3, 125);
    assert!(h_permit.is_ok());
    let Ok(h_permit) = h_permit else {
        return;
    };
    assert_eq!(
        Ring1ApprovalChannel::<8>::verify_permit_binding(
            &h_permit,
            ProcessRealm::UserSession,
            DOMAIN_CONSOLE,
            OP_CONSOLE_POWER_HALT,
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        Ring1ApprovalChannel::<8>::verify_permit_binding(
            &h_permit,
            ProcessRealm::GovernanceControl,
            DOMAIN_CONSOLE,
            OP_CONSOLE_POWER_HALT,
        ),
        Ok(())
    );
}

#[test]
fn render_watchdog_escalates_l1_l2_l3_and_recovers_on_rerender() {
    let hb = StreamRenderHeartbeat::new();
    hb.pulse_loop(100, 12);
    hb.record_commit(100, 1, 1, 1);

    let mut wd = RenderLivenessWatchdog::new(RenderWatchdogConfig {
        l1_stall_ticks: 20,
        l2_stall_ticks: 50,
        l3_stall_ticks: 120,
        max_consecutive_l2: 2,
    });

    // Healthy at tick 110.
    let d0 = wd.poll_heartbeat(&hb, 110);
    assert_eq!(d0.state, RenderWatchdogState::Healthy);
    assert_eq!(d0.action, RenderWatchdogAction::None);

    // L1 throttle at tick 125.
    let d1 = wd.poll_heartbeat(&hb, 125);
    assert_eq!(d1.state, RenderWatchdogState::L1Throttled);
    assert_eq!(d1.action, RenderWatchdogAction::ThrottleAndResync);

    // L2 forced rerender at tick 155 advances watchdog_requested_epoch.
    let d2 = wd.poll_heartbeat(&hb, 155);
    assert_eq!(d2.state, RenderWatchdogState::L2RerenderForced);
    assert_eq!(d2.action, RenderWatchdogAction::ForceFullRerender);
    assert_eq!(hb.requested_rerender_epoch(), 2);

    // If Ring 2 honors epoch 2 and commits frame, watchdog returns to Healthy.
    hb.pulse_loop(160, 0);
    hb.record_commit(160, 2, 12, 2);
    let d_ok = wd.poll_heartbeat(&hb, 165);
    assert_eq!(d_ok.state, RenderWatchdogState::Healthy);
    assert_eq!(wd.stats().recoveries_completed, 1);

    // Prolonged total freeze triggers L3 terminal restart.
    hb.pulse_loop(200, 20);
    let d3 = wd.poll_heartbeat(&hb, 350);
    assert_eq!(d3.state, RenderWatchdogState::L3RestartRequired);
    assert_eq!(d3.action, RenderWatchdogAction::RestartTerminalAndRerender);
    wd.acknowledge_terminal_restart(&hb, 355);
    assert_eq!(wd.state(), RenderWatchdogState::Healthy);
}

#[test]
fn render_watchdog_ignores_voluntary_idle_sleep_even_across_large_tsc_gaps() {
    let hb = StreamRenderHeartbeat::new();
    hb.pulse_loop(1_000_000, 0);
    hb.record_commit(1_000_000, 1, 1, 1);
    hb.set_idle_sleeping(true);

    let mut wd = RenderLivenessWatchdog::new(RenderWatchdogConfig::DEFAULT_INTERACTIVE);
    // Even after 100 billion TSC cycles (~50s), voluntary idle sleep with pending == 0 is Healthy.
    let d_idle = wd.poll_heartbeat(&hb, 100_001_000_000);
    assert_eq!(d_idle.state, RenderWatchdogState::Healthy);
    assert_eq!(d_idle.action, RenderWatchdogAction::None);
    assert_eq!(hb.requested_rerender_epoch(), 1);

    // Once active (`idle_sleeping = false`) and genuinely frozen past L2 threshold, it escalates.
    hb.set_idle_sleeping(false);
    let d_frozen = wd.poll_heartbeat(&hb, 1_000_000 + 6_000_000_000);
    assert_eq!(d_frozen.state, RenderWatchdogState::L2RerenderForced);
    assert_eq!(d_frozen.action, RenderWatchdogAction::ForceFullRerender);
}

#[test]
fn render_watchdog_reset_for_client_prevents_false_alarm_on_portal_switch() {
    let old_hb = StreamRenderHeartbeat::new();
    old_hb.pulse_loop(100, 0);
    let mut wd = RenderLivenessWatchdog::new(RenderWatchdogConfig::DEFAULT_INTERACTIVE);
    let escalated = wd.poll_heartbeat(&old_hb, 100 + 30_000_000_000);
    assert_eq!(escalated.state, RenderWatchdogState::L3RestartRequired);

    // Transition to a newly spawned fullscreen console portal on slot 3: reset clears stale L3.
    let new_hb = StreamRenderHeartbeat::new();
    let switch_tick = 35_000_000_000u64;
    new_hb.pulse_loop(switch_tick, 0);
    new_hb.set_idle_sleeping(true);
    wd.reset_for_client(switch_tick);
    assert_eq!(wd.state(), RenderWatchdogState::Healthy);

    let after = wd.poll_heartbeat(&new_hb, switch_tick + 50_000_000_000);
    assert_eq!(after.state, RenderWatchdogState::Healthy);
    assert_eq!(after.action, RenderWatchdogAction::None);
}
