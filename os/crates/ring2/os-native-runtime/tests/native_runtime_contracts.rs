//! Phase 5 contracts: Native IDL + Photo Album manifest (zero MCP dep), 6-layer Operation IR,
//! Trusted Path anti-enter-trap, Focus-Free editing, L3->L0 degradation, provenance revocation, H1-H12.

use os_abi::constants::{KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE};
use os_abi::error::KernelErrorCode;
use os_abi::rescue_port::{RescueFrame, RescueOpcode, RescueTransportPort};
use os_native_runtime::{
    ApprovalGesture, DegradationLevel, DegradationSignals, FlatProvenanceGraph, FocusFreeWorkspace,
    GopRescueTransport, HygieneCheckId, HygieneReconciler, MemoryEntry, OperationIrLayer,
    ProvenanceMemoryStore, TaskStatus, TaskSystemView, TestReportDiff, TrustedApprovalDialog,
    photo_album_reference_manifest,
};

#[test]
fn native_photo_album_manifest_and_six_layer_operation_ir() {
    let manifest = photo_album_reference_manifest();
    assert_eq!(manifest.validate(), Ok(()));
    assert!(!manifest.requires_network_egress);
    assert!(manifest.grants_uri(
        "kern.storage://photos/library/img1.jpg",
        KERN_CAP_RIGHT_READ
    ));
    assert!(!manifest.grants_uri("kern.storage://system/keys", KERN_CAP_RIGHT_WRITE));

    let mut task = TaskSystemView::new(1, 10, 2);
    // Skipping directly from Intent to Execute MUST fail closed.
    assert_eq!(
        task.advance_layer(OperationIrLayer::Execute),
        Err(KernelErrorCode::InvalidRequest)
    );
    for layer in [
        OperationIrLayer::CapabilityCheck,
        OperationIrLayer::Plan,
        OperationIrLayer::Approval,
        OperationIrLayer::Execute,
        OperationIrLayer::Verify,
    ] {
        assert_eq!(task.advance_layer(layer), Ok(()));
    }
    assert_eq!(task.status, TaskStatus::Completed);
    let diff = TestReportDiff {
        total_tests: 50,
        newly_passing: 3,
        newly_failing: 0,
        unchanged_failing: 0,
        evidence_digest: [0x11; 32],
    };
    assert!(!diff.has_regressions());
}

#[test]
fn trusted_path_anti_enter_trap_focus_free_and_gop_rescue_frontend() {
    let summary = [0xAB; 32];
    let mut dialog = TrustedApprovalDialog::present(42, 1_000, summary);
    // Accidental Enter/Space is ALWAYS rejected.
    assert_eq!(
        dialog.handle_gesture(2_000, ApprovalGesture::AccidentalEnterOrSpace),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Confirming within 600ms cooldown is rejected (anti-enter-trap).
    assert_eq!(
        dialog.handle_gesture(1_400, ApprovalGesture::ExplicitTrustedConfirm(summary)),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Wrong summary digest fails closed.
    assert_eq!(
        dialog.handle_gesture(1_700, ApprovalGesture::ExplicitTrustedConfirm([0xCD; 32])),
        Err(KernelErrorCode::IdentityMismatch)
    );
    // Explicit confirmation after 600ms with matching digest succeeds once.
    assert_eq!(
        dialog.handle_gesture(1_700, ApprovalGesture::ExplicitTrustedConfirm(summary)),
        Ok(true)
    );
    assert_eq!(
        dialog.handle_gesture(1_800, ApprovalGesture::ExplicitDeny),
        Err(KernelErrorCode::ApprovalConsumed)
    );

    // Focus-Free workspace: background agent edits NEVER steal human window focus.
    let mut ws = FocusFreeWorkspace::new();
    ws.set_human_focus(7);
    assert_eq!(ws.acquire_background_agent_edit(99, 500), Ok(()));
    assert_eq!(ws.human_focused_window(), Some(7));
    assert_eq!(
        ws.acquire_background_agent_edit(100, 500),
        Err(KernelErrorCode::ProviderConflict)
    );
    ws.release_background_agent_edit(99, 500);
    assert_eq!(ws.acquire_background_agent_edit(100, 500), Ok(()));

    // GOP Rescue frontend implements arch-neutral RescueTransportPort.
    let mut gop = GopRescueTransport::new(1920, 1080);
    assert_eq!(gop.resolution(), (1920, 1080));
    let frame = RescueFrame::empty(1, RescueOpcode::InspectHealth);
    let mut wire = [0u8; 64];
    let Ok(n) = frame.encode_into(&mut wire) else {
        std::process::exit(101);
    };
    gop.enqueue_user_frame(&wire[..n]);
    let mut rx = [0u8; 64];
    assert_eq!(gop.read_frame(&mut rx), Ok(Some(n)));
    assert_eq!(RescueFrame::decode_from(&rx[..n]), Ok(frame));
}

#[test]
fn l3_to_l0_degradation_provenance_cascade_revocation_and_h1_h12_hygiene() {
    let l3 = DegradationLevel::compute(DegradationSignals {
        model_reachable: true,
        audit_healthy: true,
        policy_trusted: true,
        human_override_safe_mode: false,
    });
    let l1 = DegradationLevel::compute(DegradationSignals {
        model_reachable: false,
        audit_healthy: true,
        policy_trusted: true,
        human_override_safe_mode: false,
    });
    let l0 = DegradationLevel::compute(DegradationSignals {
        model_reachable: true,
        audit_healthy: false,
        policy_trusted: true,
        human_override_safe_mode: false,
    });
    assert_eq!(l3, DegradationLevel::L3FullAutonomousBounded);
    assert_eq!(l1, DegradationLevel::L1DeterministicRuleOnly);
    assert_eq!(l0, DegradationLevel::L0ModelFreeSafeMode);
    assert!(l0.allows_human_ops());
    assert!(!l1.allows_autonomous_agent_writes());
    assert!(!l0.allows_autonomous_agent_writes());

    // Provenance memory cascade revocation: revoking source 10 cascades through 1 -> 2 -> 3.
    let mut mem = ProvenanceMemoryStore::new();
    assert!(
        mem.insert(MemoryEntry {
            entry_id: 1,
            source_id: 10,
            derived_from: None,
            content_digest: [1; 32],
            revoked: false,
        })
        .is_ok()
    );
    assert!(
        mem.insert(MemoryEntry {
            entry_id: 2,
            source_id: 20,
            derived_from: Some(1),
            content_digest: [2; 32],
            revoked: false,
        })
        .is_ok()
    );
    assert!(
        mem.insert(MemoryEntry {
            entry_id: 3,
            source_id: 30,
            derived_from: Some(2),
            content_digest: [3; 32],
            revoked: false,
        })
        .is_ok()
    );
    assert!(
        mem.insert(MemoryEntry {
            entry_id: 4,
            source_id: 40,
            derived_from: None,
            content_digest: [4; 32],
            revoked: false,
        })
        .is_ok()
    );
    assert_eq!(mem.revoke_by_source(10), 3);
    assert!(!mem.is_live(1));
    assert!(!mem.is_live(2));
    assert!(!mem.is_live(3));
    assert!(mem.is_live(4));

    let rep = HygieneReconciler::evaluate(|id| id != HygieneCheckId::H5NoStaleTempCaches);
    assert_eq!(rep.passed, 11);
    assert_eq!(rep.failed, vec![HygieneCheckId::H5NoStaleTempCaches]);

    // Zero-heap flat SoA provenance graph cascade revocation matches ProvenanceMemoryStore semantics.
    let mut flat: FlatProvenanceGraph<16> = FlatProvenanceGraph::new();
    assert!(flat.insert(1, 10, None, [1; 32]).is_ok());
    assert!(flat.insert(2, 20, Some(1), [2; 32]).is_ok());
    assert!(flat.insert(3, 30, Some(2), [3; 32]).is_ok());
    assert!(flat.insert(4, 40, None, [4; 32]).is_ok());
    assert_eq!(flat.revoke_by_source(10), 3);
    assert!(!flat.is_live(1));
    assert!(!flat.is_live(2));
    assert!(!flat.is_live(3));
    assert!(flat.is_live(4));
    // Deriving from a revoked parent MUST fail closed.
    assert_eq!(
        flat.insert(5, 50, Some(2), [5; 32]),
        Err(KernelErrorCode::PermissionDenied)
    );
}
