//! ATG Fanout A3–A5 end-to-end contract tests: `GridFanoutAuthority` -> `bind_snapshot` ->
//! `plan` -> `BranchingMulticastExecutor::execute_multicast` verifying independent per-receiver
//! `wire_digest`, `EffectReceiptFsm` settlement & `Unknown` reconciliation, P1/P2 link-byte
//! savings, and fail-closed rejection on revocation, topology drift, and payload tampering.

use os_abi::crypto::sha256;
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};
use os_svc_bus::effect_receipt::{EffectReceiptState, EffectReconcileOutcome};
use os_svc_bus::graph::placement::GridPoint;
use os_svc_bus::graph::placement::grid_authority::GridFanoutAuthority;
use os_svc_bus::graph::placement::multicast::{BranchingMulticastExecutor, MulticastSinkPort};
use os_svc_bus::graph::placement::snapshot::{
    FabricProfile, PayloadSharingMode, SnapshotBuf, SnapshotOutcome, SourceAttestation,
    bind_snapshot,
};
use os_svc_bus::graph::{TypedGraphEdge, TypedGraphNode, TypedOpGraph};

struct RecordingSink {
    deliveries: Vec<(u16, u64, [u8; 32])>,
    busy_node: Option<u16>,
    corrupt_node: Option<u16>,
}

impl RecordingSink {
    fn new() -> Self {
        Self {
            deliveries: Vec::new(),
            busy_node: None,
            corrupt_node: None,
        }
    }
}

impl MulticastSinkPort for RecordingSink {
    fn deliver_branch_copy(
        &mut self,
        receiver_node: u16,
        from_replica_id: u64,
        payload: &[u8],
    ) -> Result<[u8; 32], KernelErrorCode> {
        if self.busy_node == Some(receiver_node) {
            return Err(KernelErrorCode::Busy);
        }
        let mut digest = sha256(payload);
        if self.corrupt_node == Some(receiver_node) {
            digest[0] ^= 0xFF;
        }
        self.deliveries
            .push((receiver_node, from_replica_id, digest));
        Ok(digest)
    }
}

fn build_mesh_graph_and_authority(
    payload: &[u8],
) -> (TypedOpGraph<8, 8>, GridFanoutAuthority<16, 4>, [u8; 32]) {
    let digest = sha256(payload);
    let obj = ObjectId(42);
    let ver = ObjectVersion(7);

    let mut g = TypedOpGraph::<8, 8>::new();
    // Node 1 = source; Nodes 2, 3, 4, 5 = 4 receivers clustered on a shared trunk on the right.
    let mk_node = |node_id: u16, cap_slot: u32| TypedGraphNode {
        node_id,
        domain_id: 1,
        operation_id: 1,
        input_schema_id: 1,
        output_schema_id: 1,
        budget_targets: 1,
        budget_bytes: payload.len() as u64,
        cap_slot,
        cap_generation: 1,
        cancelled: false,
    };
    assert!(g.add_node(mk_node(1, 10)).is_ok());
    for (nid, cap) in [(2u16, 11u32), (3, 12), (4, 13), (5, 14)] {
        assert!(g.add_node(mk_node(nid, cap)).is_ok());
        assert!(
            g.add_edge(TypedGraphEdge {
                from_node: 1,
                to_node: nid,
                channel_schema_id: 1,
                max_queue_depth: 2,
            })
            .is_ok()
        );
    }

    let Ok(mut auth) = GridFanoutAuthority::<16, 4>::new(9001) else {
        unreachable!("valid boot instance id");
    };
    for cap in 10..=14u32 {
        assert_eq!(auth.register_capability(cap, 1), Ok(()));
    }
    assert_eq!(
        auth.register_source(
            1,
            SourceAttestation {
                object_id: obj,
                version: ver,
                wire_digest: digest,
                sharing_mode: PayloadSharingMode::SharedIdentical,
                fabric: FabricProfile::UniformMeshBranchCopy,
            },
        ),
        Ok(())
    );
    // Receivers at (10,2), (10,3), (10,4), (10,5); replicas at (0,2) and (9,3).
    for (nid, pt) in [
        (2u16, GridPoint { x: 10, y: 2 }),
        (3, GridPoint { x: 10, y: 3 }),
        (4, GridPoint { x: 10, y: 4 }),
        (5, GridPoint { x: 10, y: 5 }),
    ] {
        assert_eq!(auth.register_receiver(nid, obj, ver, digest, pt), Ok(()));
    }
    assert_eq!(
        auth.register_replica(100, 1, obj, ver, digest, GridPoint { x: 0, y: 2 }),
        Ok(())
    );
    assert_eq!(
        auth.register_replica(200, 1, obj, ver, digest, GridPoint { x: 9, y: 3 }),
        Ok(())
    );
    (g, auth, digest)
}

#[test]
fn m14_atg_fanout_a3_to_a5_end_to_end_multicast_savings_and_fail_closed_guards() {
    let payload = b"GateOS-M14-ATG-Branching-Copy-Multicast-Payload-512B-Test";
    let (graph, mut auth, digest) = build_mesh_graph_and_authority(payload);

    let mut sbuf = SnapshotBuf::new();
    let Ok(SnapshotOutcome::Eligible(snap)) = bind_snapshot(&auth, &graph, 1, 16, 4096, &mut sbuf)
    else {
        unreachable!("eligible mesh snapshot");
    };
    let Ok(advice) = snap.plan(&graph, 16, 4096) else {
        unreachable!("valid fanout plan");
    };
    // Closer replica 200 at (9,3) must beat distant replica 100 at (0,2).
    assert_eq!(advice.chosen_replica_id, 200);

    // 1. Happy-path 1-to-N branching copy multicast verifies per-receiver wire_digest & P1/P2 savings.
    let mut exec = BranchingMulticastExecutor::new();
    let mut sink = RecordingSink::new();
    let Ok(rep) = exec.execute_multicast(&auth, &graph, &advice, payload, 16, 4096, &mut sink)
    else {
        unreachable!("multicast execution must succeed");
    };
    assert_eq!(rep.receiver_count, 4);
    assert_eq!(rep.delivered_count, 4);
    assert_eq!(rep.failed_count, 0);
    assert_eq!(rep.unknown_count, 0);
    // Unicast from (9,3) to (10,2..5) = (1+1)+(1+0)+(1+1)+(1+2) = 8 links;
    // Branching-copy shared trunk (9,3)->(10,3)->(10,2..5) = 1+3 = 4 links (50% wire-byte savings!).
    assert_eq!(rep.unicast_link_units, 8);
    assert_eq!(rep.multicast_link_units, 4);
    assert_eq!(rep.saved_hop_bytes, 4 * payload.len() as u64);
    assert_eq!(sink.deliveries.len(), 4);
    for rec in exec.receipts() {
        assert_eq!(rec.fsm.state, EffectReceiptState::Applied);
        assert_eq!(rec.verified_digest, digest);
    }

    // 2. Tampered payload fails closed BEFORE emitting any packet.
    let mut bad_payload = payload.to_vec();
    bad_payload[0] ^= 1;
    let mut sink2 = RecordingSink::new();
    assert_eq!(
        exec.execute_multicast(&auth, &graph, &advice, &bad_payload, 16, 4096, &mut sink2),
        Err(KernelErrorCode::IdentityMismatch)
    );
    assert!(sink2.deliveries.is_empty());

    // 2b. Oversized payload > max_bytes fails closed BEFORE emitting any packet.
    assert_eq!(
        exec.execute_multicast(&auth, &graph, &advice, payload, 16, 8, &mut sink2),
        Err(KernelErrorCode::BudgetExhausted)
    );
    assert!(sink2.deliveries.is_empty());

    // 3. Indeterminate receiver `Busy` settles strictly to `Unknown` & blocks blind retry until reconciled.
    // Use a fresh executor so we test partial Busy -> reconcile(Failed) -> idempotent retry skipping Applied!
    let mut exec_partial = BranchingMulticastExecutor::new();
    let mut sink_busy = RecordingSink::new();
    sink_busy.busy_node = Some(4);
    let Ok(rep_busy) =
        exec_partial.execute_multicast(&auth, &graph, &advice, payload, 16, 4096, &mut sink_busy)
    else {
        unreachable!("partial busy execution records Unknown receipt");
    };
    assert_eq!(rep_busy.delivered_count, 3);
    assert_eq!(rep_busy.unknown_count, 1);
    assert_eq!(rep_busy.saved_hop_bytes, 0);
    assert_eq!(
        exec_partial.execute_multicast(&auth, &graph, &advice, payload, 16, 4096, &mut sink2),
        Err(KernelErrorCode::Busy)
    );
    assert_eq!(
        exec_partial.reconcile_receiver_unknown(4, EffectReconcileOutcome::Failed),
        Ok(())
    );
    // Retrying same advice skips the 3 already-Applied receivers and delivers ONLY to node 4!
    let mut sink_retry = RecordingSink::new();
    let Ok(rep_retry) =
        exec_partial.execute_multicast(&auth, &graph, &advice, payload, 16, 4096, &mut sink_retry)
    else {
        unreachable!("idempotent retry must settle node 4");
    };
    assert_eq!(rep_retry.delivered_count, 4);
    assert_eq!(sink_retry.deliveries.len(), 1);
    assert_eq!(sink_retry.deliveries[0].0, 4);

    // 4. Relocating replica bumps topology_epoch -> stale advice rejected fail-closed (0 deliveries).
    assert!(auth.relocate_replica(200, GridPoint { x: 8, y: 3 }).is_ok());
    let mut sink3 = RecordingSink::new();
    assert_eq!(
        exec.execute_multicast(&auth, &graph, &advice, payload, 16, 4096, &mut sink3),
        Err(KernelErrorCode::StalePolicyEpoch)
    );
    assert!(sink3.deliveries.is_empty());

    // 5. Revoking a receiver capability bumps revocation_epoch -> resurrecting at same gen fails closed.
    assert!(auth.revoke_capability(12).is_ok());
    assert_eq!(
        auth.register_capability(12, 1),
        Err(KernelErrorCode::InvalidGeneration)
    );
    let mut sbuf2 = SnapshotBuf::new();
    assert_eq!(
        bind_snapshot(&auth, &graph, 1, 16, 4096, &mut sbuf2).map(|_| ()),
        Err(KernelErrorCode::CapRetired)
    );
}
