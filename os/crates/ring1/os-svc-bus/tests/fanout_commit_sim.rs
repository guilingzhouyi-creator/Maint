//! A3-sim (default-OFF read-only shadow sampling) and A4-sim (simulated directed-link
//! multicast commit boundaries, partial-failure reconciliation, and receipt-ledger gap audit).
//! Pure simulation in `tests/` — no production transport, dispatch, or Ring 0 path is modified.

use os_abi::error::KernelErrorCode as Error;
use os_abi::native_bus::{ObjectId, ObjectVersion};
use os_abi::operation_abi::{DataFreshness, PlanLifecyclePhase, ProcessRealm};
use os_abi::stream_abi::StreamBackpressureMode;
use os_svc_bus::graph::placement::sampler::{
    SampleStatus, SamplingMode, SamplingPolicy, ShadowSampler,
};
use os_svc_bus::graph::placement::shadow::ReferenceRoute;
use os_svc_bus::graph::placement::snapshot::{
    AuthorityEpochs, BoundAdvice, FabricProfile, FanoutAuthority, PayloadSharingMode,
    ReceiverAttestation, ReplicaBinding, ReplicaListOutcome, SnapshotBuf, SnapshotOutcome,
    SourceAttestation, bind_snapshot,
};
use os_svc_bus::graph::placement::{ALGORITHM_ID, GridPoint, MAX_REPLICAS, Trunk};
use os_svc_bus::graph::{TypedGraphEdge, TypedGraphNode, TypedOpGraph};
use os_svc_bus::receipt_ledger::{
    IdempotencyScopeKey, LedgerRegisterOutcome, OperationReceiptLedger, TargetOutcome,
    TargetTransition,
};
use os_svc_bus::stream_producer::{OutputStreamRing, StreamEmitSpec};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

type Graph = TypedOpGraph<8, 8>;

macro_rules! must_ok {
    ($expr:expr) => {{
        let res = $expr;
        assert!(res.is_ok(), "unexpected error: {:?}", res.err());
        let Ok(val) = res else {
            return;
        };
        val
    }};
}

const fn pt(x: u16, y: u16) -> GridPoint {
    GridPoint { x, y }
}

const WIRE_DIGEST: [u8; 32] = [0x42; 32];

fn make_graph(dests: u16) -> Result<Graph, Error> {
    let mut g = Graph::new();
    for id in 1..=dests + 1 {
        g.add_node(TypedGraphNode {
            node_id: id,
            domain_id: 1,
            operation_id: 1,
            input_schema_id: 1,
            output_schema_id: 1,
            budget_targets: 1,
            budget_bytes: 256,
            cap_slot: u32::from(id),
            cap_generation: 5,
            cancelled: false,
        })?;
        if id > 1 {
            g.add_edge(TypedGraphEdge {
                from_node: 1,
                to_node: id,
                channel_schema_id: 1,
                max_queue_depth: 2,
            })?;
        }
    }
    Ok(g)
}

struct SimAuthority {
    boot_instance_id: u64,
    topology_epoch: Cell<u64>,
    revocation_epoch: Cell<u64>,
    query_calls: Cell<u64>,
    live_caps: BTreeMap<u32, u32>,
    receivers: BTreeMap<u16, GridPoint>,
    replicas: Vec<ReplicaBinding>,
    fabric: FabricProfile,
}

impl SimAuthority {
    fn four_dest_counterexample() -> Self {
        let mut live_caps = BTreeMap::new();
        for s in 1..=6u32 {
            live_caps.insert(s, 5);
        }
        let mut receivers = BTreeMap::new();
        receivers.insert(2, pt(0, 0));
        receivers.insert(3, pt(0, 1));
        receivers.insert(4, pt(0, 2));
        receivers.insert(5, pt(1, 0));
        Self {
            boot_instance_id: 9,
            topology_epoch: Cell::new(1),
            revocation_epoch: Cell::new(1),
            query_calls: Cell::new(0),
            live_caps,
            receivers,
            replicas: vec![
                ReplicaBinding {
                    replica_id: 10,
                    replica_gen: 1,
                    at: pt(2, 3),
                },
                ReplicaBinding {
                    replica_id: 20,
                    replica_gen: 1,
                    at: pt(4, 0),
                },
                ReplicaBinding {
                    replica_id: 30,
                    replica_gen: 1,
                    at: pt(9, 9),
                },
            ],
            fabric: FabricProfile::UniformMeshBranchCopy,
        }
    }
}

impl FanoutAuthority for SimAuthority {
    fn current_epochs(&self) -> Result<AuthorityEpochs, Error> {
        self.query_calls.set(self.query_calls.get() + 1);
        Ok(AuthorityEpochs {
            boot_instance_id: self.boot_instance_id,
            topology_epoch: self.topology_epoch.get(),
            revocation_epoch: self.revocation_epoch.get(),
        })
    }

    fn verify_capability_live(
        &self,
        cap_slot: u32,
        cap_generation: u32,
        revocation_epoch: u64,
    ) -> Result<(), Error> {
        if revocation_epoch != self.revocation_epoch.get() {
            return Err(Error::StalePolicyEpoch);
        }
        match self.live_caps.get(&cap_slot) {
            None => Err(Error::CapRetired),
            Some(&g) if g != cap_generation => Err(Error::InvalidGeneration),
            Some(_) => Ok(()),
        }
    }

    fn source_snapshot(&self, source_node: u16) -> Result<SourceAttestation, Error> {
        if source_node != 1 {
            return Err(Error::ResourceNotFound);
        }
        Ok(SourceAttestation {
            object_id: ObjectId(0xA3A4),
            version: ObjectVersion(2),
            wire_digest: WIRE_DIGEST,
            sharing_mode: PayloadSharingMode::SharedIdentical,
            fabric: self.fabric,
        })
    }

    fn receiver_binding(
        &self,
        node_id: u16,
        _expected_object: ObjectId,
        _expected_version: ObjectVersion,
        expected_wire_digest: &[u8; 32],
        topology_epoch: u64,
    ) -> Result<ReceiverAttestation, Error> {
        if topology_epoch != self.topology_epoch.get() {
            return Err(Error::StalePolicyEpoch);
        }
        if expected_wire_digest != &WIRE_DIGEST {
            return Err(Error::IdentityMismatch);
        }
        let Some(&at) = self.receivers.get(&node_id) else {
            return Err(Error::ResourceNotFound);
        };
        Ok(ReceiverAttestation { at })
    }

    fn fill_eligible_replicas(
        &self,
        _object_id: ObjectId,
        _version: ObjectVersion,
        expected_wire_digest: &[u8; 32],
        topology_epoch: u64,
        out: &mut [ReplicaBinding; MAX_REPLICAS],
    ) -> Result<ReplicaListOutcome, Error> {
        if topology_epoch != self.topology_epoch.get() {
            return Err(Error::StalePolicyEpoch);
        }
        if expected_wire_digest != &WIRE_DIGEST {
            return Err(Error::IdentityMismatch);
        }
        for (i, &rep) in self.replicas.iter().enumerate() {
            out[i] = rep;
        }
        Ok(ReplicaListOutcome {
            count: self.replicas.len(),
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
struct PrimaryDeliveryOutcome {
    recipients: Vec<u16>,
    payload: Vec<u8>,
    charged_targets: u64,
    charged_bytes: u64,
    extra_sends: usize,
}

fn run_primary_with_optional_shadow(
    graph: &Graph,
    auth: &SimAuthority,
    sampler: &mut ShadowSampler,
    telemetry_ring: &mut OutputStreamRing<2>,
    payload: &[u8],
    max_targets: u64,
    max_bytes: u64,
) -> Result<PrimaryDeliveryOutcome, Error> {
    // Primary path validates independently FIRST.
    let mut order = [0u16; 8];
    let n = graph.validate_and_order(max_targets, max_bytes, &mut order)?;
    let recipients: Vec<u16> = order[..n].iter().copied().filter(|&id| id != 1).collect();

    // Non-blocking read-only shadow sampling; never blocks or alters primary delivery.
    let status = sampler.observe_with(|| {
        let mut buf = SnapshotBuf::new();
        match bind_snapshot(auth, graph, 1, max_targets, max_bytes, &mut buf)? {
            SnapshotOutcome::Skip(_) => Ok(None),
            SnapshotOutcome::Eligible(snap) => snap
                .compare_shadow(
                    graph,
                    ReferenceRoute {
                        replica_index: 0,
                        trunk: Trunk::X,
                    },
                    max_targets,
                    max_bytes,
                )
                .map(Some),
        }
    });
    if status == SampleStatus::Recorded {
        // Best-effort aggregate telemetry emit; backpressure drops never block primary path.
        let agg = sampler.aggregate();
        let bytes = agg.sum_saved_units.to_le_bytes();
        let _ = telemetry_ring.push_chunk(&StreamEmitSpec {
            stream_id: 1,
            job_id: 1,
            req_seq: 1,
            origin_domain_id: 1,
            origin_realm: ProcessRealm::SystemDaemon,
            freshness: DataFreshness::Live,
            row_offset: 0,
            row_count: 1,
            flags: 0,
            now_tick: 1,
            payload: &bytes,
        });
    }

    Ok(PrimaryDeliveryOutcome {
        charged_targets: recipients.len() as u64 + 1,
        charged_bytes: (recipients.len() as u64 + 1) * 256,
        recipients,
        payload: payload.to_vec(),
        extra_sends: 0,
    })
}

#[test]
fn a3_sim_sampler_default_off_zero_work_and_identical_primary_delivery() {
    let g = must_ok!(make_graph(4));
    let auth = SimAuthority::four_dest_counterexample();
    let mut ring_off = OutputStreamRing::<2>::new(StreamBackpressureMode::BlockBounded);
    let mut ring_on = OutputStreamRing::<2>::new(StreamBackpressureMode::DropOldestWithGapMarker);

    // 1. Default Off: ZERO authority queries, ZERO snapshot construction.
    let mut sampler_off = ShadowSampler::default();
    assert_eq!(sampler_off.mode(), SamplingMode::Off);
    let out_off = must_ok!(run_primary_with_optional_shadow(
        &g,
        &auth,
        &mut sampler_off,
        &mut ring_off,
        b"snapshot-v2",
        8,
        2048,
    ));
    assert_eq!(auth.query_calls.get(), 0);
    assert_eq!(sampler_off.aggregate().sampled, 0);

    // 2. ReadOnlyShadow with budget=1: identical delivery, budget exhausted drops 2nd sample.
    let mut sampler_on = ShadowSampler::with_policy(SamplingPolicy {
        mode: SamplingMode::ReadOnlyShadow,
        window_budget: 1,
    });
    let out_on = must_ok!(run_primary_with_optional_shadow(
        &g,
        &auth,
        &mut sampler_on,
        &mut ring_on,
        b"snapshot-v2",
        8,
        2048,
    ));
    assert_eq!(out_off, out_on);
    assert_eq!(sampler_on.aggregate().algorithm, ALGORITHM_ID);
    assert_eq!(sampler_on.aggregate().sampled, 1);
    assert_eq!(sampler_on.aggregate().sum_ref_units, 8);
    assert_eq!(sampler_on.aggregate().sum_best_units, 6);
    assert_eq!(sampler_on.aggregate().sum_saved_units, 2);
    assert_eq!(sampler_on.aggregate().max_saved_units, 2);

    // Budget exhausted: second delivery still succeeds identically without invoking authority again.
    let calls_before = auth.query_calls.get();
    let out_on_2 = must_ok!(run_primary_with_optional_shadow(
        &g,
        &auth,
        &mut sampler_on,
        &mut ring_on,
        b"snapshot-v2",
        8,
        2048,
    ));
    assert_eq!(out_off, out_on_2);
    assert_eq!(auth.query_calls.get(), calls_before);
    assert_eq!(sampler_on.aggregate().budget_dropped, 1);

    // 3. Full output telemetry ring drops telemetry without disturbing primary delivery.
    sampler_on.reset_window_budget(4);
    for _ in 0..3 {
        let out = must_ok!(run_primary_with_optional_shadow(
            &g,
            &auth,
            &mut sampler_on,
            &mut ring_on,
            b"snapshot-v2",
            8,
            2048,
        ));
        assert_eq!(out_off, out);
    }
    assert_eq!(sampler_on.aggregate().sampled, 4);

    // 4. Revocation fails primary path identically whether sampling is Off or On.
    let mut revoked_g = must_ok!(make_graph(4));
    assert_eq!(revoked_g.on_cap_revoked(2, 5), 1);
    assert_eq!(
        run_primary_with_optional_shadow(
            &revoked_g,
            &auth,
            &mut sampler_off,
            &mut ring_off,
            b"snapshot-v2",
            8,
            2048,
        ),
        Err(Error::InvalidRequest)
    );
    assert_eq!(
        run_primary_with_optional_shadow(
            &revoked_g,
            &auth,
            &mut sampler_on,
            &mut ring_on,
            b"snapshot-v2",
            8,
            2048,
        ),
        Err(Error::InvalidRequest)
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TargetDeliveryState {
    NotSent,
    VisibleCommitted,
    UnknownIndeterminate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CommitFault {
    None,
    InsufficientReservation,
    DropAfterFirstReceiverVisible,
}

struct SimMulticastTransport {
    reserved_slots: usize,
    capacity_slots: usize,
    directed_links_traversed: BTreeSet<((u16, u16), (u16, u16))>,
    deliveries: BTreeMap<u16, TargetDeliveryState>,
    delivery_counts: BTreeMap<u16, usize>,
    charged_logical_targets: u64,
    charged_logical_bytes: u64,
}

impl SimMulticastTransport {
    fn new(capacity_slots: usize) -> Self {
        Self {
            reserved_slots: 0,
            capacity_slots,
            directed_links_traversed: BTreeSet::new(),
            deliveries: BTreeMap::new(),
            delivery_counts: BTreeMap::new(),
            charged_logical_targets: 0,
            charged_logical_bytes: 0,
        }
    }

    fn execute_bound_commit(
        &mut self,
        advice: &BoundAdvice,
        auth: &SimAuthority,
        graph: &Graph,
        max_targets: u64,
        max_bytes: u64,
        fault: CommitFault,
    ) -> Result<usize, Error> {
        // Refuse blind whole-group resend if ANY receiver may already have seen data.
        if self.deliveries.values().any(|&st| {
            matches!(
                st,
                TargetDeliveryState::VisibleCommitted | TargetDeliveryState::UnknownIndeterminate
            )
        }) {
            return Err(Error::InvalidRequest);
        }

        // Commit-point atomic revalidation before reserving or emitting a single link.
        advice.revalidate(auth, graph, max_targets, max_bytes)?;

        let target_count = auth.receivers.len();
        if fault == CommitFault::InsufficientReservation
            || self.reserved_slots + target_count > self.capacity_slots
        {
            for &node_id in auth.receivers.keys() {
                self.deliveries
                    .insert(node_id, TargetDeliveryState::NotSent);
            }
            return Err(Error::QuotaExceeded);
        }
        self.reserved_slots += target_count;

        // Logical budget is ALWAYS charged for all logical targets, never discounted by shared links.
        self.charged_logical_targets += target_count as u64 + 1;
        self.charged_logical_bytes += (target_count as u64 + 1) * 256;

        let mut sent_targets = 0usize;
        for (&node_id, &dest) in &auth.receivers {
            let (mut x, mut y) = (advice.chosen_at.x, advice.chosen_at.y);
            while (x, y) != (dest.x, dest.y) {
                let start = (x, y);
                let move_x = match advice.plan.trunk {
                    Trunk::X => x != dest.x,
                    Trunk::Y => y == dest.y,
                };
                if move_x {
                    x = if x < dest.x { x + 1 } else { x - 1 };
                } else {
                    y = if y < dest.y { y + 1 } else { y - 1 };
                }
                self.directed_links_traversed.insert((start, (x, y)));
            }
            self.deliveries
                .insert(node_id, TargetDeliveryState::VisibleCommitted);
            *self.delivery_counts.entry(node_id).or_insert(0) += 1;
            sent_targets += 1;

            if fault == CommitFault::DropAfterFirstReceiverVisible && sent_targets == 1 {
                for &rem_id in auth.receivers.keys().skip(1) {
                    self.deliveries
                        .insert(rem_id, TargetDeliveryState::UnknownIndeterminate);
                }
                self.reserved_slots -= target_count;
                return Err(Error::BackpressureFull);
            }
        }

        self.reserved_slots -= target_count;
        Ok(self.directed_links_traversed.len())
    }
}

#[test]
fn a4_sim_commit_boundaries_partial_failure_no_blind_resend_and_receipt_gap() {
    let g = must_ok!(make_graph(4));
    let auth = SimAuthority::four_dest_counterexample();
    let mut buf = SnapshotBuf::new();
    let advice = {
        let SnapshotOutcome::Eligible(snap) =
            must_ok!(bind_snapshot(&auth, &g, 1, 8, 2048, &mut buf))
        else {
            assert_eq!("skip", "eligible");
            return;
        };
        must_ok!(snap.plan(&g, 8, 2048))
    };

    // 1. Clean commit: physical directed links match advice.plan.link_units (6), logical budget unchanged.
    let mut tx_ok = SimMulticastTransport::new(8);
    let links_used =
        must_ok!(tx_ok.execute_bound_commit(&advice, &auth, &g, 8, 2048, CommitFault::None,));
    assert_eq!(links_used as u32, advice.plan.link_units);
    assert_eq!(tx_ok.reserved_slots, 0);
    assert_eq!(tx_ok.charged_logical_targets, 5);
    assert_eq!(tx_ok.charged_logical_bytes, 5 * 256);

    // 2. Revocation or topology shift before commit rejects with 0 links, 0 budget, 0 leaked slots.
    auth.topology_epoch.set(2);
    let mut tx_stale = SimMulticastTransport::new(8);
    assert_eq!(
        tx_stale.execute_bound_commit(&advice, &auth, &g, 8, 2048, CommitFault::None),
        Err(Error::StalePolicyEpoch)
    );
    assert_eq!(tx_stale.directed_links_traversed.len(), 0);
    assert_eq!(tx_stale.charged_logical_targets, 0);
    assert_eq!(tx_stale.reserved_slots, 0);
    auth.topology_epoch.set(1);

    // 3. Reservation failure before first hop leaves clean zero state.
    let mut tx_quota = SimMulticastTransport::new(8);
    assert_eq!(
        tx_quota.execute_bound_commit(
            &advice,
            &auth,
            &g,
            8,
            2048,
            CommitFault::InsufficientReservation,
        ),
        Err(Error::QuotaExceeded)
    );
    assert_eq!(tx_quota.directed_links_traversed.len(), 0);
    assert_eq!(tx_quota.reserved_slots, 0);
    assert_eq!(tx_quota.charged_logical_targets, 0);
    assert_eq!(
        tx_quota.deliveries.get(&2),
        Some(&TargetDeliveryState::NotSent)
    );

    // 4. Partial failure after first receiver sees data -> MUST NOT blindly resend whole group.
    let mut tx_partial = SimMulticastTransport::new(8);
    assert_eq!(
        tx_partial.execute_bound_commit(
            &advice,
            &auth,
            &g,
            8,
            2048,
            CommitFault::DropAfterFirstReceiverVisible,
        ),
        Err(Error::BackpressureFull)
    );
    assert_eq!(tx_partial.reserved_slots, 0);
    assert_eq!(
        tx_partial.deliveries.get(&2),
        Some(&TargetDeliveryState::VisibleCommitted)
    );
    assert_eq!(
        tx_partial.deliveries.get(&3),
        Some(&TargetDeliveryState::UnknownIndeterminate)
    );
    assert_eq!(tx_partial.delivery_counts.get(&2), Some(&1));

    // Attempting a blind whole-group retry is rejected; receiver 2 never gets a duplicate delivery.
    assert_eq!(
        tx_partial.execute_bound_commit(&advice, &auth, &g, 8, 2048, CommitFault::None),
        Err(Error::InvalidRequest)
    );
    assert_eq!(tx_partial.delivery_counts.get(&2), Some(&1));
    assert_eq!(tx_partial.charged_logical_targets, 5);

    // 5. Stage Q5 OperationReceiptLedger per-target monotonic bitmaps + recoverable Partial FSM
    // (closes FANOUT_ROADMAP Prerequisite #3 while keeping A3/A4/A5 production wiring BLOCKED).
    let mut ledger = OperationReceiptLedger::<8>::new();
    let key = IdempotencyScopeKey {
        principal_id: 1,
        domain_id: 1,
        operation_id: 1,
        idempotency_key: 77,
    };
    let created = must_ok!(ledger.register_or_dedup(
        key,
        1,
        advice.binding_digest,
        PlanLifecyclePhase::CommitReady,
        10,
        100,
    ));
    let LedgerRegisterOutcome::Created(rec) = created else {
        assert_eq!("replayed", "created");
        return;
    };
    assert!(matches!(
        must_ok!(ledger.register_or_dedup(
            key,
            2,
            advice.binding_digest,
            PlanLifecyclePhase::CommitReady,
            11,
            100,
        )),
        LedgerRegisterOutcome::ReplayedExisting(_)
    ));
    assert_eq!(
        ledger.register_or_dedup(key, 3, [0xFF; 32], PlanLifecyclePhase::CommitReady, 12, 100),
        Err(Error::InvalidRequest)
    );
    let _running =
        must_ok!(ledger.transition(rec.receipt_id, PlanLifecyclePhase::Running, 0, 0, 0, 13));
    let _init = must_ok!(ledger.init_targets(rec.receipt_id, 4, 13));
    for idx in 0..4u8 {
        let _ = must_ok!(ledger.record_target_transition(
            rec.receipt_id,
            idx,
            TargetTransition::Reserved,
            14,
        ));
    }
    let _ = must_ok!(ledger.record_target_transition(
        rec.receipt_id,
        0,
        TargetTransition::VisibleCommitted,
        14,
    ));
    for idx in 1..4u8 {
        let _ = must_ok!(ledger.record_target_transition(
            rec.receipt_id,
            idx,
            TargetTransition::UnknownIndeterminate,
            15,
        ));
    }
    let partial = must_ok!(ledger.transition(
        rec.receipt_id,
        PlanLifecyclePhase::Partial,
        0,
        5 * 256,
        3,
        15,
    ));
    assert_eq!(partial.phase, PlanLifecyclePhase::Partial);
    assert_eq!(partial.consumed_budget, 5 * 256);
    assert_eq!(partial.targets.visible_committed_mask, 0b0001);
    assert_eq!(partial.targets.unknown_mask, 0b1110);
    assert!(partial.targets.forbids_blind_whole_group_retry());
    // Retry scheduler strictly excludes already-committed target 0!
    assert_eq!(partial.targets.retryable_mask(), 0b1110);
    // Late cancel/failure MUST NEVER overwrite target 0 (`VisibleCommitted`).
    assert_eq!(
        ledger.record_target_transition(rec.receipt_id, 0, TargetTransition::Cancelled, 16),
        Err(Error::InvalidRequest)
    );
    assert_eq!(
        ledger.reconcile_unknown_target(rec.receipt_id, 0, TargetOutcome::Failed, 16),
        Err(Error::InvalidRequest)
    );
    // Blind jump back to Running is forbidden; reconciliation proceeds Partial -> NeedsRecovery -> Succeeded.
    assert!(
        ledger
            .transition(rec.receipt_id, PlanLifecyclePhase::Running, 0, 0, 0, 16)
            .is_err()
    );
    let _recov = must_ok!(ledger.transition(
        rec.receipt_id,
        PlanLifecyclePhase::NeedsRecovery,
        0,
        0,
        0,
        17,
    ));
    for idx in 1..4u8 {
        let _ = must_ok!(ledger.reconcile_unknown_target(
            rec.receipt_id,
            idx,
            TargetOutcome::VisibleCommitted,
            18,
        ));
    }
    let done =
        must_ok!(ledger.transition(rec.receipt_id, PlanLifecyclePhase::Succeeded, 0, 0, 0, 19,));
    assert_eq!(done.targets.visible_committed_mask, 0b1111);
    assert_eq!(done.targets.reconciled_mask, 0b1110);
    assert!(done.targets.is_all_settled());
    assert_eq!(done.targets.retryable_mask(), 0);
    // Succeeded stays strictly absorbing.
    assert!(
        ledger
            .transition(rec.receipt_id, PlanLifecyclePhase::Partial, 0, 0, 0, 20)
            .is_err()
    );
}
