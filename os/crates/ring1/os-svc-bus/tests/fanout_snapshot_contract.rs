//! A1 trusted snapshot input contract tests (mock Ring1 authority, test-only).
//! Exercises slot reuse, same-version distinct wire bytes, live capability revocation,
//! topology epoch drift, wraparound/restart invalidation, candidate reordering, quota limits,
//! and strict denial-before-skip ordering.

use os_abi::error::KernelErrorCode as Error;
use os_abi::native_bus::{ObjectId, ObjectVersion};
use os_svc_bus::graph::placement::shadow::ReferenceRoute;
use os_svc_bus::graph::placement::snapshot::{
    AuthorityEpochs, FabricProfile, FanoutAuthority, PayloadSharingMode, ReceiverAttestation,
    ReplicaBinding, ReplicaListOutcome, SkipReason, SnapshotBuf, SnapshotOutcome,
    SourceAttestation, bind_snapshot,
};
use os_svc_bus::graph::placement::{ALGORITHM_ID, GridPoint, MAX_REPLICAS, Trunk};
use os_svc_bus::graph::{TypedGraphEdge, TypedGraphNode, TypedOpGraph};
use os_svc_bus::idl_registry::IdlSchemaRegistry;
use os_svc_bus::typed_pipeline::{PipeStageSpec, Plan9TypedPipeline};
use std::cell::Cell;
use std::collections::BTreeMap;

type Graph = TypedOpGraph<20, 20>;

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

macro_rules! must_eligible {
    ($expr:expr) => {{
        let out = $expr;
        assert!(
            matches!(out, SnapshotOutcome::Eligible(_)),
            "expected Eligible snapshot"
        );
        let SnapshotOutcome::Eligible(val) = out else {
            return;
        };
        val
    }};
}

const fn pt(x: u16, y: u16) -> GridPoint {
    GridPoint { x, y }
}

const DIGEST_A: [u8; 32] = [0xAA; 32];
const DIGEST_B: [u8; 32] = [0xBB; 32];

fn fanout_graph(destinations: u16) -> Result<Graph, Error> {
    let mut g = Graph::new();
    for id in 1..=destinations + 1 {
        g.add_node(TypedGraphNode {
            node_id: id,
            domain_id: 1,
            operation_id: 1,
            input_schema_id: 1,
            output_schema_id: 1,
            budget_targets: 1,
            budget_bytes: 128,
            cap_slot: u32::from(id),
            cap_generation: 7,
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

#[derive(Clone, Copy)]
struct MockReplicaSlot {
    replica_id: u64,
    replica_gen: u32,
    at: GridPoint,
    object_id: ObjectId,
    version: ObjectVersion,
    wire_digest: [u8; 32],
    ready: bool,
}

#[derive(Clone, Copy)]
struct MockReceiverInfo {
    at: GridPoint,
    expected_wire_digest: [u8; 32],
}

/// Test-only Ring1 authority stub with explicit epoch, capability, slot, and mid-read drift control.
struct MockAuthority {
    boot_instance_id: u64,
    topology_epoch: Cell<u64>,
    revocation_epoch: Cell<u64>,
    drift_topo_after_first_read: Cell<bool>,
    live_caps: BTreeMap<u32, u32>,
    source: SourceAttestation,
    receivers: BTreeMap<u16, MockReceiverInfo>,
    replicas: Vec<MockReplicaSlot>,
}

impl MockAuthority {
    fn standard_two_by_two() -> Self {
        let mut live_caps = BTreeMap::new();
        for slot in 1..=20u32 {
            live_caps.insert(slot, 7);
        }
        let mut receivers = BTreeMap::new();
        receivers.insert(
            2,
            MockReceiverInfo {
                at: pt(0, 0),
                expected_wire_digest: DIGEST_A,
            },
        );
        receivers.insert(
            3,
            MockReceiverInfo {
                at: pt(0, 2),
                expected_wire_digest: DIGEST_A,
            },
        );
        Self {
            boot_instance_id: 42,
            topology_epoch: Cell::new(10),
            revocation_epoch: Cell::new(5),
            drift_topo_after_first_read: Cell::new(false),
            live_caps,
            source: SourceAttestation {
                object_id: ObjectId(0x1001),
                version: ObjectVersion(3),
                wire_digest: DIGEST_A,
                sharing_mode: PayloadSharingMode::SharedIdentical,
                fabric: FabricProfile::UniformMeshBranchCopy,
            },
            receivers,
            replicas: vec![
                MockReplicaSlot {
                    replica_id: 100,
                    replica_gen: 1,
                    at: pt(3, 3),
                    object_id: ObjectId(0x1001),
                    version: ObjectVersion(3),
                    wire_digest: DIGEST_A,
                    ready: true,
                },
                MockReplicaSlot {
                    replica_id: 200,
                    replica_gen: 1,
                    at: pt(0, 1),
                    object_id: ObjectId(0x1001),
                    version: ObjectVersion(3),
                    wire_digest: DIGEST_A,
                    ready: true,
                },
            ],
        }
    }
}

impl FanoutAuthority for MockAuthority {
    fn current_epochs(&self) -> Result<AuthorityEpochs, Error> {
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
            Some(&live_gen) if live_gen != cap_generation => Err(Error::InvalidGeneration),
            Some(_) => Ok(()),
        }
    }

    fn source_snapshot(&self, source_node: u16) -> Result<SourceAttestation, Error> {
        if source_node != 1 {
            return Err(Error::ResourceNotFound);
        }
        Ok(self.source)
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
        let Some(info) = self.receivers.get(&node_id) else {
            return Err(Error::ResourceNotFound);
        };
        if &info.expected_wire_digest != expected_wire_digest {
            return Err(Error::IdentityMismatch);
        }
        Ok(ReceiverAttestation { at: info.at })
    }

    fn fill_eligible_replicas(
        &self,
        object_id: ObjectId,
        version: ObjectVersion,
        expected_wire_digest: &[u8; 32],
        topology_epoch: u64,
        out: &mut [ReplicaBinding; MAX_REPLICAS],
    ) -> Result<ReplicaListOutcome, Error> {
        if topology_epoch != self.topology_epoch.get() {
            return Err(Error::StalePolicyEpoch);
        }
        let mut count = 0usize;
        for slot in &self.replicas {
            if !slot.ready {
                continue;
            }
            if slot.object_id != object_id
                || slot.version != version
                || &slot.wire_digest != expected_wire_digest
            {
                return Err(Error::IdentityMismatch);
            }
            if count >= MAX_REPLICAS {
                return Err(Error::QuotaExceeded);
            }
            out[count] = ReplicaBinding {
                replica_id: slot.replica_id,
                replica_gen: slot.replica_gen,
                at: slot.at,
            };
            count += 1;
        }
        if self.drift_topo_after_first_read.replace(false) {
            self.topology_epoch.set(self.topology_epoch.get() + 1);
        }
        Ok(ReplicaListOutcome { count })
    }
}

#[test]
fn stable_snapshot_binds_plans_compares_and_revalidates() {
    let g = must_ok!(fanout_graph(2));
    let auth = MockAuthority::standard_two_by_two();
    let mut buf_a = SnapshotBuf::new();
    let mut buf_b = SnapshotBuf::new();
    let snap_a = must_eligible!(must_ok!(bind_snapshot(&auth, &g, 1, 10, 1024, &mut buf_a)));
    let snap_b = must_eligible!(must_ok!(bind_snapshot(&auth, &g, 1, 10, 1024, &mut buf_b)));
    assert_eq!(snap_a.binding_digest(), snap_b.binding_digest());
    assert_eq!(snap_a.receivers(), snap_b.receivers());
    assert_eq!(snap_a.replicas(), snap_b.replicas());

    let advice = must_ok!(snap_a.plan(&g, 10, 1024));
    assert_eq!(advice.algorithm, ALGORITHM_ID);
    assert_eq!(advice.plan.replica_index, 1);
    assert_eq!(advice.chosen_replica_id, 200);
    assert_eq!(advice.chosen_at, pt(0, 1));
    assert_eq!(advice.plan.link_units, 2);
    assert_eq!(advice.plan.lower_bound, 2);

    let shadow = must_ok!(snap_a.compare_shadow(
        &g,
        ReferenceRoute {
            replica_index: 0,
            trunk: Trunk::X,
        },
        10,
        1024,
    ));
    assert_eq!(shadow.algorithm, ALGORITHM_ID);
    assert_eq!(shadow.best_units, 2);
    assert_eq!(shadow.reference_units, 6);

    must_ok!(advice.revalidate(&auth, &g, 10, 1024));
}

#[test]
fn reject_slot_reuse_and_same_version_distinct_wire_bytes() {
    let g = must_ok!(fanout_graph(2));
    let mut buf = SnapshotBuf::new();

    // 1. Same physical replica slot reused by a different ObjectId.
    let mut reused = MockAuthority::standard_two_by_two();
    reused.replicas[1].object_id = ObjectId(0x9999);
    assert_eq!(
        bind_snapshot(&reused, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::IdentityMismatch)
    );

    // 2. Same ObjectId + ObjectVersion, but replica holds distinct wire bytes.
    let mut diff_replica_wire = MockAuthority::standard_two_by_two();
    diff_replica_wire.replicas[1].wire_digest = DIGEST_B;
    assert_eq!(
        bind_snapshot(&diff_replica_wire, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::IdentityMismatch)
    );

    // 3. Same ObjectId + ObjectVersion, but one receiver expects distinct wire bytes.
    let mut diff_rx_wire = MockAuthority::standard_two_by_two();
    if let Some(rx) = diff_rx_wire.receivers.get_mut(&3) {
        rx.expected_wire_digest = DIGEST_B;
    }
    assert_eq!(
        bind_snapshot(&diff_rx_wire, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::IdentityMismatch)
    );
}

#[test]
fn reject_live_revocation_topology_drift_restart_wraparound_and_reorder() {
    let mut g = must_ok!(fanout_graph(2));
    let mut auth = MockAuthority::standard_two_by_two();
    let mut buf = SnapshotBuf::new();
    let advice = {
        let snap = must_eligible!(must_ok!(bind_snapshot(&auth, &g, 1, 10, 1024, &mut buf)));
        must_ok!(snap.plan(&g, 10, 1024))
    };

    // Mid-snapshot topology drift caught by two-phase epoch check.
    let drift_auth = MockAuthority::standard_two_by_two();
    drift_auth.drift_topo_after_first_read.set(true);
    assert_eq!(
        bind_snapshot(&drift_auth, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::StalePolicyEpoch)
    );

    // Topology epoch shift invalidates previously planned advice.
    auth.topology_epoch.set(11);
    assert_eq!(
        advice.revalidate(&auth, &g, 10, 1024),
        Err(Error::StalePolicyEpoch)
    );
    auth.topology_epoch.set(10);

    // Candidate reordering invalidates previously planned advice (cannot reuse old replica_index).
    auth.replicas.swap(0, 1);
    assert_eq!(
        advice.revalidate(&auth, &g, 10, 1024),
        Err(Error::InvalidGeneration)
    );
    auth.replicas.swap(0, 1);

    // Replica slot generation bump invalidates advice even at identical coordinates.
    auth.replicas[1].replica_gen = 2;
    assert_eq!(
        advice.revalidate(&auth, &g, 10, 1024),
        Err(Error::InvalidGeneration)
    );
    auth.replicas[1].replica_gen = 1;

    // Boot restart invalidates advice and zero boot_instance_id is denied.
    auth.boot_instance_id = 43;
    assert_eq!(
        advice.revalidate(&auth, &g, 10, 1024),
        Err(Error::InvalidGeneration)
    );
    auth.boot_instance_id = 0;
    assert_eq!(
        bind_snapshot(&auth, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::InvalidGeneration)
    );
    auth.boot_instance_id = 42;

    // Epoch sentinel 0 and u64::MAX wraparound boundaries fail closed.
    auth.topology_epoch.set(0);
    assert_eq!(
        bind_snapshot(&auth, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::InvalidGeneration)
    );
    auth.topology_epoch.set(u64::MAX);
    assert_eq!(
        bind_snapshot(&auth, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::PolicyEpochOverflow)
    );
    auth.topology_epoch.set(10);

    // Live receiver capability revocation fails before graph cancellation is even delivered.
    auth.live_caps.remove(&3);
    assert_eq!(
        bind_snapshot(&auth, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::CapRetired)
    );
    assert_eq!(
        advice.revalidate(&auth, &g, 10, 1024),
        Err(Error::CapRetired)
    );
    auth.live_caps.insert(3, 7);

    // Graph-propagated revocation also fails closed.
    assert_eq!(g.on_cap_revoked(3, 7), 1);
    assert_eq!(
        bind_snapshot(&auth, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::InvalidRequest)
    );
}

#[test]
fn deny_precedes_skip_and_quotas_never_truncate() {
    let g = must_ok!(fanout_graph(2));
    let mut buf = SnapshotBuf::new();

    // Budget denial MUST NOT downgrade to Skip even on unicast-only fabric.
    let mut unicast = MockAuthority::standard_two_by_two();
    unicast.source.fabric = FabricProfile::UnicastOnly;
    assert_eq!(
        bind_snapshot(&unicast, &g, 1, 10, 100, &mut buf).err(),
        Some(Error::BudgetExhausted)
    );

    // Revocation MUST NOT downgrade to Skip on unicast-only fabric.
    unicast.live_caps.remove(&2);
    assert_eq!(
        bind_snapshot(&unicast, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::CapRetired)
    );
    unicast.live_caps.insert(2, 7);

    // Honest SkipReason cases when graph + authority + caps are valid.
    assert!(matches!(
        must_ok!(bind_snapshot(&unicast, &g, 1, 10, 1024, &mut buf)),
        SnapshotOutcome::Skip(SkipReason::NoBranchCopyTransport)
    ));

    let mut non_uniform = MockAuthority::standard_two_by_two();
    non_uniform.source.fabric = FabricProfile::NonUniformOrUnknownMesh;
    assert!(matches!(
        must_ok!(bind_snapshot(&non_uniform, &g, 1, 10, 1024, &mut buf)),
        SnapshotOutcome::Skip(SkipReason::NonUniformOrUnknownMesh)
    ));

    let mut per_rx_enc = MockAuthority::standard_two_by_two();
    per_rx_enc.source.sharing_mode = PayloadSharingMode::PerReceiverDistinct;
    assert!(matches!(
        must_ok!(bind_snapshot(&per_rx_enc, &g, 1, 10, 1024, &mut buf)),
        SnapshotOutcome::Skip(SkipReason::DistinctWireRepresentations)
    ));

    // Linear Plan9TypedPipeline has at most 1 outgoing edge per stage -> SingleOrNoFanout skip.
    let reg = must_ok!(IdlSchemaRegistry::<
        { os_abi::constants::CONSOLE_CATALOG_CAP },
    >::with_builtins());
    let Some(contract) = reg.lookup_by_name("jobs.list") else {
        assert_eq!("missing", "jobs.list");
        return;
    };
    let mut pipe = Plan9TypedPipeline::new();
    must_ok!(pipe.push_stage(PipeStageSpec::sort_by("value", true)));
    let lin_graph = must_ok!(pipe.compile_into_graph(contract, 16, 4096));
    let mut lin_auth = MockAuthority::standard_two_by_two();
    lin_auth.live_caps.insert(0, 0);
    assert!(matches!(
        must_ok!(bind_snapshot(&lin_auth, &lin_graph, 1, 16, 4096, &mut buf)),
        SnapshotOutcome::Skip(SkipReason::SingleOrNoFanout)
    ));

    // Quota overflow (>16 receivers or >64 replicas) MUST return QuotaExceeded, never Skip/truncate.
    let g17 = must_ok!(fanout_graph(17));
    let mut auth17 = MockAuthority::standard_two_by_two();
    for id in 2..=18u16 {
        auth17.receivers.insert(
            id,
            MockReceiverInfo {
                at: pt(id, 0),
                expected_wire_digest: DIGEST_A,
            },
        );
    }
    assert_eq!(
        bind_snapshot(&auth17, &g17, 1, 32, 4096, &mut buf).err(),
        Some(Error::QuotaExceeded)
    );

    let mut auth65 = MockAuthority::standard_two_by_two();
    auth65.replicas = (0..65u64)
        .map(|i| MockReplicaSlot {
            replica_id: 1000 + i,
            replica_gen: 1,
            at: pt(i as u16, 0),
            object_id: ObjectId(0x1001),
            version: ObjectVersion(3),
            wire_digest: DIGEST_A,
            ready: true,
        })
        .collect();
    assert_eq!(
        bind_snapshot(&auth65, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::QuotaExceeded)
    );

    // Duplicate replica_id rejected even when coordinates differ.
    let mut dup_rep = MockAuthority::standard_two_by_two();
    dup_rep.replicas[1].replica_id = dup_rep.replicas[0].replica_id;
    assert_eq!(
        bind_snapshot(&dup_rep, &g, 1, 10, 1024, &mut buf).err(),
        Some(Error::ProviderConflict)
    );
}
