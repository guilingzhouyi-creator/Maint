//! Pure A1 snapshot authority types and zero-heap scratch buffer.
//! `#![no_std]`, `#![forbid(unsafe_code)]`, `os-abi`-only.

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};

use super::{FanoutPlan, GridPoint, MAX_RECEIVERS, MAX_REPLICAS, Receiver};

/// Authoritative monotonic epochs and boot identity from Ring 1 owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityEpochs {
    pub boot_instance_id: u64,
    pub topology_epoch: u64,
    pub revocation_epoch: u64,
}

/// Whether all receivers observe identical wire bytes for the source output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadSharingMode {
    SharedIdentical,
    PerReceiverDistinct,
}

/// Whether the interconnect provides uniform 2D mesh branch-copy link sharing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FabricProfile {
    UniformMeshBranchCopy,
    UnicastOnly,
    NonUniformOrUnknownMesh,
}

/// Authoritative source object attestation bound to one graph source node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceAttestation {
    pub object_id: ObjectId,
    pub version: ObjectVersion,
    pub wire_digest: [u8; 32],
    pub sharing_mode: PayloadSharingMode,
    pub fabric: FabricProfile,
}

/// Authoritative coordinate attestation for one verified graph receiver node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiverAttestation {
    pub at: GridPoint,
}

/// One eligible, ready replica in the authority's deterministic candidate order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplicaBinding {
    pub replica_id: u64,
    pub replica_gen: u32,
    pub at: GridPoint,
}

impl ReplicaBinding {
    pub(crate) const fn empty() -> Self {
        Self {
            replica_id: 0,
            replica_gen: 0,
            at: GridPoint { x: 0, y: 0 },
        }
    }
}

/// Number of eligible replicas written into the bounded output buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplicaListOutcome {
    pub count: usize,
}

/// Ring 1 authority boundary. Production code never provides a bypass stub.
pub trait FanoutAuthority {
    fn current_epochs(&self) -> Result<AuthorityEpochs, KernelErrorCode>;

    fn verify_capability_live(
        &self,
        cap_slot: u32,
        cap_generation: u32,
        revocation_epoch: u64,
    ) -> Result<(), KernelErrorCode>;

    fn source_snapshot(&self, source_node: u16) -> Result<SourceAttestation, KernelErrorCode>;

    fn receiver_binding(
        &self,
        node_id: u16,
        expected_object: ObjectId,
        expected_version: ObjectVersion,
        expected_wire_digest: &[u8; 32],
        topology_epoch: u64,
    ) -> Result<ReceiverAttestation, KernelErrorCode>;

    fn fill_eligible_replicas(
        &self,
        object_id: ObjectId,
        version: ObjectVersion,
        expected_wire_digest: &[u8; 32],
        topology_epoch: u64,
        out: &mut [ReplicaBinding; MAX_REPLICAS],
    ) -> Result<ReplicaListOutcome, KernelErrorCode>;
}

/// Explicit non-optimization skips. Never returned when graph, auth, budget,
/// capability, identity, epoch, or quota checks fail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SkipReason {
    NoBranchCopyTransport,
    NonUniformOrUnknownMesh,
    DistinctWireRepresentations,
    SingleOrNoFanout,
    NoEligibleMeshReplicas,
}

/// Immutable snapshot stamp fixed for one binding/revalidation window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotStamp {
    pub boot_instance_id: u64,
    pub topology_epoch: u64,
    pub revocation_epoch: u64,
    pub object_id: ObjectId,
    pub version: ObjectVersion,
    pub wire_digest: [u8; 32],
    pub source_node: u16,
}

/// Caller-owned zero-heap scratch buffer storing canonical receivers and replicas.
#[derive(Clone, Debug)]
pub struct SnapshotBuf {
    pub(crate) stamp: SnapshotStamp,
    pub(crate) binding_digest: [u8; 32],
    pub(crate) receivers: [Receiver; MAX_RECEIVERS],
    pub(crate) receiver_count: usize,
    pub(crate) replicas: [ReplicaBinding; MAX_REPLICAS],
    pub(crate) replica_points: [GridPoint; MAX_REPLICAS],
    pub(crate) replica_count: usize,
}

impl Default for SnapshotBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotBuf {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stamp: SnapshotStamp {
                boot_instance_id: 0,
                topology_epoch: 0,
                revocation_epoch: 0,
                object_id: ObjectId(0),
                version: ObjectVersion(0),
                wire_digest: [0; 32],
                source_node: 0,
            },
            binding_digest: [0; 32],
            receivers: [Receiver {
                node_id: 0,
                at: GridPoint { x: 0, y: 0 },
            }; MAX_RECEIVERS],
            receiver_count: 0,
            replicas: [ReplicaBinding::empty(); MAX_REPLICAS],
            replica_points: [GridPoint { x: 0, y: 0 }; MAX_REPLICAS],
            replica_count: 0,
        }
    }
}

/// Advisory plan bound to canonical snapshot digest and replica identity/generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundAdvice {
    pub algorithm: &'static str,
    pub plan: FanoutPlan,
    pub chosen_replica_id: u64,
    pub chosen_replica_gen: u32,
    pub chosen_at: GridPoint,
    pub stamp: SnapshotStamp,
    pub binding_digest: [u8; 32],
}
