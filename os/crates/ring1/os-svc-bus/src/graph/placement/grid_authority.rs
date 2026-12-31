//! ATG Fanout A3: Concrete Ring 1 authoritative 2D mesh topology, replica, and capability
//! provider (`GridFanoutAuthority`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use os_abi::crypto::ct_eq;
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};

use super::snapshot_types::{
    AuthorityEpochs, FabricProfile, FanoutAuthority, PayloadSharingMode, ReceiverAttestation,
    ReplicaBinding, ReplicaListOutcome, SourceAttestation,
};
use super::{GridPoint, MAX_RECEIVERS, MAX_REPLICAS};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CapRecord {
    occupied: bool,
    cap_slot: u32,
    cap_generation: u32,
    live: bool,
}

impl CapRecord {
    const EMPTY: Self = Self {
        occupied: false,
        cap_slot: 0,
        cap_generation: 0,
        live: false,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SourceRecord {
    occupied: bool,
    source_node: u16,
    attest: SourceAttestation,
}

impl SourceRecord {
    const EMPTY: Self = Self {
        occupied: false,
        source_node: 0,
        attest: SourceAttestation {
            object_id: ObjectId(0),
            version: ObjectVersion(0),
            wire_digest: [0; 32],
            sharing_mode: PayloadSharingMode::SharedIdentical,
            fabric: FabricProfile::UniformMeshBranchCopy,
        },
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReceiverRecord {
    occupied: bool,
    node_id: u16,
    object_id: ObjectId,
    version: ObjectVersion,
    wire_digest: [u8; 32],
    at: GridPoint,
}

impl ReceiverRecord {
    const EMPTY: Self = Self {
        occupied: false,
        node_id: 0,
        object_id: ObjectId(0),
        version: ObjectVersion(0),
        wire_digest: [0; 32],
        at: GridPoint { x: 0, y: 0 },
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReplicaRecord {
    occupied: bool,
    ready: bool,
    object_id: ObjectId,
    version: ObjectVersion,
    wire_digest: [u8; 32],
    binding: ReplicaBinding,
}

impl ReplicaRecord {
    const EMPTY: Self = Self {
        occupied: false,
        ready: false,
        object_id: ObjectId(0),
        version: ObjectVersion(0),
        wire_digest: [0; 32],
        binding: ReplicaBinding {
            replica_id: 0,
            replica_gen: 0,
            at: GridPoint { x: 0, y: 0 },
        },
    };
}

/// A3 concrete Ring 1 authoritative 2D mesh topology, replica, and capability provider.
/// Any capability revocation bumps `revocation_epoch`; any coordinate/replica mutation bumps
/// `topology_epoch` so stale [`super::snapshot::BoundAdvice`] plans fail revalidation.
#[derive(Clone, Debug)]
pub struct GridFanoutAuthority<const MAX_CAPS: usize = 32, const MAX_SOURCES: usize = 4> {
    epochs: AuthorityEpochs,
    caps: [CapRecord; MAX_CAPS],
    sources: [SourceRecord; MAX_SOURCES],
    receivers: [ReceiverRecord; MAX_RECEIVERS],
    replicas: [ReplicaRecord; MAX_REPLICAS],
}

impl<const MAX_CAPS: usize, const MAX_SOURCES: usize> GridFanoutAuthority<MAX_CAPS, MAX_SOURCES> {
    pub fn new(boot_instance_id: u64) -> Result<Self, KernelErrorCode> {
        if boot_instance_id == 0 {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(Self {
            epochs: AuthorityEpochs {
                boot_instance_id,
                topology_epoch: 1,
                revocation_epoch: 1,
            },
            caps: [CapRecord::EMPTY; MAX_CAPS],
            sources: [SourceRecord::EMPTY; MAX_SOURCES],
            receivers: [ReceiverRecord::EMPTY; MAX_RECEIVERS],
            replicas: [ReplicaRecord::EMPTY; MAX_REPLICAS],
        })
    }

    pub fn register_capability(
        &mut self,
        cap_slot: u32,
        cap_generation: u32,
    ) -> Result<(), KernelErrorCode> {
        if cap_slot == 0 || cap_generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if let Some(c) = self
            .caps
            .iter_mut()
            .find(|c| c.occupied && c.cap_slot == cap_slot)
        {
            if cap_generation <= c.cap_generation {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            let next_rev = self
                .epochs
                .revocation_epoch
                .checked_add(1)
                .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
            c.cap_generation = cap_generation;
            c.live = true;
            self.epochs.revocation_epoch = next_rev;
            return Ok(());
        }
        let slot = self
            .caps
            .iter_mut()
            .find(|c| !c.occupied)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        *slot = CapRecord {
            occupied: true,
            cap_slot,
            cap_generation,
            live: true,
        };
        Ok(())
    }

    /// Revoke capability `cap_slot` and advance monotonic `revocation_epoch`.
    pub fn revoke_capability(&mut self, cap_slot: u32) -> Result<u64, KernelErrorCode> {
        let next_rev = self
            .epochs
            .revocation_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        let cap = self
            .caps
            .iter_mut()
            .find(|c| c.occupied && c.cap_slot == cap_slot)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        cap.live = false;
        self.epochs.revocation_epoch = next_rev;
        Ok(self.epochs.revocation_epoch)
    }

    pub fn register_source(
        &mut self,
        source_node: u16,
        attest: SourceAttestation,
    ) -> Result<(), KernelErrorCode> {
        let next_topo = self.next_topology_epoch()?;
        if let Some(s) = self
            .sources
            .iter_mut()
            .find(|s| s.occupied && s.source_node == source_node)
        {
            s.attest = attest;
            self.epochs.topology_epoch = next_topo;
            return Ok(());
        }
        let slot = self
            .sources
            .iter_mut()
            .find(|s| !s.occupied)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        *slot = SourceRecord {
            occupied: true,
            source_node,
            attest,
        };
        self.epochs.topology_epoch = next_topo;
        Ok(())
    }

    pub fn register_receiver(
        &mut self,
        node_id: u16,
        object_id: ObjectId,
        version: ObjectVersion,
        wire_digest: [u8; 32],
        at: GridPoint,
    ) -> Result<(), KernelErrorCode> {
        let next_topo = self.next_topology_epoch()?;
        if let Some(r) = self
            .receivers
            .iter_mut()
            .find(|r| r.occupied && r.node_id == node_id)
        {
            r.object_id = object_id;
            r.version = version;
            r.wire_digest = wire_digest;
            r.at = at;
            self.epochs.topology_epoch = next_topo;
            return Ok(());
        }
        let slot = self
            .receivers
            .iter_mut()
            .find(|r| !r.occupied)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        *slot = ReceiverRecord {
            occupied: true,
            node_id,
            object_id,
            version,
            wire_digest,
            at,
        };
        self.epochs.topology_epoch = next_topo;
        Ok(())
    }

    pub fn register_replica(
        &mut self,
        replica_id: u64,
        replica_gen: u32,
        object_id: ObjectId,
        version: ObjectVersion,
        wire_digest: [u8; 32],
        at: GridPoint,
    ) -> Result<(), KernelErrorCode> {
        if replica_id == 0 || replica_gen == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let next_topo = self.next_topology_epoch()?;
        if let Some(r) = self
            .replicas
            .iter_mut()
            .find(|r| r.occupied && r.binding.replica_id == replica_id)
        {
            if replica_gen <= r.binding.replica_gen {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            r.ready = true;
            r.object_id = object_id;
            r.version = version;
            r.wire_digest = wire_digest;
            r.binding.replica_gen = replica_gen;
            r.binding.at = at;
            self.epochs.topology_epoch = next_topo;
            return Ok(());
        }
        let slot = self
            .replicas
            .iter_mut()
            .find(|r| !r.occupied)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        *slot = ReplicaRecord {
            occupied: true,
            ready: true,
            object_id,
            version,
            wire_digest,
            binding: ReplicaBinding {
                replica_id,
                replica_gen,
                at,
            },
        };
        self.epochs.topology_epoch = next_topo;
        Ok(())
    }

    /// Relocate a live replica to `new_at`, bumping `replica_gen` and `topology_epoch`.
    pub fn relocate_replica(
        &mut self,
        replica_id: u64,
        new_at: GridPoint,
    ) -> Result<u64, KernelErrorCode> {
        let next_topo = self.next_topology_epoch()?;
        let rep = self
            .replicas
            .iter_mut()
            .find(|r| r.occupied && r.binding.replica_id == replica_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let next_gen = rep
            .binding
            .replica_gen
            .checked_add(1)
            .ok_or(KernelErrorCode::InvalidGeneration)?;
        rep.binding.at = new_at;
        rep.binding.replica_gen = next_gen;
        self.epochs.topology_epoch = next_topo;
        Ok(self.epochs.topology_epoch)
    }

    fn next_topology_epoch(&self) -> Result<u64, KernelErrorCode> {
        self.epochs
            .topology_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)
    }
}

impl<const MAX_CAPS: usize, const MAX_SOURCES: usize> FanoutAuthority
    for GridFanoutAuthority<MAX_CAPS, MAX_SOURCES>
{
    fn current_epochs(&self) -> Result<AuthorityEpochs, KernelErrorCode> {
        Ok(self.epochs)
    }

    fn verify_capability_live(
        &self,
        cap_slot: u32,
        cap_generation: u32,
        revocation_epoch: u64,
    ) -> Result<(), KernelErrorCode> {
        if revocation_epoch != self.epochs.revocation_epoch {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let cap = self
            .caps
            .iter()
            .find(|c| c.occupied && c.cap_slot == cap_slot)
            .ok_or(KernelErrorCode::SlotNotFound)?;
        if !cap.live {
            return Err(KernelErrorCode::CapRetired);
        }
        if cap.cap_generation != cap_generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        Ok(())
    }

    fn source_snapshot(&self, source_node: u16) -> Result<SourceAttestation, KernelErrorCode> {
        self.sources
            .iter()
            .find(|s| s.occupied && s.source_node == source_node)
            .map(|s| s.attest)
            .ok_or(KernelErrorCode::ResourceNotFound)
    }

    fn receiver_binding(
        &self,
        node_id: u16,
        expected_object: ObjectId,
        expected_version: ObjectVersion,
        expected_wire_digest: &[u8; 32],
        topology_epoch: u64,
    ) -> Result<ReceiverAttestation, KernelErrorCode> {
        if topology_epoch != self.epochs.topology_epoch {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let rx = self
            .receivers
            .iter()
            .find(|r| r.occupied && r.node_id == node_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if rx.object_id != expected_object
            || rx.version != expected_version
            || !ct_eq(&rx.wire_digest, expected_wire_digest)
        {
            return Err(KernelErrorCode::IdentityMismatch);
        }
        Ok(ReceiverAttestation { at: rx.at })
    }

    fn fill_eligible_replicas(
        &self,
        object_id: ObjectId,
        version: ObjectVersion,
        expected_wire_digest: &[u8; 32],
        topology_epoch: u64,
        out: &mut [ReplicaBinding; MAX_REPLICAS],
    ) -> Result<ReplicaListOutcome, KernelErrorCode> {
        if topology_epoch != self.epochs.topology_epoch {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let mut count = 0usize;
        for r in &self.replicas {
            if r.occupied
                && r.ready
                && r.object_id == object_id
                && r.version == version
                && ct_eq(&r.wire_digest, expected_wire_digest)
            {
                if count >= out.len() {
                    return Err(KernelErrorCode::QuotaExceeded);
                }
                out[count] = r.binding;
                count += 1;
            }
        }
        Ok(ReplicaListOutcome { count })
    }
}
