//! Capability space operations: mint, lookup, revoke cascade, delete, retype-install.

use os_abi::cap_obj::rights_mask_allowed_for_kind;
use os_abi::constants::KERN_CAP_FLAG_LIVE;
use os_abi::error::KernelErrorCode;

use super::cdt::Cdt;
use super::cnode::{CNode, HotCapSlot};
use super::types::{CapEntry, NO_CAP};

/// Fixed-capacity capability space combining a CNode and its capability derivation tree.
#[derive(Debug, Clone)]
pub struct CapSpace<const N: usize, const E: usize = N> {
    cnode: CNode<N>,
    cdt: Cdt<E>,
    revocation_epoch: u64,
}

impl<const N: usize, const E: usize> Default for CapSpace<N, E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const E: usize> CapSpace<N, E> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cnode: CNode::new(),
            cdt: Cdt::new(),
            revocation_epoch: 1,
        }
    }

    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    #[must_use]
    pub fn live_count(&self) -> usize {
        self.cnode.live_count()
    }

    #[must_use]
    pub fn lookup(&self, cap_id: u32, generation: u32) -> Option<CapEntry> {
        self.cnode.lookup_generation(cap_id, generation)
    }

    /// Zero-copy Path 0/1 fast capability lookup touching only one 32 B `HotCapSlot`.
    #[inline]
    #[must_use]
    pub fn lookup_hot(&self, cap_id: u32, generation: u32) -> Option<&HotCapSlot> {
        self.cnode.lookup_hot(cap_id, generation)
    }

    /// Canonical single-source-of-truth Ring 0 hot capability authorization check:
    /// validates liveness, generation, object kind, owner domain, and required rights in `O(1)`.
    #[inline(always)]
    pub fn verify_hot_access(
        &self,
        cap_id: u32,
        generation: u32,
        expected_kind: u16,
        expected_owner: u32,
        required_rights: u32,
    ) -> Result<HotCapSlot, KernelErrorCode> {
        let Some(hot) = self.cnode.lookup_hot(cap_id, generation).copied() else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if hot.kind != expected_kind {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if hot.owner_domain_id != expected_owner {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if (hot.rights & required_rights) != required_rights {
            return Err(KernelErrorCode::InvalidRights);
        }
        Ok(hot)
    }

    /// Install a root (non-derived) capability (kernel retype / initial CSpace setup).
    pub fn install_root(&mut self, mut entry: CapEntry) -> Result<CapEntry, KernelErrorCode> {
        entry.parent_cap_id = NO_CAP;
        entry.parent_generation = 0;
        entry.flags = (entry.flags & !KERN_CAP_FLAG_LIVE) | KERN_CAP_FLAG_LIVE;
        if entry.revocation_epoch == 0 {
            entry.revocation_epoch = self.revocation_epoch;
        }
        self.cnode.allocate(entry)
    }

    /// Mint a derived capability from a live parent: rights can only shrink, kind/object
    /// are inherited, and the child is linked into the CDT.
    pub fn mint(
        &mut self,
        parent_cap_id: u32,
        parent_generation: u32,
        requested_rights: u32,
        badge: u64,
    ) -> Result<CapEntry, KernelErrorCode> {
        let parent = self
            .cnode
            .lookup_generation(parent_cap_id, parent_generation)
            .ok_or(KernelErrorCode::SlotNotFound)?;
        if (requested_rights & !parent.rights) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        let allowed =
            rights_mask_allowed_for_kind(parent.kind).ok_or(KernelErrorCode::InvalidObjectKind)?;
        if requested_rights == 0 || (requested_rights & !allowed) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        let child = CapEntry {
            cap_id: NO_CAP,
            generation: 0,
            kind: parent.kind,
            owner_domain_id: parent.owner_domain_id,
            rights: requested_rights,
            flags: KERN_CAP_FLAG_LIVE,
            badge,
            object_ref: parent.object_ref,
            parent_cap_id: parent.cap_id,
            parent_generation: parent.generation,
            revocation_epoch: parent.revocation_epoch,
            uri_sha256_prefix: parent.uri_sha256_prefix,
        };
        let allocated = self.cnode.allocate(child)?;
        if let Err(err) = self.cdt.add_child(
            parent.cap_id,
            parent.generation,
            allocated.cap_id,
            allocated.generation,
        ) {
            let _ = self
                .cnode
                .retire_slot(allocated.cap_id, self.revocation_epoch);
            return Err(err);
        }
        Ok(allocated)
    }

    /// Revoke the target capability and every live descendant (fixed-point, zero-alloc, O(K)).
    /// Returns the number of revoked capabilities including the target.
    pub fn revoke(
        &mut self,
        cap_id: u32,
        generation: u32,
        epoch: u64,
    ) -> Result<usize, KernelErrorCode> {
        let target_hot = *self
            .cnode
            .lookup_hot(cap_id, generation)
            .ok_or(KernelErrorCode::SlotNotFound)?;
        let mut revoked = 0usize;
        if N > 1 && E > 0 && self.cdt.live_edges() > 0 {
            let mut descendants = [0u32; 64];
            let count = self.cdt.collect_descendants(
                cap_id,
                target_hot.generation,
                descendants.len().min(N - 1),
                &mut descendants,
            )?;
            for &child_id in &descendants[..count] {
                if self
                    .cnode
                    .retire_slot_with_min_epoch(child_id, epoch)
                    .is_ok()
                {
                    revoked += 1;
                }
            }
            self.cnode.retire_slot_with_min_epoch(cap_id, epoch)?;
            let _ = self
                .cdt
                .detach_collected_subtree(cap_id, &descendants[..count]);
        } else {
            self.cnode.retire_slot_with_min_epoch(cap_id, epoch)?;
        }
        self.revocation_epoch = self.revocation_epoch.saturating_add(1);
        Ok(revoked.saturating_add(1))
    }

    /// Delete a single capability after revoking all descendants (seL4 `cteDelete`).
    pub fn delete(&mut self, cap_id: u32, generation: u32) -> Result<usize, KernelErrorCode> {
        let epoch = self.revocation_epoch;
        self.revoke(cap_id, generation, epoch)
    }

    /// Verify a slot is live and owned by `expected_owner` using only the 32 B hot array.
    #[inline]
    #[must_use]
    pub fn has_live_owned_slot(
        &self,
        cap_id: u32,
        expected_owner: u32,
        expected_kind: u16,
    ) -> bool {
        let Some(entry) = self.cnode.lookup(cap_id) else {
            return false;
        };
        entry.owner_domain_id == expected_owner && entry.kind == expected_kind
    }

    /// Verify a slot's generation, object kind, and owner domain (fail-closed).
    #[inline]
    pub fn verify_owned_cap(
        &self,
        cap_id: u32,
        generation: u32,
        expected_kind: u16,
        expected_owner: u32,
    ) -> Result<(), KernelErrorCode> {
        let Some(slot) = self.cnode.lookup_hot(cap_id, generation) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if slot.kind != expected_kind {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if slot.owner_domain_id != expected_owner {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        Ok(())
    }

    /// Kernel permit check: O(1) generation + liveness + minimum-rights verification (32 B hot).
    #[inline]
    #[must_use]
    pub fn verify_cap_live(&self, cap_id: u32, generation: u32, min_rights: u32) -> bool {
        match self.cnode.lookup_hot(cap_id, generation) {
            Some(slot) => (slot.rights & min_rights) == min_rights,
            None => false,
        }
    }
}
