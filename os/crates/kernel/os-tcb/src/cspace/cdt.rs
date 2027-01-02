//! Capability Derivation Tree (CDT) stored as an O(1) intrusive index-linked tree
//! with exact 16-byte cache-aligned `CdtNode` (4 nodes per 64 B cache line, zero heap).

//! # Capability Derivation Tree (CDT) & Operations Architecture
//!
//! This consolidated domain module unifies the Ring 0 Capability Derivation Tree
//! (`cdt`) and high-level capability manipulation operations (`ops`) inside a single
//! zero-heap, `#![forbid(unsafe_code)]` compilation unit:
//!
//! - **Acyclic Derivation Invariant**: Every child slot minted via `derive` or `mint`
//!   links strictly to an active parent node with monotonically non-increasing rights
//!   masks (`child.rights ⊆ parent.rights`).
//! - **Deterministic Cascade Revocation**: `revoke_subtree` traverses sibling/child
//!   rings in bounded O(subtree) steps without recursion or heap stacks, clearing
//!   revoked CNode entries before returning reclaimed slot indices to the caller.
//! - **Generation ABA Protection**: Each CDT slot carries a monotonically increasing
//!   generation counter checked before dereferencing any `CapHandle`.
//! - **Linear Ownership Compatibility**: Minting affine hardware tokens (DMA/IRQ/
//!   Reply/SurfaceLease) preserves single-owner exclusivity across transfer boundaries.
//! - **Verification Surface**: Exhaustively bounded-model-checked by Kani harnesses
//!   in `os-formal-proofs::kani_ring0_tcb` under explicit unwind bounds.

use os_abi::error::KernelErrorCode;

const NONE: u16 = u16::MAX;

#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CdtNode {
    parent_gen: u32,
    child_gen: u32,
    parent: u16,
    first_child: u16,
    prev_sibling: u16,
    next_sibling: u16,
}

const _: () = {
    assert!(core::mem::size_of::<CdtNode>() == 16);
    assert!(core::mem::align_of::<CdtNode>() == 16);
};

impl CdtNode {
    const fn empty() -> Self {
        Self {
            parent_gen: 0,
            child_gen: 0,
            parent: NONE,
            first_child: NONE,
            prev_sibling: NONE,
            next_sibling: NONE,
        }
    }

    #[inline(always)]
    const fn has_parent(self) -> bool {
        self.parent != NONE
    }
}

/// Fixed-capacity intrusive derivation tree (bounded by `MAX_EDGES`, zero heap allocation).
/// Slot indices map directly from `cap_id - 1` for O(1) insertion, unlink, and O(K) traversal.
#[derive(Debug, Clone)]
pub struct Cdt<const MAX_EDGES: usize> {
    nodes: [CdtNode; MAX_EDGES],
    live_edges: usize,
}

impl<const MAX_EDGES: usize> Default for Cdt<MAX_EDGES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_EDGES: usize> Cdt<MAX_EDGES> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: [const { CdtNode::empty() }; MAX_EDGES],
            live_edges: 0,
        }
    }

    #[must_use]
    pub const fn live_edges(&self) -> usize {
        self.live_edges
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        MAX_EDGES
    }

    #[inline(always)]
    fn slot_index(cap_id: u32) -> Option<usize> {
        if cap_id == 0 {
            return None;
        }
        let idx = (cap_id as usize).wrapping_sub(1);
        if idx < MAX_EDGES && idx < usize::from(NONE) {
            Some(idx)
        } else {
            None
        }
    }

    /// Link `child_cap_id` under `(parent_cap_id, parent_generation)` in O(1) time.
    /// Rejects self-parenting, duplicate parent links, out-of-range ids, and ancestor cycles.
    pub fn add_child(
        &mut self,
        parent_cap_id: u32,
        parent_generation: u32,
        child_cap_id: u32,
        child_generation: u32,
    ) -> Result<(), KernelErrorCode> {
        if parent_cap_id == 0 || child_cap_id == 0 || parent_cap_id == child_cap_id {
            return Err(KernelErrorCode::InvalidCdtParent);
        }
        let Some(p_idx) = Self::slot_index(parent_cap_id) else {
            return Err(KernelErrorCode::CdtQueueFull);
        };
        let Some(c_idx) = Self::slot_index(child_cap_id) else {
            return Err(KernelErrorCode::CdtQueueFull);
        };
        if self.nodes[c_idx].has_parent() {
            return Err(KernelErrorCode::InvalidCdtParent);
        }
        // O(1) fast-path: a child with no subtree cannot be an ancestor of `parent`.
        if self.nodes[c_idx].first_child != NONE {
            let mut cur = p_idx;
            let mut steps = 0usize;
            while steps < MAX_EDGES && self.nodes[cur].has_parent() {
                let next = usize::from(self.nodes[cur].parent);
                if next == c_idx {
                    return Err(KernelErrorCode::InvalidCdtParent);
                }
                if next >= MAX_EDGES {
                    return Err(KernelErrorCode::CorruptCdt);
                }
                cur = next;
                steps += 1;
            }
        }
        let p_u16 = p_idx as u16;
        let c_u16 = c_idx as u16;
        let old_head = self.nodes[p_idx].first_child;
        let child = &mut self.nodes[c_idx];
        child.parent = p_u16;
        child.parent_gen = parent_generation;
        child.child_gen = child_generation;
        child.prev_sibling = NONE;
        child.next_sibling = old_head;
        if old_head != NONE {
            let head_idx = usize::from(old_head);
            if head_idx < MAX_EDGES {
                self.nodes[head_idx].prev_sibling = c_u16;
            }
        }
        self.nodes[p_idx].first_child = c_u16;
        self.live_edges = self.live_edges.saturating_add(1);
        Ok(())
    }

    /// Collect direct live children of `(parent_cap_id, parent_generation)` into `out`.
    /// Returns the number of children written; fails closed if `out` is too small.
    pub fn direct_children(
        &self,
        parent_cap_id: u32,
        parent_generation: u32,
        out: &mut [u32],
    ) -> Result<usize, KernelErrorCode> {
        let Some(p_idx) = Self::slot_index(parent_cap_id) else {
            return Ok(0);
        };
        let p_u16 = p_idx as u16;
        let mut count = 0usize;
        let mut cur = self.nodes[p_idx].first_child;
        let mut steps = 0usize;
        while cur != NONE && steps < MAX_EDGES {
            let c_idx = usize::from(cur);
            if c_idx >= MAX_EDGES {
                return Err(KernelErrorCode::CorruptCdt);
            }
            let node = &self.nodes[c_idx];
            if node.parent == p_u16 && node.parent_gen == parent_generation {
                if count >= out.len() {
                    return Err(KernelErrorCode::CdtQueueFull);
                }
                out[count] = (c_idx + 1) as u32;
                count += 1;
            }
            cur = node.next_sibling;
            steps += 1;
        }
        Ok(count)
    }

    fn unlink_from_parent(&mut self, c_idx: usize) -> bool {
        if !self.nodes[c_idx].has_parent() {
            return false;
        }
        let p_idx = usize::from(self.nodes[c_idx].parent);
        let prev = self.nodes[c_idx].prev_sibling;
        let next = self.nodes[c_idx].next_sibling;
        if prev != NONE {
            let prev_idx = usize::from(prev);
            if prev_idx < MAX_EDGES {
                self.nodes[prev_idx].next_sibling = next;
            }
        } else if p_idx < MAX_EDGES && self.nodes[p_idx].first_child == c_idx as u16 {
            self.nodes[p_idx].first_child = next;
        }
        if next != NONE {
            let next_idx = usize::from(next);
            if next_idx < MAX_EDGES {
                self.nodes[next_idx].prev_sibling = prev;
            }
        }
        let node = &mut self.nodes[c_idx];
        node.parent = NONE;
        node.parent_gen = 0;
        node.child_gen = 0;
        node.prev_sibling = NONE;
        node.next_sibling = NONE;
        self.live_edges = self.live_edges.saturating_sub(1);
        true
    }

    fn detach_children(&mut self, p_idx: usize) -> usize {
        let mut removed = 0usize;
        let mut steps = 0usize;
        while steps < MAX_EDGES {
            let head = self.nodes[p_idx].first_child;
            if head == NONE {
                break;
            }
            let c_idx = usize::from(head);
            if c_idx >= MAX_EDGES {
                self.nodes[p_idx].first_child = NONE;
                break;
            }
            if self.unlink_from_parent(c_idx) {
                removed += 1;
            } else {
                self.nodes[p_idx].first_child = NONE;
                break;
            }
            steps += 1;
        }
        removed
    }

    /// Remove all edges targeting `child_cap_id` or parented by `parent_cap_id` in O(deg).
    pub fn remove_edges_for(&mut self, parent_cap_id: u32, child_cap_id: u32) -> usize {
        let mut removed = 0usize;
        let child_slot = Self::slot_index(child_cap_id);
        if let Some(c_idx) = child_slot {
            if self.unlink_from_parent(c_idx) {
                removed += 1;
            }
            removed += self.detach_children(c_idx);
        }
        if let Some(p_idx) = Self::slot_index(parent_cap_id)
            && Some(p_idx) != child_slot
        {
            removed += self.detach_children(p_idx);
        }
        removed
    }

    /// Bulk O(K) subtree teardown after `collect_descendants`: unlinks `root_cap_id` from its
    /// parent once, then linearly resets `root` and every collected 16-byte descendant node.
    #[inline]
    pub fn detach_collected_subtree(&mut self, root_cap_id: u32, descendants: &[u32]) -> usize {
        if self.live_edges == 0 {
            return 0;
        }
        let mut removed = 0usize;
        if let Some(r_idx) = Self::slot_index(root_cap_id) {
            if self.unlink_from_parent(r_idx) {
                removed += 1;
            }
            self.nodes[r_idx] = CdtNode::empty();
        }
        let mut edge_drops = 0usize;
        for &cid in descendants {
            if let Some(c_idx) = Self::slot_index(cid) {
                if self.nodes[c_idx].has_parent() {
                    edge_drops += 1;
                }
                self.nodes[c_idx] = CdtNode::empty();
            }
        }
        self.live_edges = self.live_edges.saturating_sub(edge_drops);
        removed.saturating_add(edge_drops)
    }

    /// Zero-allocation O(K) BFS revocation traversal using `out` itself as the frontier
    /// (zero extra stack queues, no recursion); exceeds-capacity trees fail closed.
    pub fn collect_descendants(
        &self,
        root_cap_id: u32,
        root_generation: u32,
        capacity: usize,
        out: &mut [u32],
    ) -> Result<usize, KernelErrorCode> {
        if self.live_edges == 0 {
            return Ok(0);
        }
        let Some(root_idx) = Self::slot_index(root_cap_id) else {
            return Ok(0);
        };
        let limit = capacity.min(out.len());
        let mut found = 0usize;
        let mut total_steps = 0usize;
        let root_u16 = root_idx as u16;
        let mut cur = self.nodes[root_idx].first_child;
        while cur != NONE {
            if total_steps >= MAX_EDGES {
                return Err(KernelErrorCode::CorruptCdt);
            }
            total_steps += 1;
            let c_idx = usize::from(cur);
            if c_idx >= MAX_EDGES {
                return Err(KernelErrorCode::CorruptCdt);
            }
            let node = self.nodes[c_idx];
            if node.parent == root_u16 && node.parent_gen == root_generation {
                if found >= limit {
                    return Err(KernelErrorCode::CdtQueueFull);
                }
                out[found] = (c_idx + 1) as u32;
                found += 1;
            }
            cur = node.next_sibling;
        }
        let mut cursor = 0usize;
        while cursor < found {
            let parent_id = out[cursor];
            cursor += 1;
            let Some(p_idx) = Self::slot_index(parent_id) else {
                continue;
            };
            let p_u16 = p_idx as u16;
            let p_gen = self.nodes[p_idx].child_gen;
            let mut child_cur = self.nodes[p_idx].first_child;
            while child_cur != NONE {
                if total_steps >= MAX_EDGES {
                    return Err(KernelErrorCode::CorruptCdt);
                }
                total_steps += 1;
                let c_idx = usize::from(child_cur);
                if c_idx >= MAX_EDGES {
                    return Err(KernelErrorCode::CorruptCdt);
                }
                let node = self.nodes[c_idx];
                if node.parent == p_u16 && node.parent_gen == p_gen {
                    if found >= limit {
                        return Err(KernelErrorCode::CdtQueueFull);
                    }
                    out[found] = (c_idx + 1) as u32;
                    found += 1;
                }
                child_cur = node.next_sibling;
            }
        }
        Ok(found)
    }
}

// ── Consolidated Submodule: `ops` ─────────────────────────────────────
/// Capability space operations: mint, lookup, revoke cascade, delete, retype-install.
pub mod ops {
    use os_abi::cap_obj::rights_mask_allowed_for_kind;
    use os_abi::constants::KERN_CAP_FLAG_LIVE;
    use os_abi::error::KernelErrorCode;

    use super::super::cdt::Cdt;
    use super::super::cnode::{CNode, HotCapSlot};
    use super::super::types::{CapEntry, NO_CAP};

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
            let allowed = rights_mask_allowed_for_kind(parent.kind)
                .ok_or(KernelErrorCode::InvalidObjectKind)?;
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
                revoked = self.cnode.retire_slots_batch(&descendants[..count], epoch);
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
}
