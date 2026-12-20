//! Phase 5 Agent Runtime: `L3..L0` orthogonal degradation, provenance-tracked memory cascade
//! revocation, and H1–H12 system hygiene reconciler.

use std::collections::BTreeMap;

use os_abi::error::KernelErrorCode;

/// Orthogonal 4-tier degradation: AI model outage degrades cleanly to L0 without ever blocking
/// human workflows, storage durability, or deterministic system governance.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DegradationLevel {
    L0ModelFreeSafeMode = 0,
    L1DeterministicRuleOnly = 1,
    L2SupervisedAgent = 2,
    L3FullAutonomousBounded = 3,
}

/// Typed inputs governing orthogonal `L3..L0` degradation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DegradationSignals {
    pub model_reachable: bool,
    pub audit_healthy: bool,
    pub policy_trusted: bool,
    pub human_override_safe_mode: bool,
}

impl DegradationLevel {
    #[must_use]
    pub const fn compute(signals: DegradationSignals) -> Self {
        if signals.human_override_safe_mode || !signals.audit_healthy || !signals.policy_trusted {
            return Self::L0ModelFreeSafeMode;
        }
        if !signals.model_reachable {
            return Self::L1DeterministicRuleOnly;
        }
        Self::L3FullAutonomousBounded
    }

    #[must_use]
    pub const fn allows_human_ops(self) -> bool {
        true
    }

    #[must_use]
    pub const fn allows_autonomous_agent_writes(self) -> bool {
        matches!(self, Self::L3FullAutonomousBounded)
    }
}

/// Memory record tagged with immutable cryptographic provenance (`source_id`, `derived_from`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryEntry {
    pub entry_id: u64,
    pub source_id: u64,
    pub derived_from: Option<u64>,
    pub content_digest: [u8; 32],
    pub revoked: bool,
}

/// Provenance-tracked agent memory store supporting cascade revocation of tainted sources.
#[derive(Debug, Clone, Default)]
pub struct ProvenanceMemoryStore {
    entries: BTreeMap<u64, MemoryEntry>,
}

impl ProvenanceMemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, entry: MemoryEntry) -> Result<(), KernelErrorCode> {
        if entry.entry_id == 0 || entry.source_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if let Some(parent_id) = entry.derived_from {
            let Some(parent) = self.entries.get(&parent_id) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if parent.revoked {
                return Err(KernelErrorCode::PermissionDenied);
            }
        }
        self.entries.insert(entry.entry_id, entry);
        Ok(())
    }

    /// Cascade-revoke all entries originating from `source_id` AND every transitively derived entry.
    pub fn revoke_by_source(&mut self, source_id: u64) -> usize {
        let mut revoked_now = 0usize;
        for entry in self.entries.values_mut() {
            if !entry.revoked && entry.source_id == source_id {
                entry.revoked = true;
                revoked_now += 1;
            }
        }
        // Fixed-point propagation to all transitively derived memories.
        loop {
            let mut newly_tainted = Vec::new();
            for (&id, entry) in &self.entries {
                if !entry.revoked
                    && let Some(parent_id) = entry.derived_from
                    && self.entries.get(&parent_id).is_some_and(|p| p.revoked)
                {
                    newly_tainted.push(id);
                }
            }
            if newly_tainted.is_empty() {
                break;
            }
            for id in newly_tainted {
                if let Some(e) = self.entries.get_mut(&id) {
                    e.revoked = true;
                    revoked_now += 1;
                }
            }
        }
        revoked_now
    }

    #[must_use]
    pub fn is_live(&self, entry_id: u64) -> bool {
        self.entries.get(&entry_id).is_some_and(|e| !e.revoked)
    }
}

/// Zero-heap flat SoA provenance graph (`1 <= N <= 64`) for hot Ring 2 agent memory revocation
/// with O(N) bitmask cascade propagation and zero `BTreeMap`/`Vec` allocations.
#[derive(Debug, Clone)]
pub struct FlatProvenanceGraph<const N: usize = 64> {
    live_mask: u64,
    revoked_mask: u64,
    entry_ids: [u64; N],
    source_ids: [u64; N],
    parent_slots: [u16; N],
    digests: [[u8; 32]; N],
}

impl<const N: usize> Default for FlatProvenanceGraph<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FlatProvenanceGraph<N> {
    const NO_PARENT: u16 = u16::MAX;

    #[must_use]
    pub const fn new() -> Self {
        assert!(N > 0 && N <= 64);
        Self {
            live_mask: 0,
            revoked_mask: 0,
            entry_ids: [0u64; N],
            source_ids: [0u64; N],
            parent_slots: [Self::NO_PARENT; N],
            digests: [[0u8; 32]; N],
        }
    }

    fn find_slot(&self, entry_id: u64) -> Option<usize> {
        let mut mask = self.live_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.entry_ids[idx] == entry_id {
                return Some(idx);
            }
        }
        None
    }

    pub fn insert(
        &mut self,
        entry_id: u64,
        source_id: u64,
        derived_from: Option<u64>,
        digest: [u8; 32],
    ) -> Result<u16, KernelErrorCode> {
        if entry_id == 0 || source_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let parent_slot = if let Some(pid) = derived_from {
            let Some(p_idx) = self.find_slot(pid) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if (self.revoked_mask & (1u64 << p_idx)) != 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            p_idx as u16
        } else {
            Self::NO_PARENT
        };
        let full = os_abi::bitset_pool::valid_mask_u64(N);
        let free = (!self.live_mask) & full;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = free.trailing_zeros() as usize;
        self.live_mask |= 1u64 << idx;
        self.revoked_mask &= !(1u64 << idx);
        self.entry_ids[idx] = entry_id;
        self.source_ids[idx] = source_id;
        self.parent_slots[idx] = parent_slot;
        self.digests[idx] = digest;
        Ok(idx as u16)
    }

    /// Zero-allocation bitmask cascade revocation of `source_id` and all transitive descendants.
    pub fn revoke_by_source(&mut self, source_id: u64) -> usize {
        let mut newly = 0u64;
        let mut scan = self.live_mask & !self.revoked_mask;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.source_ids[idx] == source_id {
                newly |= 1u64 << idx;
            }
        }
        self.revoked_mask |= newly;
        let mut total = newly.count_ones() as usize;
        while newly != 0 {
            let mut next_wave = 0u64;
            let mut rem = self.live_mask & !self.revoked_mask;
            while rem != 0 {
                let idx = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                let p = self.parent_slots[idx];
                if p != Self::NO_PARENT && (self.revoked_mask & (1u64 << p)) != 0 {
                    next_wave |= 1u64 << idx;
                }
            }
            self.revoked_mask |= next_wave;
            total += next_wave.count_ones() as usize;
            newly = next_wave;
        }
        total
    }

    #[inline]
    #[must_use]
    pub fn is_live(&self, entry_id: u64) -> bool {
        self.find_slot(entry_id)
            .is_some_and(|idx| (self.revoked_mask & (1u64 << idx)) == 0)
    }
}

/// Closed H1–H12 native OS hygiene invariant identifiers.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HygieneCheckId {
    H1ZeroAmbientSecrets = 1,
    H2OrphanedExtentsZero = 2,
    H3AuditRingWithinWatermark = 3,
    H4CapRevocationEpochsAligned = 4,
    H5NoStaleTempCaches = 5,
    H6PkgSharedRefsConsistent = 6,
    H7IommuDefaultDenyActive = 7,
    H8NoUnackedIrqLeaks = 8,
    H9BudgetConservationHolds = 9,
    H10RescueSlotVerified = 10,
    H11TrustedPathActive = 11,
    H12ProvenanceGraphAcyclic = 12,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HygieneReport {
    pub passed: usize,
    pub failed: Vec<HygieneCheckId>,
}

/// Deterministic H1–H12 system hygiene reconciler running in L0/L1 without LLM dependency.
#[derive(Debug, Clone, Copy, Default)]
pub struct HygieneReconciler;

impl HygieneReconciler {
    pub const ALL_CHECKS: [HygieneCheckId; 12] = [
        HygieneCheckId::H1ZeroAmbientSecrets,
        HygieneCheckId::H2OrphanedExtentsZero,
        HygieneCheckId::H3AuditRingWithinWatermark,
        HygieneCheckId::H4CapRevocationEpochsAligned,
        HygieneCheckId::H5NoStaleTempCaches,
        HygieneCheckId::H6PkgSharedRefsConsistent,
        HygieneCheckId::H7IommuDefaultDenyActive,
        HygieneCheckId::H8NoUnackedIrqLeaks,
        HygieneCheckId::H9BudgetConservationHolds,
        HygieneCheckId::H10RescueSlotVerified,
        HygieneCheckId::H11TrustedPathActive,
        HygieneCheckId::H12ProvenanceGraphAcyclic,
    ];

    #[must_use]
    pub fn evaluate(predicate: impl Fn(HygieneCheckId) -> bool) -> HygieneReport {
        let mut passed = 0usize;
        let mut failed = Vec::new();
        for check in Self::ALL_CHECKS {
            if predicate(check) {
                passed += 1;
            } else {
                failed.push(check);
            }
        }
        HygieneReport { passed, failed }
    }
}
