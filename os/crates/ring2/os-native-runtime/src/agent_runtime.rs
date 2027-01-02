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

// ── Consolidated Submodule: `trusted_ui` ─────────────────────────────────────
/// Trusted Path anti-enter-trap approval dialog, Focus-Free parallel edit locks, and
/// zero-heap fixed-ring GOP rescue frontend (`trusted_ui`).
pub mod trusted_ui {
    use os_abi::FocusLeaseTable;
    use os_abi::error::KernelErrorCode;
    use os_abi::fixed_ring::FixedRing;
    use os_abi::rescue_port::{RESCUE_MAX_FRAME_BYTES, RescueTransportPort};

    /// Minimum human deliberation window (600 ms) rejecting accidental Enter/Space keystrokes.
    pub const ANTI_ENTER_TRAP_COOLDOWN_MS: u64 = 600;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ApprovalGesture {
        /// Accidental/ambient keyboard Enter or Space while typing in another window — ALWAYS rejected.
        AccidentalEnterOrSpace,
        /// Explicit non-auto-focused Trusted Path button/hotkey gesture bound to exact summary digest.
        ExplicitTrustedConfirm([u8; 32]),
        /// Explicit human rejection.
        ExplicitDeny,
    }

    /// Trusted Path approval dialog enforcing anti-enter-trap and digest binding.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TrustedApprovalDialog {
        pub approval_id: u64,
        pub shown_at_ms: u64,
        pub summary_digest: [u8; 32],
        pub decided: Option<bool>,
    }

    impl TrustedApprovalDialog {
        #[must_use]
        pub const fn present(approval_id: u64, shown_at_ms: u64, summary_digest: [u8; 32]) -> Self {
            Self {
                approval_id,
                shown_at_ms,
                summary_digest,
                decided: None,
            }
        }

        /// Evaluate a human input gesture against anti-enter-trap cooldown & immutable digest binding.
        pub fn handle_gesture(
            &mut self,
            now_ms: u64,
            gesture: ApprovalGesture,
        ) -> Result<bool, KernelErrorCode> {
            if self.decided.is_some() {
                return Err(KernelErrorCode::ApprovalConsumed);
            }
            match gesture {
                ApprovalGesture::AccidentalEnterOrSpace => Err(KernelErrorCode::PermissionDenied),
                ApprovalGesture::ExplicitDeny => {
                    self.decided = Some(false);
                    Ok(false)
                }
                ApprovalGesture::ExplicitTrustedConfirm(digest) => {
                    if now_ms.saturating_sub(self.shown_at_ms) < ANTI_ENTER_TRAP_COOLDOWN_MS {
                        return Err(KernelErrorCode::PermissionDenied);
                    }
                    if !os_abi::crypto::ct_eq(&digest, &self.summary_digest) {
                        return Err(KernelErrorCode::IdentityMismatch);
                    }
                    self.decided = Some(true);
                    Ok(true)
                }
            }
        }
    }

    /// Focus-Free workspace delegating to zero-alloc Ring 1 `FocusLeaseTable`.
    #[derive(Debug, Clone, Default)]
    pub struct FocusFreeWorkspace {
        leases: FocusLeaseTable<32>,
    }

    impl FocusFreeWorkspace {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        pub fn set_human_focus(&mut self, window_id: u32) {
            self.leases.set_human_focus(window_id);
        }

        #[must_use]
        pub const fn human_focused_window(&self) -> Option<u32> {
            self.leases.human_focused_window()
        }

        /// Acquire a background agent edit lease on `object_id` WITHOUT touching `human_focused_window`.
        pub fn acquire_background_agent_edit(
            &mut self,
            agent_id: u32,
            object_id: u64,
        ) -> Result<(), KernelErrorCode> {
            self.leases
                .acquire_background_agent_edit(agent_id, object_id)
        }

        pub fn release_background_agent_edit(&mut self, agent_id: u32, object_id: u64) {
            self.leases
                .release_background_agent_edit(agent_id, object_id);
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct RescueFrameSlot {
        buf: [u8; RESCUE_MAX_FRAME_BYTES],
        len: u16,
    }

    impl RescueFrameSlot {
        const fn empty() -> Self {
            Self {
                buf: [0u8; RESCUE_MAX_FRAME_BYTES],
                len: 0,
            }
        }
    }

    /// Zero-heap fixed-capacity rescue frame ring (`CAP` power of two) backed by `os_abi::FixedRing`.
    #[derive(Debug, Clone)]
    struct FixedFrameRing<const CAP: usize> {
        ring: FixedRing<RescueFrameSlot, CAP>,
    }

    impl<const CAP: usize> Default for FixedFrameRing<CAP> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const CAP: usize> FixedFrameRing<CAP> {
        const fn new() -> Self {
            Self {
                ring: FixedRing::new_filled(RescueFrameSlot::empty()),
            }
        }

        fn push(&mut self, frame: &[u8]) -> Result<(), KernelErrorCode> {
            if frame.is_empty() || frame.len() > RESCUE_MAX_FRAME_BYTES {
                return Err(KernelErrorCode::InvalidLength);
            }
            let mut slot = RescueFrameSlot::empty();
            slot.buf[..frame.len()].copy_from_slice(frame);
            slot.len = frame.len() as u16;
            self.ring.push(slot)
        }

        fn pop_into(&mut self, out: &mut [u8]) -> Result<Option<usize>, KernelErrorCode> {
            let Some(front) = self.ring.peek() else {
                return Ok(None);
            };
            let len = usize::from(front.len);
            if len > out.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            let Some(slot) = self.ring.pop() else {
                return Ok(None);
            };
            out[..len].copy_from_slice(&slot.buf[..len]);
            Ok(Some(len))
        }
    }

    /// UEFI GOP rescue frontend adapter implementing arch-neutral `RescueTransportPort` (0 heap on I/O).
    #[derive(Debug, Default)]
    pub struct GopRescueTransport {
        framebuffer_width: u32,
        framebuffer_height: u32,
        inbound: FixedFrameRing<4>,
        outbound: FixedFrameRing<4>,
    }

    impl GopRescueTransport {
        #[must_use]
        pub const fn new(width: u32, height: u32) -> Self {
            Self {
                framebuffer_width: width,
                framebuffer_height: height,
                inbound: FixedFrameRing::new(),
                outbound: FixedFrameRing::new(),
            }
        }

        #[must_use]
        pub const fn resolution(&self) -> (u32, u32) {
            (self.framebuffer_width, self.framebuffer_height)
        }

        pub fn enqueue_user_frame(&mut self, encoded_frame: &[u8]) {
            let _ = self.inbound.push(encoded_frame);
        }

        pub fn dequeue_rendered_reply_into(
            &mut self,
            out: &mut [u8],
        ) -> Result<Option<usize>, KernelErrorCode> {
            self.outbound.pop_into(out)
        }

        pub fn dequeue_rendered_reply(&mut self) -> Option<Vec<u8>> {
            let mut tmp = [0u8; RESCUE_MAX_FRAME_BYTES];
            let n = self.outbound.pop_into(&mut tmp).ok()??;
            Some(tmp[..n].to_vec())
        }
    }

    impl RescueTransportPort for GopRescueTransport {
        type Error = KernelErrorCode;

        fn write_frame(&mut self, encoded_frame: &[u8]) -> Result<(), Self::Error> {
            self.outbound.push(encoded_frame)
        }

        fn read_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, Self::Error> {
            self.inbound.pop_into(out)
        }

        fn flush(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `task_ir` ─────────────────────────────────────
/// 8-dimensional `TaskSystemView`, 6-layer bounded Operation IR, `StateByReference`, and `TestReportDiff`.
pub mod task_ir {
    use os_abi::error::KernelErrorCode;
    use os_abi::native_bus::{ObjectId, ObjectVersion};

    /// Monotonic 6-layer bounded execution IR preventing unverified jumps straight to execution.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum OperationIrLayer {
        Intent = 1,
        CapabilityCheck = 2,
        Plan = 3,
        Approval = 4,
        Execute = 5,
        Verify = 6,
    }

    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TaskStatus {
        Pending = 0,
        Running = 1,
        WaitingApproval = 2,
        Completed = 3,
        Failed = 4,
        RolledBack = 5,
    }

    /// Pass state by immutable object reference + version rather than copying bulk blobs into prompts.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StateObjectRef {
        pub object_id: ObjectId,
        pub version: ObjectVersion,
        pub content_digest: [u8; 32],
    }

    /// Structured diff between baseline and candidate test runs (avoids noisy raw terminal logs).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TestReportDiff {
        pub total_tests: u32,
        pub newly_passing: u32,
        pub newly_failing: u32,
        pub unchanged_failing: u32,
        pub evidence_digest: [u8; 32],
    }

    impl TestReportDiff {
        #[must_use]
        pub const fn has_regressions(&self) -> bool {
            self.newly_failing > 0
        }
    }

    /// First-class 8-dimension kernel/runtime task metadata visible to both Human & AI Agent subjects.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TaskSystemView {
        pub task_id: u64,
        pub owner_principal_id: u32,
        pub status: TaskStatus,
        pub layer: OperationIrLayer,
        pub budget_bytes_used: u64,
        pub policy_epoch: u64,
        pub target_refs: Vec<StateObjectRef>,
        pub evidence_hash: [u8; 32],
        pub rollback_handle: Option<u64>,
    }

    impl TaskSystemView {
        #[must_use]
        pub fn new(task_id: u64, owner_principal_id: u32, policy_epoch: u64) -> Self {
            Self {
                task_id,
                owner_principal_id,
                status: TaskStatus::Pending,
                layer: OperationIrLayer::Intent,
                budget_bytes_used: 0,
                policy_epoch,
                target_refs: Vec::new(),
                evidence_hash: [0u8; 32],
                rollback_handle: None,
            }
        }

        /// Enforce strict step-by-step monotonic advancement across the 6 Operation IR layers.
        pub fn advance_layer(&mut self, next: OperationIrLayer) -> Result<(), KernelErrorCode> {
            let cur = self.layer as u8;
            let tgt = next as u8;
            if tgt != cur + 1 {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.layer = next;
            self.status = match next {
                OperationIrLayer::Approval => TaskStatus::WaitingApproval,
                OperationIrLayer::Verify => TaskStatus::Completed,
                _ => TaskStatus::Running,
            };
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `idl_sdk` ─────────────────────────────────────
/// Native OS IDL & capability-minimal declarative `AppManifest` (zero ambient FS/network).
pub mod idl_sdk {
    use os_abi::constants::{KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, SVC_TIER_T1_REVERSIBLE};
    use os_abi::error::KernelErrorCode;

    /// Single explicit capability requested by an installed native application.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AppCapabilityDecl {
        pub domain_id: u16,
        pub uri_prefix: String,
        pub rights_mask: u32,
        pub max_tier: u8,
    }

    /// Declarative zero-ambient native app manifest (zero shell/PTY, zero ambient network).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AppManifest {
        pub app_id: String,
        pub version: String,
        pub requires_network_egress: bool,
        pub allow_subprocesses: bool,
        pub capabilities: Vec<AppCapabilityDecl>,
        pub declared_native_ops: Vec<u32>,
    }

    impl AppManifest {
        /// Fail-closed manifest verification enforcing Zero-PTY and explicit non-empty capability scopes.
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.app_id.trim().is_empty()
                || self.version.trim().is_empty()
                || self.capabilities.is_empty()
                || self.declared_native_ops.is_empty()
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.allow_subprocesses {
                return Err(KernelErrorCode::PermissionDenied);
            }
            for cap in &self.capabilities {
                if cap.domain_id == 0
                    || cap.uri_prefix.trim().is_empty()
                    || cap.uri_prefix.contains("..")
                    || cap.rights_mask == 0
                {
                    return Err(KernelErrorCode::InvalidPolicy);
                }
            }
            Ok(())
        }

        #[must_use]
        pub fn grants_uri(&self, uri: &str, required_rights: u32) -> bool {
            self.capabilities.iter().any(|c| {
                uri.starts_with(&c.uri_prefix)
                    && (c.rights_mask & required_rights) == required_rights
            })
        }
    }

    /// Reference native app manifest (Photo Album): strictly scoped to `kern.storage://photos`,
    /// zero network egress, zero ambient filesystem access, zero MCP dependency.
    #[must_use]
    pub fn photo_album_reference_manifest() -> AppManifest {
        AppManifest {
            app_id: "org.nativeos.photo_album".to_owned(),
            version: "1.0.0".to_owned(),
            requires_network_egress: false,
            allow_subprocesses: false,
            capabilities: vec![
                AppCapabilityDecl {
                    domain_id: os_abi::constants::DOMAIN_STORAGE,
                    uri_prefix: "kern.storage://photos/library".to_owned(),
                    rights_mask: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
                    max_tier: SVC_TIER_T1_REVERSIBLE,
                },
                AppCapabilityDecl {
                    domain_id: os_abi::constants::DOMAIN_STORAGE,
                    uri_prefix: "kern.storage://photos/thumbnails".to_owned(),
                    rights_mask: KERN_CAP_RIGHT_READ | KERN_CAP_RIGHT_WRITE,
                    max_tier: SVC_TIER_T1_REVERSIBLE,
                },
            ],
            declared_native_ops: vec![
                os_abi::constants::OP_STORAGE_LIST,
                os_abi::constants::OP_STORAGE_OPEN,
                os_abi::constants::OP_STORAGE_READ,
                os_abi::constants::OP_STORAGE_WRITE_NEW_VERSION,
            ],
        }
    }
}
