//! Scoped idempotency, authoritative `PLAN_LIFECYCLE_FSM` phase tracking, and disconnect
//! receipt reconciliation ledger (`OperationReceiptLedger<32>`, `#![no_std]`, 0 heap).
//!
//! Enforces `CONSOLE_ARCHITECTURE.md` §4.2:
//! - Scoped strictly by `(principal_id, domain_id, operation_id, idempotency_key)`.
//! - Same key + same canonical `plan_digest` shares one execution and returns the existing receipt.
//! - Same key + different `plan_digest` fails closed (`InvalidRequest`).
//! - Receipt IDs NEVER confer authorization; lookup checks caller `principal_id`.

use os_abi::error::KernelErrorCode;
use os_abi::operation_abi::{PLAN_LIFECYCLE_FSM, PlanLifecyclePhase};

pub use crate::target_receipt::{
    MAX_RECEIPT_TARGETS, TargetOutcome, TargetReceiptMask, TargetTransition,
};

/// Scoped idempotency key isolating retries by principal and operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IdempotencyScopeKey {
    pub principal_id: u32,
    pub domain_id: u16,
    pub operation_id: u32,
    pub idempotency_key: u64,
}

/// Authoritative structured execution receipt (never acts as a capability token).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub receipt_id: u64,
    pub key: IdempotencyScopeKey,
    pub req_seq: u32,
    pub plan_digest: [u8; 32],
    pub phase: PlanLifecyclePhase,
    pub target_new_generation: u32,
    pub consumed_budget: u64,
    pub failure_stage: u16,
    pub last_update_tick: u64,
    pub dedup_expires_tick: u64,
    pub targets: TargetReceiptMask,
}

impl ExecutionReceipt {
    const fn empty() -> Self {
        Self {
            receipt_id: 0,
            key: IdempotencyScopeKey {
                principal_id: 0,
                domain_id: 0,
                operation_id: 0,
                idempotency_key: 0,
            },
            req_seq: 0,
            plan_digest: [0; 32],
            phase: PlanLifecyclePhase::Draft,
            target_new_generation: 0,
            consumed_budget: 0,
            failure_stage: 0,
            last_update_tick: 0,
            dedup_expires_tick: 0,
            targets: TargetReceiptMask::empty(),
        }
    }
}

/// Outcome of attempting to register an idempotent execution intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerRegisterOutcome {
    /// Newly registered intent (`receipt_id`, initial phase).
    Created(ExecutionReceipt),
    /// Existing active/completed intent with identical `(scope, plan_digest)` — share execution.
    ReplayedExisting(ExecutionReceipt),
}

/// Fixed-capacity zero-heap operation receipt & idempotency ledger (`CAP <= 64`).
#[derive(Debug, Clone)]
pub struct OperationReceiptLedger<const CAP: usize = 32> {
    occupied_mask: u64,
    next_receipt_id: u64,
    entries: [ExecutionReceipt; CAP],
}

impl<const CAP: usize> Default for OperationReceiptLedger<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> OperationReceiptLedger<CAP> {
    pub const ZERO: Self = Self {
        occupied_mask: 0,
        next_receipt_id: 0,
        entries: [const { ExecutionReceipt::empty() }; CAP],
    };

    pub fn init_zeroed(&mut self) {
        self.next_receipt_id = 1;
    }

    #[must_use]
    pub const fn new() -> Self {
        assert!(CAP > 0 && CAP <= 64);
        Self {
            occupied_mask: 0,
            next_receipt_id: 1,
            entries: [const { ExecutionReceipt::empty() }; CAP],
        }
    }

    #[must_use]
    pub const fn count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    /// Zero-alloc visitor over active receipts in ascending slot order (`audit.tail`).
    pub fn for_each_active<F: FnMut(&ExecutionReceipt) -> bool>(&self, mut f: F) {
        let mut m = self.occupied_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if !f(&self.entries[idx]) {
                break;
            }
        }
    }

    fn find_by_key(&self, key: IdempotencyScopeKey) -> Option<usize> {
        let mut m = self.occupied_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.entries[idx].key == key {
                return Some(idx);
            }
        }
        None
    }

    fn find_by_id(&self, receipt_id: u64) -> Option<usize> {
        let mut m = self.occupied_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            if self.entries[idx].receipt_id == receipt_id {
                return Some(idx);
            }
        }
        None
    }

    /// Compact zero-copy registration returning `(receipt_id, is_replayed)` without copying 112 B `ExecutionReceipt`.
    pub fn register_or_dedup_id(
        &mut self,
        key: IdempotencyScopeKey,
        req_seq: u32,
        plan_digest: [u8; 32],
        initial_phase: PlanLifecyclePhase,
        now_tick: u64,
        dedup_window_ticks: u64,
    ) -> Result<(u64, bool), KernelErrorCode> {
        let (idx, replayed) = self.register_or_dedup_slot(
            key,
            req_seq,
            plan_digest,
            initial_phase,
            now_tick,
            dedup_window_ticks,
        )?;
        Ok((self.entries[idx].receipt_id, replayed))
    }

    /// Atomically register or deduplicate a canonical plan intent.
    ///
    /// Rejects conflicting `plan_digest` under the same `(principal, domain, op, idempotency_key)`.
    pub fn register_or_dedup(
        &mut self,
        key: IdempotencyScopeKey,
        req_seq: u32,
        plan_digest: [u8; 32],
        initial_phase: PlanLifecyclePhase,
        now_tick: u64,
        dedup_window_ticks: u64,
    ) -> Result<LedgerRegisterOutcome, KernelErrorCode> {
        let (idx, replayed) = self.register_or_dedup_slot(
            key,
            req_seq,
            plan_digest,
            initial_phase,
            now_tick,
            dedup_window_ticks,
        )?;
        let rec = self.entries[idx];
        Ok(if replayed {
            LedgerRegisterOutcome::ReplayedExisting(rec)
        } else {
            LedgerRegisterOutcome::Created(rec)
        })
    }

    fn register_or_dedup_slot(
        &mut self,
        key: IdempotencyScopeKey,
        req_seq: u32,
        plan_digest: [u8; 32],
        initial_phase: PlanLifecyclePhase,
        now_tick: u64,
        dedup_window_ticks: u64,
    ) -> Result<(usize, bool), KernelErrorCode> {
        if key.principal_id == 0
            || key.domain_id == 0
            || key.operation_id == 0
            || key.idempotency_key == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if let Some(idx) = self.find_by_key(key) {
            let ex = &self.entries[idx];
            if now_tick <= ex.dedup_expires_tick {
                if ex.plan_digest != plan_digest {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                return Ok((idx, true));
            }
            // Expired dedup window: recycle slot only if terminal.
            if !PLAN_LIFECYCLE_FSM.is_terminal(ex.phase as u8) {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.occupied_mask &= !(1u64 << idx);
        }
        let valid_mask = os_abi::bitset_pool::valid_mask_u64(CAP);
        let free_bits = (!self.occupied_mask) & valid_mask;
        if free_bits == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free_bits.trailing_zeros() as usize;
        let rid = self.next_receipt_id;
        self.next_receipt_id = self.next_receipt_id.wrapping_add(1);
        let rec = ExecutionReceipt {
            receipt_id: rid,
            key,
            req_seq,
            plan_digest,
            phase: initial_phase,
            target_new_generation: 0,
            consumed_budget: 0,
            failure_stage: 0,
            last_update_tick: now_tick,
            dedup_expires_tick: now_tick.saturating_add(dedup_window_ticks.max(1)),
            targets: TargetReceiptMask::empty(),
        };
        self.entries[slot] = rec;
        self.occupied_mask |= 1u64 << slot;
        Ok((slot, false))
    }

    /// Advance a receipt's phase strictly through `PLAN_LIFECYCLE_FSM`.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn transition(
        &mut self,
        receipt_id: u64,
        next_phase: PlanLifecyclePhase,
        target_new_generation: u32,
        consumed_budget: u64,
        failure_stage: u16,
        now_tick: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let cur = self.entries[idx].phase;
        let _ = PLAN_LIFECYCLE_FSM.transition(cur as u8, next_phase as u8)?;
        let e = &mut self.entries[idx];
        e.phase = next_phase;
        if target_new_generation != 0 {
            e.target_new_generation = target_new_generation;
        }
        e.consumed_budget = e.consumed_budget.saturating_add(consumed_budget);
        e.failure_stage = failure_stage;
        e.last_update_tick = now_tick;
        Ok(*e)
    }

    /// Initialize bounded per-target tracking (`1..=16`) once before fanout dispatch begins.
    pub fn init_targets(
        &mut self,
        receipt_id: u64,
        target_count: u8,
        now_tick: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let e = &mut self.entries[idx];
        if e.targets.target_count != 0 || target_count == 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        e.targets = TargetReceiptMask::with_targets(target_count)?;
        e.last_update_tick = now_tick;
        Ok(*e)
    }

    /// Apply a monotonic per-target state transition (`VisibleCommitted` is strictly irreversible).
    pub fn record_target_transition(
        &mut self,
        receipt_id: u64,
        target_idx: u8,
        tr: TargetTransition,
        now_tick: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let e = &mut self.entries[idx];
        e.targets.apply(target_idx, tr)?;
        e.last_update_tick = now_tick;
        Ok(*e)
    }

    /// Reconcile an `UnknownIndeterminate` target into its settled outcome during recovery.
    pub fn reconcile_unknown_target(
        &mut self,
        receipt_id: u64,
        target_idx: u8,
        outcome: TargetOutcome,
        now_tick: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let e = &mut self.entries[idx];
        e.targets.reconcile_unknown(target_idx, outcome)?;
        e.last_update_tick = now_tick;
        Ok(*e)
    }

    /// Request cooperative cancellation strictly scoped to `caller_principal_id`.
    /// Never overwrites any target already in `visible_committed_mask`.
    pub fn request_cancel_for_principal(
        &mut self,
        caller_principal_id: u32,
        receipt_id: u64,
        now_tick: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.entries[idx].key.principal_id != caller_principal_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let cur = self.entries[idx].phase;
        let _ =
            PLAN_LIFECYCLE_FSM.transition(cur as u8, PlanLifecyclePhase::CancelRequested as u8)?;
        let e = &mut self.entries[idx];
        e.phase = PlanLifecyclePhase::CancelRequested;
        e.last_update_tick = now_tick;
        Ok(*e)
    }

    /// Reconcile a receipt strictly scoped to `caller_principal_id` (receipt ID grants NO access).
    pub fn query_for_principal(
        &self,
        caller_principal_id: u32,
        receipt_id: u64,
    ) -> Result<ExecutionReceipt, KernelErrorCode> {
        let idx = self
            .find_by_id(receipt_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let e = self.entries[idx];
        if e.key.principal_id != caller_principal_id {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(e)
    }

    /// Cancel all in-flight `AwaitApproval` / `Preview` entries for a terminated session principal.
    pub fn expire_pending_for_principal(&mut self, principal_id: u32, now_tick: u64) -> usize {
        let mut m = self.occupied_mask;
        let mut count = 0usize;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            let e = &mut self.entries[idx];
            if e.key.principal_id != principal_id {
                continue;
            }
            if matches!(
                e.phase,
                PlanLifecyclePhase::Preview | PlanLifecyclePhase::AwaitApproval
            ) {
                e.phase = PlanLifecyclePhase::Expired;
                e.last_update_tick = now_tick;
                count += 1;
            }
        }
        count
    }
}

// ── Consolidated Submodule: `dep_graph` ─────────────────────────────────────
/// Bounded Ring 1 strongly-typed dependency resolver (`DependencyGraph<32, 64>`, max depth 8).
///
/// Independent of wire nesting depth (`IDL_MAX_DEPTH = 4`). Deduplicates nodes by
/// `(ResourceKind, resource_id, generation, requirement_tag)`, verifies acyclicity and depth
/// bounds via Kahn topological sort (never truncates on overflow), and emits visibility-scoped
/// blocking paths so both humans and agents receive identical structured diagnostics.
pub mod dep_graph {
    use os_abi::constants::{DEP_GRAPH_MAX_DEPTH, DEP_GRAPH_MAX_EDGES, DEP_GRAPH_MAX_NODES};
    use os_abi::error::KernelErrorCode;
    use os_abi::operation_abi::{DependencyNodeState, ResourceKind};
    use os_abi::utf8::copy_fixed_utf8;

    /// One deduplicated dependency node in a bounded resolution graph.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DepNode {
        pub kind: ResourceKind,
        pub resource_id: u64,
        pub generation: u32,
        pub requirement_tag: u16,
        pub min_provider_version: u16,
        pub state: DependencyNodeState,
        pub optional: bool,
        pub caller_visible: bool,
        pub label: [u8; 32],
        pub label_len: u8,
    }

    impl DepNode {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                kind: ResourceKind::Unknown,
                resource_id: 0,
                generation: 0,
                requirement_tag: 0,
                min_provider_version: 1,
                state: DependencyNodeState::Unknown,
                optional: false,
                caller_visible: true,
                label: [0; 32],
                label_len: 0,
            }
        }

        #[must_use]
        pub fn new(
            kind: ResourceKind,
            resource_id: u64,
            generation: u32,
            requirement_tag: u16,
            state: DependencyNodeState,
            optional: bool,
            label: &str,
        ) -> Self {
            let (label_buf, label_len) = copy_fixed_utf8::<32>(label);
            Self {
                kind,
                resource_id,
                generation,
                requirement_tag,
                min_provider_version: 1,
                state,
                optional,
                caller_visible: true,
                label: label_buf,
                label_len,
            }
        }

        #[must_use]
        pub fn label_str(&self) -> &str {
            let end = usize::from(self.label_len).min(self.label.len());
            core::str::from_utf8(&self.label[..end]).unwrap_or("")
        }
    }

    /// Directed dependency edge (`dependent_idx` requires `dependency_idx`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DepEdge {
        pub from_idx: u8,
        pub to_idx: u8,
        pub required_interface_ver: u16,
        pub mandatory: bool,
    }

    /// Structured blocker entry emitted during resolution (redacted if `!caller_visible`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DepBlocker {
        pub node_idx: u8,
        pub kind: ResourceKind,
        pub state: DependencyNodeState,
        pub visible: bool,
        pub label: [u8; 32],
        pub label_len: u8,
    }

    impl DepBlocker {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                node_idx: 0,
                kind: ResourceKind::Unknown,
                state: DependencyNodeState::Unknown,
                visible: false,
                label: [0; 32],
                label_len: 0,
            }
        }

        #[must_use]
        pub fn label_str(&self) -> &str {
            let end = usize::from(self.label_len).min(self.label.len());
            core::str::from_utf8(&self.label[..end]).unwrap_or("")
        }
    }

    /// Outcome of validating & topologically resolving a [`DependencyGraph`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DependencyResolutionReport<const NODES: usize = DEP_GRAPH_MAX_NODES> {
        pub runnable: bool,
        pub max_depth_observed: u8,
        pub topo_len: usize,
        pub topo_order: [u8; NODES],
        pub blocker_count: usize,
        pub blockers: [DepBlocker; NODES],
        pub optional_degraded_count: usize,
    }

    /// Zero-heap bounded dependency DAG (`32` nodes, `64` edges, depth `<= 8`).
    #[derive(Debug, Clone)]
    pub struct DependencyGraph<
        const NODES: usize = DEP_GRAPH_MAX_NODES,
        const EDGES: usize = DEP_GRAPH_MAX_EDGES,
    > {
        nodes: [DepNode; NODES],
        node_count: usize,
        edges: [DepEdge; EDGES],
        edge_count: usize,
    }

    impl<const NODES: usize, const EDGES: usize> Default for DependencyGraph<NODES, EDGES> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const NODES: usize, const EDGES: usize> DependencyGraph<NODES, EDGES> {
        #[must_use]
        pub const fn new() -> Self {
            assert!(NODES > 0 && NODES <= 32);
            assert!(EDGES > 0 && EDGES <= 64);
            Self {
                nodes: [const { DepNode::empty() }; NODES],
                node_count: 0,
                edges: [const {
                    DepEdge {
                        from_idx: 0,
                        to_idx: 0,
                        required_interface_ver: 0,
                        mandatory: false,
                    }
                }; EDGES],
                edge_count: 0,
            }
        }

        #[must_use]
        pub const fn node_count(&self) -> usize {
            self.node_count
        }

        #[must_use]
        pub const fn edge_count(&self) -> usize {
            self.edge_count
        }

        /// Add or deduplicate a node by `(kind, resource_id, generation, requirement_tag)`.
        /// Rejects overflow without truncation.
        pub fn add_or_dedup_node(&mut self, node: DepNode) -> Result<u8, KernelErrorCode> {
            if node.kind == ResourceKind::Unknown || node.resource_id == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            for (i, ex) in self.nodes.iter().enumerate().take(self.node_count) {
                if ex.kind == node.kind
                    && ex.resource_id == node.resource_id
                    && ex.generation == node.generation
                    && ex.requirement_tag == node.requirement_tag
                {
                    return Ok(i as u8);
                }
            }
            if self.node_count >= NODES {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let idx = self.node_count;
            self.nodes[idx] = node;
            self.node_count += 1;
            Ok(idx as u8)
        }

        /// Add a directed dependency edge `from_idx -> to_idx` (fails closed on overflow or self-loop).
        pub fn add_edge(
            &mut self,
            from_idx: u8,
            to_idx: u8,
            required_interface_ver: u16,
            mandatory: bool,
        ) -> Result<(), KernelErrorCode> {
            if usize::from(from_idx) >= self.node_count
                || usize::from(to_idx) >= self.node_count
                || from_idx == to_idx
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.edge_count >= EDGES {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            self.edges[self.edge_count] = DepEdge {
                from_idx,
                to_idx,
                required_interface_ver,
                mandatory,
            };
            self.edge_count += 1;
            Ok(())
        }

        /// Resolve acyclicity, enforce `DEP_GRAPH_MAX_DEPTH = 8`, compute deterministic topological order,
        /// and report all visible blocking dependencies (optional blocked nodes degrade explicitly).
        pub fn resolve(&self) -> Result<DependencyResolutionReport<NODES>, KernelErrorCode> {
            if self.node_count == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut indegree = [0u16; NODES];
            for e in &self.edges[..self.edge_count] {
                let to = usize::from(e.to_idx);
                indegree[to] = indegree[to]
                    .checked_add(1)
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
            }

            let (topo_order, emitted, max_depth) = crate::kahn::kahn_topo_sort(
                self.node_count,
                indegree,
                DEP_GRAPH_MAX_DEPTH,
                |cur, emit| {
                    let cur_u8 = cur as u8;
                    for e in &self.edges[..self.edge_count] {
                        if e.from_idx == cur_u8 {
                            emit(usize::from(e.to_idx));
                        }
                    }
                },
            )?;

            let mut blockers = [const { DepBlocker::empty() }; NODES];
            let mut blocker_count = 0usize;
            let mut optional_degraded_count = 0usize;
            for &idx_u8 in topo_order.iter().take(emitted) {
                let n = &self.nodes[usize::from(idx_u8)];
                if n.state.is_blocking() {
                    if n.optional {
                        optional_degraded_count += 1;
                    } else {
                        let mut b = DepBlocker {
                            node_idx: idx_u8,
                            kind: if n.caller_visible {
                                n.kind
                            } else {
                                ResourceKind::Unknown
                            },
                            state: if n.caller_visible {
                                n.state
                            } else {
                                DependencyNodeState::Denied
                            },
                            visible: n.caller_visible,
                            label: [0; 32],
                            label_len: 0,
                        };
                        if n.caller_visible {
                            b.label = n.label;
                            b.label_len = n.label_len;
                        } else {
                            let (hbuf, hlen) = copy_fixed_utf8::<32>("<hidden-dependency>");
                            b.label = hbuf;
                            b.label_len = hlen;
                        }
                        blockers[blocker_count] = b;
                        blocker_count += 1;
                    }
                }
            }

            Ok(DependencyResolutionReport {
                runnable: blocker_count == 0,
                max_depth_observed: max_depth,
                topo_len: emitted,
                topo_order,
                blocker_count,
                blockers,
                optional_degraded_count,
            })
        }
    }
}

// ── Consolidated Submodule: `target_receipt` ─────────────────────────────────────
/// Zero-heap per-target monotonic receipt bitmask (`TargetReceiptMask`, `#![no_std]`, 0 unsafe).
///
/// Tracks `<= 16` fanout targets inside [`crate::ExecutionReceipt`] without a parallel ledger:
/// - `NotSent -> Reserved -> {VisibleCommitted | UnknownIndeterminate | Failed | Cancelled}`
/// - `UnknownIndeterminate -> Reconciled({VisibleCommitted | Failed | Cancelled})`
/// - `VisibleCommitted` is strictly absorbing: late cancel or retry NEVER overwrites it.
pub mod target_receipt {
    use os_abi::bitset_pool::valid_mask_u64;
    use os_abi::error::KernelErrorCode;

    /// Maximum bounded per-target tracking capacity inside a single execution receipt.
    pub const MAX_RECEIPT_TARGETS: usize = 16;

    /// Monotonic per-target state transition recorded inside [`TargetReceiptMask`].
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TargetTransition {
        Reserved = 1,
        VisibleCommitted = 2,
        UnknownIndeterminate = 3,
        Failed = 4,
        Cancelled = 5,
    }

    /// Settled outcome when reconciling a previously `UnknownIndeterminate` target.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TargetOutcome {
        VisibleCommitted = 1,
        Failed = 2,
        Cancelled = 3,
    }

    /// Zero-heap per-target monotonic receipt bitmask (`<= 16` targets).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct TargetReceiptMask {
        pub target_count: u8,
        pub reserved_mask: u16,
        pub visible_committed_mask: u16,
        pub unknown_mask: u16,
        pub reconciled_mask: u16,
        pub failed_mask: u16,
        pub cancelled_mask: u16,
    }

    impl TargetReceiptMask {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                target_count: 0,
                reserved_mask: 0,
                visible_committed_mask: 0,
                unknown_mask: 0,
                reconciled_mask: 0,
                failed_mask: 0,
                cancelled_mask: 0,
            }
        }

        pub const fn with_targets(target_count: u8) -> Result<Self, KernelErrorCode> {
            if (target_count as usize) > MAX_RECEIPT_TARGETS {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut s = Self::empty();
            s.target_count = target_count;
            Ok(s)
        }

        #[inline]
        #[must_use]
        pub const fn target_mask(&self) -> u16 {
            valid_mask_u64(self.target_count as usize) as u16
        }

        #[inline]
        const fn bit_for(&self, target_idx: u8) -> Result<u16, KernelErrorCode> {
            if target_idx >= self.target_count {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(1u16 << target_idx)
        }

        #[inline]
        #[must_use]
        pub const fn settled_mask(&self) -> u16 {
            self.visible_committed_mask | self.failed_mask | self.cancelled_mask
        }

        /// Targets still eligible for per-target retry/reconciliation (`!(visible_committed | failed)`).
        #[inline]
        #[must_use]
        pub const fn retryable_mask(&self) -> u16 {
            self.target_mask() & !(self.visible_committed_mask | self.failed_mask)
        }

        /// Returns `true` when at least one target is visibly committed or indeterminate,
        /// forbidding any blind whole-group re-execution.
        #[inline]
        #[must_use]
        pub const fn forbids_blind_whole_group_retry(&self) -> bool {
            (self.visible_committed_mask | self.unknown_mask) != 0
        }

        #[inline]
        #[must_use]
        pub const fn is_all_settled(&self) -> bool {
            let vm = self.target_mask();
            vm != 0 && (self.settled_mask() & vm) == vm && self.unknown_mask == 0
        }

        #[inline]
        #[must_use]
        pub const fn is_visible_committed(&self, target_idx: u8) -> bool {
            target_idx < self.target_count
                && (self.visible_committed_mask & (1u16 << target_idx)) != 0
        }

        /// Monotonic transition `NotSent -> Reserved -> {VisibleCommitted | Unknown | Failed | Cancelled}`.
        pub fn apply(
            &mut self,
            target_idx: u8,
            tr: TargetTransition,
        ) -> Result<(), KernelErrorCode> {
            let bit = self.bit_for(target_idx)?;
            if (self.settled_mask() & bit) != 0 {
                return Err(KernelErrorCode::InvalidRequest);
            }
            match tr {
                TargetTransition::Reserved => {
                    if ((self.reserved_mask | self.unknown_mask) & bit) != 0 {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    self.reserved_mask |= bit;
                }
                TargetTransition::VisibleCommitted => {
                    if (self.reserved_mask & bit) == 0 || (self.unknown_mask & bit) != 0 {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    self.visible_committed_mask |= bit;
                }
                TargetTransition::UnknownIndeterminate => {
                    if (self.reserved_mask & bit) == 0 || (self.unknown_mask & bit) != 0 {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    self.unknown_mask |= bit;
                }
                TargetTransition::Failed => {
                    if (self.reserved_mask & bit) == 0 || (self.unknown_mask & bit) != 0 {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    self.failed_mask |= bit;
                }
                TargetTransition::Cancelled => {
                    if (self.reserved_mask & bit) == 0 || (self.unknown_mask & bit) != 0 {
                        return Err(KernelErrorCode::InvalidRequest);
                    }
                    self.cancelled_mask |= bit;
                }
            }
            Ok(())
        }

        /// Reconcile an `UnknownIndeterminate` target into a final settled outcome.
        pub fn reconcile_unknown(
            &mut self,
            target_idx: u8,
            outcome: TargetOutcome,
        ) -> Result<(), KernelErrorCode> {
            let bit = self.bit_for(target_idx)?;
            if (self.unknown_mask & bit) == 0 || (self.settled_mask() & bit) != 0 {
                return Err(KernelErrorCode::InvalidRequest);
            }
            self.unknown_mask &= !bit;
            self.reconciled_mask |= bit;
            match outcome {
                TargetOutcome::VisibleCommitted => self.visible_committed_mask |= bit,
                TargetOutcome::Failed => self.failed_mask |= bit,
                TargetOutcome::Cancelled => self.cancelled_mask |= bit,
            }
            Ok(())
        }
    }
}
