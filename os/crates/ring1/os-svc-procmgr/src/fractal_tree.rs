//! Fractal parent-child process tree & deterministic post-order reclamation coordinator.

use os_abi::error::KernelErrorCode;
use os_abi::op_dag::LifecycleFailureReason;
use os_abi::operation_abi::ProcessRealm;

pub const FRACTAL_MAX_DEPTH: u8 = 4;

/// High-level semantic role of a node inside [`FractalProcessTree`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FractalProcRole {
    #[default]
    ControlRoot = 0,
    SystemDaemon = 1,
    DriverHost = 2,
    DesktopShell = 3,
    SystemConsole = 4,
    WindowedApp = 5,
    BackgroundWorker = 6,
}

/// Monotonic lifecycle state of a managed process node.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FractalProcState {
    #[default]
    Absent = 0,
    Starting = 1,
    Ready = 2,
    Running = 3,
    Draining = 4,
    Exited = 5,
    Faulted = 6,
    Quarantined = 7,
    Reaped = 8,
}

/// One node in the fixed-capacity Ring 1 fractal process hierarchy (`.bss`-safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FractalProcNode {
    pub active: bool,
    pub depth: u8,
    pub realm: u8,
    pub role: FractalProcRole,
    pub state: FractalProcState,
    pub slot_idx: u16,
    pub pid: u16,
    pub parent_pid: u16,
    pub exit_reason: LifecycleFailureReason,
    pub generation: u32,
    pub parent_gen: u32,
    pub child_mask: u32,
    pub quota_pages: u32,
    pub committed_pages: u32,
}

impl FractalProcNode {
    pub const EMPTY: Self = Self {
        active: false,
        depth: 0,
        realm: 0,
        role: FractalProcRole::ControlRoot,
        state: FractalProcState::Absent,
        slot_idx: 0,
        pid: 0,
        parent_pid: 0,
        exit_reason: LifecycleFailureReason::NormalExit,
        generation: 0,
        parent_gen: 0,
        child_mask: 0,
        quota_pages: 0,
        committed_pages: 0,
    };

    #[inline]
    #[must_use]
    pub const fn is_live(&self) -> bool {
        self.active
            && matches!(
                self.state,
                FractalProcState::Starting
                    | FractalProcState::Ready
                    | FractalProcState::Running
                    | FractalProcState::Draining
            )
    }
}

/// One ordered teardown action emitted by [`FractalProcessTree::plan_subtree_teardown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TeardownEntry {
    pub node_idx: u8,
    pub slot_idx: u16,
    pub pid: u16,
    pub parent_pid: u16,
    pub generation: u32,
    pub role: FractalProcRole,
    pub reason: LifecycleFailureReason,
}

impl TeardownEntry {
    pub const EMPTY: Self = Self {
        node_idx: 0,
        slot_idx: 0,
        pid: 0,
        parent_pid: 0,
        generation: 0,
        role: FractalProcRole::ControlRoot,
        reason: LifecycleFailureReason::NormalExit,
    };
}

/// Bounded children-first teardown batch (no heap allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TeardownPlan<const N: usize = 16> {
    pub entries: [TeardownEntry; N],
    pub count: usize,
}

impl<const N: usize> TeardownPlan<N> {
    pub const EMPTY: Self = Self {
        entries: [TeardownEntry::EMPTY; N],
        count: 0,
    };

    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[TeardownEntry] {
        &self.entries[..self.count.min(N)]
    }
}

/// Zero-heap Ring 1 fractal parent-child process tree (`1 <= N <= 32`, `.bss`-safe).
#[derive(Debug, Clone)]
pub struct FractalProcessTree<const N: usize = 16> {
    nodes: [FractalProcNode; N],
    spawns_total: u64,
    reaps_total: u64,
    orphans_reaped: u64,
    quarantined_total: u64,
}

impl<const N: usize> Default for FractalProcessTree<N> {
    fn default() -> Self {
        Self::ZERO
    }
}

impl<const N: usize> FractalProcessTree<N> {
    pub const ZERO: Self = {
        assert!(N > 0 && N <= 32);
        Self {
            nodes: [FractalProcNode::EMPTY; N],
            spawns_total: 0,
            reaps_total: 0,
            orphans_reaped: 0,
            quarantined_total: 0,
        }
    };
    #[must_use]
    pub const fn stats(&self) -> (u64, u64, u64, u64) {
        (
            self.spawns_total,
            self.reaps_total,
            self.orphans_reaped,
            self.quarantined_total,
        )
    }
    #[cfg_attr(target_os = "none", inline(never))]
    fn index_of(&self, pid: u16) -> Option<usize> {
        (pid != 0).then(|| self.nodes.iter().position(|n| n.active && n.pid == pid))?
    }
    #[must_use]
    pub fn find_by_pid(&self, pid: u16) -> Option<(usize, &FractalProcNode)> {
        self.index_of(pid).map(|i| (i, &self.nodes[i]))
    }
    #[must_use]
    pub fn parent_pid_of(&self, pid: u16) -> u16 {
        self.index_of(pid).map_or(0, |i| self.nodes[i].parent_pid)
    }
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.nodes.iter().filter(|n| n.is_live()).count()
    }

    fn alloc_node(&mut self, node: FractalProcNode) -> Result<usize, KernelErrorCode> {
        let idx = self
            .nodes
            .iter()
            .position(|n| !n.active)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        self.nodes[idx] = node;
        self.spawns_total = self.spawns_total.saturating_add(1);
        Ok(idx)
    }

    /// Register the unique depth-0 Ring 1 `GovernanceControl` root (`SYSD.ELF`).
    pub fn register_root(
        &mut self,
        slot_idx: u16,
        pid: u16,
        generation: u32,
        quota_pages: u32,
    ) -> Result<usize, KernelErrorCode> {
        if pid == 0 || generation == 0 || quota_pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.index_of(pid).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        self.alloc_node(FractalProcNode {
            active: true,
            depth: 0,
            realm: ProcessRealm::GovernanceControl as u8,
            role: FractalProcRole::ControlRoot,
            state: FractalProcState::Running,
            slot_idx,
            pid,
            generation,
            quota_pages,
            ..FractalProcNode::EMPTY
        })
    }

    /// Spawn a fractal child node under `(parent_pid, parent_gen)` with strict anti-escalation
    /// and monotonic quota attenuation (`child.quota_pages <= parent.quota_pages`).
    // ALLOW_REASON: zero-alloc bare-metal process registration takes scalar identity & quota fields.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_child(
        &mut self,
        parent_pid: u16,
        parent_gen: u32,
        slot_idx: u16,
        pid: u16,
        generation: u32,
        realm: ProcessRealm,
        role: FractalProcRole,
        quota_pages: u32,
    ) -> Result<usize, KernelErrorCode> {
        if pid == 0 || generation == 0 || quota_pages == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.index_of(pid).is_some() {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let p_idx = self
            .index_of(parent_pid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let p = &self.nodes[p_idx];
        if !p.is_live() || (parent_gen != 0 && p.generation != parent_gen) {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if p.depth >= FRACTAL_MAX_DEPTH {
            return Err(KernelErrorCode::Overrun);
        }
        if quota_pages > p.quota_pages {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        let parent_r2 = p.realm == ProcessRealm::UserSession as u8
            || p.realm == ProcessRealm::UserApplication as u8;
        if (parent_r2 && !realm.is_ring2_user())
            || realm == ProcessRealm::KernelCore
            || role == FractalProcRole::ControlRoot
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let (p_depth, p_gen) = (p.depth, p.generation);
        let c_idx = self.alloc_node(FractalProcNode {
            active: true,
            depth: p_depth + 1,
            realm: realm as u8,
            role,
            state: FractalProcState::Starting,
            slot_idx,
            pid,
            parent_pid,
            generation,
            parent_gen: p_gen,
            quota_pages,
            ..FractalProcNode::EMPTY
        })?;
        self.nodes[p_idx].child_mask |= 1u32 << c_idx;
        Ok(c_idx)
    }

    /// Transition `Starting -> Running` after generation-verified readiness.
    pub fn mark_running(&mut self, pid: u16, generation: u32) -> Result<(), KernelErrorCode> {
        let idx = self
            .index_of(pid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let n = &mut self.nodes[idx];
        if n.generation != generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if !matches!(
            n.state,
            FractalProcState::Starting | FractalProcState::Ready
        ) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        n.state = FractalProcState::Running;
        Ok(())
    }

    /// Plan deterministic children-first (deepest-depth first) teardown for `target_pid`'s subtree.
    #[must_use]
    pub fn plan_subtree_teardown(
        &self,
        target_pid: u16,
        reason: LifecycleFailureReason,
    ) -> TeardownPlan<N> {
        let mut plan = TeardownPlan::<N>::EMPTY;
        let Some(root_idx) = self.index_of(target_pid) else {
            return plan;
        };
        let mut visited = 1u32 << root_idx;
        let mut frontier = visited;
        for _ in 0..=FRACTAL_MAX_DEPTH {
            if frontier == 0 {
                break;
            }
            let mut next = 0u32;
            let mut m = frontier;
            while m != 0 {
                let idx = m.trailing_zeros() as usize;
                m &= m - 1;
                if idx < N && self.nodes[idx].active {
                    next |= self.nodes[idx].child_mask & !visited;
                }
            }
            visited |= next;
            frontier = next;
        }
        for d in (0..=FRACTAL_MAX_DEPTH).rev() {
            let mut m = visited;
            while m != 0 {
                let idx = m.trailing_zeros() as usize;
                m &= m - 1;
                if idx < N && self.nodes[idx].active && self.nodes[idx].depth == d && plan.count < N
                {
                    let n = &self.nodes[idx];
                    plan.entries[plan.count] = TeardownEntry {
                        node_idx: idx as u8,
                        slot_idx: n.slot_idx,
                        pid: n.pid,
                        parent_pid: n.parent_pid,
                        generation: n.generation,
                        role: n.role,
                        reason: if idx == root_idx {
                            reason
                        } else {
                            LifecycleFailureReason::ParentCascadeExit
                        },
                    };
                    plan.count += 1;
                }
            }
        }
        plan
    }

    /// Commit completion of reaping `(pid, generation)` (clears parent child bit & frees node).
    pub fn commit_reaped(
        &mut self,
        pid: u16,
        generation: u32,
        reap_ok: bool,
        reason: LifecycleFailureReason,
    ) -> Result<(), KernelErrorCode> {
        let idx = self
            .index_of(pid)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let (node_gen, parent_pid) = (self.nodes[idx].generation, self.nodes[idx].parent_pid);
        if generation != 0 && node_gen != generation {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        if !reap_ok {
            self.nodes[idx].state = FractalProcState::Quarantined;
            self.nodes[idx].exit_reason = LifecycleFailureReason::ReapFailedQuarantine;
            self.quarantined_total = self.quarantined_total.saturating_add(1);
            return Ok(());
        }
        if let Some(p_idx) = self.index_of(parent_pid) {
            self.nodes[p_idx].child_mask &= !(1u32 << idx);
        }
        self.nodes[idx] = FractalProcNode {
            exit_reason: reason,
            ..FractalProcNode::EMPTY
        };
        self.reaps_total = self.reaps_total.saturating_add(1);
        Ok(())
    }

    fn is_orphan_at(&self, i: usize) -> bool {
        let n = &self.nodes[i];
        n.active
            && n.depth > 0
            && n.is_live()
            && !self.index_of(n.parent_pid).is_some_and(|pi| {
                self.nodes[pi].is_live() && self.nodes[pi].generation == n.parent_gen
            })
    }

    /// Pop one live non-root orphan `(slot_idx, pid)` whose parent is no longer live (0 stack buffer).
    #[must_use]
    pub fn find_next_orphan(&mut self) -> Option<(u16, u16)> {
        for i in 0..N {
            if self.is_orphan_at(i) && self.nodes[i].state != FractalProcState::Draining {
                self.nodes[i].state = FractalProcState::Draining;
                self.orphans_reaped = self.orphans_reaped.saturating_add(1);
                return Some((self.nodes[i].slot_idx, self.nodes[i].pid));
            }
        }
        None
    }

    /// Scan for any non-root live node whose parent is missing/dead and emit an orphan reap plan.
    pub fn collect_orphans(&mut self) -> TeardownPlan<N> {
        let mut plan = TeardownPlan::<N>::EMPTY;
        for idx in 0..N {
            if self.is_orphan_at(idx) && plan.count < N {
                let n = &self.nodes[idx];
                plan.entries[plan.count] = TeardownEntry {
                    node_idx: idx as u8,
                    slot_idx: n.slot_idx,
                    pid: n.pid,
                    parent_pid: n.parent_pid,
                    generation: n.generation,
                    role: n.role,
                    reason: LifecycleFailureReason::OrphanReaped,
                };
                plan.count += 1;
                self.orphans_reaped = self.orphans_reaped.saturating_add(1);
            }
        }
        plan
    }
}

// ── Consolidated Submodule: `loop_engine` ─────────────────────────────────────
/// Standardized 6-stage Ring 1 Process Manager Execution Loop (`ProcMgrLoop`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, bounded per-tick work quanta).
pub mod loop_engine {
    use os_abi::async_abi::{AsyncCqe, AsyncSqe};
    use os_abi::codec::read_u32_le;
    use os_abi::constants::{ABI_FAULT_MAGIC, ABI_VERSION, SVC_MAX_PROCMGR_ACTIONS};
    use os_abi::error::KernelErrorCode;
    use os_abi::ipc::FaultFrame;
    use os_abi::procmgr_abi::{DomainTeardownHookPort, HeartbeatFrame, ProcControlPort};
    use os_abi::upcall_abi::UpcallRing;

    use crate::async_sched::AsyncTaskScheduler;
    use crate::manager::{ReconcileDirective, SystemProcManager};
    use os_abi::circuit_breaker::CircuitState;

    /// Non-blocking inputs drained at the start of one `ProcMgrLoop::step_tick` pass.
    #[derive(Debug, Clone, Copy)]
    pub struct ProcMgrTickInput<'a> {
        pub now_tick: u64,
        pub heartbeats: &'a [HeartbeatFrame],
        pub faults: &'a [(u32, FaultFrame)],
        pub async_cqes: &'a [AsyncCqe],
    }

    /// Telemetry summary produced by one bounded `ProcMgrLoop` reconciliation tick.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ProcMgrLoopStats {
        pub ticks_executed: u64,
        pub upcalls_ingested: usize,
        pub heartbeats_ingested: usize,
        pub faults_processed: usize,
        pub dependents_cascaded: usize,
        pub liveness_timeouts_faulted: usize,
        pub spawns_dispatched: usize,
        pub teardowns_dispatched: usize,
        pub async_cqes_processed: usize,
        pub async_sqes_staged: usize,
        pub circuits_tripped_open: usize,
        pub ready_units: usize,
        pub should_park: bool,
    }

    /// Ring 1 Process Manager level-triggered reconciliation loop (`P0..=P5`).
    #[derive(Debug, Clone, Copy, Default)]
    pub struct ProcMgrLoop {
        ticks_executed: u64,
    }

    impl ProcMgrLoop {
        #[must_use]
        pub const fn new() -> Self {
            Self { ticks_executed: 0 }
        }

        #[must_use]
        pub const fn ticks_executed(&self) -> u64 {
            self.ticks_executed
        }

        /// Record one live Ring 1 watchdog supervisor heartbeat tick.
        pub fn record_watchdog_tick(&mut self) {
            self.ticks_executed = self.ticks_executed.saturating_add(1);
        }

        /// Execute bounded Stages `P0..=P5` connecting upcall draining, heartbeats, cascading faults,
        /// teardown directives, channel-bound spawning, and Ring 1 cooperative async SQE/CQE pumping.
        // ALLOW_REASON: Explicit zero-alloc borrowed subsystems avoid wrapper boilerplate on the Ring 1 loop.
        #[allow(clippy::too_many_arguments)]
        pub fn step_tick<
            const N: usize,
            const UPCALL_CAP: usize,
            const ASYNC_TASKS: usize,
            C: ProcControlPort,
            H: DomainTeardownHookPort,
        >(
            &mut self,
            mgr: &mut SystemProcManager<N>,
            ctrl: &mut C,
            hook: &mut H,
            upcalls: Option<&mut UpcallRing<UPCALL_CAP>>,
            mut async_pump: Option<(&mut AsyncTaskScheduler<ASYNC_TASKS>, &mut [AsyncSqe])>,
            input: &ProcMgrTickInput<'_>,
        ) -> Result<ProcMgrLoopStats, KernelErrorCode> {
            self.ticks_executed = self.ticks_executed.saturating_add(1);
            let mut stats = ProcMgrLoopStats {
                ticks_executed: self.ticks_executed,
                ..ProcMgrLoopStats::default()
            };

            // P0: Drain Ring 0 upcalls, HeartbeatFrame, FaultFrame, and Ring 0 AsyncCqe completions.
            if let Some(ring) = upcalls {
                stats.upcalls_ingested = mgr.ingest_upcalls(ring, ctrl, hook, input.now_tick);
            }
            for hb in input.heartbeats.iter().take(SVC_MAX_PROCMGR_ACTIONS) {
                if mgr.ingest_heartbeat(hb).is_ok() {
                    stats.heartbeats_ingested += 1;
                }
            }
            for &(domain_id, ref fault) in input.faults.iter().take(SVC_MAX_PROCMGR_ACTIONS) {
                if let Ok(out) = mgr.handle_fault(domain_id, fault, ctrl, hook, input.now_tick) {
                    stats.faults_processed += 1;
                    stats.dependents_cascaded += out.cascaded_dependents;
                    if out.circuit_state == CircuitState::Open {
                        stats.circuits_tripped_open += 1;
                    }
                    if let Some((sched, _)) = async_pump.as_mut() {
                        let _ = sched.cancel_domain(domain_id);
                    }
                }
            }
            if let Some((sched, _)) = async_pump.as_mut()
                && !input.async_cqes.is_empty()
            {
                stats.async_cqes_processed = sched.on_cqe_batch(input.async_cqes);
            }

            // P1: Convert heartbeat liveness timeouts (Running + Starting) into synthetic faults.
            let mut timed_out = mgr.scan_liveness_timeouts(input.now_tick);
            let mut budget = SVC_MAX_PROCMGR_ACTIONS;
            while timed_out != 0 && budget > 0 {
                let slot = timed_out.trailing_zeros() as usize;
                timed_out &= timed_out - 1;
                budget -= 1;
                if let Some(u) = mgr.unit(slot) {
                    let dom_id = u.domain_id;
                    let mut timeout_fault = FaultFrame {
                        magic: ABI_FAULT_MAGIC,
                        abi_version: ABI_VERSION,
                        fault_code: KernelErrorCode::Overrun.as_u16(),
                        faulting_tcb_id: u.unit_id,
                        reserved0: 0,
                        flags: 0,
                        faulting_badge: u64::from(dom_id),
                        addr_or_detail_hash: input.now_tick,
                        policy_epoch: u64::from(u.spawn_req.policy_epoch),
                        reserved1: [0; 20],
                        crc32c: 0,
                    };
                    let wire = timeout_fault.to_le_bytes();
                    timeout_fault.crc32c = read_u32_le(&wire, 60);
                    if let Ok(out) =
                        mgr.handle_fault(dom_id, &timeout_fault, ctrl, hook, input.now_tick)
                    {
                        stats.liveness_timeouts_faulted += 1;
                        stats.dependents_cascaded += out.cascaded_dependents;
                        if out.circuit_state == CircuitState::Open {
                            stats.circuits_tripped_open += 1;
                        }
                        if let Some((sched, _)) = async_pump.as_mut() {
                            let _ = sched.cancel_domain(dom_id);
                        }
                    }
                }
            }

            // P2..P4: Evaluate O(1) BitDependencyDag readiness, teardowns & circuit breaker.
            let mut scan = mgr.occupied_mask();
            let mut action_budget = SVC_MAX_PROCMGR_ACTIONS;
            while scan != 0 && action_budget > 0 {
                let slot = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                match mgr.evaluate_slot(slot, input.now_tick) {
                    ReconcileDirective::Teardown => {
                        let dom_id = mgr.unit(slot).map_or(0, |u| u.domain_id);
                        if mgr.reconcile_teardown(slot, ctrl, hook).is_ok() {
                            stats.teardowns_dispatched += 1;
                            action_budget -= 1;
                            if dom_id != 0
                                && let Some((sched, _)) = async_pump.as_mut()
                            {
                                let _ = sched.cancel_domain(dom_id);
                            }
                        }
                    }
                    ReconcileDirective::Spawn | ReconcileDirective::Restart
                        if mgr
                            .reconcile_spawn(slot, ctrl, None, input.now_tick)
                            .is_ok() =>
                    {
                        stats.spawns_dispatched += 1;
                        action_budget -= 1;
                    }
                    _ => {}
                }
            }

            // P5: Stage batched Ring 1 async SQEs (incl. Ring 0 epoch cancels) and publish park advisory.
            if let Some((sched, sqe_out)) = async_pump {
                stats.async_sqes_staged = sched.stage_sqe_batch(sqe_out);
            }
            stats.ready_units = mgr.ready_mask().count_ones() as usize;
            stats.should_park = stats.upcalls_ingested == 0
                && stats.faults_processed == 0
                && stats.liveness_timeouts_faulted == 0
                && stats.spawns_dispatched == 0
                && stats.teardowns_dispatched == 0
                && stats.async_cqes_processed == 0
                && stats.async_sqes_staged == 0;
            Ok(stats)
        }
    }
}

// ── Consolidated Submodule: `unit_types` ─────────────────────────────────────
/// Ring 1 SystemProcManager unit specification and cold runtime state types (`#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap).
pub mod unit_types {
    use os_abi::bitset_pool::GenHandle;
    use os_abi::circuit_breaker::{CircuitBreakerCell, CircuitBreakerPolicy};
    use os_abi::constants::SVC_DEFAULT_HEARTBEAT_TIMEOUT_TICKS;
    use os_abi::procmgr_abi::{ManagedUnitKind, ProcSpawnRequest};
    use os_abi::service_channel::{ServiceChannelDesc, ServiceState};

    /// Declarative registration specification for one managed Ring 1 service or isolated driver unit.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ManagedUnitSpec {
        pub unit_id: u32,
        pub unit_kind: ManagedUnitKind,
        pub domain_id: u32,
        pub service_id: u32,
        pub dep_mask: u64,
        pub heartbeat_timeout_ticks: u64,
        pub spec_fingerprint: u64,
        pub spawn_req: ProcSpawnRequest,
        pub circuit_policy: CircuitBreakerPolicy,
        pub default_channel: Option<ServiceChannelDesc>,
    }

    /// Level-triggered reconciliation directive emitted for a managed slot.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ReconcileDirective {
        None,
        WaitingDeps,
        CircuitOpen,
        Spawn,
        Restart,
        Teardown,
        Quarantined,
    }

    /// Cold metadata for one managed Ring 1 unit slot (`0` heap).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ManagedUnitState {
        pub occupied: bool,
        pub unit_id: u32,
        pub unit_kind: ManagedUnitKind,
        pub domain_id: u32,
        pub service_id: u32,
        pub spec_generation: u32,
        pub observed_generation: u32,
        pub spawned_epoch: u32,
        pub spawned_tick: u64,
        pub last_spec_fingerprint: u64,
        pub proc_handle: Option<GenHandle>,
        pub bound_channel: Option<ServiceChannelDesc>,
        pub service_state: ServiceState,
        pub circuit: CircuitBreakerCell,
        pub circuit_policy: CircuitBreakerPolicy,
        pub heartbeat_timeout_ticks: u64,
        pub last_heartbeat_tick: u64,
        pub spawn_req: ProcSpawnRequest,
        pub restart_count: u32,
        pub last_fault_code: u16,
    }

    impl ManagedUnitState {
        pub(crate) const fn empty() -> Self {
            Self {
                occupied: false,
                unit_id: 0,
                unit_kind: ManagedUnitKind(0),
                domain_id: 0,
                service_id: 0,
                spec_generation: 0,
                observed_generation: 0,
                spawned_epoch: 0,
                spawned_tick: 0,
                last_spec_fingerprint: 0,
                proc_handle: None,
                bound_channel: None,
                service_state: ServiceState::Unregistered,
                circuit: CircuitBreakerCell::new(),
                circuit_policy: CircuitBreakerPolicy::STANDARD,
                heartbeat_timeout_ticks: SVC_DEFAULT_HEARTBEAT_TIMEOUT_TICKS,
                last_heartbeat_tick: 0,
                spawn_req: ProcSpawnRequest::empty(),
                restart_count: 0,
                last_fault_code: 0,
            }
        }
    }
}
