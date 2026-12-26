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
