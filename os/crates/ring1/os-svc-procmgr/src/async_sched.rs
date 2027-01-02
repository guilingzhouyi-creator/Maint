//! Ring 1 Cooperative Asynchronous Task Scheduler (`AsyncTaskScheduler<TASKS>`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation, DOD SoA layout:
//! - 3-level O(1) priority bitmaps (`InteractiveForeground`, `ControlPlane`, `BackgroundBatch`)
//! - `BitDependencyDag<TASKS>` DAG readiness + Kahn acyclicity
//! - `CancelEpoch` cascading subtree & domain cancellation
//! - Foreground latency protection with bounded background anti-starvation stride
//! - Zero-syscall batch SQE staging and CQE wakeup propagation

use os_abi::async_abi::{
    ASYNC_CQE_FLAG_CANCELLED, ASYNC_SQE_FLAG_CANCEL_ON_EPOCH, ASYNC_SQE_FLAG_DOORBELL_COALESCE,
    AsyncCqe, AsyncPriorityClass, AsyncSqe,
};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

use crate::async_sched_types::PendingCancel;
pub use crate::async_sched_types::{AsyncSchedStats, AsyncTaskSpec};
use crate::dag::BitDependencyDag;

const FG_STREAK_LIMIT: u8 = os_abi::constants::SVC_ASYNC_FG_STREAK_LIMIT;

/// Fixed-capacity Ring 1 cooperative async task scheduler (`1 <= TASKS <= 64`, 0 alloc).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct AsyncTaskScheduler<const TASKS: usize = 64> {
    occupied_mask: u64,
    ready_masks: [u64; 3],
    waiting_mask: u64,
    completed_mask: u64,
    domains: [u32; TASKS],
    task_tokens: [u64; TASKS],
    cancel_epochs: [u32; TASKS],
    budget_tokens: [u32; TASKS],
    target_cap_slots: [u32; TASKS],
    target_cap_gens: [u32; TASKS],
    priorities: [u8; TASKS],
    event_kinds: [u16; TASKS],
    deadlines: [u64; TASKS],
    arg2s: [u64; TASKS],
    pending_cancels: [PendingCancel; TASKS],
    cancel_head: u8,
    cancel_tail: u8,
    cancel_len: u8,
    dep_dag: BitDependencyDag<TASKS>,
    rr_cursor: [u8; 3],
    fg_streak: u8,
    total_spawned: u64,
    total_completed: u64,
    total_cancelled: u64,
    total_failed: u64,
    sqe_batches_staged: u64,
    cqe_wakeups: u64,
}

impl<const TASKS: usize> Default for AsyncTaskScheduler<TASKS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const TASKS: usize> AsyncTaskScheduler<TASKS> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(TASKS > 0 && TASKS <= 64);
        Self {
            occupied_mask: 0,
            ready_masks: [0u64; 3],
            waiting_mask: 0,
            completed_mask: 0,
            domains: [0u32; TASKS],
            task_tokens: [0u64; TASKS],
            cancel_epochs: [0u32; TASKS],
            budget_tokens: [0u32; TASKS],
            target_cap_slots: [0u32; TASKS],
            target_cap_gens: [0u32; TASKS],
            priorities: [0u8; TASKS],
            event_kinds: [0u16; TASKS],
            deadlines: [0u64; TASKS],
            arg2s: [0u64; TASKS],
            pending_cancels: [PendingCancel::EMPTY; TASKS],
            cancel_head: 0,
            cancel_tail: 0,
            cancel_len: 0,
            dep_dag: BitDependencyDag::new(),
            rr_cursor: [0u8; 3],
            fg_streak: 0,
            total_spawned: 0,
            total_completed: 0,
            total_cancelled: 0,
            total_failed: 0,
            sqe_batches_staged: 0,
            cqe_wakeups: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn pending_cancel_count(&self) -> usize {
        self.cancel_len as usize
    }

    #[inline(always)]
    fn push_pending_cancel(&mut self, pc: PendingCancel) {
        let tail = usize::from(self.cancel_tail);
        self.pending_cancels[tail] = pc;
        let next_tail = if tail + 1 == TASKS { 0 } else { tail + 1 };
        self.cancel_tail = next_tail as u8;
        if usize::from(self.cancel_len) == TASKS {
            self.cancel_head = next_tail as u8;
        } else {
            self.cancel_len += 1;
        }
    }

    #[inline(always)]
    fn pop_pending_cancel(&mut self) -> Option<PendingCancel> {
        if self.cancel_len == 0 {
            return None;
        }
        let head = usize::from(self.cancel_head);
        let item = self.pending_cancels[head];
        self.cancel_head = if head + 1 == TASKS { 0 } else { head + 1 } as u8;
        self.cancel_len -= 1;
        Some(item)
    }

    /// Spawn a cooperative async task enforcing budget > 0, valid open event kind, and acyclic DAG.
    #[inline]
    pub fn spawn_task(&mut self, spec: AsyncTaskSpec) -> Result<usize, KernelErrorCode> {
        if spec.domain_id == 0
            || spec.task_token == 0
            || spec.budget_tokens == 0
            || !spec.event_kind.is_valid()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let free = (!self.occupied_mask) & valid_mask_u64(TASKS);
        if free == 0 {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let idx = free.trailing_zeros() as usize;
        self.dep_dag.set_node(idx, spec.dep_mask)?;
        let bit = 1u64 << idx;
        self.occupied_mask |= bit;
        self.completed_mask &= !bit;
        self.waiting_mask &= !bit;
        self.domains[idx] = spec.domain_id;
        self.task_tokens[idx] = spec.task_token;
        self.cancel_epochs[idx] = self.cancel_epochs[idx].wrapping_add(1).max(1);
        self.budget_tokens[idx] = spec.budget_tokens;
        self.target_cap_slots[idx] = spec.target_cap_slot;
        self.target_cap_gens[idx] = spec.target_cap_gen;
        self.priorities[idx] = spec.priority as u8;
        self.event_kinds[idx] = spec.event_kind.0;
        self.deadlines[idx] = spec.deadline_or_arg0;
        self.arg2s[idx] = spec.arg2;
        if self.dep_dag.is_ready(idx, self.completed_mask) {
            self.ready_masks[spec.priority as usize] |= bit;
        }
        self.total_spawned = self.total_spawned.saturating_add(1);
        Ok(idx)
    }

    /// O(1) priority-bitmap task selection protecting foreground interactive latency while
    /// preventing unbounded starvation of control-plane / background queues.
    pub fn pick_next_ready(&mut self) -> Option<usize> {
        let fg = self.ready_masks[0];
        let ctl = self.ready_masks[1];
        let bg = self.ready_masks[2];
        let chosen_prio = if fg != 0 && (self.fg_streak < FG_STREAK_LIMIT || (ctl | bg) == 0) {
            self.fg_streak = self.fg_streak.saturating_add(1);
            0
        } else if ctl != 0 {
            self.fg_streak = 0;
            1
        } else if bg != 0 {
            self.fg_streak = 0;
            2
        } else if fg != 0 {
            self.fg_streak = 1;
            0
        } else {
            return None;
        };
        let mask = self.ready_masks[chosen_prio];
        let cur = u32::from(self.rr_cursor[chosen_prio]) & 63;
        let idx = ((cur + mask.rotate_right(cur).trailing_zeros()) & 63) as usize;
        self.ready_masks[chosen_prio] &= !(1u64 << idx);
        self.rr_cursor[chosen_prio] = ((idx + 1) & 63) as u8;
        Some(idx)
    }

    /// Stage pending Ring 0 cancel directives first, then up to remaining `out.len()` ready tasks
    /// into one batched `AsyncSqe` slice. Zero-budget tasks fail-closed via `cancel_subtree`
    /// without leaking slots.
    #[inline]
    pub fn stage_sqe_batch(&mut self, out: &mut [AsyncSqe]) -> usize {
        let mut staged = 0usize;
        while staged < out.len() {
            let Some(pc) = self.pop_pending_cancel() else {
                break;
            };
            let slot = &mut out[staged];
            *slot = AsyncSqe {
                event_kind: pc.event_kind,
                domain_id: pc.domain_id,
                cancel_epoch: pc.cancel_epoch,
                task_token: pc.task_token,
                arg1: u64::from(pc.slot_hint),
                arg2: 1,
                flags: ASYNC_SQE_FLAG_CANCEL_ON_EPOCH | ASYNC_SQE_FLAG_DOORBELL_COALESCE,
                priority_class: AsyncPriorityClass::ControlPlane as u8,
                ..AsyncSqe::EMPTY
            };
            slot.seal_in_place();
            staged += 1;
        }
        while staged < out.len() {
            let Some(idx) = self.pick_next_ready() else {
                break;
            };
            if self.budget_tokens[idx] == 0 {
                let _ = self.cancel_subtree(idx);
                continue;
            }
            self.budget_tokens[idx] -= 1;
            self.waiting_mask |= 1u64 << idx;
            let slot = &mut out[staged];
            *slot = AsyncSqe {
                event_kind: self.event_kinds[idx],
                domain_id: self.domains[idx],
                cancel_epoch: self.cancel_epochs[idx],
                task_token: self.task_tokens[idx],
                target_cap_slot: self.target_cap_slots[idx],
                target_cap_gen: self.target_cap_gens[idx],
                deadline_or_arg0: self.deadlines[idx],
                arg1: idx as u64,
                arg2: self.arg2s[idx],
                flags: ASYNC_SQE_FLAG_DOORBELL_COALESCE,
                priority_class: self.priorities[idx],
                ..AsyncSqe::EMPTY
            };
            slot.seal_in_place();
            staged += 1;
        }
        if staged > 0 {
            self.sqe_batches_staged = self.sqe_batches_staged.saturating_add(1);
        }
        staged
    }

    #[inline]
    fn locate_waiting_slot(&self, cqe: &AsyncCqe) -> Option<usize> {
        let hint = cqe.user_slot_hint as usize;
        if hint < TASKS
            && (self.waiting_mask & (1u64 << hint)) != 0
            && self.task_tokens[hint] == cqe.task_token
            && self.domains[hint] == cqe.domain_id
        {
            return Some(hint);
        }
        let mut wait = self.waiting_mask;
        while wait != 0 {
            let idx = wait.trailing_zeros() as usize;
            wait &= wait - 1;
            if self.task_tokens[idx] == cqe.task_token && self.domains[idx] == cqe.domain_id {
                return Some(idx);
            }
        }
        None
    }

    /// Consume a batch of sealed Ring 0 completions in O(1) via `user_slot_hint`:
    /// - `status_code == 0` (non-cancelled): marks task completed and wakes ready DAG children.
    /// - `status_code != 0` or `ASYNC_CQE_FLAG_CANCELLED`: fail-closed cascades cancellation down
    ///   all transitive DAG dependents without waking children as succeeded.
    pub fn on_cqe_batch(&mut self, cqes: &[AsyncCqe]) -> usize {
        let mut woken = 0usize;
        for cqe in cqes {
            if cqe.validate().is_err() {
                continue;
            }
            let Some(idx) = self.locate_waiting_slot(cqe) else {
                continue;
            };
            let is_failed = cqe.status_code != 0 || (cqe.flags & ASYNC_CQE_FLAG_CANCELLED) != 0;
            if is_failed {
                // Slot already completed/failed in Ring 0: clear waiting bit before subtree evict
                // so we don't re-emit a redundant cancel SQE for `idx` itself.
                self.waiting_mask &= !(1u64 << idx);
                self.total_failed = self.total_failed.saturating_add(1);
                let _ = self.cancel_subtree(idx);
                continue;
            }
            let bit = 1u64 << idx;
            self.waiting_mask &= !bit;
            self.occupied_mask &= !bit;
            self.completed_mask |= bit;
            self.total_completed = self.total_completed.saturating_add(1);
            woken += 1;
            let mut deps = self.dep_dag.direct_dependents(idx) & self.occupied_mask;
            while deps != 0 {
                let child = deps.trailing_zeros() as usize;
                deps &= deps - 1;
                let cbit = 1u64 << child;
                if (self.waiting_mask & cbit) == 0
                    && self.dep_dag.is_ready(child, self.completed_mask)
                {
                    let p = usize::from(self.priorities[child]).min(2);
                    self.ready_masks[p] |= cbit;
                }
            }
            let _ = self.dep_dag.remove_node(idx);
        }
        self.cqe_wakeups = self.cqe_wakeups.saturating_add(woken as u64);
        woken
    }

    /// Cascade-cancel `root_idx` and all transitive DAG dependents, advancing `cancel_epochs`
    /// and queueing Ring 0 `ASYNC_SQE_FLAG_CANCEL_ON_EPOCH` SQEs for any inflight tasks.
    #[inline]
    pub fn cancel_subtree(&mut self, root_idx: usize) -> usize {
        if root_idx >= TASKS || (self.occupied_mask & (1u64 << root_idx)) == 0 {
            return 0;
        }
        let mut to_cancel = 1u64 << root_idx;
        let mut frontier = to_cancel;
        while frontier != 0 {
            let mut next = 0u64;
            let mut scan = frontier;
            while scan != 0 {
                let idx = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                next |= self.dep_dag.direct_dependents(idx) & self.occupied_mask & !to_cancel;
            }
            to_cancel |= next;
            frontier = next;
        }
        self.evict_mask(to_cancel)
    }

    /// Cancel all cooperative async tasks owned by `domain_id` and queue Ring 0 epoch cancels.
    pub fn cancel_domain(&mut self, domain_id: u32) -> usize {
        if domain_id == 0 {
            return 0;
        }
        let mut to_cancel = 0u64;
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.domains[idx] == domain_id {
                to_cancel |= 1u64 << idx;
            }
        }
        self.evict_mask(to_cancel)
    }

    #[inline]
    fn evict_mask(&mut self, orig_mask: u64) -> usize {
        if orig_mask == 0 {
            return 0;
        }
        let mut inflight = orig_mask & self.waiting_mask;
        while inflight != 0 {
            let idx = inflight.trailing_zeros() as usize;
            inflight &= inflight - 1;
            if self.domains[idx] != 0 && self.task_tokens[idx] != 0 {
                self.push_pending_cancel(PendingCancel {
                    domain_id: self.domains[idx],
                    cancel_epoch: self.cancel_epochs[idx],
                    task_token: self.task_tokens[idx],
                    event_kind: self.event_kinds[idx],
                    slot_hint: idx as u16,
                });
            }
        }
        let mut ep_scan = orig_mask;
        while ep_scan != 0 {
            let idx = ep_scan.trailing_zeros() as usize;
            ep_scan &= ep_scan - 1;
            self.cancel_epochs[idx] = self.cancel_epochs[idx].wrapping_add(1).max(1);
        }
        let keep = !orig_mask;
        self.occupied_mask &= keep;
        self.waiting_mask &= keep;
        self.ready_masks[0] &= keep;
        self.ready_masks[1] &= keep;
        self.ready_masks[2] &= keep;
        self.dep_dag.remove_nodes_mask(orig_mask);
        let count = orig_mask.count_ones() as usize;
        self.total_cancelled = self.total_cancelled.saturating_add(count as u64);
        count
    }

    #[must_use]
    pub const fn snapshot_stats(&self) -> AsyncSchedStats {
        AsyncSchedStats {
            active_tasks: self.occupied_mask.count_ones() as u16,
            ready_foreground: self.ready_masks[0].count_ones() as u16,
            ready_control: self.ready_masks[1].count_ones() as u16,
            ready_background: self.ready_masks[2].count_ones() as u16,
            waiting_io: self.waiting_mask.count_ones() as u16,
            pending_cancels: self.cancel_len as u16,
            total_spawned: self.total_spawned,
            total_completed: self.total_completed,
            total_cancelled: self.total_cancelled,
            total_failed: self.total_failed,
            sqe_batches_staged: self.sqe_batches_staged,
            cqe_wakeups: self.cqe_wakeups,
        }
    }
}

// ── Consolidated Submodule: `dag` ─────────────────────────────────────
/// Zero-allocation 64-node bitset dependency DAG (`BitDependencyDag<N>`)
/// with O(1) bitmask readiness checks and Kahn's topological cycle rejection.
pub mod dag {
    use os_abi::bitset_pool::valid_mask_u64;
    use os_abi::error::KernelErrorCode;

    /// Fixed-capacity bitset dependency graph (`1 <= N <= 64`, 0 heap, O(1) readiness & reverse lookup).
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct BitDependencyDag<const N: usize = 64> {
        present_mask: u64,
        deps: [u64; N],
        rdeps: [u64; N],
    }

    impl<const N: usize> Default for BitDependencyDag<N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> BitDependencyDag<N> {
        const VALID_MASK: u64 = {
            assert!(N > 0 && N <= 64);
            valid_mask_u64(N)
        };

        #[must_use]
        pub const fn new() -> Self {
            let _ = Self::VALID_MASK;
            Self {
                present_mask: 0,
                deps: [0u64; N],
                rdeps: [0u64; N],
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn node_count(&self) -> usize {
            self.present_mask.count_ones() as usize
        }

        /// True iff any node reachable from `idx` along reverse edges (`rdeps`) intersects `target_mask`.
        #[inline]
        fn reaches_any(&self, idx: usize, target_mask: u64) -> bool {
            let mut frontier = self.rdeps[idx] & self.present_mask;
            if frontier == 0 {
                return false;
            }
            let mut visited = frontier;
            while frontier != 0 {
                if (frontier & target_mask) != 0 {
                    return true;
                }
                let mut next = 0u64;
                let mut scan = frontier;
                while scan != 0 {
                    let u = scan.trailing_zeros() as usize;
                    scan &= scan - 1;
                    next |= self.rdeps[u] & self.present_mask & !visited;
                }
                visited |= next;
                frontier = next;
            }
            false
        }

        /// Register node `idx` with hard dependency bitmask `dep_mask`; rejects self-loops & cycles fail-closed.
        pub fn set_node(&mut self, idx: usize, dep_mask: u64) -> Result<(), KernelErrorCode> {
            if idx >= N || (dep_mask & !Self::VALID_MASK) != 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let bit = 1u64 << idx;
            if (dep_mask & bit) != 0 {
                return Err(KernelErrorCode::InvalidRequest);
            }
            if dep_mask != 0 && self.reaches_any(idx, dep_mask) {
                return Err(KernelErrorCode::InvalidRequest);
            }
            let prev_deps = self.deps[idx];
            let mut removed = prev_deps & !dep_mask;
            while removed != 0 {
                let u = removed.trailing_zeros() as usize;
                removed &= removed - 1;
                self.rdeps[u] &= !bit;
            }
            let mut added = dep_mask & !prev_deps;
            while added != 0 {
                let u = added.trailing_zeros() as usize;
                added &= added - 1;
                self.rdeps[u] |= bit;
            }
            self.present_mask |= bit;
            self.deps[idx] = dep_mask;
            Ok(())
        }

        /// Remove a bitmask of nodes in one pass, maintaining forward and reverse adjacency bitmaps.
        #[inline]
        pub fn remove_nodes_mask(&mut self, mut remove_mask: u64) {
            remove_mask &= self.present_mask;
            if remove_mask == 0 {
                return;
            }
            self.present_mask &= !remove_mask;
            let keep_present = self.present_mask;
            let mut scan = remove_mask;
            if keep_present == 0 {
                while scan != 0 {
                    let idx = scan.trailing_zeros() as usize;
                    scan &= scan - 1;
                    let bit = 1u64 << idx;
                    let mut dep_parents = self.deps[idx] & !remove_mask;
                    while dep_parents != 0 {
                        let u = dep_parents.trailing_zeros() as usize;
                        dep_parents &= dep_parents - 1;
                        self.rdeps[u] &= !bit;
                    }
                    self.deps[idx] = 0;
                    self.rdeps[idx] = 0;
                }
                return;
            }
            while scan != 0 {
                let idx = scan.trailing_zeros() as usize;
                scan &= scan - 1;
                let bit = 1u64 << idx;
                let mut dep_parents = self.deps[idx] & !remove_mask;
                while dep_parents != 0 {
                    let u = dep_parents.trailing_zeros() as usize;
                    dep_parents &= dep_parents - 1;
                    self.rdeps[u] &= !bit;
                }
                let mut dep_children = self.rdeps[idx] & keep_present;
                while dep_children != 0 {
                    let v = dep_children.trailing_zeros() as usize;
                    dep_children &= dep_children - 1;
                    self.deps[v] &= !bit;
                }
                self.deps[idx] = 0;
                self.rdeps[idx] = 0;
            }
        }

        /// Remove node `idx` and clear incoming dependency bits referencing it.
        pub fn remove_node(&mut self, idx: usize) -> Result<(), KernelErrorCode> {
            if idx >= N {
                return Err(KernelErrorCode::InvalidField);
            }
            self.remove_nodes_mask(1u64 << idx);
            Ok(())
        }

        #[inline(always)]
        #[must_use]
        pub const fn deps_of(&self, idx: usize) -> u64 {
            if idx < N { self.deps[idx] } else { 0 }
        }

        /// O(1) single-instruction check: true iff every hard dependency of `idx` is set in `ready_mask`.
        #[inline(always)]
        #[must_use]
        pub const fn is_ready(&self, idx: usize, ready_mask: u64) -> bool {
            if idx >= N || ((self.present_mask >> idx) & 1) == 0 {
                return false;
            }
            let need = self.deps[idx];
            (ready_mask & need) == need
        }

        /// Compute the bitmask of all nodes present in the DAG whose dependencies are satisfied by `ready_mask`.
        #[inline]
        #[must_use]
        pub fn runnable_mask(&self, ready_mask: u64) -> u64 {
            let mut out = 0u64;
            let mut mask = self.present_mask & !ready_mask;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let need = self.deps[idx];
                if (ready_mask & need) == need {
                    out |= 1u64 << idx;
                }
            }
            out
        }

        /// Return bitmask of present nodes depending directly on `failed_idx` in O(1).
        #[inline(always)]
        #[must_use]
        pub const fn direct_dependents(&self, failed_idx: usize) -> u64 {
            if failed_idx >= N {
                0
            } else {
                self.rdeps[failed_idx] & self.present_mask
            }
        }

        /// Zero-alloc Kahn's topological sweep: returns `true` iff any cycle exists among present nodes.
        #[must_use]
        pub fn has_cycle(&self) -> bool {
            let mut remaining = self.present_mask;
            while remaining != 0 {
                let mut progressed = false;
                let mut scan = remaining;
                while scan != 0 {
                    let idx = scan.trailing_zeros() as usize;
                    scan &= scan - 1;
                    if (self.deps[idx] & remaining) == 0 {
                        remaining &= !(1u64 << idx);
                        progressed = true;
                    }
                }
                if !progressed {
                    return true;
                }
            }
            false
        }
    }
}

// ── Consolidated Submodule: `session_config` ─────────────────────────────────────
/// Authoritative Ring 1 desktop shell presentation, hotkey, and persistent settings config
/// (`#![no_std]`, `#![forbid(unsafe_code)]`, `.bss`-safe).
pub mod session_config {
    use os_abi::constants::{
        GLOBAL_HOTKEY_BIT_ALT_TAB, GLOBAL_HOTKEY_BIT_ALT_X, GLOBAL_HOTKEY_BIT_SUPER_X,
    };
    use os_abi::display_scale::{
        CANVAS_RATIO_DEFAULT_PERMILLE, DisplayScaleMetrics, WINDOW_HEIGHT_DEFAULT_PERMILLE,
        WINDOW_WIDTH_DEFAULT_PERMILLE,
    };
    use os_abi::system_settings::{
        SETTINGS_FLAG_BOTTOM_BAR_VISIBLE, SETTINGS_FLAG_COMPACT_AGENT_OUTPUT,
        SETTINGS_FLAG_DEV_PROFILE_ACTIVE, SystemSettingsBlob,
    };

    /// Authoritative Ring 1 desktop shell presentation, profile & hotkey configuration.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DesktopShellConfig {
        pub bottom_bar_visible: bool,
        pub dev_profile_active: bool,
        pub compact_agent_output: bool,
        /// `0 = Both Win+X & Alt+X (default)`, `1 = Alt+X only`, `2 = Super+X only`.
        pub menu_hotkey_mode: u8,
        pub canvas_ratio_permille: u16,
        pub window_w_permille: u16,
        pub window_h_permille: u16,
        pub ui_scale_x100: u16,
    }

    impl DesktopShellConfig {
        pub const ZERO: Self = Self {
            bottom_bar_visible: false,
            dev_profile_active: false,
            compact_agent_output: false,
            menu_hotkey_mode: 0,
            canvas_ratio_permille: 0,
            window_w_permille: 0,
            window_h_permille: 0,
            ui_scale_x100: 0,
        };

        pub const DEFAULT: Self = Self {
            bottom_bar_visible: true,
            dev_profile_active: false,
            compact_agent_output: false,
            menu_hotkey_mode: 0,
            canvas_ratio_permille: CANVAS_RATIO_DEFAULT_PERMILLE,
            window_w_permille: WINDOW_WIDTH_DEFAULT_PERMILLE,
            window_h_permille: WINDOW_HEIGHT_DEFAULT_PERMILLE,
            ui_scale_x100: 0,
        };

        #[inline]
        #[must_use]
        pub const fn hotkey_enable_mask(self) -> u32 {
            let menu_bits = match self.menu_hotkey_mode {
                1 => GLOBAL_HOTKEY_BIT_ALT_X,
                2 => GLOBAL_HOTKEY_BIT_SUPER_X,
                _ => GLOBAL_HOTKEY_BIT_SUPER_X | GLOBAL_HOTKEY_BIT_ALT_X,
            };
            menu_bits | GLOBAL_HOTKEY_BIT_ALT_TAB
        }

        /// Synchronize runtime desktop shell config from a validated persisted [`SystemSettingsBlob`].
        pub fn apply_settings_blob(&mut self, blob: &SystemSettingsBlob) {
            self.bottom_bar_visible = blob.bottom_bar_visible();
            self.dev_profile_active = blob.dev_profile_active();
            self.compact_agent_output = blob.compact_agent_output();
            let has_super = (blob.hotkey_enable_mask & GLOBAL_HOTKEY_BIT_SUPER_X) != 0;
            let has_alt = (blob.hotkey_enable_mask & GLOBAL_HOTKEY_BIT_ALT_X) != 0;
            self.menu_hotkey_mode = match (has_super, has_alt) {
                (false, true) => 1,
                (true, false) => 2,
                _ => 0,
            };
            self.canvas_ratio_permille = blob.canvas_ratio_permille;
            self.window_w_permille = blob.window_w_permille;
            self.window_h_permille = blob.window_h_permille;
            self.ui_scale_x100 = blob.ui_scale_x100;
        }

        /// Project current runtime desktop config back into a [`SystemSettingsBlob`] before sealing.
        pub fn write_into_settings_blob(&self, blob: &mut SystemSettingsBlob) {
            if self.bottom_bar_visible {
                blob.flags |= SETTINGS_FLAG_BOTTOM_BAR_VISIBLE;
            } else {
                blob.flags &= !SETTINGS_FLAG_BOTTOM_BAR_VISIBLE;
            }
            if self.dev_profile_active {
                blob.flags |= SETTINGS_FLAG_DEV_PROFILE_ACTIVE;
            } else {
                blob.flags &= !SETTINGS_FLAG_DEV_PROFILE_ACTIVE;
            }
            if self.compact_agent_output {
                blob.flags |= SETTINGS_FLAG_COMPACT_AGENT_OUTPUT;
            } else {
                blob.flags &= !SETTINGS_FLAG_COMPACT_AGENT_OUTPUT;
            }
            blob.hotkey_enable_mask = self.hotkey_enable_mask();
            blob.canvas_ratio_permille = self.canvas_ratio_permille;
            blob.window_w_permille = self.window_w_permille;
            blob.window_h_permille = self.window_h_permille;
            blob.ui_scale_x100 = self.ui_scale_x100;
        }

        #[inline]
        #[must_use]
        pub const fn scale_metrics(self, fb_w: u16, fb_h: u16) -> DisplayScaleMetrics {
            DisplayScaleMetrics {
                fb_width: fb_w,
                fb_height: fb_h,
                canvas_ratio_permille: self.canvas_ratio_permille,
                window_w_permille: self.window_w_permille,
                window_h_permille: self.window_h_permille,
                ui_scale_x100: self.ui_scale_x100,
            }
            .normalized()
        }
    }
}
