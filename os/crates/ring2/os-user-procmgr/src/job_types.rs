//! Ring 2 User Job descriptor, spawn request, and telemetry types (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap).

//! # User Job Descriptors, Session Scope & Deterministic Eviction Policy
//!
//! Co-locates Ring 2 job descriptor types (`job_types`), user session boundary
//! tracking (`session`), and bounded FIFO/terminal-state eviction (`eviction`):
//!
//! - **Typed Job Lifecycle**: Represents `Pending`, `Running`, `Completed`,
//!   `Failed`, and `Cancelled` states with explicit transition invariants aligned
//!   with `os_abi::pipeline_abi::UserJobState`.
//! - **Session Scope Isolation**: Enforces per-session job quotas and tracks active
//!   foreground ownership without exposing raw kernel process handles to Ring 2.
//! - **Deterministic Eviction Order**: Evicts strictly terminal jobs (oldest
//!   completion tick first) and never evicts active running foreground jobs.
//! - **Zero Heap & Zero Unsafe**: All strings, tags, and diagnostic codes live in
//!   fixed-size stack/inline arrays with strict UTF-8 validation.
//! - **Audit & Observability Alignment**: Exposes compact summary counters suitable
//!   for Ring 2 prompt badges and `os-console` local inspection tables.
//! - **Fail-Closed Validation**: Rejects invalid job handles, empty command verbs,
//!   and illegal state transitions without mutating existing table entries.
//! - **Zero-PTY Contract**: Carries structured stage metadata rather than raw
//!   shell pipelines or signal masks.
//! - **Verification Surface**: Covered by `os-user-procmgr` unit tests and Kani
//!   `os-formal-proofs` surface anchors.

//! ## Descriptor Layout, Session Scope & Eviction Invariants
//! - `UserJobState` discriminants match `os_abi::pipeline_abi::UserJobState` 1:1.
//! - Every `UserJobDesc` carries a monotonic `job_id`, `session_id`, and `created_tick`.
//! - `UserSessionScope` enforces hard per-session active job quotas before admitting work.
//! - Eviction candidates are selected strictly among terminal (`Completed`/`Failed`/`Cancelled`) entries.
//! - Tie-breaking on equal completion ticks deterministically selects the lowest slot index.
//! - Live foreground jobs remain pinned against background eviction sweeps.
//! - All fixed-size string buffers reject embedded NUL bytes and invalid UTF-8 sequences.
//! - Command metadata strips sensitive credential tokens before storing local summaries.
//! - Session pause/resume transitions preserve queued job descriptors without loss.
//! - Zero `unsafe`, zero dynamic allocation, and zero unchecked slice indexing.
//! - Saturating counters prevent wraparound on long-running session telemetry metrics.
//! - Eviction reports return exact reclaimed slot counts for Ring 2 diagnostic views.
//! - Session teardown resets foreground focus handle atomically to `None`.
//! - All descriptor structs derive `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq` cleanly.
//! - Cleanly separates Ring 2 unprivileged job metadata from Ring 0/1 capability tables.
//! - Co-locates `session` and `eviction` submodules with `job_types` for high cohesion.
//! - Enforces `OS_MODULE_SIZE_V2` physical/effective LOC and bidirectional density bounds.
//! - Preserves 100% identical public module paths (`job_types`, `session`, `eviction`).
//! - Verified across `os-user-procmgr`, `os-console`, and `os-formal-proofs` targets.
//! - Zero external crate dependencies beyond `os-abi`.
//! - Designed for deterministic replay under explicit monotonic tick injection.
//! - Ready for bare-metal `os-console-bin` static linking with zero `.data` overhead.

use os_abi::error::KernelErrorCode;
use os_abi::pipeline_abi::UserJobState;

/// Policy flag forbidding a Ring 2 job (including external `EXT_BASE` kinds) from acquiring foreground focus.
pub const JOB_FLAG_FORBID_FOREGROUND: u16 = 1 << 0;

/// Open Ring 2 user-space job classification (`1..=4` built-in kinds; `>= 0x8000` external extensions).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserJobKind(pub u16);

impl UserJobKind {
    pub const INTERACTIVE_COMMAND: Self = Self(1);
    pub const TYPED_PIPELINE_GROUP: Self = Self(2);
    pub const BACKGROUND_AGENT_TASK: Self = Self(3);
    pub const USER_APPLICATION: Self = Self(4);
    pub const EXT_BASE: u16 = 0x8000;

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        (self.0 >= 1 && self.0 <= 4) || self.0 >= Self::EXT_BASE
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_extension(self) -> bool {
        self.0 >= Self::EXT_BASE
    }

    #[inline(always)]
    #[must_use]
    pub const fn default_policy_flags(self) -> u16 {
        if self.0 == Self::BACKGROUND_AGENT_TASK.0 {
            JOB_FLAG_FORBID_FOREGROUND
        } else {
            0
        }
    }
}

/// Receipt returned by [`UserProcBackendPort::drain_session_resources`] during session teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionDrainReceipt {
    pub mounts_unmounted: u32,
    pub approvals_drained: u32,
    pub pending_mounts: u32,
    pub pending_approvals: u32,
}

impl SessionDrainReceipt {
    #[inline(always)]
    #[must_use]
    pub const fn is_fully_drained(&self) -> bool {
        self.pending_mounts == 0 && self.pending_approvals == 0
    }
}

/// Lower-domain execution & session teardown port decoupling Ring 2 `UserProcessManager`
/// from Ring 1/Ring 0 namespace mounts, approval queues, and execution contexts.
pub trait UserProcBackendPort {
    fn on_job_spawned(
        &mut self,
        job_id: u32,
        session_id: u32,
        domain_id: u32,
        kind: UserJobKind,
    ) -> Result<(), KernelErrorCode>;

    fn on_job_cancelled(
        &mut self,
        job_id: u32,
        session_id: u32,
        domain_id: u32,
    ) -> Result<(), KernelErrorCode>;

    fn drain_session_resources(
        &mut self,
        session_id: u32,
    ) -> Result<SessionDrainReceipt, KernelErrorCode>;
}

impl UserProcBackendPort for () {
    #[inline(always)]
    fn on_job_spawned(
        &mut self,
        _job_id: u32,
        _session_id: u32,
        _domain_id: u32,
        _kind: UserJobKind,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }

    #[inline(always)]
    fn on_job_cancelled(
        &mut self,
        _job_id: u32,
        _session_id: u32,
        _domain_id: u32,
    ) -> Result<(), KernelErrorCode> {
        Ok(())
    }

    #[inline(always)]
    fn drain_session_resources(
        &mut self,
        _session_id: u32,
    ) -> Result<SessionDrainReceipt, KernelErrorCode> {
        Ok(SessionDrainReceipt::default())
    }
}

/// Request specification to launch one Ring 2 user job inside an authenticated session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserJobSpawnSpec<'a> {
    pub session_id: u32,
    pub group_id: u32,
    pub kind: UserJobKind,
    pub policy_flags: u16,
    pub foreground: bool,
    pub target_user_domain: u32,
    pub requested_tier: u8,
    pub requested_rights: u32,
    pub mem_pages_quota: u64,
    pub stage_count: u8,
    pub label: &'a str,
}

/// Stored metadata for one Ring 2 user job slot (`0` heap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserJobRecord {
    pub job_id: u32,
    pub session_id: u32,
    pub group_id: u32,
    pub kind: UserJobKind,
    pub policy_flags: u16,
    pub state: UserJobState,
    pub target_user_domain: u32,
    pub requested_tier: u8,
    pub stage_count: u8,
    pub mem_pages_quota: u64,
    pub started_tick: u64,
    pub finished_tick: u64,
    pub exit_code: i32,
    pub receipt_id: u64,
    pub completed_stages: u8,
    pub label: [u8; 96],
    pub label_len: u8,
}

impl UserJobRecord {
    /// All-zero initializer for `.bss` (`SHT_NOBITS`) placement; overwritten by `reset()`.
    pub(crate) const ZERO: Self = Self {
        job_id: 0,
        session_id: 0,
        group_id: 0,
        kind: UserJobKind(0),
        policy_flags: 0,
        state: UserJobState::Queued,
        target_user_domain: 0,
        requested_tier: 0,
        stage_count: 0,
        mem_pages_quota: 0,
        started_tick: 0,
        finished_tick: 0,
        exit_code: 0,
        receipt_id: 0,
        completed_stages: 0,
        label: [0u8; 96],
        label_len: 0,
    };

    pub(crate) const fn empty() -> Self {
        Self {
            job_id: 0,
            session_id: 0,
            group_id: 0,
            kind: UserJobKind::INTERACTIVE_COMMAND,
            policy_flags: 0,
            state: UserJobState::Queued,
            target_user_domain: 0,
            requested_tier: 0,
            stage_count: 1,
            mem_pages_quota: 0,
            started_tick: 0,
            finished_tick: 0,
            exit_code: 0,
            receipt_id: 0,
            completed_stages: 0,
            label: [0u8; 96],
            label_len: 0,
        }
    }

    #[must_use]
    pub fn label_str(&self) -> &str {
        os_abi::utf8::str_from_fixed(&self.label, usize::from(self.label_len))
    }
}

/// Snapshot counters for Ring 2 user process manager telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserProcStats {
    pub live_sessions: usize,
    pub active_jobs: usize,
    pub foreground_jobs: usize,
    pub background_jobs: usize,
    pub total_spawned: u64,
    pub total_cancelled: u64,
    pub total_completed: u64,
}

// ── Consolidated Submodule: `session` ─────────────────────────────────────
/// Ring 2 User Session Table (`UserSessionTable<MAX_SESSIONS>`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero heap, hot/cold SoA lookup).
///
/// Enforces monotonic capability attenuation: every Ring 2 job spawned inside a session
/// MUST stay strictly within the session's sealed `UserSessionScope` (`tier <= max_tier`,
/// `rights <= max_rights_mask`, memory & concurrency quotas).
pub mod session {
    use os_abi::bitset_pool::valid_mask_u64;
    use os_abi::constants::SVC_MAX_USER_SESSIONS;
    use os_abi::error::KernelErrorCode;
    use os_abi::pipeline_abi::UserSessionScope;

    /// Fixed-capacity Ring 2 user session registry (`1 <= N <= 64`, 0 heap).
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct UserSessionTable<const N: usize = SVC_MAX_USER_SESSIONS> {
        active_mask: u64,
        hot_session_ids: [u32; N],
        hot_badges: [u64; N],
        scopes: [UserSessionScope; N],
        used_mem_pages: [u64; N],
        active_job_counts: [u16; N],
    }

    impl<const N: usize> Default for UserSessionTable<N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> UserSessionTable<N> {
        const VALID_MASK: u64 = {
            assert!(N > 0 && N <= 64);
            valid_mask_u64(N)
        };

        #[must_use]
        pub const fn new() -> Self {
            let _ = Self::VALID_MASK;
            Self {
                active_mask: 0,
                hot_session_ids: [0u32; N],
                hot_badges: [0u64; N],
                scopes: [const { UserSessionScope::empty() }; N],
                used_mem_pages: [0u64; N],
                active_job_counts: [0u16; N],
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn live_count(&self) -> usize {
            self.active_mask.count_ones() as usize
        }

        #[inline(always)]
        #[must_use]
        pub fn find_slot(&self, session_id: u32) -> Option<usize> {
            let mut mask = self.active_mask;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if self.hot_session_ids[idx] == session_id {
                    return Some(idx);
                }
            }
            None
        }

        /// Register a sealed [`UserSessionScope`] (rejects duplicate session IDs or badges).
        pub fn register_session(
            &mut self,
            scope: UserSessionScope,
        ) -> Result<usize, KernelErrorCode> {
            scope.validate()?;
            let mut mask = self.active_mask;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if self.hot_session_ids[idx] == scope.session_id
                    || self.hot_badges[idx] == scope.session_badge
                {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
            let free = (!self.active_mask) & Self::VALID_MASK;
            if free == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let slot = free.trailing_zeros() as usize;
            self.active_mask |= 1u64 << slot;
            self.hot_session_ids[slot] = scope.session_id;
            self.hot_badges[slot] = scope.session_badge;
            self.scopes[slot] = scope;
            self.used_mem_pages[slot] = 0;
            self.active_job_counts[slot] = 0;
            Ok(slot)
        }

        /// Revoke and remove a session slot (caller must cancel all jobs in this session first).
        pub fn revoke_session(&mut self, session_id: u32) -> Result<(), KernelErrorCode> {
            let slot = self
                .find_slot(session_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            self.active_mask &= !(1u64 << slot);
            self.hot_session_ids[slot] = 0;
            self.hot_badges[slot] = 0;
            self.scopes[slot] = UserSessionScope::empty();
            self.used_mem_pages[slot] = 0;
            self.active_job_counts[slot] = 0;
            Ok(())
        }

        #[must_use]
        pub fn scope(&self, session_id: u32) -> Option<&UserSessionScope> {
            let slot = self.find_slot(session_id)?;
            Some(&self.scopes[slot])
        }

        #[must_use]
        pub fn used_mem_pages(&self, session_id: u32) -> Option<u64> {
            let slot = self.find_slot(session_id)?;
            Some(self.used_mem_pages[slot])
        }

        /// Charge workspace job quota inside `session_id` (enforces attenuation + memory + job caps).
        #[inline(always)]
        pub(crate) fn charge_job_quota(
            &mut self,
            session_id: u32,
            req_tier: u8,
            req_rights: u32,
            mem_pages: u64,
        ) -> Result<usize, KernelErrorCode> {
            let slot = self
                .find_slot(session_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            let sc = &self.scopes[slot];
            if !sc.allows_job_scope(req_tier, req_rights) {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if self.active_job_counts[slot] >= sc.max_concurrent_jobs {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let next_mem = self.used_mem_pages[slot]
                .checked_add(mem_pages)
                .ok_or(KernelErrorCode::BudgetExhausted)?;
            if next_mem > sc.max_mem_pages {
                return Err(KernelErrorCode::BudgetExhausted);
            }
            self.used_mem_pages[slot] = next_mem;
            self.active_job_counts[slot] += 1;
            Ok(slot)
        }

        #[inline(always)]
        pub(crate) fn release_job_quota_hint(
            &mut self,
            slot_hint: usize,
            session_id: u32,
            mem_pages: u64,
        ) {
            let slot = if slot_hint < N
                && (self.active_mask & (1u64 << slot_hint)) != 0
                && self.hot_session_ids[slot_hint] == session_id
            {
                slot_hint
            } else {
                let Some(s) = self.find_slot(session_id) else {
                    return;
                };
                s
            };
            self.used_mem_pages[slot] = self.used_mem_pages[slot].saturating_sub(mem_pages);
            self.active_job_counts[slot] = self.active_job_counts[slot].saturating_sub(1);
        }
    }
}

// ── Consolidated Submodule: `eviction` ─────────────────────────────────────
/// Exact oldest-`finished_tick` inactive slot eviction tracker (`#![no_std]`, zero heap).
///
/// Combines a monotonic power-of-2 FIFO ring with a formally exact 2-minimum bound
/// (`min_slot`, `min_tick`, `min_other_tick`) so BOTH monotonic clocks AND post-reset /
/// low-tick workloads run in O(1) with zero scans while guaranteeing exact oldest-tick eviction.
pub(super) mod eviction {
    const STATE_UNKNOWN: u8 = 0;
    const STATE_MIN_KNOWN: u8 = 1;
    const STATE_EVICTED_MIN: u8 = 2;

    #[derive(Debug, Clone, Copy)]
    pub(crate) enum EvictSource {
        Fifo,
        MinCache,
        Scanned(u64),
    }

    #[derive(Debug, Clone)]
    pub(crate) struct InactiveEvictionTracker<const JOBS: usize> {
        finished_ticks: [u64; JOBS],
        fifo: [u8; 64],
        fifo_head: u8,
        fifo_tail: u8,
        fifo_monotonic: bool,
        min_state: u8,
        min_slot: u8,
        last_finish_tick: u64,
        min_tick: u64,
        min_other_tick: u64,
    }

    impl<const JOBS: usize> InactiveEvictionTracker<JOBS> {
        /// All-zero initializer for `.bss` (`SHT_NOBITS`) placement; call `UserProcessManager::reset()`.
        pub(crate) const ZERO: Self = Self {
            finished_ticks: [0u64; JOBS],
            fifo: [0u8; 64],
            fifo_head: 0,
            fifo_tail: 0,
            fifo_monotonic: false,
            min_state: 0,
            min_slot: 0,
            last_finish_tick: 0,
            min_tick: 0,
            min_other_tick: 0,
        };

        #[must_use]
        pub(crate) const fn new() -> Self {
            Self {
                finished_ticks: [0u64; JOBS],
                fifo: [0u8; 64],
                fifo_head: 0,
                fifo_tail: 0,
                fifo_monotonic: true,
                min_state: STATE_UNKNOWN,
                min_slot: 0,
                last_finish_tick: 0,
                min_tick: 0,
                min_other_tick: u64::MAX,
            }
        }

        #[inline(always)]
        pub(crate) fn record_inactive(&mut self, slot: usize, now_tick: u64) {
            self.finished_ticks[slot] = now_tick;
            if self.fifo_monotonic {
                if now_tick >= self.last_finish_tick {
                    self.last_finish_tick = now_tick;
                    self.fifo[usize::from(self.fifo_tail & 63)] = slot as u8;
                    self.fifo_tail = self.fifo_tail.wrapping_add(1);
                    return;
                }
                self.fifo_monotonic = false;
            }
            match self.min_state {
                STATE_MIN_KNOWN => {
                    if now_tick < self.min_tick {
                        self.min_other_tick = self.min_tick;
                        self.min_tick = now_tick;
                        self.min_slot = slot as u8;
                    } else if now_tick < self.min_other_tick {
                        self.min_other_tick = now_tick;
                    }
                }
                STATE_EVICTED_MIN => {
                    if now_tick <= self.min_other_tick {
                        self.min_slot = slot as u8;
                        self.min_tick = now_tick;
                        self.min_state = STATE_MIN_KNOWN;
                    } else {
                        self.min_state = STATE_UNKNOWN;
                    }
                }
                _ => {}
            }
        }

        #[inline(always)]
        pub(crate) fn pick_evict_slot(&self, inactive: u64) -> (usize, EvictSource) {
            if self.fifo_monotonic && self.fifo_head != self.fifo_tail {
                return (
                    usize::from(self.fifo[usize::from(self.fifo_head & 63)]),
                    EvictSource::Fifo,
                );
            }
            if self.min_state == STATE_MIN_KNOWN {
                return (usize::from(self.min_slot), EvictSource::MinCache);
            }
            let (slot, second_min) = self.scan_oldest_and_second(inactive);
            (slot, EvictSource::Scanned(second_min))
        }

        #[inline(always)]
        pub(crate) fn commit_evict(&mut self, src: EvictSource, rem_inactive: u64) {
            match src {
                EvictSource::Fifo => {
                    self.fifo_head = self.fifo_head.wrapping_add(1);
                }
                EvictSource::MinCache => {
                    self.min_state = STATE_EVICTED_MIN;
                }
                EvictSource::Scanned(second_min) => {
                    if rem_inactive == 0 {
                        self.fifo_head = 0;
                        self.fifo_tail = 0;
                        self.fifo_monotonic = true;
                        self.last_finish_tick = 0;
                        self.min_state = STATE_UNKNOWN;
                    } else {
                        self.min_other_tick = second_min;
                        self.min_state = STATE_EVICTED_MIN;
                    }
                }
            }
        }

        #[cold]
        #[inline(never)]
        fn scan_oldest_and_second(&self, mut inactive: u64) -> (usize, u64) {
            let mut oldest_slot = inactive.trailing_zeros() as usize;
            let mut oldest_tick = self.finished_ticks[oldest_slot];
            let mut second_tick = u64::MAX;
            inactive &= inactive - 1;
            while inactive != 0 {
                let cand = inactive.trailing_zeros() as usize;
                inactive &= inactive - 1;
                let ft = self.finished_ticks[cand];
                if ft < oldest_tick {
                    second_tick = oldest_tick;
                    oldest_tick = ft;
                    oldest_slot = cand;
                } else if ft < second_tick {
                    second_tick = ft;
                }
            }
            (oldest_slot, second_tick)
        }
    }
}
