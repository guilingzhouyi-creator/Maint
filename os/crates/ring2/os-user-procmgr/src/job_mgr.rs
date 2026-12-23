//! Ring 2 User Process, Foreground/Background Job & Plan 9 Pipeline Job-Group Manager
//! (`UserProcessManager<N>`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, hot/cold SoA).
//!
//! Strictly prevents Ring 2 user jobs from escalating beyond their `UserSessionScope` envelope
//! or directly mutating Ring 1 system/driver domains (`1..=DOMAIN_SYSTEM_CEILING`).

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::{DOMAIN_SYSTEM_CEILING, SVC_MAX_USER_JOBS, SVC_MAX_USER_SESSIONS};
use os_abi::error::KernelErrorCode;
use os_abi::pipeline_abi::{UserJobState, UserSessionScope};
use os_abi::utf8::floor_char_boundary;

use crate::eviction::{EvictSource, InactiveEvictionTracker};
use crate::job_types::{
    JOB_FLAG_FORBID_FOREGROUND, UserJobRecord, UserJobSpawnSpec, UserProcBackendPort,
};
use crate::session::UserSessionTable;

/// Zero-heap hot/cold SoA Ring 2 User Session & Job Manager (`1 <= JOBS <= 64`).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct UserProcessManager<
    const JOBS: usize = SVC_MAX_USER_JOBS,
    const SESSIONS: usize = SVC_MAX_USER_SESSIONS,
> {
    pub(crate) occupied_mask: u64,
    pub(crate) active_mask: u64,
    pub(crate) fg_mask: u64,
    next_job_id: u32,
    next_group_id: u32,
    pub(crate) total_spawned: u64,
    pub(crate) total_cancelled: u64,
    pub(crate) total_completed: u64,
    // Hot SoA scan arrays for O(active) lookup, O(1) monotonic reclaim, & session teardown.
    hot_job_ids: [u32; JOBS],
    pub(crate) hot_session_ids: [u32; JOBS],
    hot_group_ids: [u32; JOBS],
    hot_session_slots: [u8; JOBS],
    eviction: InactiveEvictionTracker<JOBS>,
    pub(crate) sessions: UserSessionTable<SESSIONS>,
    pub(crate) jobs: [UserJobRecord; JOBS],
}

impl<const JOBS: usize, const SESSIONS: usize> Default for UserProcessManager<JOBS, SESSIONS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const JOBS: usize, const SESSIONS: usize> UserProcessManager<JOBS, SESSIONS> {
    const JOB_VALID_MASK: u64 = {
        assert!(JOBS > 0 && JOBS <= 64);
        valid_mask_u64(JOBS)
    };

    /// All-zero initializer for `.bss` (`SHT_NOBITS`) static placement; call `reset()` before use.
    pub const ZERO: Self = Self {
        occupied_mask: 0,
        active_mask: 0,
        fg_mask: 0,
        next_job_id: 0,
        next_group_id: 0,
        total_spawned: 0,
        total_cancelled: 0,
        total_completed: 0,
        hot_job_ids: [0u32; JOBS],
        hot_session_ids: [0u32; JOBS],
        hot_group_ids: [0u32; JOBS],
        hot_session_slots: [0u8; JOBS],
        eviction: InactiveEvictionTracker::ZERO,
        sessions: UserSessionTable::new(),
        jobs: [UserJobRecord::ZERO; JOBS],
    };

    /// Reset in place without constructing a stack copy (`0` extra stack bytes on Ring 2 CPL3).
    pub fn reset(&mut self) {
        self.occupied_mask = 0;
        self.active_mask = 0;
        self.fg_mask = 0;
        self.next_job_id = 1;
        self.next_group_id = 1;
        self.total_spawned = 0;
        self.total_cancelled = 0;
        self.total_completed = 0;
        self.hot_job_ids.fill(0);
        self.hot_session_ids.fill(0);
        self.hot_group_ids.fill(0);
        self.hot_session_slots.fill(0);
        self.eviction = InactiveEvictionTracker::new();
        self.sessions = UserSessionTable::new();
        self.jobs.fill(UserJobRecord::empty());
    }

    #[inline(always)]
    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::JOB_VALID_MASK;
        Self {
            occupied_mask: 0,
            active_mask: 0,
            fg_mask: 0,
            next_job_id: 1,
            next_group_id: 1,
            total_spawned: 0,
            total_cancelled: 0,
            total_completed: 0,
            hot_job_ids: [0u32; JOBS],
            hot_session_ids: [0u32; JOBS],
            hot_group_ids: [0u32; JOBS],
            hot_session_slots: [0u8; JOBS],
            eviction: InactiveEvictionTracker::new(),
            sessions: UserSessionTable::new(),
            jobs: [const { UserJobRecord::empty() }; JOBS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn sessions(&self) -> &UserSessionTable<SESSIONS> {
        &self.sessions
    }

    pub fn register_session(&mut self, scope: UserSessionScope) -> Result<usize, KernelErrorCode> {
        self.sessions.register_session(scope)
    }

    /// Allocate a fresh monotonic Plan 9 pipeline job-group ID.
    #[inline(always)]
    pub fn alloc_group_id(&mut self) -> Result<u32, KernelErrorCode> {
        let gid = self.next_group_id;
        self.next_group_id = self
            .next_group_id
            .checked_add(1)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        Ok(gid)
    }

    #[inline(always)]
    pub(crate) fn find_job_in_mask(&self, mut mask: u64, job_id: u32) -> Option<usize> {
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.hot_job_ids[idx] == job_id {
                return Some(idx);
            }
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn finish_job_miss_err(&self, job_id: u32) -> KernelErrorCode {
        if self
            .find_job_in_mask(self.occupied_mask & !self.active_mask, job_id)
            .is_some()
        {
            KernelErrorCode::InvalidRequest
        } else {
            KernelErrorCode::ResourceNotFound
        }
    }

    /// Spawn a Ring 2 user job inside `spec.session_id` via `backend` with monotonic attenuation,
    /// focus-free exclusivity, single foreground job per session, and oldest-tick slot eviction.
    #[inline]
    pub fn spawn_job<B: UserProcBackendPort>(
        &mut self,
        spec: &UserJobSpawnSpec<'_>,
        backend: &mut B,
        now_tick: u64,
    ) -> Result<u32, KernelErrorCode> {
        if !spec.kind.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        if spec.target_user_domain <= DOMAIN_SYSTEM_CEILING {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let effective_flags = spec.policy_flags | spec.kind.default_policy_flags();
        if (effective_flags & JOB_FLAG_FORBID_FOREGROUND) != 0 && spec.foreground {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if spec.foreground {
            let mut fg = self.fg_mask & self.active_mask;
            while fg != 0 {
                let idx = fg.trailing_zeros() as usize;
                fg &= fg - 1;
                if self.hot_session_ids[idx] == spec.session_id {
                    return Err(KernelErrorCode::BackpressureFull);
                }
            }
        }
        let sess_slot = self.sessions.charge_job_quota(
            spec.session_id,
            spec.requested_tier,
            spec.requested_rights,
            spec.mem_pages_quota,
        )?;
        let free = (!self.occupied_mask) & Self::JOB_VALID_MASK;
        let (slot, evict_src): (usize, Option<EvictSource>) = if free != 0 {
            (free.trailing_zeros() as usize, None)
        } else {
            let inactive = self.occupied_mask & (!self.active_mask);
            if inactive == 0 {
                self.sessions.release_job_quota_hint(
                    sess_slot,
                    spec.session_id,
                    spec.mem_pages_quota,
                );
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let (s, src) = self.eviction.pick_evict_slot(inactive);
            (s, Some(src))
        };
        let job_id = self.next_job_id;
        let Some(next_jid) = self.next_job_id.checked_add(1) else {
            self.sessions
                .release_job_quota_hint(sess_slot, spec.session_id, spec.mem_pages_quota);
            return Err(KernelErrorCode::QuotaExceeded);
        };
        let group_id = if spec.group_id == 0 {
            match self.alloc_group_id() {
                Ok(g) => g,
                Err(e) => {
                    self.sessions.release_job_quota_hint(
                        sess_slot,
                        spec.session_id,
                        spec.mem_pages_quota,
                    );
                    return Err(e);
                }
            }
        } else {
            spec.group_id
        };
        if let Err(err) =
            backend.on_job_spawned(job_id, spec.session_id, spec.target_user_domain, spec.kind)
        {
            self.sessions
                .release_job_quota_hint(sess_slot, spec.session_id, spec.mem_pages_quota);
            return Err(err);
        }
        if let Some(src) = evict_src {
            let rem_inactive = (self.occupied_mask & (!self.active_mask)) & !(1u64 << slot);
            self.eviction.commit_evict(src, rem_inactive);
        }
        self.next_job_id = next_jid;
        let bit = 1u64 << slot;
        self.occupied_mask |= bit;
        self.active_mask |= bit;
        if spec.foreground {
            self.fg_mask |= bit;
        } else {
            self.fg_mask &= !bit;
        }
        self.hot_job_ids[slot] = job_id;
        self.hot_session_ids[slot] = spec.session_id;
        self.hot_group_ids[slot] = group_id;
        self.hot_session_slots[slot] = sess_slot as u8;
        let rec = &mut self.jobs[slot];
        rec.job_id = job_id;
        rec.session_id = spec.session_id;
        rec.group_id = group_id;
        rec.kind = spec.kind;
        rec.policy_flags = effective_flags;
        rec.state = if spec.foreground {
            UserJobState::RunningForeground
        } else {
            UserJobState::RunningBackground
        };
        rec.target_user_domain = spec.target_user_domain;
        rec.requested_tier = spec.requested_tier;
        rec.stage_count = spec.stage_count.max(1);
        rec.mem_pages_quota = spec.mem_pages_quota;
        rec.started_tick = now_tick;
        rec.finished_tick = 0;
        rec.exit_code = 0;
        rec.receipt_id = 0;
        rec.completed_stages = 0;
        let lb = spec.label.as_bytes();
        let ln = if lb.len() <= rec.label.len() {
            lb.len()
        } else {
            floor_char_boundary(lb, rec.label.len())
        };
        rec.label[..ln].copy_from_slice(&lb[..ln]);
        rec.label_len = ln as u8;
        self.total_spawned = self.total_spawned.saturating_add(1);
        Ok(job_id)
    }

    /// Attach Ring 1's `OperationReceiptLedger` `receipt_id` to an existing Ring 2 job.
    pub fn bind_job_receipt(&mut self, job_id: u32, receipt_id: u64) {
        if receipt_id != 0
            && let Some(slot) = self.find_job_in_mask(self.occupied_mask, job_id)
        {
            self.jobs[slot].receipt_id = receipt_id;
        }
    }

    /// Mark an active job finished (or failed) and release its session memory/concurrency quota.
    #[inline]
    pub fn finish_job(
        &mut self,
        job_id: u32,
        exit_code: i32,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let Some(slot) = self.find_job_in_mask(self.active_mask, job_id) else {
            return Err(self.finish_job_miss_err(job_id));
        };
        let bit = 1u64 << slot;
        self.active_mask &= !bit;
        self.fg_mask &= !bit;
        self.eviction.record_inactive(slot, now_tick);
        let rec = &mut self.jobs[slot];
        rec.state = if exit_code == 0 {
            UserJobState::Completed
        } else {
            UserJobState::Failed
        };
        rec.exit_code = exit_code;
        rec.completed_stages = if exit_code == 0 {
            rec.stage_count
        } else {
            rec.completed_stages
        };
        rec.finished_tick = now_tick;
        self.sessions.release_job_quota_hint(
            usize::from(self.hot_session_slots[slot]),
            rec.session_id,
            rec.mem_pages_quota,
        );
        self.total_completed = self.total_completed.saturating_add(1);
        Ok(())
    }

    /// Cancel a single active Ring 2 job (verifying `caller_session_id` ownership).
    pub fn cancel_job<B: UserProcBackendPort>(
        &mut self,
        caller_session_id: u32,
        job_id: u32,
        backend: &mut B,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let Some(slot) = self.find_job_in_mask(self.active_mask, job_id) else {
            let Some(inact) = self.find_job_in_mask(self.occupied_mask & !self.active_mask, job_id)
            else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if self.hot_session_ids[inact] != caller_session_id {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            return Err(KernelErrorCode::InvalidRequest);
        };
        if self.hot_session_ids[slot] != caller_session_id {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        self.cancel_slot(slot, backend, now_tick);
        Ok(())
    }

    fn cancel_slot<B: UserProcBackendPort>(&mut self, slot: usize, backend: &mut B, now_tick: u64) {
        let bit = 1u64 << slot;
        self.active_mask &= !bit;
        self.fg_mask &= !bit;
        self.eviction.record_inactive(slot, now_tick);
        let rec = &mut self.jobs[slot];
        rec.state = UserJobState::Cancelled;
        rec.exit_code = -1;
        rec.finished_tick = now_tick;
        let _ = backend.on_job_cancelled(rec.job_id, rec.session_id, rec.target_user_domain);
        self.sessions.release_job_quota_hint(
            usize::from(self.hot_session_slots[slot]),
            rec.session_id,
            rec.mem_pages_quota,
        );
        self.total_cancelled = self.total_cancelled.saturating_add(1);
    }

    /// Atomically cancel every active job in Plan 9 pipeline group `group_id` (`Ctrl+C`).
    pub fn cancel_job_group<B: UserProcBackendPort>(
        &mut self,
        caller_session_id: u32,
        group_id: u32,
        backend: &mut B,
        now_tick: u64,
    ) -> usize {
        let mut mask = self.active_mask;
        let mut count = 0usize;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.hot_session_ids[slot] == caller_session_id
                && self.hot_group_ids[slot] == group_id
            {
                self.cancel_slot(slot, backend, now_tick);
                count += 1;
            }
        }
        count
    }

    /// Cancel the active foreground job (and its full pipeline group) for `session_id` on `Ctrl+C`.
    pub fn interrupt_foreground<B: UserProcBackendPort>(
        &mut self,
        session_id: u32,
        backend: &mut B,
        now_tick: u64,
    ) -> usize {
        let mut fg = self.fg_mask & self.active_mask;
        while fg != 0 {
            let slot = fg.trailing_zeros() as usize;
            fg &= fg - 1;
            if self.hot_session_ids[slot] == session_id {
                let gid = self.hot_group_ids[slot];
                return self.cancel_job_group(session_id, gid, backend, now_tick);
            }
        }
        0
    }

    /// Cascade-cancel all jobs in `session_id`, verify mounts & pending approvals drained via
    /// `backend`, and fail closed (`Busy`) if any session resource remains undrained.
    pub fn teardown_session<B: UserProcBackendPort>(
        &mut self,
        session_id: u32,
        backend: &mut B,
        now_tick: u64,
    ) -> Result<usize, KernelErrorCode> {
        if self.sessions.find_slot(session_id).is_none() {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let mut mask = self.active_mask;
        let mut cancelled = 0usize;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.hot_session_ids[slot] == session_id {
                self.cancel_slot(slot, backend, now_tick);
                cancelled += 1;
            }
        }
        let drain = backend.drain_session_resources(session_id)?;
        if !drain.is_fully_drained() {
            return Err(KernelErrorCode::Busy);
        }
        self.sessions.revoke_session(session_id)?;
        Ok(cancelled)
    }
}
