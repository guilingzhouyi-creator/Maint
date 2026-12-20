//! Ring 2 User Session Table (`UserSessionTable<MAX_SESSIONS>`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, hot/cold SoA lookup).
//!
//! Enforces monotonic capability attenuation: every Ring 2 job spawned inside a session
//! MUST stay strictly within the session's sealed `UserSessionScopeV2` (`tier <= max_tier`,
//! `rights <= max_rights_mask`, memory & concurrency quotas).

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::SVC_MAX_USER_SESSIONS;
use os_abi::error::KernelErrorCode;
use os_abi::pipeline_abi::UserSessionScopeV2;

/// Fixed-capacity Ring 2 user session registry (`1 <= N <= 64`, 0 heap).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct UserSessionTable<const N: usize = SVC_MAX_USER_SESSIONS> {
    active_mask: u64,
    hot_session_ids: [u32; N],
    hot_badges: [u64; N],
    scopes: [UserSessionScopeV2; N],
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
            scopes: [const { UserSessionScopeV2::empty() }; N],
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

    /// Register a sealed [`UserSessionScopeV2`] (rejects duplicate session IDs or badges).
    pub fn register_session(
        &mut self,
        scope: UserSessionScopeV2,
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
        self.scopes[slot] = UserSessionScopeV2::empty();
        self.used_mem_pages[slot] = 0;
        self.active_job_counts[slot] = 0;
        Ok(())
    }

    #[must_use]
    pub fn scope(&self, session_id: u32) -> Option<&UserSessionScopeV2> {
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
