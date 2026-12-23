//! Control-plane lifecycle methods for [`crate::preauth::PreAuthLaneTable`]
//! (`open_lane`, `refill_lane_quota`, `revoke_lane`, `revoke_domain_lanes`).

use core::sync::atomic::Ordering;

use os_abi::arch_port::ArchPort;
use os_abi::constants::{KERN_CAP_RIGHT_WRITE, SVC_TIER_T1_REVERSIBLE};
use os_abi::error::KernelErrorCode;

use crate::endpoint_ctx::TrustedEndpointHandle;
use crate::preauth::lane_table::PreAuthLaneTable;
use crate::preauth::types::{
    HotPreAuthLane, PREAUTH_FLAG_ALLOW_FIXED_BUF, PREAUTH_FLAG_ALLOW_MUTATING, PreAuthHandle,
    PreAuthOpenSpec,
};
use crate::state::KernelState;

impl<const MAX_LANES: usize> PreAuthLaneTable<MAX_LANES> {
    /// Control-plane slow path: validate endpoint, policy ceiling, hot capability, and pre-charge
    /// bounded `(quota_ops, quota_bytes)` from `KernelState::budget`, minting a sealed 64 B lane.
    pub fn open_lane<P: ArchPort, const C: usize, const A: usize, const Q: usize>(
        &mut self,
        state: &mut KernelState<P, C, A, Q>,
        caller: TrustedEndpointHandle,
        spec: &PreAuthOpenSpec,
    ) -> Result<PreAuthHandle, KernelErrorCode> {
        if spec.quota_ops == 0 || spec.domain_id == 0 || spec.required_rights == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let endpoint = *state.endpoints.authenticate(caller)?;
        if endpoint.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let ceiling = *state
            .policy
            .ceiling_for(endpoint.policy_principal_kind()?)?;
        if spec.allow_mutating && ceiling.max_tier < SVC_TIER_T1_REVERSIBLE {
            return Err(KernelErrorCode::TierDenied);
        }
        let req_rights = if spec.allow_mutating {
            spec.required_rights | KERN_CAP_RIGHT_WRITE
        } else {
            spec.required_rights
        };
        let hot = state.cspace.verify_hot_access(
            spec.cap_slot,
            spec.cap_generation,
            spec.object_kind,
            endpoint.owner_domain_id,
            req_rights,
        )?;
        if spec.quota_bytes > ceiling.max_bytes {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let cur_active = self.active_mask.load(Ordering::Acquire);
        let free = (!cur_active) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        if spec.allow_mutating {
            state
                .budget
                .charge(spec.quota_ops, spec.quota_bytes, 0, 0)?;
        }
        let slot = free.trailing_zeros() as usize;
        let lane_gen = self.lanes[slot].generation;
        let seal_epoch = self.global_seal_epoch.load(Ordering::Acquire);
        let flags = (u8::from(spec.allow_mutating) * PREAUTH_FLAG_ALLOW_MUTATING)
            | (u8::from(spec.allow_fixed_buf) * PREAUTH_FLAG_ALLOW_FIXED_BUF);
        self.lanes[slot] = HotPreAuthLane {
            bound_seal_epoch: seal_epoch,
            remaining_ops: spec.quota_ops,
            remaining_bytes: spec.quota_bytes,
            object_ref: hot.object_ref,
            badge: hot.badge,
            generation: lane_gen,
            owner_domain_id: hot.owner_domain_id,
            allowed_rights: req_rights,
            cap_slot: spec.cap_slot,
            domain_id: spec.domain_id,
            object_kind: hot.kind,
            max_tier: ceiling.max_tier,
            flags,
            _pad: 0,
        };
        self.cap_gens[slot] = spec.cap_generation;
        self.active_mask
            .store(cur_active | (1u64 << slot), Ordering::Release);
        Ok(PreAuthHandle {
            lane_id: slot as u16,
            generation: lane_gen,
            seal_epoch,
        })
    }

    /// Top-up lane ops/bytes quota on a verified live lane (benchmark/recycling helper).
    pub fn refill_lane_quota(
        &mut self,
        handle: PreAuthHandle,
        ops: u64,
        bytes: u64,
    ) -> Result<(), KernelErrorCode> {
        let idx = usize::from(handle.lane_id);
        let active = self.active_mask.load(Ordering::Acquire);
        let cur_seal = self.global_seal_epoch.load(Ordering::Acquire);
        if idx >= MAX_LANES
            || (active & (1u64 << idx)) == 0
            || self.lanes[idx].generation != handle.generation
            || self.lanes[idx].bound_seal_epoch != handle.seal_epoch
            || self.lanes[idx].bound_seal_epoch != cur_seal
        {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        self.lanes[idx].remaining_ops = self.lanes[idx].remaining_ops.saturating_add(ops);
        self.lanes[idx].remaining_bytes = self.lanes[idx].remaining_bytes.saturating_add(bytes);
        Ok(())
    }

    pub fn revoke_lane(&mut self, lane_id: u16) -> bool {
        let idx = usize::from(lane_id);
        let active = self.active_mask.load(Ordering::Acquire);
        if idx >= MAX_LANES || (active & (1u64 << idx)) == 0 {
            return false;
        }
        self.clear_lane(idx);
        self.active_mask
            .store(active & !(1u64 << idx), Ordering::Release);
        true
    }

    pub fn revoke_domain_lanes(&mut self, owner_domain_id: u32) -> usize {
        let mut active = self.active_mask.load(Ordering::Acquire);
        let mut scan = active;
        let mut removed = 0usize;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.lanes[idx].owner_domain_id == owner_domain_id {
                self.clear_lane(idx);
                active &= !(1u64 << idx);
                removed += 1;
            }
        }
        if removed > 0 {
            self.active_mask.store(active, Ordering::Release);
        }
        removed
    }

    #[inline(always)]
    fn clear_lane(&mut self, idx: usize) {
        let next_gen = self.lanes[idx].generation.wrapping_add(1);
        self.lanes[idx] = HotPreAuthLane::empty();
        self.lanes[idx].generation = if next_gen == 0 { 1 } else { next_gen };
        self.cap_gens[idx] = 0;
    }
}
