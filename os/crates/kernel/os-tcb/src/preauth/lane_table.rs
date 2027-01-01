//! Pre-Authorized Locked Pass-Through Processor (`PreAuthLaneTable`, `#![forbid(unsafe_code)]`).
//!
//! - **Control Plane** (`preauth_ctrl.rs`): `open_lane`, `refill_lane_quota`, `revoke_lane`,
//!   `revoke_domain_lanes`.
//! - **Data Plane (`execute_preauth_batch`)**: executes up to 64 `BatchSqe` entries in one Ring 0
//!   entry with 1× `O(1)` epoch/generation + live CNode capability check, 1× bulk budget deduction,
//!   optional O(1) `FixedBufTable` resolution, and Path 0B (0-hash) / Path 1B (single-pass CQE
//!   batch-id + single folded SipHash-128 audit entry).
//! - **Instant O(1) Kill Switch**: `invalidate_all_lanes()` bumps `global_seal_epoch` (~2 ns).

use core::sync::atomic::{AtomicU64, Ordering};

use os_abi::arch_port::ArchPort;
use os_abi::batch_ipc::{
    BatchCqe, BatchSqe, KERN_BATCH_SQE_FLAG_ALL, KERN_BATCH_SQE_FLAG_FIXED_BUF,
    KERN_BATCH_SQE_FLAG_MUTATING, KERN_BATCH_SQE_FLAG_WRITE_BUF, KERN_MAX_BATCH_OPS,
};
use os_abi::bitset_pool::valid_mask_u64;
use os_abi::codec::pack_u64_pair;
use os_abi::error::KernelErrorCode;

use crate::objects::FixedBufTable;
pub use crate::preauth::types::{
    HotPreAuthLane, PREAUTH_FLAG_ALLOW_FIXED_BUF, PREAUTH_FLAG_ALLOW_MUTATING, PreAuthBatchSummary,
    PreAuthHandle, PreAuthOpenSpec,
};
use crate::state::{AuditRecordInput, KernelState};

#[inline(always)]
fn resolve_sqe_buf<const B: usize>(
    sqe: &BatchSqe,
    allow_fb: bool,
    owner_domain_id: u32,
    fixed_bufs: Option<&FixedBufTable<B>>,
) -> Result<Option<u64>, KernelErrorCode> {
    if !sqe.uses_fixed_buf() {
        return Ok(None);
    }
    if !allow_fb {
        return Err(KernelErrorCode::PermissionDenied);
    }
    let tbl = fixed_bufs.ok_or(KernelErrorCode::SlotNotFound)?;
    tbl.resolve_slice_fast(
        sqe.buf_slot,
        owner_domain_id,
        sqe.buf_offset,
        sqe.buf_len,
        sqe.writes_fixed_buf(),
    )
    .map(Some)
}

/// Cache-line-aligned pre-authorized locked pass-through lane table (`MAX_LANES <= 64`).
#[repr(C, align(64))]
#[derive(Debug)]
pub struct PreAuthLaneTable<const MAX_LANES: usize = 64> {
    pub(crate) global_seal_epoch: AtomicU64,
    pub(crate) active_mask: AtomicU64,
    pub(crate) lanes: [HotPreAuthLane; MAX_LANES],
    pub(crate) cap_gens: [u32; MAX_LANES],
}

impl<const MAX_LANES: usize> Default for PreAuthLaneTable<MAX_LANES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_LANES: usize> PreAuthLaneTable<MAX_LANES> {
    pub(crate) const VALID_MASK: u64 = {
        assert!(MAX_LANES > 0);
        valid_mask_u64(MAX_LANES)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            global_seal_epoch: AtomicU64::new(1),
            active_mask: AtomicU64::new(0),
            lanes: [const { HotPreAuthLane::empty() }; MAX_LANES],
            cap_gens: [0u32; MAX_LANES],
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn seal_epoch(&self) -> u64 {
        self.global_seal_epoch.load(Ordering::Acquire)
    }

    #[inline(always)]
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_mask.load(Ordering::Acquire).count_ones() as usize
    }

    /// O(1) instant kill-switch (~2 ns): bumps `global_seal_epoch`, immediately failing closed
    /// every pre-authorized pass-through lane across the entire kernel without walking queues.
    #[inline(always)]
    pub fn invalidate_all_lanes(&self) -> u64 {
        self.global_seal_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    /// Ultra-fast pass-through batch execution (`1..=64` SQEs in one Ring 0 entry).
    #[inline]
    // ALLOW_REASON: explicit zero-alloc Ring 0 batch pass-through arguments without heap wrappers.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_preauth_batch<
        P: ArchPort,
        const C: usize,
        const A: usize,
        const Q: usize,
        const B: usize,
    >(
        &mut self,
        state: &mut KernelState<P, C, A, Q>,
        handle: PreAuthHandle,
        sqes: &[BatchSqe],
        fixed_bufs: Option<&FixedBufTable<B>>,
        cqes_out: &mut [BatchCqe],
        mut exec_fn: impl FnMut(
            &HotPreAuthLane,
            &BatchSqe,
            Option<u64>,
        ) -> Result<[u64; 2], KernelErrorCode>,
    ) -> Result<PreAuthBatchSummary, KernelErrorCode> {
        if sqes.is_empty() || sqes.len() > KERN_MAX_BATCH_OPS || cqes_out.len() < sqes.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let idx = usize::from(handle.lane_id);
        let active = self.active_mask.load(Ordering::Acquire);
        if idx >= MAX_LANES || (active & (1u64 << idx)) == 0 {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let cur_seal = self.global_seal_epoch.load(Ordering::Acquire);
        let lane_snap = self.lanes[idx];
        if lane_snap.generation != handle.generation
            || lane_snap.bound_seal_epoch != handle.seal_epoch
            || lane_snap.bound_seal_epoch != cur_seal
        {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        // Verify backing CNode capability is still live at original generation (zero TOCTOU).
        if state
            .cspace
            .lookup_hot(lane_snap.cap_slot, self.cap_gens[idx])
            .is_none()
        {
            self.revoke_lane(handle.lane_id);
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let batch_n = sqes.len() as u64;
        if lane_snap.remaining_ops < batch_n {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let allow_mut = (lane_snap.flags & PREAUTH_FLAG_ALLOW_MUTATING) != 0;
        let allow_fb = (lane_snap.flags & PREAUTH_FLAG_ALLOW_FIXED_BUF) != 0;
        let policy_epoch = state.policy.epoch();
        let expected_lane_u32 = u32::from(handle.lane_id);
        let expected_gen = handle.generation;

        // Branchless bitwise pre-scan validates lane binding, structural flags, and byte budget.
        let mut lane_diff = 0u32;
        let mut flags_or = 0u16;
        let mut flags_and = u16::MAX;
        let mut reserved_or = 0u64;
        let mut zero_id_or = 0u64;
        let mut total_buf_bytes = 0u64;
        for sqe in sqes {
            lane_diff |= (sqe.lane_handle ^ expected_lane_u32) | (sqe.lane_gen ^ expected_gen);
            flags_or |= sqe.op_flags;
            flags_and &= sqe.op_flags;
            reserved_or |= sqe.reserved;
            zero_id_or |= u64::from(sqe.operation_id == 0 || sqe.request_id == 0);
            total_buf_bytes += u64::from(sqe.buf_len);
        }
        if lane_diff != 0 {
            return Err(KernelErrorCode::InvalidGeneration);
        }
        let any_mut_batch = (flags_or & KERN_BATCH_SQE_FLAG_MUTATING) != 0;
        if any_mut_batch {
            if !allow_mut {
                return Err(KernelErrorCode::PermissionDenied);
            }
            if !state.audit.can_append() {
                return Err(KernelErrorCode::ReceiptSeqOverflow);
            }
        }
        let write_without_fb = (flags_or & KERN_BATCH_SQE_FLAG_WRITE_BUF) != 0
            && (flags_and & KERN_BATCH_SQE_FLAG_FIXED_BUF) == 0;
        let all_valid = reserved_or == 0
            && (flags_or & !KERN_BATCH_SQE_FLAG_ALL) == 0
            && zero_id_or == 0
            && !write_without_fb;
        let all_mut_clean = (flags_and & KERN_BATCH_SQE_FLAG_MUTATING) != 0;

        let cqes_slice = &mut cqes_out[..sqes.len()];

        // Fast Path 0B: clean read-only batch — zero audit, zero fold math, zero byte accounting.
        if all_valid && !any_mut_batch {
            let (mut succeeded, mut failed) = (0usize, 0usize);
            for (sqe, cqe_slot) in sqes.iter().zip(cqes_slice.iter_mut()) {
                let resolved_va =
                    match resolve_sqe_buf(sqe, allow_fb, lane_snap.owner_domain_id, fixed_bufs) {
                        Ok(va) => va,
                        Err(err) => {
                            *cqe_slot = BatchCqe::err(sqe.request_id, err);
                            failed += 1;
                            continue;
                        }
                    };
                match exec_fn(&lane_snap, sqe, resolved_va) {
                    Ok(res) => {
                        *cqe_slot = BatchCqe::ok(sqe.request_id, 0, res);
                        succeeded += 1;
                    }
                    Err(err) => {
                        *cqe_slot = BatchCqe::err(sqe.request_id, err);
                        let _ = state.audit_reject_raw(
                            lane_snap.domain_id,
                            sqe.operation_id,
                            err,
                            policy_epoch,
                            pack_u64_pair(sqe.request_id, sqe.words[0]),
                            pack_u64_pair(lane_snap.object_ref, sqe.words[1]),
                        );
                        failed += 1;
                    }
                }
            }
            self.lanes[idx].remaining_ops -= batch_n;
            return Ok(PreAuthBatchSummary {
                total_submitted: sqes.len(),
                succeeded,
                failed,
                mutating_succeeded: 0,
                audit_seq: 0,
            });
        }

        let (mut succeeded, mut failed, mut mut_ok) = (0usize, 0usize, 0usize);
        let mut bytes_used = 0u64;
        let mut fold_a = os_abi::constants::HASH_SPLITMIX64_GAMMA ^ lane_snap.object_ref;
        let mut fold_b = ((sqes.len() as u64) << 32) | u64::from(lane_snap.cap_slot);
        let mut last_mut_op = 0u32;
        let predicted_batch_id = state.audit.next_seq() as u32;
        let mut stamped_predicted = false;

        // Fast Path 1B: clean all-mutating batch within budget — stamps predicted `audit_batch_id`
        // on the single CQE write pass (eliminating the second 2 KiB CQE patch loop!).
        if all_valid && all_mut_clean && total_buf_bytes <= lane_snap.remaining_bytes {
            stamped_predicted = true;
            for (sqe, cqe_slot) in sqes.iter().zip(cqes_slice.iter_mut()) {
                let resolved_va =
                    match resolve_sqe_buf(sqe, allow_fb, lane_snap.owner_domain_id, fixed_bufs) {
                        Ok(va) => va,
                        Err(err) => {
                            *cqe_slot = BatchCqe::err(sqe.request_id, err);
                            failed += 1;
                            continue;
                        }
                    };
                match exec_fn(&lane_snap, sqe, resolved_va) {
                    Ok(res) => {
                        *cqe_slot = BatchCqe::ok(sqe.request_id, predicted_batch_id, res);
                        succeeded += 1;
                        mut_ok += 1;
                        last_mut_op = sqe.operation_id;
                        let len_u64 = u64::from(sqe.buf_len);
                        bytes_used += len_u64;
                        fold_a = fold_a.rotate_left(7)
                            ^ sqe.request_id
                            ^ ((sqe.operation_id as u64) << 32)
                            ^ len_u64;
                        fold_b = fold_b.rotate_left(11) ^ sqe.words[0] ^ res[0];
                    }
                    Err(err) => {
                        *cqe_slot = BatchCqe::err(sqe.request_id, err);
                        let _ = state.audit_reject_raw(
                            lane_snap.domain_id,
                            sqe.operation_id,
                            err,
                            policy_epoch,
                            pack_u64_pair(sqe.request_id, sqe.words[0]),
                            pack_u64_pair(lane_snap.object_ref, sqe.words[1]),
                        );
                        failed += 1;
                    }
                }
            }
        } else {
            for (sqe, cqe_slot) in sqes.iter().zip(cqes_slice.iter_mut()) {
                if let Err(err) = sqe.validate() {
                    *cqe_slot = BatchCqe::err(sqe.request_id, err);
                    failed += 1;
                    continue;
                }
                let is_mut = sqe.is_mutating();
                let charge = u64::from(sqe.buf_len);
                if is_mut && bytes_used.saturating_add(charge) > lane_snap.remaining_bytes {
                    *cqe_slot = BatchCqe::err(sqe.request_id, KernelErrorCode::BudgetExhausted);
                    let _ = state.audit_reject_raw(
                        lane_snap.domain_id,
                        sqe.operation_id,
                        KernelErrorCode::BudgetExhausted,
                        policy_epoch,
                        pack_u64_pair(sqe.request_id, charge),
                        pack_u64_pair(lane_snap.object_ref, sqe.words[0]),
                    );
                    failed += 1;
                    continue;
                }
                let resolved_va =
                    match resolve_sqe_buf(sqe, allow_fb, lane_snap.owner_domain_id, fixed_bufs) {
                        Ok(va) => va,
                        Err(err) => {
                            *cqe_slot = BatchCqe::err(sqe.request_id, err);
                            failed += 1;
                            continue;
                        }
                    };
                match exec_fn(&lane_snap, sqe, resolved_va) {
                    Ok(res) => {
                        *cqe_slot = BatchCqe::ok(sqe.request_id, 0, res);
                        succeeded += 1;
                        if is_mut {
                            mut_ok += 1;
                            bytes_used = bytes_used.saturating_add(charge);
                            last_mut_op = sqe.operation_id;
                            fold_a = fold_a.rotate_left(7)
                                ^ sqe.request_id
                                ^ ((sqe.operation_id as u64) << 32)
                                ^ charge;
                            fold_b = fold_b.rotate_left(11) ^ sqe.words[0] ^ res[0];
                        }
                    }
                    Err(err) => {
                        *cqe_slot = BatchCqe::err(sqe.request_id, err);
                        let _ = state.audit_reject_raw(
                            lane_snap.domain_id,
                            sqe.operation_id,
                            err,
                            policy_epoch,
                            pack_u64_pair(sqe.request_id, sqe.words[0]),
                            pack_u64_pair(lane_snap.object_ref, sqe.words[1]),
                        );
                        failed += 1;
                    }
                }
            }
        }

        self.lanes[idx].remaining_ops -= batch_n;
        self.lanes[idx].remaining_bytes -= bytes_used;
        let mut audit_seq = 0u64;
        if mut_ok > 0 {
            let (seq, _) = state.record_audit(AuditRecordInput {
                domain_id: lane_snap.domain_id,
                manifest_id: last_mut_op,
                decision: 1,
                error_code: KernelErrorCode::Ok,
                policy_epoch,
                args_prefix: pack_u64_pair(fold_a, (mut_ok as u64) | (bytes_used << 16)),
                uri_prefix: pack_u64_pair(fold_b, lane_snap.object_ref),
            })?;
            audit_seq = seq;
            let batch_id = seq as u32;
            if !stamped_predicted || batch_id != predicted_batch_id {
                for (sqe, cqe) in sqes.iter().zip(cqes_slice.iter_mut()) {
                    if cqe.status == KernelErrorCode::Ok as u16 && sqe.is_mutating() {
                        cqe.audit_batch_id = batch_id;
                    }
                }
            }
        }
        Ok(PreAuthBatchSummary {
            total_submitted: sqes.len(),
            succeeded,
            failed,
            mutating_succeeded: mut_ok,
            audit_seq,
        })
    }
}

// ── Consolidated Submodule: `ctrl` ─────────────────────────────────────
/// Control-plane lifecycle methods for [`crate::preauth::PreAuthLaneTable`]
/// (`open_lane`, `refill_lane_quota`, `revoke_lane`, `revoke_domain_lanes`).
pub(crate) mod ctrl {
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
}

// ── Consolidated Submodule: `types` ─────────────────────────────────────
/// Cache-line-aligned descriptor and handle types for [`crate::preauth::PreAuthLaneTable`].
pub mod types {
    pub const PREAUTH_FLAG_ALLOW_MUTATING: u8 = 1 << 0;
    pub const PREAUTH_FLAG_ALLOW_FIXED_BUF: u8 = 1 << 1;

    /// Generation- and epoch-sealed handle returned to an authorized domain on `open_lane`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PreAuthHandle {
        pub lane_id: u16,
        pub generation: u32,
        pub seal_epoch: u64,
    }

    /// Control-plane parameters for opening a pre-authorized locked pass-through lane.
    #[derive(Debug, Clone, Copy)]
    pub struct PreAuthOpenSpec {
        pub cap_slot: u32,
        pub cap_generation: u32,
        pub domain_id: u16,
        pub object_kind: u16,
        pub required_rights: u32,
        pub allow_mutating: bool,
        pub allow_fixed_buf: bool,
        pub quota_ops: u64,
        pub quota_bytes: u64,
    }

    /// Summary returned by [`crate::preauth::PreAuthLaneTable::execute_preauth_batch`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct PreAuthBatchSummary {
        pub total_submitted: usize,
        pub succeeded: usize,
        pub failed: usize,
        pub mutating_succeeded: usize,
        pub audit_seq: u64,
    }

    /// Exact 64-byte cache-line-aligned hot pass-through lane descriptor (`1` per 64 B L1d line).
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct HotPreAuthLane {
        pub bound_seal_epoch: u64,
        pub remaining_ops: u64,
        pub remaining_bytes: u64,
        pub object_ref: u64,
        pub badge: u64,
        pub generation: u32,
        pub owner_domain_id: u32,
        pub allowed_rights: u32,
        pub cap_slot: u32,
        pub domain_id: u16,
        pub object_kind: u16,
        pub max_tier: u8,
        pub flags: u8,
        pub _pad: u16,
    }

    const _: () = {
        assert!(core::mem::size_of::<HotPreAuthLane>() == 64);
        assert!(core::mem::align_of::<HotPreAuthLane>() == 64);
    };

    impl HotPreAuthLane {
        pub(crate) const fn empty() -> Self {
            Self {
                bound_seal_epoch: 0,
                remaining_ops: 0,
                remaining_bytes: 0,
                object_ref: 0,
                badge: 0,
                generation: 1,
                owner_domain_id: 0,
                allowed_rights: 0,
                cap_slot: 0,
                domain_id: 0,
                object_kind: 0,
                max_tier: 0,
                flags: 0,
                _pad: 0,
            }
        }
    }
}
