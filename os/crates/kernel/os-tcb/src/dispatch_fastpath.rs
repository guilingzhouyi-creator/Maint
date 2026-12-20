//! Path 0 (Zero-Hash Fastpath) and Path 1 (Single-Pass SipHash Transition) Ring 0 dispatcher.
//!
//! Enforces full capability mediation (`CNode` generation, owner domain, rights bitmask,
//! O(1) principal ceiling LUT) with ZERO SHA-256, ZERO CRC32C, and ZERO URI parsing:
//! - Path 0 (authorized read/query): 0× SHA-256, 0× SipHash, 0× permanent audit append
//!   (denials/faults are still audited via single-pass SipHash-128).
//! - Path 1 (mutating state transition): 0× SHA-256, budget pre-charge + 1× single-pass
//!   SipHash-128 over fixed 80-byte integer metadata into `SeqMacAuditRing`.

use os_abi::arch_port::ArchPort;
use os_abi::codec::pack_u64_pair;
use os_abi::constants::SVC_TIER_T1_REVERSIBLE;
use os_abi::error::KernelErrorCode;
use os_abi::fast_ipc::{FastIpcCapCallV2, FastIpcReplyV2};

use crate::cspace::CapEntry;
use crate::endpoint_ctx::TrustedEndpointHandle;
use crate::state::{AuditRecordInput, KernelState};

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    /// Invoke a same-host integer capability call on the Zero-Hash Fastpath (Path 0) or
    /// Single-Pass SipHash State-Transition Path (Path 1).
    pub fn invoke_fast_cap_call(
        &mut self,
        caller: TrustedEndpointHandle,
        call: &FastIpcCapCallV2,
        exec_fn: impl FnOnce(&CapEntry) -> Result<[u64; 2], KernelErrorCode>,
    ) -> Result<FastIpcReplyV2, KernelErrorCode> {
        call.validate()?;
        let endpoint = *self.endpoints.authenticate(caller)?;
        if endpoint.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let policy_epoch = self.policy.epoch();
        let principal_kind = endpoint.policy_principal_kind()?;
        let ceiling = match self.policy.ceiling_for(principal_kind) {
            Ok(c) => *c,
            Err(err) => {
                return Err(self.audit_fast_reject(call, err, policy_epoch));
            }
        };
        let hot = match self.cspace.verify_hot_access(
            call.cap_slot,
            call.cap_generation,
            call.object_kind,
            endpoint.owner_domain_id,
            call.required_rights,
        ) {
            Ok(h) => h,
            Err(err) => return Err(self.audit_fast_reject(call, err, policy_epoch)),
        };
        let entry = hot.to_fast_cap_entry(call.cap_slot);

        if !call.is_mutating() {
            // Path 0: zero SHA-256, zero SipHash, zero CRC32C, zero permanent audit append on Ok.
            let words = match exec_fn(&entry) {
                Ok(w) => w,
                Err(err) => {
                    return Err(self.audit_fast_reject(call, err, policy_epoch));
                }
            };
            return Ok(FastIpcReplyV2::ok(call.request_id, policy_epoch, 0, words));
        }

        // Path 1: mutating state transition — tier ceiling + budget pre-charge + 1x SipHash-128.
        if ceiling.max_tier < SVC_TIER_T1_REVERSIBLE {
            return Err(self.audit_fast_reject(call, KernelErrorCode::TierDenied, policy_epoch));
        }
        let charge_bytes = u64::from(call.budget_charge_bytes);
        if charge_bytes > ceiling.max_bytes {
            return Err(self.audit_fast_reject(
                call,
                KernelErrorCode::BudgetExhausted,
                policy_epoch,
            ));
        }
        if !self.audit.can_append() {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        if let Err(err) = self.budget.charge(1, charge_bytes, 0, 0) {
            return Err(self.audit_fast_reject(call, err, policy_epoch));
        }
        let words = match exec_fn(&entry) {
            Ok(w) => w,
            Err(err) => {
                return Err(self.audit_fast_reject(call, err, policy_epoch));
            }
        };
        let args_prefix = pack_u64_pair(call.words[0], call.words[1]);
        let uri_prefix = pack_u64_pair(entry.object_ref, call.words[2]);
        let (seq, _) = self.record_audit(AuditRecordInput {
            domain_id: call.domain_id,
            manifest_id: call.operation_id,
            decision: 1,
            error_code: KernelErrorCode::Ok,
            policy_epoch,
            args_prefix,
            uri_prefix,
        })?;
        Ok(FastIpcReplyV2::ok(
            call.request_id,
            policy_epoch,
            seq,
            words,
        ))
    }

    /// Amortized single-trap vectorized capability batch dispatcher:
    /// authenticates `caller` & principal ceiling ONCE per batch, executes all Path-0/Path-1 items
    /// with per-item CSpace + budget enforcement, and folds all mutating items into ONE single-pass
    /// SipHash-128 batch audit entry (reducing audit hashing from `O(N)` to `O(1)`).
    pub fn invoke_fast_cap_batch(
        &mut self,
        caller: TrustedEndpointHandle,
        calls: &[FastIpcCapCallV2],
        replies_out: &mut [FastIpcReplyV2],
        mut exec_fn: impl FnMut(&CapEntry, &FastIpcCapCallV2) -> Result<[u64; 2], KernelErrorCode>,
    ) -> Result<usize, KernelErrorCode> {
        if calls.is_empty() || replies_out.len() < calls.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let endpoint = *self.endpoints.authenticate(caller)?;
        if endpoint.can_approve() {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let policy_epoch = self.policy.epoch();
        let principal_kind = endpoint.policy_principal_kind()?;
        let ceiling = *self.policy.ceiling_for(principal_kind)?;

        let mut succeeded = 0usize;
        let mut mutated_count = 0u64;
        let mut fold_args = 0u64;
        let mut fold_uri = 0u64;
        let mut last_mut_domain = 0u16;
        let mut last_mut_op = 0u32;

        let mut i = 0usize;
        while i < calls.len() {
            let call = &calls[i];
            let err_reply = |code: KernelErrorCode| FastIpcReplyV2 {
                magic: os_abi::constants::ABI_FAST_REPLY_MAGIC,
                abi_version: os_abi::constants::ABI_VERSION,
                status: code as u16,
                request_id: call.request_id,
                policy_epoch,
                audit_seq: 0,
                words: [0, 0],
            };
            if let Err(err) = call.validate() {
                replies_out[i] = err_reply(err);
                i += 1;
                continue;
            }
            let hot = match self.cspace.verify_hot_access(
                call.cap_slot,
                call.cap_generation,
                call.object_kind,
                endpoint.owner_domain_id,
                call.required_rights,
            ) {
                Ok(h) => h,
                Err(err) => {
                    let e = self.audit_batch_reject(call, err, policy_epoch, mutated_count > 0);
                    replies_out[i] = err_reply(e);
                    i += 1;
                    continue;
                }
            };
            let entry = hot.to_fast_cap_entry(call.cap_slot);

            if !call.is_mutating() {
                match exec_fn(&entry, call) {
                    Ok(words) => {
                        replies_out[i] =
                            FastIpcReplyV2::ok(call.request_id, policy_epoch, 0, words);
                        succeeded += 1;
                    }
                    Err(err) => {
                        let e = self.audit_batch_reject(call, err, policy_epoch, mutated_count > 0);
                        replies_out[i] = err_reply(e);
                    }
                }
                i += 1;
                continue;
            }

            if ceiling.max_tier < SVC_TIER_T1_REVERSIBLE {
                let e = self.audit_batch_reject(
                    call,
                    KernelErrorCode::TierDenied,
                    policy_epoch,
                    mutated_count > 0,
                );
                replies_out[i] = err_reply(e);
                i += 1;
                continue;
            }
            let charge_bytes = u64::from(call.budget_charge_bytes);
            if charge_bytes > ceiling.max_bytes {
                let e = self.audit_batch_reject(
                    call,
                    KernelErrorCode::BudgetExhausted,
                    policy_epoch,
                    mutated_count > 0,
                );
                replies_out[i] = err_reply(e);
                i += 1;
                continue;
            }
            if mutated_count == 0 && !self.audit.can_append() {
                replies_out[i] = err_reply(KernelErrorCode::ReceiptSeqOverflow);
                i += 1;
                continue;
            }
            if let Err(err) = self.budget.charge(1, charge_bytes, 0, 0) {
                let e = self.audit_batch_reject(call, err, policy_epoch, mutated_count > 0);
                replies_out[i] = err_reply(e);
                i += 1;
                continue;
            }
            match exec_fn(&entry, call) {
                Ok(words) => {
                    fold_args =
                        fold_args.rotate_left(7) ^ call.words[0] ^ call.words[1].rotate_left(13);
                    fold_uri = fold_uri.rotate_left(11) ^ entry.object_ref ^ call.words[2];
                    last_mut_domain = call.domain_id;
                    last_mut_op = call.operation_id;
                    mutated_count = mutated_count.saturating_add(1);
                    replies_out[i] = FastIpcReplyV2::ok(call.request_id, policy_epoch, 0, words);
                    succeeded += 1;
                }
                Err(err) => {
                    let e = self.audit_batch_reject(call, err, policy_epoch, mutated_count > 0);
                    replies_out[i] = err_reply(e);
                }
            }
            i += 1;
        }

        if mutated_count > 0 {
            let (seq, _) = self.record_audit(AuditRecordInput {
                domain_id: last_mut_domain,
                manifest_id: last_mut_op,
                decision: 1,
                error_code: KernelErrorCode::Ok,
                policy_epoch,
                args_prefix: pack_u64_pair(mutated_count, fold_args),
                uri_prefix: pack_u64_pair(succeeded as u64, fold_uri),
            })?;
            for (r, call) in replies_out.iter_mut().zip(calls.iter()) {
                if r.status == 0 && call.is_mutating() {
                    r.audit_seq = seq;
                }
            }
        }
        Ok(succeeded)
    }

    #[cold]
    fn audit_batch_reject(
        &mut self,
        call: &FastIpcCapCallV2,
        err: KernelErrorCode,
        policy_epoch: u64,
        reserve_folded_slot: bool,
    ) -> KernelErrorCode {
        if reserve_folded_slot && self.audit.remaining_normal_slots() <= 1 {
            return err;
        }
        self.audit_fast_reject(call, err, policy_epoch)
    }

    #[cold]
    fn audit_fast_reject(
        &mut self,
        call: &FastIpcCapCallV2,
        err: KernelErrorCode,
        policy_epoch: u64,
    ) -> KernelErrorCode {
        let cap_word = (u64::from(call.cap_slot) << 32) | u64::from(call.cap_generation);
        let args_prefix = pack_u64_pair(cap_word, call.words[0]);
        let uri_prefix = pack_u64_pair(call.request_id, call.words[2]);
        self.audit_reject_raw(
            call.domain_id,
            call.operation_id,
            err,
            policy_epoch,
            args_prefix,
            uri_prefix,
        )
    }
}
