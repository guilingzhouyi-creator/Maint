//! Native receipt lookup and cancellation state-machine helpers for `KernelState`
//! (`#![no_std]`, zero-alloc, `#![forbid(unsafe_code)]`).

use os_abi::arch_port::ArchPort;
use os_abi::bus_frame::OperationManifestV2;
use os_abi::constants::{ABI_DOM_ARGS_V1, ABI_DOM_INTENT_V1, SVC_TIER_T0_READ_ONLY};
use os_abi::crypto::{domain_hash, sha256_one_block};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{NativeCapRef, NativeOpKind, NativeReplyV2, OperationPhase};
use os_abi::uri::CanonicalUriV2;

use crate::cspace::CapSpace;
use crate::governance::receipt::{ReceiptEntry, ReceiptKey};
use crate::manifest::{manifest_is_public_discovery, manifest_required_cap_rights};
use crate::state::KernelState;

/// Domain-separated SHA-256 of kernel-visible canonical TLV args.
#[must_use]
pub fn args_sha256(args_tlv: &[u8]) -> [u8; 32] {
    domain_hash(ABI_DOM_ARGS_V1, args_tlv)
}

/// First 16 bytes of a 32-byte digest for compact audit summaries.
#[must_use]
pub fn prefix16(hash: &[u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

/// Dispatch options distinguishing native endpoint-bound calls from framed port adapters.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NativeDispatchOpts {
    pub(crate) expected_owner: Option<u32>,
    pub(crate) require_mutating_idempotency_key: bool,
    pub(crate) confirm_delivery: bool,
}

/// Compute deterministic intent hash binding args, expected CAS version, and mode (1 SHA-256 block).
#[must_use]
pub const fn compute_intent_sha256(
    args_hash: &[u8; 32],
    expected_version: u64,
    mode: u8,
) -> [u8; 32] {
    let mut buf = [0u8; 50];
    let mut i = 0usize;
    while i < 9 {
        buf[i] = ABI_DOM_INTENT_V1[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < 32 {
        buf[9 + j] = args_hash[j];
        j += 1;
    }
    let vb = expected_version.to_le_bytes();
    let mut k = 0usize;
    while k < 8 {
        buf[41 + k] = vb[k];
        k += 1;
    }
    buf[49] = mode;
    sha256_one_block(&buf)
}

/// Validate EVERY capability reference carried by a request; if ANY slot fails (including
/// secondary slots after slot 0), the entire frame is rejected fail-closed.
pub(crate) fn validate_all_cap_slots<const CAPS: usize>(
    cspace: &CapSpace<CAPS, CAPS>,
    caps: &[NativeCapRef],
    expected_owner_domain: Option<u32>,
    manifest: &OperationManifestV2,
) -> Result<bool, KernelErrorCode> {
    if caps.len() > usize::from(manifest.max_cap_slots) {
        return Err(KernelErrorCode::InvalidTransfer);
    }
    if caps.is_empty() {
        return if manifest_is_public_discovery(manifest) {
            Ok(true)
        } else {
            Err(KernelErrorCode::PermissionDenied)
        };
    }
    let required_primary = manifest_required_cap_rights(manifest);
    for (idx, cap) in caps.iter().enumerate() {
        cap.validate()?;
        let Some(entry) = cspace.lookup_hot(cap.slot, cap.generation) else {
            return Err(KernelErrorCode::InvalidGeneration);
        };
        if entry.kind != cap.object_kind {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if let Some(owner) = expected_owner_domain
            && entry.owner_domain_id != owner
        {
            return Err(KernelErrorCode::OwnerMismatch);
        }
        if (entry.rights & cap.rights_mask) != cap.rights_mask {
            return Err(KernelErrorCode::InvalidRights);
        }
        if idx == 0 && manifest.required_tier != SVC_TIER_T0_READ_ONLY {
            let has_required = (cap.rights_mask & required_primary) == required_primary
                && (entry.rights & required_primary) == required_primary;
            if !has_required {
                return Err(KernelErrorCode::InvalidRights);
            }
        }
    }
    Ok(true)
}

/// Zero-copy borrowed request view shared by native and framed dispatchers (eliminates 512 B
/// `args_tlv` copy and duplicate manifest/hash passes).
#[derive(Debug, Clone, Copy)]
pub(crate) struct NativeRequestView<'a> {
    pub(crate) domain_id: u16,
    pub(crate) operation_id: u32,
    pub(crate) op_kind: NativeOpKind,
    pub(crate) request_id: u64,
    pub(crate) idempotency_key: u64,
    pub(crate) expected_version: u64,
    pub(crate) approval_id: u64,
    pub(crate) target_uri: &'a CanonicalUriV2,
    pub(crate) caps: &'a [NativeCapRef],
    pub(crate) args_slice: &'a [u8],
}

pub(crate) struct NativeCancelCtx {
    pub(crate) key: ReceiptKey,
    pub(crate) args_hash: [u8; 32],
    pub(crate) args_pfx: [u8; 16],
    pub(crate) uri_pfx: [u8; 16],
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    /// Read-only `NativeOpKind::QueryReceipt` lookup; never consumes budget or triggers side effects.
    pub(crate) fn handle_native_query_receipt(
        &self,
        req: &NativeRequestView<'_>,
        session_badge: u64,
        mut reply: NativeReplyV2,
    ) -> Result<NativeReplyV2, KernelErrorCode> {
        if req.idempotency_key == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let key = ReceiptKey {
            boot_generation: self.boot_generation(),
            session_badge,
            domain_id: req.domain_id,
            tool_id: req.operation_id,
            uri_sha256: req.target_uri.sha256(),
            idempotency_key: req.idempotency_key,
        };
        let Some(found) = self.receipts.lookup(&key).copied() else {
            reply.phase = OperationPhase::Unknown;
            reply.status = KernelErrorCode::ResourceNotFound;
            return Ok(reply);
        };
        reply.status = found.status;
        reply.phase = found.phase;
        reply.receipt_seq = found.receipt_seq;
        reply.audit_chain_prefix = found.audit_chain_prefix;
        reply.approval_id = found.approval_id;
        reply.version_before = found.rev_before;
        reply.version_after = found.rev_after;
        reply.delivery_confirmed = found.delivery_confirmed;
        reply.body[..8].copy_from_slice(&found.permit_id.to_le_bytes());
        Ok(reply)
    }

    /// Handle `NativeOpKind::Cancel` idempotently and fail-closed: committed receipts never
    /// report `Cancelled`, and full unconfirmed receipt tables reject before mutating audit state.
    pub(crate) fn handle_native_cancel(
        &mut self,
        req: &NativeRequestView<'_>,
        ctx: NativeCancelCtx,
        mut reply: NativeReplyV2,
    ) -> Result<NativeReplyV2, KernelErrorCode> {
        if req.idempotency_key != 0 {
            if let Some(existing) = self.receipts.lookup(&ctx.key).copied() {
                if existing.phase != OperationPhase::Cancelled {
                    let _ = self.record_audit(crate::state::AuditRecordInput {
                        domain_id: req.domain_id,
                        manifest_id: req.operation_id,
                        decision: 0,
                        error_code: KernelErrorCode::ApprovalConflict,
                        policy_epoch: self.policy.epoch(),
                        args_prefix: ctx.args_pfx,
                        uri_prefix: ctx.uri_pfx,
                    })?;
                    reply.status = KernelErrorCode::ApprovalConflict;
                } else {
                    reply.status = existing.status;
                }
                reply.phase = existing.phase;
                reply.receipt_seq = existing.receipt_seq;
                reply.audit_chain_prefix = existing.audit_chain_prefix;
                reply.approval_id = existing.approval_id;
                reply.version_before = existing.rev_before;
                reply.version_after = existing.rev_after;
                reply.delivery_confirmed = existing.delivery_confirmed;
                return Ok(reply);
            }
            if !self.receipts.can_record(&ctx.key) {
                return Err(KernelErrorCode::QuotaExceeded);
            }
        }
        if !self.audit.can_append() {
            return Err(KernelErrorCode::ReceiptSeqOverflow);
        }
        let (seq, mac) = self.record_audit(crate::state::AuditRecordInput {
            domain_id: req.domain_id,
            manifest_id: req.operation_id,
            decision: 0,
            error_code: KernelErrorCode::InvalidRequest,
            policy_epoch: self.policy.epoch(),
            args_prefix: ctx.args_pfx,
            uri_prefix: ctx.uri_pfx,
        })?;
        let prefix = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        if req.idempotency_key != 0 {
            self.receipts.record(ReceiptEntry {
                key: ctx.key,
                intent_sha256: compute_intent_sha256(&ctx.args_hash, req.expected_version, 2),
                phase: OperationPhase::Cancelled,
                status: KernelErrorCode::InvalidRequest,
                receipt_seq: seq,
                audit_chain_prefix: prefix,
                approval_id: req.approval_id,
                permit_id: 0,
                rev_before: req.expected_version,
                rev_after: req.expected_version,
                delivery_confirmed: true,
                updated_tick: self.tick(),
            })?;
        }
        reply.status = KernelErrorCode::InvalidRequest;
        reply.phase = OperationPhase::Cancelled;
        reply.receipt_seq = seq;
        reply.audit_chain_prefix = prefix;
        Ok(reply)
    }
}
