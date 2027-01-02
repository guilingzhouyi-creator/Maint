//! Bus frame codec helpers and `Ring0ClientPort` framed dispatcher delegating to `dispatch_native`.

use os_abi::arch_port::ArchPort;
use os_abi::bus_frame::BusFrameHeader;
use os_abi::bus_payload::{ActionPayloadView, ElicitationRespondPayload};
use os_abi::bus_reply::{BusReplyHeader, CapTransferDesc};
use os_abi::codec::pack_u64_pair;
use os_abi::constants::{
    ABI_BUS_REPLY_MAGIC, ABI_MAX_BUS_PAYLOAD_BYTES, ABI_NATIVE_INLINE_PAYLOAD_MAX, ABI_VERSION,
    BUS_FLAG_APPROVAL_CHANNEL, BUS_FLAG_CANCEL, BUS_OP_CANCEL_NOTIFY, BUS_OP_ELICITATION_RESPOND,
    KERN_MAX_CAP_TRANSFER_SLOTS, SVC_OP_MODE_EXECUTE, SVC_OP_MODE_PREVIEW,
    SVC_OP_MODE_QUERY_RECEIPT,
};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{NativeCapRef, NativeOpKind, OperationPhase};
use os_abi::tlv::parse_dispatch_tlv_meta;

use crate::dispatch::native::{NativeDispatchOpts, prefix16};
use crate::dispatch::native_receipt::NativeRequestView;
use crate::governance::approval::ApprovalEndpointProof;
use crate::state::{AuditRecordInput, KernelState};

/// Header metadata for [`encode_reply`].
#[derive(Debug, Clone, Copy)]
pub struct ReplyFrameMeta {
    pub status_code: u16,
    pub flags: u16,
    pub domain_id: u16,
    pub schema_id: u16,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub receipt_seq: u64,
    pub audit_chain_prefix: u32,
}

/// Parse the 64-byte bus header and full frame directly (single header CRC + payload||caps CRC).
pub fn parse_frame(request: &[u8]) -> Result<(BusFrameHeader, &[u8], usize), KernelErrorCode> {
    BusFrameHeader::parse_and_validate_frame(request)
}

/// Decode one out-of-band `CapTransferDesc` at `caps_offset + index * 32` without re-serializing.
pub fn parse_cap_transfer(
    request: &[u8],
    caps_offset: usize,
    index: usize,
) -> Result<CapTransferDesc, KernelErrorCode> {
    let start = caps_offset
        .checked_add(
            index
                .checked_mul(32)
                .ok_or(KernelErrorCode::InvalidLength)?,
        )
        .ok_or(KernelErrorCode::InvalidLength)?;
    let end = start
        .checked_add(32)
        .ok_or(KernelErrorCode::InvalidLength)?;
    let Some(slice) = request.get(start..end) else {
        return Err(KernelErrorCode::InvalidLength);
    };
    let mut buf = [0u8; 32];
    buf.copy_from_slice(slice);
    CapTransferDesc::parse_and_validate(&buf)
}

/// Encode an `BusReplyHeader` (with payload CRC) + payload + optional cap descriptors.
pub fn encode_reply(
    meta: &ReplyFrameMeta,
    payload: &[u8],
    caps: &[CapTransferDesc],
    out: &mut [u8],
) -> Result<usize, KernelErrorCode> {
    if payload.len() > ABI_MAX_BUS_PAYLOAD_BYTES
        || caps.len() > usize::from(KERN_MAX_CAP_TRANSFER_SLOTS)
    {
        return Err(KernelErrorCode::InvalidLength);
    }
    let total = 64usize
        .checked_add(payload.len())
        .and_then(|v| v.checked_add(caps.len() * 32))
        .ok_or(KernelErrorCode::InvalidLength)?;
    if out.len() < total {
        return Err(KernelErrorCode::BufferTooSmall);
    }
    let payload_crc32c = os_abi::codec::crc32c_abi(payload);
    let hdr = BusReplyHeader {
        magic: ABI_BUS_REPLY_MAGIC,
        abi_version: ABI_VERSION,
        status_code: meta.status_code,
        flags: meta.flags,
        schema_id: meta.schema_id,
        domain_id: meta.domain_id,
        cap_slots_count: caps.len() as u16,
        request_id: meta.request_id,
        policy_epoch: meta.policy_epoch,
        receipt_seq: meta.receipt_seq,
        payload_len: payload.len() as u32,
        reserved0: 0,
        reserved1: 0,
        payload_crc32c,
        audit_chain_prefix: meta.audit_chain_prefix,
        header_crc32c: 0,
        reserved2: 0,
    };
    out[..64].copy_from_slice(&hdr.to_le_bytes());
    out[64..64 + payload.len()].copy_from_slice(payload);
    let mut pos = 64 + payload.len();
    for cap in caps {
        out[pos..pos + 32].copy_from_slice(&cap.to_le_bytes());
        pos += 32;
    }
    Ok(pos)
}

#[must_use]
pub(crate) fn encode_receipt_body(
    phase: OperationPhase,
    status: KernelErrorCode,
    permit_id: u64,
) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = phase as u8;
    out[1] = 0;
    out[2..4].copy_from_slice(&status.as_u16().to_le_bytes());
    out[4..8].copy_from_slice(&0u32.to_le_bytes());
    out[8..16].copy_from_slice(&permit_id.to_le_bytes());
    out
}

pub(crate) fn dispatch_elicitation_respond<
    P: ArchPort,
    const CAPS: usize,
    const AUDIT: usize,
    const APPROVALS: usize,
>(
    state: &mut KernelState<P, CAPS, AUDIT, APPROVALS>,
    header: &BusFrameHeader,
    payload_bytes: &[u8],
    out_reply: &mut [u8],
) -> Result<usize, KernelErrorCode> {
    let Some(ep) = state.endpoints.find_by_badge(header.session_badge).copied() else {
        return Err(KernelErrorCode::PermissionDenied);
    };
    if !ep.can_approve()
        || (header.flags & BUS_FLAG_APPROVAL_CHANNEL) == 0
        || header.session_badge != state.approval_endpoint_badge()
    {
        return Err(KernelErrorCode::PermissionDenied);
    }
    let elicit = ElicitationRespondPayload::parse(payload_bytes)?;
    if out_reply.len() < 80 {
        return Err(KernelErrorCode::BufferTooSmall);
    }
    if !state.audit.can_append() {
        return Err(KernelErrorCode::ReceiptSeqOverflow);
    }
    let proof = ApprovalEndpointProof::issue(ep.session_badge);
    let profile_sha = state.policy.sha256();
    let now_tick = state.tick();
    let args_pfx = prefix16(&elicit.bound_args_sha256);
    let uri_pfx = prefix16(&elicit.bound_uri_sha256);
    if let Err(err) = state
        .approvals
        .respond_payload(&proof, &elicit, &profile_sha, now_tick)
    {
        return Err(state.audit_reject_raw(
            header.domain_id,
            u32::from(header.opcode),
            err,
            state.policy.epoch(),
            args_pfx,
            uri_pfx,
        ));
    }
    let (seq, mac) = state.record_audit(AuditRecordInput {
        domain_id: header.domain_id,
        manifest_id: u32::from(header.opcode),
        decision: 1,
        error_code: KernelErrorCode::Ok,
        policy_epoch: state.policy.epoch(),
        args_prefix: args_pfx,
        uri_prefix: uri_pfx,
    })?;
    let body = encode_receipt_body(
        OperationPhase::Applied,
        KernelErrorCode::Ok,
        elicit.approval_id,
    );
    encode_reply(
        &ReplyFrameMeta {
            status_code: KernelErrorCode::Ok as u16,
            flags: BUS_FLAG_APPROVAL_CHANNEL,
            domain_id: header.domain_id,
            schema_id: header.schema_id,
            request_id: header.request_id,
            policy_epoch: state.policy.epoch(),
            receipt_seq: seq,
            audit_chain_prefix: u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]),
        },
        &body,
        &[],
        out_reply,
    )
}

impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
    KernelState<P, CAPS, AUDIT, APPROVALS>
{
    /// Single-pass zero-copy `Ring0ClientPort::invoke` entry delegating directly to
    /// `invoke_native_checked`: strictly requires a kernel-registered non-approver endpoint
    /// (no anonymous fallback, no duplicate manifest lookup, no double SHA-256, no TLV copy).
    pub(crate) fn dispatch_port_frame(
        &mut self,
        request: &[u8],
        out_reply: &mut [u8],
    ) -> Result<usize, KernelErrorCode> {
        let (header, payload_bytes, caps_offset) = parse_frame(request)?;
        if header.opcode == BUS_OP_ELICITATION_RESPOND {
            return dispatch_elicitation_respond(self, &header, payload_bytes, out_reply);
        }
        let Some(endpoint) = self.endpoints.find_by_badge(header.session_badge).copied() else {
            return Err(KernelErrorCode::PermissionDenied);
        };
        if endpoint.can_approve()
            || (header.flags & BUS_FLAG_APPROVAL_CHANNEL) != 0
            || (self.approval_endpoint_badge() != 0
                && header.session_badge == self.approval_endpoint_badge())
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let payload = ActionPayloadView::parse_parts(payload_bytes)?;
        let meta = parse_dispatch_tlv_meta(payload.args_tlv)?;
        let tool_id = meta.tool_id.unwrap_or_else(|| u32::from(header.opcode));
        let op_mode = meta.op_mode.unwrap_or(SVC_OP_MODE_EXECUTE);
        if !matches!(
            op_mode,
            SVC_OP_MODE_EXECUTE | SVC_OP_MODE_PREVIEW | SVC_OP_MODE_QUERY_RECEIPT
        ) {
            return Err(KernelErrorCode::InvalidField);
        }
        if (header.flags & BUS_FLAG_CANCEL) != 0 || header.opcode == BUS_OP_CANCEL_NOTIFY {
            return Err(self.audit_reject_raw(
                header.domain_id,
                tool_id,
                KernelErrorCode::InvalidRequest,
                header.policy_epoch,
                pack_u64_pair(header.request_id, header.session_badge),
                pack_u64_pair(payload.idempotency_key, payload.pre_etag_hash),
            ));
        }
        if payload.args_tlv.len() > ABI_NATIVE_INLINE_PAYLOAD_MAX
            || header.cap_slots_count > KERN_MAX_CAP_TRANSFER_SLOTS
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        if out_reply.len() < 80 {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        if op_mode == SVC_OP_MODE_QUERY_RECEIPT && payload.idempotency_key == 0 {
            let body = encode_receipt_body(
                OperationPhase::Unknown,
                KernelErrorCode::ResourceNotFound,
                0,
            );
            return encode_reply(
                &ReplyFrameMeta {
                    status_code: KernelErrorCode::ResourceNotFound as u16,
                    flags: header.flags,
                    domain_id: header.domain_id,
                    schema_id: header.schema_id,
                    request_id: header.request_id,
                    policy_epoch: self.policy.epoch(),
                    receipt_seq: 0,
                    audit_chain_prefix: 0,
                },
                &body,
                &[],
                out_reply,
            );
        }

        let mut caps = [NativeCapRef::default(); KERN_MAX_CAP_TRANSFER_SLOTS as usize];
        let cap_count = usize::from(header.cap_slots_count);
        for (idx, dst) in caps.iter_mut().take(cap_count).enumerate() {
            let d = parse_cap_transfer(request, caps_offset, idx)?;
            *dst = NativeCapRef {
                slot: d.src_cspace_slot,
                generation: d.src_generation,
                rights_mask: d.rights_mask,
                object_kind: d.object_kind,
            };
        }
        let view = NativeRequestView {
            domain_id: header.domain_id,
            operation_id: tool_id,
            op_kind: match op_mode {
                SVC_OP_MODE_PREVIEW => NativeOpKind::Preview,
                SVC_OP_MODE_QUERY_RECEIPT => NativeOpKind::QueryReceipt,
                _ => NativeOpKind::Execute,
            },
            request_id: header.request_id,
            idempotency_key: payload.idempotency_key,
            expected_version: payload.pre_etag_hash,
            approval_id: meta.approval_id.unwrap_or(0),
            target_uri: &payload.uri,
            caps: &caps[..cap_count],
            args_slice: payload.args_tlv,
        };
        let mut schema_prefix = [0u8; 8];
        let reply = self.invoke_native_checked(
            endpoint,
            NativeDispatchOpts {
                expected_owner: Some(endpoint.owner_domain_id),
                require_mutating_idempotency_key: false,
                confirm_delivery: true,
            },
            &view,
            |permit, manifest| {
                schema_prefix.copy_from_slice(&manifest.schema_sha256[..8]);
                let mut body = [0u8; 16];
                body[..8].copy_from_slice(&manifest.schema_sha256[..8]);
                body[8..16].copy_from_slice(&permit.permit_id.to_le_bytes());
                Ok((
                    payload.pre_etag_hash,
                    payload.pre_etag_hash.saturating_add(1),
                    body,
                    16,
                ))
            },
        )?;
        let body = if op_mode == SVC_OP_MODE_QUERY_RECEIPT {
            let permit_id = u64::from_le_bytes(reply.body[..8].try_into().unwrap_or([0; 8]));
            encode_receipt_body(reply.phase, reply.status, permit_id)
        } else if op_mode == SVC_OP_MODE_PREVIEW {
            encode_receipt_body(OperationPhase::Previewed, KernelErrorCode::Ok, 0)
        } else if reply.body_len >= 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(&reply.body[..16]);
            b
        } else {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&schema_prefix);
            b[8..16].copy_from_slice(&reply.body[..8]);
            b
        };
        encode_reply(
            &ReplyFrameMeta {
                status_code: reply.status as u16,
                flags: header.flags,
                domain_id: header.domain_id,
                schema_id: header.schema_id,
                request_id: header.request_id,
                policy_epoch: reply.policy_epoch,
                receipt_seq: reply.receipt_seq,
                audit_chain_prefix: reply.audit_chain_prefix,
            },
            &body,
            &[],
            out_reply,
        )
    }
}

// ── Consolidated Submodule: `native` ─────────────────────────────────────
/// Protocol-independent Native Capability Bus V2 dispatcher inside Ring 0 TCB.
///
/// Validates every capability transfer slot, authenticates strictly from kernel-registered
/// endpoints, enforces idempotency receipts, and executes commits only after permit consumption.
pub mod native {
    use os_abi::arch_port::ArchPort;
    use os_abi::audit::fast_summary16;
    use os_abi::bus_frame::OperationManifest;
    use os_abi::constants::{
        ABI_DOM_ARG_LN, ABI_DOM_ARG_T0, ABI_DOM_URI_LN, ABI_DOM_URI_T0, SVC_TIER_T0_READ_ONLY,
    };
    use os_abi::error::KernelErrorCode;
    use os_abi::native_bus::{NativeOpKind, NativeReply, NativeRequest, OperationPhase};

    pub(crate) use crate::dispatch::native_receipt::{
        NativeDispatchOpts, NativeRequestView, validate_all_cap_slots,
    };
    pub use crate::dispatch::native_receipt::{args_sha256, compute_intent_sha256, prefix16};
    use crate::endpoint_ctx::{RegisteredEndpoint, TrustedEndpointHandle};
    use crate::governance::gate::{
        ChargeVector, GateRequest, PermitReceipt, evaluate_and_mint_with_uri_hash,
    };
    use crate::governance::receipt::{IdempotencyCheck, ReceiptEntry, ReceiptKey};
    use crate::manifest::{
        manifest_is_destructive, manifest_is_read_only, manifest_requires_elicitation,
    };
    use crate::state::{AuditRecordInput, KernelState};

    impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
        KernelState<P, CAPS, AUDIT, APPROVALS>
    {
        /// First-class protocol-independent native dispatch (Ring 0 <-> Ring 1 / Ring 2).
        ///
        /// Executes without any JSON-RPC or MCP framing. `commit_fn` runs ONLY after linear
        /// permit consumption, audit pre-check, and receipt pre-check succeed.
        pub fn invoke_native_with_commit(
            &mut self,
            caller: TrustedEndpointHandle,
            req: &NativeRequest,
            commit_fn: impl FnOnce(
                &PermitReceipt,
            ) -> Result<(u64, u64, [u8; 16], usize), KernelErrorCode>,
        ) -> Result<NativeReply, KernelErrorCode> {
            req.validate()?;
            let endpoint = *self.endpoints.authenticate(caller)?;
            if endpoint.can_approve() {
                // Approver endpoints may ONLY answer approvals, never execute caller actions.
                return Err(KernelErrorCode::PermissionDenied);
            }
            let view = NativeRequestView {
                domain_id: req.domain_id,
                operation_id: req.operation_id,
                op_kind: req.op_kind,
                request_id: req.request_id,
                idempotency_key: req.idempotency_key,
                expected_version: req.expected_version,
                approval_id: req.approval_id,
                target_uri: &req.target_uri,
                caps: &req.caps[..usize::from(req.cap_count)],
                args_slice: req.args_slice(),
            };
            self.invoke_native_checked(
                endpoint,
                NativeDispatchOpts {
                    expected_owner: Some(endpoint.owner_domain_id),
                    require_mutating_idempotency_key: true,
                    confirm_delivery: false,
                },
                &view,
                |receipt, _| commit_fn(receipt),
            )
        }

        /// Single shared zero-copy TCB execution pipeline used by both native and framed callers.
        pub(crate) fn invoke_native_checked(
            &mut self,
            endpoint: RegisteredEndpoint,
            opts: NativeDispatchOpts,
            req: &NativeRequestView<'_>,
            commit_fn: impl FnOnce(
                &PermitReceipt,
                &OperationManifest,
            ) -> Result<(u64, u64, [u8; 16], usize), KernelErrorCode>,
        ) -> Result<NativeReply, KernelErrorCode> {
            let manifest = match self.manifests.lookup(req.domain_id, req.operation_id) {
                Ok(m) => *m,
                Err(err) => {
                    return Err(self.audit_reject_raw(
                        req.domain_id,
                        req.operation_id,
                        err,
                        self.policy.epoch(),
                        [0; 16],
                        [0; 16],
                    ));
                }
            };
            let args_slice = req.args_slice;
            if args_slice.len() > usize::from(manifest.max_args_bytes)
                || req.caps.len() > usize::from(manifest.max_cap_slots)
            {
                return Err(self.audit_reject_raw(
                    req.domain_id,
                    req.operation_id,
                    KernelErrorCode::InvalidLength,
                    self.policy.epoch(),
                    fast_summary16(ABI_DOM_ARG_LN, args_slice),
                    fast_summary16(ABI_DOM_URI_LN, req.target_uri.as_bytes()),
                ));
            }
            let mut reply = NativeReply::empty(req.domain_id, req.operation_id, req.request_id);
            reply.policy_epoch = self.policy.epoch();

            // QueryReceipt: read-only, never consumes budget/approval or re-executes side effects.
            if req.op_kind == NativeOpKind::QueryReceipt {
                return self.handle_native_query_receipt(req, endpoint.session_badge, reply);
            }

            let is_preview = req.op_kind == NativeOpKind::Preview;
            let is_cancel = req.op_kind == NativeOpKind::Cancel;
            let requires_crypto_hash = is_cancel
                || (!is_preview && req.idempotency_key != 0)
                || manifest.required_tier != SVC_TIER_T0_READ_ONLY
                || manifest_requires_elicitation(&manifest);
            let (args_hash, uri_hash, args_pfx, uri_pfx) = if requires_crypto_hash {
                let ah = args_sha256(args_slice);
                let uh = req.target_uri.sha256();
                (ah, uh, prefix16(&ah), prefix16(&uh))
            } else {
                (
                    [0u8; 32],
                    [0u8; 32],
                    fast_summary16(ABI_DOM_ARG_T0, args_slice),
                    fast_summary16(ABI_DOM_URI_T0, req.target_uri.as_bytes()),
                )
            };
            let key = ReceiptKey {
                boot_generation: self.boot_generation(),
                session_badge: endpoint.session_badge,
                domain_id: req.domain_id,
                tool_id: req.operation_id,
                uri_sha256: uri_hash,
                idempotency_key: req.idempotency_key,
            };

            // Cancel: inspect receipt BEFORE auditing/recording so committed work never reports
            // Cancelled, and fail closed if the cancellation fence receipt cannot be stored.
            if is_cancel {
                return self.handle_native_cancel(
                    req,
                    crate::dispatch::native_receipt::NativeCancelCtx {
                        key,
                        args_hash,
                        args_pfx,
                        uri_pfx,
                    },
                    reply,
                );
            }

            let is_mutating_exec =
                req.op_kind == NativeOpKind::Execute && !manifest_is_read_only(&manifest);
            if opts.require_mutating_idempotency_key && is_mutating_exec && req.idempotency_key == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let principal_kind = endpoint.policy_principal_kind()?;
            let intent = if !is_preview && req.idempotency_key != 0 {
                compute_intent_sha256(&args_hash, req.expected_version, u8::from(is_preview))
            } else {
                [0u8; 32]
            };

            // Idempotency replay / conflict check before budget, approval, or commit.
            if !is_preview && req.idempotency_key != 0 {
                match self.receipts.check_idempotency(&key, &intent) {
                    IdempotencyCheck::Fresh => {}
                    IdempotencyCheck::Conflict => {
                        return Err(self.audit_reject_raw(
                            req.domain_id,
                            req.operation_id,
                            KernelErrorCode::ApprovalConflict,
                            self.policy.epoch(),
                            args_pfx,
                            uri_pfx,
                        ));
                    }
                    IdempotencyCheck::Replay(existing) => {
                        reply.status = existing.status;
                        reply.phase = existing.phase;
                        reply.receipt_seq = existing.receipt_seq;
                        reply.audit_chain_prefix = existing.audit_chain_prefix;
                        reply.approval_id = existing.approval_id;
                        reply.version_before = existing.rev_before;
                        reply.version_after = existing.rev_after;
                        reply.delivery_confirmed = existing.delivery_confirmed;
                        reply.body[..8].copy_from_slice(&existing.permit_id.to_le_bytes());
                        return Ok(reply);
                    }
                }
            }

            // Validate ALL capability transfer slots before gate evaluation.
            let cap_live = match validate_all_cap_slots(
                &self.cspace,
                req.caps,
                opts.expected_owner,
                &manifest,
            ) {
                Ok(v) => v,
                Err(err) => {
                    return Err(self.audit_reject_raw(
                        req.domain_id,
                        req.operation_id,
                        err,
                        self.policy.epoch(),
                        args_pfx,
                        uri_pfx,
                    ));
                }
            };

            // Pre-check audit & receipt capacity BEFORE charging budget or consuming approval.
            if !self.audit.can_append() {
                return Err(KernelErrorCode::ReceiptSeqOverflow);
            }
            if !is_preview && req.idempotency_key != 0 && !self.receipts.can_record(&key) {
                return Err(KernelErrorCode::QuotaExceeded);
            }

            let destructive = manifest_is_destructive(&manifest);
            let gate_req = GateRequest {
                session_badge: endpoint.session_badge,
                domain_id: req.domain_id,
                manifest_id: req.operation_id,
                principal_kind,
                required_tier: manifest.required_tier,
                destructive,
                requires_elicitation: manifest_requires_elicitation(&manifest),
                target_uri: req.target_uri,
                args_sha256: args_hash,
                charge: ChargeVector {
                    targets: 1,
                    bytes: args_slice.len() as u64,
                    deletes: u64::from(destructive),
                    subprocesses: 0,
                },
                cap_live,
                dry_run: is_preview,
                approval_id: (req.approval_id != 0).then_some(req.approval_id),
            };
            let now_tick = self.tick();
            let permit = match evaluate_and_mint_with_uri_hash(
                &self.policy,
                &mut self.approvals,
                &mut self.budget,
                now_tick,
                &mut self.next_permit_id,
                &gate_req,
                uri_hash,
            ) {
                Ok(p) => p,
                Err(err) => {
                    return Err(self.audit_reject_raw(
                        req.domain_id,
                        req.operation_id,
                        err,
                        self.policy.epoch(),
                        args_pfx,
                        uri_pfx,
                    ));
                }
            };

            // Preview returns structured plan without consuming execution permit, budget, or approval.
            if is_preview {
                let (seq, mac) = self.record_audit(AuditRecordInput {
                    domain_id: req.domain_id,
                    manifest_id: req.operation_id,
                    decision: 1,
                    error_code: KernelErrorCode::Ok,
                    policy_epoch: self.policy.epoch(),
                    args_prefix: args_pfx,
                    uri_prefix: uri_pfx,
                })?;
                let prefix = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
                reply.status = KernelErrorCode::Ok;
                reply.phase = OperationPhase::Previewed;
                reply.receipt_seq = seq;
                reply.audit_chain_prefix = prefix;
                reply.version_before = req.expected_version;
                reply.version_after = req.expected_version;
                reply.delivery_confirmed = true;
                // Explicitly drop PlanOnly permit (non-executable).
                drop(permit);
                return Ok(reply);
            }

            // Consume linear permit BEFORE any side effect.
            let receipt = match permit.consume_for_execution_checked_hash(
                req.domain_id,
                req.operation_id,
                &args_hash,
                &uri_hash,
                self.policy.epoch(),
                now_tick,
                cap_live,
            ) {
                Ok(r) => r,
                Err(err) => {
                    return Err(self.audit_reject_raw(
                        req.domain_id,
                        req.operation_id,
                        err,
                        self.policy.epoch(),
                        args_pfx,
                        uri_pfx,
                    ));
                }
            };

            let (rev_before, rev_after, body_preview, body_len) =
                match commit_fn(&receipt, &manifest) {
                    Ok(v) => v,
                    Err(err) => {
                        let (seq, mac) = self.record_audit(AuditRecordInput {
                            domain_id: req.domain_id,
                            manifest_id: req.operation_id,
                            decision: 0,
                            error_code: err,
                            policy_epoch: self.policy.epoch(),
                            args_prefix: args_pfx,
                            uri_prefix: uri_pfx,
                        })?;
                        let fail_phase = if err == KernelErrorCode::Suspended {
                            OperationPhase::Unknown
                        } else {
                            OperationPhase::Failed
                        };
                        if req.idempotency_key != 0 {
                            let _ = self.receipts.record(ReceiptEntry {
                                key,
                                intent_sha256: intent,
                                phase: fail_phase,
                                status: err,
                                receipt_seq: seq,
                                audit_chain_prefix: u32::from_le_bytes([
                                    mac[0], mac[1], mac[2], mac[3],
                                ]),
                                approval_id: req.approval_id,
                                permit_id: receipt.permit_id,
                                rev_before: req.expected_version,
                                rev_after: req.expected_version,
                                delivery_confirmed: false,
                                updated_tick: now_tick,
                            });
                        }
                        return Err(err);
                    }
                };

            let (seq, mac) = self.record_audit(AuditRecordInput {
                domain_id: req.domain_id,
                manifest_id: req.operation_id,
                decision: 1,
                error_code: KernelErrorCode::Ok,
                policy_epoch: self.policy.epoch(),
                args_prefix: args_pfx,
                uri_prefix: uri_pfx,
            })?;
            let prefix = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
            if req.idempotency_key != 0 {
                self.receipts.record(ReceiptEntry {
                    key,
                    intent_sha256: intent,
                    phase: OperationPhase::Applied,
                    status: KernelErrorCode::Ok,
                    receipt_seq: seq,
                    audit_chain_prefix: prefix,
                    approval_id: req.approval_id,
                    permit_id: receipt.permit_id,
                    rev_before,
                    rev_after,
                    delivery_confirmed: opts.confirm_delivery,
                    updated_tick: now_tick,
                })?;
            }
            let copy_len = body_len.min(body_preview.len());
            reply.status = KernelErrorCode::Ok;
            reply.phase = OperationPhase::Applied;
            reply.receipt_seq = seq;
            reply.audit_chain_prefix = prefix;
            reply.approval_id = req.approval_id;
            reply.version_before = rev_before;
            reply.version_after = rev_after;
            reply.delivery_confirmed = opts.confirm_delivery;
            reply.body[..copy_len].copy_from_slice(&body_preview[..copy_len]);
            reply.body_len = copy_len as u16;
            Ok(reply)
        }
    }
}

// ── Consolidated Submodule: `batch_pump` ─────────────────────────────────────
/// Zero-copy vectorized `BatchPump` bridging `MpscBatchRing` directly into
/// `PreAuthLaneTable::execute_preauth_batch` (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
pub mod batch_pump {
    use os_abi::arch_port::ArchPort;
    use os_abi::batch_ipc::{BatchCqe, BatchSqe};
    use os_abi::error::KernelErrorCode;
    use os_abi::mpsc_ring::MpscBatchRing;

    use crate::objects::FixedBufTable;
    use crate::preauth::{HotPreAuthLane, PreAuthHandle, PreAuthLaneTable};
    use crate::state::KernelState;

    /// Maximum batch size drained per single `BatchPump::pump_once` invocation.
    pub const BATCH_PUMP_MAX_SLICE: usize = 64;

    /// Summary of one zero-alloc `BatchPump` drain-and-execute pass.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct BatchPumpReport {
        pub drained: usize,
        pub executed: usize,
        pub succeeded: usize,
        pub failed: usize,
        pub audit_seq_last: u64,
    }

    /// Stateless zero-copy pump draining an `MpscBatchRing` straight into a pre-authorized lane.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct BatchPump;

    impl BatchPump {
        /// Drain up to `max_items.min(BATCH_PUMP_MAX_SLICE).min(cqes_out.len())` SQEs from `ring`
        /// and execute them against `lane_handle` inside `lanes` with a single amortized audit entry.
        // ALLOW_REASON: zero-copy kernel pump bridging MPSC ring, preauth lane, and fixed buffers.
        #[allow(clippy::too_many_arguments)]
        pub fn pump_once<
            P: ArchPort,
            const CAPS: usize,
            const AUDIT: usize,
            const APPROVALS: usize,
            const LANES: usize,
            const BUFS: usize,
            const RING_CAP: usize,
            F,
        >(
            state: &mut KernelState<P, CAPS, AUDIT, APPROVALS>,
            ring: &MpscBatchRing<RING_CAP>,
            lanes: &mut PreAuthLaneTable<LANES>,
            fixed_bufs: Option<&FixedBufTable<BUFS>>,
            lane_handle: PreAuthHandle,
            max_items: usize,
            cqes_out: &mut [BatchCqe],
            exec_fn: F,
        ) -> Result<BatchPumpReport, KernelErrorCode>
        where
            F: FnMut(&HotPreAuthLane, &BatchSqe, Option<u64>) -> Result<[u64; 2], KernelErrorCode>,
        {
            let limit = max_items.min(BATCH_PUMP_MAX_SLICE).min(cqes_out.len());
            if limit == 0 {
                return Ok(BatchPumpReport::default());
            }
            let mut sqes = [BatchSqe::default(); BATCH_PUMP_MAX_SLICE];
            let drained = ring.drain_batch(&mut sqes[..limit]);
            if drained == 0 {
                return Ok(BatchPumpReport::default());
            }
            let summary = lanes.execute_preauth_batch(
                state,
                lane_handle,
                &sqes[..drained],
                fixed_bufs,
                &mut cqes_out[..drained],
                exec_fn,
            )?;
            Ok(BatchPumpReport {
                drained,
                executed: summary.total_submitted,
                succeeded: summary.succeeded,
                failed: summary.failed,
                audit_seq_last: summary.audit_seq,
            })
        }
    }
}
