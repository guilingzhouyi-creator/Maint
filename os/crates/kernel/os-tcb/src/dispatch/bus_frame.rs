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
