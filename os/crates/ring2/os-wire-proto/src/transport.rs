//! Kernel MCP bus frame construction / reply decoding over `Ring0ClientPort`.

use alloc::vec::Vec;

use os_abi::Ring0ClientPort;
use os_abi::bus_frame::BusFrameHeader;
use os_abi::bus_reply::{BusReplyHeader, CapTransferDesc};
use os_abi::codec::{crc32c_abi, crc32c_update, read_u16_le, read_u64_le};
use os_abi::constants::{
    ABI_BUS_FRAME_MAGIC, ABI_MAX_BUS_PAYLOAD_BYTES, ABI_VERSION, KERN_MAX_CAP_TRANSFER_SLOTS,
};
use os_abi::error::KernelErrorCode;

use crate::error::ProtoError;

/// Metadata portion of one Ring0 MCP bus request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpBusRequestMeta {
    pub opcode: u16,
    pub flags: u16,
    pub schema_id: u16,
    pub domain_id: u16,
    pub session_badge: u64,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub budget_epoch: u64,
}

/// Encode a complete kernel MCP bus frame `(header || payload || caps)`.
pub fn encode_mcp_bus_request(
    meta: &McpBusRequestMeta,
    payload: &[u8],
    caps: &[CapTransferDesc],
) -> Result<Vec<u8>, ProtoError> {
    if payload.len() > ABI_MAX_BUS_PAYLOAD_BYTES
        || caps.len() > usize::from(KERN_MAX_CAP_TRANSFER_SLOTS)
    {
        return Err(ProtoError::Transport(KernelErrorCode::InvalidLength));
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| ProtoError::Transport(KernelErrorCode::InvalidLength))?;
    let total = 64 + payload.len() + caps.len() * 32;
    let mut out = Vec::with_capacity(total);
    out.resize(64, 0u8);
    out.extend_from_slice(payload);
    let caps_start = 64 + payload.len();
    for cap in caps {
        out.extend_from_slice(&cap.to_le_bytes());
    }
    // Match `BusFrameHeader::validate_frame`: `payload_crc32c` covers `payload || caps`.
    let payload_crc32c = crc32c_update(crc32c_abi(payload), &out[caps_start..]);
    let header = BusFrameHeader {
        magic: ABI_BUS_FRAME_MAGIC,
        abi_version: ABI_VERSION,
        opcode: meta.opcode,
        flags: meta.flags,
        schema_id: meta.schema_id,
        domain_id: meta.domain_id,
        reserved0: 0,
        session_badge: meta.session_badge,
        request_id: meta.request_id,
        policy_epoch: meta.policy_epoch,
        budget_epoch: meta.budget_epoch,
        payload_len,
        cap_slots_count: caps.len() as u16,
        reserved1: 0,
        payload_crc32c,
        header_crc32c: 0,
    };
    // `to_le_bytes()` computes and seals `header_crc32c` in one pass.
    out[..64].copy_from_slice(&header.to_le_bytes());
    Ok(out)
}

/// Validated decoded kernel MCP bus reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedMcpReply {
    pub status_code: u16,
    pub flags: u16,
    pub schema_id: u16,
    pub domain_id: u16,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub receipt_seq: u64,
    pub audit_chain_prefix: u32,
    pub payload: Vec<u8>,
    pub caps: Vec<CapTransferDesc>,
}

impl DecodedMcpReply {
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.status_code == KernelErrorCode::Ok as u16
    }

    #[must_use]
    pub fn kernel_error(&self) -> KernelErrorCode {
        KernelErrorCode::from_u16(self.status_code).unwrap_or(KernelErrorCode::InternalCorruption)
    }
}

/// Decode and fully validate a kernel reply frame.
pub fn decode_mcp_bus_reply(bytes: &[u8]) -> Result<DecodedMcpReply, ProtoError> {
    if bytes.len() < 64 {
        return Err(ProtoError::Transport(KernelErrorCode::InvalidLength));
    }
    let Some(header_slice) = bytes.get(..64) else {
        return Err(ProtoError::Transport(KernelErrorCode::InvalidLength));
    };
    let mut header_buf = [0u8; 64];
    header_buf.copy_from_slice(header_slice);
    let header = BusReplyHeader::parse_and_validate(&header_buf).map_err(ProtoError::Transport)?;
    let payload_len = usize::try_from(header.payload_len)
        .map_err(|_| ProtoError::Transport(KernelErrorCode::InvalidLength))?;
    if payload_len > ABI_MAX_BUS_PAYLOAD_BYTES {
        return Err(ProtoError::Transport(KernelErrorCode::InvalidLength));
    }
    let caps_count = usize::from(header.cap_slots_count);
    if caps_count > usize::from(KERN_MAX_CAP_TRANSFER_SLOTS) {
        return Err(ProtoError::Transport(KernelErrorCode::InvalidTransfer));
    }
    let caps_bytes = caps_count
        .checked_mul(32)
        .ok_or(ProtoError::Transport(KernelErrorCode::InvalidLength))?;
    let payload_end = 64usize
        .checked_add(payload_len)
        .ok_or(ProtoError::Transport(KernelErrorCode::InvalidLength))?;
    let total = payload_end
        .checked_add(caps_bytes)
        .ok_or(ProtoError::Transport(KernelErrorCode::InvalidLength))?;
    if bytes.len() != total {
        return Err(ProtoError::Transport(KernelErrorCode::InvalidLength));
    }
    let Some(payload_slice) = bytes.get(64..payload_end) else {
        return Err(ProtoError::Transport(KernelErrorCode::InvalidLength));
    };
    if crc32c_abi(payload_slice) != header.payload_crc32c {
        return Err(ProtoError::Transport(KernelErrorCode::InvalidCrc));
    }
    let mut caps = Vec::with_capacity(caps_count);
    for idx in 0..caps_count {
        let start = payload_end + idx * 32;
        let Some(slice) = bytes.get(start..start + 32) else {
            return Err(ProtoError::Transport(KernelErrorCode::InvalidLength));
        };
        let mut cap_buf = [0u8; 32];
        cap_buf.copy_from_slice(slice);
        let desc = CapTransferDesc::parse_and_validate(&cap_buf).map_err(ProtoError::Transport)?;
        caps.push(desc);
    }
    Ok(DecodedMcpReply {
        status_code: header.status_code,
        flags: header.flags,
        schema_id: header.schema_id,
        domain_id: header.domain_id,
        request_id: header.request_id,
        policy_epoch: header.policy_epoch,
        receipt_seq: header.receipt_seq,
        audit_chain_prefix: header.audit_chain_prefix,
        payload: payload_slice.to_vec(),
        caps,
    })
}

/// Invoke one encoded MCP bus frame through any `Ring0ClientPort` implementation and
/// verify strict reply-to-request correlation (`request_id`, `domain_id`) before returning.
pub fn invoke_mcp_bus(
    port: &mut dyn Ring0ClientPort,
    request: &[u8],
) -> Result<DecodedMcpReply, ProtoError> {
    if request.len() < 64 {
        return Err(ProtoError::Transport(KernelErrorCode::InvalidLength));
    }
    let expected_domain_id = read_u16_le(request, 12);
    let expected_request_id = read_u64_le(request, 24);
    let max_reply_len =
        64 + ABI_MAX_BUS_PAYLOAD_BYTES + usize::from(KERN_MAX_CAP_TRANSFER_SLOTS) * 32;
    let mut reply_buf = alloc::vec![0u8; max_reply_len];
    let written = port
        .invoke(request, &mut reply_buf)
        .map_err(ProtoError::Transport)?;
    let Some(reply_slice) = reply_buf.get(..written) else {
        return Err(ProtoError::Transport(KernelErrorCode::InvalidLength));
    };
    let decoded = decode_mcp_bus_reply(reply_slice)?;
    if decoded.request_id != expected_request_id || decoded.domain_id != expected_domain_id {
        return Err(ProtoError::Transport(KernelErrorCode::IdentityMismatch));
    }
    Ok(decoded)
}
