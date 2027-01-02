//! D7 approval-channel wire messages and transport abstraction (strict JSON codec).

use alloc::string::String;

use os_abi::crypto::is_entropy_healthy;

use crate::error::ProtoError;
use crate::json::{JsonValue, parse_json_strict, to_json_string_strict};
use crate::limits::MAX_APPROVAL_SUMMARY_BYTES;
use crate::payload::{decode_hex_into, hex_encode};

pub const APPROVAL_SCHEMA_VERSION: u32 = 1;

/// Parse a fixed-length hex string into an exact byte array (rejects wrong length).
pub fn parse_fixed_hex<const N: usize>(text: &str) -> Result<[u8; N], ProtoError> {
    let expected = N
        .checked_mul(2)
        .ok_or(ProtoError::ApprovalMalformed("hex length overflow"))?;
    if text.len() != expected {
        return Err(ProtoError::ApprovalMalformed("hex length mismatch"));
    }
    let mut out = [0u8; N];
    if !decode_hex_into(text, &mut out) {
        return Err(ProtoError::ApprovalMalformed("hex nibble"));
    }
    Ok(out)
}

fn req_str<'a>(value: &'a JsonValue, key: &'static str) -> Result<&'a str, ProtoError> {
    value
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::JsonMissingField(key))
}

fn req_u64(value: &JsonValue, key: &'static str) -> Result<u64, ProtoError> {
    value
        .get(key)
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField(key))
}

/// Approval request routed strictly over the supervisor channel (never agent JSON-RPC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub approval_id: u64,
    pub session_badge: u64,
    pub domain_id: u16,
    pub manifest_id: u16,
    pub tool_name: String,
    pub target_uri: String,
    pub principal_id_hash: [u8; 32],
    pub args_sha256: [u8; 32],
    pub uri_sha256: [u8; 32],
    pub policy_epoch: u64,
    pub budget_ctx_id: u32,
    pub budget_ctx_gen: u32,
    pub issued_tick: u64,
    pub expires_tick: u64,
    pub nonce: [u8; 16],
}

impl ApprovalRequest {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.approval_id == 0
            || self.session_badge == 0
            || self.domain_id == 0
            || self.manifest_id == 0
        {
            return Err(ProtoError::ApprovalMalformed("zero identifier"));
        }
        if self.tool_name.is_empty()
            || self.tool_name.len() > MAX_APPROVAL_SUMMARY_BYTES
            || self.target_uri.is_empty()
            || self.target_uri.len() > MAX_APPROVAL_SUMMARY_BYTES
        {
            return Err(ProtoError::ApprovalMalformed("summary bounds"));
        }
        if self.expires_tick <= self.issued_tick {
            return Err(ProtoError::ApprovalMalformed("ttl ordering"));
        }
        if !is_entropy_healthy(&self.nonce) {
            return Err(ProtoError::ApprovalMalformed("weak nonce"));
        }
        Ok(())
    }

    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(alloc::vec![
            (
                "schemaVersion",
                JsonValue::u64(u64::from(APPROVAL_SCHEMA_VERSION))
            ),
            ("approvalId", JsonValue::u64(self.approval_id)),
            ("sessionBadge", JsonValue::u64(self.session_badge)),
            ("domainId", JsonValue::u64(u64::from(self.domain_id))),
            ("manifestId", JsonValue::u64(u64::from(self.manifest_id))),
            ("toolName", JsonValue::string(self.tool_name.as_str())),
            ("targetUri", JsonValue::string(self.target_uri.as_str())),
            (
                "principalIdHashHex",
                JsonValue::string(hex_encode(&self.principal_id_hash))
            ),
            (
                "argsSha256Hex",
                JsonValue::string(hex_encode(&self.args_sha256))
            ),
            (
                "uriSha256Hex",
                JsonValue::string(hex_encode(&self.uri_sha256))
            ),
            ("policyEpoch", JsonValue::u64(self.policy_epoch)),
            ("budgetCtxId", JsonValue::u64(u64::from(self.budget_ctx_id))),
            (
                "budgetCtxGen",
                JsonValue::u64(u64::from(self.budget_ctx_gen))
            ),
            ("issuedTick", JsonValue::u64(self.issued_tick)),
            ("expiresTick", JsonValue::u64(self.expires_tick)),
            ("nonceHex", JsonValue::string(hex_encode(&self.nonce))),
        ])
    }

    pub fn to_json_string(&self) -> Result<String, ProtoError> {
        self.validate()?;
        to_json_string_strict(&self.to_json())
    }

    pub fn from_json(value: &JsonValue) -> Result<Self, ProtoError> {
        value.reject_unknown_keys(&[
            "schemaVersion",
            "approvalId",
            "sessionBadge",
            "domainId",
            "manifestId",
            "toolName",
            "targetUri",
            "principalIdHashHex",
            "argsSha256Hex",
            "uriSha256Hex",
            "policyEpoch",
            "budgetCtxId",
            "budgetCtxGen",
            "issuedTick",
            "expiresTick",
            "nonceHex",
        ])?;
        let schema = req_u64(value, "schemaVersion")?;
        if schema != u64::from(APPROVAL_SCHEMA_VERSION) {
            return Err(ProtoError::ApprovalMalformed("schemaVersion"));
        }
        let domain_id = u16::try_from(req_u64(value, "domainId")?)
            .map_err(|_| ProtoError::ApprovalMalformed("domainId"))?;
        let manifest_id = u16::try_from(req_u64(value, "manifestId")?)
            .map_err(|_| ProtoError::ApprovalMalformed("manifestId"))?;
        let budget_ctx_id = u32::try_from(req_u64(value, "budgetCtxId")?)
            .map_err(|_| ProtoError::ApprovalMalformed("budgetCtxId"))?;
        let budget_ctx_gen = u32::try_from(req_u64(value, "budgetCtxGen")?)
            .map_err(|_| ProtoError::ApprovalMalformed("budgetCtxGen"))?;
        let request = Self {
            approval_id: req_u64(value, "approvalId")?,
            session_badge: req_u64(value, "sessionBadge")?,
            domain_id,
            manifest_id,
            tool_name: String::from(req_str(value, "toolName")?),
            target_uri: String::from(req_str(value, "targetUri")?),
            principal_id_hash: parse_fixed_hex::<32>(req_str(value, "principalIdHashHex")?)?,
            args_sha256: parse_fixed_hex::<32>(req_str(value, "argsSha256Hex")?)?,
            uri_sha256: parse_fixed_hex::<32>(req_str(value, "uriSha256Hex")?)?,
            policy_epoch: req_u64(value, "policyEpoch")?,
            budget_ctx_id,
            budget_ctx_gen,
            issued_tick: req_u64(value, "issuedTick")?,
            expires_tick: req_u64(value, "expiresTick")?,
            nonce: parse_fixed_hex::<16>(req_str(value, "nonceHex")?)?,
        };
        request.validate()?;
        Ok(request)
    }

    pub fn from_json_str(text: &str) -> Result<Self, ProtoError> {
        let value = parse_json_strict(text)?;
        Self::from_json(&value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecisionKind {
    Approve,
    Deny,
    Cancel,
}

impl ApprovalDecisionKind {
    #[must_use]
    pub const fn as_token(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
            Self::Cancel => "cancel",
        }
    }

    pub fn from_token(token: &str) -> Result<Self, ProtoError> {
        match token {
            "approve" => Ok(Self::Approve),
            "deny" => Ok(Self::Deny),
            "cancel" => Ok(Self::Cancel),
            _ => Err(ProtoError::ApprovalMalformed("decision token")),
        }
    }
}

/// Supervisor decision frame transported only on the approval channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalDecision {
    pub approval_id: u64,
    pub decision: ApprovalDecisionKind,
    pub decision_tick: u64,
    pub approver_badge: u64,
}

impl ApprovalDecision {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.approval_id == 0 || self.approver_badge == 0 {
            return Err(ProtoError::ApprovalMalformed("zero id/badge"));
        }
        Ok(())
    }

    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(alloc::vec![
            (
                "schemaVersion",
                JsonValue::u64(u64::from(APPROVAL_SCHEMA_VERSION))
            ),
            ("approvalId", JsonValue::u64(self.approval_id)),
            ("decision", JsonValue::string(self.decision.as_token())),
            ("decisionTick", JsonValue::u64(self.decision_tick)),
            ("approverBadge", JsonValue::u64(self.approver_badge)),
        ])
    }

    pub fn to_json_string(&self) -> Result<String, ProtoError> {
        self.validate()?;
        to_json_string_strict(&self.to_json())
    }

    pub fn from_json(value: &JsonValue) -> Result<Self, ProtoError> {
        value.reject_unknown_keys(&[
            "schemaVersion",
            "approvalId",
            "decision",
            "decisionTick",
            "approverBadge",
        ])?;
        let schema = req_u64(value, "schemaVersion")?;
        if schema != u64::from(APPROVAL_SCHEMA_VERSION) {
            return Err(ProtoError::ApprovalMalformed("schemaVersion"));
        }
        let decision = ApprovalDecisionKind::from_token(req_str(value, "decision")?)?;
        let frame = Self {
            approval_id: req_u64(value, "approvalId")?,
            decision,
            decision_tick: req_u64(value, "decisionTick")?,
            approver_badge: req_u64(value, "approverBadge")?,
        };
        frame.validate()?;
        Ok(frame)
    }

    pub fn from_json_str(text: &str) -> Result<Self, ProtoError> {
        let value = parse_json_strict(text)?;
        Self::from_json(&value)
    }
}

/// Transport abstraction implemented by host supervisor channels (D7 isolation).
pub trait ApprovalTransport {
    /// True only when a live authenticated approval channel is actually connected.
    fn is_connected(&self) -> bool;
    /// Submit an approval request to the supervisor channel.
    fn send_request(&mut self, request: &ApprovalRequest) -> Result<(), ProtoError>;
    /// Poll a pending supervisor decision (never synthesizes an automatic approval).
    fn poll_decision(&mut self) -> Result<Option<ApprovalDecision>, ProtoError>;
    /// Deliver a decision frame on the approval channel.
    fn send_decision(&mut self, decision: &ApprovalDecision) -> Result<(), ProtoError>;
}

// ── Consolidated Submodule: `transport` ─────────────────────────────────────
/// Kernel MCP bus frame construction / reply decoding over `Ring0ClientPort`.
pub mod transport {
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
            KernelErrorCode::from_u16(self.status_code)
                .unwrap_or(KernelErrorCode::InternalCorruption)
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
        let header =
            BusReplyHeader::parse_and_validate(&header_buf).map_err(ProtoError::Transport)?;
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
            let desc =
                CapTransferDesc::parse_and_validate(&cap_buf).map_err(ProtoError::Transport)?;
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
}

// ── Consolidated Submodule: `payload` ─────────────────────────────────────
/// JSON <-> canonical ABI `McpPayload` conversion with strict hex/TLV validation.
pub mod payload {
    use alloc::string::String;
    use alloc::vec::Vec;

    use os_abi::bus_payload::{ActionPayloadView, PayloadCursor, validate_args_tlv};
    use os_abi::constants::ABI_MAX_BUS_PAYLOAD_BYTES;
    use os_abi::crypto::hex_nibble;
    use os_abi::error::KernelErrorCode;
    use os_abi::uri::CanonicalUri;

    use crate::error::ProtoError;
    use crate::json::JsonValue;

    /// Lowercase hex encoding (zero dependencies, single ASCII buffer allocation).
    #[must_use]
    pub fn hex_encode(bytes: &[u8]) -> String {
        let mut raw = Vec::with_capacity(bytes.len().saturating_mul(2));
        for &b in bytes {
            raw.push(os_abi::ascii_fmt::hex_nibble_lower(b >> 4));
            raw.push(os_abi::ascii_fmt::hex_nibble_lower(b));
        }
        String::from_utf8(raw).unwrap_or_default()
    }

    /// Decode exact `dst.len() * 2` hex characters into `dst` (single SSOT for fixed & dynamic hex decode).
    pub fn decode_hex_into(text: &str, dst: &mut [u8]) -> bool {
        let bytes = text.as_bytes();
        if bytes.len() != dst.len().saturating_mul(2) {
            return false;
        }
        let (pairs, _) = bytes.as_chunks::<2>();
        for (out_byte, &[hi_ch, lo_ch]) in dst.iter_mut().zip(pairs.iter()) {
            let (Some(hi), Some(lo)) = (hex_nibble(hi_ch), hex_nibble(lo_ch)) else {
                return false;
            };
            *out_byte = (hi << 4) | lo;
        }
        true
    }

    /// Strict hex decoding (even length, bounded, rejects non-hex bytes).
    pub fn hex_decode(text: &str) -> Result<Vec<u8>, ProtoError> {
        let bytes = text.as_bytes();
        if !bytes.len().is_multiple_of(2) || bytes.len() > 2 * ABI_MAX_BUS_PAYLOAD_BYTES.max(1024) {
            return Err(ProtoError::JsonOutOfRange("hex length"));
        }
        let mut out = alloc::vec![0u8; bytes.len() / 2];
        if !decode_hex_into(text, &mut out) {
            return Err(ProtoError::JsonOutOfRange("hex byte"));
        }
        Ok(out)
    }

    /// Encode an ordered, strictly increasing set of TLV `(tag, value)` items.
    pub fn encode_tlv_items(items: &[(u16, &[u8])]) -> Result<Vec<u8>, ProtoError> {
        let total_len: usize = items
            .iter()
            .map(|(_, v)| 4usize.saturating_add(v.len()))
            .sum();
        let mut out = Vec::with_capacity(total_len);
        let mut prev_tag = 0u16;
        for (idx, (tag, value)) in items.iter().enumerate() {
            if *tag == 0 || (idx > 0 && *tag <= prev_tag) {
                return Err(ProtoError::PayloadEncode(KernelErrorCode::InvalidField));
            }
            let len = u16::try_from(value.len())
                .map_err(|_| ProtoError::PayloadEncode(KernelErrorCode::InvalidLength))?;
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(value);
            prev_tag = *tag;
        }
        validate_args_tlv(&out).map_err(ProtoError::PayloadEncode)?;
        Ok(out)
    }

    /// Decode canonical args TLV bytes into `(tag, value)` pairs.
    pub fn decode_tlv_items(bytes: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, ProtoError> {
        validate_args_tlv(bytes).map_err(ProtoError::PayloadDecode)?;
        let mut out = Vec::new();
        let mut cursor = PayloadCursor::new(bytes);
        while cursor.remaining() > 0 {
            let tag = cursor.read_u16_le().map_err(ProtoError::PayloadDecode)?;
            let len = usize::from(cursor.read_u16_le().map_err(ProtoError::PayloadDecode)?);
            let value = cursor.read_bytes(len).map_err(ProtoError::PayloadDecode)?;
            out.push((tag, value.to_vec()));
        }
        Ok(out)
    }

    /// Convert strict JSON object `{uri, preEtagHash, idempotencyKey, argsTlvHex}` into
    /// canonical binary `ActionPayloadView`.
    pub fn action_payload_from_json(value: &JsonValue) -> Result<Vec<u8>, ProtoError> {
        value.reject_unknown_keys(&["uri", "preEtagHash", "idempotencyKey", "argsTlvHex"])?;
        let uri_raw = value
            .get("uri")
            .and_then(JsonValue::as_str)
            .ok_or(ProtoError::JsonMissingField("uri"))?;
        let uri = CanonicalUri::from_raw(uri_raw).map_err(ProtoError::Kernel)?;
        let pre_etag_hash = value
            .get("preEtagHash")
            .and_then(JsonValue::as_u64)
            .ok_or(ProtoError::JsonMissingField("preEtagHash"))?;
        let idempotency_key = value
            .get("idempotencyKey")
            .and_then(JsonValue::as_u64)
            .ok_or(ProtoError::JsonMissingField("idempotencyKey"))?;
        let args_hex = value
            .get("argsTlvHex")
            .and_then(JsonValue::as_str)
            .ok_or(ProtoError::JsonMissingField("argsTlvHex"))?;
        let args_tlv = hex_decode(args_hex)?;
        validate_args_tlv(&args_tlv).map_err(ProtoError::PayloadEncode)?;
        let view = ActionPayloadView {
            uri,
            pre_etag_hash,
            idempotency_key,
            args_tlv: &args_tlv,
        };
        let mut out = [0u8; ABI_MAX_BUS_PAYLOAD_BYTES];
        let written = view
            .encode_into(&mut out)
            .map_err(ProtoError::PayloadEncode)?;
        out.get(..written)
            .map(<[u8]>::to_vec)
            .ok_or(ProtoError::PayloadEncode(KernelErrorCode::InvalidLength))
    }

    /// Decode canonical binary `ActionPayloadView` back to strict JSON.
    pub fn action_payload_to_json(bytes: &[u8]) -> Result<JsonValue, ProtoError> {
        let view = ActionPayloadView::parse(bytes).map_err(ProtoError::PayloadDecode)?;
        Ok(JsonValue::object(alloc::vec![
            ("uri", JsonValue::string(view.uri.as_str())),
            ("preEtagHash", JsonValue::u64(view.pre_etag_hash)),
            ("idempotencyKey", JsonValue::u64(view.idempotency_key)),
            ("argsTlvHex", JsonValue::string(hex_encode(view.args_tlv))),
        ]))
    }
}
