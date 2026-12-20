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
pub struct ApprovalRequestV2 {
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

impl ApprovalRequestV2 {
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
pub struct ApprovalDecisionV2 {
    pub approval_id: u64,
    pub decision: ApprovalDecisionKind,
    pub decision_tick: u64,
    pub approver_badge: u64,
}

impl ApprovalDecisionV2 {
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
    fn send_request(&mut self, request: &ApprovalRequestV2) -> Result<(), ProtoError>;
    /// Poll a pending supervisor decision (never synthesizes an automatic approval).
    fn poll_decision(&mut self) -> Result<Option<ApprovalDecisionV2>, ProtoError>;
    /// Deliver a decision frame on the approval channel.
    fn send_decision(&mut self, decision: &ApprovalDecisionV2) -> Result<(), ProtoError>;
}
