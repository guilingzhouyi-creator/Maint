//! Strict JSON <-> `StaticPolicyDesc` conversion with deny-unknown-key semantics.

//! # Consolidated Domain Module (`policy_convert`)
//!
//! Consolidates tightly coupled zero-heap Ring 2 / user-space subsystem logic
//! inside one governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `error`, `limits`.
//! - Enforces `#![forbid(unsafe_code)]`, strict UTF-8 bounds, and zero-panic invariants.
//! - All public and crate-internal module paths remain preserved via re-exports.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use alloc::string::String;
use alloc::vec::Vec;

use os_abi::constants::{
    KERN_MAX_BUDGET_DEPTH, SVC_MAX_DELEGATION_DEPTH, SVC_MAX_POLICY_BINDINGS,
    SVC_MAX_POLICY_CEILINGS, SVC_MAX_POLICY_PREFIXES, SVC_POLICY_ID_BYTES, SVC_PRINCIPAL_AI_AGENT,
    SVC_PRINCIPAL_DAEMON_SYS, SVC_PRINCIPAL_DAEMON_USER, SVC_PRINCIPAL_HUMAN_CLI,
    SVC_PRINCIPAL_KERNEL_SERVICE, SVC_TIER_MAX,
};
use os_abi::error::KernelErrorCode;
use os_abi::policy::{PrincipalCeiling, StaticNamespaceBinding, StaticUriPrefix};
use os_abi::policy_desc::StaticPolicyDesc;
use os_abi::uri::CanonicalUri;

use crate::error::ProtoError;
use crate::json::JsonValue;

/// Map canonical JSON principal kind token to the ABI byte.
pub fn principal_kind_from_token(token: &str) -> Result<u8, ProtoError> {
    match token {
        "human_cli" => Ok(SVC_PRINCIPAL_HUMAN_CLI),
        "ai_agent_mcp" => Ok(SVC_PRINCIPAL_AI_AGENT),
        "daemon_user" => Ok(SVC_PRINCIPAL_DAEMON_USER),
        "daemon_sys" => Ok(SVC_PRINCIPAL_DAEMON_SYS),
        "kernel_service" => Ok(SVC_PRINCIPAL_KERNEL_SERVICE),
        _ => Err(ProtoError::JsonOutOfRange("principal kind")),
    }
}

/// Map the ABI principal kind byte back to its stable JSON token.
#[must_use]
pub const fn principal_kind_to_token(kind: u8) -> &'static str {
    match kind {
        SVC_PRINCIPAL_HUMAN_CLI => "human_cli",
        SVC_PRINCIPAL_AI_AGENT => "ai_agent_mcp",
        SVC_PRINCIPAL_DAEMON_USER => "daemon_user",
        SVC_PRINCIPAL_DAEMON_SYS => "daemon_sys",
        SVC_PRINCIPAL_KERNEL_SERVICE => "kernel_service",
        _ => "unknown",
    }
}

fn parse_tier(value: &JsonValue) -> Result<u8, ProtoError> {
    if let Some(n) = value.as_u64() {
        if n > u64::from(SVC_TIER_MAX) {
            return Err(ProtoError::JsonOutOfRange("maxTier"));
        }
        return Ok(n as u8);
    }

    match value.as_str() {
        Some("t0_read_only") => Ok(0),
        Some("t1_reversible") => Ok(1),
        Some("t2_elevated") => Ok(2),
        _ => Err(ProtoError::JsonOutOfRange("maxTier")),
    }
}

fn parse_uri_prefix(value: &JsonValue, field: &'static str) -> Result<StaticUriPrefix, ProtoError> {
    let raw = value.as_str().ok_or(ProtoError::JsonTypeMismatch(field))?;
    let canonical = CanonicalUri::from_raw(raw).map_err(ProtoError::Kernel)?;
    StaticUriPrefix::from_canonical(&canonical).map_err(ProtoError::Kernel)
}

fn parse_bool_flag(value: &JsonValue, field: &'static str) -> Result<u8, ProtoError> {
    match value.as_bool() {
        Some(true) => Ok(1),
        Some(false) => Ok(0),
        None => Err(ProtoError::JsonTypeMismatch(field)),
    }
}

fn parse_ceiling(value: &JsonValue) -> Result<PrincipalCeiling, ProtoError> {
    value.reject_unknown_keys(&[
        "kind",
        "maxTier",
        "requireElicitationForT2",
        "allowSubprocesses",
        "maxTargets",
        "maxBytes",
        "maxDeletes",
        "maxSubprocesses",
    ])?;
    let kind = principal_kind_from_token(
        value
            .get("kind")
            .and_then(JsonValue::as_str)
            .ok_or(ProtoError::JsonMissingField("kind"))?,
    )?;
    let max_tier = parse_tier(
        value
            .get("maxTier")
            .ok_or(ProtoError::JsonMissingField("maxTier"))?,
    )?;
    let require_elicitation_for_t2 = parse_bool_flag(
        value
            .get("requireElicitationForT2")
            .ok_or(ProtoError::JsonMissingField("requireElicitationForT2"))?,
        "requireElicitationForT2",
    )?;
    let allow_subprocesses = parse_bool_flag(
        value
            .get("allowSubprocesses")
            .ok_or(ProtoError::JsonMissingField("allowSubprocesses"))?,
        "allowSubprocesses",
    )?;
    if allow_subprocesses != 0 {
        return Err(ProtoError::PolicyReject(KernelErrorCode::PermissionDenied));
    }
    let max_targets = value
        .get("maxTargets")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("maxTargets"))?;
    let max_bytes = value
        .get("maxBytes")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("maxBytes"))?;
    let max_deletes = value
        .get("maxDeletes")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("maxDeletes"))?;
    let max_subprocesses_u64 = value
        .get("maxSubprocesses")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("maxSubprocesses"))?;
    if max_subprocesses_u64 != 0 {
        return Err(ProtoError::PolicyReject(KernelErrorCode::PermissionDenied));
    }
    if max_targets == 0 || max_bytes == 0 || max_targets > (1 << 20) || max_bytes > (1 << 40) {
        return Err(ProtoError::JsonOutOfRange("ceiling budget"));
    }
    Ok(PrincipalCeiling {
        kind,
        max_tier,
        require_elicitation_for_t2,
        allow_subprocesses: 0,
        max_targets,
        max_bytes,
        max_deletes,
        max_subprocesses: 0,
        reserved: 0,
    })
}

fn parse_binding(value: &JsonValue) -> Result<StaticNamespaceBinding, ProtoError> {
    value.reject_unknown_keys(&["mountPrefix", "providerScheme", "targetRoot", "readOnly"])?;
    let mount_prefix = parse_uri_prefix(
        value
            .get("mountPrefix")
            .ok_or(ProtoError::JsonMissingField("mountPrefix"))?,
        "mountPrefix",
    )?;
    let provider_scheme = parse_uri_prefix(
        value
            .get("providerScheme")
            .ok_or(ProtoError::JsonMissingField("providerScheme"))?,
        "providerScheme",
    )?;
    let target_root = parse_uri_prefix(
        value
            .get("targetRoot")
            .ok_or(ProtoError::JsonMissingField("targetRoot"))?,
        "targetRoot",
    )?;
    let read_only = parse_bool_flag(
        value
            .get("readOnly")
            .ok_or(ProtoError::JsonMissingField("readOnly"))?,
        "readOnly",
    )?;
    Ok(StaticNamespaceBinding {
        mount_prefix,
        provider_scheme,
        target_root,
        read_only,
        flags: 0,
        reserved: 0,
    })
}

/// Strictly parse a policy JSON document into a sealed + validated `StaticPolicyDesc`.
pub fn static_policy_from_json(value: &JsonValue) -> Result<StaticPolicyDesc, ProtoError> {
    value.reject_unknown_keys(&[
        "schemaVersion",
        "profileId",
        "defaultPermitTtlSecs",
        "maxDelegationDepth",
        "maxBudgetDepth",
        "denyAgentSubprocesses",
        "failClosedLedger",
        "protectedUriPrefixes",
        "allowedMutationUriPrefixes",
        "ceilings",
        "namespaceBindings",
    ])?;
    let schema_version = value
        .get("schemaVersion")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("schemaVersion"))?;
    let schema_version =
        u32::try_from(schema_version).map_err(|_| ProtoError::JsonOutOfRange("schemaVersion"))?;
    let profile_id = value
        .get("profileId")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::JsonMissingField("profileId"))?;
    if schema_version != os_abi::constants::SVC_POLICY_SCHEMA_VERSION {
        return Err(ProtoError::PolicyReject(KernelErrorCode::InvalidPolicy));
    }
    if profile_id.is_empty() || profile_id.len() > SVC_POLICY_ID_BYTES {
        return Err(ProtoError::JsonOutOfRange("profileId"));
    }
    let default_permit_ttl_secs = value
        .get("defaultPermitTtlSecs")
        .and_then(JsonValue::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(ProtoError::JsonMissingField("defaultPermitTtlSecs"))?;
    let max_delegation_depth = value
        .get("maxDelegationDepth")
        .and_then(JsonValue::as_u64)
        .and_then(|v| u8::try_from(v).ok())
        .filter(|v| *v > 0 && *v <= SVC_MAX_DELEGATION_DEPTH)
        .ok_or(ProtoError::JsonOutOfRange("maxDelegationDepth"))?;
    let max_budget_depth = value
        .get("maxBudgetDepth")
        .and_then(JsonValue::as_u64)
        .and_then(|v| u8::try_from(v).ok())
        .filter(|v| *v <= KERN_MAX_BUDGET_DEPTH)
        .ok_or(ProtoError::JsonOutOfRange("maxBudgetDepth"))?;
    let deny_agent_subprocesses = parse_bool_flag(
        value
            .get("denyAgentSubprocesses")
            .ok_or(ProtoError::JsonMissingField("denyAgentSubprocesses"))?,
        "denyAgentSubprocesses",
    )?;
    let fail_closed_ledger = parse_bool_flag(
        value
            .get("failClosedLedger")
            .ok_or(ProtoError::JsonMissingField("failClosedLedger"))?,
        "failClosedLedger",
    )?;
    if deny_agent_subprocesses != 1 {
        return Err(ProtoError::PolicyReject(KernelErrorCode::InvalidPolicy));
    }
    if fail_closed_ledger != 1 {
        return Err(ProtoError::PolicyReject(KernelErrorCode::InvalidPolicy));
    }

    let protected = value
        .get("protectedUriPrefixes")
        .and_then(JsonValue::as_array)
        .ok_or(ProtoError::JsonMissingField("protectedUriPrefixes"))?;
    if protected.is_empty() || protected.len() > SVC_MAX_POLICY_PREFIXES {
        return Err(ProtoError::JsonOutOfRange("protectedUriPrefixes"));
    }
    let allowed = value
        .get("allowedMutationUriPrefixes")
        .and_then(JsonValue::as_array)
        .ok_or(ProtoError::JsonMissingField("allowedMutationUriPrefixes"))?;
    if allowed.len() > SVC_MAX_POLICY_PREFIXES {
        return Err(ProtoError::JsonOutOfRange("allowedMutationUriPrefixes"));
    }
    let ceilings = value
        .get("ceilings")
        .and_then(JsonValue::as_array)
        .ok_or(ProtoError::JsonMissingField("ceilings"))?;
    if ceilings.is_empty() || ceilings.len() > SVC_MAX_POLICY_CEILINGS {
        return Err(ProtoError::JsonOutOfRange("ceilings"));
    }
    let bindings = value
        .get("namespaceBindings")
        .and_then(JsonValue::as_array)
        .ok_or(ProtoError::JsonMissingField("namespaceBindings"))?;
    if bindings.len() > SVC_MAX_POLICY_BINDINGS {
        return Err(ProtoError::JsonOutOfRange("namespaceBindings"));
    }

    let mut desc = StaticPolicyDesc::zeroed();
    desc.schema_version = schema_version;
    desc.default_permit_ttl_secs = default_permit_ttl_secs;
    desc.max_delegation_depth = max_delegation_depth;
    desc.max_budget_depth = max_budget_depth;
    desc.deny_agent_subprocesses = deny_agent_subprocesses;
    desc.fail_closed_ledger = fail_closed_ledger;
    desc.profile_id[..profile_id.len()].copy_from_slice(profile_id.as_bytes());
    desc.profile_id_len = profile_id.len() as u16;
    desc.protected_count = protected.len() as u16;
    for (idx, item) in protected.iter().enumerate() {
        desc.protected_uri_prefixes[idx] = parse_uri_prefix(item, "protectedUriPrefixes")?;
    }
    desc.allowed_count = allowed.len() as u16;
    for (idx, item) in allowed.iter().enumerate() {
        desc.allowed_mutation_prefixes[idx] = parse_uri_prefix(item, "allowedMutationUriPrefixes")?;
    }
    desc.ceiling_count = ceilings.len() as u16;
    for (idx, item) in ceilings.iter().enumerate() {
        desc.ceilings[idx] = parse_ceiling(item)?;
    }
    desc.binding_count = bindings.len() as u16;
    for (idx, item) in bindings.iter().enumerate() {
        desc.bindings[idx] = parse_binding(item)?;
    }
    desc.seal();
    desc.validate().map_err(ProtoError::PolicyReject)?;
    // Required agent ceiling coverage (missing kinds fail closed in kernel).
    let has_agent = desc
        .ceilings
        .iter()
        .take(usize::from(
            desc.ceiling_count.min(SVC_MAX_POLICY_CEILINGS as u16),
        ))
        .any(|c| c.kind == SVC_PRINCIPAL_AI_AGENT);
    if !has_agent {
        return Err(ProtoError::PolicyReject(KernelErrorCode::PrincipalDenied));
    }
    Ok(desc)
}

/// Convert a validated `StaticPolicyDesc` into strict JSON (round-trip canonical form).
pub fn static_policy_to_json(desc: &StaticPolicyDesc) -> Result<JsonValue, ProtoError> {
    desc.validate().map_err(ProtoError::PolicyReject)?;
    let id_len = usize::from(desc.profile_id_len.min(SVC_POLICY_ID_BYTES as u16));
    let id_slice = desc
        .profile_id
        .get(..id_len)
        .ok_or(ProtoError::JsonOutOfRange("profileId"))?;
    let profile_id =
        core::str::from_utf8(id_slice).map_err(|_| ProtoError::JsonOutOfRange("profileId utf8"))?;

    let mut protected: Vec<JsonValue> = Vec::new();
    for entry in desc.protected_uri_prefixes.iter().take(usize::from(
        desc.protected_count.min(SVC_MAX_POLICY_PREFIXES as u16),
    )) {
        let raw = core::str::from_utf8(entry.as_bytes())
            .map_err(|_| ProtoError::JsonOutOfRange("prefix utf8"))?;
        protected.push(JsonValue::string(raw));
    }
    let mut allowed: Vec<JsonValue> = Vec::new();
    for entry in desc.allowed_mutation_prefixes.iter().take(usize::from(
        desc.allowed_count.min(SVC_MAX_POLICY_PREFIXES as u16),
    )) {
        let raw = core::str::from_utf8(entry.as_bytes())
            .map_err(|_| ProtoError::JsonOutOfRange("prefix utf8"))?;
        allowed.push(JsonValue::string(raw));
    }
    let mut ceilings: Vec<JsonValue> = Vec::new();
    for c in desc.ceilings.iter().take(usize::from(
        desc.ceiling_count.min(SVC_MAX_POLICY_CEILINGS as u16),
    )) {
        ceilings.push(JsonValue::object(alloc::vec![
            ("kind", JsonValue::string(principal_kind_to_token(c.kind))),
            ("maxTier", JsonValue::u64(u64::from(c.max_tier))),
            (
                "requireElicitationForT2",
                JsonValue::Bool(c.require_elicitation_for_t2 != 0),
            ),
            (
                "allowSubprocesses",
                JsonValue::Bool(c.allow_subprocesses != 0),
            ),
            ("maxTargets", JsonValue::u64(c.max_targets)),
            ("maxBytes", JsonValue::u64(c.max_bytes)),
            ("maxDeletes", JsonValue::u64(c.max_deletes)),
            (
                "maxSubprocesses",
                JsonValue::u64(u64::from(c.max_subprocesses))
            ),
        ]));
    }
    let mut bindings: Vec<JsonValue> = Vec::new();
    for b in desc.bindings.iter().take(usize::from(
        desc.binding_count.min(SVC_MAX_POLICY_BINDINGS as u16),
    )) {
        let mount = core::str::from_utf8(b.mount_prefix.as_bytes())
            .map_err(|_| ProtoError::JsonOutOfRange("binding utf8"))?;
        let scheme = core::str::from_utf8(b.provider_scheme.as_bytes())
            .map_err(|_| ProtoError::JsonOutOfRange("binding utf8"))?;
        let root = core::str::from_utf8(b.target_root.as_bytes())
            .map_err(|_| ProtoError::JsonOutOfRange("binding utf8"))?;
        bindings.push(JsonValue::object(alloc::vec![
            ("mountPrefix", JsonValue::string(mount)),
            ("providerScheme", JsonValue::string(scheme)),
            ("targetRoot", JsonValue::string(root)),
            ("readOnly", JsonValue::Bool(b.read_only != 0)),
        ]));
    }
    let mut entries: Vec<(&str, JsonValue)> = alloc::vec![
        (
            "schemaVersion",
            JsonValue::u64(u64::from(desc.schema_version))
        ),
        ("profileId", JsonValue::string(profile_id)),
        (
            "defaultPermitTtlSecs",
            JsonValue::u64(u64::from(desc.default_permit_ttl_secs)),
        ),
        (
            "maxDelegationDepth",
            JsonValue::u64(u64::from(desc.max_delegation_depth)),
        ),
        (
            "maxBudgetDepth",
            JsonValue::u64(u64::from(desc.max_budget_depth))
        ),
        (
            "denyAgentSubprocesses",
            JsonValue::Bool(desc.deny_agent_subprocesses != 0)
        ),
        (
            "failClosedLedger",
            JsonValue::Bool(desc.fail_closed_ledger != 0)
        ),
        ("protectedUriPrefixes", JsonValue::Array(protected)),
        ("allowedMutationUriPrefixes", JsonValue::Array(allowed)),
        ("ceilings", JsonValue::Array(ceilings)),
        ("namespaceBindings", JsonValue::Array(bindings)),
    ];
    let mut pairs: Vec<(String, JsonValue)> = Vec::new();
    while let Some((k, v)) = entries.pop() {
        pairs.push((String::from(k), v));
    }
    pairs.reverse();
    Ok(JsonValue::Object(pairs))
}

// ── Consolidated Submodule: `error` ─────────────────────────────────────
/// Closed-set protocol error taxonomy mapping cleanly to JSON-RPC / MCP error codes.
pub mod error {
    use alloc::string::String;
    use os_abi::error::KernelErrorCode;

    /// JSON-RPC 2.0 standard error codes.
    pub const RPC_ERR_PARSE: i32 = -32700;

    pub const RPC_ERR_INVALID_REQUEST: i32 = -32600;

    pub const RPC_ERR_METHOD_NOT_FOUND: i32 = -32601;

    pub const RPC_ERR_INVALID_PARAMS: i32 = -32602;

    pub const RPC_ERR_INTERNAL: i32 = -32603;
    /// MCP server error: request received before `initialize` completed.
    pub const MCP_ERR_NOT_INITIALIZED: i32 = -32002;
    /// MCP server error: governance/capability denial reported from Ring0.
    pub const MCP_ERR_GOVERNANCE_DENIED: i32 = -32003;
    /// MCP request cancelled (numeric or string id).
    pub const MCP_ERR_REQUEST_CANCELLED: i32 = -32800;

    /// Wire-protocol error type (deterministic, no panics).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ProtoError {
        Kernel(KernelErrorCode),
        JsonSyntax(&'static str),
        JsonDepthExceeded,
        JsonTooLarge,
        JsonDuplicateKey,
        JsonInvalidUtf8,
        JsonNonFinite,
        JsonTooManyKeys,
        JsonStringTooLong,
        JsonUnexpectedKey,
        JsonMissingField(&'static str),
        JsonTypeMismatch(&'static str),
        JsonOutOfRange(&'static str),
        InvalidJsonRpc(&'static str),
        UnsupportedProtocolVersion,
        InvalidParams(&'static str),
        InvalidCursor,
        PayloadEncode(KernelErrorCode),
        PayloadDecode(KernelErrorCode),
        PolicyReject(KernelErrorCode),
        ApprovalMalformed(&'static str),
        Transport(KernelErrorCode),
        NotInitialized,
    }

    impl From<KernelErrorCode> for ProtoError {
        fn from(code: KernelErrorCode) -> Self {
            Self::Kernel(code)
        }
    }

    impl ProtoError {
        /// Map this error to the deterministic JSON-RPC 2.0 / MCP error code.
        #[must_use]
        pub const fn json_rpc_code(&self) -> i32 {
            match self {
                Self::JsonSyntax(_)
                | Self::JsonDepthExceeded
                | Self::JsonTooLarge
                | Self::JsonDuplicateKey
                | Self::JsonInvalidUtf8
                | Self::JsonNonFinite
                | Self::JsonTooManyKeys
                | Self::JsonStringTooLong => RPC_ERR_PARSE,
                Self::InvalidJsonRpc(_) | Self::JsonUnexpectedKey => RPC_ERR_INVALID_REQUEST,
                Self::JsonMissingField(_)
                | Self::JsonTypeMismatch(_)
                | Self::JsonOutOfRange(_)
                | Self::InvalidParams(_)
                | Self::InvalidCursor
                | Self::UnsupportedProtocolVersion
                | Self::ApprovalMalformed(_) => RPC_ERR_INVALID_PARAMS,
                Self::NotInitialized => MCP_ERR_NOT_INITIALIZED,
                Self::PayloadEncode(_) | Self::PayloadDecode(_) | Self::PolicyReject(_) => {
                    RPC_ERR_INVALID_PARAMS
                }
                Self::Kernel(code) => kernel_error_to_rpc(*code),
                Self::Transport(code) => match code {
                    KernelErrorCode::EntropyUnavailable => RPC_ERR_INTERNAL,
                    other => kernel_error_to_rpc(*other),
                },
            }
        }

        #[must_use]
        pub const fn json_rpc_message(&self) -> &'static str {
            match self {
                Self::JsonSyntax(_)
                | Self::JsonDepthExceeded
                | Self::JsonTooLarge
                | Self::JsonDuplicateKey
                | Self::JsonInvalidUtf8
                | Self::JsonNonFinite
                | Self::JsonTooManyKeys
                | Self::JsonStringTooLong => "Parse error",
                Self::InvalidJsonRpc(_) | Self::JsonUnexpectedKey => "Invalid Request",
                Self::UnsupportedProtocolVersion => "Unsupported protocol version",
                Self::NotInitialized => "Server not initialized",
                Self::Kernel(_) | Self::Transport(_) => "Kernel request failed",
                _ => "Invalid params",
            }
        }

        /// Stable machine-readable detail token for JSON-RPC `error.data.error`.
        #[must_use]
        pub fn detail_token(&self) -> String {
            match self {
                Self::Kernel(code)
                | Self::PayloadEncode(code)
                | Self::PayloadDecode(code)
                | Self::PolicyReject(code)
                | Self::Transport(code) => {
                    alloc::format!("kernel.{:?}", code)
                }
                Self::JsonSyntax(msg)
                | Self::InvalidJsonRpc(msg)
                | Self::JsonMissingField(msg)
                | Self::JsonTypeMismatch(msg)
                | Self::JsonOutOfRange(msg)
                | Self::InvalidParams(msg)
                | Self::ApprovalMalformed(msg) => (*msg).into(),
                Self::JsonDepthExceeded => "json.depth".into(),
                Self::JsonTooLarge => "json.too_large".into(),
                Self::JsonDuplicateKey => "json.duplicate_key".into(),
                Self::JsonInvalidUtf8 => "json.invalid_utf8".into(),
                Self::JsonNonFinite => "json.non_finite".into(),
                Self::JsonTooManyKeys => "json.too_many_keys".into(),
                Self::JsonStringTooLong => "json.string_too_long".into(),
                Self::JsonUnexpectedKey => "json.unexpected_key".into(),
                Self::UnsupportedProtocolVersion => "mcp.unsupported_version".into(),
                Self::InvalidCursor => "params.invalid_cursor".into(),
                Self::NotInitialized => "mcp.not_initialized".into(),
            }
        }
    }

    const fn kernel_error_to_rpc(code: KernelErrorCode) -> i32 {
        match code {
            KernelErrorCode::UnknownOpcode | KernelErrorCode::ResourceNotFound => {
                RPC_ERR_METHOD_NOT_FOUND
            }
            KernelErrorCode::InternalCorruption | KernelErrorCode::EntropyUnavailable => {
                RPC_ERR_INTERNAL
            }
            KernelErrorCode::InvalidField
            | KernelErrorCode::InvalidLength
            | KernelErrorCode::InvalidUri
            | KernelErrorCode::InvalidCrc
            | KernelErrorCode::InvalidMagic
            | KernelErrorCode::UnsupportedVersion
            | KernelErrorCode::ReservedNonZero
            | KernelErrorCode::UnknownFlag
            | KernelErrorCode::InvalidTransfer
            | KernelErrorCode::BufferTooSmall
            | KernelErrorCode::InvalidRequest => RPC_ERR_INVALID_PARAMS,
            _ => MCP_ERR_GOVERNANCE_DENIED,
        }
    }
}

// ── Consolidated Submodule: `limits` ─────────────────────────────────────
/// Hard bounds for the strict JSON / JSON-RPC / MCP wire layer (no unbounded growth).
pub mod limits {
    /// Maximum raw JSON document size accepted from the wire (64 KiB).
    pub const MAX_JSON_BYTES: usize = 65_536;
    /// Maximum JSON container nesting depth.
    pub const MAX_JSON_DEPTH: usize = 16;
    /// Maximum cumulative object keys across one document.
    pub const MAX_JSON_KEYS: usize = 1_024;
    /// Maximum decoded UTF-8 string length (16 KiB).
    pub const MAX_JSON_STRING_BYTES: usize = 16_384;
    /// Maximum frames in a JSON-RPC batch.
    pub const MAX_RPC_BATCH_FRAMES: usize = 64;
    /// Maximum JSON-RPC method name bytes.
    pub const MAX_RPC_METHOD_BYTES: usize = 128;
    /// Maximum pagination cursor bytes.
    pub const MAX_CURSOR_BYTES: usize = 256;
    /// Maximum tool / resource name bytes.
    pub const MAX_TOOL_NAME_BYTES: usize = 128;
    /// Maximum logging level token bytes.
    pub const MAX_LOG_LEVEL_BYTES: usize = 16;
    /// Maximum tool-call arguments JSON size.
    pub const MAX_ARGS_JSON_BYTES: usize = 16_384;
    /// Maximum approval tool-name / target-URI display bytes.
    pub const MAX_APPROVAL_SUMMARY_BYTES: usize = 512;

    /// Immutable JSON parser limits (configurable for property/fuzz tests).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct JsonLimits {
        pub max_bytes: usize,
        pub max_depth: usize,
        pub max_keys: usize,
        pub max_string_bytes: usize,
    }

    impl Default for JsonLimits {
        fn default() -> Self {
            Self::STRICT
        }
    }

    impl JsonLimits {
        pub const STRICT: Self = Self {
            max_bytes: MAX_JSON_BYTES,
            max_depth: MAX_JSON_DEPTH,
            max_keys: MAX_JSON_KEYS,
            max_string_bytes: MAX_JSON_STRING_BYTES,
        };
    }
}
