//! Protocol-independent Native Capability Bus V2 contracts (zero JSON-RPC / MCP dependency).
//!
//! Ring 0, Ring 1, and Ring 2 interact natively through these strongly-typed structures.
//! External protocol adapters (such as an optional MCP bridge) project into and out of this
//! native model without owning execution authority, identity, or governance semantics.

use crate::bus_payload::validate_args_tlv_v2;
use crate::constants::{
    ABI_MAX_CANONICAL_ARGS_BYTES, ABI_NATIVE_INLINE_PAYLOAD_MAX, KERN_CAP_RIGHT_ALL,
    KERN_MAX_CAP_TRANSFER_SLOTS, KERN_OBJ_KIND_MAX, SVC_MANIFEST_ALLOW_SUBPROCESSES,
    SVC_MANIFEST_DESTRUCTIVE, SVC_MANIFEST_FLAG_ALL, SVC_MANIFEST_READ_ONLY,
    SVC_PRINCIPAL_AI_AGENT, SVC_PRINCIPAL_AUTOMATION, SVC_PRINCIPAL_HUMAN_CLI,
    SVC_PRINCIPAL_KERNEL_SERVICE, SVC_PRINCIPAL_USER_APP, SVC_TIER_MAX, SVC_TIER_T0_READ_ONLY,
};
use crate::crypto::domain_hash;
use crate::error::KernelErrorCode;
use crate::uri::CanonicalUriV2;

/// Principal identity class (independent from frontend and approval authority).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NativePrincipalRole {
    Human = 0,
    UserApp = 1,
    AiAgent = 2,
    Automation = 3,
    SystemService = 4,
}

impl NativePrincipalRole {
    /// Strict unambiguous mapping onto the V2 policy ceiling principal kind.
    ///
    /// `UserApp` (`5`) and `Automation` (`6`) carry dedicated distinct principal kinds rather
    /// than aliasing `DAEMON_USER` (`2`) or `KERNEL_SERVICE` (`4`), and still fail closed with
    /// `PrincipalDenied` whenever the active policy does not explicitly grant them a ceiling.
    #[must_use]
    pub const fn policy_principal_kind(self) -> Option<u8> {
        match self {
            Self::Human => Some(SVC_PRINCIPAL_HUMAN_CLI),
            Self::UserApp => Some(SVC_PRINCIPAL_USER_APP),
            Self::AiAgent => Some(SVC_PRINCIPAL_AI_AGENT),
            Self::Automation => Some(SVC_PRINCIPAL_AUTOMATION),
            Self::SystemService => Some(SVC_PRINCIPAL_KERNEL_SERVICE),
        }
    }

    #[must_use]
    pub const fn from_policy_principal_kind(kind: u8) -> Option<Self> {
        match kind {
            SVC_PRINCIPAL_HUMAN_CLI => Some(Self::Human),
            SVC_PRINCIPAL_USER_APP => Some(Self::UserApp),
            SVC_PRINCIPAL_AI_AGENT => Some(Self::AiAgent),
            SVC_PRINCIPAL_AUTOMATION => Some(Self::Automation),
            SVC_PRINCIPAL_KERNEL_SERVICE => Some(Self::SystemService),
            _ => None,
        }
    }
}

/// Ring 2 / Ring 1 frontend surface (distinct from principal identity and authority).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrontendKind {
    Gui = 0,
    TypedConsole = 1,
    AppRuntime = 2,
    AgentRuntime = 3,
    ProtocolAdapter = 4,
    SystemDaemon = 5,
}

/// Approval authority carried only by dedicated approval endpoints (never normal callers).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApprovalAuthority {
    None = 0,
    HumanSupervisor = 1,
    BreakGlassAdmin = 2,
}

/// First-class native bus operation kinds (Zero-PTY, typed verbs only).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NativeOpKind {
    Discover = 1,
    Open = 2,
    Read = 3,
    Preview = 4,
    Execute = 5,
    Cancel = 6,
    QueryReceipt = 7,
    Subscribe = 8,
    Unsubscribe = 9,
    Clunk = 10,
    ApprovalRespond = 11,
}

impl NativeOpKind {
    #[inline(always)]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        const ALL: [NativeOpKind; 11] = [
            NativeOpKind::Discover,
            NativeOpKind::Open,
            NativeOpKind::Read,
            NativeOpKind::Preview,
            NativeOpKind::Execute,
            NativeOpKind::Cancel,
            NativeOpKind::QueryReceipt,
            NativeOpKind::Subscribe,
            NativeOpKind::Unsubscribe,
            NativeOpKind::Clunk,
            NativeOpKind::ApprovalRespond,
        ];
        if raw >= 1 && (raw as usize) <= ALL.len() {
            Some(ALL[(raw - 1) as usize])
        } else {
            None
        }
    }
}

/// Authoritative kernel-side operation lifecycle phase for atomic commit & receipt queries.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationPhase {
    Validated = 0,
    Previewed = 1,
    PendingApproval = 2,
    Reserved = 3,
    Cancelled = 4,
    Rejected = 5,
    Applied = 6,
    Failed = 7,
    Unknown = 8,
}

impl OperationPhase {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Validated),
            1 => Some(Self::Previewed),
            2 => Some(Self::PendingApproval),
            3 => Some(Self::Reserved),
            4 => Some(Self::Cancelled),
            5 => Some(Self::Rejected),
            6 => Some(Self::Applied),
            7 => Some(Self::Failed),
            8 => Some(Self::Unknown),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Previewed | Self::Cancelled | Self::Rejected | Self::Applied | Self::Failed
        )
    }

    /// Honest mutation indicator: `Some(true)` only when committed, `Some(false)` when
    /// provably untouched, and `None` (`null` in projections) when indeterminate.
    #[must_use]
    pub const fn mutated_state(self) -> Option<bool> {
        match self {
            Self::Applied => Some(true),
            Self::Validated
            | Self::Previewed
            | Self::PendingApproval
            | Self::Cancelled
            | Self::Rejected => Some(false),
            Self::Reserved | Self::Failed | Self::Unknown => None,
        }
    }
}

/// Stable 128-bit object identity (independent of display paths or namespace mounts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ObjectId(pub u128);

/// Monotonic object version for optimistic CAS mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ObjectVersion(pub u64);

/// Session-scoped Ring 2 local handle (zero-ABA `(slot, generation)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct LocalHandle {
    pub slot: u32,
    pub generation: u32,
}

impl LocalHandle {
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.slot != 0 && self.generation != 0
    }
}

/// Explicit capability reference presented with a native request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NativeCapRef {
    pub slot: u32,
    pub generation: u32,
    pub rights_mask: u32,
    pub object_kind: u16,
}

impl NativeCapRef {
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.slot == 0 || self.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.object_kind == 0 || self.object_kind > KERN_OBJ_KIND_MAX {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if self.rights_mask == 0 || (self.rights_mask & !KERN_CAP_RIGHT_ALL) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        Ok(())
    }
}

/// Bounded inline native bus request (large data planes travel via SHM / PageGrant caps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeRequestV2 {
    pub domain_id: u16,
    pub operation_id: u32,
    pub op_kind: NativeOpKind,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub budget_epoch: u64,
    pub idempotency_key: u64,
    pub expected_version: u64,
    pub approval_id: u64,
    pub target_uri: CanonicalUriV2,
    pub cap_count: u8,
    pub caps: [NativeCapRef; KERN_MAX_CAP_TRANSFER_SLOTS as usize],
    pub args_len: u16,
    pub args_tlv: [u8; ABI_NATIVE_INLINE_PAYLOAD_MAX],
}

impl NativeRequestV2 {
    #[must_use]
    pub fn args_slice(&self) -> &[u8] {
        let end = usize::from(self.args_len).min(ABI_NATIVE_INLINE_PAYLOAD_MAX);
        &self.args_tlv[..end]
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.domain_id == 0 || self.operation_id == 0 || self.request_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if u16::from(self.cap_count) > KERN_MAX_CAP_TRANSFER_SLOTS {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        if usize::from(self.args_len) > ABI_NATIVE_INLINE_PAYLOAD_MAX {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.target_uri.is_empty() {
            return Err(KernelErrorCode::InvalidUri);
        }
        let _ = validate_args_tlv_v2(self.args_slice())?;
        for cap in &self.caps[..usize::from(self.cap_count)] {
            cap.validate()?;
        }
        Ok(())
    }
}

/// Bounded inline native bus reply with explicit phase, CAS versions, and delivery state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeReplyV2 {
    pub status: KernelErrorCode,
    pub phase: OperationPhase,
    pub domain_id: u16,
    pub operation_id: u32,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub receipt_seq: u64,
    pub audit_chain_prefix: u32,
    pub approval_id: u64,
    pub version_before: u64,
    pub version_after: u64,
    pub delivery_confirmed: bool,
    pub body_len: u16,
    pub body: [u8; ABI_NATIVE_INLINE_PAYLOAD_MAX],
}

impl NativeReplyV2 {
    #[must_use]
    pub const fn empty(domain_id: u16, operation_id: u32, request_id: u64) -> Self {
        Self {
            status: KernelErrorCode::Ok,
            phase: OperationPhase::Validated,
            domain_id,
            operation_id,
            request_id,
            policy_epoch: 0,
            receipt_seq: 0,
            audit_chain_prefix: 0,
            approval_id: 0,
            version_before: 0,
            version_after: 0,
            delivery_confirmed: false,
            body_len: 0,
            body: [0u8; ABI_NATIVE_INLINE_PAYLOAD_MAX],
        }
    }

    #[must_use]
    pub fn body_slice(&self) -> &[u8] {
        let end = usize::from(self.body_len).min(ABI_NATIVE_INLINE_PAYLOAD_MAX);
        &self.body[..end]
    }
}

/// Static operation descriptor published by Ring 1 services for capability-filtered discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeOperationSpec {
    pub domain_id: u16,
    pub operation_id: u32,
    pub required_tier: u8,
    pub manifest_flags: u16,
    pub required_cap_rights: u32,
    pub required_cap_kind: u16,
    pub supports_preview: bool,
    pub idempotent: bool,
    pub max_args_bytes: u16,
    pub schema_sha256: [u8; 32],
    pub name: [u8; 48],
    pub name_len: u8,
}

impl NativeOperationSpec {
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.domain_id == 0 || self.operation_id == 0 || self.name_len == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if usize::from(self.name_len) > self.name.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if self.required_tier > SVC_TIER_MAX {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.manifest_flags & !SVC_MANIFEST_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if (self.manifest_flags & SVC_MANIFEST_ALLOW_SUBPROCESSES) != 0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if (self.manifest_flags & SVC_MANIFEST_READ_ONLY) != 0
            && (self.manifest_flags & SVC_MANIFEST_DESTRUCTIVE) != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.required_tier == SVC_TIER_T0_READ_ONLY
            && (self.manifest_flags & SVC_MANIFEST_DESTRUCTIVE) != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.max_args_bytes == 0
            || usize::from(self.max_args_bytes) > ABI_MAX_CANONICAL_ARGS_BYTES
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.required_cap_rights & !KERN_CAP_RIGHT_ALL) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        if self.required_cap_kind > KERN_OBJ_KIND_MAX {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        Ok(())
    }

    #[must_use]
    pub fn name_str(&self) -> &str {
        let len = usize::from(self.name_len).min(self.name.len());
        core::str::from_utf8(&self.name[..len]).unwrap_or("")
    }
}

/// Canonical domain-separated action hash used to bind `(domain_id, operation_id)` inside
/// [`crate::bus_payload::ElicitationRespondPayloadV2::bound_action_sha256`].
#[must_use]
pub fn approval_action_sha256(domain_id: u16, operation_id: u32) -> [u8; 32] {
    let mut raw = [0u8; 6];
    raw[0..2].copy_from_slice(&domain_id.to_le_bytes());
    raw[2..6].copy_from_slice(&operation_id.to_le_bytes());
    domain_hash(crate::constants::ABI_DOM_ACTION_V1, &raw)
}
