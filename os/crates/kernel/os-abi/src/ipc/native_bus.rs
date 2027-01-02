//! Protocol-independent Native Capability Bus V2 contracts (zero JSON-RPC / MCP dependency).
//!
//! Ring 0, Ring 1, and Ring 2 interact natively through these strongly-typed structures.
//! External protocol adapters (such as an optional MCP bridge) project into and out of this
//! native model without owning execution authority, identity, or governance semantics.

use crate::bus_payload::validate_args_tlv;
use crate::constants::{
    ABI_MAX_CANONICAL_ARGS_BYTES, ABI_NATIVE_INLINE_PAYLOAD_MAX, KERN_CAP_RIGHT_ALL,
    KERN_MAX_CAP_TRANSFER_SLOTS, KERN_OBJ_KIND_MAX, SVC_MANIFEST_ALLOW_SUBPROCESSES,
    SVC_MANIFEST_DESTRUCTIVE, SVC_MANIFEST_FLAG_ALL, SVC_MANIFEST_READ_ONLY,
    SVC_PRINCIPAL_AI_AGENT, SVC_PRINCIPAL_AUTOMATION, SVC_PRINCIPAL_HUMAN_CLI,
    SVC_PRINCIPAL_KERNEL_SERVICE, SVC_PRINCIPAL_USER_APP, SVC_TIER_MAX, SVC_TIER_T0_READ_ONLY,
};
use crate::crypto::domain_hash;
use crate::error::KernelErrorCode;
use crate::uri::CanonicalUri;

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
pub struct NativeRequest {
    pub domain_id: u16,
    pub operation_id: u32,
    pub op_kind: NativeOpKind,
    pub request_id: u64,
    pub policy_epoch: u64,
    pub budget_epoch: u64,
    pub idempotency_key: u64,
    pub expected_version: u64,
    pub approval_id: u64,
    pub target_uri: CanonicalUri,
    pub cap_count: u8,
    pub caps: [NativeCapRef; KERN_MAX_CAP_TRANSFER_SLOTS as usize],
    pub args_len: u16,
    pub args_tlv: [u8; ABI_NATIVE_INLINE_PAYLOAD_MAX],
}

impl NativeRequest {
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
        let _ = validate_args_tlv(self.args_slice())?;
        for cap in &self.caps[..usize::from(self.cap_count)] {
            cap.validate()?;
        }
        Ok(())
    }
}

/// Bounded inline native bus reply with explicit phase, CAS versions, and delivery state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeReply {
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

impl NativeReply {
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
/// [`crate::bus_payload::ElicitationRespondPayload::bound_action_sha256`].
#[must_use]
pub const fn approval_action_sha256(domain_id: u16, operation_id: u32) -> [u8; 32] {
    let d = domain_id.to_le_bytes();
    let o = operation_id.to_le_bytes();
    domain_hash(
        crate::constants::ABI_DOM_ACTION_V1,
        &[d[0], d[1], o[0], o[1], o[2], o[3]],
    )
}

// ── Consolidated Submodule: `bus_payload` ─────────────────────────────────────
/// Canonical MCP payload cursor and structured views (zero-alloc, panic-free).
/// Canonical TLV helpers live in [`crate::tlv`] and are re-exported here.
pub mod bus_payload {
    use crate::codec::{Crc32cHasher, is_all_zero, read_u32_le, read_u64_le};
    use crate::error::KernelErrorCode;
    use crate::uri::CanonicalUri;

    pub use crate::tlv::{
        DispatchTlvMeta, KERN_MAX_ARGS_TLV_ITEMS, encode_args_tlv, find_tlv_value,
        parse_dispatch_tlv_meta, read_tlv_u8, read_tlv_u32, read_tlv_u64, validate_args_tlv,
    };

    /// Safe, bounds-checked reader over an MCP canonical payload.
    #[derive(Debug, Clone, Copy)]
    pub struct PayloadCursor<'a> {
        buf: &'a [u8],
        pos: usize,
    }

    impl<'a> PayloadCursor<'a> {
        #[must_use]
        pub const fn new(buf: &'a [u8]) -> Self {
            Self { buf, pos: 0 }
        }

        #[must_use]
        pub const fn remaining(&self) -> usize {
            self.buf.len().saturating_sub(self.pos)
        }

        #[must_use]
        pub const fn position(&self) -> usize {
            self.pos
        }

        pub fn read_u8(&mut self) -> Result<u8, KernelErrorCode> {
            let b = *self
                .buf
                .get(self.pos)
                .ok_or(KernelErrorCode::InvalidLength)?;
            self.pos += 1;
            Ok(b)
        }

        pub fn read_u16_le(&mut self) -> Result<u16, KernelErrorCode> {
            Ok(u16::from_le_bytes(self.read_bytes_const::<2>()?))
        }

        pub fn read_u32_le(&mut self) -> Result<u32, KernelErrorCode> {
            Ok(u32::from_le_bytes(self.read_bytes_const::<4>()?))
        }

        pub fn read_u64_le(&mut self) -> Result<u64, KernelErrorCode> {
            Ok(u64::from_le_bytes(self.read_bytes_const::<8>()?))
        }

        pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], KernelErrorCode> {
            let end = self
                .pos
                .checked_add(len)
                .ok_or(KernelErrorCode::InvalidLength)?;
            let slice = self
                .buf
                .get(self.pos..end)
                .ok_or(KernelErrorCode::InvalidLength)?;
            self.pos = end;
            Ok(slice)
        }

        pub fn read_remaining(&mut self) -> &'a [u8] {
            let slice = self.buf.get(self.pos..).unwrap_or(&[]);
            self.pos = self.buf.len();
            slice
        }

        pub fn read_u16_prefixed_bytes(&mut self) -> Result<&'a [u8], KernelErrorCode> {
            let len = usize::from(self.read_u16_le()?);
            self.read_bytes(len)
        }

        /// Read a canonical UTF-8 URI prefixed by `u16` byte length (single-pass validator).
        pub fn read_canonical_uri(&mut self) -> Result<CanonicalUri, KernelErrorCode> {
            let raw = self.read_u16_prefixed_bytes()?;
            CanonicalUri::from_canonical_bytes(raw)
        }

        pub fn expect_end(&self) -> Result<(), KernelErrorCode> {
            (self.pos == self.buf.len())
                .then_some(())
                .ok_or(KernelErrorCode::InvalidLength)
        }

        fn read_bytes_const<const N: usize>(&mut self) -> Result<[u8; N], KernelErrorCode> {
            let raw = self.read_bytes(N)?;
            let mut out = [0u8; N];
            out.copy_from_slice(raw);
            Ok(out)
        }
    }

    /// Write a `u16`-prefixed canonical URI into `out[pos..]`; returns new position.
    pub fn write_canonical_uri(
        out: &mut [u8],
        pos: usize,
        uri: &CanonicalUri,
    ) -> Result<usize, KernelErrorCode> {
        write_u16_prefixed(out, pos, uri.as_bytes())
    }

    /// Write a `u16`-prefixed byte slice into `out[pos..]`; returns new position.
    pub fn write_u16_prefixed(
        out: &mut [u8],
        pos: usize,
        bytes: &[u8],
    ) -> Result<usize, KernelErrorCode> {
        let len = u16::try_from(bytes.len()).map_err(|_| KernelErrorCode::InvalidLength)?;
        let end = pos
            .checked_add(2)
            .and_then(|p| p.checked_add(bytes.len()))
            .ok_or(KernelErrorCode::InvalidLength)?;
        let dst = out
            .get_mut(pos..end)
            .ok_or(KernelErrorCode::BufferTooSmall)?;
        dst[0..2].copy_from_slice(&len.to_le_bytes());
        dst[2..].copy_from_slice(bytes);
        Ok(end)
    }

    /// Borrowed view of a canonical `ToolsCall` / `ResourcesWriteCtl` payload.
    #[derive(Debug, Clone, Copy)]
    pub struct ActionPayloadView<'a> {
        pub uri: CanonicalUri,
        pub pre_etag_hash: u64,
        pub idempotency_key: u64,
        pub args_tlv: &'a [u8],
    }

    impl<'a> ActionPayloadView<'a> {
        pub fn parse(payload: &'a [u8]) -> Result<Self, KernelErrorCode> {
            let view = Self::parse_parts(payload)?;
            let _ = validate_args_tlv(view.args_tlv)?;
            Ok(view)
        }

        /// Parse action fields without re-scanning `args_tlv` (caller validates via `parse_dispatch_tlv_meta`).
        pub fn parse_parts(payload: &'a [u8]) -> Result<Self, KernelErrorCode> {
            let mut cur = PayloadCursor::new(payload);
            let uri = cur.read_canonical_uri()?;
            let pre_etag_hash = cur.read_u64_le()?;
            let idempotency_key = cur.read_u64_le()?;
            let args_tlv = cur.read_u16_prefixed_bytes()?;
            cur.expect_end()?;
            Ok(Self {
                uri,
                pre_etag_hash,
                idempotency_key,
                args_tlv,
            })
        }

        pub fn encode_into(&self, out: &mut [u8]) -> Result<usize, KernelErrorCode> {
            let pos = write_canonical_uri(out, 0, &self.uri)?;
            let hdr_end = pos.checked_add(16).ok_or(KernelErrorCode::InvalidLength)?;
            let hdr = out
                .get_mut(pos..hdr_end)
                .ok_or(KernelErrorCode::BufferTooSmall)?;
            hdr[0..8].copy_from_slice(&self.pre_etag_hash.to_le_bytes());
            hdr[8..16].copy_from_slice(&self.idempotency_key.to_le_bytes());
            write_u16_prefixed(out, hdr_end, self.args_tlv)
        }
    }

    /// 184 B fixed payload for `ElicitationRespond`.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ElicitationRespondPayload {
        pub approval_id: u64,
        pub policy_epoch: u64,
        pub session_badge: u64,
        pub decision: u8,
        pub reserved0: [u8; 7],
        pub bound_action_sha256: [u8; 32],
        pub bound_uri_sha256: [u8; 32],
        pub bound_args_sha256: [u8; 32],
        pub bound_profile_sha256: [u8; 32],
        pub nonce: [u8; 16],
        pub crc32c: u32,
        pub reserved1: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<ElicitationRespondPayload>() == 184);
        assert!(core::mem::align_of::<ElicitationRespondPayload>() == 8);
    };

    impl ElicitationRespondPayload {
        #[inline]
        fn compute_crc(&self) -> u32 {
            let mut h = Crc32cHasher::new();
            h.write_u64(self.approval_id);
            h.write_u64(self.policy_epoch);
            h.write_u64(self.session_badge);
            let tail8 = [
                self.decision,
                self.reserved0[0],
                self.reserved0[1],
                self.reserved0[2],
                self.reserved0[3],
                self.reserved0[4],
                self.reserved0[5],
                self.reserved0[6],
            ];
            h.write_bytes(&tail8);
            h.write_bytes(&self.bound_action_sha256);
            h.write_bytes(&self.bound_uri_sha256);
            h.write_bytes(&self.bound_args_sha256);
            h.write_bytes(&self.bound_profile_sha256);
            h.write_bytes(&self.nonce);
            h.finish()
        }

        /// Validate fields and seal `crc32c` in-place (avoids 184 B serialize+parse roundtrip).
        pub fn seal(mut self) -> Result<Self, KernelErrorCode> {
            if self.approval_id == 0 || self.session_badge == 0 || self.decision > 1 {
                return Err(KernelErrorCode::InvalidField);
            }
            if !is_all_zero(&self.reserved0) || self.reserved1 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            self.crc32c = self.compute_crc();
            Ok(self)
        }

        #[must_use]
        pub fn to_le_bytes(&self) -> [u8; 184] {
            let mut out = [0u8; 184];
            out[0..8].copy_from_slice(&self.approval_id.to_le_bytes());
            out[8..16].copy_from_slice(&self.policy_epoch.to_le_bytes());
            out[16..24].copy_from_slice(&self.session_badge.to_le_bytes());
            out[24] = self.decision;
            out[25..32].copy_from_slice(&self.reserved0);
            out[32..64].copy_from_slice(&self.bound_action_sha256);
            out[64..96].copy_from_slice(&self.bound_uri_sha256);
            out[96..128].copy_from_slice(&self.bound_args_sha256);
            out[128..160].copy_from_slice(&self.bound_profile_sha256);
            out[160..176].copy_from_slice(&self.nonce);
            out[180..184].copy_from_slice(&self.reserved1.to_le_bytes());
            let crc = crate::codec::crc32c_abi(&out[..176]);
            out[176..180].copy_from_slice(&crc.to_le_bytes());
            out
        }

        pub fn parse(bytes: &[u8]) -> Result<Self, KernelErrorCode> {
            if bytes.len() != 184 {
                return Err(KernelErrorCode::InvalidLength);
            }
            let copy_exact = |range: core::ops::Range<usize>| -> Result<[u8; 32], KernelErrorCode> {
                bytes
                    .get(range)
                    .and_then(|s| <[u8; 32]>::try_from(s).ok())
                    .ok_or(KernelErrorCode::InvalidLength)
            };
            let reserved0 = bytes
                .get(25..32)
                .and_then(|s| <[u8; 7]>::try_from(s).ok())
                .ok_or(KernelErrorCode::InvalidLength)?;
            let nonce_slice = bytes
                .get(160..176)
                .and_then(|s| <[u8; 16]>::try_from(s).ok())
                .ok_or(KernelErrorCode::InvalidLength)?;
            let this = Self {
                approval_id: read_u64_le(bytes, 0),
                policy_epoch: read_u64_le(bytes, 8),
                session_badge: read_u64_le(bytes, 16),
                decision: bytes[24],
                reserved0,
                bound_action_sha256: copy_exact(32..64)?,
                bound_uri_sha256: copy_exact(64..96)?,
                bound_args_sha256: copy_exact(96..128)?,
                bound_profile_sha256: copy_exact(128..160)?,
                nonce: nonce_slice,
                crc32c: read_u32_le(bytes, 176),
                reserved1: read_u32_le(bytes, 180),
            };
            this.validate(bytes)?;
            Ok(this)
        }

        /// Validate fixed 184 B length, non-zero IDs, valid decision, zero reserved fields, and CRC32C.
        pub fn validate(&self, raw: &[u8]) -> Result<(), KernelErrorCode> {
            if raw.len() != 184 {
                return Err(KernelErrorCode::InvalidLength);
            }
            if self.approval_id == 0 || self.session_badge == 0 || self.decision > 1 {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.reserved0.iter().any(|b| *b != 0) || self.reserved1 != 0 {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            if crate::codec::crc32c_abi(&raw[..176]) != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `fast_ipc` ─────────────────────────────────────
/// Path 0 / Path 1 zero-hash integer capability fastpath ABI (`FastIpcCapCall` / `FastIpcReply`).
///
/// Designed for `< 350 ns` Path 0 capability mediation with zero SHA-256, zero SipHash,
/// zero CRC32C, and zero URI parsing on routine same-host capability invocations.
pub mod fast_ipc {
    use crate::constants::{
        ABI_FAST_IPC_MAGIC, ABI_FAST_REPLY_MAGIC, ABI_VERSION, KERN_CAP_RIGHT_ALL,
        KERN_FAST_IPC_FLAG_ALL, KERN_FAST_IPC_FLAG_MUTATING, KERN_OBJ_KIND_MAX,
    };
    use crate::error::KernelErrorCode;

    /// Cache-line-sized (64 B) integer capability call descriptor for Ring 0 fastpath dispatch.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FastIpcCapCall {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub cap_slot: u32,
        pub cap_generation: u32,
        pub required_rights: u32,
        pub domain_id: u16,
        pub object_kind: u16,
        pub operation_id: u32,
        pub budget_charge_bytes: u32,
        pub request_id: u64,
        pub words: [u64; 3],
    }

    const _: () = {
        assert!(core::mem::size_of::<FastIpcCapCall>() == 64);
        assert!(core::mem::align_of::<FastIpcCapCall>() == 8);
    };

    impl FastIpcCapCall {
        #[inline]
        #[must_use]
        pub const fn is_mutating(&self) -> bool {
            (self.flags & KERN_FAST_IPC_FLAG_MUTATING) != 0
        }

        #[inline]
        pub const fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_FAST_IPC_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if (self.flags & !KERN_FAST_IPC_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.cap_slot == 0
                || self.cap_generation == 0
                || self.domain_id == 0
                || self.operation_id == 0
                || self.request_id == 0
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.object_kind == 0 || self.object_kind > KERN_OBJ_KIND_MAX {
                return Err(KernelErrorCode::InvalidObjectKind);
            }
            if self.required_rights == 0 || (self.required_rights & !KERN_CAP_RIGHT_ALL) != 0 {
                return Err(KernelErrorCode::InvalidRights);
            }
            Ok(())
        }
    }

    /// Compact 48 B reply emitted by the Ring 0 fastpath dispatcher.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FastIpcReply {
        pub magic: u32,
        pub abi_version: u16,
        pub status: u16,
        pub request_id: u64,
        pub policy_epoch: u64,
        pub audit_seq: u64,
        pub words: [u64; 2],
    }

    const _: () = {
        assert!(core::mem::size_of::<FastIpcReply>() == 48);
        assert!(core::mem::align_of::<FastIpcReply>() == 8);
    };

    impl FastIpcReply {
        #[inline]
        #[must_use]
        pub const fn ok(
            request_id: u64,
            policy_epoch: u64,
            audit_seq: u64,
            words: [u64; 2],
        ) -> Self {
            Self {
                magic: ABI_FAST_REPLY_MAGIC,
                abi_version: ABI_VERSION,
                status: KernelErrorCode::Ok as u16,
                request_id,
                policy_epoch,
                audit_seq,
                words,
            }
        }

        #[inline]
        #[must_use]
        pub const fn status_code(&self) -> Option<KernelErrorCode> {
            KernelErrorCode::from_u16(self.status)
        }
    }
}
