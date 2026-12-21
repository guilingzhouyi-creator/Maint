//! Language-neutral Native OS IDL canonical types, explicit effect masks, and full contracts
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero architecture tokens).

use crate::constants::{
    ABI_DOM_IDL_CONTRACT_V2, ABI_MAX_CANONICAL_ARGS_BYTES, IDL_CONTRACT_FLAG_ALL, IDL_EFFECT_ALL,
    IDL_EFFECT_DESTRUCTIVE, IDL_EFFECT_READ_ONLY, IDL_MAX_PARAMS, IDL_PARAM_FLAG_ALL,
    IDL_PARAM_NAME_BYTES, IDL_SUMMARY_BYTES, KERN_CAP_RIGHT_ALL, KERN_OBJ_KIND_MAX, SVC_TIER_MAX,
    SVC_TIER_T0_READ_ONLY,
};
use crate::crypto::Sha256;
use crate::error::KernelErrorCode;
use crate::native_bus::{NativeOpKind, NativeOperationSpec};

/// Canonical language-neutral IDL primitive types (WIT / FIDL aligned, zero C width ambiguity).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum IdlPrimitiveType {
    #[default]
    Unit = 0,
    Bool = 1,
    U8 = 2,
    U16 = 3,
    U32 = 4,
    U64 = 5,
    I64 = 6,
    DurationSecs = 7,
    ByteSize = 8,
    ObjectId128 = 9,
    BoundedUtf8 = 10,
    BoundedBytes = 11,
    CanonicalUri = 12,
    EnumU16 = 13,
    FlagsU32 = 14,
    CapHandle = 15,
    PageLease = 16,
}

impl IdlPrimitiveType {
    #[inline]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Unit),
            1 => Some(Self::Bool),
            2 => Some(Self::U8),
            3 => Some(Self::U16),
            4 => Some(Self::U32),
            5 => Some(Self::U64),
            6 => Some(Self::I64),
            7 => Some(Self::DurationSecs),
            8 => Some(Self::ByteSize),
            9 => Some(Self::ObjectId128),
            10 => Some(Self::BoundedUtf8),
            11 => Some(Self::BoundedBytes),
            12 => Some(Self::CanonicalUri),
            13 => Some(Self::EnumU16),
            14 => Some(Self::FlagsU32),
            15 => Some(Self::CapHandle),
            16 => Some(Self::PageLease),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub const fn type_label(self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Bool => "bool",
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::I64 => "i64",
            Self::DurationSecs => "duration",
            Self::ByteSize => "bytes",
            Self::ObjectId128 => "object_id",
            Self::BoundedUtf8 => "utf8",
            Self::BoundedBytes => "blob",
            Self::CanonicalUri => "uri",
            Self::EnumU16 => "enum16",
            Self::FlagsU32 => "flags32",
            Self::CapHandle => "cap",
            Self::PageLease => "lease",
        }
    }
}

/// Explicit operation effect bitmask; unknown critical effect bits MUST fail closed.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct IdlEffectMask(pub u32);

impl IdlEffectMask {
    pub const READ_ONLY: Self = Self(IDL_EFFECT_READ_ONLY);
    pub const DESTRUCTIVE: Self = Self(IDL_EFFECT_DESTRUCTIVE);

    #[inline(always)]
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_unknown_bits(self) -> bool {
        (self.0 & !IDL_EFFECT_ALL) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        self.0 == IDL_EFFECT_READ_ONLY
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_destructive(self) -> bool {
        (self.0 & IDL_EFFECT_DESTRUCTIVE) != 0
    }

    pub const fn validate(self) -> Result<(), KernelErrorCode> {
        if self.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.has_unknown_bits() {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if (self.0 & IDL_EFFECT_READ_ONLY) != 0 && self.0 != IDL_EFFECT_READ_ONLY {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }
}

/// Compile-time helper copying UTF-8/ASCII bytes into a fixed buffer without splitting multi-byte
/// UTF-8 scalars or panicking.
#[must_use]
pub const fn copy_fixed_ascii<const N: usize>(src: &str) -> ([u8; N], u8) {
    let bytes = src.as_bytes();
    let mut out = [0u8; N];
    let cap = if N <= 255 { N } else { 255 };
    let len = crate::utf8::floor_char_boundary(bytes, cap);
    let mut i = 0usize;
    while i < len {
        out[i] = bytes[i];
        i += 1;
    }
    (out, len as u8)
}

/// Fixed-size parameter contract embedded in [`IdlOpContractV2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdlParamSpecV2 {
    pub field_id: u16,
    pub prim_type: IdlPrimitiveType,
    pub param_flags: u8,
    pub cap_object_kind: u16,
    pub max_inline_len: u16,
    pub required_cap_rights: u32,
    pub min_val: u64,
    pub max_val: u64,
    pub default_val: u64,
    pub name: [u8; IDL_PARAM_NAME_BYTES],
    pub name_len: u8,
    pub hints_off: u8,
    pub hints_len: u8,
}

impl IdlParamSpecV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            field_id: 0,
            prim_type: IdlPrimitiveType::Unit,
            param_flags: 0,
            cap_object_kind: 0,
            max_inline_len: 0,
            required_cap_rights: 0,
            min_val: 0,
            max_val: 0,
            default_val: 0,
            name: [0u8; IDL_PARAM_NAME_BYTES],
            name_len: 0,
            hints_off: 0,
            hints_len: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        let end = usize::from(self.name_len).min(self.name.len());
        &self.name[..end]
    }

    #[must_use]
    pub fn name_str(&self) -> &str {
        core::str::from_utf8(self.name_bytes()).unwrap_or("")
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.field_id == 0 || self.name_len == 0 || usize::from(self.name_len) > self.name.len()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.param_flags & !IDL_PARAM_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.prim_type == IdlPrimitiveType::Unit {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.cap_object_kind > KERN_OBJ_KIND_MAX {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if (self.required_cap_rights & !KERN_CAP_RIGHT_ALL) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        if self.min_val > self.max_val && self.max_val != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }
}

/// Complete machine-readable Native OS IDL operation contract (shared by human console,
/// Ring 1 services, AI agents, and offline multi-language SDK generators).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdlOpContractV2 {
    pub domain_id: u16,
    pub operation_id: u32,
    pub contract_version: u16,
    pub op_kind: NativeOpKind,
    pub required_tier: u8,
    pub contract_flags: u16,
    pub effect_mask: IdlEffectMask,
    pub required_cap_rights: u32,
    pub required_cap_kind: u16,
    pub max_args_bytes: u16,
    pub max_reply_bytes: u16,
    pub return_schema_id: u16,
    pub param_count: u8,
    pub params: [IdlParamSpecV2; IDL_MAX_PARAMS],
    pub name: [u8; 48],
    pub name_len: u8,
    pub summary: [u8; IDL_SUMMARY_BYTES],
    pub summary_len: u8,
    pub value_hints_pool: [u8; 64],
    pub schema_sha256: [u8; 32],
}

impl IdlOpContractV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            domain_id: 0,
            operation_id: 0,
            contract_version: 0,
            op_kind: NativeOpKind::Read,
            required_tier: 0,
            contract_flags: 0,
            effect_mask: IdlEffectMask(0),
            required_cap_rights: 0,
            required_cap_kind: 0,
            max_args_bytes: 0,
            max_reply_bytes: 0,
            return_schema_id: 0,
            param_count: 0,
            params: [const { IdlParamSpecV2::empty() }; IDL_MAX_PARAMS],
            name: [0u8; 48],
            name_len: 0,
            summary: [0u8; IDL_SUMMARY_BYTES],
            summary_len: 0,
            value_hints_pool: [0u8; 64],
            schema_sha256: [0u8; 32],
        }
    }

    #[inline(always)]
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        let end = usize::from(self.name_len).min(self.name.len());
        &self.name[..end]
    }

    #[must_use]
    pub fn name_str(&self) -> &str {
        core::str::from_utf8(self.name_bytes()).unwrap_or("")
    }

    #[must_use]
    pub fn summary_str(&self) -> &str {
        let end = usize::from(self.summary_len).min(self.summary.len());
        core::str::from_utf8(&self.summary[..end]).unwrap_or("")
    }

    #[must_use]
    pub fn active_params(&self) -> &[IdlParamSpecV2] {
        &self.params[..usize::from(self.param_count).min(IDL_MAX_PARAMS)]
    }

    #[must_use]
    pub fn param_value_hints(&self, p: &IdlParamSpecV2) -> &str {
        let (o, l) = (usize::from(p.hints_off), usize::from(p.hints_len));
        self.value_hints_pool
            .get(o..o + l)
            .and_then(|s| core::str::from_utf8(s).ok())
            .unwrap_or("")
    }

    /// Compute canonical domain-separated SHA-256 over the full contract definition.
    #[must_use]
    pub fn compute_schema_sha256(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(ABI_DOM_IDL_CONTRACT_V2);
        h.update(&self.domain_id.to_le_bytes());
        h.update(&self.operation_id.to_le_bytes());
        h.update(&self.contract_version.to_le_bytes());
        h.update(&[self.op_kind as u8, self.required_tier, self.param_count]);
        h.update(&self.contract_flags.to_le_bytes());
        h.update(&self.effect_mask.bits().to_le_bytes());
        h.update(&self.required_cap_rights.to_le_bytes());
        h.update(&self.required_cap_kind.to_le_bytes());
        h.update(&self.max_args_bytes.to_le_bytes());
        h.update(&self.max_reply_bytes.to_le_bytes());
        h.update(&self.return_schema_id.to_le_bytes());
        h.update(self.name_bytes());
        for p in self.active_params() {
            h.update(&p.field_id.to_le_bytes());
            h.update(&[p.prim_type as u8, p.param_flags]);
            h.update(&p.cap_object_kind.to_le_bytes());
            h.update(&p.max_inline_len.to_le_bytes());
            h.update(&p.required_cap_rights.to_le_bytes());
            h.update(&p.min_val.to_le_bytes());
            h.update(&p.max_val.to_le_bytes());
            h.update(p.name_bytes());
            let hints = self.param_value_hints(p).as_bytes();
            if !hints.is_empty() {
                h.update(hints);
            }
        }
        h.finalize()
    }

    /// 64-bit fast wire fingerprint derived from the first 8 bytes of `schema_sha256`.
    #[inline]
    #[must_use]
    pub const fn schema_fingerprint(&self) -> u64 {
        let b = &self.schema_sha256;
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }

    /// Seal `schema_sha256` from the complete contract definition.
    #[must_use]
    pub fn sealed(mut self) -> Self {
        self.schema_sha256 = self.compute_schema_sha256();
        self
    }

    /// Validate all structural, capability, effect-mask, parameter, and digest invariants.
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.domain_id == 0
            || self.operation_id == 0
            || self.contract_version == 0
            || self.name_len == 0
            || usize::from(self.name_len) > self.name.len()
            || usize::from(self.summary_len) > self.summary.len()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.required_tier > SVC_TIER_MAX
            || self.max_args_bytes == 0
            || usize::from(self.max_args_bytes) > ABI_MAX_CANONICAL_ARGS_BYTES
            || self.max_reply_bytes == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.contract_flags & !IDL_CONTRACT_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        self.effect_mask.validate()?;
        if self.required_tier == SVC_TIER_T0_READ_ONLY && self.effect_mask.is_destructive() {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.required_cap_rights & !KERN_CAP_RIGHT_ALL) != 0 {
            return Err(KernelErrorCode::InvalidRights);
        }
        if self.required_cap_kind > KERN_OBJ_KIND_MAX {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        if usize::from(self.param_count) > IDL_MAX_PARAMS {
            return Err(KernelErrorCode::InvalidLength);
        }
        let params = self.active_params();
        for (i, p) in params.iter().enumerate() {
            p.validate()?;
            let end = usize::from(p.hints_off).saturating_add(usize::from(p.hints_len));
            if end > self.value_hints_pool.len()
                || core::str::from_utf8(&self.value_hints_pool[usize::from(p.hints_off)..end])
                    .is_err()
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if params[..i]
                .iter()
                .any(|prev| prev.field_id == p.field_id || prev.name_bytes() == p.name_bytes())
            {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        if self.schema_sha256 != self.compute_schema_sha256() {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }

    /// Project this complete IDL contract down to a compact [`NativeOperationSpec`] for Ring 1 routing.
    #[must_use]
    pub fn to_operation_spec(&self) -> NativeOperationSpec {
        use crate::constants::{
            IDL_CONTRACT_IDEMPOTENT, IDL_CONTRACT_REQUIRES_APPROVAL, IDL_CONTRACT_SUPPORTS_PREVIEW,
            SVC_MANIFEST_DESTRUCTIVE, SVC_MANIFEST_READ_ONLY, SVC_MANIFEST_REQUIRES_ELICITATION,
        };
        let mut mflags = 0u16;
        if self.effect_mask.is_read_only() {
            mflags |= SVC_MANIFEST_READ_ONLY;
        } else if self.effect_mask.is_destructive() {
            mflags |= SVC_MANIFEST_DESTRUCTIVE;
        }
        if (self.contract_flags & IDL_CONTRACT_REQUIRES_APPROVAL) != 0 {
            mflags |= SVC_MANIFEST_REQUIRES_ELICITATION;
        }
        NativeOperationSpec {
            domain_id: self.domain_id,
            operation_id: self.operation_id,
            required_tier: self.required_tier,
            manifest_flags: mflags,
            required_cap_rights: self.required_cap_rights,
            required_cap_kind: self.required_cap_kind,
            supports_preview: (self.contract_flags & IDL_CONTRACT_SUPPORTS_PREVIEW) != 0,
            idempotent: (self.contract_flags & IDL_CONTRACT_IDEMPOTENT) != 0,
            max_args_bytes: self.max_args_bytes,
            schema_sha256: self.schema_sha256,
            name: self.name,
            name_len: self.name_len,
        }
    }
}
