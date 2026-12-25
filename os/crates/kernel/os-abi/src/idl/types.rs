//! Language-neutral Native OS IDL canonical types, explicit effect masks, and full contracts
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero architecture tokens).

use crate::constants::{
    ABI_DOM_IDL_CONTRACT_V2, ABI_MAX_CANONICAL_ARGS_BYTES, IDL_CONTRACT_FLAG_ALL,
    IDL_HINT_DESC_SEP, IDL_MAX_PARAMS, IDL_PARAM_FLAG_ALL, IDL_PARAM_NAME_BYTES, IDL_SUMMARY_BYTES,
    IDL_VALUE_HINTS_POOL_BYTES, KERN_CAP_RIGHT_ALL, KERN_OBJ_KIND_MAX, SVC_TIER_MAX,
    SVC_TIER_T0_READ_ONLY,
};
use crate::crypto::Sha256;
use crate::error::KernelErrorCode;
pub use crate::idl::prim::{IdlEffectMask, IdlPrimitiveType, copy_fixed_ascii};
use crate::native_bus::{NativeOpKind, NativeOperationSpec};

/// Fixed-size parameter contract embedded in [`IdlOpContract`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdlParamSpec {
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

impl IdlParamSpec {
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
    pub const fn name_bytes(&self) -> &[u8] {
        let mut end = self.name_len as usize;
        if end > self.name.len() {
            end = self.name.len();
        }
        self.name.split_at(end).0
    }

    #[must_use]
    pub fn name_str(&self) -> &str {
        crate::utf8::str_from_fixed(&self.name, usize::from(self.name_len))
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
pub struct IdlOpContract {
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
    pub params: [IdlParamSpec; IDL_MAX_PARAMS],
    pub name: [u8; 48],
    pub name_len: u8,
    pub summary: [u8; IDL_SUMMARY_BYTES],
    pub summary_len: u8,
    pub value_hints_pool: [u8; IDL_VALUE_HINTS_POOL_BYTES],
    pub schema_sha256: [u8; 32],
}

impl IdlOpContract {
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
            params: [const { IdlParamSpec::empty() }; IDL_MAX_PARAMS],
            name: [0u8; 48],
            name_len: 0,
            summary: [0u8; IDL_SUMMARY_BYTES],
            summary_len: 0,
            value_hints_pool: [0u8; IDL_VALUE_HINTS_POOL_BYTES],
            schema_sha256: [0u8; 32],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn name_bytes(&self) -> &[u8] {
        let mut end = self.name_len as usize;
        if end > self.name.len() {
            end = self.name.len();
        }
        self.name.split_at(end).0
    }

    #[must_use]
    pub fn name_str(&self) -> &str {
        crate::utf8::str_from_fixed(&self.name, usize::from(self.name_len))
    }

    #[must_use]
    pub fn summary_str(&self) -> &str {
        crate::utf8::str_from_fixed(&self.summary, usize::from(self.summary_len))
    }

    #[must_use]
    pub const fn active_params(&self) -> &[IdlParamSpec] {
        let mut end = self.param_count as usize;
        if end > IDL_MAX_PARAMS {
            end = IDL_MAX_PARAMS;
        }
        self.params.split_at(end).0
    }

    #[inline]
    #[must_use]
    pub const fn param_value_hints_bytes(&self, p: &IdlParamSpec) -> &[u8] {
        let o = p.hints_off as usize;
        let l = p.hints_len as usize;
        if o > self.value_hints_pool.len() || l > self.value_hints_pool.len() - o {
            return &[];
        }
        self.value_hints_pool.split_at(o + l).0.split_at(o).1
    }

    #[must_use]
    pub const fn param_value_hints(&self, p: &IdlParamSpec) -> &str {
        let raw = self.param_value_hints_bytes(p);
        let mut sep = 0usize;
        while sep < raw.len() && raw[sep] != IDL_HINT_DESC_SEP {
            sep += 1;
        }
        match core::str::from_utf8(raw.split_at(sep).0) {
            Ok(s) => s,
            Err(_) => "",
        }
    }

    #[must_use]
    pub const fn param_description(&self, p: &IdlParamSpec) -> &str {
        let raw = self.param_value_hints_bytes(p);
        let mut sep = 0usize;
        while sep < raw.len() && raw[sep] != IDL_HINT_DESC_SEP {
            sep += 1;
        }
        if sep >= raw.len() {
            return "";
        }
        match core::str::from_utf8(raw.split_at(sep + 1).1) {
            Ok(s) => s,
            Err(_) => "",
        }
    }

    /// Compute canonical domain-separated SHA-256 over the full contract definition (`const fn`).
    #[must_use]
    pub const fn compute_schema_sha256(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        let d = self.domain_id.to_le_bytes();
        let op = self.operation_id.to_le_bytes();
        let ver = self.contract_version.to_le_bytes();
        let cf = self.contract_flags.to_le_bytes();
        let em = self.effect_mask.bits().to_le_bytes();
        let rr = self.required_cap_rights.to_le_bytes();
        let rk = self.required_cap_kind.to_le_bytes();
        let ma = self.max_args_bytes.to_le_bytes();
        let mr = self.max_reply_bytes.to_le_bytes();
        let rs = self.return_schema_id.to_le_bytes();
        let hdr = [
            d[0],
            d[1],
            op[0],
            op[1],
            op[2],
            op[3],
            ver[0],
            ver[1],
            self.op_kind as u8,
            self.required_tier,
            self.param_count,
            cf[0],
            cf[1],
            em[0],
            em[1],
            em[2],
            em[3],
            rr[0],
            rr[1],
            rr[2],
            rr[3],
            rk[0],
            rk[1],
            ma[0],
            ma[1],
            mr[0],
            mr[1],
            rs[0],
            rs[1],
        ];
        h.update(ABI_DOM_IDL_CONTRACT_V2);
        h.update(&hdr);
        h.update(self.name_bytes());
        let params = self.active_params();
        let mut i = 0usize;
        while i < params.len() {
            let p = &params[i];
            let fid = p.field_id.to_le_bytes();
            let ck = p.cap_object_kind.to_le_bytes();
            let ml = p.max_inline_len.to_le_bytes();
            let pr = p.required_cap_rights.to_le_bytes();
            let mn = p.min_val.to_le_bytes();
            let mx = p.max_val.to_le_bytes();
            let phdr = [
                fid[0],
                fid[1],
                p.prim_type as u8,
                p.param_flags,
                ck[0],
                ck[1],
                ml[0],
                ml[1],
                pr[0],
                pr[1],
                pr[2],
                pr[3],
                mn[0],
                mn[1],
                mn[2],
                mn[3],
                mn[4],
                mn[5],
                mn[6],
                mn[7],
                mx[0],
                mx[1],
                mx[2],
                mx[3],
                mx[4],
                mx[5],
                mx[6],
                mx[7],
            ];
            h.update(&phdr);
            h.update(p.name_bytes());
            let hints = self.param_value_hints_bytes(p);
            if !hints.is_empty() {
                h.update(hints);
            }
            i += 1;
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

    /// Seal `schema_sha256` from the complete contract definition (`const fn`).
    #[must_use]
    pub const fn sealed(mut self) -> Self {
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
