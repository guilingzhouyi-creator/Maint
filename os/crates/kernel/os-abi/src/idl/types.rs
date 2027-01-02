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

// ── Consolidated Submodule: `table` ─────────────────────────────────────
/// Zero-heap strongly-typed structured result table (`IdlResultTable`) shared identically
/// by the human interactive console, COM1 rescue terminal, and AI agent/SDK consumers.
pub mod table {
    use crate::ascii_fmt::{
        copy_ascii_at, u64_dec_digits as u64_dec_len, write_hex32_upper, write_u64_dec,
    };
    use crate::constants::{IDL_MAX_TABLE_COLS, IDL_MAX_TABLE_ROWS};
    use crate::error::KernelErrorCode;
    use crate::idl::types::copy_fixed_ascii;
    use crate::utf8::{
        copy_bytes_at, floor_char_boundary, is_ascii_swar, sanitize_display_utf8, str_from_fixed,
    };

    /// Compact typed cell stored inside [`IdlResultTable`] (zero heap, Copy).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum IdlCell {
        Empty,
        U64(u64),
        Hex32(u32),
        Bytes(u64),
        DurationSecs(u64),
        Bool(bool),
        Status(KernelErrorCode),
        Text([u8; 32], u8),
    }

    impl IdlCell {
        #[must_use]
        pub const fn text(s: &str) -> Self {
            let (buf, len) = copy_fixed_ascii::<32>(s);
            Self::Text(buf, len)
        }

        /// Outlined runtime constructor producing a display-safe UTF-8 text cell (`<= 32 B`).
        #[cfg_attr(target_os = "none", inline(never))]
        #[must_use]
        pub fn from_str_trunc(s: &str) -> Self {
            Self::from_display_sanitized(s).0
        }

        /// Display-safe text cell replacing forbidden control/Bidi scalars with `'?'` and reporting
        /// any alteration or truncation explicitly (never used for authoritative identity write-back).
        #[cfg_attr(target_os = "none", inline(never))]
        #[must_use]
        pub fn from_display_sanitized(s: &str) -> (Self, bool) {
            let mut buf = [0u8; 32];
            let (n, altered) = sanitize_display_utf8(s, &mut buf);
            (Self::Text(buf, n as u8), altered)
        }

        #[inline(always)]
        #[must_use]
        pub fn as_text_bytes(&self) -> Option<&[u8]> {
            if let Self::Text(buf, len) = self {
                let end = usize::from(*len).min(buf.len());
                Some(&buf[..end])
            } else {
                None
            }
        }

        #[must_use]
        pub fn as_text(&self) -> Option<&str> {
            self.as_text_bytes()
                .and_then(|b| core::str::from_utf8(b).ok())
        }

        /// Exact Unicode scalar display width matching [`Self::format_plain_into`] without formatting into a scratch buffer.
        #[must_use]
        pub fn display_width(&self) -> usize {
            match self {
                Self::Empty => 1,
                Self::Bool(b) => {
                    if *b {
                        4
                    } else {
                        5
                    }
                }
                Self::U64(v) => u64_dec_len(*v),
                Self::Bytes(v) | Self::DurationSecs(v) => u64_dec_len(*v) + 1,
                Self::Hex32(_) => 10,
                Self::Status(st) => u64_dec_len(u64::from(st.as_u16())),
                Self::Text(bytes, len) => {
                    let end = usize::from(*len).min(bytes.len());
                    if is_ascii_swar(&bytes[..end]) {
                        end
                    } else {
                        let mut n = 0usize;
                        let mut i = 0usize;
                        while i < end {
                            if (bytes[i] & 0xC0) != 0x80 {
                                n += 1;
                            }
                            i += 1;
                        }
                        n
                    }
                }
            }
        }

        /// Format this cell into `dst[pos..]` as canonical plain UTF-8/ASCII, returning the new cursor.
        #[must_use]
        pub fn format_plain_into(&self, dst: &mut [u8], pos: usize) -> usize {
            match self {
                Self::Empty => copy_ascii_at(dst, pos, "-"),
                Self::Bool(b) => copy_ascii_at(dst, pos, if *b { "true" } else { "false" }),
                Self::U64(v) => write_u64_dec(dst, pos, *v),
                Self::Bytes(v) => {
                    let p = write_u64_dec(dst, pos, *v);
                    copy_ascii_at(dst, p, "B")
                }
                Self::DurationSecs(v) => {
                    let p = write_u64_dec(dst, pos, *v);
                    copy_ascii_at(dst, p, "s")
                }
                Self::Hex32(v) => {
                    let p = copy_ascii_at(dst, pos, "0x");
                    write_hex32_upper(dst, p, *v)
                }
                Self::Status(st) => write_u64_dec(dst, pos, u64::from(st.as_u16())),
                Self::Text(bytes, len) => {
                    let end = usize::from(*len).min(bytes.len());
                    copy_bytes_at(dst, pos, &bytes[..end])
                }
            }
        }
    }

    /// Column header metadata for [`IdlResultTable`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct IdlColumnDesc {
        pub title: [u8; 16],
        pub title_len: u8,
        pub min_width: u8,
    }

    impl IdlColumnDesc {
        #[must_use]
        pub const fn empty() -> Self {
            Self {
                title: [0u8; 16],
                title_len: 0,
                min_width: 0,
            }
        }

        #[must_use]
        pub const fn new(label: &str, min_width: u8) -> Self {
            let (title, title_len) = copy_fixed_ascii::<16>(label);
            Self {
                title,
                title_len,
                min_width,
            }
        }

        #[inline(always)]
        #[must_use]
        pub fn title_bytes(&self) -> &[u8] {
            let end = usize::from(self.title_len).min(self.title.len());
            &self.title[..end]
        }

        #[must_use]
        pub fn title_str(&self) -> &str {
            str_from_fixed(&self.title, usize::from(self.title_len))
        }
    }

    /// Bounded zero-heap structured result table (`<= 8` cols x `<= 24` rows).
    #[derive(Debug, Clone)]
    pub struct IdlResultTable {
        pub title: [u8; 48],
        pub title_len: u8,
        pub col_count: u8,
        pub row_count: u8,
        pub truncated: bool,
        pub columns: [IdlColumnDesc; IDL_MAX_TABLE_COLS],
        pub rows: [[IdlCell; IDL_MAX_TABLE_COLS]; IDL_MAX_TABLE_ROWS],
    }

    impl IdlResultTable {
        #[must_use]
        pub const fn new(title: &str) -> Self {
            let (buf, len) = copy_fixed_ascii::<48>(title);
            Self {
                title: buf,
                title_len: len,
                col_count: 0,
                row_count: 0,
                truncated: false,
                columns: [const { IdlColumnDesc::empty() }; IDL_MAX_TABLE_COLS],
                rows: [[IdlCell::Empty; IDL_MAX_TABLE_COLS]; IDL_MAX_TABLE_ROWS],
            }
        }

        /// Construct an empty table copying raw UTF-8 title bytes (avoids redundant `from_utf8` + byte loop).
        #[must_use]
        pub fn new_from_title_bytes(title: &[u8]) -> Self {
            let len = floor_char_boundary(title, 48);
            let mut buf = [0u8; 48];
            buf[..len].copy_from_slice(&title[..len]);
            Self {
                title: buf,
                title_len: len as u8,
                col_count: 0,
                row_count: 0,
                truncated: false,
                columns: [const { IdlColumnDesc::empty() }; IDL_MAX_TABLE_COLS],
                rows: [[IdlCell::Empty; IDL_MAX_TABLE_COLS]; IDL_MAX_TABLE_ROWS],
            }
        }

        /// Reset table metadata and decode compact packed columns (`<ASCII_NAME><min_width:1..=31>`).
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn reset_with_packed_columns(&mut self, title: &[u8], spec: &[u8]) {
            let len = floor_char_boundary(title, self.title.len());
            self.title[..len].copy_from_slice(&title[..len]);
            self.title_len = len as u8;
            self.col_count = 0;
            self.row_count = 0;
            self.truncated = false;
            let mut i = 0usize;
            while i < spec.len() {
                let start = i;
                while i < spec.len() && spec[i] >= 0x2D {
                    i += 1;
                }
                if i >= spec.len() {
                    break;
                }
                let min_w = spec[i];
                let name_bytes = &spec[start..i];
                let mut col = IdlColumnDesc::empty();
                let n = name_bytes.len().min(col.title.len());
                col.title[..n].copy_from_slice(&name_bytes[..n]);
                col.title_len = n as u8;
                col.min_width = min_w;
                let _ = self.add_column(col);
                i += 1;
            }
        }

        /// Reset table metadata and add columns in-place (shared across all Ring 1 providers).
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn reset_with_columns(&mut self, title: &[u8], cols: &[IdlColumnDesc]) {
            self.reset_with_title_bytes(title);
            for &c in cols {
                let _ = self.add_column(c);
            }
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub fn reset_with_title_bytes(&mut self, title: &[u8]) {
            self.reset_with_packed_columns(title, b"");
        }

        #[inline(always)]
        #[must_use]
        pub fn title_bytes(&self) -> &[u8] {
            let end = usize::from(self.title_len).min(self.title.len());
            &self.title[..end]
        }

        #[must_use]
        pub fn title_str(&self) -> &str {
            str_from_fixed(&self.title, usize::from(self.title_len))
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub fn add_column(&mut self, col: IdlColumnDesc) -> Result<usize, KernelErrorCode> {
            let idx = usize::from(self.col_count);
            if idx >= IDL_MAX_TABLE_COLS {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            self.columns[idx] = col;
            self.col_count += 1;
            Ok(idx)
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub fn push_row(&mut self, cells: &[IdlCell]) -> Result<(), KernelErrorCode> {
            let r = usize::from(self.row_count);
            if r >= IDL_MAX_TABLE_ROWS {
                self.truncated = true;
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let cols = usize::from(self.col_count).min(IDL_MAX_TABLE_COLS);
            let n = cells.len().min(cols);
            let mut c = 0usize;
            while c < n {
                self.rows[r][c] = cells[c];
                c += 1;
            }
            self.row_count += 1;
            Ok(())
        }

        #[must_use]
        pub fn columns(&self) -> &[IdlColumnDesc] {
            &self.columns[..usize::from(self.col_count).min(IDL_MAX_TABLE_COLS)]
        }

        #[must_use]
        pub fn row_slice(&self, row: usize) -> Option<&[IdlCell]> {
            if row >= usize::from(self.row_count) {
                return None;
            }
            let cols = usize::from(self.col_count).min(IDL_MAX_TABLE_COLS);
            Some(&self.rows[row][..cols])
        }

        /// Begin writing a row directly into `self.rows[r]` with zero `[IdlCell; N]` stack array.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn begin_row(&mut self) -> Option<IdlRowWriter<'_>> {
            let r = usize::from(self.row_count);
            if r >= IDL_MAX_TABLE_ROWS {
                self.truncated = true;
                return None;
            }
            let max_cols = self.col_count.min(IDL_MAX_TABLE_COLS as u8);
            self.row_count += 1;
            Some(IdlRowWriter {
                row: &mut self.rows[r],
                col: 0,
                max_cols,
            })
        }
    }

    /// Zero-stack-copy row writer appending [`IdlCell`] values directly into [`IdlResultTable`]
    /// (`16 B` register-pair `Option<IdlRowWriter>` via non-null `&mut` niche, zero `sret` spill).
    pub struct IdlRowWriter<'a> {
        row: &'a mut [IdlCell; IDL_MAX_TABLE_COLS],
        col: u8,
        max_cols: u8,
    }

    impl IdlRowWriter<'_> {
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn cell(&mut self, c: IdlCell) -> &mut Self {
            if self.col < self.max_cols {
                self.row[usize::from(self.col)] = c;
                self.col += 1;
            }
            self
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub fn u64(&mut self, v: u64) -> &mut Self {
            self.cell(IdlCell::U64(v))
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub fn bytes(&mut self, v: u64) -> &mut Self {
            self.cell(IdlCell::Bytes(v))
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub fn hex32(&mut self, v: u32) -> &mut Self {
            self.cell(IdlCell::Hex32(v))
        }

        #[cfg_attr(target_os = "none", inline(never))]
        pub fn str(&mut self, s: &str) -> &mut Self {
            self.cell(IdlCell::from_str_trunc(s))
        }

        /// Write a display-sanitized UTF-8 text cell and OR any alteration/truncation into `truncated`.
        #[cfg_attr(target_os = "none", inline(never))]
        pub fn str_sanitized(&mut self, s: &str, truncated: &mut bool) -> &mut Self {
            let (cell, altered) = IdlCell::from_display_sanitized(s);
            *truncated |= altered;
            self.cell(cell)
        }
    }
}
