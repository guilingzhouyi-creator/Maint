//! Read-only capability-scoped IDL catalog projection (`CatalogProjectionView<CAP>`).
//!
//! Populated exclusively by Ring 1 (`os-svc-bus`) from capability-filtered `IdlOpContract`
//! entries and delivered read-only to Ring 2 (`os-console`) so untrusted Ring 2 frontends can
//! perform local syntax highlighting, LCP Tab completion, and `Draft -> Invocation` encoding
//! with ZERO dependency on Ring 1 execution crates (`os-svc-bus` / `os-svc-compositor`).

use crate::constants::{
    CATALOG_PARAM_POOL_CAP, CONSOLE_CATALOG_CAP, IDL_HINT_DESC_SEP, IDL_MAX_PARAMS,
    IDL_SUMMARY_BYTES,
};
use crate::error::KernelErrorCode;
use crate::idl::{IdlEffectMask, IdlOpContract, IdlParamSpec};
use crate::name_index::{NameBucketIndex128, inline_prefix4, inline_prefix4_mask};
use crate::native_bus::NativeOpKind;
use crate::operation_abi::CatalogEntryState;

/// Read-only projected contract entry visible to a specific Ring 2 session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogProjectionEntry {
    pub domain_id: u16,
    pub operation_id: u32,
    pub contract_version: u16,
    pub op_kind_raw: u8,
    pub required_tier: u8,
    pub entry_state: CatalogEntryState,
    pub contract_flags: u16,
    pub required_cap_rights: u32,
    pub effect_mask: IdlEffectMask,
    pub schema_fingerprint: u64,
    pub schema_sha256: [u8; 32],
    pub name: [u8; 48],
    pub name_len: u8,
    pub summary: [u8; IDL_SUMMARY_BYTES],
    pub summary_len: u8,
    pub param_count: u8,
    pub param_base: u16,
    pub hints_base: u16,
}

impl CatalogProjectionEntry {
    /// All-zero sentinel ensuring `.bss` (`SHT_NOBITS`) placement when wrapped in `BssSlotOption`.
    pub const ZERO: Self = Self {
        domain_id: 0,
        operation_id: 0,
        contract_version: 0,
        op_kind_raw: 0,
        required_tier: 0,
        entry_state: CatalogEntryState::Declared,
        contract_flags: 0,
        required_cap_rights: 0,
        effect_mask: IdlEffectMask(0),
        schema_fingerprint: 0,
        schema_sha256: [0; 32],
        name: [0; 48],
        name_len: 0,
        summary: [0; IDL_SUMMARY_BYTES],
        summary_len: 0,
        param_count: 0,
        param_base: 0,
        hints_base: 0,
    };

    #[must_use]
    pub const fn empty() -> Self {
        Self {
            domain_id: 0,
            operation_id: 0,
            contract_version: 0,
            op_kind_raw: NativeOpKind::Read as u8,
            required_tier: u8::MAX,
            entry_state: CatalogEntryState::Declared,
            contract_flags: 0,
            required_cap_rights: 0,
            effect_mask: IdlEffectMask(0),
            schema_fingerprint: 0,
            schema_sha256: [0; 32],
            name: [0; 48],
            name_len: 0,
            summary: [0; IDL_SUMMARY_BYTES],
            summary_len: 0,
            param_count: 0,
            param_base: 0,
            hints_base: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn op_kind(&self) -> NativeOpKind {
        match NativeOpKind::from_u8(self.op_kind_raw) {
            Some(k) => k,
            None => NativeOpKind::Read,
        }
    }

    #[must_use]
    pub fn from_contract(c: &IdlOpContract, entry_state: CatalogEntryState) -> Self {
        Self {
            domain_id: c.domain_id,
            operation_id: c.operation_id,
            contract_version: c.contract_version,
            op_kind_raw: c.op_kind as u8,
            required_tier: c.required_tier,
            entry_state,
            contract_flags: c.contract_flags,
            required_cap_rights: c.required_cap_rights,
            effect_mask: c.effect_mask,
            schema_fingerprint: c.schema_fingerprint(),
            schema_sha256: c.schema_sha256,
            name: c.name,
            name_len: c.name_len,
            summary: c.summary,
            summary_len: c.summary_len,
            param_count: 0,
            param_base: 0,
            hints_base: 0,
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
}

/// Fixed-capacity zero-heap DOD SoA read-only catalog projection (`CAP <= 96`, flat `param_pool`).
#[derive(Debug, Clone)]
pub struct CatalogProjectionView<
    const CAP: usize = CONSOLE_CATALOG_CAP,
    const PARAMS: usize = CATALOG_PARAM_POOL_CAP,
    const HINTS: usize = 2304,
> {
    hot_prefix4: [u32; CAP],
    hot_tier: [u8; CAP],
    hot_rights: [u32; CAP],
    hot_domain: [u16; CAP],
    hot_op_id: [u32; CAP],
    name_index: NameBucketIndex128,
    count: usize,
    catalog_epoch: u64,
    params_used: u16,
    hints_used: u16,
    param_pool: [IdlParamSpec; PARAMS],
    hints_pool: [u8; HINTS],
    entries: [CatalogProjectionEntry; CAP],
}

impl<const CAP: usize, const PARAMS: usize, const HINTS: usize> Default
    for CatalogProjectionView<CAP, PARAMS, HINTS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize, const PARAMS: usize, const HINTS: usize>
    CatalogProjectionView<CAP, PARAMS, HINTS>
{
    /// All-zero sentinel for `.bss` (`SHT_NOBITS`) slots; populate via `copy_from_ref` or `clear`.
    pub const ZERO: Self = {
        assert!(CAP > 0 && CAP <= 96);
        Self {
            hot_prefix4: [0; CAP],
            hot_tier: [0; CAP],
            hot_rights: [0; CAP],
            hot_domain: [0; CAP],
            hot_op_id: [0; CAP],
            name_index: NameBucketIndex128::ZERO,
            count: 0,
            catalog_epoch: 0,
            params_used: 0,
            hints_used: 0,
            param_pool: [const { IdlParamSpec::empty() }; PARAMS],
            hints_pool: [0; HINTS],
            entries: [const { CatalogProjectionEntry::ZERO }; CAP],
        }
    };

    /// Direct field-by-field copy avoiding Rust's default `Clone::clone_from` large stack temporary.
    pub fn copy_from_ref(&mut self, src: &Self) {
        self.hot_prefix4.copy_from_slice(&src.hot_prefix4);
        self.hot_tier.copy_from_slice(&src.hot_tier);
        self.hot_rights.copy_from_slice(&src.hot_rights);
        self.hot_domain.copy_from_slice(&src.hot_domain);
        self.hot_op_id.copy_from_slice(&src.hot_op_id);
        self.name_index = src.name_index;
        self.count = src.count;
        self.catalog_epoch = src.catalog_epoch;
        self.params_used = src.params_used;
        self.hints_used = src.hints_used;
        self.param_pool.copy_from_slice(&src.param_pool);
        self.hints_pool.copy_from_slice(&src.hints_pool);
        self.entries.copy_from_slice(&src.entries);
    }

    #[inline(always)]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            hot_tier: [u8::MAX; CAP],
            name_index: NameBucketIndex128::new(),
            catalog_epoch: 1,
            entries: [const { CatalogProjectionEntry::empty() }; CAP],
            ..Self::ZERO
        }
    }

    pub fn clear(&mut self, next_epoch: u64) {
        self.hot_prefix4 = [0; CAP];
        self.hot_tier = [u8::MAX; CAP];
        self.hot_rights = [0; CAP];
        self.hot_domain = [0; CAP];
        self.hot_op_id = [0; CAP];
        self.name_index.clear();
        self.count = 0;
        self.catalog_epoch = next_epoch.max(1);
        self.params_used = 0;
        self.hints_used = 0;
        self.hints_pool.fill(0);
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
    #[must_use]
    pub const fn catalog_epoch(&self) -> u64 {
        self.catalog_epoch
    }

    pub fn push(&mut self, entry: CatalogProjectionEntry) -> Result<usize, KernelErrorCode> {
        if self.count >= CAP {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let nb = entry.name_bytes();
        if nb.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        let slot = self.count;
        self.name_index.try_insert(slot, nb)?;
        self.hot_prefix4[slot] = inline_prefix4(nb);
        self.hot_tier[slot] = entry.required_tier;
        self.hot_rights[slot] = entry.required_cap_rights;
        self.hot_domain[slot] = entry.domain_id;
        self.hot_op_id[slot] = entry.operation_id;
        self.entries[slot] = entry;
        self.count += 1;
        Ok(slot)
    }

    /// Project a contract directly, packing active parameters into the flat SoA `param_pool`
    /// and declarative value hints/descriptions into `hints_pool` without AoS empty-slot bloat.
    pub fn push_contract(
        &mut self,
        c: &IdlOpContract,
        entry_state: CatalogEntryState,
    ) -> Result<usize, KernelErrorCode> {
        let mut entry = CatalogProjectionEntry::from_contract(c, entry_state);
        let pcount = usize::from(c.param_count).min(IDL_MAX_PARAMS);
        let pbase = usize::from(self.params_used);
        if pbase + pcount > self.param_pool.len() {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let hbase = usize::from(self.hints_used);
        let mut hrel = 0usize;
        for (i, src_p) in c.params.iter().take(pcount).enumerate() {
            let mut p = *src_p;
            let h = c.param_value_hints_bytes(src_p);
            if h.is_empty() {
                p.hints_off = 0;
                p.hints_len = 0;
            } else {
                let dst = hbase + hrel;
                if hrel <= usize::from(u8::MAX) && dst + h.len() <= self.hints_pool.len() {
                    crate::codec::write_bytes(&mut self.hints_pool, dst, h);
                    p.hints_off = hrel as u8;
                    p.hints_len = h.len() as u8;
                    hrel += h.len();
                } else {
                    p.hints_off = 0;
                    p.hints_len = 0;
                }
            }
            if let Some(slot) = self.param_pool.get_mut(pbase + i) {
                *slot = p;
            }
        }
        entry.param_base = pbase as u16;
        entry.param_count = pcount as u8;
        if hrel > 0 {
            entry.hints_base = hbase as u16;
        }
        let saved_p = self.params_used;
        let saved_h = self.hints_used;
        self.params_used = (pbase + pcount) as u16;
        if hrel > 0 {
            self.hints_used = (hbase + hrel) as u16;
        }
        match self.push(entry) {
            Ok(slot) => Ok(slot),
            Err(e) => {
                self.params_used = saved_p;
                self.hints_used = saved_h;
                Err(e)
            }
        }
    }

    #[inline]
    #[must_use]
    pub fn entry_params(&self, entry: &CatalogProjectionEntry) -> &[IdlParamSpec] {
        let start = usize::from(entry.param_base);
        let len = usize::from(entry.param_count).min(IDL_MAX_PARAMS);
        self.param_pool
            .get(start..start.saturating_add(len))
            .unwrap_or(&[])
    }

    #[must_use]
    pub fn param_hints_raw(&self, entry: &CatalogProjectionEntry, p: &IdlParamSpec) -> &str {
        if p.hints_len == 0 {
            return "";
        }
        let start = usize::from(entry.hints_base).saturating_add(usize::from(p.hints_off));
        let end = start.saturating_add(usize::from(p.hints_len));
        self.hints_pool
            .get(start..end)
            .and_then(|s| core::str::from_utf8(s).ok())
            .unwrap_or("")
    }

    #[must_use]
    pub fn param_value_hints(&self, entry: &CatalogProjectionEntry, p: &IdlParamSpec) -> &str {
        let raw = self.param_hints_raw(entry, p);
        match raw.as_bytes().iter().position(|&b| b == IDL_HINT_DESC_SEP) {
            Some(pos) => &raw[..pos],
            None => raw,
        }
    }

    #[must_use]
    pub fn param_description(&self, entry: &CatalogProjectionEntry, p: &IdlParamSpec) -> &str {
        let raw = self.param_hints_raw(entry, p);
        match raw.as_bytes().iter().position(|&b| b == IDL_HINT_DESC_SEP) {
            Some(pos) => &raw[pos + 1..],
            None => "",
        }
    }

    #[must_use]
    pub fn lookup_by_name(&self, name: &str) -> Option<&CatalogProjectionEntry> {
        let nb = name.as_bytes();
        let p4 = inline_prefix4(nb);
        let idx = self.name_index.lookup(nb, |i| {
            i < self.count && self.hot_prefix4[i] == p4 && self.entries[i].name_bytes() == nb
        })?;
        Some(&self.entries[idx])
    }

    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn lookup_by_id(&self, domain_id: u16, op_id: u32) -> Option<&CatalogProjectionEntry> {
        for i in 0..self.count {
            if self.hot_domain[i] == domain_id && self.hot_op_id[i] == op_id {
                return Some(&self.entries[i]);
            }
        }
        None
    }

    /// Capability-scoped zero-copy indexed visitor (matches only verbs authorized for the session).
    pub fn for_each_scoped_indexed<F>(&self, max_tier: u8, held_rights: u32, prefix: &str, mut f: F)
    where
        F: FnMut(usize, &CatalogProjectionEntry) -> bool,
    {
        let pbytes = prefix.as_bytes();
        let pmask = inline_prefix4_mask(pbytes.len());
        let pval = inline_prefix4(pbytes) & pmask;
        for i in 0..self.count {
            if (self.hot_prefix4[i] & pmask) != pval {
                continue;
            }
            if self.hot_tier[i] > max_tier
                || (held_rights & self.hot_rights[i]) != self.hot_rights[i]
            {
                continue;
            }
            let e = &self.entries[i];
            if e.name_bytes().starts_with(pbytes) && !f(i, e) {
                break;
            }
        }
    }

    /// Capability-scoped zero-copy visitor (matches only verbs authorized for the session).
    pub fn for_each_scoped<F>(&self, max_tier: u8, held_rights: u32, prefix: &str, mut f: F)
    where
        F: FnMut(&CatalogProjectionEntry) -> bool,
    {
        self.for_each_scoped_indexed(max_tier, held_rights, prefix, |_, e| f(e));
    }

    /// Compute capability-scoped prefix matches and their longest common prefix (LCP) length (`O(N)`).
    ///
    /// Guarantees multi-candidate Tab completion NEVER silently selects candidate 0.
    pub fn complete_with_lcp(
        &self,
        prefix: &str,
        max_tier: u8,
        held_rights: u32,
        out_indices: &mut [u8],
        lcp_out: &mut [u8],
    ) -> (usize, usize) {
        let mut matched = 0usize;
        let mut lcp_len = 0usize;
        self.for_each_scoped_indexed(max_tier, held_rights, prefix, |idx, e| {
            let nb = e.name_bytes();
            if matched == 0 {
                let n = nb.len().min(lcp_out.len());
                lcp_out[..n].copy_from_slice(&nb[..n]);
                lcp_len = n;
            } else {
                let lim = lcp_len.min(nb.len());
                let mut k = 0usize;
                while k < lim && lcp_out[k] == nb[k] {
                    k += 1;
                }
                lcp_len = k;
            }
            if matched < out_indices.len() {
                out_indices[matched] = idx as u8;
            }
            matched += 1;
            true
        });
        (matched, lcp_len)
    }

    #[must_use]
    pub fn entry(&self, idx: usize) -> Option<&CatalogProjectionEntry> {
        self.entries.get(idx).filter(|_| idx < self.count)
    }
}

// ── Consolidated Submodule: `prim` ─────────────────────────────────────
/// Canonical language-neutral IDL primitive types, effect masks, and fixed ASCII copy helper
/// split out of `idl/types.rs` to keep every module `<= 450` lines (`#![no_std]`, zero unsafe).
pub mod prim {
    use crate::constants::{IDL_EFFECT_ALL, IDL_EFFECT_DESTRUCTIVE, IDL_EFFECT_READ_ONLY};
    use crate::error::KernelErrorCode;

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
        const ALL: [Self; 17] = [
            Self::Unit,
            Self::Bool,
            Self::U8,
            Self::U16,
            Self::U32,
            Self::U64,
            Self::I64,
            Self::DurationSecs,
            Self::ByteSize,
            Self::ObjectId128,
            Self::BoundedUtf8,
            Self::BoundedBytes,
            Self::CanonicalUri,
            Self::EnumU16,
            Self::FlagsU32,
            Self::CapHandle,
            Self::PageLease,
        ];

        const LABEL_LIST: [&'static str; 17] = [
            "unit",
            "bool",
            "u8",
            "u16",
            "u32",
            "u64",
            "i64",
            "duration",
            "bytes",
            "object_id",
            "utf8",
            "blob",
            "uri",
            "enum16",
            "flags32",
            "cap",
            "lease",
        ];

        const LABEL_TOTAL: usize = {
            let mut s = 0usize;
            let mut i = 0usize;
            while i < Self::LABEL_LIST.len() {
                s += Self::LABEL_LIST[i].len();
                i += 1;
            }
            s
        };

        const LABEL_PACKED: ([u8; Self::LABEL_TOTAL], [u16; 18]) = {
            let mut buf = [0u8; Self::LABEL_TOTAL];
            let mut offs = [0u16; 18];
            let mut pos = 0usize;
            let mut i = 0usize;
            while i < Self::LABEL_LIST.len() {
                offs[i] = pos as u16;
                let b = Self::LABEL_LIST[i].as_bytes();
                let mut j = 0usize;
                while j < b.len() {
                    buf[pos + j] = b[j];
                    j += 1;
                }
                pos += b.len();
                i += 1;
            }
            offs[Self::LABEL_LIST.len()] = pos as u16;
            (buf, offs)
        };

        #[inline]
        #[must_use]
        pub const fn from_u8(raw: u8) -> Option<Self> {
            let idx = raw as usize;
            if idx < Self::ALL.len() {
                Some(Self::ALL[idx])
            } else {
                None
            }
        }

        #[inline]
        #[must_use]
        pub const fn type_label(self) -> &'static str {
            let idx = self as usize;
            let start = Self::LABEL_PACKED.1[idx] as usize;
            let end = Self::LABEL_PACKED.1[idx + 1] as usize;
            match core::str::from_utf8(Self::LABEL_PACKED.0.split_at(end).0.split_at(start).1) {
                Ok(s) => s,
                Err(_) => "",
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
}

// ── Consolidated Submodule: `session_filter` ─────────────────────────────────────
/// Context-aware IDL catalog visibility filtering (`#![no_std]`, `#![forbid(unsafe_code)]`).
///
/// Ensures Ring 2 Tab completion, syntax highlighting, and Ring 1 dispatch enforce identical
/// desktop-session context predicates (`IDL_CONTRACT_DESKTOP_ABSENT_ONLY` /
/// `IDL_CONTRACT_DESKTOP_PRESENT_ONLY`) driven by Domain A `SESSION_FLAG_DESKTOP_ALIVE`.
pub mod session_filter {
    use crate::constants::{
        IDL_CONTRACT_DESKTOP_ABSENT_ONLY, IDL_CONTRACT_DESKTOP_PRESENT_ONLY,
        IDL_CONTRACT_DEV_DIAG_ONLY, IDL_CONTRACT_WINDOWED_CONSOLE_ONLY,
    };
    use crate::idl::catalog_view::{CatalogProjectionEntry, CatalogProjectionView};

    /// True iff `contract_flags` permits exposure/execution under `(desktop_alive, is_windowed, dev_profile)`.
    #[inline(always)]
    #[must_use]
    pub const fn is_contract_visible_in_session_profile(
        contract_flags: u16,
        desktop_alive: bool,
        is_windowed: bool,
        dev_profile_active: bool,
    ) -> bool {
        if (contract_flags & IDL_CONTRACT_DESKTOP_ABSENT_ONLY) != 0 && desktop_alive {
            return false;
        }
        if (contract_flags & IDL_CONTRACT_DESKTOP_PRESENT_ONLY) != 0 && !desktop_alive {
            return false;
        }
        if (contract_flags & IDL_CONTRACT_WINDOWED_CONSOLE_ONLY) != 0
            && !(desktop_alive && is_windowed)
        {
            return false;
        }
        if (contract_flags & IDL_CONTRACT_DEV_DIAG_ONLY) != 0 && !dev_profile_active {
            return false;
        }
        true
    }

    /// True iff `contract_flags` permits exposure/execution under `desktop_alive` (dev profile enabled).
    #[inline(always)]
    #[must_use]
    pub const fn is_contract_visible_in_session(contract_flags: u16, desktop_alive: bool) -> bool {
        is_contract_visible_in_session_profile(contract_flags, desktop_alive, desktop_alive, true)
    }

    /// True iff `entry` should be exposed in completion & highlighting under full session + profile state.
    #[inline(always)]
    #[must_use]
    pub const fn is_entry_visible_in_session_profile(
        entry: &CatalogProjectionEntry,
        desktop_alive: bool,
        is_windowed: bool,
        dev_profile_active: bool,
    ) -> bool {
        is_contract_visible_in_session_profile(
            entry.contract_flags,
            desktop_alive,
            is_windowed,
            dev_profile_active,
        )
    }

    /// True iff `entry` should be exposed in completion & highlighting under `desktop_alive`.
    #[inline(always)]
    #[must_use]
    pub const fn is_entry_visible_in_session(
        entry: &CatalogProjectionEntry,
        desktop_alive: bool,
    ) -> bool {
        is_contract_visible_in_session(entry.contract_flags, desktop_alive)
    }

    /// Capability-, session-, and profile-scoped prefix completion with LCP calculation.
    // ALLOW_REASON: zero-heap bare-metal completion API takes explicit session/profile predicates.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_with_lcp_in_session_profile<
        const CAP: usize,
        const PARAMS: usize,
        const HINTS: usize,
    >(
        catalog: &CatalogProjectionView<CAP, PARAMS, HINTS>,
        prefix: &str,
        max_tier: u8,
        held_rights: u32,
        desktop_alive: bool,
        is_windowed: bool,
        dev_profile_active: bool,
        out_indices: &mut [u8],
        lcp_out: &mut [u8],
    ) -> (usize, usize) {
        let mut matched = 0usize;
        let mut lcp_len = 0usize;
        catalog.for_each_scoped_indexed(max_tier, held_rights, prefix, |idx, e| {
            if !is_entry_visible_in_session_profile(
                e,
                desktop_alive,
                is_windowed,
                dev_profile_active,
            ) {
                return true;
            }
            let nb = e.name_bytes();
            if matched == 0 {
                let n = nb.len().min(lcp_out.len());
                lcp_out[..n].copy_from_slice(&nb[..n]);
                lcp_len = n;
            } else {
                let lim = lcp_len.min(nb.len());
                let mut k = 0usize;
                while k < lim && lcp_out[k] == nb[k] {
                    k += 1;
                }
                lcp_len = k;
            }
            if matched < out_indices.len() {
                out_indices[matched] = idx as u8;
            }
            matched += 1;
            true
        });
        (matched, lcp_len)
    }

    /// Capability- and session-context-scoped prefix completion with LCP calculation.
    pub fn complete_with_lcp_in_session<
        const CAP: usize,
        const PARAMS: usize,
        const HINTS: usize,
    >(
        catalog: &CatalogProjectionView<CAP, PARAMS, HINTS>,
        prefix: &str,
        max_tier: u8,
        held_rights: u32,
        desktop_alive: bool,
        out_indices: &mut [u8],
        lcp_out: &mut [u8],
    ) -> (usize, usize) {
        complete_with_lcp_in_session_profile(
            catalog,
            prefix,
            max_tier,
            held_rights,
            desktop_alive,
            desktop_alive,
            true,
            out_indices,
            lcp_out,
        )
    }
}
