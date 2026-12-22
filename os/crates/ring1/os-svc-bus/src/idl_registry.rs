//! Ring 1 Native OS IDL Schema Registry (`IdlSchemaRegistry`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Stores complete [`IdlOpContract`] contracts (never reducing schemas to raw hashes alone),
//! provides capability-scoped discovery & prefix completion, and enforces wire parameter bounds.

use os_abi::bitset_pool::SlotMask64;
use os_abi::constants::{IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlMessageHeader, IdlOpContract, IdlWireReader};
use os_abi::name_index::{
    NameBucketIndex128, inline_prefix4, inline_prefix8, inline_prefix8_mask, prefix4_bucket,
};
use os_abi::native_bus::NativeCapRef;

use crate::core_services::register_core_domain_services;

/// Fixed-capacity Ring 1 Dynamic Command & IDL Schema Registry (`CAP <= 64`, zero heap).
///
/// Uses a hot/cold SoA split (`hot_prefix8`, `hot_tier`, `hot_rights`, `hot_domain`, `hot_op_id`),
/// a zero-cost `SlotMask64<CAP>` occupancy bitmask, and shared `NameBucketIndex128` FNV-1a index
/// so both static built-in and dynamically registered verbs resolve in O(1).
#[derive(Debug, Clone)]
pub struct IdlSchemaRegistry<const CAP: usize = 32> {
    hot_prefix8: [u64; CAP],
    hot_tier: [u8; CAP],
    hot_name_len: [u8; CAP],
    hot_rights: [u32; CAP],
    hot_domain: [u16; CAP],
    hot_op_id: [u32; CAP],
    prefix4_buckets: [u64; 64],
    occupied: SlotMask64<CAP>,
    name_index: NameBucketIndex128,
    registry_epoch: u64,
    slots: [Option<IdlOpContract>; CAP],
}

impl<const CAP: usize> Default for IdlSchemaRegistry<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> IdlSchemaRegistry<CAP> {
    /// All-zero sentinel for `SHT_NOBITS` `.bss` placement; call [`Self::init_zeroed`] before use.
    pub const ZERO: Self = Self {
        hot_prefix8: [0; CAP],
        hot_tier: [0; CAP],
        hot_name_len: [0; CAP],
        hot_rights: [0; CAP],
        hot_domain: [0; CAP],
        hot_op_id: [0; CAP],
        prefix4_buckets: [0; 64],
        occupied: SlotMask64::new(),
        name_index: NameBucketIndex128::ZERO,
        registry_epoch: 0,
        slots: [None; CAP],
    };

    /// Initialize an all-zero `.bss` instance in-place without staging ~32 KiB on the stack.
    pub fn init_zeroed(&mut self) {
        self.hot_tier.fill(u8::MAX);
        self.prefix4_buckets.fill(0);
        self.name_index.clear();
        self.registry_epoch = 1;
    }

    #[must_use]
    pub const fn new() -> Self {
        Self {
            hot_tier: [u8::MAX; CAP],
            name_index: NameBucketIndex128::new(),
            registry_epoch: 1,
            ..Self::ZERO
        }
    }

    fn index_prefix4(&mut self, slot: usize, name: &[u8]) {
        if name.len() >= 4 {
            self.prefix4_buckets[prefix4_bucket(inline_prefix4(name))] |= 1u64 << slot;
        }
    }

    fn rebuild_name_index(&mut self) {
        self.name_index.clear();
        self.prefix4_buckets.fill(0);
        for i in self.occupied.iter() {
            if let Some(slot) = &self.slots[i] {
                let len = usize::from(slot.name_len).min(slot.name.len());
                let name_copy = slot.name;
                self.name_index.insert(i, &name_copy[..len]);
                self.index_prefix4(i, &name_copy[..len]);
            }
        }
    }

    /// Populate all standard core domain contracts via `Ring1ServicePort` self-registration.
    pub fn populate_builtins(&mut self) -> Result<(), KernelErrorCode> {
        let _ = register_core_domain_services(self)?;
        Ok(())
    }

    /// Construct a registry preloaded with all canonical built-in OS IDL contracts.
    pub fn with_builtins() -> Result<Self, KernelErrorCode> {
        let mut reg = Self::new();
        reg.populate_builtins()?;
        Ok(reg)
    }

    #[must_use]
    pub const fn count(&self) -> usize {
        self.occupied.count()
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.registry_epoch
    }

    /// Register a validated [`IdlOpContract`] (rejects unknown effects, duplicate IDs or names).
    pub fn register(&mut self, contract: IdlOpContract) -> Result<usize, KernelErrorCode> {
        contract.validate()?;
        self.insert_validated(&contract)
    }

    /// Fast-path registration for compile-time SHA-256-sealed built-in core contracts (skips
    /// redundant runtime `compute_schema_sha256`, while keeping conflict/capacity checks intact).
    pub(crate) fn register_verified_builtin(
        &mut self,
        contract: &IdlOpContract,
    ) -> Result<usize, KernelErrorCode> {
        self.insert_validated(contract)
    }

    fn insert_validated(&mut self, contract: &IdlOpContract) -> Result<usize, KernelErrorCode> {
        let new_name = contract.name_bytes();
        let p8 = inline_prefix8(new_name);
        for i in self.occupied.iter() {
            if (self.hot_domain[i] == contract.domain_id
                && self.hot_op_id[i] == contract.operation_id)
                || (self.hot_prefix8[i] == p8
                    && self.slots[i]
                        .as_ref()
                        .is_some_and(|s| s.name_bytes() == new_name))
            {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let Some(free) = self.occupied.alloc() else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        self.hot_prefix8[free] = p8;
        self.hot_tier[free] = contract.required_tier;
        self.hot_name_len[free] = contract.name_len;
        self.hot_rights[free] = contract.required_cap_rights;
        self.hot_domain[free] = contract.domain_id;
        self.hot_op_id[free] = contract.operation_id;
        let name_len = usize::from(contract.name_len).min(contract.name.len());
        self.name_index.insert(free, &contract.name[..name_len]);
        self.index_prefix4(free, &contract.name[..name_len]);
        self.slots[free] = Some(*contract);
        self.registry_epoch = self.registry_epoch.saturating_add(1);
        Ok(free)
    }

    /// Pure monotonic-upgrade invariant check shared by `upgrade_contract` and bounded Kani proofs:
    /// requires strictly greater `contract_version`, never lowers `required_tier`, and never widens
    /// `effect_mask` bits.
    pub const fn verify_upgrade_monotonic(
        old: &IdlOpContract,
        next: &IdlOpContract,
    ) -> Result<(), KernelErrorCode> {
        if next.contract_version <= old.contract_version {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        if next.required_tier < old.required_tier || (next.effect_mask.0 & !old.effect_mask.0) != 0
        {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        Ok(())
    }

    /// Dynamically upgrade an existing contract (`contract_version` strictly monotonic; forbids
    /// silent privilege escalation: cannot lower `required_tier` or widen `effect_mask` bits).
    pub fn upgrade_contract(&mut self, contract: IdlOpContract) -> Result<usize, KernelErrorCode> {
        contract.validate()?;
        for i in self.occupied.iter() {
            if self.hot_domain[i] == contract.domain_id
                && self.hot_op_id[i] == contract.operation_id
            {
                let Some(old) = self.slots[i].as_ref() else {
                    continue;
                };
                Self::verify_upgrade_monotonic(old, &contract)?;
                let name_changed = old.name_bytes() != contract.name_bytes();
                if name_changed && self.lookup_by_name(contract.name_str()).is_some() {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                self.hot_prefix8[i] = inline_prefix8(contract.name_bytes());
                self.hot_tier[i] = contract.required_tier;
                self.hot_name_len[i] = contract.name_len;
                self.hot_rights[i] = contract.required_cap_rights;
                self.slots[i] = Some(contract);
                if name_changed {
                    self.rebuild_name_index();
                }
                self.registry_epoch = self.registry_epoch.saturating_add(1);
                return Ok(i);
            }
        }
        Err(KernelErrorCode::ToolNotFound)
    }

    /// Cascade-unregister all dynamic/service commands belonging to `domain_id` (on crash/unplug).
    pub fn unregister_domain(&mut self, domain_id: u16) -> usize {
        let mut removed = 0usize;
        for i in self.occupied.iter() {
            if self.hot_domain[i] == domain_id {
                self.occupied.clear(i);
                (self.hot_prefix8[i], self.hot_tier[i], self.hot_name_len[i]) = (0, u8::MAX, 0);
                (self.hot_rights[i], self.hot_domain[i], self.hot_op_id[i]) = (0, 0, 0);
                self.slots[i] = None;
                removed += 1;
            }
        }
        if removed > 0 {
            self.rebuild_name_index();
            self.registry_epoch = self.registry_epoch.saturating_add(1);
        }
        removed
    }

    /// Format canonical Plan 9 service namespace mount URI: `kern.svc://<domain_id>/<verb>`.
    #[must_use]
    pub fn format_plan9_mount_path(contract: &IdlOpContract, out: &mut [u8]) -> usize {
        const PREFIX: &[u8] = b"kern.svc://";
        let pn = PREFIX.len().min(out.len());
        out[..pn].copy_from_slice(&PREFIX[..pn]);
        let mut pos = os_abi::ascii_fmt::write_u64_dec(out, pn, u64::from(contract.domain_id));
        if pos < out.len() {
            out[pos] = b'/';
            pos += 1;
        }
        let nb = contract.name_bytes();
        let nn = nb.len().min(out.len().saturating_sub(pos));
        out[pos..pos + nn].copy_from_slice(&nb[..nn]);
        pos + nn
    }

    #[must_use]
    pub fn lookup_by_name(&self, name: &str) -> Option<&IdlOpContract> {
        let nb = name.as_bytes();
        let p8 = inline_prefix8(nb);
        let idx = self.name_index.lookup(nb, |i| {
            self.occupied.is_occupied(i)
                && self.hot_prefix8[i] == p8
                && self.slots[i].as_ref().is_some_and(|s| s.name_bytes() == nb)
        })?;
        self.slots[idx].as_ref()
    }

    #[must_use]
    pub fn lookup_by_id(&self, domain_id: u16, operation_id: u32) -> Option<&IdlOpContract> {
        for i in self.occupied.iter() {
            if self.hot_domain[i] == domain_id && self.hot_op_id[i] == operation_id {
                return self.slots[i].as_ref();
            }
        }
        None
    }

    /// Zero-copy visitor over every registered contract.
    pub fn for_each_contract<F>(&self, mut f: F)
    where
        F: FnMut(&IdlOpContract) -> bool,
    {
        for i in self.occupied.iter() {
            if let Some(c) = self.slots[i].as_ref()
                && !f(c)
            {
                break;
            }
        }
    }

    /// O(1) prefix-bucketed hot-SoA prefilter returning the bitmask of occupied slots whose
    /// inline 8-byte prefix, name length, tier, and capability rights satisfy the query.
    #[inline]
    fn scoped_match_mask(
        &self,
        principal_max_tier: u8,
        held_rights_mask: u32,
        pbytes: &[u8],
    ) -> u64 {
        let mut cand = self.occupied.raw();
        if pbytes.len() >= 4 {
            cand &= self.prefix4_buckets[prefix4_bucket(inline_prefix4(pbytes))];
        }
        if cand == 0 {
            return 0;
        }
        let pmask = inline_prefix8_mask(pbytes.len());
        let pval = inline_prefix8(pbytes) & pmask;
        let min_len = pbytes.len().min(u8::MAX as usize) as u8;
        let mut hits = 0u64;
        while cand != 0 {
            let i = cand.trailing_zeros() as usize;
            cand &= cand - 1;
            if (self.hot_prefix8[i] & pmask) == pval
                && self.hot_name_len[i] >= min_len
                && self.hot_tier[i] <= principal_max_tier
                && (held_rights_mask & self.hot_rights[i]) == self.hot_rights[i]
            {
                hits |= 1u64 << i;
            }
        }
        hits
    }

    /// Zero-copy visitor over capability-scoped contracts matching `prefix` (0 stack buffer).
    #[inline]
    pub fn for_each_scoped<F>(
        &self,
        principal_max_tier: u8,
        held_rights_mask: u32,
        prefix: &str,
        mut f: F,
    ) where
        F: FnMut(&IdlOpContract) -> bool,
    {
        let pbytes = prefix.as_bytes();
        let short_prefix = pbytes.len() <= 8;
        let mut mask = self.scoped_match_mask(principal_max_tier, held_rights_mask, pbytes);
        while mask != 0 {
            let i = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let Some(c) = self.slots[i].as_ref()
                && (short_prefix || c.name_bytes().starts_with(pbytes))
                && !f(c)
            {
                break;
            }
        }
    }

    /// Capability-scoped contract discovery & prefix completion (identical filter for human & AI).
    #[inline]
    pub fn discover_scoped(
        &self,
        principal_max_tier: u8,
        held_rights_mask: u32,
        prefix: &str,
        out: &mut [IdlOpContract],
    ) -> usize {
        if out.is_empty() {
            return 0;
        }
        let pbytes = prefix.as_bytes();
        let short_prefix = pbytes.len() <= 8;
        let mut mask = self.scoped_match_mask(principal_max_tier, held_rights_mask, pbytes);
        let mut matched = 0usize;
        if short_prefix && mask != 0 {
            let (start, count) = (mask.trailing_zeros() as usize, mask.count_ones() as usize);
            if count == 64 || (mask >> start) == (1u64 << count) - 1 {
                let n = count.min(out.len());
                for (dst, src) in out[..n].iter_mut().zip(&self.slots[start..]) {
                    if let Some(c) = src {
                        *dst = *c;
                        matched += 1;
                    }
                }
                return matched;
            }
        }
        while mask != 0 && matched < out.len() {
            let i = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if let Some(c) = self.slots[i].as_ref()
                && (short_prefix || c.name_bytes().starts_with(pbytes))
            {
                out[matched] = *c;
                matched += 1;
            }
        }
        matched
    }

    /// Validate an incoming binary IDL wire call against its registered [`IdlOpContract`]:
    /// checks schema fingerprint, unknown fields, duplicate fields, type match, bounds, and required params.
    pub fn validate_wire_call(
        &self,
        header: &IdlMessageHeader,
        payload: &[u8],
        handles: &[NativeCapRef],
    ) -> Result<&IdlOpContract, KernelErrorCode> {
        let contract = self
            .lookup_by_id(header.domain_id, header.operation_id)
            .ok_or(KernelErrorCode::ToolNotFound)?;
        if header.schema_fingerprint != contract.schema_fingerprint() {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        let mut reader = IdlWireReader::new(header, payload, handles)?;
        let params = contract.active_params();
        let mut seen_mask = 0u16;
        while let Some(field) = reader.next_field()? {
            let Some((p_idx, spec)) = params
                .iter()
                .enumerate()
                .find(|(_, p)| p.field_id == field.field_id)
            else {
                return Err(KernelErrorCode::InvalidField);
            };
            let bit = 1u16 << p_idx;
            if (seen_mask & bit) != 0 {
                return Err(KernelErrorCode::InvalidRequest);
            }
            seen_mask |= bit;
            if field.prim_type != spec.prim_type {
                return Err(KernelErrorCode::InvalidField);
            }
            if (spec.param_flags & IDL_PARAM_HAS_BOUNDS) != 0 {
                let numeric = match field.value {
                    IdlFieldValue::U64(v)
                    | IdlFieldValue::DurationSecs(v)
                    | IdlFieldValue::ByteSize(v) => Some(v),
                    _ => None,
                };
                if let Some(v) = numeric
                    && (v < spec.min_val || (spec.max_val != 0 && v > spec.max_val))
                {
                    return Err(KernelErrorCode::Overrun);
                }
            }
            if let IdlFieldValue::Utf8(s) = field.value
                && s.len() > usize::from(spec.max_inline_len)
            {
                return Err(KernelErrorCode::InvalidLength);
            }
        }
        if params.iter().enumerate().any(|(i, s)| {
            (s.param_flags & IDL_PARAM_REQUIRED) != 0 && (seen_mask & (1u16 << i)) == 0
        }) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(contract)
    }
}
