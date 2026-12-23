//! Ring 1 Native OS IDL Schema Registry (`IdlSchemaRegistry`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Stores complete [`IdlOpContract`] contracts (never reducing schemas to raw hashes alone),
//! provides capability-scoped discovery & prefix completion, and enforces wire parameter bounds.

use os_abi::bitset_pool::SlotMask64;
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlOpContract;
use os_abi::name_index::{
    NameBucketIndex128, inline_prefix4, inline_prefix8, inline_prefix8_mask, prefix4_bucket,
};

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
    bucket_uniform_p8: [u64; 64],
    tier_masks: [u64; 3],
    all_rights_or: u32,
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
        bucket_uniform_p8: [0; 64],
        tier_masks: [0; 3],
        all_rights_or: 0,
        occupied: SlotMask64::new(),
        name_index: NameBucketIndex128::ZERO,
        registry_epoch: 0,
        slots: [None; CAP],
    };

    /// Initialize an all-zero `.bss` instance in-place without staging ~32 KiB on the stack.
    pub fn init_zeroed(&mut self) {
        self.hot_tier.fill(u8::MAX);
        self.prefix4_buckets.fill(0);
        self.bucket_uniform_p8.fill(0);
        self.tier_masks = [0; 3];
        self.all_rights_or = 0;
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

    fn index_slot_meta(&mut self, slot: usize, name: &[u8], tier: u8, rights: u32) {
        let bit = 1u64 << slot;
        self.all_rights_or |= rights;
        let t_min = usize::from(tier).min(2);
        for mask in &mut self.tier_masks[t_min..] {
            *mask |= bit;
        }
        if name.len() >= 4 {
            let b = prefix4_bucket(inline_prefix4(name));
            let p8 = if name.len() >= 8 {
                inline_prefix8(name)
            } else {
                u64::MAX
            };
            if self.prefix4_buckets[b] == 0 {
                self.bucket_uniform_p8[b] = p8;
            } else if self.bucket_uniform_p8[b] != p8 {
                self.bucket_uniform_p8[b] = u64::MAX;
            }
            self.prefix4_buckets[b] |= bit;
        }
    }

    fn rebuild_name_index(&mut self) {
        self.name_index.clear();
        self.prefix4_buckets.fill(0);
        self.bucket_uniform_p8.fill(0);
        self.tier_masks = [0; 3];
        self.all_rights_or = 0;
        for i in self.occupied.iter() {
            if let Some(slot) = &self.slots[i] {
                let len = usize::from(slot.name_len).min(slot.name.len());
                let (name_copy, tier, rights) =
                    (slot.name, slot.required_tier, slot.required_cap_rights);
                self.name_index.insert(i, &name_copy[..len]);
                self.index_slot_meta(i, &name_copy[..len], tier, rights);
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
        self.index_slot_meta(
            free,
            &contract.name[..name_len],
            contract.required_tier,
            contract.required_cap_rights,
        );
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
                let meta_changed = name_changed
                    || old.required_tier != contract.required_tier
                    || old.required_cap_rights != contract.required_cap_rights;
                if name_changed && self.lookup_by_name(contract.name_str()).is_some() {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                self.hot_prefix8[i] = inline_prefix8(contract.name_bytes());
                self.hot_tier[i] = contract.required_tier;
                self.hot_name_len[i] = contract.name_len;
                self.hot_rights[i] = contract.required_cap_rights;
                self.slots[i] = Some(contract);
                if meta_changed {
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

    #[inline]
    fn scoped_match_mask(
        &self,
        principal_max_tier: u8,
        held_rights_mask: u32,
        pbytes: &[u8],
    ) -> u64 {
        let tier_mask = self.tier_masks[usize::from(principal_max_tier).min(2)];
        let all_rights = (held_rights_mask & self.all_rights_or) == self.all_rights_or;
        let mut cand = self.occupied.raw() & tier_mask;
        if pbytes.len() >= 4 {
            let b = prefix4_bucket(inline_prefix4(pbytes));
            cand &= self.prefix4_buckets[b];
            if cand == 0 {
                return 0;
            }
            if all_rights && pbytes.len() <= 8 {
                let up8 = self.bucket_uniform_p8[b];
                if up8 != u64::MAX {
                    let pmask = inline_prefix8_mask(pbytes.len());
                    return if (up8 & pmask) == (inline_prefix8(pbytes) & pmask) {
                        cand
                    } else {
                        0
                    };
                }
            }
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
                && (all_rights || (held_rights_mask & self.hot_rights[i]) == self.hot_rights[i])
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
                let n = count.min(out.len()).min(CAP.saturating_sub(start));
                for (dst, src) in out[..n].iter_mut().zip(&self.slots[start..start + n]) {
                    if let Some(c) = src {
                        *dst = *c;
                    }
                }
                return n;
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
}
