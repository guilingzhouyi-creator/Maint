//! Ring 1 Native OS IDL Schema Registry (`IdlSchemaRegistry`, `#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).
//!
//! Stores complete [`IdlOpContractV2`] contracts (never reducing schemas to raw hashes alone),
//! provides capability-scoped discovery & prefix completion, and enforces wire parameter bounds.

use os_abi::bitset_pool::SlotMask64;
use os_abi::constants::{IDL_PARAM_HAS_BOUNDS, IDL_PARAM_REQUIRED};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlFieldValue, IdlMessageHeaderV2, IdlOpContractV2, IdlWireReader};
use os_abi::name_index::{NameBucketIndex128, inline_prefix4, inline_prefix4_mask};
use os_abi::native_bus::NativeCapRef;

use crate::core_services::register_core_domain_services;

/// Fixed-capacity Ring 1 Dynamic Command & IDL Schema Registry (`CAP <= 64`, zero heap).
///
/// Uses a hot/cold SoA split (`hot_prefix4`, `hot_tier`, `hot_rights`, `hot_domain`, `hot_op_id`),
/// a zero-cost `SlotMask64<CAP>` occupancy bitmask, and shared `NameBucketIndex128` FNV-1a index
/// so both static built-in and dynamically registered verbs resolve in O(1).
#[derive(Debug, Clone)]
pub struct IdlSchemaRegistry<const CAP: usize = 32> {
    hot_prefix4: [u32; CAP],
    hot_tier: [u8; CAP],
    hot_rights: [u32; CAP],
    hot_domain: [u16; CAP],
    hot_op_id: [u32; CAP],
    occupied: SlotMask64<CAP>,
    name_index: NameBucketIndex128,
    registry_epoch: u64,
    slots: [Option<IdlOpContractV2>; CAP],
}

impl<const CAP: usize> Default for IdlSchemaRegistry<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> IdlSchemaRegistry<CAP> {
    /// All-zero sentinel for `SHT_NOBITS` `.bss` placement; call [`Self::init_zeroed`] before use.
    pub const ZERO: Self = Self {
        hot_prefix4: [0; CAP],
        hot_tier: [0; CAP],
        hot_rights: [0; CAP],
        hot_domain: [0; CAP],
        hot_op_id: [0; CAP],
        occupied: SlotMask64::new(),
        name_index: NameBucketIndex128::ZERO,
        registry_epoch: 0,
        slots: [None; CAP],
    };

    /// Initialize an all-zero `.bss` instance in-place without staging ~32 KiB on the stack.
    pub fn init_zeroed(&mut self) {
        self.hot_tier.fill(u8::MAX);
        self.name_index.clear();
        self.registry_epoch = 1;
    }

    #[must_use]
    pub const fn new() -> Self {
        Self {
            hot_prefix4: [0; CAP],
            hot_tier: [u8::MAX; CAP],
            hot_rights: [0; CAP],
            hot_domain: [0; CAP],
            hot_op_id: [0; CAP],
            occupied: SlotMask64::new(),
            name_index: NameBucketIndex128::new(),
            registry_epoch: 1,
            slots: [None; CAP],
        }
    }

    fn rebuild_name_index(&mut self) {
        self.name_index.clear();
        for i in self.occupied.iter() {
            if let Some(slot) = &self.slots[i] {
                let len = usize::from(slot.name_len).min(slot.name.len());
                let name_copy = slot.name;
                self.name_index.insert(i, &name_copy[..len]);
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

    /// Register a validated [`IdlOpContractV2`] (rejects unknown effects, duplicate IDs or names).
    pub fn register(&mut self, contract: IdlOpContractV2) -> Result<usize, KernelErrorCode> {
        contract.validate()?;
        self.insert_validated(&contract)
    }

    /// Fast-path registration for compile-time SHA-256-sealed built-in core contracts (skips
    /// redundant runtime `compute_schema_sha256`, while keeping conflict/capacity checks intact).
    pub(crate) fn register_verified_builtin(
        &mut self,
        contract: &IdlOpContractV2,
    ) -> Result<usize, KernelErrorCode> {
        self.insert_validated(contract)
    }

    fn insert_validated(&mut self, contract: &IdlOpContractV2) -> Result<usize, KernelErrorCode> {
        let new_name = contract.name_bytes();
        let p4 = inline_prefix4(new_name);
        for i in self.occupied.iter() {
            if (self.hot_domain[i] == contract.domain_id
                && self.hot_op_id[i] == contract.operation_id)
                || (self.hot_prefix4[i] == p4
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
        self.hot_prefix4[free] = p4;
        self.hot_tier[free] = contract.required_tier;
        self.hot_rights[free] = contract.required_cap_rights;
        self.hot_domain[free] = contract.domain_id;
        self.hot_op_id[free] = contract.operation_id;
        let name_len = usize::from(contract.name_len).min(contract.name.len());
        self.name_index.insert(free, &contract.name[..name_len]);
        self.slots[free] = Some(*contract);
        self.registry_epoch = self.registry_epoch.saturating_add(1);
        Ok(free)
    }

    /// Pure monotonic-upgrade invariant check shared by `upgrade_contract` and bounded Kani proofs:
    /// requires strictly greater `contract_version`, never lowers `required_tier`, and never widens
    /// `effect_mask` bits.
    pub const fn verify_upgrade_monotonic(
        old: &IdlOpContractV2,
        next: &IdlOpContractV2,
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
    pub fn upgrade_contract(
        &mut self,
        contract: IdlOpContractV2,
    ) -> Result<usize, KernelErrorCode> {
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
                self.hot_prefix4[i] = inline_prefix4(contract.name_bytes());
                self.hot_tier[i] = contract.required_tier;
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
                self.hot_prefix4[i] = 0;
                self.hot_tier[i] = u8::MAX;
                self.hot_rights[i] = 0;
                self.hot_domain[i] = 0;
                self.hot_op_id[i] = 0;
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
    pub fn format_plan9_mount_path(contract: &IdlOpContractV2, out: &mut [u8]) -> usize {
        const PREFIX: &[u8] = b"kern.svc://";
        let mut pos = 0usize;
        let pn = PREFIX.len().min(out.len());
        out[..pn].copy_from_slice(&PREFIX[..pn]);
        pos += pn;
        pos = os_abi::ascii_fmt::write_u64_dec(out, pos, u64::from(contract.domain_id));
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
    pub fn lookup_by_name(&self, name: &str) -> Option<&IdlOpContractV2> {
        let nb = name.as_bytes();
        let p4 = inline_prefix4(nb);
        let idx = self.name_index.lookup(nb, |i| {
            self.occupied.is_occupied(i)
                && self.hot_prefix4[i] == p4
                && self.slots[i].as_ref().is_some_and(|s| s.name_bytes() == nb)
        })?;
        self.slots[idx].as_ref()
    }

    #[must_use]
    pub fn lookup_by_id(&self, domain_id: u16, operation_id: u32) -> Option<&IdlOpContractV2> {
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
        F: FnMut(&IdlOpContractV2) -> bool,
    {
        for i in self.occupied.iter() {
            if let Some(c) = self.slots[i].as_ref()
                && !f(c)
            {
                break;
            }
        }
    }

    /// Zero-copy visitor over capability-scoped contracts matching `prefix` (0 stack buffer).
    pub fn for_each_scoped<F>(
        &self,
        principal_max_tier: u8,
        held_rights_mask: u32,
        prefix: &str,
        mut f: F,
    ) where
        F: FnMut(&IdlOpContractV2) -> bool,
    {
        let pbytes = prefix.as_bytes();
        let pmask = inline_prefix4_mask(pbytes.len());
        let pval = inline_prefix4(pbytes) & pmask;
        for i in self.occupied.iter() {
            if (self.hot_prefix4[i] & pmask) != pval {
                continue;
            }
            if self.hot_tier[i] > principal_max_tier
                || (held_rights_mask & self.hot_rights[i]) != self.hot_rights[i]
            {
                continue;
            }
            if let Some(c) = self.slots[i].as_ref()
                && c.name_bytes().starts_with(pbytes)
                && !f(c)
            {
                break;
            }
        }
    }

    /// Capability-scoped contract discovery & prefix completion (identical filter for human & AI).
    pub fn discover_scoped(
        &self,
        principal_max_tier: u8,
        held_rights_mask: u32,
        prefix: &str,
        out: &mut [IdlOpContractV2],
    ) -> usize {
        let mut matched = 0usize;
        self.for_each_scoped(principal_max_tier, held_rights_mask, prefix, |c| {
            if matched >= out.len() {
                return false;
            }
            out[matched] = *c;
            matched += 1;
            matched < out.len()
        });
        matched
    }

    /// Validate an incoming binary IDL wire call against its registered [`IdlOpContractV2`]:
    /// checks schema fingerprint, unknown fields, duplicate fields, type match, bounds, and required params.
    pub fn validate_wire_call(
        &self,
        header: &IdlMessageHeaderV2,
        payload: &[u8],
        handles: &[NativeCapRef],
    ) -> Result<&IdlOpContractV2, KernelErrorCode> {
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
        for (p_idx, spec) in params.iter().enumerate() {
            if (spec.param_flags & IDL_PARAM_REQUIRED) != 0 && (seen_mask & (1u16 << p_idx)) == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
        }
        Ok(contract)
    }
}
