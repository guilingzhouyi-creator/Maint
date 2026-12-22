//! Ring 1 versioned contract sidecar tables (`ContractSidecarTable<CAP>`, `#![no_std]`, 0 heap).
//!
//! Strictly separates optional presentation hints (`PresentationMeta` — missing falls back to
//! raw field specs) from mandatory execution semantics (`SemanticDepProfile` — missing blocks
//! execution, and changes invalidate previously resolved plans).

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::crypto::sha256_one_block;
use os_abi::error::KernelErrorCode;
use os_abi::idl::copy_fixed_ascii;
use os_abi::operation_abi::{CatalogEntryState, ResourceKind};

use crate::idl_registry::IdlSchemaRegistry;

/// Optional UI presentation hints for a contract (never carries execution authority or code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentationMeta {
    pub display_title: [u8; 40],
    pub display_title_len: u8,
    pub example_usage: [u8; 64],
    pub example_usage_len: u8,
    pub param_display_order: [u8; 8],
}

impl PresentationMeta {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            display_title: [0; 40],
            display_title_len: 0,
            example_usage: [0; 64],
            example_usage_len: 0,
            param_display_order: [0, 1, 2, 3, 4, 5, 6, 7],
        }
    }

    #[must_use]
    pub fn new(title: &str, example: &str) -> Self {
        let mut p = Self::empty();
        let (tb, tl) = copy_fixed_ascii::<40>(title);
        let (eb, el) = copy_fixed_ascii::<64>(example);
        p.display_title = tb;
        p.display_title_len = tl;
        p.example_usage = eb;
        p.example_usage_len = el;
        p
    }

    #[must_use]
    pub fn title_str(&self) -> &str {
        let end = usize::from(self.display_title_len).min(self.display_title.len());
        core::str::from_utf8(&self.display_title[..end]).unwrap_or("")
    }

    #[must_use]
    pub fn example_str(&self) -> &str {
        let end = usize::from(self.example_usage_len).min(self.example_usage.len());
        core::str::from_utf8(&self.example_usage[..end]).unwrap_or("")
    }
}

/// Mandatory execution dependency & effect profile attached to a contract version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemanticDepProfile {
    pub required_kind_mask: u16,
    pub min_provider_version: u16,
    pub effect_ceiling_mask: u32,
    pub requires_mandatory_semantics: bool,
    pub semantic_digest: [u8; 32],
}

impl SemanticDepProfile {
    #[must_use]
    pub const fn build(
        required_kinds: &[ResourceKind],
        min_provider_version: u16,
        effect_ceiling_mask: u32,
    ) -> Self {
        let mut mask = 0u16;
        let mut i = 0usize;
        while i < required_kinds.len() {
            mask |= 1u16 << (required_kinds[i] as u8);
            i += 1;
        }
        let mut pre = [0u8; 25];
        let tag = b"OS-SIDECAR-SEM-V1";
        let mut j = 0usize;
        while j < 17 {
            pre[j] = tag[j];
            j += 1;
        }
        let mb = mask.to_le_bytes();
        let vb = min_provider_version.to_le_bytes();
        let eb = effect_ceiling_mask.to_le_bytes();
        pre[17] = mb[0];
        pre[18] = mb[1];
        pre[19] = vb[0];
        pre[20] = vb[1];
        pre[21] = eb[0];
        pre[22] = eb[1];
        pre[23] = eb[2];
        pre[24] = eb[3];
        Self {
            required_kind_mask: mask,
            min_provider_version,
            effect_ceiling_mask,
            requires_mandatory_semantics: true,
            semantic_digest: sha256_one_block(&pre),
        }
    }
}

/// Version-pinned sidecar record indexed by `(domain_id, operation_id, contract_version, schema_sha256)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractSidecarRecord {
    pub occupied: bool,
    pub domain_id: u16,
    pub operation_id: u32,
    pub contract_version: u16,
    pub schema_sha256: [u8; 32],
    pub presentation: Option<PresentationMeta>,
    pub semantics: Option<SemanticDepProfile>,
}

impl ContractSidecarRecord {
    const fn empty() -> Self {
        Self {
            occupied: false,
            domain_id: 0,
            operation_id: 0,
            contract_version: 0,
            schema_sha256: [0; 32],
            presentation: None,
            semantics: None,
        }
    }
}

/// Fixed-capacity versioned sidecar table (`0` heap).
#[derive(Debug, Clone)]
pub struct ContractSidecarTable<const CAP: usize = 32> {
    slots: [ContractSidecarRecord; CAP],
    count: usize,
}

impl<const CAP: usize> Default for ContractSidecarTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> ContractSidecarTable<CAP> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { ContractSidecarRecord::empty() }; CAP],
            count: 0,
        }
    }

    pub fn upsert(
        &mut self,
        domain_id: u16,
        operation_id: u32,
        contract_version: u16,
        schema_sha256: [u8; 32],
        presentation: Option<PresentationMeta>,
        semantics: Option<SemanticDepProfile>,
    ) -> Result<usize, KernelErrorCode> {
        if domain_id == 0 || operation_id == 0 || contract_version == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.occupied
                && s.domain_id == domain_id
                && s.operation_id == operation_id
                && s.contract_version == contract_version
                && s.schema_sha256 == schema_sha256
            {
                s.presentation = presentation;
                s.semantics = semantics;
                return Ok(i);
            }
        }
        let Some(free) = self.slots.iter().position(|s| !s.occupied) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        self.slots[free] = ContractSidecarRecord {
            occupied: true,
            domain_id,
            operation_id,
            contract_version,
            schema_sha256,
            presentation,
            semantics,
        };
        self.count += 1;
        Ok(free)
    }

    #[must_use]
    pub fn lookup(
        &self,
        domain_id: u16,
        operation_id: u32,
        contract_version: u16,
        schema_sha256: &[u8; 32],
    ) -> Option<&ContractSidecarRecord> {
        self.slots.iter().find(|s| {
            s.occupied
                && s.domain_id == domain_id
                && s.operation_id == operation_id
                && s.contract_version == contract_version
                && &s.schema_sha256 == schema_sha256
        })
    }

    /// Enforce mandatory semantic sidecar check before execution; missing optional presentation
    /// never blocks, but missing required semantics or digest drift fails closed (`StalePolicyEpoch`).
    pub fn verify_execution_semantics(
        &self,
        domain_id: u16,
        operation_id: u32,
        contract_version: u16,
        schema_sha256: &[u8; 32],
        expected_semantic_digest: &[u8; 32],
    ) -> Result<&SemanticDepProfile, KernelErrorCode> {
        let rec = self
            .lookup(domain_id, operation_id, contract_version, schema_sha256)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let sem = rec
            .semantics
            .as_ref()
            .ok_or(KernelErrorCode::InvalidField)?;
        if &sem.semantic_digest != expected_semantic_digest {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        Ok(sem)
    }
}

/// Project capability-filtered contracts from Ring 1 [`IdlSchemaRegistry`] into a zero-heap
/// read-only [`CatalogProjectionView`] for delivery to untrusted Ring 2 frontends.
pub fn project_registry_to_view<const CAP: usize, const VCAP: usize>(
    registry: &IdlSchemaRegistry<CAP>,
    principal_max_tier: u8,
    held_rights_mask: u32,
    attached_domains_mask: u32,
    out: &mut CatalogProjectionView<VCAP>,
) -> usize {
    out.clear(registry.epoch());
    let mut added = 0usize;
    registry.for_each_scoped(principal_max_tier, held_rights_mask, "", |c| {
        let dom_bit = if c.domain_id < 32 {
            1u32 << c.domain_id
        } else {
            0
        };
        let state = if (attached_domains_mask & dom_bit) != 0 {
            CatalogEntryState::ExecutableNow
        } else {
            CatalogEntryState::Discoverable
        };
        if out.push_contract(c, state).is_ok() {
            added += 1;
            true
        } else {
            false
        }
    });
    added
}
