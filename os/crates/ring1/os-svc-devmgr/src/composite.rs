//! Fuchsia DFv2-inspired Composite Device Binding Specifications (`CompositeDeviceSpec` &
//! `CompositeBindTable`, `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Allows a composite driver (e.g., GPU + Audio + Display or NVMe + Platform Power Rail) to declare
//! up to 4 parent device fragments that must all be satisfied before emitting a composite bind.

use os_abi::device_abi::{DeviceDescV2, DriverClassId, DriverMatchRuleV2};
use os_abi::error::KernelErrorCode;

use crate::matcher::DriverMatchTable;

/// Maximum parent device fragments composing a single DFv2 composite device.
pub const MAX_COMPOSITE_PARENTS: usize = os_abi::constants::SVC_MAX_COMPOSITE_PARENTS;

/// Single parent-fragment requirement inside a [`CompositeDeviceSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositeParentReq {
    pub required_rule_id: u32,
    pub required_class_id: DriverClassId,
    pub required_bus_kind: u16,
}

impl CompositeParentReq {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            required_rule_id: 0,
            required_class_id: DriverClassId(0),
            required_bus_kind: 0,
        }
    }
}

/// Declarative DFv2-style composite device specification (zero heap, fixed parent array).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositeDeviceSpec {
    pub composite_id: u32,
    pub target_class_id: DriverClassId,
    pub parent_count: u8,
    pub parents: [CompositeParentReq; MAX_COMPOSITE_PARENTS],
}

impl CompositeDeviceSpec {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            composite_id: 0,
            target_class_id: DriverClassId(0),
            parent_count: 0,
            parents: [CompositeParentReq::empty(); MAX_COMPOSITE_PARENTS],
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        let n = usize::from(self.parent_count);
        if self.composite_id == 0
            || self.target_class_id.0 == 0
            || !(2..=MAX_COMPOSITE_PARENTS).contains(&n)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        for i in 0..n {
            let p = self.parents[i];
            if p.required_rule_id == 0 || p.required_class_id.0 == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            for other in &self.parents[(i + 1)..n] {
                if other.required_rule_id == p.required_rule_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
        }
        Ok(())
    }
}

/// Resolved composite device ready for Ring 1 governance admission & driver host binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedComposite {
    pub composite_id: u32,
    pub target_class_id: DriverClassId,
    pub parent_count: u8,
    pub parent_device_uids: [u32; MAX_COMPOSITE_PARENTS],
}

/// Fixed-capacity composite specification registry (`CAP <= 16`, 0 heap).
#[derive(Debug, Clone)]
pub struct CompositeBindTable<const CAP: usize = 16> {
    len: usize,
    specs: [CompositeDeviceSpec; CAP],
}

impl<const CAP: usize> Default for CompositeBindTable<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> CompositeBindTable<CAP> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            len: 0,
            specs: [CompositeDeviceSpec::empty(); CAP],
        }
    }

    #[must_use]
    pub const fn spec_count(&self) -> usize {
        self.len
    }

    /// Register a validated [`CompositeDeviceSpec`], rejecting duplicate `composite_id`.
    pub fn register_spec(&mut self, spec: CompositeDeviceSpec) -> Result<usize, KernelErrorCode> {
        spec.validate()?;
        for existing in &self.specs[..self.len] {
            if existing.composite_id == spec.composite_id {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        if self.len >= CAP {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = self.len;
        self.specs[idx] = spec;
        self.len += 1;
        Ok(idx)
    }

    /// Evaluate which composite specs have all parent fragments satisfied by `devices` + `rules`.
    pub fn evaluate_ready<const RULES: usize>(
        &self,
        devices: &[DeviceDescV2],
        rules: &DriverMatchTable<RULES>,
        out: &mut [ResolvedComposite],
    ) -> usize {
        let mut produced = 0usize;
        for spec in &self.specs[..self.len] {
            if produced >= out.len() {
                break;
            }
            let pcount = usize::from(spec.parent_count);
            let mut uids = [0u32; MAX_COMPOSITE_PARENTS];
            let mut all_ok = true;

            for pi in 0..pcount {
                let req = spec.parents[pi];
                let mut matched_uid = 0u32;
                for dev in devices {
                    if req.required_bus_kind != 0 && dev.bus_kind != req.required_bus_kind {
                        continue;
                    }
                    if let Some(m) = rules.match_device(dev)
                        && m.rule.rule_id == req.required_rule_id
                        && m.rule.class_id == req.required_class_id.0
                    {
                        matched_uid = dev.device_uid;
                        break;
                    }
                }
                if matched_uid == 0 {
                    all_ok = false;
                    break;
                }
                uids[pi] = matched_uid;
            }

            if all_ok {
                out[produced] = ResolvedComposite {
                    composite_id: spec.composite_id,
                    target_class_id: spec.target_class_id,
                    parent_count: spec.parent_count,
                    parent_device_uids: uids,
                };
                produced += 1;
            }
        }
        produced
    }
}

/// Detect conflicting match rules: identical `(match_mask, key_fields, priority)` mapped to
/// different `DriverClassId`s violates unambiguous deterministic binding (`ProviderConflict`).
pub fn has_conflicting_match_rule(
    existing: &[DriverMatchRuleV2],
    candidate: &DriverMatchRuleV2,
) -> bool {
    existing.iter().any(|r| {
        r.rule_id == candidate.rule_id
            || (r.match_mask == candidate.match_mask
                && r.priority == candidate.priority
                && r.bus_kind == candidate.bus_kind
                && r.vendor_id == candidate.vendor_id
                && r.device_id == candidate.device_id
                && r.class_code == candidate.class_code
                && r.subclass == candidate.subclass
                && r.prog_if == candidate.prog_if
                && r.compat_hash == candidate.compat_hash
                && r.class_id != candidate.class_id)
    })
}
