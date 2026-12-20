//! Centralized deterministic driver ID allocator and declarative [`ClassBindProfile`]
//! SSOT (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).

use crate::device_abi::{DeviceDescV2, DriverClassId, DriverMatchRuleV2};
use crate::error::KernelErrorCode;
use crate::passthrough_abi::DriverBindPlanV2;
use crate::thread_abi::TaskPlacementClass;

/// Centralized deterministic allocator for driver rule/domain/service IDs,
/// eliminating per-crate hardcoded magic numbers across `os-drv-*` and external plugins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverIdAllocator {
    next_rule_id: u32,
    next_domain_id: u32,
    next_service_id: u32,
}

impl Default for DriverIdAllocator {
    fn default() -> Self {
        Self::new(10_000, 1_000, 2_000)
    }
}

impl DriverIdAllocator {
    #[must_use]
    pub const fn new(base_rule_id: u32, base_domain_id: u32, base_service_id: u32) -> Self {
        Self {
            next_rule_id: if base_rule_id == 0 { 1 } else { base_rule_id },
            next_domain_id: if base_domain_id <= 16 {
                17
            } else {
                base_domain_id
            },
            next_service_id: if base_service_id == 0 {
                1
            } else {
                base_service_id
            },
        }
    }

    pub fn alloc_rule_id(&mut self) -> Result<u32, KernelErrorCode> {
        let id = self.next_rule_id;
        self.next_rule_id = self
            .next_rule_id
            .checked_add(1)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        Ok(id)
    }

    pub fn alloc_domain_id(&mut self) -> Result<u32, KernelErrorCode> {
        let id = self.next_domain_id;
        self.next_domain_id = self
            .next_domain_id
            .checked_add(1)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        Ok(id)
    }

    pub fn alloc_service_id(&mut self) -> Result<u32, KernelErrorCode> {
        let id = self.next_service_id;
        self.next_service_id = self
            .next_service_id
            .checked_add(1)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        Ok(id)
    }

    /// Build a sealed [`DriverBindPlanV2`] from a declarative [`ClassBindProfile`] (SSOT across drivers).
    pub fn build_standard_bind_plan(
        &mut self,
        profile: &ClassBindProfile,
        dev: &DeviceDescV2,
        rule: &DriverMatchRuleV2,
        pasid: u32,
    ) -> Result<DriverBindPlanV2, KernelErrorCode> {
        let domain_id = self.alloc_domain_id()?;
        let service_id = if rule.service_id_hint != 0 {
            rule.service_id_hint
        } else {
            self.alloc_service_id()?
        };
        let requested_dma_bytes = if profile.forbid_dma {
            0
        } else {
            u64::from(rule.max_dma_budget_mb.max(profile.min_dma_mb)).saturating_mul(1024 * 1024)
        };
        Ok(DriverBindPlanV2 {
            device_uid: dev.device_uid,
            rule_id: rule.rule_id,
            class_id: profile.class_id.0,
            placement_class: profile.placement as u8,
            requested_pasid_flag: u8::from(profile.require_pasid),
            domain_id,
            service_id,
            irq_line: dev.irq_hint,
            requested_dma_bytes,
            bar0_phys: dev.bar0_phys,
            bar0_len: u64::from(dev.bar0_len).max(profile.min_bar0_len),
            requested_pasid: pasid,
            ..DriverBindPlanV2::empty()
        }
        .seal())
    }
}

/// Declarative per-class bind policy profile eliminating duplicated `build_bind_plan` boilerplate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassBindProfile {
    pub class_id: DriverClassId,
    pub placement: TaskPlacementClass,
    pub min_dma_mb: u16,
    pub min_bar0_len: u64,
    pub forbid_dma: bool,
    pub require_pasid: bool,
}
