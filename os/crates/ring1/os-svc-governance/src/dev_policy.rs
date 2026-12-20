//! Declarative Ring 1 Governance Device Policy Admission (`DevicePolicyAdmission`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`) implementing `os_abi::device_abi::DeviceAdmissionPort`.
//!
//! Enforces fail-closed policy evaluation over open `BusKind` / `DriverClassId`, required ACS
//! isolation, per-class DMA/VRAM byte ceilings, PASID authorization, and signed image hash allowlist.

use os_abi::constants::{
    ABI_MAX_PASID, SVC_DENY_REASON_ACS_REQUIRED, SVC_DENY_REASON_DMA_BUDGET_EXCEEDED,
    SVC_DENY_REASON_IMAGE_HASH_DENIED, SVC_DENY_REASON_NO_POLICY_RULE, SVC_DENY_REASON_NONE,
    SVC_DENY_REASON_PASID_DENIED, SVC_DENY_REASON_STALE_POLICY_EPOCH, SVC_DEV_FLAG_ACS_ISOLATED,
};
use os_abi::device_abi::{BusKind, DeviceAdmissionPort, DriverClassId};
use os_abi::error::KernelErrorCode;
use os_abi::procmgr_abi::{DeviceAdmissionReqV2, DeviceAdmissionVerdictV2};

/// Deterministic rejection reason codes sourced directly from `os_abi::constants::device`.
pub const DENY_REASON_NONE: u8 = SVC_DENY_REASON_NONE;
pub const DENY_REASON_NO_POLICY_RULE: u8 = SVC_DENY_REASON_NO_POLICY_RULE;
pub const DENY_REASON_ACS_REQUIRED: u8 = SVC_DENY_REASON_ACS_REQUIRED;
pub const DENY_REASON_DMA_BUDGET_EXCEEDED: u8 = SVC_DENY_REASON_DMA_BUDGET_EXCEEDED;
pub const DENY_REASON_PASID_DENIED: u8 = SVC_DENY_REASON_PASID_DENIED;
pub const DENY_REASON_IMAGE_HASH_DENIED: u8 = SVC_DENY_REASON_IMAGE_HASH_DENIED;
pub const DENY_REASON_STALE_POLICY_EPOCH: u8 = SVC_DENY_REASON_STALE_POLICY_EPOCH;

/// Least-privilege default admission policy template for non-TCB firmware/platform drivers
/// (`BusKind::FIRMWARE_TABLE`, `DriverClassId::FIRMWARE_PLATFORM`, 0 MiB DMA, no PASID).
#[must_use]
pub const fn default_fw_platform_policy_rule(
    required_image_hash_prefix: u64,
) -> DeviceClassPolicyRule {
    DeviceClassPolicyRule {
        active: true,
        bus_kind: BusKind::FIRMWARE_TABLE,
        class_id: DriverClassId::FIRMWARE_PLATFORM,
        require_acs: false,
        allow_dma: false,
        allow_pasid: false,
        max_dma_mb: 0,
        required_image_hash_prefix,
    }
}

/// Declarative per-class device admission rule (data-driven, zero hardcoded vendor logic).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceClassPolicyRule {
    pub active: bool,
    pub bus_kind: BusKind,
    pub class_id: DriverClassId,
    pub require_acs: bool,
    pub allow_dma: bool,
    pub allow_pasid: bool,
    pub max_dma_mb: u16,
    /// If non-zero, requires exact match against `DeviceAdmissionReqV2::driver_image_hash_prefix`.
    pub required_image_hash_prefix: u64,
}

impl DeviceClassPolicyRule {
    const fn empty() -> Self {
        Self {
            active: false,
            bus_kind: BusKind(0),
            class_id: DriverClassId(0),
            require_acs: true,
            allow_dma: false,
            allow_pasid: false,
            max_dma_mb: 0,
            required_image_hash_prefix: 0,
        }
    }
}

/// Fail-closed Ring 1 governance device admission evaluator (`1 <= RULES <= 32`, 0 heap).
#[derive(Debug, Clone)]
pub struct DevicePolicyAdmission<const RULES: usize = 32> {
    policy_epoch: u64,
    next_audit_seq: u32,
    rules: [DeviceClassPolicyRule; RULES],
    rule_count: usize,
    admitted_count: u64,
    denied_count: u64,
}

impl<const RULES: usize> DevicePolicyAdmission<RULES> {
    #[must_use]
    pub const fn new(policy_epoch: u64) -> Self {
        Self {
            policy_epoch: if policy_epoch == 0 { 1 } else { policy_epoch },
            next_audit_seq: 1,
            rules: [const { DeviceClassPolicyRule::empty() }; RULES],
            rule_count: 0,
            admitted_count: 0,
            denied_count: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    #[inline(always)]
    #[must_use]
    pub const fn admitted_count(&self) -> u64 {
        self.admitted_count
    }

    #[inline(always)]
    #[must_use]
    pub const fn denied_count(&self) -> u64 {
        self.denied_count
    }

    /// Monotonically advance policy epoch (strictly anti-downgrade).
    pub fn advance_policy_epoch(&mut self, next_epoch: u64) -> Result<(), KernelErrorCode> {
        if next_epoch <= self.policy_epoch {
            return Err(KernelErrorCode::PolicyDowngradeDenied);
        }
        self.policy_epoch = next_epoch;
        Ok(())
    }

    /// Install a declarative class policy rule (zero hardcoded driver types).
    pub fn add_rule(&mut self, mut rule: DeviceClassPolicyRule) -> Result<usize, KernelErrorCode> {
        if !rule.class_id.is_valid() {
            return Err(KernelErrorCode::InvalidField);
        }
        if rule.allow_dma {
            if rule.max_dma_mb == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
        } else if rule.max_dma_mb != 0 || rule.allow_pasid {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.rule_count >= RULES {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        rule.active = true;
        let idx = self.rule_count;
        self.rules[idx] = rule;
        self.rule_count += 1;
        Ok(idx)
    }

    fn make_verdict(
        &mut self,
        device_uid: u32,
        admitted: bool,
        deny_reason: u8,
        approved_dma_mb: u16,
        approved_pasid: bool,
    ) -> DeviceAdmissionVerdictV2 {
        let seq = self.next_audit_seq;
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        if admitted {
            self.admitted_count = self.admitted_count.saturating_add(1);
        } else {
            self.denied_count = self.denied_count.saturating_add(1);
        }
        DeviceAdmissionVerdictV2 {
            device_uid,
            admitted: u8::from(admitted),
            deny_reason,
            policy_epoch: self.policy_epoch,
            approved_dma_mb,
            approved_pasid_flag: u8::from(approved_pasid),
            audit_seq: seq,
            ..DeviceAdmissionVerdictV2::default()
        }
        .seal()
    }
}

impl<const RULES: usize> DeviceAdmissionPort for DevicePolicyAdmission<RULES> {
    fn evaluate_device_admission(
        &mut self,
        req: &DeviceAdmissionReqV2,
    ) -> Result<DeviceAdmissionVerdictV2, KernelErrorCode> {
        req.validate()?;
        if req.policy_epoch < self.policy_epoch {
            return Ok(self.make_verdict(
                req.device_uid,
                false,
                DENY_REASON_STALE_POLICY_EPOCH,
                0,
                false,
            ));
        }
        let mut matched: Option<DeviceClassPolicyRule> = None;
        let mut i = 0usize;
        while i < self.rule_count {
            let r = self.rules[i];
            if r.active
                && r.class_id.0 == req.class_id
                && (r.bus_kind.0 == 0 || r.bus_kind.0 == req.bus_kind)
            {
                matched = Some(r);
                break;
            }
            i += 1;
        }
        let Some(rule) = matched else {
            return Ok(self.make_verdict(
                req.device_uid,
                false,
                DENY_REASON_NO_POLICY_RULE,
                0,
                false,
            ));
        };
        if rule.require_acs && (req.dev_flags & SVC_DEV_FLAG_ACS_ISOLATED) == 0 {
            return Ok(self.make_verdict(
                req.device_uid,
                false,
                DENY_REASON_ACS_REQUIRED,
                0,
                false,
            ));
        }
        if rule.required_image_hash_prefix != 0
            && req.driver_image_hash_prefix != rule.required_image_hash_prefix
        {
            return Ok(self.make_verdict(
                req.device_uid,
                false,
                DENY_REASON_IMAGE_HASH_DENIED,
                0,
                false,
            ));
        }
        let max_dma_bytes = if rule.allow_dma {
            u64::from(rule.max_dma_mb).saturating_mul(1024 * 1024)
        } else {
            0
        };
        if req.requested_dma_bytes > max_dma_bytes {
            return Ok(self.make_verdict(
                req.device_uid,
                false,
                DENY_REASON_DMA_BUDGET_EXCEEDED,
                0,
                false,
            ));
        }
        let wants_pasid = req.requested_pasid != 0;
        if wants_pasid && (!rule.allow_pasid || req.requested_pasid > ABI_MAX_PASID) {
            return Ok(self.make_verdict(
                req.device_uid,
                false,
                DENY_REASON_PASID_DENIED,
                0,
                false,
            ));
        }
        Ok(self.make_verdict(
            req.device_uid,
            true,
            DENY_REASON_NONE,
            rule.max_dma_mb,
            wants_pasid && rule.allow_pasid,
        ))
    }
}
