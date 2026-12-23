//! Storage Contract First (`StoragePurposeCap`): open purpose classification (`StoragePurposeId`),
//! redundancy ceiling enforcement, owner/delete capability binding, quota checks, TTL expiration
//! policy, and NVMe FDP Reclaim Unit Handle (RUH) lifetime segregation (`#![no_std]`, zero alloc).

use os_abi::error::KernelErrorCode;
use os_abi::ports::PurposeEnforcerPort;

use crate::pool::types::StorageClass;

/// Canonical logical block size used when translating block quotas to byte quotas (`4 KiB`).
pub const STORAGE_BLOCK_BYTES: u64 = 4096;

/// Open storage purpose identifier (`1..=0x7FFF` standard OS classes; `>= 0x8000` external/plugin).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct StoragePurposeId(pub u16);

impl StoragePurposeId {
    /// Rebuildable caches (strictly `R1Single`, reclaimable under pressure).
    pub const CACHE: Self = Self(1);
    /// Ephemeral scratch / staging buffers (strictly `R1Single`, reclaimable).
    pub const SCRATCH: Self = Self(2);
    /// Critical persistent system/service state (strictly `R2Dual`, never auto-reclaimed).
    pub const STATE: Self = Self(3);
    /// User documents and durable personal datasets (strictly `R2Dual`, never auto-reclaimed).
    pub const USER_DATA: Self = Self(4);
    /// Structured append-only operational logs (class chosen per capability).
    pub const LOG: Self = Self(5);
    /// Rebuildable build/CI artifacts (strictly `R1Single`, reclaimable).
    pub const ARTIFACT: Self = Self(6);
    /// Large read-mostly AI model weights (strictly `R1Single`, reclaimable).
    pub const MODEL: Self = Self(7);
    /// Tamper-evident governance/audit ledger (strictly `R2Dual`, never auto-reclaimed).
    pub const LEDGER: Self = Self(8);
    /// Device configuration/firmware calibration records (strictly `R2Dual`, never auto-reclaimed).
    pub const DEVICE: Self = Self(9);
    /// Base ID for dynamically registered external/plugin storage purpose classes.
    pub const EXT_BASE: u16 = 0x8000;

    #[inline(always)]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_external(self) -> bool {
        self.0 >= Self::EXT_BASE
    }

    /// Default NVMe FDP Reclaim Unit Handle segregating data with distinct write/GC lifetimes.
    #[inline(always)]
    #[must_use]
    pub const fn default_fdp_ruh_id(self) -> u16 {
        self.0
    }

    /// True for rebuildable purposes that MUST NOT consume critical `R2Dual` capacity.
    #[inline(always)]
    #[must_use]
    pub const fn requires_r1_single(self) -> bool {
        matches!(self.0, 1 | 2 | 6 | 7)
    }

    /// True for critical durable purposes that MUST reside on `R2Dual` across fault domains.
    #[inline(always)]
    #[must_use]
    pub const fn requires_r2_dual(self) -> bool {
        matches!(self.0, 3 | 4 | 8 | 9)
    }
}

/// Validated placement metadata produced by [`StoragePurposeCap::validate_write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedWritePlacement {
    pub storage_class: StorageClass,
    pub ttl_expires_tick: u64,
    pub reclaimable: bool,
    pub fdp_ruh_id: u16,
}

/// Unified storage capability binding every Ring 1 pool & CoW engine write to one explicit
/// `StoragePurposeId`, redundancy class, owner principal, deletion authority, quota, TTL, and FDP RUH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoragePurposeCap {
    pub cap_id: u32,
    pub owner_principal_hash: u64,
    pub purpose: StoragePurposeId,
    pub allowed_class: StorageClass,
    pub max_quota_blocks: u64,
    pub default_ttl_ticks: u64,
    pub reclaimable_on_pressure: bool,
    pub allow_delete: bool,
    pub fdp_ruh_id: u16,
}

impl StoragePurposeCap {
    /// Construct and validate a purpose capability; misclassified combinations fail closed.
    pub const fn new(
        purpose: StoragePurposeId,
        allowed_class: StorageClass,
        max_quota_blocks: u64,
        default_ttl_ticks: u64,
        reclaimable_on_pressure: bool,
        fdp_ruh_id: u16,
    ) -> Result<Self, KernelErrorCode> {
        let cap = Self {
            cap_id: 1,
            owner_principal_hash: 1,
            purpose,
            allowed_class,
            max_quota_blocks,
            default_ttl_ticks,
            reclaimable_on_pressure,
            allow_delete: false,
            fdp_ruh_id,
        };
        match cap.validate_invariants() {
            Ok(()) => Ok(cap),
            Err(e) => Err(e),
        }
    }

    /// Bind kernel/supervisor capability identity, owner principal hash, and delete authority.
    #[must_use]
    pub const fn with_owner(
        mut self,
        cap_id: u32,
        owner_principal_hash: u64,
        allow_delete: bool,
    ) -> Self {
        self.cap_id = cap_id;
        self.owner_principal_hash = owner_principal_hash;
        self.allow_delete = allow_delete;
        self
    }

    /// Re-validate every capability invariant so forged struct literals cannot bypass policy.
    pub const fn validate_invariants(&self) -> Result<(), KernelErrorCode> {
        if self.cap_id == 0
            || self.owner_principal_hash == 0
            || !self.purpose.is_valid()
            || self.max_quota_blocks == 0
            || self.fdp_ruh_id == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.purpose.requires_r1_single()
            && !matches!(self.allowed_class, StorageClass::R1Single)
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if self.purpose.requires_r2_dual()
            && (!matches!(self.allowed_class, StorageClass::R2Dual) || self.reclaimable_on_pressure)
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if matches!(self.allowed_class, StorageClass::R2Dual) && self.reclaimable_on_pressure {
            return Err(KernelErrorCode::PermissionDenied);
        }
        Ok(())
    }

    /// Maximum quota in bytes derived canonically from `max_quota_blocks * STORAGE_BLOCK_BYTES`.
    #[inline(always)]
    #[must_use]
    pub const fn max_quota_bytes(&self) -> u64 {
        self.max_quota_blocks.saturating_mul(STORAGE_BLOCK_BYTES)
    }

    #[must_use]
    pub const fn cache_cap(max_quota_blocks: u64, default_ttl_ticks: u64) -> Self {
        Self {
            cap_id: 1,
            owner_principal_hash: 1,
            purpose: StoragePurposeId::CACHE,
            allowed_class: StorageClass::R1Single,
            max_quota_blocks,
            default_ttl_ticks,
            reclaimable_on_pressure: true,
            allow_delete: true,
            fdp_ruh_id: StoragePurposeId::CACHE.default_fdp_ruh_id(),
        }
    }

    #[must_use]
    pub const fn scratch_cap(max_quota_blocks: u64, default_ttl_ticks: u64) -> Self {
        Self {
            cap_id: 1,
            owner_principal_hash: 1,
            purpose: StoragePurposeId::SCRATCH,
            allowed_class: StorageClass::R1Single,
            max_quota_blocks,
            default_ttl_ticks,
            reclaimable_on_pressure: true,
            allow_delete: true,
            fdp_ruh_id: StoragePurposeId::SCRATCH.default_fdp_ruh_id(),
        }
    }

    #[must_use]
    pub const fn artifact_cap(max_quota_blocks: u64, default_ttl_ticks: u64) -> Self {
        Self {
            cap_id: 1,
            owner_principal_hash: 1,
            purpose: StoragePurposeId::ARTIFACT,
            allowed_class: StorageClass::R1Single,
            max_quota_blocks,
            default_ttl_ticks,
            reclaimable_on_pressure: true,
            allow_delete: true,
            fdp_ruh_id: StoragePurposeId::ARTIFACT.default_fdp_ruh_id(),
        }
    }

    #[must_use]
    pub const fn state_cap(max_quota_blocks: u64) -> Self {
        Self {
            cap_id: 1,
            owner_principal_hash: 1,
            purpose: StoragePurposeId::STATE,
            allowed_class: StorageClass::R2Dual,
            max_quota_blocks,
            default_ttl_ticks: 0,
            reclaimable_on_pressure: false,
            allow_delete: false,
            fdp_ruh_id: StoragePurposeId::STATE.default_fdp_ruh_id(),
        }
    }

    #[must_use]
    pub const fn user_data_cap(max_quota_blocks: u64) -> Self {
        Self {
            cap_id: 1,
            owner_principal_hash: 1,
            purpose: StoragePurposeId::USER_DATA,
            allowed_class: StorageClass::R2Dual,
            max_quota_blocks,
            default_ttl_ticks: 0,
            reclaimable_on_pressure: false,
            allow_delete: true,
            fdp_ruh_id: StoragePurposeId::USER_DATA.default_fdp_ruh_id(),
        }
    }

    #[must_use]
    pub const fn ledger_cap(max_quota_blocks: u64) -> Self {
        Self {
            cap_id: 1,
            owner_principal_hash: 1,
            purpose: StoragePurposeId::LEDGER,
            allowed_class: StorageClass::R2Dual,
            max_quota_blocks,
            default_ttl_ticks: 0,
            reclaimable_on_pressure: false,
            allow_delete: false,
            fdp_ruh_id: StoragePurposeId::LEDGER.default_fdp_ruh_id(),
        }
    }

    /// Validate an incoming storage write against purpose classification, redundancy class,
    /// quota ceiling, and trusted monotonic clock TTL calculation.
    pub fn validate_write(
        &self,
        requested_class: StorageClass,
        size_blocks: u64,
        current_used_blocks: u64,
        trusted_now_tick: Option<u64>,
    ) -> Result<ValidatedWritePlacement, KernelErrorCode> {
        self.validate_invariants()?;
        if size_blocks == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if requested_class != self.allowed_class {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let next_used = current_used_blocks
            .checked_add(size_blocks)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        if next_used > self.max_quota_blocks {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let ttl_expires_tick = if self.default_ttl_ticks == 0 {
            0
        } else if let Some(now) = trusted_now_tick {
            now.saturating_add(self.default_ttl_ticks)
        } else {
            0
        };
        Ok(ValidatedWritePlacement {
            storage_class: self.allowed_class,
            ttl_expires_tick,
            reclaimable: self.reclaimable_on_pressure,
            fdp_ruh_id: self.fdp_ruh_id,
        })
    }
}

impl PurposeEnforcerPort for StoragePurposeCap {
    fn authorize_write(
        &self,
        purpose_id: u16,
        current_used_blocks: u64,
        write_blocks: u64,
        trusted_now_tick: u64,
    ) -> Result<(u8, u64), KernelErrorCode> {
        if purpose_id != self.purpose.0 {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let placed = self.validate_write(
            self.allowed_class,
            write_blocks,
            current_used_blocks,
            (trusted_now_tick > 0).then_some(trusted_now_tick),
        )?;
        Ok((placed.storage_class as u8, placed.ttl_expires_tick))
    }
}
