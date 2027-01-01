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

// ── Consolidated Submodule: `views` ─────────────────────────────────────
/// Unified Ring 1 Storage Control Bus views for File Manager, Disk Manager, and Read-Only
/// Legacy FAT Volume projection (capability separation, capability honesty, fault isolation).
pub mod views {
    use os_abi::error::KernelErrorCode;
    use os_abi::native_bus::{ObjectId, ObjectVersion};

    use crate::contract::purpose::StoragePurposeCap;
    use crate::pool::asymmetric_pool::{
        BlockMediaProfileId, LogicalObjectRecord, NativeStoragePool, PoolCapacitySummary,
        ReconnectReport, StorageClass, StorageCommitSpec,
    };

    /// Distinct capability bits separating File Manager content rights from Disk Manager pool
    /// administration and destructive formatting rights.
    pub const STORAGE_CAP_CONTENT_READ: u32 = 1 << 0;
    pub const STORAGE_CAP_CONTENT_WRITE: u32 = 1 << 1;
    pub const STORAGE_CAP_SNAPSHOT: u32 = 1 << 2;
    pub const STORAGE_CAP_POOL_INSPECT: u32 = 1 << 3;
    pub const STORAGE_CAP_POOL_ADMIN: u32 = 1 << 4;
    pub const STORAGE_CAP_DESTRUCTIVE_FORMAT: u32 = 1 << 5;

    /// Unified Ring 1 Storage Bus facade enforcing capability separation across File Manager
    /// (content plane) and Disk Manager (pool/device administration plane).
    pub struct StorageControlBus;

    /// Typed File Manager write request payload for [`StorageControlBus`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StorageWriteSpec {
        pub writer_epoch: u64,
        pub object_id: ObjectId,
        pub expected_version: ObjectVersion,
        pub storage_class: StorageClass,
        pub content_hash: [u8; 32],
        pub size_blocks: u64,
    }

    impl StorageControlBus {
        /// File Manager: read logical object metadata (requires `STORAGE_CAP_CONTENT_READ`).
        pub fn file_read_meta<const D: usize, const O: usize, const L: usize>(
            pool: &NativeStoragePool<D, O, L>,
            held_caps: u32,
            object_id: ObjectId,
        ) -> Result<&LogicalObjectRecord, KernelErrorCode> {
            if (held_caps & STORAGE_CAP_CONTENT_READ) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            pool.get_object(object_id)
                .ok_or(KernelErrorCode::ResourceNotFound)
        }

        /// File Manager: write a new CAS version of an object (requires `STORAGE_CAP_CONTENT_WRITE`).
        pub fn file_write_new_version<const D: usize, const O: usize, const L: usize>(
            pool: &mut NativeStoragePool<D, O, L>,
            held_caps: u32,
            write: StorageWriteSpec,
        ) -> Result<(ObjectVersion, ObjectVersion), KernelErrorCode> {
            if (held_caps & STORAGE_CAP_CONTENT_WRITE) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            pool.commit_object_version(
                write.writer_epoch,
                write.object_id,
                write.expected_version,
                write.storage_class,
                write.content_hash,
                write.size_blocks,
            )
        }

        /// File Manager (Storage Contract First): write a new CAS version gated by an explicit
        /// [`StoragePurposeCap`], enforcing class anti-misclassification, quota, TTL, and FDP RUH.
        pub fn file_write_with_purpose_cap<const D: usize, const O: usize, const L: usize>(
            pool: &mut NativeStoragePool<D, O, L>,
            held_caps: u32,
            purpose_cap: &StoragePurposeCap,
            current_used_blocks: u64,
            trusted_now_tick: Option<u64>,
            write: StorageWriteSpec,
        ) -> Result<(ObjectVersion, ObjectVersion), KernelErrorCode> {
            if (held_caps & STORAGE_CAP_CONTENT_WRITE) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let placement = purpose_cap.validate_write(
                write.storage_class,
                write.size_blocks,
                current_used_blocks,
                trusted_now_tick,
            )?;
            pool.commit_object(StorageCommitSpec {
                writer_epoch: write.writer_epoch,
                object_id: write.object_id,
                expected_version: write.expected_version,
                storage_class: placement.storage_class,
                content_hash: write.content_hash,
                size_blocks: write.size_blocks,
                ttl_expires_tick: placement.ttl_expires_tick,
                reclaimable: placement.reclaimable,
                fdp_ruh_id: placement.fdp_ruh_id,
            })
        }

        /// File Manager: create snapshot (requires `STORAGE_CAP_SNAPSHOT`).
        pub fn file_snapshot<const D: usize, const O: usize, const L: usize>(
            pool: &mut NativeStoragePool<D, O, L>,
            held_caps: u32,
            object_id: ObjectId,
        ) -> Result<u16, KernelErrorCode> {
            if (held_caps & STORAGE_CAP_SNAPSHOT) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            pool.snapshot_object(object_id)
        }

        /// Disk Manager: inspect pool asymmetric capacity (requires `STORAGE_CAP_POOL_INSPECT`).
        pub fn disk_pool_inspect<const D: usize, const O: usize, const L: usize>(
            pool: &NativeStoragePool<D, O, L>,
            held_caps: u32,
        ) -> Result<PoolCapacitySummary, KernelErrorCode> {
            if (held_caps & STORAGE_CAP_POOL_INSPECT) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            Ok(pool.capacity_summary())
        }

        /// Disk Manager: attach a new physical disk (requires `STORAGE_CAP_POOL_ADMIN`).
        pub fn disk_attach<const D: usize, const O: usize, const L: usize>(
            pool: &mut NativeStoragePool<D, O, L>,
            held_caps: u32,
            device_id: u16,
            fault_domain_id: u16,
            kind: BlockMediaProfileId,
            capacity_blocks: u64,
        ) -> Result<(), KernelErrorCode> {
            if (held_caps & STORAGE_CAP_POOL_ADMIN) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            pool.attach_device(device_id, fault_domain_id, kind, capacity_blocks)
        }

        /// Disk Manager: offline a disk (requires `STORAGE_CAP_POOL_ADMIN`).
        pub fn disk_offline<const D: usize, const O: usize, const L: usize>(
            pool: &mut NativeStoragePool<D, O, L>,
            held_caps: u32,
            device_id: u16,
        ) -> Result<(), KernelErrorCode> {
            if (held_caps & STORAGE_CAP_POOL_ADMIN) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            pool.offline_device(device_id)
        }

        /// Disk Manager: reconnect a disk and run delta resync (requires `STORAGE_CAP_POOL_ADMIN`).
        pub fn disk_reconnect<const D: usize, const O: usize, const L: usize>(
            pool: &mut NativeStoragePool<D, O, L>,
            held_caps: u32,
            device_id: u16,
            presented_gen_epoch: u64,
        ) -> Result<ReconnectReport, KernelErrorCode> {
            if (held_caps & STORAGE_CAP_POOL_ADMIN) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            pool.reconnect_device(device_id, presented_gen_epoch)
        }

        /// Disk Manager: destructive disk format requires BOTH `STORAGE_CAP_DESTRUCTIVE_FORMAT`
        /// AND a non-zero kernel-issued `approval_id` (File Manager content caps fail closed!).
        pub fn disk_format<const D: usize, const O: usize, const L: usize>(
            pool: &mut NativeStoragePool<D, O, L>,
            held_caps: u32,
            approval_id: Option<u64>,
            device_id: u16,
        ) -> Result<(), KernelErrorCode> {
            if (held_caps & STORAGE_CAP_DESTRUCTIVE_FORMAT) == 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let Some(aid) = approval_id else {
                return Err(KernelErrorCode::ApprovalRequired);
            };
            if aid == 0 {
                return Err(KernelErrorCode::ApprovalRequired);
            }
            // Offline + clear device dirty tracking via fenced epoch transition.
            let _ = pool.fence_writer_epoch()?;
            pool.offline_device(device_id)
        }
    }

    /// Explicit capability honesty report for projected foreign/legacy volumes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VolumeCapabilityHonesty {
        pub read_only: bool,
        pub supports_cas_versions: bool,
        pub supports_snapshots: bool,
        pub supports_xattrs: bool,
        pub supports_hardlinks: bool,
    }

    /// Strictly read-only isolated projection for removable legacy FAT volumes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LegacyFatVolume {
        pub bytes_per_sector: u16,
        pub sectors_per_cluster: u8,
        pub fat_count: u8,
        pub total_sectors: u32,
        pub volume_label: [u8; 11],
    }

    impl LegacyFatVolume {
        /// Validate a 512-byte FAT BPB sector strictly; malformed/truncated images fail closed
        /// without affecting the native storage pool.
        pub fn mount_readonly(boot_sector: &[u8]) -> Result<Self, KernelErrorCode> {
            if boot_sector.len() < 512 {
                return Err(KernelErrorCode::InvalidLength);
            }
            if boot_sector[510] != 0x55 || boot_sector[511] != 0xAA {
                return Err(KernelErrorCode::InvalidMagic);
            }
            let bytes_per_sector = u16::from_le_bytes([boot_sector[11], boot_sector[12]]);
            if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
                return Err(KernelErrorCode::InvalidField);
            }
            let sectors_per_cluster = boot_sector[13];
            if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
                return Err(KernelErrorCode::InvalidField);
            }
            let fat_count = boot_sector[16];
            if fat_count == 0 || fat_count > 2 {
                return Err(KernelErrorCode::InvalidField);
            }
            let total16 = u16::from_le_bytes([boot_sector[19], boot_sector[20]]);
            let total32 = u32::from_le_bytes([
                boot_sector[32],
                boot_sector[33],
                boot_sector[34],
                boot_sector[35],
            ]);
            let total_sectors = if total16 != 0 {
                u32::from(total16)
            } else {
                total32
            };
            if total_sectors < 32 {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut volume_label = [0u8; 11];
            volume_label.copy_from_slice(&boot_sector[43..54]);
            Ok(Self {
                bytes_per_sector,
                sectors_per_cluster,
                fat_count,
                total_sectors,
                volume_label,
            })
        }

        #[must_use]
        pub const fn capabilities(&self) -> VolumeCapabilityHonesty {
            VolumeCapabilityHonesty {
                read_only: true,
                supports_cas_versions: false,
                supports_snapshots: false,
                supports_xattrs: false,
                supports_hardlinks: false,
            }
        }

        /// Validate a projected relative path inside the FAT volume: forbids traversal (`..`),
        /// backslashes, control characters, and absolute escapes.
        pub fn validate_projected_path(&self, rel_path: &str) -> Result<(), KernelErrorCode> {
            if rel_path.is_empty() || rel_path.len() > 128 || rel_path.starts_with('/') {
                return Err(KernelErrorCode::InvalidUri);
            }
            for b in rel_path.bytes() {
                if b < 0x20 || b == 0x7F || b == b'\\' || b == b':' {
                    return Err(KernelErrorCode::InvalidUri);
                }
            }
            for seg in rel_path.split('/') {
                if seg.is_empty() || seg == "." || seg == ".." {
                    return Err(KernelErrorCode::InvalidUri);
                }
            }
            Ok(())
        }

        /// All mutations on projected legacy FAT volumes fail closed with `PermissionDenied`.
        pub fn write_denied(&self, _rel_path: &str) -> Result<(), KernelErrorCode> {
            Err(KernelErrorCode::PermissionDenied)
        }
    }
}
