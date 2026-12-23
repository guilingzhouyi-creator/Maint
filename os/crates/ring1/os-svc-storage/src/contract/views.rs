//! Unified Ring 1 Storage Control Bus views for File Manager, Disk Manager, and Read-Only
//! Legacy FAT Volume projection (capability separation, capability honesty, fault isolation).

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
