//! Core data types for the Ring 1 native object storage pool (`#![no_std]`, zero alloc).

use os_abi::codec::crc32c_update;
use os_abi::native_bus::{ObjectId, ObjectVersion};

/// Default pool identity UUID embedded into every chained CoW commit-log sector.
pub const DEFAULT_POOL_UUID: u64 = 0x5231_504F_4F4C_0001;

/// Default maximum concurrently open ZNS zones per ZNS device member.
pub const DEFAULT_ZNS_MAX_OPEN_ZONES: u16 = 4;

/// Redundancy class declared per object/dataset.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageClass {
    /// Single-copy rebuildable data (caches, derived indices, ephemeral scratch).
    R1Single = 1,
    /// Dual-copy critical data placed strictly across two independent physical fault domains.
    R2Dual = 2,
}

/// Open hardware block media geometry profile (`0..=0x7FFF` standard; `>= 0x8000` external/plugin).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct BlockMediaProfileId(pub u16);

impl BlockMediaProfileId {
    pub const CONVENTIONAL: Self = Self(0);
    pub const ZNS_ZONE: Self = Self(1);
    pub const FDP_HINTED: Self = Self(2);
    pub const EXT_BASE: u16 = 0x8000;

    #[inline(always)]
    #[must_use]
    pub const fn is_external(self) -> bool {
        self.0 >= Self::EXT_BASE
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_zns(self) -> bool {
        self.0 == Self::ZNS_ZONE.0
    }

    #[inline(always)]
    #[must_use]
    pub const fn supports_fdp(self) -> bool {
        self.0 == Self::FDP_HINTED.0
    }
}

/// Power-loss and disk-fault injection cut-points for deterministic CoW crash verification.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerCutPoint {
    BeforeDataWrite = 0,
    AfterDataBeforeCommitLog = 1,
    TornCommitLogTail = 2,
    AfterCommitLogBeforeMetadata = 3,
    MisdirectedLogSlot = 4,
    CrossPoolSectorSwap = 5,
}

/// Typed storage commit parameters for [`crate::storage_pool::NativeStoragePool::commit_object`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageCommitSpec {
    pub writer_epoch: u64,
    pub object_id: ObjectId,
    pub expected_version: ObjectVersion,
    pub storage_class: StorageClass,
    pub content_hash: [u8; 32],
    pub size_blocks: u64,
    pub ttl_expires_tick: u64,
    pub reclaimable: bool,
    pub fdp_ruh_id: u16,
}

/// Physical block device member inside a storage pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalDevice {
    pub device_id: u16,
    pub fault_domain_id: u16,
    pub kind: BlockMediaProfileId,
    pub capacity_blocks: u64,
    pub used_blocks: u64,
    pub online: bool,
    pub gen_epoch: u64,
    pub dirty_bitmap: u64,
    /// Exact 256-slot segmented dirty extent bitmap eliminating `slot % 64` wraparound collisions.
    pub dirty_extents_256: [u64; 4],
    pub dirty_overflow: bool,
    pub logical_written_bytes: u64,
    pub host_issued_bytes: u64,
    pub zns_write_pointer: u64,
    pub zns_open_zones: u16,
    pub zns_max_open_zones: u16,
    pub fdp_placement_hint: u16,
}

impl PhysicalDevice {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            device_id: 0,
            fault_domain_id: 0,
            kind: BlockMediaProfileId::CONVENTIONAL,
            capacity_blocks: 0,
            used_blocks: 0,
            online: false,
            gen_epoch: 0,
            dirty_bitmap: 0,
            dirty_extents_256: [0; 4],
            dirty_overflow: false,
            logical_written_bytes: 0,
            host_issued_bytes: 0,
            zns_write_pointer: 0,
            zns_open_zones: 0,
            zns_max_open_zones: 0,
            fdp_placement_hint: 0,
        }
    }

    /// Record exact extent `slot` (`0..=255`) in the 256-bit non-overlapping dirty extent bitmap.
    #[inline]
    pub fn mark_dirty_extent_exact(&mut self, slot: u8) {
        let idx = usize::from(slot >> 6);
        let bit = 1u64 << (slot & 63);
        self.dirty_extents_256[idx] |= bit;
        self.dirty_bitmap |= bit;
    }

    /// Count exact distinct dirty extents tracked across all 256 slots.
    #[inline]
    #[must_use]
    pub const fn exact_dirty_extent_count(&self) -> u32 {
        self.dirty_extents_256[0].count_ones()
            + self.dirty_extents_256[1].count_ones()
            + self.dirty_extents_256[2].count_ones()
            + self.dirty_extents_256[3].count_ones()
    }
}

/// Exact asymmetric capacity breakdown across online independent fault domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolCapacitySummary {
    pub total_online_blocks: u64,
    pub online_fault_domains: u16,
    pub r2_dual_capacity_blocks: u64,
    pub r1_single_capacity_blocks: u64,
    pub degraded: bool,
}

/// Logical object version metadata bound to content hash, physical extent placement,
/// TTL expiration policy, and FDP RUH lifetime group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogicalObjectRecord {
    pub live: bool,
    pub object_id: ObjectId,
    pub version: ObjectVersion,
    pub storage_class: StorageClass,
    pub content_hash: [u8; 32],
    pub size_blocks: u64,
    pub primary_device: u16,
    pub replica_device: u16,
    pub extent_slot: u8,
    pub snapshot_count: u16,
    pub ttl_expires_tick: u64,
    pub reclaimable: bool,
    pub fdp_ruh_id: u16,
}

impl LogicalObjectRecord {
    pub(crate) const fn empty() -> Self {
        Self {
            live: false,
            object_id: ObjectId(0),
            version: ObjectVersion(0),
            storage_class: StorageClass::R1Single,
            content_hash: [0; 32],
            size_blocks: 0,
            primary_device: 0,
            replica_device: 0,
            extent_slot: 0,
            snapshot_count: 0,
            ttl_expires_tick: 0,
            reclaimable: false,
            fdp_ruh_id: 0,
        }
    }
}

/// CRC32C-sealed and hash-chained CoW commit-log record for deterministic power-loss replay.
/// Embedding `pool_uuid`, `log_slot`, and `prev_entry_crc32c` detects lost writes,
/// misdirected writes, and cross-pool sector swaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitLogEntry {
    pub valid: bool,
    pub pool_uuid: u64,
    pub log_slot: u32,
    pub prev_entry_crc32c: u32,
    pub tx_id: u64,
    pub writer_epoch: u64,
    pub object_id: ObjectId,
    pub old_version: ObjectVersion,
    pub new_version: ObjectVersion,
    pub storage_class: StorageClass,
    pub content_hash: [u8; 32],
    pub size_blocks: u64,
    pub primary_device: u16,
    pub replica_device: u16,
    pub extent_slot: u8,
    pub committed: bool,
    pub ttl_expires_tick: u64,
    pub reclaimable: bool,
    pub fdp_ruh_id: u16,
    pub crc32c: u32,
}

impl CommitLogEntry {
    pub(crate) const fn empty() -> Self {
        Self {
            valid: false,
            pool_uuid: 0,
            log_slot: 0,
            prev_entry_crc32c: 0,
            tx_id: 0,
            writer_epoch: 0,
            object_id: ObjectId(0),
            old_version: ObjectVersion(0),
            new_version: ObjectVersion(0),
            storage_class: StorageClass::R1Single,
            content_hash: [0; 32],
            size_blocks: 0,
            primary_device: 0,
            replica_device: 0,
            extent_slot: 0,
            committed: false,
            ttl_expires_tick: 0,
            reclaimable: false,
            fdp_ruh_id: 0,
            crc32c: 0,
        }
    }

    #[inline]
    #[must_use]
    pub fn compute_crc(&self) -> u32 {
        let mut crc = 0u32;
        crc = crc32c_update(crc, &self.tx_id.to_le_bytes());
        crc = crc32c_update(crc, &self.writer_epoch.to_le_bytes());
        crc = crc32c_update(crc, &self.object_id.0.to_le_bytes());
        crc = crc32c_update(crc, &self.old_version.0.to_le_bytes());
        crc = crc32c_update(crc, &self.new_version.0.to_le_bytes());
        crc = crc32c_update(crc, &self.content_hash);
        crc = crc32c_update(crc, &self.size_blocks.to_le_bytes());
        crc = crc32c_update(crc, &self.primary_device.to_le_bytes());
        crc = crc32c_update(crc, &self.replica_device.to_le_bytes());
        crc = crc32c_update(
            crc,
            &[
                self.storage_class as u8,
                self.extent_slot,
                u8::from(self.committed),
                u8::from(self.reclaimable),
            ],
        );
        crc = crc32c_update(crc, &self.pool_uuid.to_le_bytes());
        crc = crc32c_update(crc, &self.log_slot.to_le_bytes());
        crc = crc32c_update(crc, &self.prev_entry_crc32c.to_le_bytes());
        crc = crc32c_update(crc, &self.ttl_expires_tick.to_le_bytes());
        let tail = self.fdp_ruh_id.to_le_bytes();
        crc32c_update(crc, &[tail[0], tail[1], 0, 0, 0, 0, 0, 0])
    }
}

/// Result of reconnecting a previously offline physical device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectReport {
    pub device_id: u16,
    pub previous_gen_epoch: u64,
    pub new_gen_epoch: u64,
    pub stale_detected: bool,
    pub resynced_extents: u32,
}
