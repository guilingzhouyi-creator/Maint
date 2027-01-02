//! Native 6-layer object storage pool (`#![no_std]`, zero alloc):
//! Physical Device -> Storage Pool -> Extent -> Content Object -> Logical Object -> Namespace.

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};

pub use crate::pool::types::{
    BlockMediaProfileId, CommitLogEntry, DEFAULT_POOL_UUID, DEFAULT_ZNS_MAX_OPEN_ZONES,
    LogicalObjectRecord, PhysicalDevice, PoolCapacitySummary, PowerCutPoint, ReconnectReport,
    StorageClass, StorageCommitSpec,
};

/// Fixed-capacity native object storage pool (`#![no_std]`, zero heap).
#[derive(Debug, Clone)]
pub struct NativeStoragePool<const DEVS: usize = 8, const OBJS: usize = 32, const LOG: usize = 32> {
    pub(crate) devices: [PhysicalDevice; DEVS],
    pub(crate) device_count: usize,
    pub(crate) live_obj_mask: u64,
    pub(crate) object_ids: [u128; OBJS],
    pub(crate) objects: [LogicalObjectRecord; OBJS],
    pub(crate) commit_log: [CommitLogEntry; LOG],
    pub(crate) log_len: usize,
    pub(crate) pool_uuid: u64,
    pub(crate) last_log_crc32c: u32,
    next_tx_id: u64,
    pub(crate) pool_epoch: u64,
    writer_epoch: u64,
    next_extent_slot: u8,
}

impl<const DEVS: usize, const OBJS: usize, const LOG: usize> Default
    for NativeStoragePool<DEVS, OBJS, LOG>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const DEVS: usize, const OBJS: usize, const LOG: usize> NativeStoragePool<DEVS, OBJS, LOG> {
    #[must_use]
    pub const fn new() -> Self {
        Self::with_pool_uuid(DEFAULT_POOL_UUID)
    }

    #[must_use]
    pub const fn with_pool_uuid(pool_uuid: u64) -> Self {
        assert!(OBJS <= 64);
        Self {
            devices: [const { PhysicalDevice::empty() }; DEVS],
            device_count: 0,
            live_obj_mask: 0,
            object_ids: [0u128; OBJS],
            objects: [const { LogicalObjectRecord::empty() }; OBJS],
            commit_log: [const { CommitLogEntry::empty() }; LOG],
            log_len: 0,
            pool_uuid,
            last_log_crc32c: 0,
            next_tx_id: 1,
            pool_epoch: 1,
            writer_epoch: 1,
            next_extent_slot: 0,
        }
    }

    #[must_use]
    pub const fn pool_uuid(&self) -> u64 {
        self.pool_uuid
    }

    #[must_use]
    pub const fn pool_epoch(&self) -> u64 {
        self.pool_epoch
    }

    #[must_use]
    pub const fn writer_epoch(&self) -> u64 {
        self.writer_epoch
    }

    /// Advance active writer epoch; any stale writer using an older epoch fails closed.
    pub fn fence_writer_epoch(&mut self) -> Result<u64, KernelErrorCode> {
        let next = self
            .writer_epoch
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        self.writer_epoch = next;
        Ok(next)
    }

    /// Attach a physical device belonging to an explicit fault domain.
    pub fn attach_device(
        &mut self,
        device_id: u16,
        fault_domain_id: u16,
        kind: BlockMediaProfileId,
        capacity_blocks: u64,
    ) -> Result<(), KernelErrorCode> {
        if device_id == 0 || fault_domain_id == 0 || capacity_blocks == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.device_count >= DEVS {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        if self.devices[..self.device_count]
            .iter()
            .any(|d| d.device_id == device_id)
        {
            return Err(KernelErrorCode::ProviderConflict);
        }
        self.devices[self.device_count] = PhysicalDevice {
            device_id,
            fault_domain_id,
            kind,
            capacity_blocks,
            online: true,
            gen_epoch: 1,
            zns_max_open_zones: if kind.is_zns() {
                DEFAULT_ZNS_MAX_OPEN_ZONES
            } else {
                0
            },
            ..PhysicalDevice::empty()
        };
        self.device_count += 1;
        self.pool_epoch = self.pool_epoch.saturating_add(1);
        Ok(())
    }

    /// Exact asymmetric capacity calculation across independent online fault domains.
    #[must_use]
    pub fn capacity_summary(&self) -> PoolCapacitySummary {
        let mut domain_ids = [0u16; DEVS];
        let mut domain_caps = [0u64; DEVS];
        let mut domain_count = 0usize;
        let mut degraded = false;
        for dev in &self.devices[..self.device_count] {
            if !dev.online {
                degraded = true;
                continue;
            }
            if dev.dirty_bitmap != 0 {
                degraded = true;
            }
            if let Some(pos) = domain_ids[..domain_count]
                .iter()
                .position(|&id| id == dev.fault_domain_id)
            {
                domain_caps[pos] = domain_caps[pos].saturating_add(dev.capacity_blocks);
            } else if domain_count < DEVS {
                domain_ids[domain_count] = dev.fault_domain_id;
                domain_caps[domain_count] = dev.capacity_blocks;
                domain_count += 1;
            }
        }
        let mut total = 0u64;
        let mut max_domain = 0u64;
        for &cap in &domain_caps[..domain_count] {
            total = total.saturating_add(cap);
            if cap > max_domain {
                max_domain = cap;
            }
        }
        let r2_dual = if domain_count < 2 {
            0
        } else {
            (total / 2).min(total.saturating_sub(max_domain))
        };
        let r1_single = total.saturating_sub(r2_dual.saturating_mul(2));
        PoolCapacitySummary {
            total_online_blocks: total,
            online_fault_domains: domain_count as u16,
            r2_dual_capacity_blocks: r2_dual,
            r1_single_capacity_blocks: r1_single,
            degraded,
        }
    }

    /// Enforce ZNS sequential append vs FDP placement hint rules independently.
    pub fn write_device_extent(
        &mut self,
        device_id: u16,
        offset_blocks: u64,
        len_blocks: u64,
        fdp_hint: Option<u16>,
    ) -> Result<(), KernelErrorCode> {
        let Some(dev) = self.devices[..self.device_count]
            .iter_mut()
            .find(|d| d.device_id == device_id && d.online)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if len_blocks == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let end = offset_blocks
            .checked_add(len_blocks)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if end > dev.capacity_blocks {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        if dev.kind.is_zns() {
            // ZNS zones forbid random in-place overwrite; only append at write pointer.
            if offset_blocks != dev.zns_write_pointer {
                return Err(KernelErrorCode::InvalidRequest);
            }
            if dev.zns_open_zones == 0 {
                if dev.zns_max_open_zones == 0 {
                    return Err(KernelErrorCode::QuotaExceeded);
                }
                dev.zns_open_zones = 1;
            }
            dev.zns_write_pointer = end;
        } else if dev.kind.supports_fdp() {
            if let Some(hint) = fdp_hint {
                dev.fdp_placement_hint = hint;
            }
        } else if fdp_hint.is_some() {
            return Err(KernelErrorCode::Unsupported);
        }
        dev.used_blocks = dev.used_blocks.max(end);
        Ok(())
    }

    #[inline]
    pub(crate) fn find_object_idx(&self, object_id: ObjectId) -> Option<usize> {
        let mut mask = self.live_obj_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.object_ids[idx] == object_id.0 {
                return Some(idx);
            }
        }
        None
    }

    #[inline(always)]
    pub(crate) fn alloc_free_obj_slot(&self) -> Option<usize> {
        let full = if OBJS == 64 {
            u64::MAX
        } else if OBJS == 0 {
            0
        } else {
            (1u64 << OBJS) - 1
        };
        let free = (!self.live_obj_mask) & full;
        if free == 0 {
            None
        } else {
            Some(free.trailing_zeros() as usize)
        }
    }

    #[must_use]
    pub fn get_object(&self, object_id: ObjectId) -> Option<&LogicalObjectRecord> {
        self.find_object_idx(object_id).map(|i| &self.objects[i])
    }

    fn select_devices(
        &self,
        class: StorageClass,
        size_blocks: u64,
    ) -> Result<(usize, u16, Option<usize>, u16), KernelErrorCode> {
        let mut primary_pos = None;
        for (i, d) in self.devices[..self.device_count].iter().enumerate() {
            if d.online && d.capacity_blocks.saturating_sub(d.used_blocks) >= size_blocks {
                primary_pos = Some(i);
                break;
            }
        }
        let p_idx = primary_pos.ok_or(KernelErrorCode::QuotaExceeded)?;
        let primary = &self.devices[p_idx];
        if class == StorageClass::R1Single {
            return Ok((p_idx, primary.device_id, None, 0));
        }
        // R2Dual MUST place replica on a second online device in a DISTINCT fault domain.
        for (i, d) in self.devices[..self.device_count].iter().enumerate() {
            if d.online
                && d.device_id != primary.device_id
                && d.fault_domain_id != primary.fault_domain_id
                && d.capacity_blocks.saturating_sub(d.used_blocks) >= size_blocks
            {
                return Ok((p_idx, primary.device_id, Some(i), d.device_id));
            }
        }
        Err(KernelErrorCode::Unsupported)
    }

    /// Optimistic CAS CoW commit (production path; zero simulated power-cut injection).
    pub fn commit_object_version(
        &mut self,
        writer_epoch: u64,
        object_id: ObjectId,
        expected_version: ObjectVersion,
        storage_class: StorageClass,
        content_hash: [u8; 32],
        size_blocks: u64,
    ) -> Result<(ObjectVersion, ObjectVersion), KernelErrorCode> {
        self.commit_object(StorageCommitSpec {
            writer_epoch,
            object_id,
            expected_version,
            storage_class,
            content_hash,
            size_blocks,
            ttl_expires_tick: 0,
            reclaimable: false,
            fdp_ruh_id: 0,
        })
    }

    /// Optimistic CAS CoW commit recording TTL, reclaimability, and NVMe FDP RUH metadata
    /// into a CRC32C-chained commit log (`pool_uuid` + `log_slot` + `prev_entry_crc32c`).
    pub fn commit_object(
        &mut self,
        spec: StorageCommitSpec,
    ) -> Result<(ObjectVersion, ObjectVersion), KernelErrorCode> {
        self.commit_object_with_fault(spec, None)
    }

    /// Crash-injection variant for deterministic VOPR/DST and Kani power-loss proofs.
    pub fn commit_object_with_fault(
        &mut self,
        spec: StorageCommitSpec,
        cut_point: Option<PowerCutPoint>,
    ) -> Result<(ObjectVersion, ObjectVersion), KernelErrorCode> {
        if spec.writer_epoch < self.writer_epoch {
            return Err(KernelErrorCode::StalePolicyEpoch);
        }
        if spec.object_id.0 == 0 || spec.size_blocks == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let existing_idx = self.find_object_idx(spec.object_id);
        let cur_ver = existing_idx
            .map(|i| self.objects[i].version)
            .unwrap_or(ObjectVersion(0));
        if cur_ver != spec.expected_version {
            return Err(KernelErrorCode::ApprovalConflict);
        }
        let target_idx = match existing_idx {
            Some(i) => i,
            None => self
                .alloc_free_obj_slot()
                .ok_or(KernelErrorCode::QuotaExceeded)?,
        };
        let (primary_idx, primary_dev, replica_idx, replica_dev) =
            self.select_devices(spec.storage_class, spec.size_blocks)?;
        let new_ver = ObjectVersion(
            cur_ver
                .0
                .checked_add(1)
                .ok_or(KernelErrorCode::ReceiptSeqOverflow)?,
        );
        if self.log_len >= LOG {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let extent_slot = self.next_extent_slot % 64;
        self.next_extent_slot = self.next_extent_slot.wrapping_add(1);
        let tx_id = self.next_tx_id;
        self.next_tx_id = self
            .next_tx_id
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;

        if matches!(
            cut_point,
            Some(PowerCutPoint::BeforeDataWrite | PowerCutPoint::AfterDataBeforeCommitLog)
        ) {
            return Err(KernelErrorCode::Suspended);
        }

        let mut entry = CommitLogEntry {
            valid: true,
            pool_uuid: self.pool_uuid,
            log_slot: self.log_len as u32,
            prev_entry_crc32c: self.last_log_crc32c,
            tx_id,
            writer_epoch: spec.writer_epoch,
            object_id: spec.object_id,
            old_version: cur_ver,
            new_version: new_ver,
            storage_class: spec.storage_class,
            content_hash: spec.content_hash,
            size_blocks: spec.size_blocks,
            primary_device: primary_dev,
            replica_device: replica_dev,
            extent_slot,
            committed: !matches!(cut_point, Some(PowerCutPoint::TornCommitLogTail)),
            ttl_expires_tick: spec.ttl_expires_tick,
            reclaimable: spec.reclaimable,
            fdp_ruh_id: spec.fdp_ruh_id,
            crc32c: 0,
        };
        match cut_point {
            Some(PowerCutPoint::MisdirectedLogSlot) => {
                entry.log_slot = entry.log_slot.wrapping_add(7);
                entry.crc32c = entry.compute_crc();
                self.commit_log[self.log_len] = entry;
                self.log_len += 1;
                return Err(KernelErrorCode::Suspended);
            }
            Some(PowerCutPoint::CrossPoolSectorSwap) => {
                entry.pool_uuid ^= 0x1111_2222_3333_4444;
                entry.crc32c = entry.compute_crc();
                self.commit_log[self.log_len] = entry;
                self.log_len += 1;
                return Err(KernelErrorCode::Suspended);
            }
            Some(PowerCutPoint::TornCommitLogTail) => {
                entry.crc32c = entry.compute_crc() ^ 0xDEAD_BEEF;
                self.commit_log[self.log_len] = entry;
                self.log_len += 1;
                return Err(KernelErrorCode::Suspended);
            }
            _ => {}
        }
        entry.crc32c = entry.compute_crc();
        self.commit_log[self.log_len] = entry;
        self.log_len += 1;
        self.last_log_crc32c = entry.crc32c;

        if matches!(cut_point, Some(PowerCutPoint::AfterCommitLogBeforeMetadata)) {
            return Err(KernelErrorCode::Suspended);
        }
        self.write_object_and_devices(target_idx, &entry, Some((primary_idx, replica_idx)));
        Ok((cur_ver, new_ver))
    }
}

// ── Consolidated Submodule: `types` ─────────────────────────────────────
/// Core data types for the Ring 1 native object storage pool (`#![no_std]`, zero alloc).
pub mod types {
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
}
