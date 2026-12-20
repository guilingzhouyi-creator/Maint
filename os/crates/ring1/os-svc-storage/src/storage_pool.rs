//! Native 6-layer object storage pool (`#![no_std]`, zero alloc):
//! Physical Device -> Storage Pool -> Extent -> Content Object -> Logical Object -> Namespace.

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};

pub use crate::storage_types::{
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
            used_blocks: 0,
            online: true,
            gen_epoch: 1,
            dirty_bitmap: 0,
            zns_write_pointer: 0,
            zns_open_zones: 0,
            zns_max_open_zones: if kind.is_zns() {
                DEFAULT_ZNS_MAX_OPEN_ZONES
            } else {
                0
            },
            fdp_placement_hint: 0,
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
