//! Power-loss CoW commit-log replay and disk disconnect/reconnect delta-resync logic
//! for [`crate::storage_pool::NativeStoragePool`].

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::ObjectId;

use crate::pool::asymmetric_pool::NativeStoragePool;
use crate::pool::types::{CommitLogEntry, LogicalObjectRecord, ReconnectReport, StorageClass};

impl<const DEVS: usize, const OBJS: usize, const LOG: usize> NativeStoragePool<DEVS, OBJS, LOG> {
    #[inline]
    pub(crate) fn write_object_and_devices(
        &mut self,
        target_idx: usize,
        entry: &CommitLogEntry,
        dev_indices: Option<(usize, Option<usize>)>,
    ) {
        self.live_obj_mask |= 1u64 << target_idx;
        self.object_ids[target_idx] = entry.object_id.0;
        self.objects[target_idx] = LogicalObjectRecord {
            live: true,
            object_id: entry.object_id,
            version: entry.new_version,
            storage_class: entry.storage_class,
            content_hash: entry.content_hash,
            size_blocks: entry.size_blocks,
            primary_device: entry.primary_device,
            replica_device: entry.replica_device,
            extent_slot: entry.extent_slot,
            snapshot_count: self.objects[target_idx].snapshot_count,
            ttl_expires_tick: entry.ttl_expires_tick,
            reclaimable: entry.reclaimable,
            fdp_ruh_id: entry.fdp_ruh_id,
        };
        if let Some((p_idx, r_idx)) = dev_indices {
            let p = &mut self.devices[p_idx];
            p.used_blocks = p.used_blocks.saturating_add(entry.size_blocks);
            if p.kind.supports_fdp() && entry.fdp_ruh_id != 0 {
                p.fdp_placement_hint = entry.fdp_ruh_id;
            }
            if let Some(ri) = r_idx {
                let r = &mut self.devices[ri];
                r.used_blocks = r.used_blocks.saturating_add(entry.size_blocks);
                if r.kind.supports_fdp() && entry.fdp_ruh_id != 0 {
                    r.fdp_placement_hint = entry.fdp_ruh_id;
                }
            }
            return;
        }
        for dev in &mut self.devices[..self.device_count] {
            if dev.device_id == entry.primary_device || dev.device_id == entry.replica_device {
                dev.used_blocks = dev.used_blocks.saturating_add(entry.size_blocks);
                if dev.kind.supports_fdp() && entry.fdp_ruh_id != 0 {
                    dev.fdp_placement_hint = entry.fdp_ruh_id;
                }
            }
        }
    }

    pub(crate) fn apply_log_entry(
        &mut self,
        entry: &CommitLogEntry,
    ) -> Result<(), KernelErrorCode> {
        let target_idx = if let Some(idx) = self.find_object_idx(entry.object_id) {
            if self.objects[idx].version >= entry.new_version {
                return Ok(());
            }
            idx
        } else {
            self.alloc_free_obj_slot()
                .ok_or(KernelErrorCode::QuotaExceeded)?
        };
        self.write_object_and_devices(target_idx, entry, None);
        Ok(())
    }

    /// Deterministic crash recovery: replays CRC32C-valid, pool-UUID-matched, slot-indexed,
    /// hash-chained committed CoW entries and truncates any torn/misdirected/swapped tail.
    pub fn recover_after_power_loss(&mut self) -> Result<usize, KernelErrorCode> {
        let mut replayed = 0usize;
        let mut valid_len = 0usize;
        let mut expected_prev_crc = 0u32;
        for i in 0..self.log_len {
            let entry = self.commit_log[i];
            if !entry.valid
                || !entry.committed
                || entry.pool_uuid != self.pool_uuid
                || entry.log_slot != i as u32
                || entry.prev_entry_crc32c != expected_prev_crc
                || entry.crc32c != entry.compute_crc()
            {
                break;
            }
            self.apply_log_entry(&entry)?;
            expected_prev_crc = entry.crc32c;
            replayed += 1;
            valid_len = i + 1;
        }
        for slot in &mut self.commit_log[valid_len..self.log_len] {
            *slot = CommitLogEntry::empty();
        }
        self.log_len = valid_len;
        self.last_log_crc32c = expected_prev_crc;
        Ok(replayed)
    }

    /// Take a physical device offline (simulating disk disconnect) and mark affected `R2Dual`
    /// extents in its dirty bitmap for delta resync upon reconnect.
    pub fn offline_device(&mut self, device_id: u16) -> Result<(), KernelErrorCode> {
        let Some(dev) = self.devices[..self.device_count]
            .iter_mut()
            .find(|d| d.device_id == device_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if !dev.online {
            return Ok(());
        }
        dev.online = false;
        for obj in &self.objects {
            if obj.live
                && obj.storage_class == StorageClass::R2Dual
                && (obj.primary_device == device_id || obj.replica_device == device_id)
            {
                dev.mark_dirty_extent_exact(obj.extent_slot);
            }
        }
        self.pool_epoch = self.pool_epoch.saturating_add(1);
        Ok(())
    }

    /// Record an additional degraded-mode extent modification while `device_id` is offline.
    pub fn mark_offline_dirty_extent(
        &mut self,
        device_id: u16,
        extent_slot: u8,
    ) -> Result<(), KernelErrorCode> {
        let Some(dev) = self.devices[..self.device_count]
            .iter_mut()
            .find(|d| d.device_id == device_id && !d.online)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        dev.mark_dirty_extent_exact(extent_slot);
        Ok(())
    }

    /// Reconnect a previously offline device: detects stale `gen_epoch`, performs exact 256-slot
    /// delta resync (zero `slot % 64` collision), bumps `gen_epoch`, and restores online status.
    pub fn reconnect_device(
        &mut self,
        device_id: u16,
        presented_gen_epoch: u64,
    ) -> Result<ReconnectReport, KernelErrorCode> {
        let Some(dev) = self.devices[..self.device_count]
            .iter_mut()
            .find(|d| d.device_id == device_id)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let previous = dev.gen_epoch;
        let resynced_extents = dev.exact_dirty_extent_count();
        let stale_detected =
            presented_gen_epoch <= previous || resynced_extents != 0 || dev.dirty_overflow;
        dev.dirty_bitmap = 0;
        dev.dirty_extents_256 = [0; 4];
        dev.dirty_overflow = false;
        dev.online = true;
        dev.gen_epoch = previous
            .checked_add(1)
            .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
        self.pool_epoch = self.pool_epoch.saturating_add(1);
        Ok(ReconnectReport {
            device_id,
            previous_gen_epoch: previous,
            new_gen_epoch: dev.gen_epoch,
            stale_detected,
            resynced_extents,
        })
    }

    /// Create a snapshot reference counter on a live logical object.
    pub fn snapshot_object(&mut self, object_id: ObjectId) -> Result<u16, KernelErrorCode> {
        let Some(idx) = self.find_object_idx(object_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        let obj = &mut self.objects[idx];
        obj.snapshot_count = obj
            .snapshot_count
            .checked_add(1)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
        Ok(obj.snapshot_count)
    }

    /// Delete a live logical object.
    pub fn delete_object(&mut self, object_id: ObjectId) -> Result<(), KernelErrorCode> {
        let Some(idx) = self.find_object_idx(object_id) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        self.objects[idx].live = false;
        self.live_obj_mask &= !(1u64 << idx);
        self.object_ids[idx] = 0;
        Ok(())
    }

    /// Reset a ZNS device's write pointer ONLY when no live object or snapshot still references
    /// extents on that device (fail-closed ZNS zone-reset safety invariant).
    pub fn reset_zns_zone(&mut self, device_id: u16) -> Result<(), KernelErrorCode> {
        let has_live_ref = self.objects.iter().any(|o| {
            (o.live || o.snapshot_count > 0)
                && (o.primary_device == device_id || o.replica_device == device_id)
        });
        if has_live_ref {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let Some(dev) = self.devices[..self.device_count]
            .iter_mut()
            .find(|d| d.device_id == device_id && d.online)
        else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if !dev.kind.is_zns() {
            return Err(KernelErrorCode::Unsupported);
        }
        dev.zns_write_pointer = 0;
        dev.used_blocks = 0;
        dev.zns_open_zones = 0;
        Ok(())
    }

    /// Reclaim expired rebuildable `R1Single` objects under a trusted monotonic clock.
    /// Fails closed (`Ok(0)`) when `trusted_now_tick` is `None`; NEVER reclaims `R2Dual`,
    /// non-reclaimable, zero-TTL, or snapshotted objects.
    pub fn reclaim_expired_r1(
        &mut self,
        trusted_now_tick: Option<u64>,
    ) -> Result<u64, KernelErrorCode> {
        let Some(now) = trusted_now_tick else {
            return Ok(0);
        };
        let mut reclaimed_blocks = 0u64;
        let mut mask = self.live_obj_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let obj = &mut self.objects[idx];
            if !obj.live
                || obj.storage_class != StorageClass::R1Single
                || !obj.reclaimable
                || obj.snapshot_count != 0
                || obj.ttl_expires_tick == 0
                || obj.ttl_expires_tick > now
            {
                continue;
            }
            let size = obj.size_blocks;
            let primary = obj.primary_device;
            obj.live = false;
            self.live_obj_mask &= !(1u64 << idx);
            self.object_ids[idx] = 0;
            reclaimed_blocks = reclaimed_blocks.saturating_add(size);
            for dev in &mut self.devices[..self.device_count] {
                if dev.device_id == primary {
                    dev.used_blocks = dev.used_blocks.saturating_sub(size);
                    break;
                }
            }
        }
        Ok(reclaimed_blocks)
    }
}
