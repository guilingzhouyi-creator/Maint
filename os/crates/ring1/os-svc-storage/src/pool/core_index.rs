//! Whitelisted Ring 1 `alloc-bridge` integration reusing host `maint-primitives` and
//! `maint-data-core` (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, strictly gated behind
//! `feature = "alloc-bridge"` so bare-metal `--no-default-features` stays dependency-free).
//!
//! - [`OidFuseFilter`]: `maint_primitives::BinaryFuse8` zero-false-negative OID negative prefilter.
//! - [`ExtentEytzingerMap`]: `maint_primitives::EytzingerIndex` branchless BFS sorted extent lookup.
//! - [`Mfr1WalCodec`]: `maint_data_core::framing` (`MFR1` + Castagnoli CRC32C) torn-tail recovery.
//! - [`StorageSchemaUpcaster`]: `maint_data_core::upcast::CoreUpcasterChain` metadata migration.

#[cfg(feature = "alloc-bridge")]
mod bridge_impl {
    use alloc::vec::Vec;

    use maint_data_core::DataCoreError;
    use maint_data_core::framing::{
        DecodedFrameRef, FramedRecoveryResult, FramedScanSummary, decode_framed_records_recovering,
        encode_framed_record_core, for_each_framed_record_recovering,
    };
    use maint_data_core::upcast::{
        CoreSchemaUpcaster, CoreUpcasterChain, UpcastOutcome, VersionedEnvelope,
    };
    use maint_primitives::{BinaryFuse8, EytzingerIndex};
    use os_abi::error::KernelErrorCode;
    use os_abi::native_bus::ObjectId;

    /// Compact `BinaryFuse8` negative-lookup filter over content-addressed object IDs (`~9 bits/key`).
    /// Guarantees zero false negatives for every indexed `ObjectId`.
    #[derive(Debug, Clone)]
    pub struct OidFuseFilter {
        filter: Option<BinaryFuse8>,
    }

    #[inline(always)]
    const fn fold_oid_key(oid: ObjectId) -> u64 {
        let lo = oid.0 as u64;
        let hi = (oid.0 >> 64) as u64;
        lo ^ hi.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(27)
    }

    impl OidFuseFilter {
        /// Build a static `BinaryFuse8` prefilter from live object IDs (empty slice -> always `false`).
        pub fn build(oids: &[ObjectId]) -> Result<Self, KernelErrorCode> {
            if oids.is_empty() {
                return Ok(Self { filter: None });
            }
            let mut keys: Vec<u64> = oids.iter().map(|&id| fold_oid_key(id)).collect();
            keys.sort_unstable();
            keys.dedup();
            let filter =
                BinaryFuse8::build_from_unique(&keys).ok_or(KernelErrorCode::QuotaExceeded)?;
            Ok(Self {
                filter: Some(filter),
            })
        }

        #[inline]
        #[must_use]
        pub fn may_contain(&self, oid: ObjectId) -> bool {
            let k = fold_oid_key(oid);
            self.filter.as_ref().is_some_and(|f| f.contains(k))
        }

        #[inline]
        #[must_use]
        pub fn heap_bytes(&self) -> usize {
            self.filter.as_ref().map_or(0, BinaryFuse8::heap_bytes)
        }
    }

    /// One physical extent mapped at a sorted logical block address (`start_lba`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MappedExtent {
        pub start_lba: u64,
        pub block_count: u32,
        pub device_id: u16,
        pub extent_slot: u16,
    }

    /// Cache-friendly branchless Eytzinger-layout sorted extent index over `maint_primitives::EytzingerIndex`.
    #[derive(Debug, Clone)]
    pub struct ExtentEytzingerMap {
        extents: Vec<MappedExtent>,
        index: EytzingerIndex<u64>,
    }

    impl ExtentEytzingerMap {
        /// Build an `EytzingerIndex` from unsorted extents (deduplicates/sorts by `start_lba`).
        #[must_use]
        pub fn from_extents(mut extents: Vec<MappedExtent>) -> Self {
            extents.sort_unstable_by_key(|e| e.start_lba);
            extents.dedup_by_key(|e| e.start_lba);
            let keys: Vec<u64> = extents.iter().map(|e| e.start_lba).collect();
            let index = EytzingerIndex::from_sorted(&keys);
            Self { extents, index }
        }

        #[inline]
        #[must_use]
        pub fn len(&self) -> usize {
            self.extents.len()
        }

        #[inline]
        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.extents.is_empty()
        }

        /// Exact branchless lookup by `start_lba`.
        #[inline]
        #[must_use]
        pub fn get_exact(&self, start_lba: u64) -> Option<MappedExtent> {
            let orig = self.index.find_orig_index(start_lba)?;
            self.extents.get(orig).copied()
        }

        /// Find the extent containing `lba` (`start_lba <= lba < start_lba + block_count`).
        #[inline]
        #[must_use]
        pub fn find_covering(&self, lba: u64) -> Option<MappedExtent> {
            let cand_idx = match self.index.lower_bound_orig_index(lba) {
                Some(i) => {
                    if self.extents[i].start_lba == lba {
                        i
                    } else {
                        i.checked_sub(1)?
                    }
                }
                None => self.extents.len().checked_sub(1)?,
            };
            let ext = self.extents[cand_idx];
            let end = ext.start_lba.saturating_add(u64::from(ext.block_count));
            if lba >= ext.start_lba && lba < end {
                Some(ext)
            } else {
                None
            }
        }
    }

    /// `MFR1` CRC32C-framed write-ahead log codec delegating to `maint_data_core::framing`.
    pub struct Mfr1WalCodec;

    impl Mfr1WalCodec {
        pub fn append_frame(
            stream: &mut Vec<u8>,
            schema_version: u16,
            flags: u16,
            payload: &[u8],
        ) -> Result<usize, DataCoreError> {
            let encoded = encode_framed_record_core(schema_version, flags, payload)?;
            let n = encoded.len();
            stream.extend_from_slice(&encoded);
            Ok(n)
        }

        #[must_use]
        pub fn recover_all(bytes: &[u8]) -> FramedRecoveryResult {
            decode_framed_records_recovering(bytes)
        }

        pub fn scan_recovering<'a, F>(bytes: &'a [u8], on_frame: F) -> FramedScanSummary
        where
            F: FnMut(DecodedFrameRef<'a>),
        {
            for_each_framed_record_recovering(bytes, on_frame)
        }
    }

    /// Thin wrapper over `maint_data_core::upcast::CoreUpcasterChain` for versioned storage envelopes.
    #[derive(Default)]
    pub struct StorageSchemaUpcaster {
        chain: CoreUpcasterChain,
    }

    impl StorageSchemaUpcaster {
        #[must_use]
        pub fn new() -> Self {
            Self {
                chain: CoreUpcasterChain::new(),
            }
        }

        pub fn register<U: CoreSchemaUpcaster + 'static>(
            &mut self,
            upcaster: U,
        ) -> Result<(), DataCoreError> {
            self.chain.register(upcaster)
        }

        pub fn upcast_to(
            &self,
            envelope: VersionedEnvelope,
            target_version: u32,
        ) -> Result<UpcastOutcome, DataCoreError> {
            self.chain.upcast_to(envelope, target_version)
        }
    }
}
#[cfg(feature = "alloc-bridge")]
pub use bridge_impl::*;

// ── Consolidated Submodule: `recovery` ─────────────────────────────────────
/// Power-loss CoW commit-log replay and disk disconnect/reconnect delta-resync logic
/// for [`crate::storage_pool::NativeStoragePool`].
pub mod recovery {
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
}

// ── Consolidated Submodule: `extent_record` ─────────────────────────────────────
/// Multi-extent bitmap block allocator and CRC32C-sealed on-disk extent manifest
/// codec (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap, 0 B `.data`, `<= 450` lines).
pub mod extent_record {
    use os_abi::codec::{crc32c_abi, read_u32_le, read_u64_le, write_bytes};
    use os_abi::error::KernelErrorCode;

    /// 4 KiB allocation unit (`8 × 512 B` sectors).
    pub const EXTENT_BLOCK_BYTES: usize = 4_096;
    pub const EXTENT_BLOCK_SECTORS: u64 = 8;
    /// Maximum extents tracked per multi-extent object (`16` extents -> multi-MiB runs).
    pub const EXTENT_POOL_MAX_EXTENTS: usize = 16;
    /// On-disk multi-extent manifest record magic (`"GMX3"`).
    pub(crate) const EXTENT_MANIFEST_MAGIC: u32 = 0x474D_5833;
    pub(crate) const EXTENT_MANIFEST_BYTES: usize = 352;
    /// Manifest flag indicating a CoW soft-delete tombstone record.
    pub const EXTENT_FLAG_TOMBSTONE: u16 = 1 << 0;

    /// Fixed-capacity `u64` bitmap block allocator (`WORDS × 64` 4 KiB blocks, 0 heap, 0 B `.data`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BlockBitmapAllocator<const WORDS: usize = 16> {
        words: [u64; WORDS],
        total_blocks: usize,
        next_free_word_hint: usize,
    }

    impl<const WORDS: usize> BlockBitmapAllocator<WORDS> {
        pub const ZERO: Self = Self {
            words: [0; WORDS],
            total_blocks: 0,
            next_free_word_hint: 0,
        };

        pub fn init(&mut self, total_blocks: usize) {
            self.words = [0; WORDS];
            self.total_blocks = total_blocks.min(WORDS * 64);
            self.next_free_word_hint = 0;
        }

        #[inline(always)]
        #[must_use]
        pub const fn capacity_blocks(&self) -> usize {
            self.total_blocks
        }

        #[must_use]
        pub fn used_blocks(&self) -> usize {
            let mut used = 0usize;
            for &w in &self.words {
                used += w.count_ones() as usize;
            }
            used
        }

        #[inline(always)]
        fn is_set(&self, idx: usize) -> bool {
            idx < self.total_blocks && (self.words[idx >> 6] & (1u64 << (idx & 63))) != 0
        }

        #[inline(always)]
        fn set(&mut self, idx: usize, val: bool) {
            if idx < self.total_blocks {
                if val {
                    self.words[idx >> 6] |= 1u64 << (idx & 63);
                } else {
                    self.words[idx >> 6] &= !(1u64 << (idx & 63));
                }
            }
        }

        /// Allocate `count` contiguous 4 KiB blocks; fast-paths `count == 1` via `next_free_word_hint`.
        pub fn alloc_contiguous(&mut self, count: usize) -> Option<usize> {
            if count == 0 || count > self.total_blocks {
                return None;
            }
            if count == 1 && WORDS > 0 {
                let start_w = self.next_free_word_hint % WORDS;
                for step in 0..WORDS {
                    let w = (start_w + step) % WORDS;
                    let base = w * 64;
                    if base >= self.total_blocks {
                        continue;
                    }
                    let rem = (self.total_blocks - base).min(64);
                    let valid = if rem == 64 {
                        u64::MAX
                    } else {
                        (1u64 << rem) - 1
                    };
                    let free = (!self.words[w]) & valid;
                    if free != 0 {
                        let bit = free.trailing_zeros() as usize;
                        let idx = base + bit;
                        self.words[w] |= 1u64 << bit;
                        self.next_free_word_hint = w;
                        return Some(idx);
                    }
                }
                return None;
            }
            let (mut run_start, mut run_len) = (0usize, 0usize);
            for idx in 0..self.total_blocks {
                if !self.is_set(idx) {
                    if run_len == 0 {
                        run_start = idx;
                    }
                    run_len += 1;
                    if run_len == count {
                        for b in run_start..run_start + count {
                            self.set(b, true);
                        }
                        self.next_free_word_hint = (run_start + count).min(self.total_blocks) >> 6;
                        return Some(run_start);
                    }
                } else {
                    run_len = 0;
                }
            }
            None
        }

        /// Mark an explicit `[start..start+count)` extent as allocated (used during crash recovery).
        pub fn mark_allocated(&mut self, start: usize, count: usize) {
            for b in start..start.saturating_add(count).min(self.total_blocks) {
                self.set(b, true);
            }
        }

        /// Free `[start..start+count)` blocks back to the bitmap allocator.
        pub fn free_extent(&mut self, start: usize, count: usize) {
            for b in start..start.saturating_add(count).min(self.total_blocks) {
                self.set(b, false);
            }
            if count > 0 {
                self.next_free_word_hint = self.next_free_word_hint.min(start >> 6);
            }
        }
    }

    /// One contiguous on-disk extent (`start_lba`, `sector_count`, `byte_len`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ExtentDesc {
        pub start_lba: u64,
        pub sector_count: u32,
        pub byte_len: u32,
    }

    impl ExtentDesc {
        pub const ZERO: Self = Self {
            start_lba: 0,
            sector_count: 0,
            byte_len: 0,
        };
    }

    /// Hash-chained, CRC32C-sealed on-disk multi-extent object or tombstone record (`352 B`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ExtentManifestRecord {
        pub magic: u32,
        pub slot_index: u32,
        pub pool_uuid: u64,
        pub gen_epoch: u64,
        pub object_id: u64,
        pub total_bytes: u64,
        pub prev_crc32c: u32,
        pub extent_count: u16,
        pub flags: u16,
        pub content_sha256: [u8; 32],
        pub extents: [ExtentDesc; EXTENT_POOL_MAX_EXTENTS],
        pub crc32c: u32,
    }

    impl ExtentManifestRecord {
        pub const ZERO: Self = Self {
            magic: 0,
            slot_index: 0,
            pool_uuid: 0,
            gen_epoch: 0,
            object_id: 0,
            total_bytes: 0,
            prev_crc32c: 0,
            extent_count: 0,
            flags: 0,
            content_sha256: [0; 32],
            extents: [ExtentDesc::ZERO; EXTENT_POOL_MAX_EXTENTS],
            crc32c: 0,
        };

        #[must_use]
        pub fn seal_bytes(&self) -> [u8; EXTENT_MANIFEST_BYTES] {
            let mut out = [0u8; EXTENT_MANIFEST_BYTES];
            let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
            let _ = write_bytes(&mut out, 4, &self.slot_index.to_le_bytes());
            let _ = write_bytes(&mut out, 8, &self.pool_uuid.to_le_bytes());
            let _ = write_bytes(&mut out, 16, &self.gen_epoch.to_le_bytes());
            let _ = write_bytes(&mut out, 24, &self.object_id.to_le_bytes());
            let _ = write_bytes(&mut out, 32, &self.total_bytes.to_le_bytes());
            let _ = write_bytes(&mut out, 40, &self.prev_crc32c.to_le_bytes());
            let _ = write_bytes(&mut out, 44, &self.extent_count.to_le_bytes());
            let _ = write_bytes(&mut out, 46, &self.flags.to_le_bytes());
            let _ = write_bytes(&mut out, 48, &self.content_sha256);
            for (i, ext) in self.extents.iter().enumerate() {
                let base = 80 + i * 16;
                let _ = write_bytes(&mut out, base, &ext.start_lba.to_le_bytes());
                let _ = write_bytes(&mut out, base + 8, &ext.sector_count.to_le_bytes());
                let _ = write_bytes(&mut out, base + 12, &ext.byte_len.to_le_bytes());
            }
            let crc = crc32c_abi(&out[..348]);
            let _ = write_bytes(&mut out, 348, &crc.to_le_bytes());
            out
        }

        pub fn decode_and_verify(
            raw: &[u8; EXTENT_MANIFEST_BYTES],
        ) -> Result<Self, KernelErrorCode> {
            let stored_crc = read_u32_le(raw, 348);
            if crc32c_abi(&raw[..348]) != stored_crc {
                return Err(KernelErrorCode::InvalidCrc);
            }
            let magic = read_u32_le(raw, 0);
            if magic != EXTENT_MANIFEST_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            let ext_n = u16::from_le_bytes([raw[44], raw[45]]);
            if usize::from(ext_n) > EXTENT_POOL_MAX_EXTENTS {
                return Err(KernelErrorCode::InvalidField);
            }
            let mut sha = [0u8; 32];
            sha.copy_from_slice(&raw[48..80]);
            let mut extents = [ExtentDesc::ZERO; EXTENT_POOL_MAX_EXTENTS];
            for (i, ext) in extents.iter_mut().enumerate() {
                let base = 80 + i * 16;
                *ext = ExtentDesc {
                    start_lba: read_u64_le(raw, base),
                    sector_count: read_u32_le(raw, base + 8),
                    byte_len: read_u32_le(raw, base + 12),
                };
            }
            Ok(Self {
                magic,
                slot_index: read_u32_le(raw, 4),
                pool_uuid: read_u64_le(raw, 8),
                gen_epoch: read_u64_le(raw, 16),
                object_id: read_u64_le(raw, 24),
                total_bytes: read_u64_le(raw, 32),
                prev_crc32c: read_u32_le(raw, 40),
                extent_count: ext_n,
                flags: u16::from_le_bytes([raw[46], raw[47]]),
                content_sha256: sha,
                extents,
                crc32c: stored_crc,
            })
        }
    }
}
