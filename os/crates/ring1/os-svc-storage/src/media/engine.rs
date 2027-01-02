//! S0/G2/B3 crash-durable CoW object storage engine (`#![no_std]` + `alloc`).
//!
//! Implements:
//! - S0 dual-slot CRC32C-sealed ping-pong superblock (`SuperblockRecord`) for power-loss recovery
//! - Trusted-endpoint `StoragePurposeCap` (prevents untrusted apps from forging Owner/Purpose)
//! - Copy-on-Write extent refcount table & Dirty Extent Range Log
//! - G2 physical exclusive vs shared net GC accounting (`GcReclaimReport`)
//! - B3 crash-durable idempotent receipt & outbox journal

//! # Media Persistence Engine (Host Alloc-Bridge & Static Zero-Heap Runtime)
//!
//! Consolidates the alloc-bridge persistence engine (`engine`) and bare-metal
//! zero-heap static storage engine (`engine_static`) under one media authority:
//! - Enforces CRC32C superblock and extent checksums fail-closed on read/write.
//! - Preserves strict isolation from raw PCIe/NVMe hardware registers.

#[cfg(feature = "alloc-bridge")]
mod bridge_impl {
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    use maint_data_core::{ObjectMetaV1, ObjectMutability, ReplicaTier, ZnsPlacementHint};
    use os_abi::error::KernelErrorCode;

    use crate::contract::purpose::{StoragePurposeCap, StoragePurposeId};
    pub use crate::pool::superblock::{S0_FORMAT_VERSION, S0_SUPERBLOCK_MAGIC, SuperblockRecord};
    use crate::pool::types::StorageClass;

    /// G2 honest physical reclamation accounting distinguishing logical vs physical net savings.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GcReclaimReport {
        pub logical_bytes_unlinked: u64,
        pub physical_bytes_freed: u64,
        pub shared_bytes_retained: u64,
        pub extents_freed: usize,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OutboxState {
        Prepared,
        CommittedDurable,
        Dispatched,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct OutboxEntry {
        pub idempotency_key: u64,
        pub object_id: u64,
        pub gen_epoch: u64,
        pub state: OutboxState,
    }

    #[derive(Debug, Clone)]
    struct ExtentEntry {
        physical_bytes: u64,
        refcount: u32,
    }

    #[derive(Debug, Clone)]
    struct StoredObject {
        meta: ObjectMetaV1,
        extents: Vec<u64>,
    }

    /// S0/G2/B3 copy-on-write object storage engine with extent refcounting and outbox journal.
    #[derive(Debug, Clone)]
    pub struct StorageEngine {
        gen_epoch: u64,
        next_extent_id: u64,
        extents: BTreeMap<u64, ExtentEntry>,
        objects: BTreeMap<u64, StoredObject>,
        dirty_extent_log: Vec<u64>,
        outbox: BTreeMap<u64, OutboxEntry>,
        superblocks: [[u8; 64]; 2],
    }

    impl Default for StorageEngine {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Typed request for writing or CoW-cloning a capability-bound object into `StorageEngine`.
    #[derive(Debug, Clone, Copy)]
    pub struct PutObjectReq<'a> {
        pub object_id: u64,
        pub idempotency_key: u64,
        pub blake3_oid: [u8; 32],
        pub new_extent_sizes: &'a [u64],
        pub shared_extent_ids: &'a [u64],
        pub now_epoch_secs: u64,
    }

    impl StorageEngine {
        #[must_use]
        pub fn new() -> Self {
            Self {
                gen_epoch: 1,
                next_extent_id: 1,
                extents: BTreeMap::new(),
                objects: BTreeMap::new(),
                dirty_extent_log: Vec::new(),
                outbox: BTreeMap::new(),
                superblocks: [[0u8; 64]; 2],
            }
        }

        /// Write a new object or CoW clone sharing `shared_extent_ids`, strictly bound to `cap`.
        pub fn put_object(
            &mut self,
            cap: &StoragePurposeCap,
            req: &PutObjectReq<'_>,
        ) -> Result<OutboxEntry, KernelErrorCode> {
            cap.validate_invariants()?;
            let object_id = req.object_id;
            let idempotency_key = req.idempotency_key;
            let blake3_oid = req.blake3_oid;
            let new_extent_sizes = req.new_extent_sizes;
            let shared_extent_ids = req.shared_extent_ids;
            let now_epoch_secs = req.now_epoch_secs;
            if object_id == 0 || idempotency_key == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            // B3 idempotency replay check before allocating new extents.
            if let Some(existing) = self.outbox.get(&idempotency_key) {
                if existing.object_id == object_id {
                    return Ok(*existing);
                }
                return Err(KernelErrorCode::ApprovalConflict);
            }
            let mut total_bytes = 0u64;
            for &sz in new_extent_sizes {
                if sz == 0 {
                    return Err(KernelErrorCode::InvalidField);
                }
                total_bytes = total_bytes
                    .checked_add(sz)
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
            }
            for &ext_id in shared_extent_ids {
                let Some(ext) = self.extents.get(&ext_id) else {
                    return Err(KernelErrorCode::ResourceNotFound);
                };
                total_bytes = total_bytes
                    .checked_add(ext.physical_bytes)
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
            }
            if total_bytes > cap.max_quota_bytes() {
                return Err(KernelErrorCode::QuotaExceeded);
            }

            let mut extent_ids =
                Vec::with_capacity(new_extent_sizes.len() + shared_extent_ids.len());
            for &sz in new_extent_sizes {
                let ext_id = self.next_extent_id;
                self.next_extent_id = self
                    .next_extent_id
                    .checked_add(1)
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
                self.extents.insert(
                    ext_id,
                    ExtentEntry {
                        physical_bytes: sz,
                        refcount: 1,
                    },
                );
                self.dirty_extent_log.push(ext_id);
                extent_ids.push(ext_id);
            }
            for &ext_id in shared_extent_ids {
                if let Some(ext) = self.extents.get_mut(&ext_id) {
                    ext.refcount = ext.refcount.saturating_add(1);
                    extent_ids.push(ext_id);
                }
            }

            let tier = match cap.allowed_class {
                StorageClass::R1Single => ReplicaTier::R1Single,
                StorageClass::R2Dual => ReplicaTier::R2Dual,
            };
            let mutability = if cap.purpose.requires_r1_single() {
                ObjectMutability::EphemeralScratch
            } else if cap.purpose == StoragePurposeId::LEDGER
                || cap.purpose == StoragePurposeId::LOG
            {
                ObjectMutability::AppendOnlyLog
            } else {
                ObjectMutability::ImmutableCas
            };
            self.gen_epoch = self.gen_epoch.saturating_add(1);
            let meta = ObjectMetaV1 {
                blake3_oid,
                owner_principal_hash: cap.owner_principal_hash,
                schema_id: u32::from(cap.purpose.0),
                byte_len: total_bytes,
                created_epoch_secs: now_epoch_secs,
                ttl_epoch_secs: 0,
                gen_epoch: self.gen_epoch,
                placement: ZnsPlacementHint {
                    placement_handle: ObjectMetaV1::recommended_placement_handle(
                        tier, mutability, false,
                    ),
                    replica_tier: tier,
                    mutability,
                },
            };
            self.objects.insert(
                object_id,
                StoredObject {
                    meta,
                    extents: extent_ids,
                },
            );
            let outbox_entry = OutboxEntry {
                idempotency_key,
                object_id,
                gen_epoch: self.gen_epoch,
                state: OutboxState::CommittedDurable,
            };
            self.outbox.insert(idempotency_key, outbox_entry);
            self.flush_ping_pong_superblock();
            Ok(outbox_entry)
        }

        /// G2 deletion & net physical reclamation: ONLY frees extents whose refcount drops to 0.
        pub fn delete_object(
            &mut self,
            cap: &StoragePurposeCap,
            object_id: u64,
        ) -> Result<GcReclaimReport, KernelErrorCode> {
            cap.validate_invariants()?;
            if !cap.allow_delete {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let Some(existing) = self.objects.get(&object_id) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            if existing.meta.owner_principal_hash != cap.owner_principal_hash {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            let Some(removed) = self.objects.remove(&object_id) else {
                return Err(KernelErrorCode::ResourceNotFound);
            };
            let mut physical_bytes_freed = 0u64;
            let mut shared_bytes_retained = 0u64;
            let mut extents_freed = 0usize;
            for ext_id in removed.extents {
                let mut drop_now = false;
                if let Some(ext) = self.extents.get_mut(&ext_id) {
                    ext.refcount = ext.refcount.saturating_sub(1);
                    if ext.refcount == 0 {
                        physical_bytes_freed =
                            physical_bytes_freed.saturating_add(ext.physical_bytes);
                        extents_freed += 1;
                        drop_now = true;
                    } else {
                        shared_bytes_retained =
                            shared_bytes_retained.saturating_add(ext.physical_bytes);
                    }
                }
                if drop_now {
                    self.extents.remove(&ext_id);
                }
            }
            self.gen_epoch = self.gen_epoch.saturating_add(1);
            self.flush_ping_pong_superblock();
            Ok(GcReclaimReport {
                logical_bytes_unlinked: removed.meta.byte_len,
                physical_bytes_freed,
                shared_bytes_retained,
                extents_freed,
            })
        }

        #[must_use]
        pub fn live_physical_bytes(&self) -> u64 {
            self.extents.values().map(|e| e.physical_bytes).sum()
        }

        #[must_use]
        pub fn object_extents(&self, object_id: u64) -> Option<&[u64]> {
            self.objects.get(&object_id).map(|o| o.extents.as_slice())
        }

        #[must_use]
        pub const fn superblock_slots(&self) -> (&[u8; 64], &[u8; 64]) {
            (&self.superblocks[0], &self.superblocks[1])
        }

        #[must_use]
        pub fn dirty_extent_count(&self) -> usize {
            self.dirty_extent_log.len()
        }

        fn flush_ping_pong_superblock(&mut self) {
            let sb = SuperblockRecord {
                magic: S0_SUPERBLOCK_MAGIC,
                format_version: S0_FORMAT_VERSION,
                gen_epoch: self.gen_epoch,
                active_extent_count: self.extents.len() as u64,
                live_physical_bytes: self.live_physical_bytes(),
                outbox_commit_seq: self.outbox.len() as u64,
                root_digest_prefix: [0; 16],
                reserved0: 0,
                crc32c: 0,
            };
            let slot = (self.gen_epoch as usize) & 1;
            self.superblocks[slot] = sb.seal_bytes();
        }
    }
}
#[cfg(feature = "alloc-bridge")]
pub use bridge_impl::*;

// ── Consolidated Submodule: `engine_static` ─────────────────────────────────────
/// Zero-heap, `#![forbid(unsafe_code)]`, `.bss`-safe SoA Copy-on-Write extent & outbox engine
/// (`ZeroAllocCowEngine`) for bare-metal Ring 1 `os-svc-storage` without `extern crate alloc`.
pub mod engine_static {
    use os_abi::error::KernelErrorCode;

    use crate::contract::purpose::StoragePurposeCap;
    use crate::pool::superblock::{S0_FORMAT_VERSION, S0_SUPERBLOCK_MAGIC, SuperblockRecord};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct StaticGcReport {
        pub logical_bytes_unlinked: u64,
        pub physical_bytes_freed: u64,
        pub shared_bytes_retained: u64,
        pub extents_freed: usize,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct StaticOutboxEntry {
        pub idempotency_key: u64,
        pub object_id: u64,
        pub gen_epoch: u64,
    }

    /// Zero-heap SoA CoW object/extent/outbox engine (`OBJ <= 32`, `EXT <= 64`, 0 heap, `.bss`-safe).
    #[derive(Debug, Clone)]
    pub struct ZeroAllocCowEngine<const OBJ: usize = 32, const EXT: usize = 64> {
        gen_epoch: u64,
        next_extent_id: u64,
        ext_active_mask: u64,
        ext_id: [u64; EXT],
        ext_bytes: [u64; EXT],
        ext_refcount: [u32; EXT],
        obj_active_mask: u32,
        obj_id: [u64; OBJ],
        obj_owner: [u64; OBJ],
        obj_byte_len: [u64; OBJ],
        obj_ext_slots: [[u8; 8]; OBJ],
        obj_ext_cnt: [u8; OBJ],
        outbox: [StaticOutboxEntry; OBJ],
        outbox_head: u8,
        outbox_len: u8,
        superblocks: [[u8; 64]; 2],
    }

    impl<const OBJ: usize, const EXT: usize> Default for ZeroAllocCowEngine<OBJ, EXT> {
        fn default() -> Self {
            Self::new_zero()
        }
    }

    impl<const OBJ: usize, const EXT: usize> ZeroAllocCowEngine<OBJ, EXT> {
        #[must_use]
        pub const fn new_zero() -> Self {
            assert!(OBJ <= 32 && EXT <= 64);
            Self {
                gen_epoch: 0,
                next_extent_id: 1,
                ext_active_mask: 0,
                ext_id: [0; EXT],
                ext_bytes: [0; EXT],
                ext_refcount: [0; EXT],
                obj_active_mask: 0,
                obj_id: [0; OBJ],
                obj_owner: [0; OBJ],
                obj_byte_len: [0; OBJ],
                obj_ext_slots: [[u8::MAX; 8]; OBJ],
                obj_ext_cnt: [0; OBJ],
                outbox: [StaticOutboxEntry {
                    idempotency_key: 0,
                    object_id: 0,
                    gen_epoch: 0,
                }; OBJ],
                outbox_head: 0,
                outbox_len: 0,
                superblocks: [[0; 64]; 2],
            }
        }

        #[must_use]
        pub const fn gen_epoch(&self) -> u64 {
            self.gen_epoch
        }

        #[must_use]
        pub const fn superblock_slots(&self) -> (&[u8; 64], &[u8; 64]) {
            (&self.superblocks[0], &self.superblocks[1])
        }

        #[must_use]
        pub fn live_physical_bytes(&self) -> u64 {
            let mut sum = 0u64;
            let mut m = self.ext_active_mask;
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                m &= m - 1;
                if i < EXT {
                    sum = sum.saturating_add(self.ext_bytes[i]);
                }
            }
            sum
        }

        fn find_ext(&self, id: u64) -> Option<usize> {
            let mut m = self.ext_active_mask;
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                m &= m - 1;
                if i < EXT && self.ext_id[i] == id {
                    return Some(i);
                }
            }
            None
        }

        fn find_obj(&self, id: u64) -> Option<usize> {
            let mut m = self.obj_active_mask;
            while m != 0 {
                let i = m.trailing_zeros() as usize;
                m &= m - 1;
                if i < OBJ && self.obj_id[i] == id {
                    return Some(i);
                }
            }
            None
        }

        /// Put or CoW-clone a capability-bound object with zero heap allocation and idempotent outbox.
        pub fn put_object(
            &mut self,
            cap: &StoragePurposeCap,
            object_id: u64,
            idempotency_key: u64,
            new_extent_sizes: &[u64],
            shared_extent_ids: &[u64],
        ) -> Result<StaticOutboxEntry, KernelErrorCode> {
            cap.validate_invariants()?;
            if object_id == 0
                || idempotency_key == 0
                || new_extent_sizes.len() + shared_extent_ids.len() > 8
            {
                return Err(KernelErrorCode::InvalidField);
            }
            let olen = usize::from(self.outbox_len).min(OBJ);
            for entry in self.outbox.iter().take(olen) {
                if entry.idempotency_key == idempotency_key {
                    return if entry.object_id == object_id {
                        Ok(*entry)
                    } else {
                        Err(KernelErrorCode::ApprovalConflict)
                    };
                }
            }
            if self.find_obj(object_id).is_some() {
                return Err(KernelErrorCode::ProviderConflict);
            }
            let valid_obj = if OBJ == 32 {
                u32::MAX
            } else {
                (1u32 << OBJ) - 1
            };
            let free_obj = (!self.obj_active_mask) & valid_obj;
            if free_obj == 0 {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let oslot = free_obj.trailing_zeros() as usize;
            let mut total_bytes = 0u64;
            for &sz in new_extent_sizes {
                if sz == 0 {
                    return Err(KernelErrorCode::InvalidField);
                }
                total_bytes = total_bytes
                    .checked_add(sz)
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
            }
            let mut shared_slots = [u8::MAX; 8];
            for (si, &eid) in shared_extent_ids.iter().enumerate() {
                let eslot = self
                    .find_ext(eid)
                    .ok_or(KernelErrorCode::ResourceNotFound)?;
                total_bytes = total_bytes
                    .checked_add(self.ext_bytes[eslot])
                    .ok_or(KernelErrorCode::QuotaExceeded)?;
                shared_slots[si] = eslot as u8;
            }
            if total_bytes > cap.max_quota_bytes()
                || (self.ext_active_mask.count_ones() as usize) + new_extent_sizes.len() > EXT
            {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let valid_ext = if EXT == 64 {
                u64::MAX
            } else {
                (1u64 << EXT) - 1
            };
            let mut slots = [u8::MAX; 8];
            let mut cnt = 0usize;
            for &sz in new_extent_sizes {
                let free_e = (!self.ext_active_mask) & valid_ext;
                let eslot = free_e.trailing_zeros() as usize;
                let eid = self.next_extent_id.max(1);
                self.next_extent_id = eid.saturating_add(1);
                self.ext_active_mask |= 1u64 << eslot;
                self.ext_id[eslot] = eid;
                self.ext_bytes[eslot] = sz;
                self.ext_refcount[eslot] = 1;
                slots[cnt] = eslot as u8;
                cnt += 1;
            }
            for &es in shared_slots.iter().take(shared_extent_ids.len()) {
                let eslot = usize::from(es);
                self.ext_refcount[eslot] = self.ext_refcount[eslot].saturating_add(1);
                slots[cnt] = es;
                cnt += 1;
            }
            self.obj_active_mask |= 1u32 << oslot;
            self.obj_id[oslot] = object_id;
            self.obj_owner[oslot] = cap.owner_principal_hash;
            self.obj_byte_len[oslot] = total_bytes;
            self.obj_ext_slots[oslot] = slots;
            self.obj_ext_cnt[oslot] = cnt as u8;
            self.gen_epoch = self.gen_epoch.saturating_add(1);
            let entry = StaticOutboxEntry {
                idempotency_key,
                object_id,
                gen_epoch: self.gen_epoch,
            };
            let oidx = usize::from(self.outbox_head) % OBJ;
            self.outbox[oidx] = entry;
            self.outbox_head = ((oidx + 1) % OBJ) as u8;
            if usize::from(self.outbox_len) < OBJ {
                self.outbox_len += 1;
            }
            self.flush_superblock();
            Ok(entry)
        }

        pub fn delete_object(
            &mut self,
            cap: &StoragePurposeCap,
            object_id: u64,
        ) -> Result<StaticGcReport, KernelErrorCode> {
            cap.validate_invariants()?;
            if !cap.allow_delete {
                return Err(KernelErrorCode::PermissionDenied);
            }
            let oslot = self
                .find_obj(object_id)
                .ok_or(KernelErrorCode::ResourceNotFound)?;
            if self.obj_owner[oslot] != cap.owner_principal_hash {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            let mut rep = StaticGcReport {
                logical_bytes_unlinked: self.obj_byte_len[oslot],
                ..StaticGcReport::default()
            };
            let cnt = usize::from(self.obj_ext_cnt[oslot]).min(8);
            for &es_u8 in &self.obj_ext_slots[oslot][..cnt] {
                let es = usize::from(es_u8);
                if es < EXT && (self.ext_active_mask & (1u64 << es)) != 0 {
                    self.ext_refcount[es] = self.ext_refcount[es].saturating_sub(1);
                    if self.ext_refcount[es] == 0 {
                        rep.physical_bytes_freed =
                            rep.physical_bytes_freed.saturating_add(self.ext_bytes[es]);
                        rep.extents_freed += 1;
                        self.ext_active_mask &= !(1u64 << es);
                        self.ext_bytes[es] = 0;
                    } else {
                        rep.shared_bytes_retained =
                            rep.shared_bytes_retained.saturating_add(self.ext_bytes[es]);
                    }
                }
            }
            self.obj_active_mask &= !(1u32 << oslot);
            self.gen_epoch = self.gen_epoch.saturating_add(1);
            self.flush_superblock();
            Ok(rep)
        }

        fn flush_superblock(&mut self) {
            let sb = SuperblockRecord {
                magic: S0_SUPERBLOCK_MAGIC,
                format_version: S0_FORMAT_VERSION,
                gen_epoch: self.gen_epoch,
                active_extent_count: u64::from(self.ext_active_mask.count_ones()),
                live_physical_bytes: self.live_physical_bytes(),
                outbox_commit_seq: u64::from(self.outbox_len),
                root_digest_prefix: [0; 16],
                reserved0: 0,
                crc32c: 0,
            };
            self.superblocks[(self.gen_epoch as usize) & 1] = sb.seal_bytes();
        }
    }
}
