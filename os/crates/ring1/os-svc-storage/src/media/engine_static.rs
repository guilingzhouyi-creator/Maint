//! Zero-heap, `#![forbid(unsafe_code)]`, `.bss`-safe SoA Copy-on-Write extent & outbox engine
//! (`ZeroAllocCowEngine`) for bare-metal Ring 1 `os-svc-storage` without `extern crate alloc`.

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
