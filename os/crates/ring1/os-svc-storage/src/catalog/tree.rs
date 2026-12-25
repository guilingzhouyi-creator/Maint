//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-`.data` hierarchical collection &
//! object catalog tree (`CatalogTreeIndex<CAP>`, `CAP <= 128`) with O(1) bitmap allocation,
//! cursor pagination, iterative tree-size aggregation, and reversible quarantine tombstones.

use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::{
    STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT, StorageDirEntry, StorageEntryKind,
};

/// Canonical root collection identifier inside every [`CatalogTreeIndex`].
pub const CATALOG_ROOT_ENTRY_ID: u64 = 1;

/// Recursive subtree byte & entry count summary returned by [`CatalogTreeIndex::size_tree_for`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CatalogTreeSizeSummary {
    pub root_id: u64,
    pub total_entries: u32,
    pub collection_count: u32,
    pub object_count: u32,
    pub quarantined_count: u32,
    pub logical_bytes: u64,
    pub exclusive_physical_bytes: u64,
    pub shared_snapshot_bytes: u64,
}

/// Validate a single collection/object display name (forbids path traversal, slashes, C0/DEL).
#[cfg_attr(target_os = "none", inline(never))]
pub fn validate_entry_name(name: &str) -> Result<(), KernelErrorCode> {
    if name.is_empty() || name.len() > 43 || name == "." || name == ".." {
        return Err(KernelErrorCode::InvalidUri);
    }
    for b in name.bytes() {
        if b < 0x20 || b == 0x7F || b == b'/' || b == b'\\' || b == b':' {
            return Err(KernelErrorCode::InvalidUri);
        }
    }
    Ok(())
}

/// Fixed-capacity bitmap-indexed hierarchical catalog tree (`1 <= CAP <= 128`, `.bss` safe).
#[derive(Debug, Clone)]
pub struct CatalogTreeIndex<const CAP: usize = 64> {
    pub(crate) used_mask: [u64; 2],
    pub(crate) quarantine_mask: [u64; 2],
    pub(crate) prev_kind: [u8; CAP],
    pub(crate) subtree_logical_bytes: [u64; CAP],
    pub(crate) subtree_physical_bytes: [u64; CAP],
    pub(crate) entries: [StorageDirEntry; CAP],
    pub(crate) next_entry_id: u64,
    pub(crate) catalog_epoch: u32,
}

impl<const CAP: usize> Default for CatalogTreeIndex<CAP> {
    fn default() -> Self {
        let mut s = Self::ZERO;
        s.init_zeroed();
        s
    }
}

impl<const CAP: usize> CatalogTreeIndex<CAP> {
    /// All-zero sentinel ensuring `SHT_NOBITS` `.bss` placement (`0 B` ELF `.data`).
    pub const ZERO: Self = {
        assert!(CAP >= 4 && CAP <= 128);
        Self {
            used_mask: [0; 2],
            quarantine_mask: [0; 2],
            prev_kind: [0; CAP],
            subtree_logical_bytes: [0; CAP],
            subtree_physical_bytes: [0; CAP],
            entries: [StorageDirEntry::ZERO; CAP],
            next_entry_id: 0,
            catalog_epoch: 0,
        }
    };

    /// Initialize an all-zero `.bss` catalog tree with the canonical `/` root collection.
    pub fn init_zeroed(&mut self) {
        self.used_mask = [1, 0];
        self.quarantine_mask = [0, 0];
        self.prev_kind = [0; CAP];
        self.subtree_logical_bytes = [0; CAP];
        self.subtree_physical_bytes = [0; CAP];
        self.entries = [StorageDirEntry::ZERO; CAP];
        let mut root = StorageDirEntry {
            entry_id: CATALOG_ROOT_ENTRY_ID,
            entry_kind: StorageEntryKind::Collection as u8,
            version: 1,
            ..StorageDirEntry::ZERO
        };
        root.set_name("/");
        self.entries[0] = root;
        self.prev_kind[0] = StorageEntryKind::Collection as u8;
        self.next_entry_id = 2;
        self.catalog_epoch = 1;
    }

    /// Seed neutral default top-level collections (`system`, `volumes`, `snapshots`).
    pub fn seed_default_hierarchy(&mut self, now_tick: u64) {
        if self.catalog_epoch == 0 {
            self.init_zeroed();
        }
        for (idx, name) in ["system", "volumes", "snapshots"].iter().enumerate() {
            let _ = self.create_entry(
                CATALOG_ROOT_ENTRY_ID,
                name,
                StorageEntryKind::Collection,
                (idx + 1) as u16,
                0,
                0,
                now_tick,
            );
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn catalog_epoch(&self) -> u32 {
        self.catalog_epoch
    }
    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        (self.used_mask[0].count_ones() + self.used_mask[1].count_ones()) as usize
    }
    #[inline(always)]
    pub(crate) fn is_used(&self, idx: usize) -> bool {
        idx < CAP && (self.used_mask[idx >> 6] & (1u64 << (idx & 63))) != 0
    }
    #[inline(always)]
    pub(crate) fn is_quarantined_slot(&self, idx: usize) -> bool {
        idx < CAP && (self.quarantine_mask[idx >> 6] & (1u64 << (idx & 63))) != 0
    }
    /// O(1) read of pre-aggregated subtree logical bytes for any live collection or object.
    #[must_use]
    pub fn subtree_logical_bytes(&self, entry_id: u64) -> u64 {
        self.find_slot_by_id(entry_id)
            .map_or(0, |i| self.subtree_logical_bytes[i])
    }
    /// Lookup a live direct child by `(parent_id, name)`.
    #[must_use]
    pub fn find_child_id_by_name(&self, parent_id: u64, name: &str) -> Option<u64> {
        Self::find_slot_matching(self.live_mask(), |i| {
            let e = &self.entries[i];
            e.parent_id == parent_id && e.name_str() == name
        })
        .map(|i| self.entries[i].entry_id)
    }
    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn propagate_ancestors(
        &mut self,
        mut cur: u64,
        add_log: u64,
        sub_log: u64,
        add_phys: u64,
        sub_phys: u64,
        bump_ver: bool,
    ) {
        for _ in 0..16 {
            let Some(p_idx) = (cur != 0).then(|| self.find_slot_by_id(cur)).flatten() else {
                break;
            };
            self.subtree_logical_bytes[p_idx] = self.subtree_logical_bytes[p_idx]
                .saturating_add(add_log)
                .saturating_sub(sub_log);
            self.subtree_physical_bytes[p_idx] = self.subtree_physical_bytes[p_idx]
                .saturating_add(add_phys)
                .saturating_sub(sub_phys);
            if bump_ver {
                self.entries[p_idx].version = self.entries[p_idx].version.saturating_add(1);
            }
            cur = self.entries[p_idx].parent_id;
        }
    }
    pub(crate) fn rebuild_subtree_totals(&mut self) {
        self.subtree_logical_bytes = [0; CAP];
        self.subtree_physical_bytes = [0; CAP];
        for idx in 0..CAP {
            if !self.is_used(idx) || self.is_quarantined_slot(idx) {
                continue;
            }
            let lb = self.entries[idx].logical_bytes;
            let pb = self.entries[idx].physical_bytes;
            self.subtree_logical_bytes[idx] = self.subtree_logical_bytes[idx].saturating_add(lb);
            self.subtree_physical_bytes[idx] = self.subtree_physical_bytes[idx].saturating_add(pb);
            self.propagate_ancestors(self.entries[idx].parent_id, lb, 0, pb, 0, false);
        }
    }

    #[cfg_attr(not(target_os = "none"), inline(always))]
    fn alloc_slot(&mut self) -> Option<usize> {
        for (word, slot_bits) in self.used_mask.iter_mut().enumerate() {
            let base = word * 64;
            if base >= CAP {
                break;
            }
            let rem = (CAP - base).min(64);
            let valid = if rem == 64 {
                u64::MAX
            } else {
                (1u64 << rem) - 1
            };
            let free = (!*slot_bits) & valid;
            if free != 0 {
                let bit = free.trailing_zeros() as usize;
                *slot_bits |= 1u64 << bit;
                return Some(base + bit);
            }
        }
        None
    }

    #[inline]
    fn find_slot_matching(mask: [u64; 2], mut pred: impl FnMut(usize) -> bool) -> Option<usize> {
        for (word, &bits) in mask.iter().enumerate() {
            let mut m = bits;
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                m &= m - 1;
                let idx = word * 64 + bit;
                if idx < CAP && pred(idx) {
                    return Some(idx);
                }
            }
        }
        None
    }

    #[inline]
    fn live_mask(&self) -> [u64; 2] {
        [
            self.used_mask[0] & !self.quarantine_mask[0],
            self.used_mask[1] & !self.quarantine_mask[1],
        ]
    }

    #[cfg_attr(target_os = "none", inline(never))]
    pub(crate) fn find_slot_by_id(&self, entry_id: u64) -> Option<usize> {
        if entry_id == 0 {
            return None;
        }
        Self::find_slot_matching(self.used_mask, |i| self.entries[i].entry_id == entry_id)
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn has_live_sibling_name(&self, parent_id: u64, name: &str, ignore_id: u64) -> bool {
        Self::find_slot_matching(self.live_mask(), |i| {
            let e = &self.entries[i];
            e.entry_id != ignore_id && e.parent_id == parent_id && e.name_str() == name
        })
        .is_some()
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn find_live_slot(&self, entry_id: u64) -> Result<usize, KernelErrorCode> {
        let idx = self
            .find_slot_by_id(entry_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if self.is_quarantined_slot(idx) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        Ok(idx)
    }

    /// Lookup entry metadata by stable `entry_id`.
    #[must_use]
    pub fn stat_entry(&self, entry_id: u64) -> Option<&StorageDirEntry> {
        self.find_slot_by_id(entry_id).map(|i| &self.entries[i])
    }

    /// Create a new collection, object, snapshot, or mount entry under live collection `parent_id`.
    // ALLOW_REASON: bare-metal zero-heap catalog insertion passes scalar metadata without wrapper structs.
    #[allow(clippy::too_many_arguments)]
    pub fn create_entry(
        &mut self,
        parent_id: u64,
        name: &str,
        kind: StorageEntryKind,
        purpose_id: u16,
        logical_bytes: u64,
        physical_bytes: u64,
        now_tick: u64,
    ) -> Result<u64, KernelErrorCode> {
        if self.catalog_epoch == 0 {
            self.init_zeroed();
        }
        validate_entry_name(name)?;
        if kind == StorageEntryKind::Quarantined {
            return Err(KernelErrorCode::InvalidField);
        }
        let p_idx = self.find_live_slot(parent_id)?;
        if self.entries[p_idx].kind() != StorageEntryKind::Collection {
            return Err(KernelErrorCode::InvalidRequest);
        }
        if self.has_live_sibling_name(parent_id, name, 0) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let slot = self.alloc_slot().ok_or(KernelErrorCode::QuotaExceeded)?;
        let eid = self.next_entry_id;
        self.next_entry_id = self.next_entry_id.saturating_add(1);
        let mut entry = StorageDirEntry {
            entry_id: eid,
            parent_id,
            logical_bytes,
            physical_bytes,
            version: 1,
            modified_tick: now_tick,
            purpose_id,
            entry_kind: kind as u8,
            flags: if kind == StorageEntryKind::Snapshot {
                STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT
            } else {
                0
            },
            ..StorageDirEntry::ZERO
        };
        entry.set_name(name);
        self.entries[slot] = entry;
        self.prev_kind[slot] = kind as u8;
        self.subtree_logical_bytes[slot] = logical_bytes;
        self.subtree_physical_bytes[slot] = physical_bytes;
        self.propagate_ancestors(parent_id, logical_bytes, 0, physical_bytes, 0, true);
        self.catalog_epoch = self.catalog_epoch.saturating_add(1);
        Ok(eid)
    }

    /// Rename a live non-root entry while rejecting duplicate sibling names.
    pub fn rename_entry(
        &mut self,
        entry_id: u64,
        new_name: &str,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        if entry_id == CATALOG_ROOT_ENTRY_ID {
            return Err(KernelErrorCode::PermissionDenied);
        }
        validate_entry_name(new_name)?;
        let idx = self.find_live_slot(entry_id)?;
        if self.has_live_sibling_name(self.entries[idx].parent_id, new_name, entry_id) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        self.entries[idx].set_name(new_name);
        self.entries[idx].modified_tick = now_tick;
        self.entries[idx].version = self.entries[idx].version.saturating_add(1);
        self.catalog_epoch = self.catalog_epoch.saturating_add(1);
        Ok(())
    }

    /// Update logical/physical byte sizes and version after an object CoW write.
    pub fn update_object_size(
        &mut self,
        entry_id: u64,
        logical_bytes: u64,
        physical_bytes: u64,
        version: u64,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let idx = self.find_live_slot(entry_id)?;
        let (old_lb, old_pb, parent_id) = (
            self.entries[idx].logical_bytes,
            self.entries[idx].physical_bytes,
            self.entries[idx].parent_id,
        );
        let e = &mut self.entries[idx];
        e.logical_bytes = logical_bytes;
        e.physical_bytes = physical_bytes;
        e.version = version.max(e.version.saturating_add(1));
        e.modified_tick = now_tick;
        let (add_l, sub_l) = (
            logical_bytes.saturating_sub(old_lb),
            old_lb.saturating_sub(logical_bytes),
        );
        let (add_p, sub_p) = (
            physical_bytes.saturating_sub(old_pb),
            old_pb.saturating_sub(physical_bytes),
        );
        self.subtree_logical_bytes[idx] = self.subtree_logical_bytes[idx]
            .saturating_add(add_l)
            .saturating_sub(sub_l);
        self.subtree_physical_bytes[idx] = self.subtree_physical_bytes[idx]
            .saturating_add(add_p)
            .saturating_sub(sub_p);
        self.propagate_ancestors(parent_id, add_l, sub_l, add_p, sub_p, true);
        self.catalog_epoch = self.catalog_epoch.saturating_add(1);
        Ok(())
    }

    /// Reversible soft-delete into quarantine tombstone (fails closed on root or non-empty dir).
    pub fn quarantine_delete(
        &mut self,
        entry_id: u64,
        now_tick: u64,
    ) -> Result<u64, KernelErrorCode> {
        if entry_id == CATALOG_ROOT_ENTRY_ID {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let idx = self.find_live_slot(entry_id)?;
        if self.entries[idx].kind() == StorageEntryKind::Collection
            && Self::find_slot_matching(self.live_mask(), |ci| {
                self.entries[ci].parent_id == entry_id
            })
            .is_some()
        {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let parent_id = self.entries[idx].parent_id;
        let (slb, spb) = (
            self.subtree_logical_bytes[idx],
            self.subtree_physical_bytes[idx],
        );
        self.prev_kind[idx] = self.entries[idx].entry_kind;
        self.entries[idx].entry_kind = StorageEntryKind::Quarantined as u8;
        self.entries[idx].modified_tick = now_tick;
        self.quarantine_mask[idx >> 6] |= 1u64 << (idx & 63);
        self.propagate_ancestors(parent_id, 0, slb, 0, spb, true);
        self.catalog_epoch = self.catalog_epoch.saturating_add(1);
        Ok(entry_id)
    }

    /// Restore a quarantined tombstone back to its original kind if parent is live & name free.
    pub fn restore_quarantined(
        &mut self,
        entry_id: u64,
        now_tick: u64,
    ) -> Result<(), KernelErrorCode> {
        let idx = self
            .find_slot_by_id(entry_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        if !self.is_quarantined_slot(idx) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let parent_id = self.entries[idx].parent_id;
        let _ = self.find_live_slot(parent_id)?;
        if self.has_live_sibling_name(parent_id, self.entries[idx].name_str(), entry_id) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        self.quarantine_mask[idx >> 6] &= !(1u64 << (idx & 63));
        self.entries[idx].entry_kind = self.prev_kind[idx];
        self.entries[idx].modified_tick = now_tick;
        let (slb, spb) = (
            self.subtree_logical_bytes[idx],
            self.subtree_physical_bytes[idx],
        );
        self.propagate_ancestors(parent_id, slb, 0, spb, 0, true);
        self.catalog_epoch = self.catalog_epoch.saturating_add(1);
        Ok(())
    }
}
