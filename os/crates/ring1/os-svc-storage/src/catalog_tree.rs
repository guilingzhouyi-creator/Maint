//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-`.data` hierarchical collection &
//! object catalog tree (`CatalogTreeIndex<CAP>`, `CAP <= 128`) with O(1) bitmap allocation,
//! cursor pagination, iterative tree-size aggregation, and reversible quarantine tombstones.

use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::{
    STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT, StorageDirEntry, StorageEntryKind, StoragePageCursor,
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
    used_mask: [u64; 2],
    quarantine_mask: [u64; 2],
    prev_kind: [u8; CAP],
    entries: [StorageDirEntry; CAP],
    next_entry_id: u64,
    catalog_epoch: u32,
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
    fn is_used(&self, idx: usize) -> bool {
        idx < CAP && (self.used_mask[idx >> 6] & (1u64 << (idx & 63))) != 0
    }
    #[inline(always)]
    fn is_quarantined_slot(&self, idx: usize) -> bool {
        idx < CAP && (self.quarantine_mask[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    #[inline(always)]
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

    fn find_slot_by_id(&self, entry_id: u64) -> Option<usize> {
        if entry_id == 0 {
            return None;
        }
        Self::find_slot_matching(self.used_mask, |i| self.entries[i].entry_id == entry_id)
    }

    fn has_live_sibling_name(&self, parent_id: u64, name: &str, ignore_id: u64) -> bool {
        Self::find_slot_matching(self.live_mask(), |i| {
            let e = &self.entries[i];
            e.entry_id != ignore_id && e.parent_id == parent_id && e.name_str() == name
        })
        .is_some()
    }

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
        let e = &mut self.entries[idx];
        e.logical_bytes = logical_bytes;
        e.physical_bytes = physical_bytes;
        e.version = version.max(e.version.saturating_add(1));
        e.modified_tick = now_tick;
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
        self.prev_kind[idx] = self.entries[idx].entry_kind;
        self.entries[idx].entry_kind = StorageEntryKind::Quarantined as u8;
        self.entries[idx].modified_tick = now_tick;
        self.quarantine_mask[idx >> 6] |= 1u64 << (idx & 63);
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
        self.catalog_epoch = self.catalog_epoch.saturating_add(1);
        Ok(())
    }

    /// Cursor-paginated child listing for Ring 2 virtual-scroll file/directory views.
    pub fn list_children_page(
        &self,
        parent_id: u64,
        cursor: u32,
        limit: u16,
        purpose_filter: Option<u16>,
        include_quarantined: bool,
        out: &mut [StorageDirEntry],
    ) -> (usize, StoragePageCursor) {
        let max_take = usize::from(limit.max(1)).min(out.len());
        let (mut total, mut written) = (0u32, 0usize);
        for idx in 0..CAP {
            if !self.is_used(idx) || (!include_quarantined && self.is_quarantined_slot(idx)) {
                continue;
            }
            let e = &self.entries[idx];
            if e.parent_id != parent_id
                || purpose_filter.is_some_and(|pf| pf != 0 && e.purpose_id != pf)
            {
                continue;
            }
            if total >= cursor && written < max_take {
                out[written] = *e;
                written += 1;
            }
            total = total.saturating_add(1);
        }
        let next_cursor = cursor.saturating_add(written as u32);
        (
            written,
            StoragePageCursor {
                parent_id,
                offset: cursor,
                total_rows: total,
                next_cursor,
                limit: max_take as u16,
                has_more: u8::from(next_cursor < total),
                reserved0: 0,
            },
        )
    }

    /// Zero-recursion bounded-stack subtree byte aggregation (`storage.stat --tree`).
    pub fn size_tree_for(&self, root_id: u64) -> Result<CatalogTreeSizeSummary, KernelErrorCode> {
        let root_idx = self
            .find_slot_by_id(root_id)
            .ok_or(KernelErrorCode::ResourceNotFound)?;
        let mut summary = CatalogTreeSizeSummary {
            root_id,
            ..Default::default()
        };
        let (mut queue, mut q_head, mut q_tail) = ([0u64; 32], 0usize, 1usize);
        queue[0] = root_id;
        let mut visited = [0u64; 2];
        visited[root_idx >> 6] |= 1u64 << (root_idx & 63);

        while q_head < q_tail {
            let cur_id = queue[q_head];
            q_head += 1;
            let Some(c_idx) = self.find_slot_by_id(cur_id) else {
                continue;
            };
            let e = &self.entries[c_idx];
            summary.total_entries = summary.total_entries.saturating_add(1);
            if self.is_quarantined_slot(c_idx) {
                summary.quarantined_count = summary.quarantined_count.saturating_add(1);
                continue;
            }
            summary.logical_bytes = summary.logical_bytes.saturating_add(e.logical_bytes);
            if (e.flags & STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT) != 0
                || e.kind() == StorageEntryKind::Snapshot
            {
                summary.shared_snapshot_bytes = summary
                    .shared_snapshot_bytes
                    .saturating_add(e.physical_bytes);
            } else {
                summary.exclusive_physical_bytes = summary
                    .exclusive_physical_bytes
                    .saturating_add(e.physical_bytes);
            }
            if e.kind() == StorageEntryKind::Collection {
                summary.collection_count = summary.collection_count.saturating_add(1);
                let _ = Self::find_slot_matching(self.used_mask, |ci| {
                    if self.entries[ci].parent_id == cur_id
                        && (visited[ci >> 6] & (1u64 << (ci & 63))) == 0
                        && q_tail < queue.len()
                    {
                        visited[ci >> 6] |= 1u64 << (ci & 63);
                        queue[q_tail] = self.entries[ci].entry_id;
                        q_tail += 1;
                    }
                    false
                });
            } else {
                summary.object_count = summary.object_count.saturating_add(1);
            }
        }
        Ok(summary)
    }
}
