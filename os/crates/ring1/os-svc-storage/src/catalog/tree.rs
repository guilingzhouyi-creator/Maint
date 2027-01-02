//! # Consolidated Domain Module (`tree`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `query`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

/// Hierarchical collection & object catalog tree (`CatalogTreeIndex<CAP>`, `CAP <= 128`).
use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::{
    STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT, StorageDirEntry, StorageEntryKind,
};

pub const CATALOG_ROOT_ENTRY_ID: u64 = 1;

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

/// Validate a single collection/object display name (forbids path traversal, slashes, C0/C1/DEL, Bidi).
#[cfg_attr(target_os = "none", inline(never))]
pub fn validate_entry_name(name: &str) -> Result<(), KernelErrorCode> {
    os_abi::path_name::validate_entry_name_strict(name)
}

enum CatalogSlotQuery<'a> {
    ById(u64),
    AnyChild(u64),
    NamedChild {
        parent_id: u64,
        name: &'a [u8],
        ignore_id: u64,
    },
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
        *self = Self::ZERO;
        self.used_mask[0] = 1;
        let mut root = StorageDirEntry {
            entry_id: CATALOG_ROOT_ENTRY_ID,
            entry_kind: StorageEntryKind::Collection as u8,
            version: 1,
            ..StorageDirEntry::ZERO
        };
        root.set_root_name();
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
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn find_child_id_by_name(&self, parent_id: u64, name: &str) -> Option<u64> {
        self.find_live_child_slot(parent_id, name, 0)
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
        let max_hops = if CAP < 16 { CAP } else { 16 };
        for _ in 0..max_hops {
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
                self.entries[p_idx].version = self.entries[p_idx].version.wrapping_add(1);
            }
            cur = self.entries[p_idx].parent_id;
        }
    }
    #[cfg_attr(target_os = "none", inline(never))]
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

    #[cfg_attr(target_os = "none", inline(never))]
    fn find_slot_query(&self, mask: [u64; 2], query: CatalogSlotQuery<'_>) -> Option<usize> {
        let words = if CAP <= 64 { 1 } else { 2 };
        let mut word = 0usize;
        while word < words {
            let base = word * 64;
            let rem = CAP.saturating_sub(base).min(64);
            let mut m = mask[word];
            for _ in 0..rem {
                if m == 0 {
                    break;
                }
                let bit = m.trailing_zeros() as usize;
                m &= m - 1;
                let idx = base + bit;
                if idx >= CAP {
                    break;
                }
                let e = &self.entries[idx];
                let matched = match query {
                    CatalogSlotQuery::ById(entry_id) => e.entry_id == entry_id,
                    CatalogSlotQuery::AnyChild(parent_id) => e.parent_id == parent_id,
                    CatalogSlotQuery::NamedChild {
                        parent_id,
                        name,
                        ignore_id,
                    } => {
                        let nlen = usize::from(e.name_len).min(e.name.len());
                        e.entry_id != ignore_id
                            && e.parent_id == parent_id
                            && nlen == name.len()
                            && &e.name[..nlen] == name
                    }
                };
                if matched {
                    return Some(idx);
                }
            }
            word += 1;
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
        self.find_slot_query(self.used_mask, CatalogSlotQuery::ById(entry_id))
    }

    #[cfg_attr(target_os = "none", inline(never))]
    fn find_live_child_slot(&self, parent_id: u64, name: &str, ignore_id: u64) -> Option<usize> {
        self.find_slot_query(
            self.live_mask(),
            CatalogSlotQuery::NamedChild {
                parent_id,
                name: name.as_bytes(),
                ignore_id,
            },
        )
    }

    #[inline]
    fn has_live_sibling_name(&self, parent_id: u64, name: &str, ignore_id: u64) -> bool {
        self.find_live_child_slot(parent_id, name, ignore_id)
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
    #[cfg_attr(target_os = "none", inline(never))]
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
        if CAP > 64 && !self.can_fit_journal_delta(1, name.len()) {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = self.alloc_slot().ok_or(KernelErrorCode::QuotaExceeded)?;
        let eid = self.next_entry_id;
        self.next_entry_id = self.next_entry_id.wrapping_add(1);
        let entry = &mut self.entries[slot];
        *entry = StorageDirEntry::ZERO;
        entry.entry_id = eid;
        entry.parent_id = parent_id;
        entry.logical_bytes = logical_bytes;
        entry.physical_bytes = physical_bytes;
        entry.version = 1;
        entry.modified_tick = now_tick;
        entry.purpose_id = purpose_id;
        entry.entry_kind = kind as u8;
        entry.flags = if kind == StorageEntryKind::Snapshot {
            STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT
        } else {
            0
        };
        let _ = os_abi::codec::write_bytes(&mut entry.name, 0, name.as_bytes());
        entry.name_len = name.len() as u8;
        self.prev_kind[slot] = kind as u8;
        self.subtree_logical_bytes[slot] = logical_bytes;
        self.subtree_physical_bytes[slot] = physical_bytes;
        self.propagate_ancestors(parent_id, logical_bytes, 0, physical_bytes, 0, true);
        self.catalog_epoch = self.catalog_epoch.wrapping_add(1);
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
        if CAP > 64 {
            let old_len = usize::from(self.entries[idx].name_len);
            let extra = new_name.len().saturating_sub(old_len);
            if !self.can_fit_journal_delta(0, extra) {
                return Err(KernelErrorCode::QuotaExceeded);
            }
        }
        let e = &mut self.entries[idx];
        e.name = [0; 43];
        let _ = os_abi::codec::write_bytes(&mut e.name, 0, new_name.as_bytes());
        e.name_len = new_name.len() as u8;
        self.entries[idx].modified_tick = now_tick;
        self.entries[idx].version = self.entries[idx].version.wrapping_add(1);
        self.catalog_epoch = self.catalog_epoch.wrapping_add(1);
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
        let (old_lb, old_pb, parent_id) = (e.logical_bytes, e.physical_bytes, e.parent_id);
        (e.logical_bytes, e.physical_bytes, e.modified_tick) =
            (logical_bytes, physical_bytes, now_tick);
        e.version = version.max(e.version.wrapping_add(1));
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
        self.catalog_epoch = self.catalog_epoch.wrapping_add(1);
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
        let has_child = self.entries[idx].kind() == StorageEntryKind::Collection
            && self
                .find_slot_query(self.live_mask(), CatalogSlotQuery::AnyChild(entry_id))
                .is_some();
        if has_child {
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
        self.catalog_epoch = self.catalog_epoch.wrapping_add(1);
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
        self.catalog_epoch = self.catalog_epoch.wrapping_add(1);
        Ok(())
    }
}

// ── Consolidated Submodule: `query` ─────────────────────────────────────
/// Live Disk & Storage Pool Query Service (`DiskStorageQueryService`, `#![no_std]`, zero unsafe).
///
/// Exports live non-hardcoded `IdlResultTable` views for `disk.list`, `storage.pool.inspect`,
/// and 72-hour storage growth attribution (`storage.growth`).
pub mod query {
    use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};

    use crate::pool::asymmetric_pool::NativeStoragePool;
    use crate::pool::types::{BlockMediaProfileId, PhysicalDevice, PoolCapacitySummary};

    /// Structured storage growth attribution record for time-window auditing (`storage.growth`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct StorageGrowthAttributionEntry {
        pub owner_domain_id: u32,
        pub purpose_label: &'static str,
        pub added_bytes: u64,
        pub freed_bytes: u64,
        pub retained_ref_bytes: u64,
        pub attributed: bool,
    }

    /// Stateless query service projecting live `NativeStoragePool` state into `IdlResultTable`.
    pub struct DiskStorageQueryService;

    impl DiskStorageQueryService {
        #[must_use]
        pub const fn media_label(kind: BlockMediaProfileId) -> &'static str {
            match kind {
                BlockMediaProfileId::CONVENTIONAL => "CONV-BLK",
                BlockMediaProfileId::ZNS_ZONE => "NVME-ZNS",
                BlockMediaProfileId::FDP_HINTED => "NVME-FDP",
                _ => "EXT-BLK",
            }
        }

        /// Export live attached physical/virtual disks (`disk.list`).
        #[must_use]
        pub fn query_disk_list<const D: usize, const O: usize, const L: usize>(
            pool: &NativeStoragePool<D, O, L>,
        ) -> IdlResultTable {
            let mut table = IdlResultTable::new("STORAGE DISKS & MEDIA PROFILES (disk.list)");
            let _ = table.add_column(IdlColumnDesc::new("DISK", 6));
            let _ = table.add_column(IdlColumnDesc::new("MEDIA", 10));
            let _ = table.add_column(IdlColumnDesc::new("FDOM", 6));
            let _ = table.add_column(IdlColumnDesc::new("USED_BLK", 10));
            let _ = table.add_column(IdlColumnDesc::new("CAP_BLK", 10));
            let _ = table.add_column(IdlColumnDesc::new("STATE", 8));

            let count = pool.device_count.min(D);
            for dev in pool.devices.iter().take(count) {
                let state = if dev.online { "ONLINE" } else { "OFFLINE" };
                let row = [
                    IdlCell::U64(u64::from(dev.device_id)),
                    IdlCell::text(Self::media_label(dev.kind)),
                    IdlCell::U64(u64::from(dev.fault_domain_id)),
                    IdlCell::U64(dev.used_blocks),
                    IdlCell::U64(dev.capacity_blocks),
                    IdlCell::text(state),
                ];
                if table.push_row(&row).is_err() {
                    break;
                }
            }
            table
        }

        /// Export live pool capacity, fault domains, and S0 epoch (`storage.pool.inspect`).
        #[must_use]
        pub fn query_pool_inspect<const D: usize, const O: usize, const L: usize>(
            pool: &NativeStoragePool<D, O, L>,
        ) -> IdlResultTable {
            let cap = pool.capacity_summary();
            let mut table = IdlResultTable::new("NATIVE STORAGE POOL (storage.pool.inspect)");
            let _ = table.add_column(IdlColumnDesc::new("METRIC", 22));
            let _ = table.add_column(IdlColumnDesc::new("VALUE", 16));
            let _ = table.add_column(IdlColumnDesc::new("DETAIL", 16));

            let _ = table.push_row(&[
                IdlCell::text("pool_epoch"),
                IdlCell::U64(pool.pool_epoch()),
                IdlCell::text("S0-CRC32C"),
            ]);
            let _ = table.push_row(&[
                IdlCell::text("online_fault_domains"),
                IdlCell::U64(u64::from(cap.online_fault_domains)),
                IdlCell::text(if cap.degraded { "DEGRADED" } else { "HEALTHY" }),
            ]);
            let _ = table.push_row(&[
                IdlCell::text("total_online_blocks"),
                IdlCell::U64(cap.total_online_blocks),
                IdlCell::text("4KiB-blks"),
            ]);
            let _ = table.push_row(&[
                IdlCell::text("r2_dual_capacity"),
                IdlCell::U64(cap.r2_dual_capacity_blocks),
                IdlCell::text("cross-domain"),
            ]);
            let _ = table.push_row(&[
                IdlCell::text("r1_single_capacity"),
                IdlCell::U64(cap.r1_single_capacity_blocks),
                IdlCell::text("reclaimable"),
            ]);
            let _ = table.push_row(&[
                IdlCell::text("live_objects"),
                IdlCell::U64(u64::from(pool.live_obj_mask.count_ones())),
                IdlCell::text("CoW-CAS"),
            ]);
            table
        }

        /// Export time-window storage growth attribution (`storage.growth`), explicitly separating
        /// attributed bytes from unattributed/residual bytes.
        #[must_use]
        pub fn query_storage_growth(
            entries: &[StorageGrowthAttributionEntry],
            window_hours: u64,
        ) -> IdlResultTable {
            let mut table = IdlResultTable::new("STORAGE GROWTH ATTRIBUTION (storage.growth)");
            let _ = table.add_column(IdlColumnDesc::new("DOMAIN", 7));
            let _ = table.add_column(IdlColumnDesc::new("PURPOSE", 12));
            let _ = table.add_column(IdlColumnDesc::new("ADDED", 11));
            let _ = table.add_column(IdlColumnDesc::new("FREED", 11));
            let _ = table.add_column(IdlColumnDesc::new("RETAINED", 11));
            let _ = table.add_column(IdlColumnDesc::new("STATUS", 12));

            for entry in entries {
                let row = [
                    IdlCell::U64(u64::from(entry.owner_domain_id)),
                    IdlCell::text(entry.purpose_label),
                    IdlCell::Bytes(entry.added_bytes),
                    IdlCell::Bytes(entry.freed_bytes),
                    IdlCell::Bytes(entry.retained_ref_bytes),
                    IdlCell::text(if entry.attributed {
                        "ATTRIBUTED"
                    } else {
                        "UNATTRIBUTED"
                    }),
                ];
                if table.push_row(&row).is_err() {
                    break;
                }
            }
            let _ = table.push_row(&[
                IdlCell::U64(0),
                IdlCell::text("window"),
                IdlCell::DurationSecs(window_hours.saturating_mul(3600)),
                IdlCell::Empty,
                IdlCell::Empty,
                IdlCell::text("PROVEN"),
            ]);
            table
        }

        /// Zero-stack-copy in-place projection for live disks (`disk.list`) with typed byte capacities.
        pub fn query_disk_list_into(devices: &[PhysicalDevice], out: &mut IdlResultTable) {
            out.reset_with_packed_columns(
                b"STORAGE DISKS & MEDIA (disk.list)",
                b"DISK\x06MEDIA\x0aALLOC_USED\x0eCAPACITY\x10GEN\x05STATE\x08",
            );
            for dev in devices {
                let state = if dev.online { "ONLINE" } else { "OFFLINE" };
                let Some(mut w) = out.begin_row() else {
                    break;
                };
                w.u64(u64::from(dev.device_id))
                    .str(Self::media_label(dev.kind))
                    .bytes(dev.used_blocks << 12)
                    .bytes(dev.capacity_blocks << 12)
                    .u64(dev.gen_epoch)
                    .str(state);
            }
        }

        /// Zero-stack-copy in-place projection for storage pool inspection (`storage.pool.inspect`).
        pub fn query_pool_inspect_into(
            pool_epoch: u64,
            live_objects: u64,
            cap: &PoolCapacitySummary,
            used_bytes: u64,
            out: &mut IdlResultTable,
        ) {
            let total_bytes = cap.total_online_blocks << 12;
            out.reset_with_packed_columns(
                b"STORAGE POOL (storage.pool.inspect)",
                b"METRIC\x16VALUE\x16DETAIL\x10",
            );
            #[cfg_attr(target_os = "none", inline(never))]
            fn push_pool_row(out: &mut IdlResultTable, k: &str, v: u64, as_bytes: bool, d: &str) {
                if let Some(mut w) = out.begin_row() {
                    w.str(k);
                    if as_bytes {
                        w.bytes(v);
                    } else {
                        w.u64(v);
                    }
                    w.str(d);
                }
            }
            push_pool_row(out, "pool_epoch", pool_epoch, false, "S0-CRC32C");
            push_pool_row(
                out,
                "online_fault_domains",
                u64::from(cap.online_fault_domains),
                false,
                if cap.degraded { "DEGRADED" } else { "HEALTHY" },
            );
            push_pool_row(out, "pool_used", used_bytes, true, "CoW-live");
            push_pool_row(out, "pool_capacity", total_bytes, true, "online-disk");
            push_pool_row(
                out,
                "r2_dual_capacity",
                cap.r2_dual_capacity_blocks << 12,
                true,
                "cross-domain",
            );
            push_pool_row(
                out,
                "r1_single_capacity",
                cap.r1_single_capacity_blocks << 12,
                true,
                "reclaimable",
            );
            push_pool_row(out, "live_objects", live_objects, false, "CoW-CAS");
        }

        /// Zero-stack-copy in-place projection for `storage.growth`.
        pub fn query_storage_growth_into(
            entries: &[StorageGrowthAttributionEntry],
            window_secs: u64,
            out: &mut IdlResultTable,
        ) {
            out.reset_with_packed_columns(
                b"STORAGE GROWTH (storage.growth)",
                b"DOMAIN\x07PURPOSE\x0cADDED\x0eFREED\x0eRETAINED\x0eSTATUS\x0c",
            );
            for entry in entries {
                let Some(mut w) = out.begin_row() else {
                    break;
                };
                w.u64(u64::from(entry.owner_domain_id))
                    .str(entry.purpose_label)
                    .bytes(entry.added_bytes)
                    .bytes(entry.freed_bytes)
                    .bytes(entry.retained_ref_bytes)
                    .str(if entry.attributed {
                        "ATTRIBUTED"
                    } else {
                        "UNATTRIBUTED"
                    });
            }
            if let Some(mut w) = out.begin_row() {
                w.u64(0)
                    .str("window")
                    .cell(IdlCell::DurationSecs(window_secs))
                    .cell(IdlCell::Empty)
                    .cell(IdlCell::Empty)
                    .str("PROVEN");
            }
        }
    }
}
