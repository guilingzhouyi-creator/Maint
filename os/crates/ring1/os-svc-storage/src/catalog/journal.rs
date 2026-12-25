//! Compact CRC32C-sealed binary catalog journal codec (`<= 4 KiB` single-block CoW persistence)
//! for [`CatalogTreeIndex`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le};
use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::{
    STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT, StorageDirEntry, StorageEntryKind, StoragePageCursor,
};

use crate::catalog::tree::{CatalogTreeIndex, CatalogTreeSizeSummary};

pub const CATALOG_JOURNAL_MAGIC: u32 = 0x4743_4A31; // "GCJ1"
pub const CATALOG_JOURNAL_HDR_BYTES: usize = 24;
pub const CATALOG_JOURNAL_REC_BYTES: usize = 72;

impl<const CAP: usize> CatalogTreeIndex<CAP> {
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
                let mut item = *e;
                if item.kind() == StorageEntryKind::Collection {
                    item.logical_bytes = self.subtree_logical_bytes[idx];
                    item.physical_bytes = self.subtree_physical_bytes[idx];
                }
                out[written] = item;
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
                for ci in 0..CAP {
                    if self.is_used(ci)
                        && self.entries[ci].parent_id == cur_id
                        && (visited[ci >> 6] & (1u64 << (ci & 63))) == 0
                        && q_tail < queue.len()
                    {
                        visited[ci >> 6] |= 1u64 << (ci & 63);
                        queue[q_tail] = self.entries[ci].entry_id;
                        q_tail += 1;
                    }
                }
            } else {
                summary.object_count = summary.object_count.saturating_add(1);
            }
        }
        Ok(summary)
    }

    /// Encode all live and quarantined entries into a compact CRC32C-sealed binary image
    /// (`24 B` header + `N * 72 B` records, fitting in `<= 4 KiB` for up to 56 entries).
    pub fn serialize_journal(&self, out: &mut [u8]) -> Result<usize, KernelErrorCode> {
        let mut count = 0usize;
        let mut off = CATALOG_JOURNAL_HDR_BYTES;
        for idx in 0..CAP {
            if !self.is_used(idx) {
                continue;
            }
            if off + CATALOG_JOURNAL_REC_BYTES > out.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            let e = &self.entries[idx];
            let rec = &mut out[off..off + CATALOG_JOURNAL_REC_BYTES];
            let words = [
                e.entry_id,
                e.parent_id,
                e.logical_bytes,
                e.physical_bytes,
                e.version,
            ];
            for (wi, &w) in words.iter().enumerate() {
                rec[wi * 8..wi * 8 + 8].copy_from_slice(&w.to_le_bytes());
            }
            rec[40..42].copy_from_slice(&e.purpose_id.to_le_bytes());
            rec[42] = e.entry_kind;
            rec[43] = e.flags;
            rec[44] = self.prev_kind[idx];
            let nb = e.name_str().as_bytes();
            let nlen = nb.len().min(26);
            rec[45] = nlen as u8;
            rec[46..72].fill(0);
            rec[46..46 + nlen].copy_from_slice(&nb[..nlen]);
            off += CATALOG_JOURNAL_REC_BYTES;
            count += 1;
        }
        if out.len() < CATALOG_JOURNAL_HDR_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        out[0..4].copy_from_slice(&CATALOG_JOURNAL_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&self.catalog_epoch.to_le_bytes());
        out[8..16].copy_from_slice(&self.next_entry_id.to_le_bytes());
        out[16..20].copy_from_slice(&(count as u32).to_le_bytes());
        let crc = crc32c_abi(&out[..20]);
        let payload_crc = crc32c_abi(&out[CATALOG_JOURNAL_HDR_BYTES..off]);
        let combined = crc ^ payload_crc.rotate_left(7);
        out[20..24].copy_from_slice(&combined.to_le_bytes());
        Ok(off)
    }

    /// Decode and validate a CRC32C-sealed binary catalog journal, rebuilding O(1) subtree totals.
    pub fn deserialize_journal(&mut self, raw: &[u8]) -> Result<usize, KernelErrorCode> {
        if raw.len() < CATALOG_JOURNAL_HDR_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        if read_u32_le(raw, 0) != CATALOG_JOURNAL_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        let epoch = read_u32_le(raw, 4);
        let next_id = read_u64_le(raw, 8);
        let count = read_u32_le(raw, 16) as usize;
        let expected_len = CATALOG_JOURNAL_HDR_BYTES
            .checked_add(count.saturating_mul(CATALOG_JOURNAL_REC_BYTES))
            .ok_or(KernelErrorCode::InvalidLength)?;
        if raw.len() < expected_len || count == 0 || count > CAP {
            return Err(KernelErrorCode::InvalidLength);
        }
        let stored_crc = read_u32_le(raw, 20);
        let combined = crc32c_abi(&raw[..20])
            ^ crc32c_abi(&raw[CATALOG_JOURNAL_HDR_BYTES..expected_len]).rotate_left(7);
        if stored_crc != combined {
            return Err(KernelErrorCode::InvalidCrc);
        }
        self.init_zeroed();
        for i in 0..count {
            let off = CATALOG_JOURNAL_HDR_BYTES + i * CATALOG_JOURNAL_REC_BYTES;
            let mut w = [0u64; 5];
            for (wi, slot) in w.iter_mut().enumerate() {
                *slot = read_u64_le(raw, off + wi * 8);
            }
            let mut e = StorageDirEntry {
                entry_id: w[0],
                parent_id: w[1],
                logical_bytes: w[2],
                physical_bytes: w[3],
                version: w[4],
                purpose_id: read_u16_le(raw, off + 40),
                entry_kind: raw[off + 42],
                flags: raw[off + 43],
                ..StorageDirEntry::ZERO
            };
            let prev_kind = raw[off + 44];
            let nlen = usize::from(raw[off + 45]).min(26);
            let name = core::str::from_utf8(&raw[off + 46..off + 46 + nlen])
                .map_err(|_| KernelErrorCode::InvalidField)?;
            e.set_name(name);
            self.used_mask[i >> 6] |= 1u64 << (i & 63);
            if e.kind() == StorageEntryKind::Quarantined {
                self.quarantine_mask[i >> 6] |= 1u64 << (i & 63);
            }
            self.prev_kind[i] = prev_kind;
            self.entries[i] = e;
        }
        self.catalog_epoch = epoch.max(1);
        self.next_entry_id = next_id.max(2);
        self.rebuild_subtree_totals();
        Ok(count)
    }
}
