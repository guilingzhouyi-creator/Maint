//! Compact CRC32C-sealed binary catalog journal codec (`<= 4 KiB` single-block CoW persistence)
//! for [`CatalogTreeIndex`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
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
            let _ = write_bytes(out, off, &e.entry_id.to_le_bytes());
            let _ = write_bytes(out, off + 8, &e.parent_id.to_le_bytes());
            let _ = write_bytes(out, off + 16, &e.logical_bytes.to_le_bytes());
            let _ = write_bytes(out, off + 24, &e.physical_bytes.to_le_bytes());
            let _ = write_bytes(out, off + 32, &e.version.to_le_bytes());
            let _ = write_bytes(out, off + 40, &e.purpose_id.to_le_bytes());
            out[off + 42] = e.entry_kind;
            out[off + 43] = e.flags;
            out[off + 44] = self.prev_kind[idx];
            let nb = e.name_str().as_bytes();
            let nlen = nb.len().min(26);
            out[off + 45] = nlen as u8;
            out[off + 46..off + 72].fill(0);
            out[off + 46..off + 46 + nlen].copy_from_slice(&nb[..nlen]);
            off += CATALOG_JOURNAL_REC_BYTES;
            count += 1;
        }
        if out.len() < CATALOG_JOURNAL_HDR_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let _ = write_bytes(out, 0, &CATALOG_JOURNAL_MAGIC.to_le_bytes());
        let _ = write_bytes(out, 4, &self.catalog_epoch.to_le_bytes());
        let _ = write_bytes(out, 8, &self.next_entry_id.to_le_bytes());
        let _ = write_bytes(out, 16, &(count as u32).to_le_bytes());
        let crc = crc32c_abi(&out[..20]);
        let payload_crc = crc32c_abi(&out[CATALOG_JOURNAL_HDR_BYTES..off]);
        let combined = crc ^ payload_crc.rotate_left(7);
        let _ = write_bytes(out, 20, &combined.to_le_bytes());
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
        self.used_mask = [0; 2];
        self.quarantine_mask = [0; 2];
        self.prev_kind = [0; CAP];
        self.subtree_logical_bytes = [0; CAP];
        self.subtree_physical_bytes = [0; CAP];
        self.entries = [StorageDirEntry::ZERO; CAP];
        for i in 0..count {
            let off = CATALOG_JOURNAL_HDR_BYTES + i * CATALOG_JOURNAL_REC_BYTES;
            let mut e = StorageDirEntry {
                entry_id: read_u64_le(raw, off),
                parent_id: read_u64_le(raw, off + 8),
                logical_bytes: read_u64_le(raw, off + 16),
                physical_bytes: read_u64_le(raw, off + 24),
                version: read_u64_le(raw, off + 32),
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
