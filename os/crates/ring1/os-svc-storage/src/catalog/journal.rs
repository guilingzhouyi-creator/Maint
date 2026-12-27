//! Compact CRC32C-sealed binary catalog journal codec (`<= 4 KiB` single-block CoW persistence)
//! for [`CatalogTreeIndex`] (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le};
use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::{
    STORAGE_CURSOR_FLAG_INCLUDE_SELF, STORAGE_CURSOR_FLAG_SELF_DELIVERED,
    STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT, StorageDirEntry, StorageEntryKind, StoragePageCursor,
};

use crate::catalog::tree::{CatalogTreeIndex, CatalogTreeSizeSummary};

pub const CATALOG_JOURNAL_MAGIC: u32 = 0x4743_4A31; // "GCJ1"
pub const CATALOG_JOURNAL_HDR_BYTES: usize = 24;
pub const CATALOG_JOURNAL_REC_BYTES: usize = 72;

impl<const CAP: usize> CatalogTreeIndex<CAP> {
    /// Unified snapshot-bound projection pagination over `[self (optional), child_0, ..., child_{N-1}]`.
    // ALLOW_REASON: zero-heap `#![no_std]` projection query passes scalar filters directly without heap structs.
    #[allow(clippy::too_many_arguments)]
    pub fn list_projection_page(
        &self,
        parent_id: u64,
        cursor: u32,
        limit: u16,
        purpose_filter: Option<u16>,
        include_self: bool,
        include_quarantined: bool,
        out: &mut [StorageDirEntry],
    ) -> (usize, StoragePageCursor) {
        let max_take = usize::from(limit).min(out.len());
        let (mut total, mut written) = (0u32, 0usize);
        let mut self_delivered = false;
        let pf_val = purpose_filter.unwrap_or(0);
        // Pass 0 emits optional `self` at projection index 0; Pass 1 emits matching children.
        for pass in 0u8..2u8 {
            if pass == 0 && !include_self {
                continue;
            }
            for idx in 0..CAP {
                if !self.is_used(idx) || (!include_quarantined && self.is_quarantined_slot(idx)) {
                    continue;
                }
                let e = &self.entries[idx];
                let matched = if pass == 0 {
                    e.entry_id == parent_id
                } else {
                    e.parent_id == parent_id && (pf_val == 0 || e.purpose_id == pf_val)
                };
                if !matched {
                    continue;
                }
                if total >= cursor && written < max_take {
                    let mut item = *e;
                    if item.kind() == StorageEntryKind::Collection {
                        item.logical_bytes = self.subtree_logical_bytes[idx];
                        item.physical_bytes = self.subtree_physical_bytes[idx];
                    }
                    out[written] = item;
                    if pass == 0 && written == 0 {
                        self_delivered = true;
                    }
                    written += 1;
                }
                total = total.wrapping_add(1);
                if pass == 0 {
                    break;
                }
            }
        }
        let next_cursor = cursor.wrapping_add(written as u32);
        let flags = (u8::from(include_self) * STORAGE_CURSOR_FLAG_INCLUDE_SELF)
            | (u8::from(self_delivered) * STORAGE_CURSOR_FLAG_SELF_DELIVERED);
        (
            written,
            StoragePageCursor {
                parent_id,
                snapshot_epoch: self.catalog_epoch(),
                offset: cursor,
                total_rows: total,
                next_cursor,
                limit: max_take as u16,
                has_more: u8::from(next_cursor < total),
                flags,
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
            summary.total_entries = summary.total_entries.wrapping_add(1);
            if self.is_quarantined_slot(c_idx) {
                summary.quarantined_count = summary.quarantined_count.wrapping_add(1);
                continue;
            }
            summary.logical_bytes = summary.logical_bytes.wrapping_add(e.logical_bytes);
            if (e.flags & STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT) != 0
                || e.kind() == StorageEntryKind::Snapshot
            {
                summary.shared_snapshot_bytes =
                    summary.shared_snapshot_bytes.wrapping_add(e.physical_bytes);
            } else {
                summary.exclusive_physical_bytes = summary
                    .exclusive_physical_bytes
                    .wrapping_add(e.physical_bytes);
            }
            if e.kind() == StorageEntryKind::Collection {
                summary.collection_count = summary.collection_count.wrapping_add(1);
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
                summary.object_count = summary.object_count.wrapping_add(1);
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
            let Some(rec) = out.get_mut(off..off + CATALOG_JOURNAL_REC_BYTES) else {
                return Err(KernelErrorCode::BufferTooSmall);
            };
            let e = &self.entries[idx];
            let words = [
                e.entry_id,
                e.parent_id,
                e.logical_bytes,
                e.physical_bytes,
                e.version,
            ];
            os_abi::process::kernel_diag::write_u64_words_le(rec, 0, &words);
            let nb = e.name_str().as_bytes();
            let nlen = nb.len().min(26);
            let meta = [
                (e.purpose_id & 0xFF) as u8,
                (e.purpose_id >> 8) as u8,
                e.entry_kind,
                e.flags,
                self.prev_kind[idx],
                nlen as u8,
            ];
            os_abi::codec::write_bytes(rec, 40, &meta);
            let zeros = [0u8; 26];
            os_abi::codec::write_bytes(rec, 46, &zeros);
            os_abi::codec::write_bytes(rec, 46, &nb[..nlen]);
            off += CATALOG_JOURNAL_REC_BYTES;
            count += 1;
        }
        if out.len() < CATALOG_JOURNAL_HDR_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let hdr_w = [
            u64::from(CATALOG_JOURNAL_MAGIC) | (u64::from(self.catalog_epoch) << 32),
            self.next_entry_id,
        ];
        os_abi::process::kernel_diag::write_u64_words_le(out, 0, &hdr_w);
        os_abi::codec::write_bytes(out, 16, &(count as u32).to_le_bytes());
        let crc = crc32c_abi(&out[..20]);
        let payload_crc = crc32c_abi(&out[CATALOG_JOURNAL_HDR_BYTES..off]);
        let combined = crc ^ payload_crc.rotate_left(7);
        os_abi::codec::write_bytes(out, 20, &combined.to_le_bytes());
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
            let Some(rec) = raw.get(off..off + CATALOG_JOURNAL_REC_BYTES) else {
                return Err(KernelErrorCode::InvalidLength);
            };
            let mut w = [0u64; 5];
            os_abi::process::kernel_diag::read_u64_words_le(rec, 0, &mut w);
            let nlen = usize::from(rec[45]).min(26);
            let name = core::str::from_utf8(rec.get(46..46 + nlen).unwrap_or(&[]))
                .map_err(|_| KernelErrorCode::InvalidField)?;
            let e = &mut self.entries[i];
            *e = StorageDirEntry::ZERO;
            (
                e.entry_id,
                e.parent_id,
                e.logical_bytes,
                e.physical_bytes,
                e.version,
            ) = (w[0], w[1], w[2], w[3], w[4]);
            e.purpose_id = read_u16_le(rec, 40);
            e.entry_kind = rec[42];
            e.flags = rec[43];
            e.set_name(name);
            let is_q = e.kind() == StorageEntryKind::Quarantined;
            self.used_mask[i >> 6] |= 1u64 << (i & 63);
            if is_q {
                self.quarantine_mask[i >> 6] |= 1u64 << (i & 63);
            }
            self.prev_kind[i] = rec[44];
        }
        self.catalog_epoch = epoch.max(1);
        self.next_entry_id = next_id.max(2);
        self.rebuild_subtree_totals();
        Ok(count)
    }
}
