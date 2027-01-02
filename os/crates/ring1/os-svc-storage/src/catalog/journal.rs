//! Lossless compact CRC32C-sealed binary catalog journal codec (`<= 8 KiB` multi-extent CoW
//! persistence) with zero-heap two-phase atomic recovery for [`CatalogTreeIndex`]
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, 0 heap).

use os_abi::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le};
use os_abi::error::KernelErrorCode;
use os_abi::path_name::{ENTRY_NAME_MAX_BYTES, validate_entry_name_bytes};
use os_abi::storage_fs_abi::{
    STORAGE_CURSOR_FLAG_INCLUDE_SELF, STORAGE_CURSOR_FLAG_SELF_DELIVERED,
    STORAGE_ENTRY_FLAG_PINNED_SNAPSHOT, StorageDirEntry, StorageEntryKind, StoragePageCursor,
};

use crate::catalog::tree::{CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex, CatalogTreeSizeSummary};

/// Wire magic for the lossless compact catalog journal (`"GCJ2"`).
pub const CATALOG_JOURNAL_MAGIC: u32 = 0x4743_4A32;
/// Retired wire magic (`"GCJ1"`) recognized read-only to report `UnsupportedVersion` without formatting.
pub const CATALOG_JOURNAL_RETIRED_MAGIC: u32 = 0x4743_4A31;
/// Current catalog journal wire format version.
pub const CATALOG_JOURNAL_FORMAT_VERSION: u16 = 2;
/// Fixed catalog journal header byte size (`32 B`).
pub const CATALOG_JOURNAL_HDR_BYTES: usize = 32;
/// Fixed catalog journal entry record byte size (`48 B`, name stored losslessly in string pool).
pub const CATALOG_JOURNAL_REC_BYTES: usize = 48;
/// Maximum serialized catalog journal payload (`8,192 B`; worst-case 64 entries = `5,814 B`).
pub const CATALOG_JOURNAL_MAX_BYTES: usize = 8_192;

/// Orthogonal catalog recovery state distinct from raw block-pool media recovery.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CatalogRecoveryState {
    #[default]
    Uninitialized = 0,
    FreshSeeded = 1,
    RecoveredClean = 2,
    UnsupportedFormat = 3,
    CorruptReadOnly = 4,
}

impl CatalogRecoveryState {
    /// Decode wire `u8` into [`CatalogRecoveryState`] (`Uninitialized` for unknown discriminants).
    #[inline]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::FreshSeeded,
            2 => Self::RecoveredClean,
            3 => Self::UnsupportedFormat,
            4 => Self::CorruptReadOnly,
            _ => Self::Uninitialized,
        }
    }

    /// Returns `true` only when catalog mutations and journal writeback are permitted.
    #[inline]
    #[must_use]
    pub const fn allows_mutation(self) -> bool {
        matches!(self, Self::FreshSeeded | Self::RecoveredClean)
    }
}

fn compute_journal_crc32c(raw: &[u8], total_len: usize) -> u32 {
    crc32c_abi(&raw[..28]) ^ crc32c_abi(&raw[CATALOG_JOURNAL_HDR_BYTES..total_len]).rotate_left(7)
}

fn find_raw_record_index<const CAP: usize>(
    raw: &[u8],
    count: usize,
    target_id: u64,
) -> Option<usize> {
    if target_id == 0 {
        return None;
    }
    for j in 0..CAP {
        if j >= count {
            break;
        }
        let off = CATALOG_JOURNAL_HDR_BYTES + j * CATALOG_JOURNAL_REC_BYTES;
        if read_u64_le(raw, off) == target_id {
            return Some(j);
        }
    }
    None
}

struct ValidatedJournalHeader {
    epoch: u32,
    count: usize,
    next_id: u64,
    pool_start: usize,
    expected_len: usize,
}

#[cfg_attr(target_os = "none", inline(never))]
fn validate_journal_raw<const CAP: usize>(
    raw: &[u8],
) -> Result<ValidatedJournalHeader, KernelErrorCode> {
    if raw.len() < CATALOG_JOURNAL_HDR_BYTES {
        return Err(KernelErrorCode::InvalidLength);
    }
    let magic = read_u32_le(raw, 0);
    if magic == CATALOG_JOURNAL_RETIRED_MAGIC {
        return Err(KernelErrorCode::UnsupportedVersion);
    }
    if magic != CATALOG_JOURNAL_MAGIC {
        return Err(KernelErrorCode::InvalidMagic);
    }
    if read_u16_le(raw, 4) != CATALOG_JOURNAL_FORMAT_VERSION {
        return Err(KernelErrorCode::UnsupportedVersion);
    }
    if read_u16_le(raw, 6) != 0 {
        return Err(KernelErrorCode::UnknownFlag);
    }
    let epoch = read_u32_le(raw, 8);
    let count = read_u32_le(raw, 12) as usize;
    let next_id = read_u64_le(raw, 16);
    let str_pool_bytes = read_u32_le(raw, 24) as usize;
    let stored_crc = read_u32_le(raw, 28);
    if epoch == 0 || next_id < 2 {
        return Err(KernelErrorCode::InvalidField);
    }
    if count == 0 || count > CAP {
        return Err(KernelErrorCode::InvalidLength);
    }
    let rec_bytes = count
        .checked_mul(CATALOG_JOURNAL_REC_BYTES)
        .ok_or(KernelErrorCode::InvalidLength)?;
    let pool_start = CATALOG_JOURNAL_HDR_BYTES
        .checked_add(rec_bytes)
        .ok_or(KernelErrorCode::InvalidLength)?;
    let expected_len = pool_start
        .checked_add(str_pool_bytes)
        .ok_or(KernelErrorCode::InvalidLength)?;
    if expected_len > CATALOG_JOURNAL_MAX_BYTES || raw.len() != expected_len {
        return Err(KernelErrorCode::InvalidLength);
    }
    if compute_journal_crc32c(raw, expected_len) != stored_crc {
        return Err(KernelErrorCode::InvalidCrc);
    }
    let pool = &raw[pool_start..expected_len];
    let mut root_count = 0usize;
    for i in 0..CAP {
        if i >= count {
            break;
        }
        let off = CATALOG_JOURNAL_HDR_BYTES + i * CATALOG_JOURNAL_REC_BYTES;
        let eid = read_u64_le(raw, off);
        let pid = read_u64_le(raw, off + 8);
        if eid == 0 || eid >= next_id {
            return Err(KernelErrorCode::InvalidField);
        }
        let kind =
            StorageEntryKind::from_u8(raw[off + 42]).ok_or(KernelErrorCode::InvalidObjectKind)?;
        let prev =
            StorageEntryKind::from_u8(raw[off + 44]).ok_or(KernelErrorCode::InvalidObjectKind)?;
        if prev == StorageEntryKind::Quarantined {
            return Err(KernelErrorCode::InvalidObjectKind);
        }
        let nlen = usize::from(raw[off + 45]);
        let noff = usize::from(read_u16_le(raw, off + 46));
        if nlen == 0 || nlen > ENTRY_NAME_MAX_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        let nend = noff.checked_add(nlen).ok_or(KernelErrorCode::Overrun)?;
        let name_bytes = pool.get(noff..nend).ok_or(KernelErrorCode::Overrun)?;
        if eid == CATALOG_ROOT_ENTRY_ID {
            if pid != 0 || kind != StorageEntryKind::Collection || name_bytes != b"/" {
                return Err(KernelErrorCode::InternalCorruption);
            }
            root_count += 1;
        } else {
            if pid == 0 || pid == eid {
                return Err(KernelErrorCode::InternalCorruption);
            }
            validate_entry_name_bytes(name_bytes)?;
        }
        for j in 0..CAP {
            if j >= i {
                break;
            }
            if read_u64_le(
                raw,
                CATALOG_JOURNAL_HDR_BYTES + j * CATALOG_JOURNAL_REC_BYTES,
            ) == eid
            {
                return Err(KernelErrorCode::InternalCorruption);
            }
        }
    }
    if root_count != 1 {
        return Err(KernelErrorCode::InternalCorruption);
    }
    let max_hops = if CAP < 16 { CAP } else { 16 };
    for i in 0..CAP {
        if i >= count {
            break;
        }
        let off = CATALOG_JOURNAL_HDR_BYTES + i * CATALOG_JOURNAL_REC_BYTES;
        let eid = read_u64_le(raw, off);
        let pid = read_u64_le(raw, off + 8);
        let kind_u8 = raw[off + 42];
        if eid != CATALOG_ROOT_ENTRY_ID {
            let mut cur_parent = pid;
            let mut reached_root = false;
            for hop in 0..max_hops {
                let Some(p_idx) = find_raw_record_index::<CAP>(raw, count, cur_parent) else {
                    return Err(KernelErrorCode::InternalCorruption);
                };
                let poff = CATALOG_JOURNAL_HDR_BYTES + p_idx * CATALOG_JOURNAL_REC_BYTES;
                let p_kind = raw[poff + 42];
                let p_prev = raw[poff + 44];
                let parent_is_dir = p_kind == StorageEntryKind::Collection as u8
                    || (p_kind == StorageEntryKind::Quarantined as u8
                        && p_prev == StorageEntryKind::Collection as u8);
                if !parent_is_dir
                    || (hop == 0
                        && kind_u8 != StorageEntryKind::Quarantined as u8
                        && p_kind != StorageEntryKind::Collection as u8)
                {
                    return Err(KernelErrorCode::InternalCorruption);
                }
                if cur_parent == CATALOG_ROOT_ENTRY_ID {
                    reached_root = true;
                    break;
                }
                cur_parent = read_u64_le(raw, poff + 8);
            }
            if !reached_root {
                return Err(KernelErrorCode::InternalCorruption);
            }
        }
        if kind_u8 != StorageEntryKind::Quarantined as u8 {
            let nlen = usize::from(raw[off + 45]);
            let noff = usize::from(read_u16_le(raw, off + 46));
            let name_i = &pool[noff..noff + nlen];
            for j in 0..CAP {
                if j >= i {
                    break;
                }
                let joff = CATALOG_JOURNAL_HDR_BYTES + j * CATALOG_JOURNAL_REC_BYTES;
                if raw[joff + 42] == StorageEntryKind::Quarantined as u8
                    || read_u64_le(raw, joff + 8) != pid
                {
                    continue;
                }
                let jlen = usize::from(raw[joff + 45]);
                let jnoff = usize::from(read_u16_le(raw, joff + 46));
                if jlen == nlen && &pool[jnoff..jnoff + jlen] == name_i {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
        }
    }
    Ok(ValidatedJournalHeader {
        epoch,
        count,
        next_id,
        pool_start,
        expected_len,
    })
}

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

    /// Exact serialized byte length of the current catalog under the lossless compact codec.
    #[must_use]
    pub fn encoded_journal_bytes(&self) -> usize {
        let mut count = 0usize;
        let mut str_bytes = 0usize;
        for idx in 0..CAP {
            if !self.is_used(idx) {
                continue;
            }
            count += 1;
            str_bytes += usize::from(self.entries[idx].name_len).min(ENTRY_NAME_MAX_BYTES);
        }
        CATALOG_JOURNAL_HDR_BYTES + count * CATALOG_JOURNAL_REC_BYTES + str_bytes
    }

    /// Pre-check whether adding `extra_entries` and `extra_name_bytes` stays within
    /// [`CATALOG_JOURNAL_MAX_BYTES`] before making any visible catalog mutation.
    #[cfg_attr(target_os = "none", inline(never))]
    #[must_use]
    pub fn can_fit_journal_delta(&self, extra_entries: usize, extra_name_bytes: usize) -> bool {
        let projected = self
            .encoded_journal_bytes()
            .saturating_add(extra_entries.saturating_mul(CATALOG_JOURNAL_REC_BYTES))
            .saturating_add(extra_name_bytes);
        projected <= CATALOG_JOURNAL_MAX_BYTES
    }

    /// Encode all live and quarantined entries losslessly into a CRC32C-sealed binary image
    /// (`32 B` header + `N * 48 B` records + compact full-UTF-8 string pool, `<= 8,192 B`).
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn serialize_journal(&self, out: &mut [u8]) -> Result<usize, KernelErrorCode> {
        let count = self.live_count();
        if count == 0 {
            return Err(KernelErrorCode::InvalidLength);
        }
        let pool_start = CATALOG_JOURNAL_HDR_BYTES + count * CATALOG_JOURNAL_REC_BYTES;
        if pool_start > CATALOG_JOURNAL_MAX_BYTES || out.len() < pool_start {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let mut rec_off = CATALOG_JOURNAL_HDR_BYTES;
        let mut pool_cursor = 0usize;
        for idx in 0..CAP {
            if !self.is_used(idx) {
                continue;
            }
            let e = &self.entries[idx];
            let nlen = usize::from(e.name_len);
            if nlen > e.name.len() {
                return Err(KernelErrorCode::InvalidLength);
            }
            let nb = &e.name[..nlen];
            if e.entry_id == CATALOG_ROOT_ENTRY_ID {
                if nb != b"/" {
                    return Err(KernelErrorCode::InternalCorruption);
                }
            } else {
                validate_entry_name_bytes(nb)?;
            }
            let total_now = pool_start + pool_cursor + nb.len();
            if total_now > CATALOG_JOURNAL_MAX_BYTES || total_now > out.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            let rec = &mut out[rec_off..rec_off + CATALOG_JOURNAL_REC_BYTES];
            let words = [
                e.entry_id,
                e.parent_id,
                e.logical_bytes,
                e.physical_bytes,
                e.version,
            ];
            os_abi::process::kernel_diag::write_u64_words_le(rec, 0, &words);
            let meta = [
                (e.purpose_id & 0xFF) as u8,
                (e.purpose_id >> 8) as u8,
                e.entry_kind,
                e.flags,
                self.prev_kind[idx],
                nb.len() as u8,
                (pool_cursor & 0xFF) as u8,
                ((pool_cursor >> 8) & 0xFF) as u8,
            ];
            os_abi::codec::write_bytes(rec, 40, &meta);
            os_abi::codec::write_bytes(out, pool_start + pool_cursor, nb);
            pool_cursor += nb.len();
            rec_off += CATALOG_JOURNAL_REC_BYTES;
        }
        let total_len = pool_start + pool_cursor;
        let hdr_lo =
            u64::from(CATALOG_JOURNAL_MAGIC) | (u64::from(CATALOG_JOURNAL_FORMAT_VERSION) << 32);
        let hdr_mid = u64::from(self.catalog_epoch.max(1)) | ((count as u64) << 32);
        os_abi::process::kernel_diag::write_u64_words_le(
            out,
            0,
            &[hdr_lo, hdr_mid, self.next_entry_id],
        );
        os_abi::codec::write_bytes(out, 24, &(pool_cursor as u32).to_le_bytes());
        let crc = compute_journal_crc32c(out, total_len);
        os_abi::codec::write_bytes(out, 28, &crc.to_le_bytes());
        Ok(total_len)
    }

    /// Two-phase fail-closed catalog journal recovery: validates every header, CRC32C, UTF-8 name,
    /// kind, unique ID, root/parent acyclicity, and live sibling uniqueness read-only against `raw`
    /// (`< 256 B` stack) BEFORE mutating `self`. Any error leaves `self` completely untouched.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn deserialize_journal(&mut self, raw: &[u8]) -> Result<usize, KernelErrorCode> {
        let hdr = validate_journal_raw::<CAP>(raw)?;
        let pool = &raw[hdr.pool_start..hdr.expected_len];
        // Phase 2: Atomic swap into `self` (guaranteed valid by Phase 1).
        self.used_mask = [0; 2];
        self.quarantine_mask = [0; 2];
        for i in 0..CAP {
            if i >= hdr.count {
                break;
            }
            let off = CATALOG_JOURNAL_HDR_BYTES + i * CATALOG_JOURNAL_REC_BYTES;
            let rec = &raw[off..off + CATALOG_JOURNAL_REC_BYTES];
            let mut w = [0u64; 5];
            os_abi::process::kernel_diag::read_u64_words_le(rec, 0, &mut w);
            let nlen = usize::from(rec[45]);
            let noff = usize::from(read_u16_le(rec, 46));
            let name_bytes = &pool[noff..noff + nlen];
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
            let _ = os_abi::codec::write_bytes(&mut e.name, 0, name_bytes);
            e.name_len = nlen as u8;
            self.used_mask[i >> 6] |= 1u64 << (i & 63);
            if e.entry_kind == StorageEntryKind::Quarantined as u8 {
                self.quarantine_mask[i >> 6] |= 1u64 << (i & 63);
            }
            self.prev_kind[i] = rec[44];
        }
        self.catalog_epoch = hdr.epoch;
        self.next_entry_id = hdr.next_id;
        self.rebuild_subtree_totals();
        Ok(hdr.count)
    }
}

// ── Consolidated Submodule: `mount_types` ─────────────────────────────────────
/// Zero-heap typed volume, mount plan, and active mount descriptor types (`os-svc-storage`).
pub(crate) mod mount_types {
    use os_abi::operation_abi::{MountAccessMode, MountLifetime, ResourceKind, TypedResourceRef};

    /// One volume descriptor managed by Ring 1 `os-svc-storage`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MemoryVolume {
        pub occupied: bool,
        pub volume_id: u64,
        pub generation: u32,
        pub alias: [u8; 24],
        pub alias_len: u8,
        pub read_only_media: bool,
        pub needs_journal_replay: bool,
        pub online: bool,
        pub backing_device_id: u16,
    }

    impl MemoryVolume {
        pub(crate) const fn empty() -> Self {
            Self {
                occupied: false,
                volume_id: 0,
                generation: 0,
                alias: [0; 24],
                alias_len: 0,
                read_only_media: false,
                needs_journal_replay: false,
                online: false,
                backing_device_id: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub fn alias_bytes(&self) -> &[u8] {
            let end = usize::from(self.alias_len).min(self.alias.len());
            &self.alias[..end]
        }

        #[must_use]
        pub fn alias_str(&self) -> &str {
            core::str::from_utf8(self.alias_bytes()).unwrap_or("")
        }

        #[must_use]
        pub const fn to_ref(&self, domain_id: u16) -> TypedResourceRef {
            TypedResourceRef::new(
                ResourceKind::Volume,
                domain_id,
                self.volume_id,
                self.generation,
            )
        }
    }

    /// Previewed, generation-pinned mount plan (zero side effects until explicit commit).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MountPlan {
        pub volume_ref: TypedResourceRef,
        pub namespace_ref: TypedResourceRef,
        pub expected_ns_version: u32,
        pub mode: MountAccessMode,
        pub lifetime: MountLifetime,
        pub session_id: u32,
        pub requires_rw_approval: bool,
        pub target_path: [u8; 48],
        pub target_len: u8,
        pub plan_digest: [u8; 32],
    }

    impl MountPlan {
        #[inline(always)]
        #[must_use]
        pub fn target_bytes(&self) -> &[u8] {
            let end = usize::from(self.target_len).min(self.target_path.len());
            &self.target_path[..end]
        }

        #[must_use]
        pub fn target_str(&self) -> &str {
            core::str::from_utf8(self.target_bytes()).unwrap_or("")
        }

        /// Compact little-endian 64-bit prefix of the SHA-256 plan digest for RPC commit verification.
        #[inline]
        #[must_use]
        pub const fn plan_digest_u64(&self) -> u64 {
            u64::from_le_bytes([
                self.plan_digest[0],
                self.plan_digest[1],
                self.plan_digest[2],
                self.plan_digest[3],
                self.plan_digest[4],
                self.plan_digest[5],
                self.plan_digest[6],
                self.plan_digest[7],
            ])
        }
    }

    /// Active published mount entry bound to a session/task lifetime.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ActiveMount {
        pub occupied: bool,
        pub mount_id: u64,
        pub volume_ref: TypedResourceRef,
        pub namespace_ref: TypedResourceRef,
        pub mode: MountAccessMode,
        pub lifetime: MountLifetime,
        pub session_id: u32,
        pub active_refs: u16,
        pub backing_device_id: u16,
        pub draining: bool,
        pub target_path: [u8; 48],
        pub target_len: u8,
    }

    impl ActiveMount {
        pub(crate) const fn empty() -> Self {
            Self {
                occupied: false,
                mount_id: 0,
                volume_ref: TypedResourceRef {
                    kind: 0,
                    flags: 0,
                    domain_id: 0,
                    generation: 0,
                    resource_id: 0,
                },
                namespace_ref: TypedResourceRef {
                    kind: 0,
                    flags: 0,
                    domain_id: 0,
                    generation: 0,
                    resource_id: 0,
                },
                mode: MountAccessMode::ReadOnly,
                lifetime: MountLifetime::Task,
                session_id: 0,
                active_refs: 0,
                backing_device_id: 0,
                draining: false,
                target_path: [0; 48],
                target_len: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub fn target_bytes(&self) -> &[u8] {
            let end = usize::from(self.target_len).min(self.target_path.len());
            &self.target_path[..end]
        }

        #[must_use]
        pub fn target_str(&self) -> &str {
            core::str::from_utf8(self.target_bytes()).unwrap_or("")
        }
    }

    /// Read permission bit mirrored into synchronized [`MountNsBinding`] entries.
    pub const MOUNT_NS_PERM_READ: u8 = 1 << 0;
    /// Write permission bit mirrored into synchronized [`MountNsBinding`] entries (RW mounts only).
    pub const MOUNT_NS_PERM_WRITE: u8 = 1 << 1;

    /// Synchronized Ring 1 namespace mount binding entry kept in lockstep with [`ActiveMount`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MountNsBinding {
        pub occupied: bool,
        pub mount_id: u64,
        pub volume_id: u64,
        pub volume_gen: u32,
        pub namespace_id: u64,
        pub ns_version: u32,
        pub session_id: u32,
        pub perms_mask: u8,
        pub target_path: [u8; 48],
        pub target_len: u8,
    }

    impl MountNsBinding {
        pub(crate) const fn empty() -> Self {
            Self {
                occupied: false,
                mount_id: 0,
                volume_id: 0,
                volume_gen: 0,
                namespace_id: 0,
                ns_version: 0,
                session_id: 0,
                perms_mask: 0,
                target_path: [0; 48],
                target_len: 0,
            }
        }

        #[inline(always)]
        #[must_use]
        pub fn target_bytes(&self) -> &[u8] {
            let end = usize::from(self.target_len).min(self.target_path.len());
            &self.target_path[..end]
        }

        #[inline(always)]
        #[must_use]
        pub const fn allows_write(&self) -> bool {
            self.occupied && (self.perms_mask & MOUNT_NS_PERM_WRITE) != 0
        }

        /// Derive a synchronized namespace mount binding from an [`ActiveMount`] slot.
        pub(crate) const fn from_active(m: &ActiveMount, ns_version: u32) -> Self {
            if !m.occupied || m.draining {
                return Self::empty();
            }
            let write_bit = if matches!(m.mode, MountAccessMode::ReadWrite) {
                MOUNT_NS_PERM_WRITE
            } else {
                0
            };
            Self {
                occupied: true,
                mount_id: m.mount_id,
                volume_id: m.volume_ref.resource_id,
                volume_gen: m.volume_ref.generation,
                namespace_id: m.namespace_ref.resource_id,
                ns_version,
                session_id: m.session_id,
                perms_mask: MOUNT_NS_PERM_READ | write_bit,
                target_path: m.target_path,
                target_len: m.target_len,
            }
        }
    }
}
