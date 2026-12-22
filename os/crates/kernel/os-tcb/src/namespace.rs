//! Plan 9-inspired per-TCB namespace with canonical URI prefixes, monotonic `rfork`
//! intersection, capability-revocation linkage, and redacted `ns.stat`.

use os_abi::error::KernelErrorCode;
use os_abi::policy::StaticUriPrefix;
use os_abi::uri::{CanonicalUri, bytes_eq, prefix_bytes_match as prefix_contains};

/// Namespace permission bits (closed set; unknown bits rejected).
pub const NS_PERM_READ: u8 = 1 << 0;
pub const NS_PERM_WRITE: u8 = 1 << 1;
pub const NS_PERM_CONFIGURE: u8 = 1 << 2;
pub const NS_PERM_REVOKE: u8 = 1 << 3;
pub const NS_PERM_ALL: u8 = NS_PERM_READ | NS_PERM_WRITE | NS_PERM_CONFIGURE | NS_PERM_REVOKE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_prefix: StaticUriPrefix,
    pub provider_domain_id: u32,
    pub cap_id: u32,
    pub cap_generation: u32,
    pub owner_domain_id: u32,
    pub perms: u8,
    pub live: bool,
}

impl MountEntry {
    /// True iff this live mount is a `perms == 0` deny-shadow blocking fallback to a
    /// wider parent prefix (prevents privilege escalation after `rfork` or cap revoke).
    #[must_use]
    pub const fn is_deny_shadow(&self) -> bool {
        self.live && self.perms == 0
    }
}

/// Redacted namespace statistics (never leaks cap ids, badges, or provider internals).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceStat {
    pub ns_id: u32,
    pub mount_count: u16,
    pub readable_count: u16,
    pub writable_count: u16,
    pub redacted: bool,
}

#[inline]
fn pack_head8_and_mask(bytes: &[u8]) -> (u64, u64) {
    let mut head = [0u8; 8];
    let n = bytes.len().min(8);
    head[..n].copy_from_slice(&bytes[..n]);
    let mask = if n == 8 {
        u64::MAX
    } else if n == 0 {
        0
    } else {
        (1u64 << (n * 8)) - 1
    };
    (u64::from_le_bytes(head), mask)
}

/// Fixed-capacity SoA namespace mount table kept compacted in descending prefix-length order
/// with an 8-byte branchless pre-filter (`prefix_lens`/`prefix_head8`/`prefix_mask8`).
#[derive(Debug, Clone)]
pub struct NamespaceTable<const N: usize> {
    pub ns_id: u32,
    pub owner_domain_id: u32,
    prefix_lens: [u8; N],
    prefix_head8: [u64; N],
    prefix_mask8: [u64; N],
    live_len: usize,
    mounts: [MountEntry; N],
}

impl<const N: usize> NamespaceTable<N> {
    const fn empty_entry() -> MountEntry {
        MountEntry {
            mount_prefix: StaticUriPrefix::empty(),
            provider_domain_id: 0,
            cap_id: 0,
            cap_generation: 0,
            owner_domain_id: 0,
            perms: 0,
            live: false,
        }
    }

    #[must_use]
    pub const fn new(ns_id: u32, owner_domain_id: u32) -> Self {
        Self {
            ns_id,
            owner_domain_id,
            prefix_lens: [0u8; N],
            prefix_head8: [0u64; N],
            prefix_mask8: [0u64; N],
            live_len: 0,
            mounts: [const { Self::empty_entry() }; N],
        }
    }

    #[inline]
    fn set_slot(&mut self, idx: usize, entry: MountEntry) {
        let p = entry.mount_prefix.as_bytes();
        let (head8, mask8) = pack_head8_and_mask(p);
        self.prefix_lens[idx] = p.len() as u8;
        self.prefix_head8[idx] = head8;
        self.prefix_mask8[idx] = mask8;
        self.mounts[idx] = entry;
    }

    #[inline]
    fn copy_slot(&mut self, dst: usize, src: usize) {
        self.prefix_lens[dst] = self.prefix_lens[src];
        self.prefix_head8[dst] = self.prefix_head8[src];
        self.prefix_mask8[dst] = self.prefix_mask8[src];
        self.mounts[dst] = self.mounts[src];
    }

    #[inline]
    fn clear_slot(&mut self, idx: usize) {
        self.prefix_lens[idx] = 0;
        self.prefix_head8[idx] = 0;
        self.prefix_mask8[idx] = 0;
        self.mounts[idx] = Self::empty_entry();
    }

    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_len
    }

    /// Bind `prefix` to `provider_domain_id` at `cap_id/cap_generation`.
    /// Replacing an existing same-prefix mount requires the same owner domain or
    /// `NS_PERM_REVOKE`; subsuming another domain's mount without `REVOKE` fails closed.
    // ALLOW_REASON: explicit kernel binding fields without wrapping structs
    #[allow(clippy::too_many_arguments)]
    pub fn bind(
        &mut self,
        prefix: &StaticUriPrefix,
        provider_domain_id: u32,
        cap_id: u32,
        cap_generation: u32,
        caller_domain_id: u32,
        perms: u8,
    ) -> Result<(), KernelErrorCode> {
        prefix.validate()?;
        if provider_domain_id == 0
            || cap_id == 0
            || cap_generation == 0
            || caller_domain_id == 0
            || perms == 0
            || (perms & !NS_PERM_ALL) != 0
            || (perms & NS_PERM_CONFIGURE) == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let has_revoke = (perms & NS_PERM_REVOKE) != 0;
        let prefix_bytes = prefix.as_bytes();
        let limit = self.live_len.min(N);
        // Reject authority-domain hijacking via a broader prefix subsuming another owner.
        let mut idx = 0usize;
        while idx < N {
            if idx >= limit {
                break;
            }
            let existing = &self.mounts[idx];
            if existing.provider_domain_id != provider_domain_id
                && prefix_contains(prefix_bytes, existing.mount_prefix.as_bytes())
                && !has_revoke
            {
                return Err(KernelErrorCode::PermissionDenied);
            }
            idx += 1;
        }
        let mut idx = 0usize;
        while idx < N {
            if idx >= limit {
                break;
            }
            if bytes_eq(self.mounts[idx].mount_prefix.as_bytes(), prefix_bytes) {
                let existing = &mut self.mounts[idx];
                if (existing.is_deny_shadow() || existing.owner_domain_id != caller_domain_id)
                    && !has_revoke
                {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                self.set_slot(
                    idx,
                    MountEntry {
                        mount_prefix: *prefix,
                        provider_domain_id,
                        cap_id,
                        cap_generation,
                        owner_domain_id: caller_domain_id,
                        perms,
                        live: true,
                    },
                );
                return Ok(());
            }
            idx += 1;
        }
        if limit >= N {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let new_len = prefix_bytes.len();
        let mut insert_at = limit;
        let mut i = 0usize;
        while i < N {
            if i >= limit {
                break;
            }
            if self.mounts[i].mount_prefix.as_bytes().len() < new_len {
                insert_at = i;
                break;
            }
            i += 1;
        }
        let mut shift = limit;
        let mut steps = 0usize;
        while shift > insert_at && steps < N {
            self.copy_slot(shift, shift - 1);
            shift -= 1;
            steps += 1;
        }
        self.set_slot(
            insert_at,
            MountEntry {
                mount_prefix: *prefix,
                provider_domain_id,
                cap_id,
                cap_generation,
                owner_domain_id: caller_domain_id,
                perms,
                live: true,
            },
        );
        self.live_len = limit + 1;
        Ok(())
    }

    pub fn unbind(
        &mut self,
        prefix: &StaticUriPrefix,
        caller_domain_id: u32,
    ) -> Result<(), KernelErrorCode> {
        let prefix_bytes = prefix.as_bytes();
        let limit = self.live_len.min(N);
        let mut found = None;
        let mut i = 0usize;
        while i < N {
            if i >= limit {
                break;
            }
            if bytes_eq(self.mounts[i].mount_prefix.as_bytes(), prefix_bytes) {
                found = Some(i);
                break;
            }
            i += 1;
        }
        let Some(pos) = found else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        // Deny-shadow entries cannot be unbound to unmask a broader parent prefix.
        if self.mounts[pos].is_deny_shadow() || self.mounts[pos].owner_domain_id != caller_domain_id
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let mut shift = pos;
        while shift + 1 < N {
            if shift + 1 >= limit {
                break;
            }
            self.copy_slot(shift, shift + 1);
            shift += 1;
        }
        self.live_len = limit - 1;
        self.clear_slot(self.live_len);
        Ok(())
    }

    /// Longest-prefix mount lookup including `perms == 0` deny-shadow sentinels.
    /// Uses compact 8-byte head/mask pre-filter to skip non-matching cold `MountEntry` records.
    #[inline]
    #[must_use]
    pub fn lookup_raw(&self, uri: &CanonicalUri) -> Option<&MountEntry> {
        let bytes = uri.as_bytes();
        let (uri_head8, _) = pack_head8_and_mask(bytes);
        let uri_len = bytes.len();
        let limit = self.live_len.min(N);
        let mut idx = 0usize;
        while idx < N {
            if idx >= limit {
                break;
            }
            if uri_len >= usize::from(self.prefix_lens[idx])
                && (uri_head8 & self.prefix_mask8[idx]) == self.prefix_head8[idx]
            {
                let entry = &self.mounts[idx];
                if prefix_contains(entry.mount_prefix.as_bytes(), bytes) {
                    return Some(entry);
                }
            }
            idx += 1;
        }
        None
    }

    /// Longest-prefix mount lookup for a canonical URI.
    ///
    /// If the longest matching entry is a `perms == 0` deny-shadow sentinel, lookup returns
    /// `None` (access denied) and NEVER falls back to a broader parent mount.
    #[must_use]
    pub fn lookup(&self, uri: &CanonicalUri) -> Option<&MountEntry> {
        match self.lookup_raw(uri) {
            Some(entry) if !entry.is_deny_shadow() => Some(entry),
            _ => None,
        }
    }

    /// Monotonic `rfork`: derive a child namespace whose mounts are the intersection of the
    /// parent mounts with `child_mask` (children can never gain permissions).
    ///
    /// Mounts whose intersection yields `0` are preserved as `perms == 0` deny-shadow entries
    /// so deeper restricted mounts still shadow broader parent prefixes.
    pub fn rfork(
        &self,
        child_ns_id: u32,
        child_owner_domain_id: u32,
        child_mask: u8,
    ) -> Result<NamespaceTable<N>, KernelErrorCode> {
        if child_ns_id == 0
            || child_owner_domain_id == 0
            || child_mask == 0
            || (child_mask & !NS_PERM_ALL) != 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let limit = self.live_len.min(N);
        let mut child = NamespaceTable::new(child_ns_id, child_owner_domain_id);
        let mut i = 0usize;
        while i < N {
            if i >= limit {
                break;
            }
            let entry = self.mounts[i];
            child.prefix_lens[i] = self.prefix_lens[i];
            child.prefix_head8[i] = self.prefix_head8[i];
            child.prefix_mask8[i] = self.prefix_mask8[i];
            child.mounts[i] = MountEntry {
                mount_prefix: entry.mount_prefix,
                provider_domain_id: entry.provider_domain_id,
                cap_id: entry.cap_id,
                cap_generation: entry.cap_generation,
                owner_domain_id: entry.owner_domain_id,
                perms: entry.perms & child_mask,
                live: true,
            };
            i += 1;
        }
        child.live_len = limit;
        Ok(child)
    }

    /// Capability revocation linkage: revoke every mount bound to `cap_id`/`generation`.
    /// If a broader live mount covers a revoked sub-mount, convert the revoked sub-mount into
    /// a `perms == 0` deny-shadow so revocation never widens access to a parent mount.
    pub fn on_cap_revoked(&mut self, cap_id: u32, cap_generation: u32) -> usize {
        let mut removed = 0usize;
        let len = self.live_len;
        let mut idx = 0usize;
        while idx < len {
            let entry = self.mounts[idx];
            if entry.cap_id != cap_id || entry.cap_generation != cap_generation {
                idx += 1;
                continue;
            }
            let entry_bytes = entry.mount_prefix.as_bytes();
            let covered_by_broader = ((idx + 1)..len).any(|other_idx| {
                let other = self.mounts[other_idx];
                other.live
                    && !other.is_deny_shadow()
                    && !(other.cap_id == cap_id && other.cap_generation == cap_generation)
                    && other.mount_prefix.as_bytes().len() < entry_bytes.len()
                    && prefix_contains(other.mount_prefix.as_bytes(), entry_bytes)
            });
            if covered_by_broader {
                self.mounts[idx].perms = 0;
                self.mounts[idx].cap_id = 0;
                self.mounts[idx].cap_generation = 0;
            } else {
                self.mounts[idx].live = false;
            }
            removed += 1;
            idx += 1;
        }
        if removed > 0 {
            let mut write = 0usize;
            let mut read = 0usize;
            while read < len {
                if self.mounts[read].live {
                    if write != read {
                        self.copy_slot(write, read);
                    }
                    write += 1;
                }
                read += 1;
            }
            let mut clear = write;
            while clear < len {
                self.clear_slot(clear);
                clear += 1;
            }
            self.live_len = write;
        }
        removed
    }

    #[must_use]
    pub fn stat(&self) -> NamespaceStat {
        let mut stat = NamespaceStat {
            ns_id: self.ns_id,
            mount_count: 0,
            readable_count: 0,
            writable_count: 0,
            redacted: true,
        };
        let limit = self.live_len.min(N);
        let mut idx = 0usize;
        while idx < N {
            if idx >= limit {
                break;
            }
            let entry = &self.mounts[idx];
            stat.mount_count = stat.mount_count.saturating_add(1);
            if (entry.perms & NS_PERM_READ) != 0 {
                stat.readable_count = stat.readable_count.saturating_add(1);
            }
            if (entry.perms & NS_PERM_WRITE) != 0 {
                stat.writable_count = stat.writable_count.saturating_add(1);
            }
            idx += 1;
        }
        stat
    }
}
