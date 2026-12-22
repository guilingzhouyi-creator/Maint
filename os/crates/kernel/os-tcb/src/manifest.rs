//! Static operation/tool manifest table and kernel-side metadata helpers.
//!
//! All manifest flag bit positions are unified directly onto `os_abi::constants::RING0_MANIFEST_*`
//! (single source of truth — zero divergence between ABI wire bits and TCB enforcement).

use os_abi::bus_frame::OperationManifest;
use os_abi::codec::{crc32c_const, is_all_zero};
use os_abi::constants::{
    ABI_MAX_CANONICAL_ARGS_BYTES, KERN_CAP_RIGHT_CONFIGURE, KERN_CAP_RIGHT_DELETE,
    KERN_CAP_RIGHT_READ, KERN_CAP_RIGHT_WRITE, KERN_MAX_CAP_TRANSFER_SLOTS,
    SVC_MANIFEST_ALLOW_SUBPROCESSES, SVC_MANIFEST_DESTRUCTIVE, SVC_MANIFEST_FLAG_ALL,
    SVC_MANIFEST_PUBLIC_DISCOVERY, SVC_MANIFEST_READ_ONLY, SVC_MANIFEST_REQUIRES_ELICITATION,
    SVC_MANIFEST_REQUIRES_GOV_ADMIN, SVC_TIER_MAX, SVC_TIER_T0_READ_ONLY, SVC_TIER_T2_ELEVATED,
};
use os_abi::error::KernelErrorCode;

#[must_use]
pub const fn manifest_is_read_only(manifest: &OperationManifest) -> bool {
    (manifest.manifest_flags & SVC_MANIFEST_READ_ONLY) != 0
        || manifest.required_tier == SVC_TIER_T0_READ_ONLY
}

#[must_use]
pub const fn manifest_is_destructive(manifest: &OperationManifest) -> bool {
    (manifest.manifest_flags & SVC_MANIFEST_DESTRUCTIVE) != 0
}

#[must_use]
pub const fn manifest_requires_elicitation(manifest: &OperationManifest) -> bool {
    (manifest.manifest_flags & SVC_MANIFEST_REQUIRES_ELICITATION) != 0
}

#[must_use]
pub const fn manifest_requires_gov_admin(manifest: &OperationManifest) -> bool {
    (manifest.manifest_flags & SVC_MANIFEST_REQUIRES_GOV_ADMIN) != 0
}

#[must_use]
pub const fn manifest_is_public_discovery(manifest: &OperationManifest) -> bool {
    manifest.required_tier == SVC_TIER_T0_READ_ONLY
        && (manifest.manifest_flags & SVC_MANIFEST_PUBLIC_DISCOVERY) != 0
}

/// Authoritative minimum capability rights required by the operation manifest (caller masks
/// can only narrow rights, never relax this minimum).
#[must_use]
pub const fn manifest_required_cap_rights(manifest: &OperationManifest) -> u32 {
    if manifest.required_tier == SVC_TIER_T0_READ_ONLY {
        return KERN_CAP_RIGHT_READ;
    }
    let mut rights = KERN_CAP_RIGHT_WRITE;
    if manifest_is_destructive(manifest) {
        rights |= KERN_CAP_RIGHT_DELETE;
    }
    if manifest.required_tier >= SVC_TIER_T2_ELEVATED || manifest_requires_gov_admin(manifest) {
        rights |= KERN_CAP_RIGHT_CONFIGURE;
    }
    rights
}

/// Static manifest lookup table bound at boot (no heap, linear bounded scan).
#[derive(Debug, Clone, Copy)]
pub struct ManifestTable<'a> {
    entries: &'a [OperationManifest],
}

impl<'a> ManifestTable<'a> {
    /// Validate every manifest at boot; any invalid, contradictory, subprocess-allowing, or
    /// duplicate `(domain_id, tool_id)` entry fails closed.
    pub fn new(entries: &'a [OperationManifest]) -> Result<Self, KernelErrorCode> {
        for (idx, manifest) in entries.iter().enumerate() {
            manifest.validate()?;
            // Zero-PTY / No-Shell hard invariant: subprocess execution is forbidden in Ring 0.
            if (manifest.manifest_flags & SVC_MANIFEST_ALLOW_SUBPROCESSES) != 0 {
                return Err(KernelErrorCode::PermissionDenied);
            }
            // Reject contradictory read-only / destructive / tier / admin flag combinations.
            let is_ro_flag = (manifest.manifest_flags & SVC_MANIFEST_READ_ONLY) != 0;
            let is_destr = (manifest.manifest_flags & SVC_MANIFEST_DESTRUCTIVE) != 0;
            let is_gov_admin = (manifest.manifest_flags & SVC_MANIFEST_REQUIRES_GOV_ADMIN) != 0;
            let is_elicit = (manifest.manifest_flags & SVC_MANIFEST_REQUIRES_ELICITATION) != 0;
            let is_public = (manifest.manifest_flags & SVC_MANIFEST_PUBLIC_DISCOVERY) != 0;
            if is_public
                && (manifest.required_tier != SVC_TIER_T0_READ_ONLY || is_destr || is_gov_admin)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if is_ro_flag && (is_destr || is_gov_admin) {
                return Err(KernelErrorCode::InvalidField);
            }
            if is_ro_flag && manifest.required_tier != SVC_TIER_T0_READ_ONLY {
                return Err(KernelErrorCode::InvalidField);
            }
            if manifest.required_tier == SVC_TIER_T0_READ_ONLY
                && (is_destr || is_gov_admin || is_elicit)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if manifest.max_args_bytes == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            for prior in &entries[..idx] {
                if prior.domain_id == manifest.domain_id && prior.tool_id == manifest.tool_id {
                    return Err(KernelErrorCode::ProviderConflict);
                }
            }
        }
        Ok(Self { entries })
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Lookup by `(domain_id, tool_id)`; missing manifest => `UnknownOpcode`.
    /// Uniqueness is proven at boot in `ManifestTable::new`, enabling early return on first hit.
    pub fn lookup(
        &self,
        domain_id: u16,
        tool_id: u32,
    ) -> Result<&'a OperationManifest, KernelErrorCode> {
        for manifest in self.entries {
            if manifest.domain_id == domain_id && manifest.tool_id == tool_id {
                return Ok(manifest);
            }
        }
        Err(KernelErrorCode::UnknownOpcode)
    }
}

/// Pack `(domain_id, op_id)` into a monotonic 64-bit lookup key.
#[inline]
#[must_use]
pub const fn pack_manifest_key(domain_id: u16, op_id: u32) -> u64 {
    ((domain_id as u64) << 32) | (op_id as u64)
}

const fn validate_manifest_const(manifest: &OperationManifest) -> Result<(), KernelErrorCode> {
    if manifest.tool_id == 0 || manifest.domain_id == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    if manifest.required_tier > SVC_TIER_MAX {
        return Err(KernelErrorCode::InvalidField);
    }
    if (manifest.manifest_flags & !SVC_MANIFEST_FLAG_ALL) != 0 {
        return Err(KernelErrorCode::UnknownFlag);
    }
    if (manifest.manifest_flags & SVC_MANIFEST_ALLOW_SUBPROCESSES) != 0 {
        return Err(KernelErrorCode::PermissionDenied);
    }
    if manifest.max_args_bytes == 0
        || (manifest.max_args_bytes as usize) > ABI_MAX_CANONICAL_ARGS_BYTES
    {
        return Err(KernelErrorCode::InvalidField);
    }
    if (manifest.max_cap_slots as u16) > KERN_MAX_CAP_TRANSFER_SLOTS {
        return Err(KernelErrorCode::InvalidTransfer);
    }
    if manifest.reserved0 != 0 || !is_all_zero(&manifest.reserved1) || manifest.reserved2 != 0 {
        return Err(KernelErrorCode::ReservedNonZero);
    }
    let is_ro_flag = (manifest.manifest_flags & SVC_MANIFEST_READ_ONLY) != 0;
    let is_destr = (manifest.manifest_flags & SVC_MANIFEST_DESTRUCTIVE) != 0;
    let is_gov_admin = (manifest.manifest_flags & SVC_MANIFEST_REQUIRES_GOV_ADMIN) != 0;
    let is_elicit = (manifest.manifest_flags & SVC_MANIFEST_REQUIRES_ELICITATION) != 0;
    let is_public = (manifest.manifest_flags & SVC_MANIFEST_PUBLIC_DISCOVERY) != 0;
    if is_public && (manifest.required_tier != SVC_TIER_T0_READ_ONLY || is_destr || is_gov_admin) {
        return Err(KernelErrorCode::InvalidField);
    }
    if is_ro_flag && (is_destr || is_gov_admin || manifest.required_tier != SVC_TIER_T0_READ_ONLY) {
        return Err(KernelErrorCode::InvalidField);
    }
    if manifest.required_tier == SVC_TIER_T0_READ_ONLY && (is_destr || is_gov_admin || is_elicit) {
        return Err(KernelErrorCode::InvalidField);
    }
    let body = manifest.to_le_bytes_unsealed();
    if crc32c_const(&body) != manifest.manifest_crc32c {
        return Err(KernelErrorCode::InvalidCrc);
    }
    Ok(())
}

const fn fill_eytzinger<const N: usize>(
    sorted_keys: &[u64; N],
    keys: &mut [u64; N],
    idx_map: &mut [u16; N],
    sorted_pos: usize,
    node_one_based: usize,
) -> usize {
    if node_one_based > N {
        return sorted_pos;
    }
    let pos = fill_eytzinger(sorted_keys, keys, idx_map, sorted_pos, node_one_based * 2);
    keys[node_one_based - 1] = sorted_keys[pos];
    idx_map[node_one_based - 1] = pos as u16;
    fill_eytzinger(sorted_keys, keys, idx_map, pos + 1, node_one_based * 2 + 1)
}

/// Compile-time validated, `.rodata`-resident Eytzinger branchless `O(log N)` manifest index.
#[derive(Debug, Clone, Copy)]
pub struct ConstManifestIndex<const N: usize> {
    keys: [u64; N],
    idx_map: [u16; N],
    manifests: [OperationManifest; N],
}

impl<const N: usize> ConstManifestIndex<N> {
    /// Validate, sort, reject duplicates, and pack into 1-based Eytzinger layout at compile time.
    pub const fn from_entries(
        mut entries: [OperationManifest; N],
    ) -> Result<Self, KernelErrorCode> {
        if N > u16::MAX as usize {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let mut i = 0usize;
        while i < N {
            if let Err(err) = validate_manifest_const(&entries[i]) {
                return Err(err);
            }
            i += 1;
        }
        // Compile-time insertion sort by packed `(domain_id, tool_id)` key.
        let mut s = 1usize;
        while s < N {
            let cur = entries[s];
            let cur_key = pack_manifest_key(cur.domain_id, cur.tool_id);
            let mut j = s;
            while j > 0 {
                let prev_key = pack_manifest_key(entries[j - 1].domain_id, entries[j - 1].tool_id);
                if prev_key > cur_key {
                    entries[j] = entries[j - 1];
                    j -= 1;
                } else {
                    break;
                }
            }
            entries[j] = cur;
            s += 1;
        }
        // Build sorted key array and fail closed on any duplicate key.
        let mut sorted_keys = [0u64; N];
        let mut k = 0usize;
        while k < N {
            let key = pack_manifest_key(entries[k].domain_id, entries[k].tool_id);
            if k > 0 && key == sorted_keys[k - 1] {
                return Err(KernelErrorCode::ProviderConflict);
            }
            sorted_keys[k] = key;
            k += 1;
        }
        let mut keys = [0u64; N];
        let mut idx_map = [0u16; N];
        let _ = fill_eytzinger(&sorted_keys, &mut keys, &mut idx_map, 0, 1);
        Ok(Self {
            keys,
            idx_map,
            manifests: entries,
        })
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        N
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    /// Expose the sorted manifest slice (for compatibility with slice-based `ManifestTable`).
    #[must_use]
    pub const fn as_slice(&self) -> &[OperationManifest] {
        &self.manifests
    }

    /// Branchless `O(log N)` Eytzinger probe touching at most `ceil(log2(N+1))` nodes.
    #[inline]
    pub fn lookup(
        &self,
        domain_id: u16,
        op_id: u32,
    ) -> Result<&OperationManifest, KernelErrorCode> {
        if N == 0 {
            return Err(KernelErrorCode::UnknownOpcode);
        }
        let target = pack_manifest_key(domain_id, op_id);
        let mut k = 1usize;
        while k <= N {
            let key = self.keys[k - 1];
            k = (k << 1) | usize::from(key < target);
        }
        k >>= k.trailing_ones() + 1;
        if k == 0 || self.keys[k - 1] != target {
            return Err(KernelErrorCode::UnknownOpcode);
        }
        let sorted_idx = usize::from(self.idx_map[k - 1]);
        Ok(&self.manifests[sorted_idx])
    }
}
