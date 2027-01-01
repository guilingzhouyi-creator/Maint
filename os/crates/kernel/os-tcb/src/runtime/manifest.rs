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

// ── Consolidated Submodule: `slab` ─────────────────────────────────────
/// Zero-ABA bitset slab arenas: `FlatSlabArena<T, N>` (`N <= 64`, backed by `GenSlotPool64`)
/// and `TieredSlabPool<T, CAP>` (`CAP <= 4096`, backed by `BitSet4096`, `#![forbid(unsafe_code)]`).
///
/// Permanently retires slots on `u32::MAX` generation exhaustion (zero ABA reuse, zero heap).
pub mod slab {
    use os_abi::bitset_pool::{BitSet4096, GenHandle, GenSlotPool64};
    use os_abi::error::KernelErrorCode;

    /// Generation-tagged handle referencing a slot inside [`FlatSlabArena`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct SlabHandle {
        pub slot: u16,
        pub generation: u32,
    }

    impl SlabHandle {
        #[inline(always)]
        #[must_use]
        pub const fn to_gen_handle(self) -> GenHandle {
            GenHandle::new(self.slot, self.generation)
        }

        #[inline(always)]
        #[must_use]
        pub const fn from_gen_handle(h: GenHandle) -> Self {
            Self {
                slot: h.slot,
                generation: h.generation,
            }
        }
    }

    /// Fixed-capacity flat slab arena (`1 <= N <= 64`, `GenSlotPool64`, zero-ABA retirement).
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct FlatSlabArena<T: Copy, const N: usize> {
        pool: GenSlotPool64<N>,
        items: [T; N],
    }

    impl<T: Copy, const N: usize> FlatSlabArena<T, N> {
        #[must_use]
        pub const fn new(empty_val: T) -> Self {
            Self {
                pool: GenSlotPool64::new(),
                items: [empty_val; N],
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn capacity(&self) -> usize {
            self.pool.capacity()
        }

        #[inline(always)]
        #[must_use]
        pub const fn live_count(&self) -> usize {
            self.pool.live_count()
        }

        #[inline(always)]
        #[must_use]
        pub const fn live_mask(&self) -> u64 {
            self.pool.live_mask()
        }

        #[inline(always)]
        #[must_use]
        pub const fn retired_mask(&self) -> u64 {
            self.pool.retired_mask()
        }

        /// Allocate one slot in `O(1)` via `trailing_zeros`, storing `value`.
        #[inline]
        pub fn alloc(&mut self, value: T) -> Result<SlabHandle, KernelErrorCode> {
            let h = self.pool.alloc()?;
            self.items[usize::from(h.slot)] = value;
            Ok(SlabHandle::from_gen_handle(h))
        }

        /// Generation-checked immutable lookup (`O(1)`).
        #[inline(always)]
        #[must_use]
        pub fn get(&self, handle: SlabHandle) -> Option<&T> {
            let idx = self.pool.resolve(handle.to_gen_handle()).ok()?;
            Some(&self.items[idx])
        }

        /// Generation-checked mutable lookup (`O(1)`).
        #[inline(always)]
        #[must_use]
        pub fn get_mut(&mut self, handle: SlabHandle) -> Option<&mut T> {
            let idx = self.pool.resolve(handle.to_gen_handle()).ok()?;
            Some(&mut self.items[idx])
        }

        /// Free a live slot, incrementing its generation or permanently retiring at `u32::MAX` (0 ABA).
        #[inline]
        pub fn free(&mut self, handle: SlabHandle, empty_val: T) -> Result<T, KernelErrorCode> {
            let idx = self.pool.free(handle.to_gen_handle())?;
            let prev = self.items[idx];
            self.items[idx] = empty_val;
            Ok(prev)
        }

        /// Visit only live slots via bit-scan (`mask &= mask - 1`).
        #[inline]
        pub fn for_each_live(&self, mut f: impl FnMut(SlabHandle, &T)) {
            let mut mask = self.pool.live_mask();
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if let Some(generation) = self.pool.generation_of(idx) {
                    f(
                        SlabHandle {
                            slot: idx as u16,
                            generation,
                        },
                        &self.items[idx],
                    );
                }
            }
        }
    }

    /// Two-level hierarchical bitset slab pool (`1 <= CAP <= 4096`, `O(1)` 2-level alloc/free, 0 ABA).
    #[repr(C, align(64))]
    #[derive(Debug, Clone)]
    pub struct TieredSlabPool<T: Copy, const CAP: usize = 256> {
        free_bits: BitSet4096,
        live_bits: BitSet4096,
        retired_bits: BitSet4096,
        live_count: usize,
        retired_count: usize,
        generations: [u32; CAP],
        items: [T; CAP],
    }

    impl<T: Copy, const CAP: usize> TieredSlabPool<T, CAP> {
        #[must_use]
        pub const fn new(empty_val: T) -> Self {
            assert!(CAP > 0 && CAP <= 4096);
            Self {
                free_bits: BitSet4096::new_filled(CAP),
                live_bits: BitSet4096::new_empty(),
                retired_bits: BitSet4096::new_empty(),
                live_count: 0,
                retired_count: 0,
                generations: [1u32; CAP],
                items: [empty_val; CAP],
            }
        }

        #[inline(always)]
        #[must_use]
        pub const fn capacity(&self) -> usize {
            CAP
        }

        #[inline(always)]
        #[must_use]
        pub const fn live_count(&self) -> usize {
            self.live_count
        }

        #[inline(always)]
        #[must_use]
        pub const fn retired_count(&self) -> usize {
            self.retired_count
        }

        #[inline(always)]
        fn resolve(&self, handle: GenHandle) -> Result<usize, KernelErrorCode> {
            let idx = usize::from(handle.slot);
            if idx >= CAP {
                return Err(KernelErrorCode::SlotNotFound);
            }
            if self.retired_bits.contains(idx) {
                return Err(KernelErrorCode::CapRetired);
            }
            if !self.live_bits.contains(idx) || self.generations[idx] != handle.generation {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            Ok(idx)
        }

        #[inline]
        pub fn alloc(&mut self, value: T) -> Result<GenHandle, KernelErrorCode> {
            let idx = self
                .free_bits
                .pop_first()
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            if idx >= CAP {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let _ = self.live_bits.set(idx);
            self.live_count += 1;
            self.items[idx] = value;
            Ok(GenHandle::new(idx as u16, self.generations[idx]))
        }

        #[inline(always)]
        #[must_use]
        pub fn get(&self, handle: GenHandle) -> Option<&T> {
            let idx = self.resolve(handle).ok()?;
            Some(&self.items[idx])
        }

        #[inline(always)]
        #[must_use]
        pub fn get_mut(&mut self, handle: GenHandle) -> Option<&mut T> {
            let idx = self.resolve(handle).ok()?;
            Some(&mut self.items[idx])
        }

        #[inline]
        pub fn free(&mut self, handle: GenHandle, empty_val: T) -> Result<T, KernelErrorCode> {
            let idx = self.resolve(handle)?;
            let prev = self.items[idx];
            self.items[idx] = empty_val;
            let _ = self.live_bits.clear(idx);
            self.live_count = self.live_count.saturating_sub(1);
            match self.generations[idx].checked_add(1) {
                Some(next_gen) => {
                    self.generations[idx] = next_gen;
                    let _ = self.free_bits.set(idx);
                }
                None => {
                    if self.retired_bits.set(idx) {
                        self.retired_count += 1;
                    }
                }
            }
            Ok(prev)
        }

        pub fn set_generation_for_audit(
            &mut self,
            idx: usize,
            generation: u32,
        ) -> Result<(), KernelErrorCode> {
            if idx >= CAP || generation == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            self.generations[idx] = generation;
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `state_boot` ─────────────────────────────────────
/// Boot-time kernel state initialization helpers (CSPRNG key derivation, default budget/TCB).
pub mod state_boot {
    use os_abi::arch_port::ArchPort;
    use os_abi::boot_info::KernelBootInfo;
    use os_abi::bus_frame::OperationManifest;
    use os_abi::constants::{ABI_DOM_AUDIT_KEY1, ABI_DOM_BOOT_GEN1};
    use os_abi::crypto::{domain_hash, is_entropy_healthy};
    use os_abi::error::KernelErrorCode;
    use os_abi::native_bus::{ApprovalAuthority, FrontendKind, NativePrincipalRole};
    use os_abi::policy_desc::StaticPolicyDesc;

    use crate::cspace::CapSpace;
    use crate::endpoint_ctx::{
        EndpointRegistry, EndpointRole, IsolatedEventQueue, RegisteredEndpoint,
    };
    use crate::governance::AuditRing;
    use crate::governance::approval::ApprovalQueue;
    use crate::governance::receipt::ReceiptTable;
    use crate::governance::static_policy::PolicyState;
    use crate::ipc::ReplyTable;
    use crate::manifest::ManifestTable;
    use crate::objects::budget::BudgetContext;
    use crate::state::KernelState;

    const fn default_boot_budget() -> BudgetContext {
        BudgetContext {
            id: 1,
            generation: 1,
            owner_domain_id: 1,
            parent_id: 0,
            parent_generation: 0,
            epoch: 0,
            max_targets: 1024,
            max_bytes: 1 << 30,
            max_deletes: 1024,
            max_subprocesses: 0,
            consumed_targets: 0,
            consumed_bytes: 0,
            consumed_deletes: 0,
            consumed_subprocesses: 0,
            delegated_targets: 0,
            delegated_bytes: 0,
            delegated_deletes: 0,
            revoked: false,
            reclaimed: false,
        }
    }

    impl<P: ArchPort, const CAPS: usize, const AUDIT: usize, const APPROVALS: usize>
        KernelState<P, CAPS, AUDIT, APPROVALS>
    {
        /// Strict boot initialization returning `Result`: validates boot info, policy, manifests,
        /// and derives the audit MAC key from arch CSPRNG + boot entropy seed (weak entropy fails).
        pub fn from_boot_info(
            boot: &KernelBootInfo,
            policy_desc: StaticPolicyDesc,
            manifests: &'static [OperationManifest],
            mut arch: P,
            approval_endpoint_badge: u64,
        ) -> Result<Self, KernelErrorCode> {
            boot.validate()?;
            let policy = PolicyState::from_desc(policy_desc, 1)?;
            let manifest_table = ManifestTable::new(manifests)?;
            let mut random = [0u8; 32];
            if arch.fill_random(&mut random).is_err() || !is_entropy_healthy(&random) {
                return Err(KernelErrorCode::EntropyUnavailable);
            }
            let mut key_input = [0u8; 64];
            key_input[..32].copy_from_slice(&boot.entropy_seed);
            key_input[32..].copy_from_slice(&random);
            let mut audit_key = domain_hash(ABI_DOM_AUDIT_KEY1, &key_input);
            let gen_hash = domain_hash(ABI_DOM_BOOT_GEN1, &key_input);
            let raw_gen = u64::from_le_bytes([
                gen_hash[0],
                gen_hash[1],
                gen_hash[2],
                gen_hash[3],
                gen_hash[4],
                gen_hash[5],
                gen_hash[6],
                gen_hash[7],
            ]);
            let boot_generation = raw_gen.max(1);
            let audit = AuditRing::new_configured(
                audit_key,
                boot_generation,
                1,
                if AUDIT >= 8 { 2 } else { 0 },
            );
            audit_key.fill(0);
            random.fill(0);
            key_input.fill(0);
            let mut endpoints = EndpointRegistry::new();
            let approver_handle_value = if approval_endpoint_badge != 0 {
                Some(endpoints.register(RegisteredEndpoint {
                    session_badge: approval_endpoint_badge,
                    owner_domain_id: 1,
                    role: EndpointRole::Approver,
                    principal_role: NativePrincipalRole::Human,
                    frontend: FrontendKind::Gui,
                    approval_authority: ApprovalAuthority::HumanSupervisor,
                })?)
            } else {
                None
            };
            Ok(Self {
                arch,
                tick: boot.boot_epoch_secs,
                boot_generation,
                policy,
                approvals: ApprovalQueue::new(approval_endpoint_badge),
                audit,
                budget: default_boot_budget(),
                cspace: CapSpace::new(),
                manifests: manifest_table,
                next_permit_id: 1,
                approval_endpoint_badge_value: approval_endpoint_badge,
                approver_handle_value,
                endpoints,
                caller_events: IsolatedEventQueue::new(),
                approval_events: IsolatedEventQueue::new(),
                receipts: ReceiptTable::new(),
                replies: ReplyTable::new(),
            })
        }
    }
}
