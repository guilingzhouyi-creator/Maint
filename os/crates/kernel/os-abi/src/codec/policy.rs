//! Zero-allocation static policy and budget context descriptors for TCB governance.

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    ABI_BUDGET_CTX_MAGIC, ABI_VERSION, SVC_POLICY_URI_BYTES, SVC_PRINCIPAL_MAX, SVC_TIER_MAX,
};
use crate::error::KernelErrorCode;
use crate::uri::CanonicalUri;

/// Fixed-capacity canonical URI prefix (max 64 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticUriPrefix {
    pub len: u16,
    pub bytes: [u8; SVC_POLICY_URI_BYTES],
}

const _: () = {
    assert!(SVC_POLICY_URI_BYTES == 64);
    assert!(core::mem::size_of::<StaticUriPrefix>() == 66);
    assert!(core::mem::align_of::<StaticUriPrefix>() == 2);
};

/// Verify `buf[len..64]` are all zero via 8 unrolled constant-offset word checks
/// (zero loops, zero `memcmp`, zero dynamic array indexing).
#[inline]
#[must_use]
pub(crate) fn tail_all_zero_64(buf: &[u8; 64], len: usize) -> bool {
    macro_rules! check_word {
        ($base:literal) => {{
            if $base >= len {
                let word = u64::from_ne_bytes([
                    buf[$base],
                    buf[$base + 1],
                    buf[$base + 2],
                    buf[$base + 3],
                    buf[$base + 4],
                    buf[$base + 5],
                    buf[$base + 6],
                    buf[$base + 7],
                ]);
                if word != 0 {
                    return false;
                }
            } else if $base + 8 > len {
                let skip = len - $base;
                let word = u64::from_le_bytes([
                    buf[$base],
                    buf[$base + 1],
                    buf[$base + 2],
                    buf[$base + 3],
                    buf[$base + 4],
                    buf[$base + 5],
                    buf[$base + 6],
                    buf[$base + 7],
                ]);
                if (word >> (skip * 8)) != 0 {
                    return false;
                }
            }
        }};
    }
    check_word!(0);
    check_word!(8);
    check_word!(16);
    check_word!(24);
    check_word!(32);
    check_word!(40);
    check_word!(48);
    check_word!(56);
    true
}

impl StaticUriPrefix {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0u8; SVC_POLICY_URI_BYTES],
        }
    }

    pub fn from_canonical(uri: &CanonicalUri) -> Result<Self, KernelErrorCode> {
        let raw = uri.as_bytes();
        if raw.is_empty() || raw.len() > SVC_POLICY_URI_BYTES {
            return Err(KernelErrorCode::UriTooLong);
        }
        let Ok(len) = u16::try_from(raw.len()) else {
            return Err(KernelErrorCode::UriTooLong);
        };
        let mut out = Self::empty();
        out.len = len;
        out.bytes
            .get_mut(..raw.len())
            .ok_or(KernelErrorCode::UriTooLong)?
            .copy_from_slice(raw);
        Ok(out)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let len = usize::from(self.len).min(self.bytes.len());
        self.bytes.get(..len).unwrap_or(&[])
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    pub fn as_canonical(&self) -> Result<CanonicalUri, KernelErrorCode> {
        let len = usize::from(self.len);
        if len == 0 || len > self.bytes.len() || self.len > SVC_POLICY_URI_BYTES as u16 {
            return Err(KernelErrorCode::InvalidUri);
        }
        CanonicalUri::from_canonical_bytes(self.as_bytes())
    }

    pub fn copy_to(&self, dst: &mut [u8]) -> Result<usize, KernelErrorCode> {
        let raw = self.as_bytes();
        if raw.is_empty() || dst.len() < raw.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        if !write_bytes(dst, 0, raw) {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        Ok(raw.len())
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        let len = usize::from(self.len);
        if len == 0 || len > SVC_POLICY_URI_BYTES {
            return Err(KernelErrorCode::InvalidUri);
        }
        if !tail_all_zero_64(&self.bytes, len) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let _ = self.as_canonical()?;
        Ok(())
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.bytes[0] == 0
    }
}

/// Fixed-capacity principal authorization ceiling.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalCeiling {
    pub kind: u8,
    pub max_tier: u8,
    pub require_elicitation_for_t2: u8,
    pub allow_subprocesses: u8,
    pub max_targets: u64,
    pub max_bytes: u64,
    pub max_deletes: u64,
    pub max_subprocesses: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(core::mem::size_of::<PrincipalCeiling>() == 40);
    assert!(core::mem::align_of::<PrincipalCeiling>() == 8);
};

impl PrincipalCeiling {
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            kind: 0,
            max_tier: 0,
            require_elicitation_for_t2: 1,
            allow_subprocesses: 0,
            max_targets: 0,
            max_bytes: 0,
            max_deletes: 0,
            max_subprocesses: 0,
            reserved: 0,
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.kind > SVC_PRINCIPAL_MAX || self.max_tier > SVC_TIER_MAX {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.require_elicitation_for_t2 > 1 || self.allow_subprocesses > 1 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        Ok(())
    }

    #[must_use]
    pub const fn is_fit_for_parent(&self, parent: &Self) -> bool {
        self.kind == parent.kind
            && self.max_tier <= parent.max_tier
            && self.max_targets <= parent.max_targets
            && self.max_bytes <= parent.max_bytes
            && self.max_deletes <= parent.max_deletes
            && self.max_subprocesses <= parent.max_subprocesses
            && self.allow_subprocesses <= parent.allow_subprocesses
            && self.require_elicitation_for_t2 >= parent.require_elicitation_for_t2
    }
}

/// Default namespace mount binding inside a static policy.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticNamespaceBinding {
    pub mount_prefix: StaticUriPrefix,
    pub provider_scheme: StaticUriPrefix,
    pub target_root: StaticUriPrefix,
    pub read_only: u8,
    pub flags: u8,
    pub reserved: u16,
}

const _: () = {
    assert!(core::mem::size_of::<StaticNamespaceBinding>() == 202);
    assert!(core::mem::align_of::<StaticNamespaceBinding>() == 2);
};

impl StaticNamespaceBinding {
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            mount_prefix: StaticUriPrefix::empty(),
            provider_scheme: StaticUriPrefix::empty(),
            target_root: StaticUriPrefix::empty(),
            read_only: 0,
            flags: 0,
            reserved: 0,
        }
    }

    #[must_use]
    pub fn is_zeroed(&self) -> bool {
        self.mount_prefix.len == 0
            && self.provider_scheme.len == 0
            && self.target_root.len == 0
            && self.read_only == 0
            && self.flags == 0
            && self.reserved == 0
            && tail_all_zero_64(&self.mount_prefix.bytes, 0)
            && tail_all_zero_64(&self.provider_scheme.bytes, 0)
            && tail_all_zero_64(&self.target_root.bytes, 0)
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        self.mount_prefix.validate()?;
        self.provider_scheme.validate()?;
        let ps = self.provider_scheme.as_bytes();
        if ps.len() < 3
            || ps[ps.len() - 3] != b':'
            || ps[ps.len() - 2] != b'/'
            || ps[ps.len() - 1] != b'/'
        {
            return Err(KernelErrorCode::InvalidUri);
        }
        if !self.target_root.is_empty() {
            self.target_root.validate()?;
        }
        if self.read_only > 1 || self.flags != 0 || self.reserved != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }
}

/// 128 B budget context descriptor (CRC32C sealed).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetContextDesc {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub id: u32,
    pub generation: u32,
    pub owner_domain_id: u32,
    pub parent_id: u32,
    pub parent_generation: u32,
    pub reserved0: u32,
    pub epoch: u64,
    pub max_targets: u64,
    pub max_bytes: u64,
    pub max_deletes: u64,
    pub max_subprocesses: u32,
    pub reserved1: u32,
    pub time_quota_ticks: u64,
    pub consumed_targets: u64,
    pub consumed_bytes: u64,
    pub consumed_deletes: u64,
    pub consumed_subprocesses: u32,
    pub reserved2: u32,
    pub reserved3: u64,
    pub crc32c: u32,
    pub reserved4: u32,
}

const _: () = {
    assert!(core::mem::size_of::<BudgetContextDesc>() == 128);
    assert!(core::mem::align_of::<BudgetContextDesc>() == 8);
    assert!(core::mem::offset_of!(BudgetContextDesc, crc32c) == 120);
};

impl BudgetContextDesc {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.generation.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.parent_id.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.parent_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.max_targets.to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.max_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.max_deletes.to_le_bytes());
        let _ = write_bytes(&mut out, 64, &self.max_subprocesses.to_le_bytes());
        let _ = write_bytes(&mut out, 68, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut out, 72, &self.time_quota_ticks.to_le_bytes());
        let _ = write_bytes(&mut out, 80, &self.consumed_targets.to_le_bytes());
        let _ = write_bytes(&mut out, 88, &self.consumed_bytes.to_le_bytes());
        let _ = write_bytes(&mut out, 96, &self.consumed_deletes.to_le_bytes());
        let _ = write_bytes(&mut out, 104, &self.consumed_subprocesses.to_le_bytes());
        let _ = write_bytes(&mut out, 108, &self.reserved2.to_le_bytes());
        let _ = write_bytes(&mut out, 112, &self.reserved3.to_le_bytes());
        let _ = write_bytes(&mut out, 124, &self.reserved4.to_le_bytes());
        let crc = crc32c_abi(&out[..120]);
        let _ = write_bytes(&mut out, 120, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            id: read_u32_le(buf, 8),
            generation: read_u32_le(buf, 12),
            owner_domain_id: read_u32_le(buf, 16),
            parent_id: read_u32_le(buf, 20),
            parent_generation: read_u32_le(buf, 24),
            reserved0: read_u32_le(buf, 28),
            epoch: read_u64_le(buf, 32),
            max_targets: read_u64_le(buf, 40),
            max_bytes: read_u64_le(buf, 48),
            max_deletes: read_u64_le(buf, 56),
            max_subprocesses: read_u32_le(buf, 64),
            reserved1: read_u32_le(buf, 68),
            time_quota_ticks: read_u64_le(buf, 72),
            consumed_targets: read_u64_le(buf, 80),
            consumed_bytes: read_u64_le(buf, 88),
            consumed_deletes: read_u64_le(buf, 96),
            consumed_subprocesses: read_u32_le(buf, 104),
            reserved2: read_u32_le(buf, 108),
            reserved3: read_u64_le(buf, 112),
            crc32c: read_u32_le(buf, 120),
            reserved4: read_u32_le(buf, 124),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_BUDGET_CTX_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if self.id == 0 || self.generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.flags != 0
            || self.reserved0 != 0
            || self.reserved1 != 0
            || self.reserved2 != 0
            || self.reserved3 != 0
            || self.reserved4 != 0
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.parent_id != 0 && self.parent_generation == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.consumed_targets > self.max_targets
            || self.consumed_bytes > self.max_bytes
            || self.consumed_deletes > self.max_deletes
            || self.consumed_subprocesses > self.max_subprocesses
        {
            return Err(KernelErrorCode::BudgetExhausted);
        }
        let bytes = self.to_le_bytes();
        if crc32c_abi(&bytes[..120]) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

// ── Consolidated Submodule: `text_ref` ─────────────────────────────────────
/// Cross-domain region-bound text descriptors and zero-heap generational string pools (`os-abi`).
///
/// Enforces strict anti-ABA ownership and checked range validation across Ring 0/1/2 boundaries:
/// - [`TextRef`]: 16-byte `#[repr(C)]` region/generation/offset/length descriptor (zero-length
///   does NOT exempt region or generation checks).
/// - [`GenStringHandle`] + [`FixedStringPool`]: zero-heap, `.bss`-safe deduplicating string pool
///   whose handles carry `(pool_id, generation)` and fail closed across `clear()` or pool swap.
pub mod text_ref {
    use crate::crc32c::crc32c_abi;
    use crate::error::KernelErrorCode;

    /// 16-byte `#[repr(C)]` cross-domain descriptor referencing a UTF-8 slice inside a lease-bound region.
    ///
    /// Never embeds raw pointers or Rust references; the receiver resolves `region_id` to its own
    /// bounded lease and verifies `generation` + checked `[offset..offset + length]` bounds before use.
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct TextRef {
        pub region_id: u32,
        pub generation: u32,
        pub offset: u32,
        pub length: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<TextRef>() == 16);
        assert!(core::mem::align_of::<TextRef>() == 4);
    };

    impl TextRef {
        /// All-zero invalid sentinel (`region_id == 0`, `generation == 0`).
        pub const ZERO: Self = Self {
            region_id: 0,
            generation: 0,
            offset: 0,
            length: 0,
        };

        /// Validate region identity, active generation, and checked byte bounds inside `region_bytes`.
        ///
        /// Zero-length descriptors (`length == 0`) are NOT exempt from `region_id` or `generation` checks.
        pub fn validate_bytes_in_region<'a>(
            &self,
            expected_region_id: u32,
            active_generation: u32,
            region_bytes: &'a [u8],
        ) -> Result<&'a [u8], KernelErrorCode> {
            if expected_region_id == 0 || self.region_id != expected_region_id {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            if active_generation == 0 || self.generation != active_generation {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            let off = self.offset as usize;
            let len = self.length as usize;
            if off > region_bytes.len() || len > region_bytes.len() - off {
                return Err(KernelErrorCode::Overrun);
            }
            Ok(&region_bytes[off..off + len])
        }

        /// Validate region identity, active generation, checked byte bounds, and complete UTF-8 validity.
        pub fn validate_in_region<'a>(
            &self,
            expected_region_id: u32,
            active_generation: u32,
            region_bytes: &'a [u8],
        ) -> Result<&'a str, KernelErrorCode> {
            let slice =
                self.validate_bytes_in_region(expected_region_id, active_generation, region_bytes)?;
            core::str::from_utf8(slice).map_err(|_| KernelErrorCode::InvalidField)
        }
    }

    /// 8-byte `#[repr(C)]` generational handle referencing an interned slice in [`FixedStringPool`].
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct GenStringHandle {
        pub pool_id: u16,
        pub generation: u16,
        pub offset: u16,
        pub len: u16,
    }

    const _: () = {
        assert!(core::mem::size_of::<GenStringHandle>() == 8);
        assert!(core::mem::align_of::<GenStringHandle>() == 2);
    };

    impl GenStringHandle {
        /// All-zero invalid handle sentinel (`pool_id == 0`, `generation == 0`).
        pub const ZERO: Self = Self {
            pool_id: 0,
            generation: 0,
            offset: 0,
            len: 0,
        };
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct PoolSlot {
        hash32: u32,
        offset: u16,
        len: u16,
    }

    impl PoolSlot {
        const ZERO: Self = Self {
            hash32: 0,
            offset: 0,
            len: 0,
        };
    }

    #[inline]
    fn hash_bytes_crc32c(bytes: &[u8]) -> u32 {
        crc32c_abi(bytes)
    }

    /// Zero-heap, `.bss`-safe generational deduplicating string pool (`#![no_std]`).
    ///
    /// Prevents offset-reuse ABA bugs across resets: calling [`Self::clear`] scrubs all active bytes
    /// and bumps `generation` (retiring permanently at `u16::MAX` without wrap-around). Handles from
    /// a different `pool_id` or stale `generation` are unconditionally rejected.
    pub struct FixedStringPool<const BYTES: usize, const SLOTS: usize> {
        buf: [u8; BYTES],
        slots: [PoolSlot; SLOTS],
        used_bytes: u16,
        count: u16,
        pool_id: u16,
        generation: u16,
        retired: bool,
    }

    impl<const BYTES: usize, const SLOTS: usize> FixedStringPool<BYTES, SLOTS> {
        /// All-zero sentinel ensuring `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
        pub const ZERO: Self = Self {
            buf: [0u8; BYTES],
            slots: [PoolSlot::ZERO; SLOTS],
            used_bytes: 0,
            count: 0,
            pool_id: 0,
            generation: 0,
            retired: false,
        };

        /// Initialize an empty pool with a non-zero `pool_id` at generation `1`.
        pub fn init_zeroed(&mut self, pool_id: u16) -> Result<(), KernelErrorCode> {
            self.init_with_generation(pool_id, 1)
        }

        /// Initialize an empty pool with a non-zero `pool_id` and explicit non-zero starting generation
        /// (e.g., monotonic supervisor restart without colliding with prior-generation handles).
        pub fn init_with_generation(
            &mut self,
            pool_id: u16,
            initial_generation: u16,
        ) -> Result<(), KernelErrorCode> {
            if pool_id == 0
                || initial_generation == 0
                || BYTES > usize::from(u16::MAX)
                || SLOTS > usize::from(u16::MAX)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            self.buf = [0u8; BYTES];
            self.slots = [PoolSlot::ZERO; SLOTS];
            self.used_bytes = 0;
            self.count = 0;
            self.pool_id = pool_id;
            self.generation = initial_generation;
            self.retired = false;
            Ok(())
        }

        #[inline]
        #[must_use]
        pub const fn pool_id(&self) -> u16 {
            self.pool_id
        }

        #[inline]
        #[must_use]
        pub const fn generation(&self) -> u16 {
            self.generation
        }

        #[inline]
        #[must_use]
        pub const fn is_retired(&self) -> bool {
            self.retired
        }

        #[inline]
        #[must_use]
        pub const fn used_bytes(&self) -> usize {
            self.used_bytes as usize
        }

        #[inline]
        #[must_use]
        pub const fn entry_count(&self) -> usize {
            self.count as usize
        }

        /// Intern `s` with exact-byte deduplication; returns a generation-bound [`GenStringHandle`].
        pub fn intern(&mut self, s: &str) -> Result<GenStringHandle, KernelErrorCode> {
            if self.pool_id == 0 || self.generation == 0 {
                return Err(KernelErrorCode::NotInitialized);
            }
            if self.retired {
                return Err(KernelErrorCode::CapRetired);
            }
            let bytes = s.as_bytes();
            if bytes.len() > BYTES {
                return Err(KernelErrorCode::InvalidLength);
            }
            let hash32 = hash_bytes_crc32c(bytes);
            let active_slots = usize::from(self.count);
            for slot in &self.slots[..active_slots] {
                if slot.hash32 == hash32 && usize::from(slot.len) == bytes.len() {
                    let off = usize::from(slot.offset);
                    let end = off + bytes.len();
                    if end <= usize::from(self.used_bytes) && &self.buf[off..end] == bytes {
                        return Ok(GenStringHandle {
                            pool_id: self.pool_id,
                            generation: self.generation,
                            offset: slot.offset,
                            len: slot.len,
                        });
                    }
                }
            }
            if active_slots >= SLOTS {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            let used = usize::from(self.used_bytes);
            let Some(new_used) = used.checked_add(bytes.len()) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            if new_used > BYTES {
                return Err(KernelErrorCode::QuotaExceeded);
            }
            if !bytes.is_empty() {
                self.buf[used..new_used].copy_from_slice(bytes);
            }
            let offset = used as u16;
            let len = bytes.len() as u16;
            self.slots[active_slots] = PoolSlot {
                hash32,
                offset,
                len,
            };
            self.used_bytes = new_used as u16;
            self.count = (active_slots + 1) as u16;
            Ok(GenStringHandle {
                pool_id: self.pool_id,
                generation: self.generation,
                offset,
                len,
            })
        }

        /// Resolve `handle` strictly verifying pool identity, live generation, and checked bounds.
        pub fn get(&self, handle: GenStringHandle) -> Result<&str, KernelErrorCode> {
            if self.pool_id == 0 || self.generation == 0 {
                return Err(KernelErrorCode::NotInitialized);
            }
            if handle.pool_id != self.pool_id {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            if self.retired {
                return Err(KernelErrorCode::CapRetired);
            }
            if handle.generation != self.generation {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            let used = usize::from(self.used_bytes);
            let off = usize::from(handle.offset);
            let len = usize::from(handle.len);
            if off > used || len > used - off {
                return Err(KernelErrorCode::Overrun);
            }
            // Reject cross-entry slice forgery (e.g. interning `"ab"` and `"cd"` then forging `"bc"`):
            // every resolved handle must match an actual interned `(offset, len)` slot record.
            let active_slots = usize::from(self.count).min(SLOTS);
            let mut slot_found = false;
            let mut si = 0usize;
            while si < active_slots {
                let slot = self.slots[si];
                if slot.offset == handle.offset && slot.len == handle.len {
                    slot_found = true;
                    break;
                }
                si += 1;
            }
            if !slot_found {
                return Err(KernelErrorCode::InvalidField);
            }
            core::str::from_utf8(&self.buf[off..off + len])
                .map_err(|_| KernelErrorCode::InternalCorruption)
        }

        /// Project a verified [`GenStringHandle`] into a 16-byte cross-domain [`TextRef`].
        pub fn to_text_ref(&self, handle: GenStringHandle) -> Result<TextRef, KernelErrorCode> {
            let _ = self.get(handle)?;
            Ok(TextRef {
                region_id: u32::from(handle.pool_id),
                generation: u32::from(handle.generation),
                offset: u32::from(handle.offset),
                length: u32::from(handle.len),
            })
        }

        /// Resolve a [`TextRef`] strictly against this pool's region ID, live generation, and interned slots.
        pub fn resolve_text_ref(&self, tref: TextRef) -> Result<&str, KernelErrorCode> {
            if self.pool_id == 0 || self.generation == 0 {
                return Err(KernelErrorCode::NotInitialized);
            }
            if tref.region_id != u32::from(self.pool_id) {
                return Err(KernelErrorCode::OwnerMismatch);
            }
            if self.retired {
                return Err(KernelErrorCode::CapRetired);
            }
            if tref.generation != u32::from(self.generation) {
                return Err(KernelErrorCode::InvalidGeneration);
            }
            if tref.offset > u32::from(u16::MAX) || tref.length > u32::from(u16::MAX) {
                return Err(KernelErrorCode::Overrun);
            }
            let handle = GenStringHandle {
                pool_id: tref.region_id as u16,
                generation: tref.generation as u16,
                offset: tref.offset as u16,
                len: tref.length as u16,
            };
            let _ = tref.validate_in_region(
                u32::from(self.pool_id),
                u32::from(self.generation),
                &self.buf[..usize::from(self.used_bytes)],
            )?;
            self.get(handle)
        }

        /// Scrub all stored bytes and advance generation (retiring permanently at `u16::MAX`).
        pub fn clear(&mut self) {
            let used = usize::from(self.used_bytes).min(BYTES);
            self.buf[..used].fill(0);
            let active_slots = usize::from(self.count).min(SLOTS);
            self.slots[..active_slots].fill(PoolSlot::ZERO);
            self.used_bytes = 0;
            self.count = 0;
            if self.generation == u16::MAX {
                self.retired = true;
            } else if self.generation > 0 {
                self.generation += 1;
            }
        }
    }
}
