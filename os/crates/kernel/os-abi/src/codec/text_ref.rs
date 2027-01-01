//! Cross-domain region-bound text descriptors and zero-heap generational string pools (`os-abi`).
//!
//! Enforces strict anti-ABA ownership and checked range validation across Ring 0/1/2 boundaries:
//! - [`TextRef`]: 16-byte `#[repr(C)]` region/generation/offset/length descriptor (zero-length
//!   does NOT exempt region or generation checks).
//! - [`GenStringHandle`] + [`FixedStringPool`]: zero-heap, `.bss`-safe deduplicating string pool
//!   whose handles carry `(pool_id, generation)` and fail closed across `clear()` or pool swap.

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
