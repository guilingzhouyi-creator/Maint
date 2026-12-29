//! Shared 128-bucket open-addressing FNV-1a name index with 4-byte inline prefix fast-reject
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap).
//!
//! Used by both `CatalogProjectionView` (Ring 2 read-only projection) and `IdlSchemaRegistry`
//! (Ring 1 authoritative IDL contract registry).

use crate::error::KernelErrorCode;

/// Sentinel marking an unoccupied bucket in [`NameBucketIndex128`].
pub const NAME_BUCKET_EMPTY: u8 = u8::MAX;

/// Compute the 7-bit folded FNV-1a bucket index (`0..128`) for a command/service name.
#[inline(always)]
#[must_use]
pub const fn fnv1a32_bucket_128(bytes: &[u8]) -> usize {
    let mut h = 0x811C_9DC5u32;
    let mut i = 0usize;
    while i < bytes.len() {
        h ^= bytes[i] as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    ((h ^ (h >> 7)) as usize) & 127
}

/// Pack up to the first 4 bytes of `bytes` into a big-endian `u32` (GermanString-style fast reject).
#[inline(always)]
#[must_use]
pub const fn inline_prefix4(bytes: &[u8]) -> u32 {
    if bytes.len() >= 4 {
        return u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    let b0 = if !bytes.is_empty() { bytes[0] } else { 0 };
    let b1 = if bytes.len() > 1 { bytes[1] } else { 0 };
    let b2 = if bytes.len() > 2 { bytes[2] } else { 0 };
    u32::from_be_bytes([b0, b1, b2, 0])
}

/// Build the matching bitmask for `prefix.len().min(4)` leading bytes of [`inline_prefix4`].
#[inline(always)]
#[must_use]
pub const fn inline_prefix4_mask(prefix_len: usize) -> u32 {
    match prefix_len {
        0 => 0x0000_0000,
        1 => 0xFF00_0000,
        2 => 0xFFFF_0000,
        3 => 0xFFFF_FF00,
        _ => 0xFFFF_FFFF,
    }
}

/// 6-bit Fibonacci multiplicative bucket index (`0..64`) for a 4-byte ASCII prefix.
#[inline(always)]
#[must_use]
pub const fn prefix4_bucket(p4: u32) -> usize {
    (p4.wrapping_mul(0x9E37_79B1) >> 26) as usize
}

/// Pack up to the first 8 bytes of `bytes` into a big-endian `u64` for exact `<= 8` byte prefix matching.
#[inline(always)]
#[must_use]
pub const fn inline_prefix8(bytes: &[u8]) -> u64 {
    if bytes.len() >= 8 {
        return u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
    }
    let b0 = if !bytes.is_empty() { bytes[0] } else { 0 };
    let b1 = if bytes.len() > 1 { bytes[1] } else { 0 };
    let b2 = if bytes.len() > 2 { bytes[2] } else { 0 };
    let b3 = if bytes.len() > 3 { bytes[3] } else { 0 };
    let b4 = if bytes.len() > 4 { bytes[4] } else { 0 };
    let b5 = if bytes.len() > 5 { bytes[5] } else { 0 };
    let b6 = if bytes.len() > 6 { bytes[6] } else { 0 };
    u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, 0])
}

/// Build the matching bitmask for `prefix.len().min(8)` leading bytes of [`inline_prefix8`].
#[inline(always)]
#[must_use]
pub const fn inline_prefix8_mask(prefix_len: usize) -> u64 {
    match prefix_len {
        0 => 0x0000_0000_0000_0000,
        1 => 0xFF00_0000_0000_0000,
        2 => 0xFFFF_0000_0000_0000,
        3 => 0xFFFF_FF00_0000_0000,
        4 => 0xFFFF_FFFF_0000_0000,
        5 => 0xFFFF_FFFF_FF00_0000,
        6 => 0xFFFF_FFFF_FFFF_0000,
        7 => 0xFFFF_FFFF_FFFF_FF00,
        _ => 0xFFFF_FFFF_FFFF_FFFF,
    }
}

/// 128-bucket linear-probing name hash table mapping ASCII names to `0..64` slot indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameBucketIndex128 {
    buckets: [u8; 128],
}

impl Default for NameBucketIndex128 {
    fn default() -> Self {
        Self::new()
    }
}

impl NameBucketIndex128 {
    /// All-zero sentinel allowing `.bss` (`SHT_NOBITS`) placement before `clear()` at startup.
    pub const ZERO: Self = Self { buckets: [0; 128] };

    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [NAME_BUCKET_EMPTY; 128],
        }
    }

    #[inline(always)]
    pub fn clear(&mut self) {
        self.buckets = [NAME_BUCKET_EMPTY; 128];
    }

    /// Fallibly insert `slot` (`< 255`) under `name`, failing closed on invalid input or full table.
    #[inline]
    pub fn try_insert(&mut self, slot: usize, name: &[u8]) -> Result<(), KernelErrorCode> {
        if slot >= usize::from(NAME_BUCKET_EMPTY) || name.is_empty() {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut b = fnv1a32_bucket_128(name);
        let mut probes = 0usize;
        while probes < 128 {
            let cur = self.buckets[b];
            if cur == NAME_BUCKET_EMPTY || usize::from(cur) == slot {
                self.buckets[b] = slot as u8;
                return Ok(());
            }
            b = (b + 1) & 127;
            probes += 1;
        }
        Err(KernelErrorCode::QuotaExceeded)
    }

    /// Insert `slot` (`< 255`) under `name` (idempotent if `slot` is already in its probe chain).
    #[inline]
    pub fn insert(&mut self, slot: usize, name: &[u8]) {
        if self.try_insert(slot, name).is_err() {
            // Bounded capacity callers use `try_insert` to observe saturation explicitly.
        }
    }

    /// Probe for `name`, invoking `matches_slot(slot_idx)` only on candidate bucket hits.
    #[inline]
    #[must_use]
    pub fn lookup<F>(&self, name: &[u8], mut matches_slot: F) -> Option<usize>
    where
        F: FnMut(usize) -> bool,
    {
        if name.is_empty() {
            return None;
        }
        let mut b = fnv1a32_bucket_128(name);
        let mut probes = 0usize;
        while probes < 128 {
            let slot_u8 = self.buckets[b];
            if slot_u8 == NAME_BUCKET_EMPTY {
                return None;
            }
            let idx = usize::from(slot_u8);
            if matches_slot(idx) {
                return Some(idx);
            }
            b = (b + 1) & 127;
            probes += 1;
        }
        None
    }
}
