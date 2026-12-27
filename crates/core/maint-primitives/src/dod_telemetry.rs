//! `#![no_std]` Data-Oriented Design (DOD) and lossless/low-bias telemetry primitives.
//!
//! Generalized from Argus & WinRust hot paths with zero extra heap churn and zero
//! host-specific policy:
//! - [`SparseOrderTable`]: `O(k)` sparse dirty-list reset avoiding `O(N)` table clears.
//! - [`diffuse_idle_residual`]: 1D error-diffusion idle quantization preserving aggregate sums.
//! - [`quantize_pct_eighth_guarded`]: monotonic `1/8`% quantizer preserving alert edge semantics.
//! - [`TrigramBloom`]: self-shrinking power-of-two trigram Bloom filter (`16 B..=4 KiB`).
//! - [`AdaptiveSubtreeSet`]: `O(n log n)` sorted prefix matcher for batch directory/key filtering.

use alloc::vec;
use alloc::vec::Vec;

const UNSET_SLOT: u32 = u32::MAX;
const TRIGRAM_FIB_MULT: u32 = 0x9E37_79B1;
const BLOOM_MIN_BYTES: usize = 16;
const BLOOM_MAX_BYTES: usize = 4_096;

/// Flat dense slot-order table supporting `O(k)` reset of only touched entries.
#[derive(Debug, Clone)]
pub struct SparseOrderTable {
    slot_to_order: Vec<u32>,
    touched_slots: Vec<u32>,
}

impl SparseOrderTable {
    #[must_use]
    pub fn with_capacity(slot_count: usize) -> Self {
        Self {
            slot_to_order: vec![UNSET_SLOT; slot_count],
            touched_slots: Vec::new(),
        }
    }

    /// Record `slot` if not yet visited in the current round; returns its dense `0..k` order index.
    pub fn touch(&mut self, slot: usize) -> Option<u32> {
        if slot >= self.slot_to_order.len() {
            return None;
        }
        let existing = self.slot_to_order[slot];
        if existing != UNSET_SLOT {
            return Some(existing);
        }
        let order = u32::try_from(self.touched_slots.len()).ok()?;
        let slot_u32 = u32::try_from(slot).ok()?;
        self.slot_to_order[slot] = order;
        self.touched_slots.push(slot_u32);
        Some(order)
    }

    #[inline]
    #[must_use]
    pub fn get(&self, slot: usize) -> Option<u32> {
        let v = *self.slot_to_order.get(slot)?;
        (v != UNSET_SLOT).then_some(v)
    }

    #[inline]
    #[must_use]
    pub fn touched(&self) -> &[u32] {
        &self.touched_slots
    }

    /// Reset only the `k` slots touched since the previous reset (`O(k)`, never `O(N)`).
    pub fn reset_sparse(&mut self) {
        for slot in self.touched_slots.drain(..) {
            if let Some(cell) = self.slot_to_order.get_mut(slot as usize) {
                *cell = UNSET_SLOT;
            }
        }
    }
}

/// 1D error-diffusion idle quantizer: snaps tiny values to exact `0.0` (high RLE density)
/// while carrying rounding error in `residual_acc` so fleet/group totals stay unbiased.
#[inline]
pub fn diffuse_idle_residual(
    value: f64,
    residual_acc: &mut f64,
    idle_threshold: f64,
    quantum: f64,
) -> f64 {
    if !value.is_finite() || value <= 0.0 || quantum <= 0.0 {
        return 0.0;
    }
    if value >= idle_threshold {
        return value;
    }
    let adjusted = value + *residual_acc;
    if adjusted < quantum {
        *residual_acc = adjusted;
        0.0
    } else {
        let emitted = crate::stats::floor_f64(adjusted / quantum) * quantum;
        *residual_acc = adjusted - emitted;
        emitted
    }
}

/// Monotonic `1/8`% percentage quantizer returning fixed-point `0..=800` (`raw / 8.0`),
/// with guard offsets just below `75%`, `85%`, and `90%` alert thresholds so rounding up
/// never creates false-positive threshold crossings.
///
/// Returned code encoding:
/// - `0..=800`: standard `1/8`% grid (`code as f64 / 8.0`)
/// - `801`: guard `74.9375%` (strictly `< 75.0%`)
/// - `802`: guard `84.9375%` (strictly `< 85.0%`)
/// - `803`: guard `89.9375%` (strictly `< 90.0%`)
pub const PCT_GUARD_BELOW_75: u16 = 801;
pub const PCT_GUARD_BELOW_85: u16 = 802;
pub const PCT_GUARD_BELOW_90: u16 = 803;

#[must_use]
pub fn quantize_pct_eighth_guarded(pct: f64) -> u16 {
    if !pct.is_finite() || pct <= 0.0 {
        return 0;
    }
    let clamped = pct.min(100.0);
    if (74.875..75.0).contains(&clamped) {
        return PCT_GUARD_BELOW_75;
    }
    if (84.875..85.0).contains(&clamped) {
        return PCT_GUARD_BELOW_85;
    }
    if (89.875..90.0).contains(&clamped) {
        return PCT_GUARD_BELOW_90;
    }
    let rounded = crate::stats::floor_f64(clamped * 8.0 + 0.5) as i64;
    rounded.clamp(0, 800) as u16
}

/// Decode a code produced by [`quantize_pct_eighth_guarded`] back to its percentage value.
#[inline]
#[must_use]
pub const fn dequantize_pct_eighth_guarded(code: u16) -> f64 {
    match code {
        PCT_GUARD_BELOW_75 => 74.9375,
        PCT_GUARD_BELOW_85 => 84.9375,
        PCT_GUARD_BELOW_90 => 89.9375,
        0..=800 => (code as f64) * 0.125,
        _ => 100.0,
    }
}

#[inline]
const fn trigram_hash_bit(t0: u8, t1: u8, t2: u8, bit_mask: usize) -> usize {
    let raw = u32::from_le_bytes([t0, t1, t2, 0]);
    ((raw.wrapping_mul(TRIGRAM_FIB_MULT) >> 8) as usize) & bit_mask
}

/// Self-shrinking power-of-two trigram Bloom filter (`0 B` for empty, `16 B..=4 KiB` otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrigramBloom {
    bytes: Vec<u8>,
}

impl TrigramBloom {
    /// Build a compact Bloom filter from raw input bytes.
    ///
    /// Empty input yields an empty filter ("never matches"). Inputs of `1..=2` bytes yield
    /// an all-ones 16 B filter ("maybe") to prevent false negatives on short probes.
    #[must_use]
    pub fn build(data: &[u8]) -> Self {
        if data.is_empty() {
            return Self { bytes: Vec::new() };
        }
        if data.len() < 3 {
            return Self {
                bytes: vec![0xFF; BLOOM_MIN_BYTES],
            };
        }
        let mut full = [0u8; BLOOM_MAX_BYTES];
        let full_mask = (BLOOM_MAX_BYTES * 8) - 1;
        for w in data.windows(3) {
            let bit = trigram_hash_bit(w[0], w[1], w[2], full_mask);
            full[bit >> 3] |= 1u8 << (bit & 7);
        }
        let used_bits: usize = full.iter().map(|b| b.count_ones() as usize).sum();
        let target_len = (used_bits / 2)
            .max(BLOOM_MIN_BYTES)
            .next_power_of_two()
            .clamp(BLOOM_MIN_BYTES, BLOOM_MAX_BYTES);
        let mut folded = vec![0u8; target_len];
        for (i, &byte) in full.iter().enumerate() {
            folded[i & (target_len - 1)] |= byte;
        }
        Self { bytes: folded }
    }

    #[inline]
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.bytes.len()
    }

    /// True when every trigram in `needle` may be present (false returns guarantee absence).
    #[must_use]
    pub fn may_contain(&self, needle: &[u8]) -> bool {
        if self.bytes.is_empty() {
            return false;
        }
        if needle.len() < 3 {
            return true;
        }
        let bit_mask = (self.bytes.len() * 8) - 1;
        for w in needle.windows(3) {
            let bit = trigram_hash_bit(w[0], w[1], w[2], bit_mask);
            if (self.bytes[bit >> 3] & (1u8 << (bit & 7))) == 0 {
                return false;
            }
        }
        true
    }
}

/// Adaptive prefix/subtree matcher switching from linear scan to sorted `partition_point`
/// once the number of root prefixes exceeds `log2(roots)`.
#[derive(Debug, Clone)]
pub struct AdaptiveSubtreeSet<'a> {
    roots: Vec<&'a str>,
    sorted: bool,
}

impl<'a> AdaptiveSubtreeSet<'a> {
    #[must_use]
    pub fn new(mut roots: Vec<&'a str>) -> Self {
        let len = roots.len();
        let threshold = if len == 0 {
            0
        } else {
            (usize::BITS - len.leading_zeros()) as usize
        };
        let sorted = len > threshold;
        if sorted {
            roots.sort_unstable();
            roots.dedup();
        }
        Self { roots, sorted }
    }

    /// True when `candidate` equals a root or starts with `<root>/` or `<root>\\`.
    #[must_use]
    pub fn contains_or_under(&self, candidate: &str) -> bool {
        if !self.sorted {
            return self
                .roots
                .iter()
                .any(|r| is_same_or_child_path(candidate, r));
        }
        let idx = self.roots.partition_point(|r| *r <= candidate);
        if idx == 0 {
            return false;
        }
        let mut i = idx;
        while i > 0 {
            i -= 1;
            let root = self.roots[i];
            if is_same_or_child_path(candidate, root) {
                return true;
            }
            if !candidate.starts_with(root) {
                break;
            }
        }
        false
    }
}

#[inline]
fn is_same_or_child_path(candidate: &str, root: &str) -> bool {
    let trimmed = root.trim_end_matches(['\\', '/']);
    let Some(rest) = candidate.strip_prefix(trimmed) else {
        return false;
    };
    rest.is_empty() || rest.starts_with('\\') || rest.starts_with('/')
}
