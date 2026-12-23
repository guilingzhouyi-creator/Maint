//! Whitelisted Ring 1 `alloc-bridge` integration reusing host `maint-primitives` and
//! `maint-data-core` (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, strictly gated behind
//! `feature = "alloc-bridge"` so bare-metal `--no-default-features` stays dependency-free).
//!
//! - [`OidFuseFilter`]: `maint_primitives::BinaryFuse8` zero-false-negative OID negative prefilter.
//! - [`ExtentEytzingerMap`]: `maint_primitives::EytzingerIndex` branchless BFS sorted extent lookup.
//! - [`Mfr1WalCodec`]: `maint_data_core::framing` (`MFR1` + Castagnoli CRC32C) torn-tail recovery.
//! - [`StorageSchemaUpcaster`]: `maint_data_core::upcast::CoreUpcasterChain` metadata migration.

use alloc::vec::Vec;

use maint_data_core::DataCoreError;
use maint_data_core::framing::{
    DecodedFrameRef, FramedRecoveryResult, FramedScanSummary, decode_framed_records_recovering,
    encode_framed_record_core, for_each_framed_record_recovering,
};
use maint_data_core::upcast::{
    CoreSchemaUpcaster, CoreUpcasterChain, UpcastOutcome, VersionedEnvelope,
};
use maint_primitives::{BinaryFuse8, EytzingerIndex};
use os_abi::error::KernelErrorCode;
use os_abi::native_bus::ObjectId;

/// Compact `BinaryFuse8` negative-lookup filter over content-addressed object IDs (`~9 bits/key`).
/// Guarantees zero false negatives for every indexed `ObjectId`.
#[derive(Debug, Clone)]
pub struct OidFuseFilter {
    filter: Option<BinaryFuse8>,
}

#[inline(always)]
const fn fold_oid_key(oid: ObjectId) -> u64 {
    let lo = oid.0 as u64;
    let hi = (oid.0 >> 64) as u64;
    lo ^ hi.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(27)
}

impl OidFuseFilter {
    /// Build a static `BinaryFuse8` prefilter from live object IDs (empty slice -> always `false`).
    pub fn build(oids: &[ObjectId]) -> Result<Self, KernelErrorCode> {
        if oids.is_empty() {
            return Ok(Self { filter: None });
        }
        let mut keys: Vec<u64> = oids.iter().map(|&id| fold_oid_key(id)).collect();
        keys.sort_unstable();
        keys.dedup();
        let filter = BinaryFuse8::build_from_unique(&keys).ok_or(KernelErrorCode::QuotaExceeded)?;
        Ok(Self {
            filter: Some(filter),
        })
    }

    #[inline]
    #[must_use]
    pub fn may_contain(&self, oid: ObjectId) -> bool {
        let k = fold_oid_key(oid);
        self.filter.as_ref().is_some_and(|f| f.contains(k))
    }

    #[inline]
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.filter.as_ref().map_or(0, BinaryFuse8::heap_bytes)
    }
}

/// One physical extent mapped at a sorted logical block address (`start_lba`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedExtent {
    pub start_lba: u64,
    pub block_count: u32,
    pub device_id: u16,
    pub extent_slot: u16,
}

/// Cache-friendly branchless Eytzinger-layout sorted extent index over `maint_primitives::EytzingerIndex`.
#[derive(Debug, Clone)]
pub struct ExtentEytzingerMap {
    extents: Vec<MappedExtent>,
    index: EytzingerIndex<u64>,
}

impl ExtentEytzingerMap {
    /// Build an `EytzingerIndex` from unsorted extents (deduplicates/sorts by `start_lba`).
    #[must_use]
    pub fn from_extents(mut extents: Vec<MappedExtent>) -> Self {
        extents.sort_unstable_by_key(|e| e.start_lba);
        extents.dedup_by_key(|e| e.start_lba);
        let keys: Vec<u64> = extents.iter().map(|e| e.start_lba).collect();
        let index = EytzingerIndex::from_sorted(&keys);
        Self { extents, index }
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.extents.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.extents.is_empty()
    }

    /// Exact branchless lookup by `start_lba`.
    #[inline]
    #[must_use]
    pub fn get_exact(&self, start_lba: u64) -> Option<MappedExtent> {
        let orig = self.index.find_orig_index(start_lba)?;
        self.extents.get(orig).copied()
    }

    /// Find the extent containing `lba` (`start_lba <= lba < start_lba + block_count`).
    #[inline]
    #[must_use]
    pub fn find_covering(&self, lba: u64) -> Option<MappedExtent> {
        let cand_idx = match self.index.lower_bound_orig_index(lba) {
            Some(i) => {
                if self.extents[i].start_lba == lba {
                    i
                } else {
                    i.checked_sub(1)?
                }
            }
            None => self.extents.len().checked_sub(1)?,
        };
        let ext = self.extents[cand_idx];
        let end = ext.start_lba.saturating_add(u64::from(ext.block_count));
        if lba >= ext.start_lba && lba < end {
            Some(ext)
        } else {
            None
        }
    }
}

/// `MFR1` CRC32C-framed write-ahead log codec delegating to `maint_data_core::framing`.
pub struct Mfr1WalCodec;

impl Mfr1WalCodec {
    pub fn append_frame(
        stream: &mut Vec<u8>,
        schema_version: u16,
        flags: u16,
        payload: &[u8],
    ) -> Result<usize, DataCoreError> {
        let encoded = encode_framed_record_core(schema_version, flags, payload)?;
        let n = encoded.len();
        stream.extend_from_slice(&encoded);
        Ok(n)
    }

    #[must_use]
    pub fn recover_all(bytes: &[u8]) -> FramedRecoveryResult {
        decode_framed_records_recovering(bytes)
    }

    pub fn scan_recovering<'a, F>(bytes: &'a [u8], on_frame: F) -> FramedScanSummary
    where
        F: FnMut(DecodedFrameRef<'a>),
    {
        for_each_framed_record_recovering(bytes, on_frame)
    }
}

/// Thin wrapper over `maint_data_core::upcast::CoreUpcasterChain` for versioned storage envelopes.
#[derive(Default)]
pub struct StorageSchemaUpcaster {
    chain: CoreUpcasterChain,
}

impl StorageSchemaUpcaster {
    #[must_use]
    pub fn new() -> Self {
        Self {
            chain: CoreUpcasterChain::new(),
        }
    }

    pub fn register<U: CoreSchemaUpcaster + 'static>(
        &mut self,
        upcaster: U,
    ) -> Result<(), DataCoreError> {
        self.chain.register(upcaster)
    }

    pub fn upcast_to(
        &self,
        envelope: VersionedEnvelope,
        target_version: u32,
    ) -> Result<UpcastOutcome, DataCoreError> {
        self.chain.upcast_to(envelope, target_version)
    }
}
