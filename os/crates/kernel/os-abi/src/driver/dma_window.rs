//! Zero-heap SoA IOMMU DMA window authorization table (`DmaWindowTable`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, O(live) bitset scan).

use crate::bitset_pool::valid_mask_u64;
use crate::codec::ranges_overlap_u64;
use crate::constants::ABI_PAGE_BYTES_U64;
use crate::error::KernelErrorCode;

/// Zero-heap SoA IOMMU DMA window authorization table (`1 <= N <= 32`, O(live) bitset scan).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct DmaWindowTable<const N: usize = 16> {
    live_mask: u32,
    writable_mask: u32,
    iovas: [u64; N],
    ends: [u64; N],
    epochs: [u32; N],
    granted_bytes: u64,
}

impl<const N: usize> Default for DmaWindowTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DmaWindowTable<N> {
    const VALID_MASK: u32 = {
        assert!(N > 0 && N <= 32);
        valid_mask_u64(N) as u32
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            writable_mask: 0,
            iovas: [0u64; N],
            ends: [0u64; N],
            epochs: [0u32; N],
            granted_bytes: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn live_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    #[inline(always)]
    #[must_use]
    pub const fn granted_bytes(&self) -> u64 {
        self.granted_bytes
    }

    pub fn grant(
        &mut self,
        iova: u64,
        len_bytes: u64,
        writable: bool,
    ) -> Result<usize, KernelErrorCode> {
        self.grant_with_epoch(iova, len_bytes, writable, 0)
    }

    /// Grant a page-aligned non-overlapping IOVA window tagged with `revocation_epoch`.
    pub fn grant_with_epoch(
        &mut self,
        iova: u64,
        len_bytes: u64,
        writable: bool,
        revocation_epoch: u32,
    ) -> Result<usize, KernelErrorCode> {
        if iova == 0
            || len_bytes == 0
            || !iova.is_multiple_of(ABI_PAGE_BYTES_U64)
            || !len_bytes.is_multiple_of(ABI_PAGE_BYTES_U64)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let end = iova
            .checked_add(len_bytes)
            .ok_or(KernelErrorCode::InvalidField)?;
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let w_len = self.ends[idx].saturating_sub(self.iovas[idx]);
            if ranges_overlap_u64(iova, len_bytes, self.iovas[idx], w_len) {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        let bit = 1u32 << slot;
        self.live_mask |= bit;
        if writable {
            self.writable_mask |= bit;
        } else {
            self.writable_mask &= !bit;
        }
        self.iovas[slot] = iova;
        self.ends[slot] = end;
        self.epochs[slot] = revocation_epoch;
        self.granted_bytes = self.granted_bytes.saturating_add(len_bytes);
        Ok(slot)
    }

    #[inline]
    fn clear_slot(&mut self, idx: usize) {
        let bit = 1u32 << idx;
        let w_len = self.ends[idx].saturating_sub(self.iovas[idx]);
        self.live_mask &= !bit;
        self.writable_mask &= !bit;
        self.iovas[idx] = 0;
        self.ends[idx] = 0;
        self.epochs[idx] = 0;
        self.granted_bytes = self.granted_bytes.saturating_sub(w_len);
    }

    pub fn revoke(&mut self, iova: u64) -> Result<(), KernelErrorCode> {
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.iovas[idx] == iova {
                self.clear_slot(idx);
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Revoke every active window tagged with `revocation_epoch`; returns count revoked.
    pub fn revoke_epoch(&mut self, revocation_epoch: u32) -> usize {
        let mut revoked = 0usize;
        let mut scan = self.live_mask & Self::VALID_MASK;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.epochs[idx] == revocation_epoch {
                self.clear_slot(idx);
                revoked += 1;
            }
        }
        revoked
    }

    #[inline(always)]
    pub fn revoke_all(&mut self) {
        self.live_mask = 0;
        self.writable_mask = 0;
        self.granted_bytes = 0;
    }

    /// Hot-path zero-alloc DMA authorization check (`require_writable`: device writes RAM on read).
    #[inline]
    #[must_use]
    pub fn is_authorized(&self, dma_iova: u64, len_bytes: u64, require_writable: bool) -> bool {
        if len_bytes == 0 {
            return false;
        }
        let Some(dma_end) = dma_iova.checked_add(len_bytes) else {
            return false;
        };
        let mut scan = self.live_mask & Self::VALID_MASK;
        if require_writable {
            scan &= self.writable_mask;
        }
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if dma_iova >= self.iovas[idx] && dma_end <= self.ends[idx] {
                return true;
            }
        }
        false
    }
}
