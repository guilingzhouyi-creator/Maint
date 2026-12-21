//! Zero-heap per-target monotonic receipt bitmask (`TargetReceiptMask`, `#![no_std]`, 0 unsafe).
//!
//! Tracks `<= 16` fanout targets inside [`crate::ExecutionReceipt`] without a parallel ledger:
//! - `NotSent -> Reserved -> {VisibleCommitted | UnknownIndeterminate | Failed | Cancelled}`
//! - `UnknownIndeterminate -> Reconciled({VisibleCommitted | Failed | Cancelled})`
//! - `VisibleCommitted` is strictly absorbing: late cancel or retry NEVER overwrites it.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

/// Maximum bounded per-target tracking capacity inside a single execution receipt.
pub const MAX_RECEIPT_TARGETS: usize = 16;

/// Monotonic per-target state transition recorded inside [`TargetReceiptMask`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetTransition {
    Reserved = 1,
    VisibleCommitted = 2,
    UnknownIndeterminate = 3,
    Failed = 4,
    Cancelled = 5,
}

/// Settled outcome when reconciling a previously `UnknownIndeterminate` target.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOutcome {
    VisibleCommitted = 1,
    Failed = 2,
    Cancelled = 3,
}

/// Zero-heap per-target monotonic receipt bitmask (`<= 16` targets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TargetReceiptMask {
    pub target_count: u8,
    pub reserved_mask: u16,
    pub visible_committed_mask: u16,
    pub unknown_mask: u16,
    pub reconciled_mask: u16,
    pub failed_mask: u16,
    pub cancelled_mask: u16,
}

impl TargetReceiptMask {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            target_count: 0,
            reserved_mask: 0,
            visible_committed_mask: 0,
            unknown_mask: 0,
            reconciled_mask: 0,
            failed_mask: 0,
            cancelled_mask: 0,
        }
    }

    pub const fn with_targets(target_count: u8) -> Result<Self, KernelErrorCode> {
        if (target_count as usize) > MAX_RECEIPT_TARGETS {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut s = Self::empty();
        s.target_count = target_count;
        Ok(s)
    }

    #[inline]
    #[must_use]
    pub const fn target_mask(&self) -> u16 {
        valid_mask_u64(self.target_count as usize) as u16
    }

    #[inline]
    const fn bit_for(&self, target_idx: u8) -> Result<u16, KernelErrorCode> {
        if target_idx >= self.target_count {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(1u16 << target_idx)
    }

    #[inline]
    #[must_use]
    pub const fn settled_mask(&self) -> u16 {
        self.visible_committed_mask | self.failed_mask | self.cancelled_mask
    }

    /// Targets still eligible for per-target retry/reconciliation (`!(visible_committed | failed)`).
    #[inline]
    #[must_use]
    pub const fn retryable_mask(&self) -> u16 {
        self.target_mask() & !(self.visible_committed_mask | self.failed_mask)
    }

    /// Returns `true` when at least one target is visibly committed or indeterminate,
    /// forbidding any blind whole-group re-execution.
    #[inline]
    #[must_use]
    pub const fn forbids_blind_whole_group_retry(&self) -> bool {
        (self.visible_committed_mask | self.unknown_mask) != 0
    }

    #[inline]
    #[must_use]
    pub const fn is_all_settled(&self) -> bool {
        let vm = self.target_mask();
        vm != 0 && (self.settled_mask() & vm) == vm && self.unknown_mask == 0
    }

    #[inline]
    #[must_use]
    pub const fn is_visible_committed(&self, target_idx: u8) -> bool {
        target_idx < self.target_count && (self.visible_committed_mask & (1u16 << target_idx)) != 0
    }

    /// Monotonic transition `NotSent -> Reserved -> {VisibleCommitted | Unknown | Failed | Cancelled}`.
    pub fn apply(&mut self, target_idx: u8, tr: TargetTransition) -> Result<(), KernelErrorCode> {
        let bit = self.bit_for(target_idx)?;
        if (self.settled_mask() & bit) != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        match tr {
            TargetTransition::Reserved => {
                if ((self.reserved_mask | self.unknown_mask) & bit) != 0 {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                self.reserved_mask |= bit;
            }
            TargetTransition::VisibleCommitted => {
                if (self.reserved_mask & bit) == 0 || (self.unknown_mask & bit) != 0 {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                self.visible_committed_mask |= bit;
            }
            TargetTransition::UnknownIndeterminate => {
                if (self.reserved_mask & bit) == 0 || (self.unknown_mask & bit) != 0 {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                self.unknown_mask |= bit;
            }
            TargetTransition::Failed => {
                if (self.reserved_mask & bit) == 0 || (self.unknown_mask & bit) != 0 {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                self.failed_mask |= bit;
            }
            TargetTransition::Cancelled => {
                if (self.reserved_mask & bit) == 0 || (self.unknown_mask & bit) != 0 {
                    return Err(KernelErrorCode::InvalidRequest);
                }
                self.cancelled_mask |= bit;
            }
        }
        Ok(())
    }

    /// Reconcile an `UnknownIndeterminate` target into a final settled outcome.
    pub fn reconcile_unknown(
        &mut self,
        target_idx: u8,
        outcome: TargetOutcome,
    ) -> Result<(), KernelErrorCode> {
        let bit = self.bit_for(target_idx)?;
        if (self.unknown_mask & bit) == 0 || (self.settled_mask() & bit) != 0 {
            return Err(KernelErrorCode::InvalidRequest);
        }
        self.unknown_mask &= !bit;
        self.reconciled_mask |= bit;
        match outcome {
            TargetOutcome::VisibleCommitted => self.visible_committed_mask |= bit,
            TargetOutcome::Failed => self.failed_mask |= bit,
            TargetOutcome::Cancelled => self.cancelled_mask |= bit,
        }
        Ok(())
    }
}
