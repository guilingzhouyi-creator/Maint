//! Asterinas-inspired atomic-context soundness guard (`AtomicContextGuard`) and
//! Theseus-inspired affine TLB shootdown lease (`TlbShootdownLease`).
//!
//! Zero heap, `#![no_std]`, `#![forbid(unsafe_code)]`. Prevents sleeping/blocking calls
//! while holding Ring 0 spinlocks or IRQ-disabled guards, and prevents physical frames
//! from being zeroed/reallocated before all remote CPUs ACK their TLB shootdown IPI.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use os_abi::error::KernelErrorCode;

static ATOMIC_DEPTH: AtomicU32 = AtomicU32::new(0);
static ATOMIC_BLOCK_VIOLATIONS: AtomicU64 = AtomicU64::new(0);
static UNACKED_TLB_LEASE_DROPS: AtomicU64 = AtomicU64::new(0);
static QUARANTINED_TLB_LEASES: AtomicU64 = AtomicU64::new(0);

/// Current nesting depth of active [`AtomicContextGuard`] scopes (`0` = preemptible/may block).
#[inline]
#[must_use]
pub fn atomic_context_depth() -> u32 {
    ATOMIC_DEPTH.load(Ordering::Acquire)
}

/// Returns `true` while any [`AtomicContextGuard`] is live on the current execution context.
#[inline]
#[must_use]
pub fn is_in_atomic_context() -> bool {
    atomic_context_depth() > 0
}

/// Total recorded attempts to invoke a blocking operation inside an atomic context.
#[inline]
#[must_use]
pub fn atomic_block_violations() -> u64 {
    ATOMIC_BLOCK_VIOLATIONS.load(Ordering::Relaxed)
}

/// Gate checked by any potentially blocking kernel primitive (e.g. waitset park, endpoint wait).
/// Returns `Err(KernelErrorCode::Busy)` and increments telemetry if called in atomic mode.
#[inline]
pub fn assert_may_block() -> Result<(), KernelErrorCode> {
    if is_in_atomic_context() {
        ATOMIC_BLOCK_VIOLATIONS.fetch_add(1, Ordering::Relaxed);
        return Err(KernelErrorCode::Busy);
    }
    Ok(())
}

/// RAII non-`Copy`, non-`Clone` guard proving the caller is in an atomic (spinlock / IRQ-off) section.
#[derive(Debug)]
#[must_use = "AtomicContextGuard must remain bound for the entire atomic critical section"]
pub struct AtomicContextGuard {
    _private: (),
}

impl AtomicContextGuard {
    /// Enter an atomic section (increments nesting depth with `AcqRel`).
    #[inline]
    pub fn enter() -> Self {
        ATOMIC_DEPTH.fetch_add(1, Ordering::AcqRel);
        Self { _private: () }
    }
}

impl Drop for AtomicContextGuard {
    #[inline]
    fn drop(&mut self) {
        let mut cur = ATOMIC_DEPTH.load(Ordering::Acquire);
        while cur > 0 {
            match ATOMIC_DEPTH.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }
}

/// Total dropped [`TlbShootdownLease`] tokens that were neither ACK-released nor quarantined.
#[inline]
#[must_use]
pub fn unacked_tlb_lease_drops() -> u64 {
    UNACKED_TLB_LEASE_DROPS.load(Ordering::Relaxed)
}

/// Total [`TlbShootdownLease`] frames explicitly quarantined after remote-CPU shootdown timeout.
#[inline]
#[must_use]
pub fn quarantined_tlb_leases() -> u64 {
    QUARANTINED_TLB_LEASES.load(Ordering::Relaxed)
}

/// Affine linear token proving a physical frame cannot be zeroed or returned to the free pool
/// until every remote CPU in `pending_cpu_mask` has acknowledged its TLB shootdown IPI.
#[derive(Debug)]
#[must_use = "TlbShootdownLease must be consumed via release_after_ack() or quarantine_on_timeout()"]
pub struct TlbShootdownLease {
    frame_phys: u64,
    pending_cpu_mask: u64,
    consumed: bool,
}

impl TlbShootdownLease {
    /// Issue a shootdown lease for a 4 KiB-aligned unmapped frame with `remote_cpu_mask`.
    pub fn issue(frame_phys: u64, remote_cpu_mask: u64) -> Result<Self, KernelErrorCode> {
        if frame_phys == 0 || !os_abi::constants::is_page_aligned(frame_phys) {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            frame_phys,
            pending_cpu_mask: remote_cpu_mask,
            consumed: false,
        })
    }

    #[inline]
    #[must_use]
    pub const fn frame_phys(&self) -> u64 {
        self.frame_phys
    }

    #[inline]
    #[must_use]
    pub const fn pending_cpu_mask(&self) -> u64 {
        self.pending_cpu_mask
    }

    /// Record a verified remote CPU TLB shootdown ACK bit.
    #[inline]
    pub fn ack_remote_cpu(&mut self, cpu_id: u16) -> Result<(), KernelErrorCode> {
        if cpu_id >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.pending_cpu_mask &= !(1u64 << cpu_id);
        Ok(())
    }

    /// Consume the lease to authorize frame scrubbing and pool return ONLY when `pending_cpu_mask == 0`.
    /// On failure (`pending_cpu_mask != 0`), returns `Err((self, Busy))` so the caller MUST
    /// continue waiting or explicitly call [`Self::quarantine_on_timeout`].
    pub fn release_after_ack(mut self) -> Result<u64, (Self, KernelErrorCode)> {
        if self.pending_cpu_mask != 0 {
            return Err((self, KernelErrorCode::Busy));
        }
        self.consumed = true;
        Ok(self.frame_phys)
    }

    /// Explicitly quarantine the physical frame when one or more remote CPUs fail to ACK within budget.
    pub fn quarantine_on_timeout(mut self) -> (u64, u64) {
        self.consumed = true;
        QUARANTINED_TLB_LEASES.fetch_add(1, Ordering::Relaxed);
        (self.frame_phys, self.pending_cpu_mask)
    }
}

impl Drop for TlbShootdownLease {
    fn drop(&mut self) {
        if !self.consumed {
            UNACKED_TLB_LEASE_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
}
