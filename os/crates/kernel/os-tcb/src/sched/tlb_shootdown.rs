//! Coalesced SMP TLB shootdown batcher with 64-CPU active-VSpace mask filtering.
//!
//! Avoids broadcast IPI storms: merges contiguous virtual ranges, collapses `> 512` pages (2 MiB)
//! into one ASID/VSpace flush, and sends a single shootdown IPI strictly to remote CPUs actively
//! executing the target `VSpaceId` (`0` IPIs when local-only).

use core::sync::atomic::{AtomicU64, Ordering};

use os_abi::arch_port::{ArchPort, VSpaceId};
use os_abi::error::KernelErrorCode;

const PAGE_BYTES: u64 = os_abi::constants::ABI_PAGE_BYTES as u64;
/// Threshold (32 × 4 KiB = 128 KiB) above which per-page `INVPCID` loops escalate to full ASID flush.
pub const TLB_FULL_FLUSH_PAGE_THRESHOLD: u64 = 32;

/// 64-CPU active-residency tracker for a `VSpaceId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VSpaceActiveMask {
    pub vspace: VSpaceId,
    pub asid: u16,
    pub active_cpu_mask: u64,
}

impl VSpaceActiveMask {
    #[must_use]
    pub const fn new(vspace: VSpaceId, asid: u16) -> Self {
        Self {
            vspace,
            asid,
            active_cpu_mask: 0,
        }
    }

    pub fn mark_cpu_active(&mut self, cpu_id: u16) -> Result<(), KernelErrorCode> {
        if cpu_id >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.active_cpu_mask |= 1u64 << cpu_id;
        Ok(())
    }

    pub fn mark_cpu_inactive(&mut self, cpu_id: u16) -> Result<(), KernelErrorCode> {
        if cpu_id >= 64 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.active_cpu_mask &= !(1u64 << cpu_id);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TlbRange {
    vaddr: u64,
    len: u64,
}

impl TlbRange {
    const fn empty() -> Self {
        Self { vaddr: 0, len: 0 }
    }
}

/// Cacheline-isolated atomic remote-ACK completion barrier for SMP TLB shootdowns.
///
/// Initiator calls `arm(remote_mask)` before sending shootdown IPIs; each remote CPU's IPI
/// handler flushes its local TLB and calls `ack_cpu(cpu_id)`. Physical frames MUST NOT be
/// freed or reused until `flush_batch` observes `pending_mask == 0` with `Acquire` ordering.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct TlbShootdownAck {
    pending_mask: AtomicU64,
    epoch: AtomicU64,
}

impl Default for TlbShootdownAck {
    fn default() -> Self {
        Self::new()
    }
}

impl TlbShootdownAck {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending_mask: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn arm(&self, remote_cpu_mask: u64) -> u64 {
        self.pending_mask.store(remote_cpu_mask, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }

    #[inline]
    pub fn ack_cpu(&self, cpu_id: u16) {
        if cpu_id < 64 {
            self.pending_mask
                .fetch_and(!(1u64 << cpu_id), Ordering::AcqRel);
        }
    }

    #[inline]
    #[must_use]
    pub fn pending_mask(&self) -> u64 {
        self.pending_mask.load(Ordering::Acquire)
    }

    #[inline]
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
}

/// Summary of one executed coalesced shootdown batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TlbFlushReport {
    pub ranges_flushed: usize,
    pub total_pages: u64,
    pub full_asid_flush: bool,
    pub remote_ipis_sent: u32,
    pub remote_cpu_mask: u64,
    pub ack_spins: u32,
}

/// Zero-alloc coalescing TLB shootdown batcher.
#[derive(Debug, Clone)]
pub struct TlbShootdownBatcher<const MAX_RANGES: usize = 16> {
    ranges: [TlbRange; MAX_RANGES],
    len: usize,
    total_pages: u64,
    full_flush: bool,
}

impl<const MAX_RANGES: usize> Default for TlbShootdownBatcher<MAX_RANGES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_RANGES: usize> TlbShootdownBatcher<MAX_RANGES> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ranges: [const { TlbRange::empty() }; MAX_RANGES],
            len: 0,
            total_pages: 0,
            full_flush: false,
        }
    }

    #[must_use]
    pub const fn queued_ranges(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn total_pages(&self) -> u64 {
        self.total_pages
    }

    #[must_use]
    pub const fn is_full_flush(&self) -> bool {
        self.full_flush
    }

    /// Queue a 4 KiB-aligned page range, coalescing adjacent/overlapping ranges when possible.
    #[cold]
    pub fn queue_range(&mut self, vaddr: u64, len: u64) -> Result<(), KernelErrorCode> {
        if len == 0 || !vaddr.is_multiple_of(PAGE_BYTES) || !len.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        let end = vaddr
            .checked_add(len)
            .ok_or(KernelErrorCode::InvalidField)?;
        let pages = len >> 12;
        self.total_pages = self.total_pages.saturating_add(pages);
        if self.full_flush || self.total_pages > TLB_FULL_FLUSH_PAGE_THRESHOLD {
            self.full_flush = true;
            return Ok(());
        }
        // Coalesce with any existing contiguous or overlapping range.
        let mut i = 0usize;
        while i < self.len {
            let r = self.ranges[i];
            let r_end = r.vaddr.saturating_add(r.len);
            if vaddr <= r_end && end >= r.vaddr {
                let new_start = vaddr.min(r.vaddr);
                let new_end = end.max(r_end);
                self.ranges[i] = TlbRange {
                    vaddr: new_start,
                    len: new_end - new_start,
                };
                return Ok(());
            }
            i += 1;
        }
        if self.len < MAX_RANGES {
            self.ranges[self.len] = TlbRange { vaddr, len };
            self.len += 1;
        } else {
            self.full_flush = true;
        }
        Ok(())
    }

    /// Execute local invalidation(s), send at most one shootdown IPI per remote active CPU,
    /// and synchronously wait (bounded by `max_ack_spins`) for all remote CPUs to ACK before
    /// returning `Ok`. Returns `Err(Overrun)` if any remote CPU fails to ACK within budget.
    #[cold]
    pub fn flush_batch<P: ArchPort>(
        &mut self,
        local_cpu: u16,
        active: VSpaceActiveMask,
        arch: &mut P,
        ack: &TlbShootdownAck,
        max_ack_spins: u32,
    ) -> Result<TlbFlushReport, KernelErrorCode> {
        if local_cpu >= 64 || active.vspace.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.len == 0 && !self.full_flush {
            return Ok(TlbFlushReport::default());
        }
        let mut report = TlbFlushReport {
            ranges_flushed: if self.full_flush { 1 } else { self.len },
            total_pages: self.total_pages,
            full_asid_flush: self.full_flush,
            remote_ipis_sent: 0,
            remote_cpu_mask: active.active_cpu_mask & !(1u64 << local_cpu),
            ack_spins: 0,
        };
        arch.smp_fence_release();
        if self.full_flush {
            let flush_len = (TLB_FULL_FLUSH_PAGE_THRESHOLD + 1) * PAGE_BYTES;
            let anchor = if self.len > 0 {
                self.ranges[0].vaddr
            } else {
                PAGE_BYTES
            };
            arch.tlb_invalidate_range(active.vspace, active.asid, anchor, flush_len)
                .map_err(|_| KernelErrorCode::InternalCorruption)?;
        } else {
            let mut i = 0usize;
            while i < self.len {
                let r = self.ranges[i];
                arch.tlb_invalidate_range(active.vspace, active.asid, r.vaddr, r.len)
                    .map_err(|_| KernelErrorCode::InternalCorruption)?;
                i += 1;
            }
        }
        if report.remote_cpu_mask != 0 {
            let _ = ack.arm(report.remote_cpu_mask);
            let mut remote = report.remote_cpu_mask;
            while remote != 0 {
                let target_cpu = remote.trailing_zeros() as u16;
                remote &= remote - 1;
                arch.ipi_send(target_cpu);
                report.remote_ipis_sent = report.remote_ipis_sent.saturating_add(1);
            }
            let mut spins = 0u32;
            while ack.pending_mask() != 0 {
                if spins >= max_ack_spins {
                    return Err(KernelErrorCode::Overrun);
                }
                core::hint::spin_loop();
                spins = spins.saturating_add(1);
            }
            arch.smp_fence_acquire();
            report.ack_spins = spins;
        }
        self.reset();
        Ok(report)
    }

    pub fn reset(&mut self) {
        self.len = 0;
        self.total_pages = 0;
        self.full_flush = false;
    }
}
