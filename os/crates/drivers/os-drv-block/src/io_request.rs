//! Fixed-capacity single-completer `IoRequest` table (`SYSTEM_ARCHITECTURE.md §6.2`).
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, driven strictly by `os_abi::IO_REQUEST_FSM`.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::block_abi::{IO_REQUEST_FSM, IoRequestPhase};
use os_abi::error::KernelErrorCode;

/// One bounded block I/O request lifecycle slot with single-completer accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoRequestSlot {
    pub active: bool,
    pub req_id: u32,
    pub lba: u64,
    pub sector_count: u32,
    pub dma_iova: u64,
    pub is_write: bool,
    pub flush_fua: bool,
    pub phase: IoRequestPhase,
    pub completed_once: bool,
}

impl IoRequestSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            req_id: 0,
            lba: 0,
            sector_count: 0,
            dma_iova: 0,
            is_write: false,
            flush_fua: false,
            phase: IoRequestPhase::Created,
            completed_once: false,
        }
    }
}

/// Fixed-capacity `IoRequest` state-machine table (`1 <= Q <= 64`, O(1) bitmask alloc, 0 heap).
#[derive(Debug, Clone)]
pub struct IoRequestTable<const Q: usize = 32> {
    active_mask: u64,
    slots: [IoRequestSlot; Q],
    next_req_id: u32,
    completed_total: u64,
    cancelled_total: u64,
    recovered_total: u64,
}

impl<const Q: usize> Default for IoRequestTable<Q> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const Q: usize> IoRequestTable<Q> {
    #[must_use]
    pub const fn new() -> Self {
        assert!(Q > 0 && Q <= 64);
        Self {
            active_mask: 0,
            slots: [const { IoRequestSlot::empty() }; Q],
            next_req_id: 1,
            completed_total: 0,
            cancelled_total: 0,
            recovered_total: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn active_count(&self) -> usize {
        self.active_mask.count_ones() as usize
    }

    #[must_use]
    pub const fn stats(&self) -> (u64, u64, u64) {
        (
            self.completed_total,
            self.cancelled_total,
            self.recovered_total,
        )
    }

    #[must_use]
    pub fn slot(&self, idx: usize) -> Option<&IoRequestSlot> {
        self.slots.get(idx).filter(|s| s.active)
    }

    /// Allocate a new request slot in `IoRequestPhase::Created` (`O(1)` `tzcnt` alloc).
    pub fn create(
        &mut self,
        lba: u64,
        sector_count: u32,
        dma_iova: u64,
        is_write: bool,
        flush_fua: bool,
    ) -> Result<usize, KernelErrorCode> {
        let free = (!self.active_mask) & valid_mask_u64(Q);
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let idx = free.trailing_zeros() as usize;
        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
        self.active_mask |= 1u64 << idx;
        self.slots[idx] = IoRequestSlot {
            active: true,
            req_id,
            lba,
            sector_count,
            dma_iova,
            is_write,
            flush_fua,
            phase: IoRequestPhase::Created,
            completed_once: false,
        };
        Ok(idx)
    }

    /// Advance a slot strictly along `IO_REQUEST_FSM` (rejects illegal jumps and double completion).
    pub fn transition(
        &mut self,
        idx: usize,
        next: IoRequestPhase,
    ) -> Result<IoRequestPhase, KernelErrorCode> {
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if !slot.active {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        let _ = IO_REQUEST_FSM.transition(slot.phase as u8, next as u8)?;
        if matches!(
            next,
            IoRequestPhase::Completed | IoRequestPhase::Cancelled | IoRequestPhase::Recovered
        ) {
            if slot.completed_once {
                return Err(KernelErrorCode::InvalidRequest);
            }
            slot.completed_once = true;
            match next {
                IoRequestPhase::Completed => {
                    self.completed_total = self.completed_total.saturating_add(1);
                }
                IoRequestPhase::Cancelled => {
                    self.cancelled_total = self.cancelled_total.saturating_add(1);
                }
                IoRequestPhase::Recovered => {
                    self.recovered_total = self.recovered_total.saturating_add(1);
                }
                _ => {}
            }
        }
        slot.phase = next;
        Ok(next)
    }

    /// Record hardware completion as single completer (wins even if `CancelRequested` raced).
    pub fn complete_hardware(&mut self, idx: usize) -> Result<(), KernelErrorCode> {
        let _ = self.transition(idx, IoRequestPhase::Completed)?;
        Ok(())
    }

    /// Request cancellation (fails closed if already `Completed` — never rewrites committed effect).
    pub fn request_cancel(&mut self, idx: usize) -> Result<IoRequestPhase, KernelErrorCode> {
        self.transition(idx, IoRequestPhase::CancelRequested)
    }

    /// Reclaim a slot ONLY after it reaches an absorbing terminal state (`Completed/Cancelled/Recovered`).
    /// Prevents reclaiming DMA buffers while `InFlight`, `TimedOut`, `Failed`, or `Quiescing`.
    pub fn reclaim_terminal(&mut self, idx: usize) -> Result<IoRequestPhase, KernelErrorCode> {
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(KernelErrorCode::ResourceNotFound);
        };
        if !slot.active {
            return Err(KernelErrorCode::ResourceNotFound);
        }
        if !IO_REQUEST_FSM.is_terminal(slot.phase as u8) {
            return Err(KernelErrorCode::InvalidRequest);
        }
        let terminal = slot.phase;
        *slot = IoRequestSlot::empty();
        self.active_mask &= !(1u64 << idx);
        Ok(terminal)
    }

    /// Force every non-terminal active request through `Quiescing -> Recovered` during device reset.
    pub fn quiesce_and_recover_all(&mut self) -> usize {
        let mut recovered = 0usize;
        let mut m = self.active_mask;
        while m != 0 {
            let idx = m.trailing_zeros() as usize;
            m &= m - 1;
            let slot = &mut self.slots[idx];
            if !IO_REQUEST_FSM.is_terminal(slot.phase as u8) {
                if slot.phase != IoRequestPhase::Quiescing
                    && IO_REQUEST_FSM
                        .transition(slot.phase as u8, IoRequestPhase::Quiescing as u8)
                        .is_ok()
                {
                    slot.phase = IoRequestPhase::Quiescing;
                }
                slot.phase = IoRequestPhase::Recovered;
                slot.completed_once = true;
                self.recovered_total = self.recovered_total.saturating_add(1);
                recovered += 1;
            }
            *slot = IoRequestSlot::empty();
        }
        self.active_mask = 0;
        recovered
    }
}
