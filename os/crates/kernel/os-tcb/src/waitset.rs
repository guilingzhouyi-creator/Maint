//! Unified Ring 0 event waitset (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, DOD SoA).
//!
//! Replaces legacy fixed-spin idle loops and modulo polling counters with an O(1) bitmap-driven
//! wait/wake multiplexer across `INPUT`, `IPC`, `UPCALL`, `TIMER`, `DRIVER_IRQ`, and `STORAGE_WATCH`.

use os_abi::async_abi::{WaitInterestMask, WaitWakeOutcome, WaitWakeReason};

/// Compact SoA waitset table supporting up to `N` (<= 64) CPL3 process slots in `.bss`.
#[derive(Debug, Clone, Copy)]
pub struct KernelWaitsetTable<const N: usize = 8> {
    armed_mask: [u32; N],
    pending_mask: [u32; N],
    deadline_tick: [u64; N],
    waiting_bitmap: u64,
    wake_count: u64,
}

impl<const N: usize> Default for KernelWaitsetTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> KernelWaitsetTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            armed_mask: [0u32; N],
            pending_mask: [0u32; N],
            deadline_tick: [0u64; N],
            waiting_bitmap: 0,
            wake_count: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn waiting_bitmap(&self) -> u64 {
        self.waiting_bitmap
    }

    #[inline(always)]
    #[must_use]
    pub const fn wake_count(&self) -> u64 {
        self.wake_count
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_waiting(&self, slot: usize) -> bool {
        slot < N && slot < 64 && (self.waiting_bitmap & (1u64 << slot)) != 0
    }

    /// Arm a process slot to wait for `interest` events up to `deadline_tick` (`0` = no deadline).
    ///
    /// If any requested interest bit is already pending, returns `Some(WaitWakeOutcome)`
    /// immediately without sleeping (zero lost wakeups).
    pub fn arm_wait(
        &mut self,
        slot: usize,
        interest: WaitInterestMask,
        deadline_tick: u64,
    ) -> Option<WaitWakeOutcome> {
        if slot >= N || slot >= 64 {
            return None;
        }
        let wanted = interest.sanitized().0;
        let ready = self.pending_mask[slot] & wanted;
        if ready != 0 {
            self.pending_mask[slot] &= !ready;
            self.armed_mask[slot] = 0;
            self.deadline_tick[slot] = 0;
            self.waiting_bitmap &= !(1u64 << slot);
            self.wake_count = self.wake_count.saturating_add(1);
            let rm = WaitInterestMask(ready);
            return Some(WaitWakeOutcome {
                reason: WaitWakeReason::from_ready_mask(rm),
                ready_mask: rm,
            });
        }
        self.armed_mask[slot] = wanted;
        self.deadline_tick[slot] = deadline_tick;
        self.waiting_bitmap |= 1u64 << slot;
        None
    }

    /// Signal one or more event bits to a specific process slot. Returns `true` if the slot woke.
    pub fn signal_interest(&mut self, slot: usize, events: WaitInterestMask) -> bool {
        if slot >= N || slot >= 64 {
            return false;
        }
        let bits = events.sanitized().0;
        if bits == 0 {
            return false;
        }
        self.pending_mask[slot] |= bits;
        let bit = 1u64 << slot;
        if (self.waiting_bitmap & bit) != 0 && (self.armed_mask[slot] & bits) != 0 {
            self.waiting_bitmap &= !bit;
            self.wake_count = self.wake_count.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Broadcast events to all currently waiting slots interested in `events`.
    /// Returns the bitmask of slots transitioned from waiting -> ready.
    pub fn broadcast_interest(&mut self, events: WaitInterestMask) -> u64 {
        let bits = events.sanitized().0;
        if bits == 0 {
            return 0;
        }
        let mut scan = self.waiting_bitmap;
        let mut woken = 0u64;
        while scan != 0 {
            let slot = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if slot < N && (self.armed_mask[slot] & bits) != 0 {
                self.pending_mask[slot] |= bits;
                let bit = 1u64 << slot;
                self.waiting_bitmap &= !bit;
                woken |= bit;
                self.wake_count = self.wake_count.saturating_add(1);
            }
        }
        woken
    }

    /// Expire all waiting slots whose non-zero `deadline_tick <= now_tick`.
    /// Returns the bitmask of slots woken with `WaitInterestMask::TIMER`.
    pub fn expire_deadlines(&mut self, now_tick: u64) -> u64 {
        let mut scan = self.waiting_bitmap;
        let mut woken = 0u64;
        while scan != 0 {
            let slot = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if slot < N {
                let dl = self.deadline_tick[slot];
                if dl != 0 && now_tick >= dl {
                    self.pending_mask[slot] |= WaitInterestMask::TIMER.0;
                    let bit = 1u64 << slot;
                    self.waiting_bitmap &= !bit;
                    woken |= bit;
                    self.wake_count = self.wake_count.saturating_add(1);
                }
            }
        }
        woken
    }

    /// Consume ready events for `slot` (either armed-matched or any pending event).
    pub fn take_ready(&mut self, slot: usize) -> WaitWakeOutcome {
        if slot >= N || slot >= 64 {
            return WaitWakeOutcome::default();
        }
        let mask = if self.armed_mask[slot] != 0 {
            self.armed_mask[slot] | WaitInterestMask::TIMER.0
        } else {
            WaitInterestMask::ALL.0
        };
        let ready = self.pending_mask[slot] & mask;
        self.pending_mask[slot] &= !ready;
        self.armed_mask[slot] = 0;
        self.deadline_tick[slot] = 0;
        self.waiting_bitmap &= !(1u64 << slot);
        let rm = WaitInterestMask(ready);
        WaitWakeOutcome {
            reason: WaitWakeReason::from_ready_mask(rm),
            ready_mask: rm,
        }
    }

    /// Clear armed & pending wait state for a torn-down or reset slot.
    pub fn clear_slot(&mut self, slot: usize) {
        if slot < N && slot < 64 {
            self.armed_mask[slot] = 0;
            self.pending_mask[slot] = 0;
            self.deadline_tick[slot] = 0;
            self.waiting_bitmap &= !(1u64 << slot);
        }
    }
}
