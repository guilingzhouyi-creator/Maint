//! Zero-heap power-of-two single-owner FIFO ring buffer (`FixedRing<T, CAP>`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero runtime `%` division, zero `Option<T>` padding bloat).

use crate::error::KernelErrorCode;

/// Bounded single-owner FIFO ring buffer with compile-time power-of-two bitmask wrap.
///
/// Stores `[T; CAP]` directly (eliminating `Option<T>` alignment doubling on 64 B descriptors)
/// while remaining 100% safe `#![forbid(unsafe_code)]` and `const fn`-constructible.
#[derive(Debug, Clone)]
pub struct FixedRing<T: Copy, const CAP: usize> {
    buf: [T; CAP],
    head: usize,
    len: usize,
}

impl<T: Copy + Default, const CAP: usize> Default for FixedRing<T, CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy + Default, const CAP: usize> FixedRing<T, CAP> {
    /// Construct an empty ring using `T::default()` as the backing slot filler.
    #[must_use]
    pub fn new() -> Self {
        Self::new_filled(T::default())
    }
}

impl<T: Copy, const CAP: usize> FixedRing<T, CAP> {
    const MASK: usize = {
        assert!(CAP > 0 && CAP.is_power_of_two());
        CAP - 1
    };

    /// Construct an empty ring in `const` context using `empty` as the backing slot filler.
    #[must_use]
    pub const fn new_filled(empty: T) -> Self {
        let _ = Self::MASK;
        Self {
            buf: [empty; CAP],
            head: 0,
            len: 0,
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        CAP
    }

    #[inline(always)]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len >= CAP
    }

    /// Push to tail; fails closed with `BackpressureFull` if at capacity.
    #[inline(always)]
    pub fn push(&mut self, item: T) -> Result<(), KernelErrorCode> {
        if self.len >= CAP {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let idx = (self.head + self.len) & Self::MASK;
        self.buf[idx] = item;
        self.len += 1;
        Ok(())
    }

    /// Reserve and return a mutable reference to the tail slot for direct in-place construction.
    #[inline(always)]
    pub fn push_slot_mut(&mut self) -> Result<&mut T, KernelErrorCode> {
        if self.len >= CAP {
            return Err(KernelErrorCode::BackpressureFull);
        }
        let idx = (self.head + self.len) & Self::MASK;
        self.len += 1;
        Ok(&mut self.buf[idx])
    }

    /// Discard the oldest element in `O(1)` without copying `T`. Returns `true` if non-empty.
    #[inline(always)]
    pub fn drop_oldest(&mut self) -> bool {
        if self.len == 0 {
            return false;
        }
        self.head = (self.head + 1) & Self::MASK;
        self.len -= 1;
        true
    }

    /// Drain up to `out.len()` elements in FIFO order using at most two contiguous slice copies.
    #[inline]
    pub fn drain_into(&mut self, out: &mut [T]) -> usize {
        let n = self.len.min(out.len());
        if n == 0 {
            return 0;
        }
        let first = n.min(CAP - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        if first < n {
            let second = n - first;
            out[first..n].copy_from_slice(&self.buf[..second]);
        }
        self.head = (self.head + n) & Self::MASK;
        self.len -= n;
        n
    }

    /// Push to tail, evicting the oldest element when full. Returns `true` iff an eviction occurred.
    #[inline(always)]
    pub fn push_overwrite(&mut self, item: T) -> bool {
        let evicted = self.len >= CAP;
        let idx = (self.head + self.len) & Self::MASK;
        self.buf[idx] = item;
        if evicted {
            self.head = (self.head + 1) & Self::MASK;
        } else {
            self.len += 1;
        }
        evicted
    }

    /// Borrow the oldest element without removing it.
    #[inline(always)]
    #[must_use]
    pub fn peek(&self) -> Option<&T> {
        if self.len == 0 {
            None
        } else {
            Some(&self.buf[self.head])
        }
    }

    /// Borrow the element at logical FIFO `offset` (`0` = oldest).
    #[inline(always)]
    #[must_use]
    pub fn get(&self, offset: usize) -> Option<&T> {
        if offset >= self.len {
            None
        } else {
            Some(&self.buf[(self.head + offset) & Self::MASK])
        }
    }

    /// Pop the oldest element in `O(1)`.
    #[inline(always)]
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.buf[self.head];
        self.head = (self.head + 1) & Self::MASK;
        self.len -= 1;
        Some(item)
    }

    /// Pop the oldest element and overwrite its backing slot with `scrub` (clears stale payload).
    #[inline(always)]
    pub fn pop_scrub(&mut self, scrub: T) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.buf[self.head];
        self.buf[self.head] = scrub;
        self.head = (self.head + 1) & Self::MASK;
        self.len -= 1;
        Some(item)
    }

    /// Drop all queued items in `O(1)`.
    #[inline(always)]
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// Drop all queued items and zero/overwrite backing slots with `scrub`.
    pub fn clear_scrub(&mut self, scrub: T) {
        self.buf = [scrub; CAP];
        self.head = 0;
        self.len = 0;
    }
}
