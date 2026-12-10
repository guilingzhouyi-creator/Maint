use std::cell::UnsafeCell;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::System::Performance::QueryPerformanceCounter;

/// Cache-line padded wrapper preventing false sharing between producer/consumer atomic cursors.
#[repr(align(64))]
struct CachePadded<T>(T);

/// Wait-free fixed-capacity SPSC lock-free ring buffer (`CAP` must be a non-zero power of two).
///
/// Direct methods require `&mut self`; call [`Self::split`] to obtain disjoint producer/consumer halves for cross-thread SPSC.
pub struct LockFreeRing<T: Copy, const CAP: usize> {
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
    slots: [UnsafeCell<MaybeUninit<T>>; CAP],
}

// SAFETY: Whole ring moves safely between threads when no aliases remain (`&mut` or unshared ownership).
unsafe impl<T: Copy + Send, const CAP: usize> Send for LockFreeRing<T, CAP> {}

/// Single-producer half created by [`LockFreeRing::split`]. `!Sync` to enforce single producer invariant.
pub struct RingProducer<'a, T: Copy, const CAP: usize> {
    ring: &'a LockFreeRing<T, CAP>,
    _not_sync: std::marker::PhantomData<std::cell::Cell<()>>,
}

/// Single-consumer half created by [`LockFreeRing::split`]. `!Sync` to enforce single consumer invariant.
pub struct RingConsumer<'a, T: Copy, const CAP: usize> {
    ring: &'a LockFreeRing<T, CAP>,
    _not_sync: std::marker::PhantomData<std::cell::Cell<()>>,
}

// SAFETY: A single producer owns push rights to `head` and disjoint unconsumed slots.
unsafe impl<T: Copy + Send, const CAP: usize> Send for RingProducer<'_, T, CAP> {}
// SAFETY: A single consumer owns pop rights to `tail` and initialized slots below `head`.
unsafe impl<T: Copy + Send, const CAP: usize> Send for RingConsumer<'_, T, CAP> {}

impl<T: Copy, const CAP: usize> LockFreeRing<T, CAP> {
    const ASSERT_POW2: () = assert!(CAP > 0 && CAP.is_power_of_two());

    #[must_use]
    pub const fn new() -> Self {
        let () = Self::ASSERT_POW2;
        Self {
            head: CachePadded(AtomicUsize::new(0)),
            tail: CachePadded(AtomicUsize::new(0)),
            slots: [const { UnsafeCell::new(MaybeUninit::uninit()) }; CAP],
        }
    }

    /// Split into disjoint single-producer and single-consumer endpoints for cross-thread SPSC usage.
    #[must_use]
    pub fn split(&mut self) -> (RingProducer<'_, T, CAP>, RingConsumer<'_, T, CAP>) {
        (
            RingProducer {
                ring: self,
                _not_sync: std::marker::PhantomData,
            },
            RingConsumer {
                ring: self,
                _not_sync: std::marker::PhantomData,
            },
        )
    }

    #[inline]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        CAP
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        let h = self.head.0.load(Ordering::Acquire);
        let t = self.tail.0.load(Ordering::Acquire);
        h.wrapping_sub(t)
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    fn try_push_inner(&self, val: T) -> Result<(), T> {
        let h = self.head.0.load(Ordering::Relaxed);
        let t = self.tail.0.load(Ordering::Acquire);
        if h.wrapping_sub(t) >= CAP {
            return Err(val);
        }
        let idx = h & (CAP - 1);
        // SAFETY: `idx` is strictly below `CAP` and unowned by consumer until `head` Release store below.
        unsafe {
            (*self.slots[idx].get()).write(val);
        }
        self.head.0.store(h.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    #[inline]
    fn try_pop_inner(&self) -> Option<T> {
        let t = self.tail.0.load(Ordering::Relaxed);
        let h = self.head.0.load(Ordering::Acquire);
        if t == h {
            return None;
        }
        let idx = t & (CAP - 1);
        // SAFETY: `head` Acquire guarantees producer completed write to slot `idx` prior to advance.
        let val = unsafe { (*self.slots[idx].get()).assume_init_read() };
        self.tail.0.store(t.wrapping_add(1), Ordering::Release);
        Some(val)
    }

    /// Push an item exclusively from the ring owner; returns `Err(val)` if full without blocking.
    #[inline]
    pub fn try_push(&mut self, val: T) -> Result<(), T> {
        self.try_push_inner(val)
    }

    /// Pop the oldest item exclusively from the ring owner; returns `None` if empty.
    #[inline]
    pub fn try_pop(&mut self) -> Option<T> {
        self.try_pop_inner()
    }

    /// Drain up to `max_items` queued records without allocating a `Vec`, returning `(count, last)`.
    pub fn drain_count_and_last(&mut self, max_items: usize) -> (usize, Option<T>) {
        let mut n = 0usize;
        let mut last = None;
        while n < max_items {
            let Some(v) = self.try_pop() else {
                break;
            };
            last = Some(v);
            n += 1;
        }
        (n, last)
    }

    /// Drain up to `max_items` queued records into caller vector (`T: Copy`, no drop needed on overwrite).
    pub fn drain_batch(&mut self, out: &mut Vec<T>, max_items: usize) -> usize {
        let mut n = 0usize;
        while n < max_items {
            let Some(v) = self.try_pop() else {
                break;
            };
            out.push(v);
            n += 1;
        }
        n
    }
}

impl<T: Copy, const CAP: usize> RingProducer<'_, T, CAP> {
    /// Push an item from the single producer endpoint; returns `Err(val)` if full.
    #[inline]
    pub fn try_push(&self, val: T) -> Result<(), T> {
        self.ring.try_push_inner(val)
    }
}

impl<T: Copy, const CAP: usize> RingConsumer<'_, T, CAP> {
    /// Pop the oldest item from the single consumer endpoint; returns `None` if empty.
    #[inline]
    pub fn try_pop(&self) -> Option<T> {
        self.ring.try_pop_inner()
    }

    /// Drain up to `max_items` queued records from the consumer endpoint.
    pub fn drain_batch(&self, out: &mut Vec<T>, max_items: usize) -> usize {
        let mut n = 0usize;
        while n < max_items {
            let Some(v) = self.try_pop() else {
                break;
            };
            out.push(v);
            n += 1;
        }
        n
    }
}

impl<T: Copy, const CAP: usize> Default for LockFreeRing<T, CAP> {
    fn default() -> Self {
        Self::new()
    }
}

/// Event kinds emitted into internal SPSC kernel-telemetry rings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KernelEventKind {
    UsnDirtyTick = 1,
    ProcessSample = 2,
    ConfigHotReload = 3,
    BridgeRestart = 4,
}

/// Fixed 16-byte `Copy` kernel event record suitable for lock-free ring transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelEventSample {
    pub kind: KernelEventKind,
    pub count_or_pid: u32,
    pub qpc_ticks: u64,
}

impl KernelEventSample {
    #[must_use]
    pub fn now(kind: KernelEventKind, count_or_pid: u32) -> Self {
        Self {
            kind,
            count_or_pid,
            qpc_ticks: query_qpc_ticks(),
        }
    }
}

/// Query monotonic Windows QPC counter ticks cleanly without heap allocations.
#[inline]
#[must_use]
pub fn query_qpc_ticks() -> u64 {
    let mut c = 0i64;
    // SAFETY: stack-local `i64` out pointer for Win32 `QueryPerformanceCounter`.
    let ok = unsafe { QueryPerformanceCounter(&mut c) };
    if ok != 0 && c > 0 {
        c as u64
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_free_ring_preserves_fifo_order_under_spsc_concurrency() {
        let mut ring: LockFreeRing<u64, 64> = LockFreeRing::new();
        assert_eq!(ring.capacity(), 64);
        assert!(ring.is_empty());

        const TOTAL: u64 = 20_000;
        {
            let (prod_end, cons_end) = ring.split();
            std::thread::scope(|s| {
                let prod = s.spawn(move || {
                    for i in 1..=TOTAL {
                        let mut v = i;
                        while let Err(back) = prod_end.try_push(v) {
                            v = back;
                            std::thread::yield_now();
                        }
                    }
                });
                let cons = s.spawn(move || {
                    let mut sum = 0u64;
                    let mut expected = 1u64;
                    while expected <= TOTAL {
                        if let Some(v) = cons_end.try_pop() {
                            assert_eq!(v, expected);
                            sum += v;
                            expected += 1;
                        } else {
                            std::thread::yield_now();
                        }
                    }
                    sum
                });
                assert!(prod.join().is_ok());
                assert_eq!(cons.join().ok(), Some(TOTAL * (TOTAL + 1) / 2));
            });
        }
        assert!(ring.is_empty());

        let ev = KernelEventSample::now(KernelEventKind::UsnDirtyTick, 42);
        assert!(ring.try_push(ev.count_or_pid as u64).is_ok());
        let mut drained = Vec::new();
        assert_eq!(ring.drain_batch(&mut drained, 8), 1);
        assert_eq!(drained, vec![42]);
    }
}
