use std::cell::UnsafeCell;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::System::Performance::QueryPerformanceCounter;

/// Cache-line padded wrapper preventing false sharing between producer/consumer atomic cursors.
#[repr(align(64))]
struct CachePadded<T>(T);

/// Wait-free fixed-capacity SPSC lock-free ring buffer (`CAP` must be a non-zero power of two).
pub struct LockFreeRing<T: Copy, const CAP: usize> {
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
    slots: [UnsafeCell<MaybeUninit<T>>; CAP],
}

// SAFETY: SPSC protocol synchronizes slot initialization/visibility via Acquire/Release operations on `head` & `tail`.
unsafe impl<T: Copy + Send, const CAP: usize> Send for LockFreeRing<T, CAP> {}
// SAFETY: Single-producer (`try_push`) and single-consumer (`try_pop`) operate on disjoint slot indices guarded by atomic cursors.
unsafe impl<T: Copy + Send, const CAP: usize> Sync for LockFreeRing<T, CAP> {}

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

    /// Push an item from the single producer side; returns `Err(val)` if full without blocking.
    #[inline]
    pub fn try_push(&self, val: T) -> Result<(), T> {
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

    /// Pop the oldest item from the single consumer side; returns `None` if empty.
    #[inline]
    pub fn try_pop(&self) -> Option<T> {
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

    /// Drain up to `max_items` queued records into caller vector (`T: Copy`, no drop needed on overwrite).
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
        let ring: LockFreeRing<u64, 64> = LockFreeRing::new();
        assert_eq!(ring.capacity(), 64);
        assert!(ring.is_empty());

        const TOTAL: u64 = 20_000;
        std::thread::scope(|s| {
            let prod = s.spawn(|| {
                for i in 1..=TOTAL {
                    let mut v = i;
                    while let Err(back) = ring.try_push(v) {
                        v = back;
                        std::thread::yield_now();
                    }
                }
            });
            let cons = s.spawn(|| {
                let mut sum = 0u64;
                let mut expected = 1u64;
                while expected <= TOTAL {
                    if let Some(v) = ring.try_pop() {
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
        assert!(ring.is_empty());

        let ev = KernelEventSample::now(KernelEventKind::UsnDirtyTick, 42);
        assert!(ring.try_push(ev.count_or_pid as u64).is_ok());
        let mut drained = Vec::new();
        assert_eq!(ring.drain_batch(&mut drained, 8), 1);
        assert_eq!(drained, vec![42]);
    }
}
