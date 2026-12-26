//! Single-owner `.bss` static slot (`StaticBssSlot<T>`, **1** audited `unsafe` block).
//!
//! Enables `#![forbid(unsafe_code)]` Ring 2 binaries to host large all-zero application structs
//! directly in `.bss` (`SHT_NOBITS`, 0 ELF `.data` bytes, 0 `.rodata` bytes, 0 stack copy) with
//! atomic exclusive borrow enforcement (Miri Tree Borrows sound).

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

/// Exclusive single-owner `.bss`-backed container for zero-unsafe CPL3 apps.
pub struct StaticBssSlot<T> {
    claimed: AtomicBool,
    storage: UnsafeCell<T>,
}

// SAFETY: `StaticBssSlot` enforces exclusive `&mut T` access via an `AtomicBool` AcqRel CAS
// guard before dereferencing `UnsafeCell<T>`; `T: Send` permits transfer across CPUs.
unsafe impl<T: Send> Sync for StaticBssSlot<T> {}

struct ReleaseGuard<'a>(&'a AtomicBool);

impl Drop for ReleaseGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl<T> StaticBssSlot<T> {
    /// Construct a `const` slot. Passing an all-zero `initial` places storage strictly in `.bss`.
    #[must_use]
    pub const fn new(initial: T) -> Self {
        Self {
            claimed: AtomicBool::new(false),
            storage: UnsafeCell::new(initial),
        }
    }

    /// Acquire exclusive `&mut T` access in place with ZERO stack copy, invoking `on_busy(arg)`
    /// without panicking if re-entered.
    pub fn with_exclusive_or<A, R>(
        &self,
        arg: A,
        f: impl FnOnce(&mut T, A) -> R,
        on_busy: impl FnOnce(A) -> R,
    ) -> R {
        if self
            .claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return on_busy(arg);
        }
        let _guard = ReleaseGuard(&self.claimed);
        // SAFETY: `compare_exchange(false -> true, AcqRel)` guarantees sole ownership of
        // `self.storage` while `val` is live; `_guard` releases only after `f` returns.
        let val = unsafe { &mut *self.storage.get() };
        f(val, arg)
    }

    /// Acquire exclusive `&mut T` access in place with ZERO stack copy (`None` on re-entry).
    pub fn with_exclusive<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        self.with_exclusive_or(f, |v, cb| Some(cb(v)), |_| None)
    }
}
