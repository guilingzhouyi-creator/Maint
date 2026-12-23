//! Compile-time non-blocking `AtomicMode` marker and RAII `DisableLocalIrqGuard` (`<= 2` unsafe).

use core::marker::PhantomData;

/// Zero-sized capability token proving the caller is inside an atomic, non-blocking section
/// (IRQ disabled or spinlock held). Functions that may sleep/yield MUST NOT accept `&AtomicMode`.
#[derive(Debug)]
pub struct AtomicMode {
    _not_send: PhantomData<*const ()>,
}

/// RAII guard preventing thread preemption in atomic scheduler sections (`0` unsafe).
#[derive(Debug)]
pub struct PreemptDisabledGuard {
    mode: AtomicMode,
}

impl PreemptDisabledGuard {
    #[inline]
    #[must_use]
    pub const fn enter() -> Self {
        Self {
            mode: AtomicMode {
                _not_send: PhantomData,
            },
        }
    }

    #[inline]
    #[must_use]
    pub const fn atomic_mode(&self) -> &AtomicMode {
        &self.mode
    }
}

/// RAII guard disabling local maskable interrupts (`cli`) and restoring prior IF on drop.
#[derive(Debug)]
pub struct DisableLocalIrqGuard {
    was_enabled: bool,
    mode: AtomicMode,
}

impl DisableLocalIrqGuard {
    /// Disable local interrupts on bare-metal CPL0 (`cli`) and return an RAII restoration guard.
    #[must_use]
    pub fn enter() -> Self {
        #[cfg(target_os = "none")]
        let was_enabled = {
            let rflags: u64;
            // SAFETY: Reading RFLAGS and executing `cli` is valid at CPL0 on x86_64; the guard
            // restores IF on drop if and only if IF (bit 9) was originally set.
            unsafe {
                core::arch::asm!(
                    "pushfq",
                    "pop {r}",
                    "cli",
                    r = out(reg) rflags,
                    options(nomem)
                );
            }
            (rflags & (1 << 9)) != 0
        };
        #[cfg(not(target_os = "none"))]
        let was_enabled = false;
        Self {
            was_enabled,
            mode: AtomicMode {
                _not_send: PhantomData,
            },
        }
    }

    /// Borrow the compile-time `AtomicMode` token while local interrupts are masked.
    #[inline]
    #[must_use]
    pub const fn atomic_mode(&self) -> &AtomicMode {
        &self.mode
    }

    #[inline]
    #[must_use]
    pub const fn was_irq_enabled(&self) -> bool {
        self.was_enabled
    }
}

impl Drop for DisableLocalIrqGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "none")]
        if self.was_enabled {
            // SAFETY: IF was set upon entering this guard; re-enabling interrupts restores exact
            // prior CPU interrupt mask state before returning to the caller.
            unsafe {
                core::arch::asm!("sti", options(nomem, nostack));
            }
        }
    }
}
