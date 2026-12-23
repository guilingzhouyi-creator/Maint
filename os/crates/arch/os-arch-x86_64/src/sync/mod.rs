//! OSTD-style local interrupt guard and compile-time `AtomicMode` non-blocking token.

pub mod atomic_guard;

pub use atomic_guard::{AtomicMode, DisableLocalIrqGuard, PreemptDisabledGuard};
