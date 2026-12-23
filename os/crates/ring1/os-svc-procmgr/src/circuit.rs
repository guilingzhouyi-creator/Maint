//! Re-export of canonical cross-ring circuit breaker SSOT (`os_abi::sync::circuit_breaker`).
//!
//! All state transitions, backoff math, and quarantine limits live strictly in `os-abi` so
//! Ring 0, Tier 1 drivers, and Ring 1 `os-svc-procmgr` share one verified implementation.

pub use os_abi::circuit_breaker::{
    CircuitBreakerCell as ZeroAllocCircuitBreaker, CircuitBreakerPolicy, CircuitFaultOutcome,
    CircuitState,
};
