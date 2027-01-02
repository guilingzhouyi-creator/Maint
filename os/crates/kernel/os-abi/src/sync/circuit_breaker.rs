//! Cross-ring zero-heap circuit breaker SSOT (`os-abi::sync::circuit_breaker`).
//!
//! Shared directly by Ring 0 (`FaultCircuitController`), Tier 1 isolated drivers
//! (`DriverAdapterHost`), and Ring 1 service supervisor (`os-svc-procmgr`) with zero duplicate
//! state machines, zero floating point, and cache-line-aligned 64 B `CircuitBreakerCell`.

use crate::constants::{
    HASH_SPLITMIX64_GAMMA, SVC_CIRCUIT_CLOSED, SVC_CIRCUIT_HALF_OPEN, SVC_CIRCUIT_OPEN,
    SVC_CIRCUIT_QUARANTINED, SVC_DEFAULT_CB_BACKOFF_SHIFT_MAX, SVC_DEFAULT_CB_COOLDOWN_BASE_TICKS,
    SVC_DEFAULT_CB_COOLDOWN_MAX_TICKS, SVC_DEFAULT_CB_FAILURE_THRESHOLD,
    SVC_DEFAULT_CB_HALF_OPEN_SUCCESSES, SVC_DEFAULT_CB_JITTER_PCT,
    SVC_DEFAULT_CB_QUARANTINE_TRIP_LIMIT, SVC_DEFAULT_CB_SUCCESS_RESET_TICKS,
};
use crate::error::KernelErrorCode;
use crate::state_machine::CIRCUIT_FSM;

/// Circuit breaker state aligned 1:1 with `os_abi::CIRCUIT_FSM`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CircuitState {
    #[default]
    Closed = SVC_CIRCUIT_CLOSED,
    Open = SVC_CIRCUIT_OPEN,
    HalfOpen = SVC_CIRCUIT_HALF_OPEN,
    Quarantined = SVC_CIRCUIT_QUARANTINED,
}

/// Actionable outcome emitted when recording a fault against a `CircuitBreakerCell`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitFaultOutcome {
    /// Failure counted, but threshold not yet reached; subsystem stays `Closed`.
    RemainedClosed { consecutive_failures: u8 },
    /// Circuit tripped to `Open` with deterministic jittered backoff deadline.
    TrippedOpen {
        trip_count: u8,
        backoff_ticks: u64,
        retry_at_tick: u64,
    },
    /// Repeated trips exceeded `quarantine_trip_limit`; permanently isolated until operator reset.
    EnteredQuarantine { trip_count: u8 },
}

/// Declarative per-unit backoff, tripping, and quarantine policy (pure integer ticks, 0 FP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerPolicy {
    pub failure_threshold: u8,
    pub cooldown_base_ticks: u64,
    pub cooldown_max_ticks: u64,
    pub backoff_shift_max: u8,
    pub jitter_pct: u8,
    pub half_open_success_threshold: u8,
    pub quarantine_trip_limit: u8,
    pub success_reset_ticks: u64,
}

impl Default for CircuitBreakerPolicy {
    fn default() -> Self {
        Self::STANDARD
    }
}

impl CircuitBreakerPolicy {
    /// Standard production policy for services and isolated hardware drivers.
    pub const STANDARD: Self = Self {
        failure_threshold: SVC_DEFAULT_CB_FAILURE_THRESHOLD,
        cooldown_base_ticks: SVC_DEFAULT_CB_COOLDOWN_BASE_TICKS,
        cooldown_max_ticks: SVC_DEFAULT_CB_COOLDOWN_MAX_TICKS,
        backoff_shift_max: SVC_DEFAULT_CB_BACKOFF_SHIFT_MAX,
        jitter_pct: SVC_DEFAULT_CB_JITTER_PCT,
        half_open_success_threshold: SVC_DEFAULT_CB_HALF_OPEN_SUCCESSES,
        quarantine_trip_limit: 0, // 0 = no permanent quarantine (preserves unlimited Open/HalfOpen retry when opted out)
        success_reset_ticks: SVC_DEFAULT_CB_SUCCESS_RESET_TICKS,
    };

    /// Strict hardware driver policy that permanently quarantines after `SVC_DEFAULT_CB_QUARANTINE_TRIP_LIMIT` trips.
    pub const STRICT_DRIVER: Self = Self {
        quarantine_trip_limit: SVC_DEFAULT_CB_QUARANTINE_TRIP_LIMIT,
        ..Self::STANDARD
    };

    pub const fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.failure_threshold == 0
            || self.cooldown_base_ticks == 0
            || self.cooldown_max_ticks < self.cooldown_base_ticks
            || self.jitter_pct > 50
            || self.half_open_success_threshold == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }

    /// Compute deterministic jittered exponential backoff delay in monotonic ticks (0 FP, 0 alloc).
    #[must_use]
    pub const fn backoff_delay_ticks(&self, trip_count: u8, entropy_seed: u64) -> u64 {
        let shift = if trip_count == 0 {
            0
        } else {
            let exponent = trip_count.saturating_sub(1);
            if exponent > self.backoff_shift_max {
                self.backoff_shift_max
            } else {
                exponent
            }
        };
        let scaled = match self.cooldown_base_ticks.checked_shl(shift as u32) {
            Some(val) => val,
            None => u64::MAX,
        };
        let capped = if scaled > self.cooldown_max_ticks {
            self.cooldown_max_ticks
        } else {
            scaled
        };
        if self.jitter_pct == 0 {
            return capped;
        }
        let max_jitter = capped.saturating_mul(self.jitter_pct as u64) / 100;
        if max_jitter == 0 {
            return capped;
        }
        let span = max_jitter.saturating_mul(2).saturating_add(1);
        let mixed = entropy_seed
            .wrapping_mul(HASH_SPLITMIX64_GAMMA)
            .rotate_left(17);
        let offset = mixed % span;
        let low = capped.saturating_sub(max_jitter);
        let result = low.saturating_add(offset);
        if result == 0 { 1 } else { result }
    }
}

/// 64-byte cache-line-aligned, `.bss`-safe zero-heap circuit breaker cell guarded by `CIRCUIT_FSM`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerCell {
    state: CircuitState,
    consecutive_failures: u8,
    half_open_successes: u8,
    trip_count: u8,
    last_fault_code: u16,
    reserved0: u16,
    open_until_tick: u64,
    healthy_since_tick: u64,
    total_faults: u64,
    total_recoveries: u64,
    reserved_tail: [u64; 3],
}

const _: () = {
    assert!(core::mem::size_of::<CircuitBreakerCell>() == 64);
    assert!(core::mem::align_of::<CircuitBreakerCell>() == 64);
};

impl Default for CircuitBreakerCell {
    fn default() -> Self {
        Self::new()
    }
}

impl CircuitBreakerCell {
    /// All-zero constructor safe for static `SHT_NOBITS` `.bss` arrays.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: CircuitState::Closed,
            consecutive_failures: 0,
            half_open_successes: 0,
            trip_count: 0,
            last_fault_code: 0,
            reserved0: 0,
            open_until_tick: 0,
            healthy_since_tick: 0,
            total_faults: 0,
            total_recoveries: 0,
            reserved_tail: [0; 3],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn state(&self) -> CircuitState {
        self.state
    }

    #[inline(always)]
    #[must_use]
    pub const fn open_until_tick(&self) -> u64 {
        self.open_until_tick
    }

    #[inline(always)]
    #[must_use]
    pub const fn trip_count(&self) -> u8 {
        self.trip_count
    }

    #[inline(always)]
    #[must_use]
    pub const fn last_fault_code(&self) -> u16 {
        self.last_fault_code
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_faults(&self) -> u64 {
        self.total_faults
    }

    #[inline(always)]
    #[must_use]
    pub const fn total_recoveries(&self) -> u64 {
        self.total_recoveries
    }

    /// Evaluate monotonic clock; transitions `Open -> HalfOpen` once cooldown has elapsed.
    pub fn poll_tick(&mut self, now_tick: u64, policy: &CircuitBreakerPolicy) -> CircuitState {
        if self.state == CircuitState::Open && now_tick >= self.open_until_tick {
            if CIRCUIT_FSM
                .transition(CircuitState::Open as u8, CircuitState::HalfOpen as u8)
                .is_ok()
            {
                self.state = CircuitState::HalfOpen;
                self.half_open_successes = 0;
            }
        } else if self.state == CircuitState::Closed
            && self.trip_count > 0
            && self.healthy_since_tick > 0
            && now_tick.saturating_sub(self.healthy_since_tick) >= policy.success_reset_ticks
        {
            self.trip_count = 0;
            self.healthy_since_tick = now_tick;
        }
        self.state
    }

    /// Record a fault with structured `fault_code`; returns exact state transition outcome.
    pub fn record_fault(
        &mut self,
        now_tick: u64,
        fault_code: u16,
        entropy_seed: u64,
        policy: &CircuitBreakerPolicy,
    ) -> CircuitFaultOutcome {
        self.healthy_since_tick = 0;
        self.last_fault_code = fault_code;
        self.total_faults = self.total_faults.saturating_add(1);
        if self.state == CircuitState::Quarantined {
            return CircuitFaultOutcome::EnteredQuarantine {
                trip_count: self.trip_count,
            };
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let should_trip = match self.state {
            CircuitState::Closed => self.consecutive_failures >= policy.failure_threshold,
            CircuitState::HalfOpen => true,
            CircuitState::Open | CircuitState::Quarantined => false,
        };
        if !should_trip {
            return CircuitFaultOutcome::RemainedClosed {
                consecutive_failures: self.consecutive_failures,
            };
        }
        let next_trips = self.trip_count.saturating_add(1);
        if policy.quarantine_trip_limit > 0
            && next_trips >= policy.quarantine_trip_limit
            && CIRCUIT_FSM
                .transition(self.state as u8, CircuitState::Quarantined as u8)
                .is_ok()
        {
            self.state = CircuitState::Quarantined;
            self.trip_count = next_trips;
            self.half_open_successes = 0;
            return CircuitFaultOutcome::EnteredQuarantine {
                trip_count: self.trip_count,
            };
        }
        if CIRCUIT_FSM
            .transition(self.state as u8, CircuitState::Open as u8)
            .is_ok()
        {
            self.state = CircuitState::Open;
            self.trip_count = next_trips;
            let delay = policy.backoff_delay_ticks(self.trip_count, entropy_seed);
            self.open_until_tick = now_tick.saturating_add(delay);
            self.half_open_successes = 0;
            return CircuitFaultOutcome::TrippedOpen {
                trip_count: self.trip_count,
                backoff_ticks: delay,
                retry_at_tick: self.open_until_tick,
            };
        }
        CircuitFaultOutcome::RemainedClosed {
            consecutive_failures: self.consecutive_failures,
        }
    }

    /// Record a healthy heartbeat or successful probe; closes `HalfOpen -> Closed` on threshold.
    pub fn record_success(&mut self, now_tick: u64, policy: &CircuitBreakerPolicy) -> CircuitState {
        if self.state == CircuitState::Quarantined {
            return CircuitState::Quarantined;
        }
        self.consecutive_failures = 0;
        if self.state == CircuitState::HalfOpen {
            self.half_open_successes = self.half_open_successes.saturating_add(1);
            if self.half_open_successes >= policy.half_open_success_threshold
                && CIRCUIT_FSM
                    .transition(CircuitState::HalfOpen as u8, CircuitState::Closed as u8)
                    .is_ok()
            {
                self.state = CircuitState::Closed;
                self.healthy_since_tick = now_tick;
                self.total_recoveries = self.total_recoveries.saturating_add(1);
            }
        } else if self.state == CircuitState::Closed && self.healthy_since_tick == 0 {
            self.healthy_since_tick = now_tick;
        }
        self.state
    }

    /// Explicit operator/governance rescue reset out of `Quarantined` back to `Closed`.
    pub fn operator_reset(&mut self, now_tick: u64) -> Result<(), KernelErrorCode> {
        if self.state == CircuitState::Quarantined {
            CIRCUIT_FSM.transition(CircuitState::Quarantined as u8, CircuitState::Closed as u8)?;
        }
        self.state = CircuitState::Closed;
        self.consecutive_failures = 0;
        self.half_open_successes = 0;
        self.trip_count = 0;
        self.open_until_tick = 0;
        self.healthy_since_tick = now_tick;
        Ok(())
    }

    /// Returns `true` iff execution/dispatch is permitted in the current state (`Closed`/`HalfOpen`).
    #[inline(always)]
    #[must_use]
    pub const fn allows_execution(&self) -> bool {
        matches!(self.state, CircuitState::Closed | CircuitState::HalfOpen)
    }

    /// Evaluate clock and return `true` iff dispatch is allowed at `now_tick`.
    #[inline]
    pub fn allow_dispatch(&mut self, now_tick: u64, policy: &CircuitBreakerPolicy) -> bool {
        let _ = self.poll_tick(now_tick, policy);
        self.allows_execution()
    }
}

// ── Consolidated Submodule: `lockfree` ─────────────────────────────────────
/// Lock-free & wait-free bare-metal primitives (`#![no_std]`, `#![forbid(unsafe_code)]`).
///
/// - [`AtomicBitPool64`]: wait-free/lock-free 64-slot allocator using a single `AtomicU64` bitset.
/// - [`SeqLockWords`]: cache-line-aligned double-checked atomic-word SeqLock with zero reader RMWs,
///   zero cache-line bouncing across SMP readers, and 100% UB-free safe atomics (Miri-clean).
pub mod lockfree {
    use core::ops::{Deref, DerefMut};
    use core::sync::atomic::{AtomicU64, Ordering, fence};

    use crate::bitset_pool::valid_mask_u64;

    /// 64-byte cache-line-isolated wrapper preventing SMP false sharing (`#![forbid(unsafe_code)]`).
    #[repr(C, align(64))]
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct CachePadded<T>(pub T);

    impl<T> CachePadded<T> {
        #[inline(always)]
        #[must_use]
        pub const fn new(value: T) -> Self {
            Self(value)
        }

        #[inline(always)]
        #[must_use]
        pub fn into_inner(self) -> T {
            self.0
        }
    }

    impl<T> Deref for CachePadded<T> {
        type Target = T;

        #[inline(always)]
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl<T> DerefMut for CachePadded<T> {
        #[inline(always)]
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }

    /// Cache-line-isolated 64-slot lock-free bitmask pool (`O(1)` claim via `trailing_zeros`).
    #[repr(C, align(64))]
    #[derive(Debug)]
    pub struct AtomicBitPool64 {
        free_mask: AtomicU64,
        capacity: u8,
    }

    impl AtomicBitPool64 {
        /// Construct a pool with `capacity` (`0..=64`) initially free slots `[0..capacity)`.
        #[must_use]
        pub const fn new_all_free(capacity: usize) -> Self {
            let cap = if capacity > 64 { 64 } else { capacity };
            let mask = valid_mask_u64(cap);
            Self {
                free_mask: AtomicU64::new(mask),
                capacity: cap as u8,
            }
        }

        /// Construct an empty pool (all slots marked claimed).
        #[must_use]
        pub const fn new_empty(capacity: usize) -> Self {
            let cap = if capacity > 64 { 64 } else { capacity };
            Self {
                free_mask: AtomicU64::new(0),
                capacity: cap as u8,
            }
        }

        #[inline]
        #[must_use]
        pub const fn capacity(&self) -> usize {
            self.capacity as usize
        }

        #[inline]
        #[must_use]
        pub fn free_count(&self) -> u32 {
            self.free_mask.load(Ordering::Relaxed).count_ones()
        }

        /// Claim the lowest available slot index (`0..capacity`) via single-word CAS loop.
        #[inline]
        pub fn try_claim(&self) -> Option<usize> {
            let mut cur = self.free_mask.load(Ordering::Acquire);
            while cur != 0 {
                let idx = cur.trailing_zeros() as usize;
                let bit = 1u64 << idx;
                match self.free_mask.compare_exchange_weak(
                    cur,
                    cur & !bit,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Some(idx),
                    Err(observed) => cur = observed,
                }
            }
            None
        }

        /// Attempt to claim a specific slot `idx`; returns `true` iff it transitioned free -> claimed.
        #[inline]
        pub fn try_claim_specific(&self, idx: usize) -> bool {
            if idx >= self.capacity as usize {
                return false;
            }
            let bit = 1u64 << idx;
            (self.free_mask.fetch_and(!bit, Ordering::AcqRel) & bit) != 0
        }

        /// Release slot `idx` back to the pool; returns `true` iff it was previously claimed
        /// (returns `false` on out-of-range or double-free).
        #[inline]
        pub fn release(&self, idx: usize) -> bool {
            if idx >= self.capacity as usize {
                return false;
            }
            let bit = 1u64 << idx;
            (self.free_mask.fetch_or(bit, Ordering::Release) & bit) == 0
        }
    }

    /// Cache-line-aligned atomic-word SeqLock (`W` 64-bit words).
    ///
    /// Readers execute ZERO atomic RMWs (`mov` loads + sequence fence check), allowing arbitrary
    /// concurrent SMP cores to read shared snapshots (monotonic clock calibration, policy epoch,
    /// driver quarantine epoch) without invalidating the cache line.
    ///
    /// Writer protocol requires external single-writer serialization (e.g., per-CPU timer tick or
    /// governance writer lock); all payload words use `AtomicU64` so concurrent reads are 100%
    /// data-race-free under Rust's memory model.
    #[repr(C, align(64))]
    #[derive(Debug)]
    pub struct SeqLockWords<const W: usize> {
        seq: AtomicU64,
        words: [AtomicU64; W],
    }

    impl<const W: usize> SeqLockWords<W> {
        /// Create a SeqLock initialized to `initial` at even sequence `0`.
        #[must_use]
        pub const fn new(initial: [u64; W]) -> Self {
            let mut words = [const { AtomicU64::new(0) }; W];
            let mut i = 0usize;
            while i < W {
                words[i] = AtomicU64::new(initial[i]);
                i += 1;
            }
            Self {
                seq: AtomicU64::new(0),
                words,
            }
        }

        /// Current even/odd sequence counter (odd means write in progress).
        #[inline]
        #[must_use]
        pub fn sequence(&self) -> u64 {
            self.seq.load(Ordering::Acquire)
        }

        /// Publish a new snapshot (single-writer). Increments `seq` by 2 across the write window.
        pub fn write(&self, data: &[u64; W]) {
            let s = self.seq.load(Ordering::Relaxed);
            let writing = s.wrapping_add(1) | 1;
            self.seq.store(writing, Ordering::Release);
            fence(Ordering::Release);
            let mut i = 0usize;
            while i < W {
                self.words[i].store(data[i], Ordering::Relaxed);
                i += 1;
            }
            self.seq.store(writing.wrapping_add(1), Ordering::Release);
        }

        /// Single-attempt consistent snapshot read (wait-free; returns `None` iff a writer overlapped).
        #[inline(always)]
        #[must_use]
        pub fn try_read_consistent(&self) -> Option<([u64; W], u64)> {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                return None;
            }
            let mut out = [0u64; W];
            let mut i = 0usize;
            while i < W {
                out[i] = self.words[i].load(Ordering::Relaxed);
                i += 1;
            }
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if s1 == s2 { Some((out, s1)) } else { None }
        }

        /// Bounded consistent read retrying up to `max_attempts` spins before failing closed (`None`).
        #[inline]
        #[must_use]
        pub fn read_bounded(&self, max_attempts: usize) -> Option<([u64; W], u64)> {
            let limit = if max_attempts == 0 { 1 } else { max_attempts };
            let mut attempt = 0usize;
            while attempt < limit {
                if let Some(snap) = self.try_read_consistent() {
                    return Some(snap);
                }
                core::hint::spin_loop();
                attempt += 1;
            }
            None
        }
    }

    const _: () = {
        assert!(core::mem::align_of::<CachePadded<u8>>() == 64);
        assert!(core::mem::size_of::<CachePadded<u8>>() == 64);
        assert!(core::mem::align_of::<AtomicBitPool64>() == 64);
        assert!(core::mem::align_of::<SeqLockWords<4>>() == 64);
    };
}

// ── Consolidated Submodule: `fixed_ring` ─────────────────────────────────────
/// Zero-heap power-of-two single-owner FIFO ring buffer (`FixedRing<T, CAP>`, `#![no_std]`,
/// `#![forbid(unsafe_code)]`, zero runtime `%` division, zero `Option<T>` padding bloat).
pub mod fixed_ring {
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
}
