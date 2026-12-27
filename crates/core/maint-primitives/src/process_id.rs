//! OS-agnostic Windows/NT process instance identity value types (100 ns precision).
//!
//! Guards against PID reuse races across async diagnostics, liveness probes,
//! and process termination without importing OS-specific handles or FFI.

use serde::{Deserialize, Serialize};

/// Difference between the Windows FILETIME epoch (1601-01-01) and the Unix epoch (1970-01-01)
/// expressed in 100-nanosecond ticks.
pub const NT_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

/// Raw process creation timestamp in 100-nanosecond FILETIME ticks.
#[repr(transparent)]
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct NtBirthTicks(pub u64);

impl NtBirthTicks {
    /// Sentinel representing an unconfirmed or unavailable creation timestamp.
    pub const UNKNOWN: Self = Self(0);

    #[inline]
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 > 0
    }

    /// Convert to Unix epoch milliseconds, clamping pre-epoch values to `0`.
    #[inline]
    #[must_use]
    pub const fn to_unix_ms(self) -> i64 {
        if self.0 <= NT_EPOCH_DIFF_100NS {
            0
        } else {
            ((self.0 - NT_EPOCH_DIFF_100NS) / 10_000) as i64
        }
    }

    /// Construct from `(dwLowDateTime, dwHighDateTime)` FILETIME parts.
    #[inline]
    #[must_use]
    pub const fn from_filetime_parts(low: u32, high: u32) -> Self {
        Self(((high as u64) << 32) | (low as u64))
    }
}

/// Strong process instance identity binding a PID to its exact 100 ns creation timestamp.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessInstanceId {
    pub pid: u32,
    pub birth_ticks: NtBirthTicks,
}

impl ProcessInstanceId {
    #[inline]
    #[must_use]
    pub const fn new(pid: u32, birth_ticks: NtBirthTicks) -> Self {
        Self { pid, birth_ticks }
    }

    /// True only when `pid` is above kernel/System pseudoprocesses (`> 4`) and `birth_ticks` is non-zero.
    #[inline]
    #[must_use]
    pub const fn is_actionable_user_process(self) -> bool {
        self.pid > 4 && self.birth_ticks.is_valid()
    }
}

/// Outcome of probing a [`ProcessInstanceId`] without conflating access denial with process exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessInstanceState {
    /// Handle opened, exact birth ticks matched, and process exit code is `STILL_ACTIVE`.
    Alive,
    /// Process does not exist, exited, or the PID now belongs to a different birth timestamp.
    Gone,
    /// Verification could not complete (e.g., `ERROR_ACCESS_DENIED`, invalid/unknown identity, or API failure).
    Unchecked,
}

/// Outcome of a birth-time-verified termination request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcessTerminateOutcome {
    /// Exact process instance matched and `TerminateProcess` succeeded.
    Terminated,
    /// PID no longer exists (`ERROR_INVALID_PARAMETER`).
    AlreadyGone,
    /// PID is live but its 100 ns creation time did not match; refused to prevent PID-reuse kill.
    IdentityMismatch,
    /// Input identity was kernel/System (`pid <= 4`) or lacked a valid birth timestamp.
    InvalidIdentity,
    /// Handle open, birth-time read, or `TerminateProcess` failed (e.g., access denied).
    DeniedOrFailed,
}
