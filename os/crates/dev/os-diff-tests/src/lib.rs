//! Host-only offline upstream differential test harness (`#![forbid(unsafe_code)]`).
//!
//! All differential tests live under `tests/` so zero `#[cfg(test)]` code enters production crates.

#![forbid(unsafe_code)]
#![doc(hidden)]

/// Marker ensuring the host-only differential test crate compiles cleanly without production hooks.
#[must_use]
pub const fn diff_suite_version() -> u32 {
    1
}
