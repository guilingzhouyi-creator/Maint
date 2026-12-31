//! Non-production deterministic test doubles and Fault-Injecting DST harness for Maint.
//!
//! Strictly excluded from production binaries (`[dev-dependencies]` only; never referenced from
//! production crate `[dependencies]`).

#![forbid(unsafe_code)]

pub mod dst;
pub mod pal_fakes;
pub mod portable_fixture;
pub mod stream_sink;

pub use dst::{FaultInjectFs, FaultSchedule, SimFaultStats, SimRng, VirtualClock};
pub use pal_fakes::{FakeFileSystem, FakeRegistry, FixedClockPort};
pub use portable_fixture::PortableFixtureMode;
pub use stream_sink::VecStreamSink;
