//! Zero-OS declarative event stream port contract for future native kernel/OS observers
//! (e.g., Windows ETW / Linux netlink & eBPF / POSIX kqueue in `5.2.0+`).

use serde::{Deserialize, Serialize};

/// Normalized kernel or host subsystem event category emitted via [`HostEventStreamPort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostEventKind {
    ProcessStart,
    ProcessExit,
    FileMutation,
    NetworkSocket,
    PrivilegeEscalation,
    ConfigChange,
}

/// Platform-neutral event record delivered to subscribers of [`HostEventStreamPort`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostEventRecord {
    pub seq: u64,
    pub ts_unix_ns: i64,
    pub kind: HostEventKind,
    pub subject: String,
    pub detail: String,
}

/// Non-blocking pull-based event stream contract implemented by OS-specific adapters.
///
/// Kept deliberately zero-OS and zero-unsafe so `maint-core` and host analytics remain portable
/// while `maint-win32` / `maint-posix` attach native telemetry providers independently.
pub trait HostEventStreamPort: Send + Sync {
    /// Short provider identifier (e.g. `"noop"`, `"win32-etw"`, `"posix-ebpf"`).
    fn provider_id(&self) -> &'static str;

    /// Returns `true` when the underlying OS event stream is supported and active.
    fn is_available(&self) -> bool;

    /// Drain up to `max_events` pending events into `out`, returning the number appended.
    fn poll_events(&self, max_events: usize, out: &mut Vec<HostEventRecord>) -> usize;
}

/// Default no-op [`HostEventStreamPort`] used on platforms without a native event stream bound.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopHostEventStreamPort;

impl HostEventStreamPort for NoopHostEventStreamPort {
    fn provider_id(&self) -> &'static str {
        "noop"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn poll_events(&self, _max_events: usize, _out: &mut Vec<HostEventRecord>) -> usize {
        0
    }
}
