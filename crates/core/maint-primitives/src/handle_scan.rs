//! OS-agnostic models, cursor helpers, and bounded JSONL protocol for isolated handle scanning.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Single-byte start gate sent by host AFTER assigning the worker to its Win32 Job Object.
pub const HANDLE_SCAN_START_GATE: u8 = 0x01;

/// Maximum allowed JSONL line length on the worker stdin/stdout pipe (32 KiB).
pub const MAX_HANDLE_SCAN_LINE_BYTES: usize = 32 * 1024;

/// Strictly monotonic `(pid, handle)` cursor used to resume scanning past a timed-out handle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandleScanCursor {
    pub after_pid: u32,
    pub after_handle: u64,
}

impl HandleScanCursor {
    /// True when `(pid, handle)` sorts strictly after this cursor.
    #[inline]
    #[must_use]
    pub const fn is_after(self, pid: u32, handle: u64) -> bool {
        pid > self.after_pid || (pid == self.after_pid && handle > self.after_handle)
    }
}

/// Config-driven timeouts and resource limits for the Job-isolated handle scan supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HandleScanConfig {
    pub startup_timeout_ms: u64,
    pub per_handle_timeout_ms: u64,
    pub total_timeout_ms: u64,
    pub max_restarts: usize,
    pub max_entries: usize,
    pub job_memory_limit_bytes: usize,
}

impl Default for HandleScanConfig {
    fn default() -> Self {
        Self {
            startup_timeout_ms: 3_000,
            per_handle_timeout_ms: 500,
            total_timeout_ms: 15_000,
            max_restarts: 4,
            max_entries: 128,
            job_memory_limit_bytes: 256 * 1024 * 1024, // 256 MiB
        }
    }
}

/// Host -> worker JSONL request sent immediately after [`HANDLE_SCAN_START_GATE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandleScanRequest {
    pub paths: Vec<String>,
    #[serde(default)]
    pub after_pid: u32,
    #[serde(default)]
    pub after_handle: u64,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
}

const fn default_max_entries() -> usize {
    128
}

impl HandleScanRequest {
    #[inline]
    #[must_use]
    pub const fn cursor(&self) -> HandleScanCursor {
        HandleScanCursor {
            after_pid: self.after_pid,
            after_handle: self.after_handle,
        }
    }

    /// Validate path bounds and control-character hygiene before touching OS APIs.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.paths.is_empty() {
            return Err("handle scan request requires at least one path");
        }
        if self.paths.len() > 64 {
            return Err("handle scan request exceeds 64 path limit");
        }
        if self.max_entries == 0 || self.max_entries > 4_096 {
            return Err("handle scan max_entries must be in 1..=4096");
        }
        for p in &self.paths {
            if p.trim().is_empty() {
                return Err("handle scan path must not be empty");
            }
            if p.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
                return Err("handle scan path contains invalid control characters");
            }
        }
        Ok(())
    }
}

/// Single matched open file handle reported by the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandleScanHit {
    pub pid: u32,
    pub handle: u64,
    pub path_index: usize,
}

/// Worker -> host JSONL event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum HandleScanEvent {
    /// Emitted strictly BEFORE blocking `OpenProcess` / `DuplicateHandle` / `NtQueryObject`.
    Progress { pid: u32, handle: u64 },
    /// Emitted when a duplicated `FILE_TYPE_DISK` handle matches a target 128-bit `FileIdInfo`.
    Hit {
        pid: u32,
        handle: u64,
        #[serde(rename = "pathIndex")]
        path_index: usize,
    },
    /// Terminal event emitted when enumeration completes or hits `max_entries`.
    Done { truncated: bool },
}

impl<'de> Deserialize<'de> for HandleScanEvent {
    fn deserialize<D: serde::de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Vis;
        impl<'de> serde::de::Visitor<'de> for Vis {
            type Value = HandleScanEvent;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("HandleScanEvent object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut ev: Option<alloc::string::String> = None;
                let mut pid: Option<u32> = None;
                let mut handle: Option<u64> = None;
                let mut path_index: Option<usize> = None;
                let mut truncated: Option<bool> = None;
                while let Some(k) = map.next_key::<alloc::string::String>()? {
                    match k.as_str() {
                        "ev" => ev = Some(map.next_value()?),
                        "pid" => pid = Some(map.next_value()?),
                        "handle" => handle = Some(map.next_value()?),
                        "pathIndex" => path_index = Some(map.next_value()?),
                        "truncated" => truncated = Some(map.next_value()?),
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                match ev
                    .as_deref()
                    .ok_or_else(|| serde::de::Error::missing_field("ev"))?
                {
                    "progress" => Ok(HandleScanEvent::Progress {
                        pid: pid.ok_or_else(|| serde::de::Error::missing_field("pid"))?,
                        handle: handle.ok_or_else(|| serde::de::Error::missing_field("handle"))?,
                    }),
                    "hit" => Ok(HandleScanEvent::Hit {
                        pid: pid.ok_or_else(|| serde::de::Error::missing_field("pid"))?,
                        handle: handle.ok_or_else(|| serde::de::Error::missing_field("handle"))?,
                        path_index: path_index
                            .ok_or_else(|| serde::de::Error::missing_field("pathIndex"))?,
                    }),
                    "done" => Ok(HandleScanEvent::Done {
                        truncated: truncated
                            .ok_or_else(|| serde::de::Error::missing_field("truncated"))?,
                    }),
                    other => Err(serde::de::Error::custom(alloc::format!(
                        "unknown HandleScanEvent `{other}`"
                    ))),
                }
            }
        }
        deserializer.deserialize_map(Vis)
    }
}

/// Aggregated result returned by the Job-isolated handle scan host supervisor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandleScanOutcome {
    pub hits: Vec<HandleScanHit>,
    pub truncated: bool,
    pub restarts: usize,
    pub last_cursor: HandleScanCursor,
}
