use crate::sync::NamedEvent;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

/// Persisted shutdown/boot markers loaded from a daemon state file at startup.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PrevDaemonStateMeta {
    #[serde(rename = "cleanShutdown")]
    pub clean_shutdown: Option<bool>,
    #[serde(rename = "lastCleanShutdownUtc")]
    pub last_clean_shutdown_utc: Option<String>,
    #[serde(rename = "bootTimeUtc")]
    pub boot_time_utc: String,
    pub ts: String,
}

/// Read prior daemon state metadata cleanly, defaulting on missing/corrupt files.
#[must_use]
pub fn read_prev_daemon_meta(state_path: &Path) -> PrevDaemonStateMeta {
    read_json_no_bom(state_path).unwrap_or_default()
}

/// Serialize a typed daemon state snapshot atomically without intermediate `serde_json::Value` trees.
pub fn write_daemon_state_json<T: Serialize>(path: &Path, snap: &T) {
    if let Ok(mut js) = serde_json::to_string_pretty(snap) {
        js.push('\n');
        let _ = write_atomic_utf8(path, &js);
    }
}

/// Create a named Win32 auto-reset event using `primary` name or `fallback` global/local name, exiting `3` on OS failure.
pub fn create_named_event_or_exit(
    primary: &str,
    fallback: &str,
    medium_signallable: bool,
) -> Arc<NamedEvent> {
    let ev_res = if medium_signallable {
        NamedEvent::create_auto_reset_medium_signallable(primary)
            .or_else(|_| NamedEvent::create_auto_reset_medium_signallable(fallback))
    } else {
        NamedEvent::create_auto_reset(primary).or_else(|_| NamedEvent::create_auto_reset(fallback))
    };
    Arc::new(match ev_res {
        Ok(ev) => ev,
        Err(_) => std::process::exit(3),
    })
}
