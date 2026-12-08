//! Opt-in Windows Application Event Log mirroring (`ReportEventW`), strictly isolated from `maint-core`.

use crate::os_env::to_wide_nul;
use maint_core::config::WinEventLogCfg;
use maint_core::logging::{record_win_event_write, LogLevel};
use maint_core::redaction::redact_text_cow;

/// Map [`LogLevel`] to Win32 `ReportEventW` event type constant.
#[must_use]
pub fn event_log_type(level: LogLevel) -> u16 {
    use windows_sys::Win32::System::EventLog::{
        EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
    };
    match level {
        LogLevel::Error | LogLevel::Fatal => EVENTLOG_ERROR_TYPE,
        LogLevel::Warn => EVENTLOG_WARNING_TYPE,
        LogLevel::Trace | LogLevel::Debug | LogLevel::Info => EVENTLOG_INFORMATION_TYPE,
    }
}

/// Format bounded redacted Event Log line and emit only when `cfg.enabled` and `level >= cfg.min_level`.
pub fn maybe_emit_win_event(
    cfg: &WinEventLogCfg,
    component: &str,
    event: &str,
    level: LogLevel,
    op_id: &str,
    message: &str,
) {
    if !cfg.enabled {
        return;
    }
    let min_lvl = LogLevel::parse_lossy(&cfg.min_level);
    if level.rank() < min_lvl.rank() {
        return;
    }
    let src_name = if cfg.source_name.trim().is_empty() {
        "Maint"
    } else {
        cfg.source_name.trim()
    };
    let clean = redact_text_cow(message);
    let formatted = maint_core::truncate_chars_ellipsis(
        &format!("[{}:{}] [{}] {}", component, event, op_id, clean),
        1024,
    );
    emit_win_event_raw(src_name, event_log_type(level), &formatted);
}

fn emit_win_event_raw(source_name: &str, ev_type: u16, msg: &str) {
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, RegisterEventSourceW, ReportEventW,
    };
    let src_w = to_wide_nul(source_name);
    let msg_w = to_wide_nul(msg);
    // SAFETY: `src_w` is NUL-terminated UTF-16LE; returned handle is always closed below via `DeregisterEventSource`.
    let handle = unsafe { RegisterEventSourceW(std::ptr::null(), src_w.as_ptr()) };
    if handle.is_null() {
        return;
    }
    let ptrs = [msg_w.as_ptr()];
    // SAFETY: `handle` is valid and non-null, `ptrs` holds one NUL-terminated UTF-16LE string slice matching `wNumStrings = 1`.
    let ok = unsafe {
        ReportEventW(
            handle,
            ev_type,
            0,
            1000,
            std::ptr::null_mut(),
            1,
            0,
            ptrs.as_ptr(),
            std::ptr::null(),
        ) != 0
    };
    // SAFETY: balances `RegisterEventSourceW`.
    unsafe {
        let _ = DeregisterEventSource(handle);
    }
    if ok {
        record_win_event_write();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::EventLog::{
        EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
    };

    #[test]
    fn disabled_win_event_log_noops_and_type_mapping_matches() {
        let cfg = WinEventLogCfg::default();
        assert!(!cfg.enabled);
        maybe_emit_win_event(&cfg, "unit", "ev", LogLevel::Error, "op-1", "boom");
        assert_eq!(event_log_type(LogLevel::Error), EVENTLOG_ERROR_TYPE);
        assert_eq!(event_log_type(LogLevel::Fatal), EVENTLOG_ERROR_TYPE);
        assert_eq!(event_log_type(LogLevel::Warn), EVENTLOG_WARNING_TYPE);
        assert_eq!(event_log_type(LogLevel::Info), EVENTLOG_INFORMATION_TYPE);
    }
}
