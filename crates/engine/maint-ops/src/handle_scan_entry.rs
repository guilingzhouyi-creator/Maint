//! Thin safe facade forwarding `--internal-handle-scan` without coupling `maint-cli` to `maint-win32`.

/// Execute the Job-isolated handle scanner worker reading its 1B start gate and JSONL request from stdin.
#[must_use]
pub fn run_internal_handle_scan_stdio() -> i32 {
    #[cfg(windows)]
    {
        maint_win32::handle_scan::run_worker_stdio()
    }
    #[cfg(not(windows))]
    {
        1
    }
}
