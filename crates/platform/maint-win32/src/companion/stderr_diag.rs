use crate::doh::{find_excluded_port_range, query_excluded_port_ranges};
use crate::job_supervisor::JobAccountingSnapshot;
use maint_core::redaction::redact_text;
use std::io::Read;

/// Maximum bounded tail size captured from a companion command's `stderr` (bytes).
pub const MAX_COMPANION_STDERR_TAIL_BYTES: usize = 2048;

/// Execution result emitted by `exec_companion_command_isolated_with_stderr`.
#[derive(Debug, Clone, Default)]
pub struct CompanionExecOutcome {
    pub exit_code: i32,
    pub stderr_tail: Option<String>,
    pub accounting: JobAccountingSnapshot,
}

/// Append `chunk` into a bounded tail buffer keeping at most `limit` trailing bytes.
pub fn push_bounded_tail(buf: &mut Vec<u8>, chunk: &[u8], limit: usize) {
    if limit == 0 || chunk.is_empty() {
        return;
    }
    if chunk.len() >= limit {
        buf.clear();
        buf.extend_from_slice(&chunk[chunk.len() - limit..]);
        return;
    }
    let overflow = (buf.len() + chunk.len()).saturating_sub(limit);
    if overflow > 0 {
        buf.drain(..overflow);
    }
    buf.extend_from_slice(chunk);
}

/// Drain a reader into a bounded tail buffer without letting pipes fill and block child exit.
pub(crate) fn drain_reader_tail<R: Read>(mut reader: R, limit: usize) -> Vec<u8> {
    let mut tail = Vec::with_capacity(limit.min(MAX_COMPANION_STDERR_TAIL_BYTES));
    let mut chunk = [0u8; 512];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => push_bounded_tail(&mut tail, &chunk[..n], limit),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    tail
}

/// Format raw `stderr` tail bytes into a single-line-safe, redacted UTF-8 summary (`<= 2 KiB`).
#[must_use]
pub fn format_stderr_tail_redacted(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let decoded = crate::os_env::decode_win_cli_bytes(raw);
    let cleaned = decoded.trim().replace(['\r', '\0'], "");
    if cleaned.is_empty() {
        return None;
    }
    let redacted = redact_text(&cleaned);
    let trimmed = redacted.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Check configured companion loopback TCP ports against Windows Hyper-V/WSL excluded port ranges
/// (read-only diagnostic; never modifies OS networking). Returns `(port, range_start, range_end)` hits.
#[must_use]
pub fn check_readiness_ports_excluded(ports: &[u16]) -> Vec<(u16, u16, u16)> {
    let valid: Vec<u16> = ports.iter().copied().filter(|&p| p > 0).collect();
    if valid.is_empty() {
        return Vec::new();
    }
    let ranges = query_excluded_port_ranges("tcp");
    if ranges.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for p in valid {
        if let Some((start, end)) = find_excluded_port_range(p, &ranges) {
            hits.push((p, start, end));
        }
    }
    hits
}

/// Render human-readable warnings for any ports colliding with Windows excluded port ranges.
#[must_use]
pub fn format_excluded_port_warnings(hits: &[(u16, u16, u16)]) -> Vec<String> {
    hits.iter()
        .map(|(port, start, end)| {
            format!(
                "readiness port {port} falls inside Windows excluded TCP port range {start}-{end} (Hyper-V/WSL reservation; bind may fail with WinError 10013)"
            )
        })
        .collect()
}
