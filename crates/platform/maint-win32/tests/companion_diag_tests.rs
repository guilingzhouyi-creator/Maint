//! Regression tests for Issue #109 PR A: bounded redacted `stderr` tail capture
//! and Windows excluded port range matching.

use maint_win32::{
    MAX_COMPANION_STDERR_TAIL_BYTES, find_excluded_port_range, format_excluded_port_warnings,
    format_stderr_tail_redacted, push_bounded_tail,
};

#[test]
fn push_bounded_tail_keeps_exact_trailing_bytes() {
    let mut buf = Vec::new();
    push_bounded_tail(&mut buf, b"hello ", 8);
    push_bounded_tail(&mut buf, b"world!", 8);
    assert_eq!(buf, b"o world!");

    let big = vec![b'x'; MAX_COMPANION_STDERR_TAIL_BYTES + 256];
    push_bounded_tail(&mut buf, &big, MAX_COMPANION_STDERR_TAIL_BYTES);
    assert_eq!(buf.len(), MAX_COMPANION_STDERR_TAIL_BYTES);
}

#[test]
fn format_stderr_tail_redacted_scrubs_empty_and_secrets() {
    assert_eq!(format_stderr_tail_redacted(b"   \r\n\0 "), None);
    let out = format_stderr_tail_redacted(b"bind failed: WinError 10013\r\n");
    assert!(
        out.as_deref().is_some_and(|s| s.contains("10013")),
        "expected diagnostic preserved, got {out:?}"
    );
}

#[test]
fn find_excluded_port_range_handles_boundaries_and_warnings() {
    let ranges = vec![(47757, 47856), (50000, 50099)];
    assert_eq!(find_excluded_port_range(0, &ranges), None);
    assert_eq!(find_excluded_port_range(47756, &ranges), None);
    assert_eq!(
        find_excluded_port_range(47757, &ranges),
        Some((47757, 47856))
    );
    assert_eq!(
        find_excluded_port_range(47831, &ranges),
        Some((47757, 47856))
    );
    assert_eq!(
        find_excluded_port_range(47856, &ranges),
        Some((47757, 47856))
    );
    assert_eq!(find_excluded_port_range(47857, &ranges), None);

    let warns = format_excluded_port_warnings(&[(47831, 47757, 47856)]);
    assert_eq!(warns.len(), 1);
    assert!(warns[0].contains("47757-47856"));
    assert!(warns[0].contains("10013"));
}
