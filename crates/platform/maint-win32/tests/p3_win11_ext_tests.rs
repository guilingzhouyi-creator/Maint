//! Live Windows 11 tests for ProcessSequenceNumber(92), fullscreen gate, racy stamp, and topology cache.

use maint_win32::{
    VolumeTopologyCache, is_exclusive_fullscreen_active, is_racy_file_stamp,
    query_process_sequence_number,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

#[test]
fn process_sequence_number_returns_nonzero_for_self() {
    // SAFETY: pseudo-handle for current process is valid for the lifetime of this test.
    let seq = unsafe { query_process_sequence_number(GetCurrentProcess()) };
    assert!(
        seq.is_some_and(|v| v > 0),
        "expected nonzero ProcessSequenceNumber(92), got {seq:?}"
    );
}

#[test]
fn exclusive_fullscreen_probe_is_safe_and_non_panicking() {
    let _active = is_exclusive_fullscreen_active();
}

#[test]
fn racy_stamp_and_volume_topology_rules_hold() {
    assert!(is_racy_file_stamp(0, 1_000_000, 1_200_000));
    assert!(!is_racy_file_stamp(0, 1_000_000, 2_000_000));
    assert!(!is_racy_file_stamp(42, 1_000_000, 1_000_001));

    let cache = VolumeTopologyCache::new();
    assert_eq!(cache.recommended_io_concurrency('C', None), 2);
    cache.record('C', Some(false), Some(0));
    cache.record('R', Some(false), Some(0));
    assert_eq!(cache.recommended_io_concurrency('C', Some('R')), 4);
    assert!(!cache.should_copy_unbuffered('C', 'R', 512 * 1024 * 1024));

    cache.record('R', Some(false), Some(1));
    assert_eq!(cache.recommended_io_concurrency('C', Some('R')), 8);
    assert!(cache.should_copy_unbuffered('C', 'R', 256 * 1024 * 1024));
    assert!(!cache.should_copy_unbuffered('C', 'R', 64 * 1024 * 1024));

    cache.record('D', Some(true), Some(2));
    assert_eq!(cache.recommended_io_concurrency('D', Some('R')), 1);
}
