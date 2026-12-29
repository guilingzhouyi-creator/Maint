//! Regression tests for transient USN dirty prefix collapsing and parent deduplication.

use maint_win32::{UsnDirtyTracker, collapse_transient_dirty_prefix};

#[test]
fn collapses_numeric_ephemeral_leaf_dirs_under_steps_chunks_cache() {
    assert_eq!(
        collapse_transient_dirty_prefix(
            r"C:\Users\u\.gemini\antigravity\brain\abc\.system_generated\steps\4089"
        ),
        r"C:\Users\u\.gemini\antigravity\brain\abc\.system_generated\steps"
    );
    assert_eq!(
        collapse_transient_dirty_prefix(r"C:\App\chunks\12"),
        r"C:\App\chunks"
    );
    assert_eq!(
        collapse_transient_dirty_prefix(r"C:\App\cache\999\"),
        r"C:\App\cache"
    );
    // Preserves non-ephemeral numeric directories and regular paths.
    assert_eq!(
        collapse_transient_dirty_prefix(r"C:\CODE\my-repo\src"),
        r"C:\CODE\my-repo\src"
    );
    assert_eq!(
        collapse_transient_dirty_prefix(r"C:\Data\2026"),
        r"C:\Data\2026"
    );
}

#[test]
fn tracker_deduplicates_collapsed_children_and_evicts_under_parent() {
    let mut tracker = UsnDirtyTracker::new();
    assert!(tracker.push_dirty_prefix(r"C:\Work\proj\steps\101".to_owned()));
    assert!(tracker.push_dirty_prefix(r"C:\Work\proj\steps\102".to_owned()));
    assert_eq!(tracker.sticky_dirty_prefixes.len(), 1);
    assert_eq!(
        tracker
            .sticky_dirty_prefixes
            .front()
            .map(|(p, _)| p.as_str()),
        Some(r"C:\Work\proj\steps")
    );
    // Child under already-tracked parent is skipped.
    assert!(!tracker.push_dirty_prefix(r"C:\Work\proj\steps\sub".to_owned()));
    // Inserting broader parent evicts existing child.
    assert!(tracker.push_dirty_prefix(r"C:\Work\proj".to_owned()));
    assert_eq!(tracker.sticky_dirty_prefixes.len(), 1);
    assert_eq!(
        tracker
            .sticky_dirty_prefixes
            .front()
            .map(|(p, _)| p.as_str()),
        Some(r"C:\Work\proj")
    );
}
