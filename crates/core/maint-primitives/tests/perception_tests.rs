use maint_primitives::{
    LeakTrendPolicy, StorageDriverSafety, TrendSample, classify_storage_driver,
    evaluate_monotonic_trend,
};

#[test]
fn storage_driver_allowlist_fails_closed() {
    let allow = ["stornvme"];
    assert_eq!(
        classify_storage_driver(Some("stornvme"), &allow),
        StorageDriverSafety::Allowed
    );
    assert_eq!(
        classify_storage_driver(Some("  StorNVMe "), &allow),
        StorageDriverSafety::Allowed
    );
    assert_eq!(
        classify_storage_driver(Some("iaStorVD"), &allow),
        StorageDriverSafety::UnsafeBlocked
    );
    assert_eq!(
        classify_storage_driver(Some(""), &allow),
        StorageDriverSafety::Unknown
    );
    assert_eq!(
        classify_storage_driver(None, &allow),
        StorageDriverSafety::Unknown
    );
}

#[test]
fn monotonic_trend_detects_steady_leak_and_rejects_flat_or_dip() {
    let policy = LeakTrendPolicy::default();
    let linear: Vec<TrendSample> = (0..=20)
        .map(|i| TrendSample {
            ts_ms: i * 30_000,
            value: 1_000 + i * 100,
        })
        .collect();
    let verdict = evaluate_monotonic_trend(&linear, &policy);
    assert!(verdict.is_growing, "{verdict:?}");
    assert_eq!(verdict.span_ms, 600_000);
    assert!(verdict.r_squared_bp >= 9_900, "{verdict:?}");

    // Short span must not trigger.
    let short: Vec<TrendSample> = linear.iter().take(10).copied().collect();
    assert!(!evaluate_monotonic_trend(&short, &policy).is_growing);

    // Dip in a later bucket breaks non-decreasing floor requirement.
    let mut dipped = linear.clone();
    dipped[15].value = 900;
    assert!(!evaluate_monotonic_trend(&dipped, &policy).is_growing);

    // Unsorted / clock rollback rejects deterministically.
    let mut rollback = linear;
    rollback[10].ts_ms = rollback[9].ts_ms - 1;
    assert!(!evaluate_monotonic_trend(&rollback, &policy).is_growing);
}
