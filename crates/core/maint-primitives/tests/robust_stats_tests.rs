//! Contract tests for pure `#![no_std]` robust statistics (`MAD`, `IQR`, trimmed mean, quantiles).

use maint_primitives::stats::{MAD_TO_SIGMA, percentile_sorted, summarize_sorted};

#[test]
fn empty_and_scratch_too_short_return_none() {
    let mut scratch = [0.0; 2];
    assert_eq!(summarize_sorted(&[], &mut scratch), None);
    assert_eq!(summarize_sorted(&[1.0, 2.0, 3.0], &mut scratch), None);
}

#[test]
fn singleton_sample_yields_zero_dispersion() {
    let mut scratch = [0.0; 1];
    let res = summarize_sorted(&[42.0], &mut scratch);
    assert!(res.is_some());
    let Some(s) = res else {
        return;
    };
    assert_eq!(s.samples, 1);
    assert_eq!(s.median, 42.0);
    assert_eq!(s.mad, 0.0);
    assert_eq!(s.iqr, 0.0);
    assert_eq!(s.trimmed_mean, 42.0);
    assert_eq!(s.robust_cv_pct, 0.0);
}

#[test]
fn outlier_resistant_summary_matches_exact_values() {
    // 10 samples with one extreme CI spike (1000.0): median/MAD/IQR stay tightly bounded.
    let sorted = [10.0, 11.0, 11.0, 12.0, 12.0, 12.0, 13.0, 13.0, 14.0, 1000.0];
    let mut scratch = [0.0; 10];
    let res = summarize_sorted(&sorted, &mut scratch);
    assert!(res.is_some());
    let Some(s) = res else {
        return;
    };

    assert_eq!(s.samples, 10);
    assert_eq!(s.min, 10.0);
    assert_eq!(s.max, 1000.0);
    assert!((s.median - 12.0).abs() < 1e-9);
    // Deviations from 12.0: [0,0,0,1,1,1,1,2,2,988] -> median = 1.0
    assert!((s.mad - 1.0).abs() < 1e-9);
    assert!((s.q1 - percentile_sorted(&sorted, 0.25)).abs() < 1e-9);
    assert!((s.q3 - percentile_sorted(&sorted, 0.75)).abs() < 1e-9);
    assert!((s.iqr - (s.q3 - s.q1)).abs() < 1e-9);
    // Outer 10% (1 element each end) trimmed: [11,11,12,12,12,13,13,14] -> sum=98 / 8 = 12.25
    assert!((s.trimmed_mean - 12.25).abs() < 1e-9);
    let expected_cv = ((MAD_TO_SIGMA * 1.0) / 12.0) * 100.0;
    assert!((s.robust_cv_pct - expected_cv).abs() < 1e-9);
}
