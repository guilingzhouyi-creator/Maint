//! Unit tests for `#![no_std]` DOD telemetry primitives.

use maint_primitives::{
    AdaptiveSubtreeSet, PCT_GUARD_BELOW_75, PCT_GUARD_BELOW_85, PCT_GUARD_BELOW_90,
    SparseOrderTable, TrigramBloom, dequantize_pct_eighth_guarded, diffuse_idle_residual,
    quantize_pct_eighth_guarded,
};

#[test]
fn sparse_order_table_resets_only_touched_slots() {
    let mut table = SparseOrderTable::with_capacity(128);
    assert_eq!(table.touch(42), Some(0));
    assert_eq!(table.touch(42), Some(0));
    assert_eq!(table.touch(7), Some(1));
    assert_eq!(table.touched(), &[42, 7]);
    assert_eq!(table.get(42), Some(0));
    table.reset_sparse();
    assert!(table.touched().is_empty());
    assert_eq!(table.get(42), None);
    assert_eq!(table.touch(7), Some(0));
}

#[test]
fn idle_error_diffusion_preserves_aggregate_sum() {
    let mut acc = 0.0;
    let mut emitted_sum = 0.0;
    let raw_sum = 100.0 * 0.03;
    let mut zeros = 0usize;
    for _ in 0..100 {
        let out = diffuse_idle_residual(0.03, &mut acc, 0.5, 0.1);
        if out == 0.0 {
            zeros += 1;
        }
        emitted_sum += out;
    }
    assert!(zeros >= 65, "expected high zero density, got {zeros}");
    assert!(((emitted_sum + acc) - raw_sum).abs() < 1e-9);
}

#[test]
fn pct_eighth_quantizer_preserves_alert_edges() {
    assert_eq!(quantize_pct_eighth_guarded(74.95), PCT_GUARD_BELOW_75);
    assert!(dequantize_pct_eighth_guarded(PCT_GUARD_BELOW_75) < 75.0);
    assert_eq!(quantize_pct_eighth_guarded(84.99), PCT_GUARD_BELOW_85);
    assert!(dequantize_pct_eighth_guarded(PCT_GUARD_BELOW_85) < 85.0);
    assert_eq!(quantize_pct_eighth_guarded(89.91), PCT_GUARD_BELOW_90);
    assert!(dequantize_pct_eighth_guarded(PCT_GUARD_BELOW_90) < 90.0);
    assert_eq!(quantize_pct_eighth_guarded(75.0), 600);
    assert_eq!(dequantize_pct_eighth_guarded(600), 75.0);
}

#[test]
fn trigram_bloom_self_shrinks_and_avoids_false_negatives() {
    let empty = TrigramBloom::build(b"");
    assert_eq!(empty.byte_len(), 0);
    assert!(!empty.may_contain(b"abc"));

    let tiny = TrigramBloom::build(b"ab");
    assert_eq!(tiny.byte_len(), 16);
    assert!(tiny.may_contain(b"anything"));

    let bloom = TrigramBloom::build(b"windows-governance-kernel-telemetry");
    assert!((16..=4096).contains(&bloom.byte_len()));
    assert!(bloom.byte_len().is_power_of_two());
    assert!(bloom.may_contain(b"governance"));
    assert!(bloom.may_contain(b"telemetry"));
}

#[test]
fn adaptive_subtree_set_matches_exact_and_child_paths() {
    let roots = vec![
        r"C:\Alpha",
        r"C:\Beta",
        r"C:\Gamma",
        r"C:\Delta",
        r"C:\Epsilon",
        r"C:\Zeta",
    ];
    let set = AdaptiveSubtreeSet::new(roots);
    assert!(set.contains_or_under(r"C:\Delta"));
    assert!(set.contains_or_under(r"C:\Delta\sub\file.rs"));
    assert!(!set.contains_or_under(r"C:\Delta2\file.rs"));
    assert!(!set.contains_or_under(r"D:\Alpha\file.rs"));
}
