//! Unit & negative validation tests for stale worktree and isolated Cargo target config fields.

use maint_core::config::{AutoGcCfg, policy::GitGcCfg};

#[test]
fn defaults_are_strictly_neutral_and_opt_in() {
    let git = GitGcCfg::default();
    assert!(!git.enabled);
    assert!(git.worktree_parent_roots.is_empty());
    assert!(!git.detect_merged_stale_worktrees);
    assert!(!git.safe_auto_clean_orphan_empty_dirs);
    assert!(git.resolved_stale_worktree_idle_hours() >= 24.0);
    assert!(git.resolved_orphan_dir_idle_hours() >= 1.0);
    assert!(git.validate().is_ok());

    let ag = AutoGcCfg::default();
    assert!(ag.extra_cargo_target_parents.is_empty());
    assert_eq!(ag.resolved_isolated_target_prefixes(), vec!["target-"]);
    assert!(!ag.safe_auto_clean_isolated_targets);
    assert!(ag.resolved_isolated_target_min_report_bytes() > 0);
    assert!(ag.resolved_isolated_target_total_warn_bytes() > 0);
    assert!(ag.validate().is_ok());
}

#[test]
fn validation_rejects_traversal_shallow_roots_negative_hours_and_bad_prefixes() {
    let traversal = GitGcCfg {
        worktree_parent_roots: vec![r"C:\work\..\escape".to_owned()],
        ..Default::default()
    };
    assert!(traversal.validate().is_err());

    let shallow = GitGcCfg {
        worktree_parent_roots: vec![r"C:\".to_owned()],
        ..Default::default()
    };
    assert!(shallow.validate().is_err());

    let neg_hours = GitGcCfg {
        stale_worktree_idle_hours: -1.0,
        ..Default::default()
    };
    assert!(neg_hours.validate().is_err());

    let ag_traversal = AutoGcCfg {
        extra_cargo_target_parents: vec![r"D:\devtools\..\secret".to_owned()],
        ..Default::default()
    };
    assert!(ag_traversal.validate().is_err());

    let ag_shallow = AutoGcCfg {
        extra_cargo_target_parents: vec![r"D:\".to_owned()],
        ..Default::default()
    };
    assert!(ag_shallow.validate().is_err());

    let ag_bad_prefix = AutoGcCfg {
        isolated_target_prefixes: vec!["sub/target-".to_owned()],
        ..Default::default()
    };
    assert!(ag_bad_prefix.validate().is_err());

    let ag_neg_idle = AutoGcCfg {
        isolated_target_empty_idle_hours: -2.0,
        ..Default::default()
    };
    assert!(ag_neg_idle.validate().is_err());
}
