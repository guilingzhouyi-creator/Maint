//! Regression and contract tests covering #154 (CleanBehaviorCfg), #155 (worktree git root),
//! and #156 (DeferredGcCfg & AutoGcPathRuleSpec).

use maint_core::config::{DeferredTriggerMode, Policy, QuarantinePlacementMode};
use maint_core::rules::{
    AutoGcPathRuleSpec, PathOriginSpec, RuleMatcherSpec, SemanticAnchor,
    validate_zones_rules_and_autogc,
};
use maint_core::sync::{find_git_repo_root_in_ancestors, find_repo_root_near};
use std::fs;
use std::path::Path;

#[test]
fn find_repo_root_near_prefers_hint_linked_worktree_over_cwd() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let main_repo = td.path().join("main-repo");
    let wt_dir = td.path().join("linked-wt");
    let bin_dir = wt_dir.join("target").join("release");
    let git_meta = main_repo.join(".git").join("worktrees").join("linked-wt");
    assert!(fs::create_dir_all(main_repo.join("crates")).is_ok());
    assert!(fs::create_dir_all(&git_meta).is_ok());
    assert!(fs::create_dir_all(wt_dir.join("crates")).is_ok());
    assert!(fs::create_dir_all(&bin_dir).is_ok());
    assert!(fs::write(main_repo.join("Cargo.toml"), "[workspace]\n").is_ok());
    assert!(fs::write(wt_dir.join("Cargo.toml"), "[workspace]\n").is_ok());
    assert!(
        fs::write(
            wt_dir.join(".git"),
            format!("gitdir: {}\n", git_meta.display())
        )
        .is_ok()
    );

    let found_strict = find_git_repo_root_in_ancestors(&bin_dir);
    assert_eq!(found_strict.as_deref(), Some(wt_dir.as_path()));
    let found_near = find_repo_root_near(&bin_dir);
    assert_eq!(found_near.as_deref(), Some(wt_dir.as_path()));

    // Broken gitdir pointer must not be treated as a valid Git repository root.
    let broken_wt = td.path().join("broken-wt");
    let broken_bin = broken_wt.join("target").join("release");
    assert!(fs::create_dir_all(broken_wt.join("crates")).is_ok());
    assert!(fs::create_dir_all(&broken_bin).is_ok());
    assert!(fs::write(broken_wt.join("Cargo.toml"), "[workspace]\n").is_ok());
    assert!(fs::write(broken_wt.join(".git"), "gitdir: /does/not/exist\n").is_ok());
    assert!(find_git_repo_root_in_ancestors(&broken_bin).is_none());

    // Standalone build dir outside any repo must return None (never cwd).
    let standalone = td.path().join("standalone-bin");
    assert!(fs::create_dir_all(&standalone).is_ok());
    assert!(find_git_repo_root_in_ancestors(&standalone).is_none());
}

#[test]
fn clean_behavior_placement_defaults_and_validation() {
    let mut pol = Policy::default();
    assert_eq!(
        pol.clean_behavior.quarantine_placement,
        QuarantinePlacementMode::Adaptive
    );
    assert!(pol.clean_behavior.validate(&pol).is_ok());

    pol.clean_behavior.quarantine_copy_safety_factor = 0.5;
    assert!(pol.clean_behavior.validate(&pol).is_err());
    pol.clean_behavior.quarantine_copy_safety_factor = 1.25;

    pol.clean_behavior.quarantine_cross_vol_headroom_gb = -1.0;
    assert!(pol.clean_behavior.validate(&pol).is_err());
    pol.clean_behavior.quarantine_cross_vol_headroom_gb = 2.0;

    pol.clean_behavior.quarantine_fallback_roots = vec!["../escape".to_owned()];
    assert!(pol.clean_behavior.validate(&pol).is_err());

    pol.protected_prefixes = vec![r"C:\Protected".to_owned()];
    pol.clean_behavior.quarantine_fallback_roots = vec![r"C:\Protected\q".to_owned()];
    assert!(pol.clean_behavior.validate(&pol).is_err());
}

#[test]
fn deferred_gc_config_and_rule_validation() {
    let mut pol = Policy::default();
    assert!(!pol.autogc.deferred_gc.enabled);
    assert!(pol.autogc.validate().is_ok());

    pol.autogc.deferred_gc.max_queue_items = 999;
    assert!(pol.autogc.validate().is_err());
    pol.autogc.deferred_gc.max_queue_items = 64;

    pol.autogc.deferred_gc.boot_quiet_min_sec = 500;
    pol.autogc.deferred_gc.boot_quiet_max_uptime_sec = 100;
    assert!(pol.autogc.validate().is_err());

    assert_eq!(
        DeferredTriggerMode::parse_str("on_process_exit"),
        Some(DeferredTriggerMode::OnProcessExit)
    );
    assert_eq!(DeferredTriggerMode::parse_str("bogus"), None);

    let bad_rule = AutoGcPathRuleSpec {
        id: "r-exit-no-proc".to_owned(),
        zone_id: maint_core::rules::ZONE_CACHES_BLINDSPOT.to_owned(),
        origin: PathOriginSpec::Anchor {
            anchor: SemanticAnchor::UserCache,
            rel: "demo".to_owned(),
        },
        matcher: RuleMatcherSpec::DirSize,
        action_tier: maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
        action_kind: maint_core::config::catalog::ACTION_KIND_REMOVE_DIR.to_owned(),
        safe_auto: true,
        deferred_trigger: "on_process_exit".to_owned(),
        lock_procs: Vec::new(),
        ..Default::default()
    };
    assert!(
        validate_zones_rules_and_autogc(
            &[],
            &[],
            std::slice::from_ref(&bad_rule),
            None,
            |_: &Path| false
        )
        .is_err()
    );

    let mut good_rule = bad_rule;
    good_rule.lock_procs = vec!["demo.exe".to_owned()];
    good_rule.exit_debounce_sec = Some(30);
    good_rule.deferred_ttl_hours = Some(48);
    good_rule.deferred_cooldown_hours = Some(6);
    assert!(
        validate_zones_rules_and_autogc(&[], &[], &[good_rule], None, |_: &Path| false).is_ok()
    );
}
