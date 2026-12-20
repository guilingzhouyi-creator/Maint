//! Unit tests for isolated Cargo target directory scanning and Cargo marker safety guards.

#![cfg(all(windows, feature = "full-scanners"))]

use maint_core::config::Policy;
use maint_observe::autogc_scan::scanners::scan_isolated_cargo_targets;
use std::fs;

#[test]
fn isolated_target_scan_requires_cargo_marker_or_empty_and_respects_protection() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let parent = td.path().join("devtools");
    let cargo_dir = parent.join("target-demo");
    let plain_dir = parent.join("target-notes");
    let empty_dir = parent.join("target-empty");
    let prot_dir = parent.join("target-protected");
    let _ = fs::create_dir_all(cargo_dir.join("debug").join("deps"));
    let _ = fs::create_dir_all(&plain_dir);
    let _ = fs::create_dir_all(&empty_dir);
    let _ = fs::create_dir_all(&prot_dir);
    let _ = fs::write(
        cargo_dir.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55",
    );
    let _ = fs::write(plain_dir.join("notes.txt"), "user data must not be flagged");
    let _ = fs::write(
        prot_dir.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55",
    );

    let mut policy = Policy::default();
    policy.autogc.extra_cargo_target_parents = vec![parent.display().to_string()];
    policy.autogc.isolated_target_min_idle_hours = 0.000_01;
    policy.autogc.isolated_target_empty_idle_hours = 0.000_01;
    policy.autogc.isolated_target_min_report_mb = 1;
    policy.autogc.safe_auto_clean_isolated_targets = true;
    policy
        .protected_prefixes
        .push(prot_dir.display().to_string());
    std::thread::sleep(std::time::Duration::from_millis(80));

    let scan = scan_isolated_cargo_targets(&policy);
    let names: Vec<String> = scan
        .hits
        .iter()
        .filter_map(|h| h.path.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    assert!(names.contains(&"target-demo".to_owned()));
    assert!(names.contains(&"target-empty".to_owned()));
    assert!(!names.contains(&"target-notes".to_owned()));
    assert!(!names.contains(&"target-protected".to_owned()));
    // Empty expired directory should be eligible for safe auto cleanup.
    assert!(
        scan.hits
            .iter()
            .any(|h| h.path == empty_dir && h.is_empty && h.safe_auto)
    );
}
