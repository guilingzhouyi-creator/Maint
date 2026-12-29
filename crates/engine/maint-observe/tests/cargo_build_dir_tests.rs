//! Regression tests for Cargo `build-dir` layout attribution (`<profile>/build/<crate>/<hash>/out/*.d`).

#![cfg(all(windows, feature = "full-scanners"))]

use maint_observe::autogc_scan::scanners::{
    DiscoveredProject, build_live_cargo_projects_from, resolve_bucket_workspace_hint_with_crates,
};
use std::fs;
use std::path::PathBuf;

#[test]
fn cargo_build_dir_layout_extracts_crates_and_resolves_workspace_owner() {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let bucket = tmp.path().join("cargo-build").join("00").join("abc123");
    let out_dir = bucket
        .join("debug")
        .join("build")
        .join("demo-app")
        .join("deadbeef")
        .join("out");
    assert!(fs::create_dir_all(&out_dir).is_ok());

    let proj_root = tmp.path().join("CODE").join("demo-app");
    assert!(fs::create_dir_all(&proj_root).is_ok());
    let dep_file = out_dir.join("demo_app-deadbeef.d");
    let dep_text = format!(
        "target\\demo.exe: {}\\src\\main.rs\n",
        proj_root.display().to_string().replace('\\', "/")
    );
    assert!(fs::write(&dep_file, dep_text).is_ok());

    let projects = build_live_cargo_projects_from(&[DiscoveredProject {
        pkg_name: "demo-app".to_owned(),
        root_dir: PathBuf::from(&proj_root),
        ecosystem: "rust",
        is_workspace: true,
        artifact_dirs: vec![bucket.clone()],
        manifest_age_days: 0.0,
        custom_marker_idx: None,
    }]);

    let (matched, crates) = resolve_bucket_workspace_hint_with_crates(&bucket, &projects, None);
    assert_eq!(matched.as_ref().map(|(n, _)| n.as_str()), Some("demo-app"));
    assert!(crates.is_empty());

    // Without matching project, bucket still surfaces `<profile>/build/<crate>` names (never `[]`).
    let (unmatched, fallback_crates) =
        resolve_bucket_workspace_hint_with_crates(&bucket, &[], None);
    assert!(unmatched.is_none());
    assert!(fallback_crates.contains(&"demo-app".to_owned()));
}
