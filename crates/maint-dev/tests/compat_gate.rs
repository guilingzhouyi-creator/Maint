#[test]
fn ssot_compatibility_sunset_gate_enforces_budget_and_zero_unregistered_drift() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent);
    assert!(repo_root.is_some());
    let Some(root) = repo_root else {
        return;
    };
    let ver = maint_core::SemVer3::parse_strict(env!("CARGO_PKG_VERSION"))
        .unwrap_or(maint_core::SemVer3::new(2, 0, 0));
    let rep = maint_dev::compat::evaluate_compat_workspace(root, ver);
    assert!(rep.is_ok(), "compat audit failed to run: {rep:?}");
    if let Ok(r) = rep {
        assert!(
            r.ok,
            "Compatibility Sunset Gate failed with {} violation(s): {:?}",
            r.violations.len(),
            r.violations.iter().take(10).collect::<Vec<_>>()
        );
    }
}
