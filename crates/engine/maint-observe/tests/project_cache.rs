use maint_core::{ExecutionContext, Policy};
use maint_observe::project_cache::{Report, inspect};
use serde_json::json;
#[cfg(unix)]
use std::time::{Duration, SystemTime};
use std::{fs, path::Path};

fn policy(root: &Path) -> Policy {
    let doc = json!({"code_roots":[root],"project_cache_probe":{"max_depth":4,"rules":[{"id":"compiler","markers":["project.info","workspace.info"],"artifact_dir":"output","evidence_files":["cache.tag","format.info"],"partition_dir":"profile/parts","idle_days":7,"min_bytes":10,"protect_if_present":["active.lock"]}],"exclude_dirs":["omitted"]}});
    let decoded = maint_core::from_json_bytes(&doc.to_string().into_bytes());
    assert!(decoded.is_ok());
    decoded.unwrap_or_default()
}
fn ctx() -> ExecutionContext<'static> {
    ExecutionContext::batch_readonly(None, None)
}
fn run(p: &Policy, limit: usize) -> Option<Report> {
    let result = inspect(p, 0, limit, &ctx());
    assert!(result.is_ok(), "{:?}", result.as_ref().err());
    result.ok()
}
#[cfg(unix)]
fn old(file: &Path) {
    let last_week = SystemTime::now() - Duration::from_secs(10 * 86400);
    let result = fs::File::options()
        .write(true)
        .open(file)
        .and_then(|f| f.set_modified(last_week));
    assert!(result.is_ok(), "{result:?}");
}
fn fixture(root: &Path) {
    let out = root.join("output");
    assert!(fs::create_dir_all(out.join("profile/parts")).is_ok());
    for marker in [
        "project.info",
        "workspace.info",
        "output/cache.tag",
        "output/format.info",
    ] {
        assert!(fs::write(root.join(marker), "").is_ok());
    }
}
#[cfg(unix)]
fn age_dir(path: &Path) {
    let result = fs::File::open(path)
        .and_then(|f| f.set_modified(SystemTime::now() - Duration::from_secs(10 * 86400)));
    assert!(result.is_ok(), "{result:?}");
}
#[cfg(unix)]
fn part(root: &Path, name: &str, n: usize) {
    let dir = root.join("output/profile/parts").join(name);
    assert!(fs::create_dir_all(&dir).is_ok());
    let obj = dir.join("object");
    assert!(fs::write(&obj, vec![3u8; n]).is_ok());
    old(&obj);
    age_dir(&dir);
}
#[cfg(unix)]
#[test]
fn newest_descendant_proof_protection_and_top_k() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else { return };
    let root = tmp.path();
    let mut p = policy(root);
    fixture(root);
    for (name, size) in [
        ("large", 120),
        ("smaller", 80),
        ("tiny", 1),
        ("busy", 910),
        ("locked", 920),
    ] {
        part(root, name, size)
    }
    let parts = root.join("output/profile/parts");
    assert!(fs::write(parts.join("busy/object"), [0; 910]).is_ok());
    assert!(fs::write(parts.join("locked/active.lock"), []).is_ok());
    old(&parts.join("locked/active.lock"));
    age_dir(&parts.join("locked"));
    for project in ["no-proof", "no-marker", "omitted", "denied", "gc-denied"] {
        let sub = root.join(project);
        fixture(&sub);
        part(&sub, "old", 2000);
    }
    assert!(fs::remove_file(root.join("no-proof/output/cache.tag")).is_ok());
    for marker in ["workspace.info", "project.info"] {
        assert!(fs::remove_file(root.join("no-marker").join(marker)).is_ok());
    }
    p.protected_prefixes
        .push(root.join("denied").display().to_string());
    p.autogc
        .gc_protected_roots
        .push(root.join("gc-denied").display().to_string());
    let Some(r) = run(&p, 1) else { return };
    assert!(r.complete && r.truncated);
    assert_eq!(r.eligible_count, 2);
    assert_eq!(r.items.len(), 1);
    assert_eq!(r.items[0].logical_bytes, 120);
    assert_eq!(r.items[0].path, "output/profile/parts/large");
    assert_eq!(r.items[0].marker, "project.info");
    assert_eq!(r.skipped.recent, 1);
    assert_eq!(r.skipped.below_minimum, 1);
    assert!(r.skipped.guarded >= 3);
    assert_eq!(r.skipped.missing_evidence, 2);
    assert!(parts.join("locked/active.lock").exists());
}
#[test]
fn refuses_bad_configuration_and_cancellation() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else { return };
    let root = tmp.path();
    let mut p = policy(root);
    fixture(root);
    assert!(inspect(&p, 1, 1, &ctx()).is_err());
    assert!(inspect(&p, 0, 0, &ctx()).is_err());
    let cancel = ctx();
    cancel
        .cancel
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(matches!(
        inspect(&p, 0, 1, &cancel),
        Err(maint_core::error::MaintError::Cancelled { .. })
    ));
    let Some(cfg) = p.project_cache_probe.as_mut() else {
        return;
    };
    assert!(cfg.validate().is_ok());
    cfg.rules.push(cfg.rules[0].clone());
    assert!(cfg.validate().is_err());
    cfg.rules.pop();
    for path in [
        "../outside",
        "x/./y",
        "x//y",
        "/absolute",
        "folder\\child",
        "x:*",
    ] {
        cfg.rules[0].partition_dir = Some(path.into());
        assert!(cfg.validate().is_err(), "{path}");
    }
    cfg.rules[0].partition_dir = None;
    cfg.max_entries = 1;
    let Some(r) = run(&p, 20) else { return };
    assert!(!r.complete);
    assert_eq!(r.stopped_by, Some("maxEntries"));
    assert_eq!(r.entries_visited, 1);
    assert!(r.items.is_empty());
}
#[cfg(unix)]
#[test]
fn links_and_partial_measurements_do_not_count() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else { return };
    let root = tmp.path();
    let mut p = policy(root);
    fixture(root);
    part(root, "old", 100);
    let dir = root.join("output/profile/parts/old");
    assert!(std::os::unix::fs::symlink(root, dir.join("escape")).is_ok());
    age_dir(&dir);
    let Some(r) = run(&p, 100) else { return };
    assert!(r.items.is_empty());
    assert!(r.skipped.links > 0);
    assert!(std::fs::remove_file(dir.join("escape")).is_ok());
    age_dir(&dir);
    let Some(complete) = run(&p, 100) else { return };
    assert_eq!(complete.eligible_count, 1);
    if let Some(cfg) = p.project_cache_probe.as_mut() {
        cfg.max_entries = complete.entries_visited - 1;
    }
    let Some(partial) = run(&p, 100) else { return };
    assert!(!partial.complete);
    assert!(partial.items.is_empty());
    p.code_roots = vec![root.join("loop").display().to_string()];
    assert!(std::os::unix::fs::symlink(root, root.join("loop")).is_ok());
    assert!(inspect(&p, 0, 1, &ctx()).is_err());
}
#[cfg(unix)]
#[test]
fn whole_artifact_requires_all_proofs_and_rejects_protected_children() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else { return };
    let root = tmp.path();
    fixture(root);
    let output = root.join("output");
    assert!(fs::remove_dir(output.join("profile/parts")).is_ok());
    assert!(fs::remove_dir(output.join("profile")).is_ok());
    let mut p = policy(root);
    if let Some(cfg) = p.project_cache_probe.as_mut() {
        cfg.rules[0].partition_dir = None;
    }
    assert!(fs::write(output.join("object"), [7; 64]).is_ok());
    for f in ["cache.tag", "format.info", "object"] {
        old(&output.join(f));
    }
    age_dir(&output);
    let Some(hit) = run(&p, 100) else { return };
    assert_eq!(hit.eligible_count, 1);
    assert_eq!(hit.items[0].logical_bytes, 64);
    assert_eq!(hit.items[0].files, 3);
    p.protected_prefixes
        .push(output.join("object").display().to_string());
    let Some(guard) = run(&p, 100) else { return };
    assert!(guard.items.is_empty());
    p.protected_prefixes.clear();
    assert!(fs::remove_file(output.join("format.info")).is_ok());
    age_dir(&output);
    let Some(missing) = run(&p, 100) else { return };
    assert_eq!(missing.skipped.missing_evidence, 1);
    assert!(missing.items.is_empty());
}
#[test]
fn cache_policy_is_opt_in_and_strict() {
    let value = maint_core::to_json_value(Policy::default()).unwrap_or_default();
    assert!(value.get("project_cache_probe").is_none());
    let malformed = json!({"project_cache_probe":{"rules":[],"safe_auto":true}});
    assert!(maint_core::from_json_bytes::<Policy>(malformed.to_string().as_bytes()).is_err());
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else { return };
    let mut p = policy(tmp.path());
    p.protected_prefixes.push(tmp.path().display().to_string());
    assert!(inspect(&p, 0, 1, &ctx()).is_err());
    p.code_roots = vec!["../outside".into()];
    assert!(inspect(&p, 0, 1, &ctx()).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn unreadable_marker_metadata_cannot_confirm_a_project() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir()?;
    let dir = root.path().join("project");
    fs::create_dir(&dir)?;
    let marker = dir.join("project.info");
    fs::write(&marker, [])?;
    // Permit listing names but deny metadata lookup unless running as a privileged user.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o400))?;
    let denied = fs::symlink_metadata(&marker)
        .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
    let result = inspect(&policy(root.path()), 0, 10, &ctx());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let report = result.map_err(std::io::Error::other)?;
    if report.matched_projects != usize::from(!denied)
        || report.complete == denied
        || !report.items.is_empty()
    {
        return Err(std::io::Error::other("unexpected marker metadata result"));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn whole_unit_thresholds_and_missing_evidence_bound_the_scan() {
    let temp = tempfile::tempdir();
    assert!(temp.is_ok());
    let Ok(tmp) = temp else { return };
    let root = tmp.path();
    let out = root.join("output");
    fixture(root);
    let mut p = policy(root);
    assert!(p.project_cache_probe.is_some());
    let Some(cfg) = p.project_cache_probe.as_mut() else {
        return;
    };
    let rule = &mut cfg.rules[0];
    rule.partition_dir = None;
    rule.min_files = Some(3);
    rule.max_file_bytes = Some(10);
    for name in ["cache.tag", "format.info"] {
        old(&out.join(name));
    }
    let object = out.join("object");
    for (size, expected) in [(10, 1), (11, 0)] {
        assert!(fs::write(&object, vec![0; size]).is_ok());
        old(&object);
        age_dir(&out.join("profile/parts"));
        age_dir(&out.join("profile"));
        age_dir(&out);
        let Some(report) = run(&p, 1) else { return };
        assert!(report.complete);
        assert_eq!(report.eligible_count, expected);
        assert_eq!(report.skipped.oversized, 1 - expected);
    }
    assert!(fs::remove_file(object).is_ok());
    age_dir(&out);
    assert!(run(&p, 1).is_some_and(|r| r.skipped.below_minimum == 1));
    assert!(fs::remove_file(out.join("format.info")).is_ok());
    for i in 0..80 {
        let file = out.join(i.to_string());
        assert!(fs::write(&file, b"x").is_ok());
        old(&file);
    }
    age_dir(&out);
    if let Some(cfg) = p.project_cache_probe.as_mut() {
        cfg.max_entries = 8;
    }
    let Some(report) = run(&p, 1) else { return };
    assert!(report.complete && report.items.is_empty() && report.entries_visited < 8);
    assert_eq!(report.skipped.missing_evidence, 1);
}

#[cfg(unix)]
#[test]
fn small_rank_window_survives_replacements_under_tight_budget() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else { return };
    let root = tmp.path();
    fixture(root);
    for i in 0..384 {
        part(root, &format!("p{i:04}"), 16 + i / 16);
    }
    let mut p = policy(root);
    let Some(full) = run(&p, 500) else { return };
    assert!(full.complete);
    assert_eq!(full.items.len(), 384);
    let Some(cfg) = p.project_cache_probe.as_mut() else {
        return;
    };
    cfg.memory_budget_kib = 64;
    let Some(page) = run(&p, 8) else { return };
    assert!(page.complete, "{:?} {}", page.stopped_by, page.budget_bytes);
    assert!(page.truncated);
    assert_eq!(page.eligible_count, 384);
    assert_eq!(page.items.len(), 8);
    assert!(page.items.iter().eq(full.items.iter().take(8)));
    assert!(page.budget_bytes < 32768);
}

#[cfg(unix)]
#[test]
fn changed_units_use_discovery_ids_and_preserve_old_ranked_rows() {
    use maint_observe::project_cache::{Watch, refresh_units};
    struct Stable;
    impl maint_core::pal::cache::DirectoryWatch for Stable {
        fn include(&mut self, _: &Path, _: Option<usize>) -> bool {
            true
        }
        fn unchanged(&mut self) -> bool {
            true
        }
    }
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else { return };
    let root = tmp.path();
    fixture(root);
    let p = policy(root);
    for (name, len) in [("a", 10), ("b", 20), ("c", 30), ("d", 40)] {
        part(root, name, len)
    }
    let Some(first) = run(&p, 10) else { return };
    let mut watch: Watch = Box::new(Stable);
    let mut refresh = |ids: &[usize]| {
        let result = refresh_units(&p, &first, ids, &ctx(), &mut watch);
        assert!(result.is_ok());
        result.ok().flatten()
    };
    part(root, "a", 100);
    part(root, "c", 5);
    assert!(refresh(&[0, 4]).is_none());
    assert!(refresh(&[2, 0]).is_none());
    assert!(refresh(&[0, 0]).is_none());
    let delta = refresh(&[0, 2]);
    assert!(delta.is_some());
    let (Some(delta), Some(full)) = (delta, run(&p, 10)) else {
        return;
    };
    assert!(delta.items == full.items);
    assert_eq!(delta.directories_read, 2);
    assert_eq!(delta.eligible_count, 3);
    assert_eq!(delta.items[0].logical_bytes, 100);
    assert_eq!(first.items[0].logical_bytes, 40);
}

#[cfg(unix)]
#[test]
fn partition_prefix_does_not_store_irrelevant_siblings_or_miss_guards() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else { return };
    let root = tmp.path();
    fixture(root);
    part(root, "valid", 42);
    let prefix = root.join("output/profile");
    for i in 0..512 {
        assert!(fs::create_dir(prefix.join(format!("{i:096}"))).is_ok());
    }
    let mut p = policy(root);
    let Some(cfg) = p.project_cache_probe.as_mut() else {
        return;
    };
    cfg.memory_budget_kib = 64;
    assert!(run(&p, 1).is_some_and(|r| r.complete && r.eligible_count == 1));
    assert!(fs::write(prefix.join("ACTIVE.lock"), b"").is_ok());
    assert!(run(&p, 1).is_some_and(|r| r.complete && r.items.is_empty() && r.skipped.guarded == 1));
}

#[cfg(unix)]
#[test]
fn complete_window_fits_preexisting_budget_and_uses_canonical_marker() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else { return };
    let root = tmp.path();
    fixture(root);
    for i in 0..140 {
        part(root, &format!("p{i:03}"), 32);
    }
    let mut p = policy(root);
    let Some(cfg) = p.project_cache_probe.as_mut() else {
        return;
    };
    cfg.memory_budget_kib = 64;
    cfg.rules[0].markers.reverse();
    let Some(page) = run(&p, 140) else { return };
    assert!(
        page.complete && !page.truncated,
        "{:?} {}",
        page.stopped_by,
        page.budget_bytes
    );
    assert_eq!(page.items.len(), 140);
    assert!(page.items.iter().all(|row| row.marker == "project.info"
        && row.unique_bytes.is_none()
        && row.rule_id == "compiler"));
}

#[cfg(unix)]
#[path = "project_cache/ranking.rs"]
mod ranking;
