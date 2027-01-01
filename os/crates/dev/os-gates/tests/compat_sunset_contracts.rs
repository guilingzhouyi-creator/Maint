//! Contract tests for Gate #32 (`OS_COMPAT_SUNSET_STRICT`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use os_gates::compat_sunset::{
    CURRENT_OS_COMPAT_BUDGET, CURRENT_OS_VERSION, MAX_OS_COMPAT_TTL_MINORS, OS_COMPAT_REGISTRY,
    OS_PROTOCOL_SUNSET_SCHEDULE, OsCompatBudgetCeiling, OsCompatCategory, OsCompatEntry, OsSemVer3,
    evaluate_os_compat_sunset, evaluate_os_compat_sunset_with_registry, render_compat_sunset_json,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempOsTree {
    root: PathBuf,
}

impl TempOsTree {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "os_gates_compat_sunset_{tag}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::create_dir_all(root.join("crates/ring1/sample/src"));
        Self { root }
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        assert!(fs::write(p, body).is_ok());
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempOsTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn registry_and_budget_are_zero_ratchet_locked() {
    assert!(OS_COMPAT_REGISTRY.is_empty());
    assert_eq!(CURRENT_OS_COMPAT_BUDGET.max_unregistered_compat_shims, 0);
    assert_eq!(CURRENT_OS_COMPAT_BUDGET.max_retired_protocol_hits, 0);
    assert_eq!(CURRENT_OS_COMPAT_BUDGET.max_deprecated_attrs, 0);
    assert_eq!(CURRENT_OS_COMPAT_BUDGET.max_serde_alias_attrs, 0);
    assert_eq!(CURRENT_OS_COMPAT_BUDGET.max_undocumented_allows, 0);
    assert_eq!(CURRENT_OS_COMPAT_BUDGET.max_registered_active_entries, 0);
    assert_eq!(CURRENT_OS_COMPAT_BUDGET.max_expired_entries, 0);
    assert!(OS_PROTOCOL_SUNSET_SCHEDULE.len() >= 10);
}

#[test]
fn detects_unregistered_shims_deprecated_serde_alias_and_undocumented_allows() {
    let tree = TempOsTree::new("shims");
    tree.write(
        "crates/ring1/sample/src/lib.rs",
        r#"
#[deprecated(note = "old")]
pub fn legacy_cursor() {}
#[serde(alias = "old")]
pub struct Wire;
#[allow(clippy::too_many_arguments)]
pub fn bad_allow() {}
pub fn hardware_ok(compat_hash: u64) -> u64 { compat_hash }
"#,
    );
    let report = evaluate_os_compat_sunset(tree.path());
    assert!(!report.passed());
    assert_eq!(report.counters.deprecated_attrs, 1);
    assert_eq!(report.counters.serde_alias_attrs, 1);
    assert_eq!(report.counters.undocumented_allows, 1);
    assert_eq!(report.counters.unregistered_compat_shims, 1);
    let json = render_compat_sunset_json(&report);
    assert!(json.contains("\"gate\": \"OS_COMPAT_SUNSET_STRICT\""));
    assert!(json.contains("\"passed\": false"));
}

#[test]
fn detects_all_retired_protocol_sunset_patterns() {
    let tree = TempOsTree::new("sunset");
    tree.write(
        "crates/ring1/os-sysd-bin/src/a.rs",
        r#"
fn a() {
    let _ = list_children_page();
    let _ = find_slot_matching_dyn();
    let _ = PendingSessionAction::CloseClient(1);
    let _ = blk.flush();
    let _ = "storage.unmount OK: / (vol=1 flushed)";
}
"#,
    );
    tree.write(
        "crates/boot/os-boot-uefi/src/b.rs",
        r#"
fn b(data: &[u8]) {
    let _ = normalize_memory_map(data)
        .unwrap_or(1);
    let _ = catalog.push(0);
    let _ = data.windows(4).any(|w| w == b"PROD");
}
"#,
    );
    tree.write(
        "crates/ring2/os-console/src/c.rs",
        "fn c() { let _ = self.proc_sel_guard.apply_snapshot(1, &[]); }\n",
    );
    tree.write(
        "crates/boot/os-kernel/src/d.rs",
        "fn d() { let _ = console_bridge::register_client_portal(1, 0); }\n",
    );
    tree.write(
        "crates/ring2/os-console/src/e.rs",
        r#"
fn e(st: PipeStageSpec) {
    let _ = parse_typed_command();
    let _: ParsedConsoleCommand;
    let _ = release_and_reap_by_owner(1, true);
    if matches!(st, PipeStageSpec::FilterWhere { .. }) {
        continue;
    }
    let _ = "approval-id|token|secret|password|data";
    let _ = "LIFECYCLE_EVT";
    let _ = "TELEM_EVT";
    let _ = TRACE_V2_MARKER_BIT;
}
"#,
    );
    let report = evaluate_os_compat_sunset(tree.path());
    assert!(!report.passed());
    assert_eq!(
        report.counters.retired_protocol_hits,
        OS_PROTOCOL_SUNSET_SCHEDULE.len()
    );
}

#[test]
fn rejects_expired_over_ttl_and_dangling_registry_entries() {
    let tree = TempOsTree::new("registry");
    tree.write("crates/ring1/sample/src/lib.rs", "pub fn clean() {}\n");
    let bad_entries = [OsCompatEntry {
        id: "OS-COMPAT-TEST",
        category: OsCompatCategory::WireProtocol,
        introduced_ver: OsSemVer3::new(0, 1, 0),
        max_ttl_minors: MAX_OS_COMPAT_TTL_MINORS + 1,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        owner_crate: "sample",
        target_replacement: "new_api",
        cleanup_procedure: "delete",
        allowed_files: &["crates/ring1/sample/src/missing.rs"],
        patterns: &["legacy_"],
        max_hits: 1,
    }];
    let budget = OsCompatBudgetCeiling {
        max_registered_active_entries: 1,
        ..CURRENT_OS_COMPAT_BUDGET
    };
    let report = evaluate_os_compat_sunset_with_registry(
        tree.path(),
        &bad_entries,
        CURRENT_OS_VERSION,
        budget,
    );
    assert!(!report.passed());
    assert_eq!(report.counters.expired_entries, 1);
    assert!(report.violations.len() >= 4);
}

#[test]
fn rejects_reintroduced_retired_qemu_or_trace_replay_scripts() {
    let tree = TempOsTree::new("retired_scripts");
    tree.write("crates/ring1/sample/src/lib.rs", "pub fn clean() {}\n");
    tree.write("scripts/run-qemu-console.sh", "#!/usr/bin/env bash\n");
    tree.write("scripts/trace_replay.py", "# retired\n");
    tree.write("scripts/test_trace_replay.py", "# retired\n");
    let report = evaluate_os_compat_sunset(tree.path());
    assert!(!report.passed());
    assert_eq!(report.counters.retired_protocol_hits, 3);
}

#[test]
fn live_os_workspace_has_zero_compat_sunset_violations() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let os_root = manifest.ancestors().nth(3);
    assert!(os_root.is_some(), "must locate os/ root");
    if let Some(root) = os_root {
        let report = evaluate_os_compat_sunset(root);
        assert!(
            report.passed(),
            "live os/ tree must have 0 compat-sunset violations: {:?}",
            report.violations
        );
    }
}
