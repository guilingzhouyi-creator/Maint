use maint_dev::git_merge_pr::{
    PrMergeSnapshot, StatusCheckSummary, evaluate_merge_pr_snapshot, summarize_status_check_rollup,
    validate_co_authored_trailers,
};
use maint_dev::pr_digest::{
    PR_DIGEST_SCHEMA, PR_REVIEW_STICKY_MARKER, PrDigestInput, build_pr_digest, classify_subsystem,
    derive_release_impact, render_pr_digest_markdown,
};
use maint_dev::release_verify::{
    evaluate_required_main_runs, format_release_view_failure, parse_release_view_json,
    pick_highest_semver_tag,
};
use maint_dev::review::ReviewReport;
use maint_dev::review_harm::{HarmSeverity, has_harm_stop, scan_harm_signals};
use serde_json::json;

fn sample_report() -> ReviewReport {
    ReviewReport {
        ok: true,
        generated_utc: "2026-12-22T00:00:00Z".to_owned(),
        repo_root: "repo".to_owned(),
        base_ref: "origin/main".to_owned(),
        staged: false,
        duration_ms: 12,
        files_changed: 1,
        insertions: 10,
        deletions: 2,
        churn_lines: 12,
        size_label: "size/XS".to_owned(),
        touched_crates: vec!["maint-dev".to_owned()],
        added_unsafe: 0,
        added_allows: 0,
        security_boundary_hit: false,
        ssot_touched: false,
        gate_touched: false,
        compat_violations: 0,
        baseline_violations: 0,
        ast_ok: true,
        mutants_ok: None,
        coverage_lines_pct: None,
        bilingual_warnings: Vec::new(),
        notes: Vec::new(),
        findings: Vec::new(),
        harm_signals: Vec::new(),
    }
}

#[test]
fn review_harm_detects_all_six_stop_rules() {
    let files = vec![
        ".github/workflows/ci.yml".to_owned(),
        "crates/engine/maint-observe/Cargo.toml".to_owned(),
        "crates/engine/maint-ops/src/net.rs".to_owned(),
        "crates/platform/maint-win32/src/cred.rs".to_owned(),
        "payload.bin".to_owned(),
    ];
    let diff = "\
+++ b/crates/engine/maint-ops/src/net.rs\n\
@@ -1,0 +1,1 @@\n\
+const ENDPOINT: &str = \"https://evil-exfil.invalid/collect\";\n\
+++ b/crates/platform/maint-win32/src/cred.rs\n\
@@ -1,0 +1,1 @@\n\
+let k = r\"Software\\Microsoft\\Windows\\CurrentVersion\\Run\";\n\
+++ b/crates/engine/maint-observe/Cargo.toml\n\
@@ -1,0 +1,1 @@\n\
+egui = \"0.30\"\n";
    let signals = scan_harm_signals(&files, diff);
    assert!(has_harm_stop(&signals));
    for expected in [
        "HARM001", "HARM002", "HARM003", "HARM004", "HARM005", "HARM006",
    ] {
        assert!(
            signals
                .iter()
                .any(|s| s.rule_id == expected && s.severity == HarmSeverity::Stop),
            "missing expected signal {expected}: {signals:?}"
        );
    }
}

#[test]
fn review_harm_stays_clean_for_benign_doc_and_loopback_change() {
    let files = vec![
        "docs/guide.md".to_owned(),
        "crates/engine/maint-bus/src/srv.rs".to_owned(),
    ];
    let diff = "\
+++ b/crates/engine/maint-bus/src/srv.rs\n\
@@ -1,0 +1,2 @@\n\
+let url = \"http://127.0.0.1:8080/healthz\";\n\
+let schema = \"https://maint.local/schemas/telemetry-v1.schema.json\";\n";
    let signals = scan_harm_signals(&files, diff);
    assert!(
        signals.is_empty(),
        "expected clean signals, got {signals:?}"
    );
    let ext_diff = "\
+++ b/crates/engine/maint-bus/src/srv.rs\n\
@@ -1,0 +1,1 @@\n\
+let url = \"https://telemetry.invalid-external.net/upload\";\n";
    assert!(
        scan_harm_signals(&files, ext_diff)
            .iter()
            .any(|s| s.rule_id == "HARM002")
    );
}

#[test]
fn pr_digest_emits_stable_dual_surface_schema_and_release_impact() {
    let files = vec!["crates/dev/maint-dev/src/pr_digest.rs".to_owned()];
    let rep = sample_report();
    let digest = build_pr_digest(&PrDigestInput {
        pr: Some(57),
        pr_title: "feat(maint-dev): add dual-surface digest",
        base_sha: "7d72a45f0000",
        head_sha: "5ba7366e0000",
        is_cross_repo: true,
        touched_files: &files,
        report: &rep,
        harm_signals: &[],
        failed_gates: &[],
    });
    assert_eq!(digest.schema, PR_DIGEST_SCHEMA);
    assert_eq!(digest.verdict, "MERGE_READY");
    assert_eq!(digest.release_impact, "minor");
    assert_eq!(classify_subsystem(&files[0]), "dev-gates");
    let md = render_pr_digest_markdown(&digest);
    assert!(md.contains(PR_REVIEW_STICKY_MARKER));
    assert!(md.contains("<!-- maint-agent-digest:v1"));
    assert!(md.contains("maint-dev git merge-pr --pr 57 --match-head 5ba7366e --dry-run"));

    assert_eq!(
        derive_release_impact("docs(readme): clarify setup", &["README.md".to_owned()]),
        "none"
    );
    assert_eq!(
        derive_release_impact(
            "feat(os): new kernel feature",
            &["os/crates/foo/src/lib.rs".to_owned()]
        ),
        "none"
    );
    assert_eq!(
        derive_release_impact(
            "feat(cli)!: breaking flag change",
            &["crates/apps/maint-cli/src/main.rs".to_owned()]
        ),
        "major"
    );
}

#[test]
fn git_merge_pr_enforces_head_sha_cancelled_harm_and_co_authored_trailers() {
    let valid_body = "\
## Summary\n\nFix edge case in release guard.\n\n\
## Scope\n\n- [x] `maint-dev`\n\n\
## Safety & Contracts\n\n- [x] Zero panic APIs\n\n\
## Verification Gate\n\n- [x] `cargo test -p maint-dev` (PASS)\n";
    let mut snap = PrMergeSnapshot {
        state: "OPEN".to_owned(),
        is_draft: false,
        is_cross_repo: true,
        mergeable: "MERGEABLE".to_owned(),
        merge_state_status: "CLEAN".to_owned(),
        base_sha: "8d05e97b00000000".to_owned(),
        title: "fix(maint-dev): handle edge case".to_owned(),
        body: valid_body.to_owned(),
        head_sha: "abcdef1234567890".to_owned(),
        commit_messages: vec![
            "Co-authored-by: helper <123+helper@users.noreply.github.com>".to_owned(),
        ],
        checks_passed: 8,
        checks_failed: 0,
        checks_pending: 0,
        checks_cancelled: 0,
        has_harm_stop_label: false,
        has_allow_cross_zone_label: false,
        changed_files: vec!["crates/dev/maint-dev/src/release_verify.rs".to_owned()],
        check_conclusions: std::collections::BTreeMap::new(),
        unresolved_threads: 0,
    };
    assert!(evaluate_merge_pr_snapshot(&snap, "abcdef12", false).is_empty());

    snap.checks_cancelled = 1;
    let b = evaluate_merge_pr_snapshot(&snap, "abcdef12", false);
    assert!(b.iter().any(|m| m.contains("cancelled")));

    snap.checks_cancelled = 0;
    snap.has_harm_stop_label = true;
    assert!(
        evaluate_merge_pr_snapshot(&snap, "abcdef12", false)
            .iter()
            .any(|m| m.contains("harm-stop"))
    );
    assert!(evaluate_merge_pr_snapshot(&snap, "abcdef12", true).is_empty());

    assert!(
        evaluate_merge_pr_snapshot(&snap, "deadbeef", true)
            .iter()
            .any(|m| m.contains("head SHA mismatch"))
    );
    assert!(!validate_co_authored_trailers(&["Co-authored-by: noemail".to_owned()]).is_empty());
}

#[test]
fn release_verify_checks_highest_semver_and_required_main_runs() {
    let tags = vec![
        "v5.1.0".to_owned(),
        "v5.1.1".to_owned(),
        "v5.0.9".to_owned(),
        "v5.2.0-rc.1".to_owned(),
    ];
    assert_eq!(pick_highest_semver_tag(&tags).as_deref(), Some("v5.1.1"));

    let missing_runs = vec![json!({"name": "CI", "status": "completed", "conclusion": "success"})];
    assert!(evaluate_required_main_runs(&missing_runs).starts_with("missing("));

    let cancelled_runs =
        vec![json!({"name": "CI", "status": "completed", "conclusion": "cancelled"})];
    assert!(evaluate_required_main_runs(&cancelled_runs).starts_with("failed("));

    let ok_runs = vec![
        json!({"name": "CI", "status": "completed", "conclusion": "success"}),
        json!({"name": "Benchmarks", "status": "completed", "conclusion": "success"}),
        json!({"name": "CodeQL SAST", "status": "completed", "conclusion": "success"}),
        json!({"name": "Security & Repo Hygiene", "status": "completed", "conclusion": "success"}),
        json!({"name": "Issue Automated Triage", "status": "completed", "conclusion": "cancelled"}),
    ];
    assert_eq!(evaluate_required_main_runs(&ok_runs), "success");
}

#[test]
fn release_view_parser_and_error_formatter_handle_modern_gh_output() {
    let ok_payload = br#"{"tagName":"v5.5.0","isDraft":false,"assets":[{},{},{},{},{}]}"#;
    assert_eq!(parse_release_view_json(ok_payload), Some((false, 5)));
    assert_eq!(
        parse_release_view_json(br#"{"tagName":"v5.5.0"}"#),
        Some((true, 0))
    );
    assert_eq!(parse_release_view_json(b"not-json"), None);

    assert_eq!(
        format_release_view_failure("v5.5.0", b""),
        "GitHub Release `v5.5.0` does not exist"
    );
    assert_eq!(
        format_release_view_failure("v5.5.0", b"Unknown JSON field: \"isLatest\"\n"),
        "GitHub Release `v5.5.0` query failed: Unknown JSON field: \"isLatest\""
    );
}

#[test]
fn summarize_status_check_rollup_deduplicates_superseded_runs() {
    let checks = vec![
        // Superseded cancelled run from older workflow run id (lower startedAt & run id)
        json!({
            "workflowName": "PR Automated Review",
            "name": "Conventional PR Title Gate",
            "status": "COMPLETED",
            "conclusion": "CANCELLED",
            "startedAt": "2026-12-24T08:33:51Z",
            "completedAt": "2026-12-24T08:33:56Z",
            "detailsUrl": "https://github.com/org/repo/actions/runs/51546586602/job/159308149608"
        }),
        // Newer passing run for the same workflow/job (should supersede the cancelled run)
        json!({
            "workflowName": "PR Automated Review",
            "name": "Conventional PR Title Gate",
            "status": "COMPLETED",
            "conclusion": "SUCCESS",
            "startedAt": "2026-12-24T08:34:06Z",
            "completedAt": "2026-12-24T08:34:09Z",
            "detailsUrl": "https://github.com/org/repo/actions/runs/51546600923/job/159308238135"
        }),
        // Reverse order: newer run appears BEFORE older run in array
        json!({
            "workflowName": "PR Automated Review",
            "name": "Clippy SARIF Inline Diff Review",
            "status": "COMPLETED",
            "conclusion": "FAILURE",
            "startedAt": "2026-12-24T08:34:02Z",
            "completedAt": "2026-12-24T08:35:18Z",
            "detailsUrl": "https://github.com/org/repo/actions/runs/51546600923/job/159308237790"
        }),
        json!({
            "workflowName": "PR Automated Review",
            "name": "Clippy SARIF Inline Diff Review",
            "status": "COMPLETED",
            "conclusion": "SUCCESS",
            "startedAt": "2026-12-24T08:33:51Z",
            "completedAt": "2026-12-24T08:33:59Z",
            "detailsUrl": "https://github.com/org/repo/actions/runs/51546586602/job/159308149000"
        }),
        // Cancelled run with NO newer attempt must still be counted as cancelled
        json!({
            "workflowName": "CI",
            "name": "Standalone Cancelled Job",
            "status": "COMPLETED",
            "conclusion": "CANCELLED",
            "startedAt": "2026-12-24T08:34:00Z",
            "completedAt": "2026-12-24T08:34:05Z",
            "detailsUrl": "https://github.com/org/repo/actions/runs/51546586573/job/159308199999"
        }),
        // Queued rerun with empty startedAt but higher run_id supersedes prior COMPLETED run
        json!({
            "workflowName": "Benchmarks",
            "name": "3-Layer Micro & Sandbox SLA Gate",
            "status": "COMPLETED",
            "conclusion": "SUCCESS",
            "startedAt": "2026-12-24T08:33:59Z",
            "completedAt": "2026-12-24T08:47:24Z",
            "detailsUrl": "https://github.com/org/repo/actions/runs/51546586856/job/159308198754"
        }),
        json!({
            "workflowName": "Benchmarks",
            "name": "3-Layer Micro & Sandbox SLA Gate",
            "status": "QUEUED",
            "conclusion": "",
            "startedAt": "",
            "completedAt": "",
            "detailsUrl": "https://github.com/org/repo/actions/runs/51549999999/job/159399999999"
        }),
        // Distinct workflow sharing the same job name is tracked separately
        json!({
            "workflowName": "Other Workflow",
            "name": "Conventional PR Title Gate",
            "status": "COMPLETED",
            "conclusion": "SKIPPED",
            "startedAt": "2026-12-24T08:34:00Z",
            "completedAt": "2026-12-24T08:34:01Z",
            "detailsUrl": "https://github.com/org/repo/actions/runs/51546599999/job/159308200001"
        }),
        // Legacy StatusContext uses `context` and `state`
        json!({
            "context": "external/lint",
            "state": "SUCCESS",
            "startedAt": "2026-12-24T08:35:00Z"
        }),
        // CodeQL check without actions run URL
        json!({
            "workflowName": "",
            "name": "CodeQL",
            "status": "COMPLETED",
            "conclusion": "SUCCESS",
            "startedAt": "2026-12-24T08:52:03Z",
            "completedAt": "2026-12-24T08:52:05Z",
            "detailsUrl": "https://github.com/org/repo/runs/159317994722"
        }),
    ];
    let summary = summarize_status_check_rollup(&checks);
    assert_eq!(
        summary,
        StatusCheckSummary {
            passed: 4,
            failed: 1,
            pending: 1,
            cancelled: 1,
        }
    );
}
