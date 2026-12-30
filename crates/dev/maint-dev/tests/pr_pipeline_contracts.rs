//! Contracts for 4-track PR routing, cross-zone quarantine, AI-Agent structured blockers,
//! SHA-locked Review Receipts, and PR template/label allowlist lock-step.

use maint_dev::commit_spec::validate_pr_body_for_track;
use maint_dev::git_merge_pr::{PrMergeSnapshot, evaluate_merge_pr_structured};
use maint_dev::git_merge_pr_policy::{
    LABEL_ALLOW_CROSS_ZONE, REVIEW_RECEIPT_MARKER, REVIEW_RECEIPT_SCHEMA, ReviewReceipt, TRACK_GOV,
    TRACK_HOST, TRACK_MIXED, TRACK_OS, classify_pr_track, detect_prose_language,
    extract_cs010_issue_refs, render_review_receipt_markdown, required_checks_for_track,
};
use maint_dev::review::ReviewReport;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

fn valid_body() -> String {
    "\
## Summary\n\nImplement track routing.\n\n\
## Issue Linkage\n\nFixes #103\n\n\
## Scope\n\n- [x] `track: gov`\n\n\
## Safety & Contracts\n\n- [x] Zero panics or raw FFI\n\n\
## Verification Gate\n\n- [x] `cargo test -p maint-dev` (PASS)\n"
        .to_owned()
}

fn base_snap(files: Vec<String>) -> PrMergeSnapshot {
    PrMergeSnapshot {
        state: "OPEN".to_owned(),
        is_draft: false,
        is_cross_repo: false,
        mergeable: "MERGEABLE".to_owned(),
        merge_state_status: "CLEAN".to_owned(),
        base_sha: "8d05e97b00000000".to_owned(),
        title: "fix(maint-core): tighten policy home lookup".to_owned(),
        body: valid_body(),
        head_sha: "1234567890abcdef".to_owned(),
        commit_messages: Vec::new(),
        checks_passed: 8,
        checks_failed: 0,
        checks_pending: 0,
        checks_cancelled: 0,
        has_harm_stop_label: false,
        has_allow_cross_zone_label: false,
        changed_files: files,
        check_conclusions: BTreeMap::new(),
        unresolved_threads: 0,
    }
}

#[test]
fn classify_pr_tracks_and_governance_kernel_boundaries() {
    let host_sig = maint_dev::git_merge_pr::PrMergeSnapshot {
        changed_files: vec!["crates/engine/maint-observe/src/lib.rs".to_owned()],
        ..base_snap(Vec::new())
    };
    let (b_host, t_host, cz_host, rec_host, _) =
        evaluate_merge_pr_structured(&host_sig, "12345678", false, false);
    assert_eq!(t_host, TRACK_HOST);
    assert!(!cz_host);
    assert!(!rec_host);
    assert!(b_host.is_empty());

    let os_snap = base_snap(vec!["os/crates/ring1/os-svc-storage/src/lib.rs".to_owned()]);
    let (_, t_os, cz_os, rec_os, _) =
        evaluate_merge_pr_structured(&os_snap, "12345678", false, false);
    assert_eq!(t_os, TRACK_OS);
    assert!(!cz_os);
    assert!(!rec_os);

    let gov_snap = base_snap(vec![
        "crates/core/maint-governance-core/src/pdp/mod.rs".to_owned(),
    ]);
    let (b_gov_no_rec, t_gov, cz_gov, rec_gov, _) =
        evaluate_merge_pr_structured(&gov_snap, "12345678", false, false);
    assert_eq!(t_gov, TRACK_GOV);
    assert!(!cz_gov);
    assert!(rec_gov);
    assert!(b_gov_no_rec.iter().any(|b| b.code == "E_RECEIPT_REQUIRED"));
    let (b_gov_with_rec, _, _, _, _) =
        evaluate_merge_pr_structured(&gov_snap, "12345678", false, true);
    assert!(b_gov_with_rec.is_empty());
}

#[test]
fn cross_zone_quarantine_blocks_unless_exempt_with_justification() {
    let mut mixed = base_snap(vec![
        "os/crates/kernel/os-abi/src/lib.rs".to_owned(),
        "crates/core/maint-primitives/src/lib.rs".to_owned(),
    ]);
    let (b1, t1, cz1, rec1, _) = evaluate_merge_pr_structured(&mixed, "12345678", false, true);
    assert_eq!(t1, TRACK_MIXED);
    assert!(cz1);
    assert!(rec1);
    assert!(b1.iter().any(|b| b.code == "E_CROSS_ZONE_MIX"));

    mixed.has_allow_cross_zone_label = true;
    let (b2, _, _, _, _) = evaluate_merge_pr_structured(&mixed, "12345678", false, true);
    assert!(b2.iter().any(|b| b.code == "E_CROSS_ZONE_JUSTIFICATION"));

    mixed.body.push_str(
        "\nCross-Zone Justification: shared primitive ABI change with dual rollback plan\n",
    );
    let (b3, _, _, _, _) = evaluate_merge_pr_structured(&mixed, "12345678", false, true);
    assert!(b3.is_empty(), "expected clean pass, got {b3:?}");

    assert!(!validate_pr_body_for_track(&mixed.title, &valid_body(), TRACK_MIXED, false).ok);
    assert!(
        validate_pr_body_for_track(
            &mixed.title,
            &mixed.body,
            TRACK_MIXED,
            mixed.has_allow_cross_zone_label
        )
        .ok
    );
    assert_eq!(LABEL_ALLOW_CROSS_ZONE, "allow-cross-zone");
}

#[test]
fn skipped_zone_check_and_unresolved_thread_block_agent_merge() {
    let mut os_snap = base_snap(vec!["os/crates/boot/os-kernel/src/main.rs".to_owned()]);
    os_snap.check_conclusions.insert(
        "Conventional PR Title Gate".to_owned(),
        "SUCCESS".to_owned(),
    );
    os_snap.check_conclusions.insert(
        "Repo Neutrality, UTF-8 & Commit Lint".to_owned(),
        "SUCCESS".to_owned(),
    );
    os_snap.check_conclusions.insert(
        "Bare-Metal Targets, Clippy, Tests & os-gates".to_owned(),
        "SKIPPED".to_owned(),
    );
    let (blockers, _, _, _, missing) =
        evaluate_merge_pr_structured(&os_snap, "12345678", false, false);
    assert!(blockers.iter().any(|b| b.code == "E_ZONE_CHECK_MISSING"));
    assert!(
        missing
            .iter()
            .any(|m| m.contains("Bare-Metal Targets, Clippy, Tests & os-gates (SKIPPED)"))
    );

    os_snap.check_conclusions.insert(
        "Bare-Metal Targets, Clippy, Tests & os-gates".to_owned(),
        "SUCCESS".to_owned(),
    );
    os_snap.unresolved_threads = 2;
    let (b_thread, _, _, _, _) = evaluate_merge_pr_structured(&os_snap, "12345678", false, false);
    assert!(b_thread.iter().any(|b| b.code == "E_UNRESOLVED_THREAD"));
}

#[test]
fn review_receipt_language_detection_and_cs010_refs_work() {
    assert_eq!(
        detect_prose_language("fix(core): 修复制定问题", "这是中文描述 `foo_bar`"),
        Some("lang: zh-CN")
    );
    assert_eq!(
        detect_prose_language(
            "fix(core): fix home resolution",
            "Pass resolved home path explicitly."
        ),
        Some("lang: en")
    );
    assert_eq!(
        extract_cs010_issue_refs("Fixes #103\nRefs #104\nCloses #105", 105),
        vec![103, 104]
    );
    let receipt = ReviewReceipt {
        schema: REVIEW_RECEIPT_SCHEMA.to_owned(),
        pr: 106,
        head_sha: "1234567890abcdef".to_owned(),
        base_sha: Some("8d05e97b00000000".to_owned()),
        track: TRACK_GOV.to_owned(),
        is_cross_zone: false,
        actor: "antigravity".to_owned(),
        verified_checks: vec!["Conventional PR Title Gate".to_owned()],
        unresolved_threads: 0,
        harm_cleared: false,
        issue_refs: vec![103],
        generated_utc: "2026-12-29T09:50:00Z".to_owned(),
    };
    let md = render_review_receipt_markdown(&receipt);
    assert!(md.contains(REVIEW_RECEIPT_MARKER));
    assert!(md.contains("maint.review_receipt.v1"));
    assert!(md.contains("#103"));
    assert!(md.contains("- **Base**: `8d05e97b`"));
    let _ = (
        classify_pr_track,
        required_checks_for_track,
        core::any::type_name::<ReviewReport>(),
    );
}

#[test]
fn pr_templates_and_fork_commenter_allowlist_exist_and_stay_clean() {
    let root = repo_root();
    let tpl_dir = root.join(".github/PULL_REQUEST_TEMPLATE");
    for tpl in [
        "os_workspace_en.md",
        "os_workspace_zh.md",
        "governance_kernel_en.md",
        "governance_kernel_zh.md",
        "host_feature_en.md",
        "host_feature_zh.md",
    ] {
        let p = tpl_dir.join(tpl);
        let raw_res = fs::read_to_string(&p);
        assert!(raw_res.is_ok(), "missing PR template {}", p.display());
        let raw = raw_res.unwrap_or_default();
        for heading in [
            "## Summary",
            "## Issue Linkage",
            "## Scope",
            "## Safety & Contracts",
            "## Verification Gate",
        ] {
            assert!(raw.contains(heading), "{tpl} missing heading {heading}");
        }
    }
    let fc_res = fs::read_to_string(root.join(".github/workflows/pr-fork-commenter.yml"));
    assert!(fc_res.is_ok(), "missing pr-fork-commenter.yml");
    let fc = fc_res.unwrap_or_default();
    let expected: BTreeSet<&str> = [
        "track: host",
        "track: os",
        "track: gov",
        "track: mixed",
        "allow-cross-zone",
        "area: os",
        "domain: governance",
        "lang: en",
        "lang: zh-CN",
    ]
    .into_iter()
    .collect();
    for lbl in expected {
        assert!(
            fc.contains(lbl),
            "pr-fork-commenter.yml KNOWN_LABELS missing `{lbl}`"
        );
    }
    assert!(
        fc.contains("cur.startsWith('lang:')"),
        "pr-fork-commenter.yml must mutually exclude opposite lang:* labels"
    );
    let pr_rev_res = fs::read_to_string(root.join(".github/workflows/pr-review.yml"));
    assert!(pr_rev_res.is_ok(), "missing pr-review.yml");
    let pr_rev = pr_rev_res.unwrap_or_default();
    assert!(
        pr_rev.contains("labelsToAdd.add(langLabel)"),
        "pr-review.yml must apply detected lang:* label directly to PRs"
    );
    assert!(
        pr_rev.contains("cur.startsWith('lang:')"),
        "pr-review.yml must mutually exclude opposite lang:* labels"
    );
}

#[test]
fn sequential_merge_state_base_sha_and_auto_merge_deferral_are_enforced() {
    use maint_dev::git_merge_pr_policy::{
        MergeBlocker, evaluate_merge_state_blocker, is_blocker_deferrable_for_auto_merge,
        validate_base_sha_match,
    };

    let behind = evaluate_merge_state_blocker(117, "BEHIND");
    assert_eq!(
        behind.as_ref().map(|b| b.code.as_str()),
        Some("E_BASE_BEHIND")
    );
    assert_eq!(
        behind.as_ref().and_then(|b| b.command.as_deref()),
        Some("gh pr update-branch 117 --rebase")
    );
    assert_eq!(
        evaluate_merge_state_blocker(117, "DIRTY")
            .as_ref()
            .map(|b| b.code.as_str()),
        Some("E_MERGE_CONFLICT")
    );
    assert_eq!(
        evaluate_merge_state_blocker(117, "UNKNOWN")
            .as_ref()
            .map(|b| b.code.as_str()),
        Some("E_MERGE_STATE_UNKNOWN")
    );
    assert!(evaluate_merge_state_blocker(117, "CLEAN").is_none());
    assert!(evaluate_merge_state_blocker(117, "BLOCKED").is_none());

    assert!(validate_base_sha_match(117, "8d05e97b", "8d05e97b12345678").is_none());
    let moved = validate_base_sha_match(117, "8d05e97b", "a6b7581812345678");
    assert_eq!(
        moved.as_ref().map(|b| b.code.as_str()),
        Some("E_BASE_MOVED")
    );

    let pending = MergeBlocker::new("E_CI_PENDING", "pending", "wait_ci", None);
    assert!(is_blocker_deferrable_for_auto_merge(&pending, &[]));
    let zone = MergeBlocker::new("E_ZONE_CHECK_MISSING", "missing", "wait_ci", None);
    assert!(is_blocker_deferrable_for_auto_merge(
        &zone,
        &["Analyze Rust Workspace (PENDING)".to_owned()]
    ));
    assert!(!is_blocker_deferrable_for_auto_merge(
        &zone,
        &["Bare-Metal Targets, Clippy, Tests & os-gates (SKIPPED)".to_owned()]
    ));
    assert!(!is_blocker_deferrable_for_auto_merge(
        &MergeBlocker::new("E_BASE_BEHIND", "behind", "rebase", None),
        &[]
    ));
    assert!(!is_blocker_deferrable_for_auto_merge(
        &MergeBlocker::new("E_CI_FAILED", "failed", "fix_ci", None),
        &[]
    ));
}
