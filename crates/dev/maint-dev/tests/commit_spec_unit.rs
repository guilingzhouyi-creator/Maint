use maint_dev::commit_spec::{
    CommitSpecMode, validate_commit_message_strict, validate_pr_body, validate_release_tag_message,
};

fn codes(rep: &maint_dev::commit_spec::CommitSpecReport) -> Vec<&'static str> {
    rep.violations.iter().map(|v| v.code).collect()
}

#[test]
fn commit_spec_accepts_well_formed_commit_and_squash_messages() {
    let valid = "\
feat(cli): add unified route classifier

- Classify diffs into local_main or pull_request based on churn and risk paths
- Reuse review diff parsing with zero duplicate git invocations
Impact: maint-dev
Verification: cargo test -p maint-dev commit_spec (PASS)
Fixes #42
Co-authored-by: Review Bot <bot@example.com>";
    let rep = validate_commit_message_strict(valid, CommitSpecMode::Commit);
    assert!(rep.ok, "unexpected violations: {:?}", rep.violations);
    assert_eq!(rep.type_name.as_deref(), Some("feat"));
    assert_eq!(rep.scope.as_deref(), Some("cli"));
    assert_eq!(rep.bullets_count, 3);
    assert!(rep.has_verification);
    assert_eq!(rep.trailers.len(), 2);

    let valid_breaking = "\
feat(protocol)!: drop legacy session handshake

- Remove pre-2026-07-28 initialize handler
Verification: cargo test -p maint-protocol (PASS)
BREAKING CHANGE: clients must send stateless server/discover requests";
    let rep_b = validate_commit_message_strict(valid_breaking, CommitSpecMode::SquashMerge);
    assert!(rep_b.ok, "unexpected violations: {:?}", rep_b.violations);
    assert!(rep_b.breaking);

    assert!(
        validate_commit_message_strict(
            "Merge pull request #29 from feat/x",
            CommitSpecMode::Commit
        )
        .ok
    );
    assert!(
        validate_commit_message_strict("Revert \"feat(cli): something\"", CommitSpecMode::Commit)
            .ok
    );
}

#[test]
fn commit_spec_enforces_cs001_through_cs012() {
    // CS001 empty
    assert!(
        codes(&validate_commit_message_strict(
            "   \n# comment\n",
            CommitSpecMode::Commit
        ))
        .contains(&"CS001")
    );

    // CS002 bad header syntax
    let c2 = codes(&validate_commit_message_strict(
        "just a plain line\n\n- Detail\nVerification: test (PASS)",
        CommitSpecMode::Commit,
    ));
    assert!(c2.contains(&"CS002"));

    // CS003 unknown type + legacy `sec` alias rejected
    let c3 = codes(&validate_commit_message_strict(
        "sec(core): tighten checks\n\n- Tighten rule\nVerification: test (PASS)",
        CommitSpecMode::Commit,
    ));
    assert!(c3.contains(&"CS003"));

    // CS004 missing scope
    let c4 = codes(&validate_commit_message_strict(
        "fix: handle missing field\n\n- Default cleanly\nVerification: test (PASS)",
        CommitSpecMode::Commit,
    ));
    assert!(c4.contains(&"CS004"));

    // CS005 header too long, trailing period, short/vague subject
    let long_hdr = format!(
        "feat(cli): {}\n\n- Detail\nVerification: test (PASS)",
        "a".repeat(90)
    );
    assert!(
        codes(&validate_commit_message_strict(
            &long_hdr,
            CommitSpecMode::Commit
        ))
        .contains(&"CS005")
    );
    assert!(
        codes(&validate_commit_message_strict(
            "fix(cli): remove trailing dot.\n\n- Detail\nVerification: test (PASS)",
            CommitSpecMode::Commit
        ))
        .contains(&"CS005")
    );
    assert!(
        codes(&validate_commit_message_strict(
            "fix(cli): fixes\n\n- Detail\nVerification: test (PASS)",
            CommitSpecMode::Commit
        ))
        .contains(&"CS005")
    );

    // CS006 missing blank line
    assert!(
        codes(&validate_commit_message_strict(
            "fix(cli): normalize paths\n- Detail\nVerification: test (PASS)",
            CommitSpecMode::Commit
        ))
        .contains(&"CS006")
    );
    assert!(
        codes(&validate_commit_message_strict(
            "fix(cli): normalize paths",
            CommitSpecMode::Commit
        ))
        .contains(&"CS006")
    );

    // CS007 missing substantive body (only repeats header)
    let c7 = codes(&validate_commit_message_strict(
        "fix(cli): normalize paths\n\nnormalize paths\nVerification: test (PASS)",
        CommitSpecMode::Commit,
    ));
    assert!(c7.contains(&"CS007"));

    // CS008 missing Verification or status token
    assert!(
        codes(&validate_commit_message_strict(
            "fix(cli): normalize paths\n\n- Normalize slashes\n",
            CommitSpecMode::Commit
        ))
        .contains(&"CS008")
    );
    assert!(
        codes(&validate_commit_message_strict(
            "fix(cli): normalize paths\n\n- Normalize slashes\nVerification: cargo test",
            CommitSpecMode::Commit
        ))
        .contains(&"CS008")
    );

    // CS009 breaking mismatch both directions
    assert!(
        codes(&validate_commit_message_strict(
            "feat(api)!: change schema\n\n- Drop old field\nVerification: test (PASS)",
            CommitSpecMode::Commit
        ))
        .contains(&"CS009")
    );
    assert!(codes(&validate_commit_message_strict("feat(api): change schema\n\n- Drop old field\nVerification: test (PASS)\nBREAKING CHANGE: removed legacy field", CommitSpecMode::Commit)).contains(&"CS009"));

    // CS010 invalid trailers
    let c10 = codes(&validate_commit_message_strict(
        "fix(cli): tidy parser\n\n- Clean branch\nVerification: test (PASS)\nFixes abc\nCo-authored-by: noemail",
        CommitSpecMode::Commit,
    ));
    assert_eq!(c10.iter().filter(|c| **c == "CS010").count(), 2);

    // CS011 internal jargon
    assert!(
        codes(&validate_commit_message_strict(
            "feat(cli): ship Stage 12 worker\n\n- Add worker\nVerification: test (PASS)",
            CommitSpecMode::Commit
        ))
        .contains(&"CS011")
    );

    // CS012 BOM / CRLF / file:/// URI
    assert!(
        codes(&validate_commit_message_strict(
            "\u{feff}fix(cli): strip bom marker\n\n- Strip BOM\nVerification: test (PASS)",
            CommitSpecMode::Commit
        ))
        .contains(&"CS012")
    );
    assert!(
        codes(&validate_commit_message_strict(
            "fix(cli): use lf endings\r\n\r\n- Use LF\r\nVerification: test (PASS)",
            CommitSpecMode::Commit
        ))
        .contains(&"CS012")
    );
    assert!(codes(&validate_commit_message_strict("docs(cli): link readme\n\n- See [x](file:///C:/repo/a.md)\nVerification: docs (SKIPPED)", CommitSpecMode::Commit)).contains(&"CS012"));
}

#[test]
fn pr_body_and_release_tag_validators_work_end_to_end() {
    let good_pr = "\
## Summary

Unified commit validation, dual-track routing, and release tag checks.

## Scope

- [x] `maint-ops` / `maint-cli` / `maint-dev` / `maintd-sys` / `maintd-user` (`area: cli`, `area: daemons`)

## Safety & Contracts

- [x] No new `unwrap()` / `expect()` / `panic!()`

## Verification Gate

- [x] `cargo test -p maint-dev` (PASS)";
    let pr_ok = validate_pr_body(
        "ci(governance): enforce unified commit and release gates",
        good_pr,
    );
    assert!(pr_ok.ok, "unexpected PR violations: {:?}", pr_ok.violations);

    let bad_pr = "## Summary\n\nDescribe what changed and why.\n\n## Scope\n\n- [ ] none\n\n## Safety & Contracts\n\n## Verification Gate\n\n- [ ] todo";
    let pr_bad = validate_pr_body("feat(cli)!: breaking pr", bad_pr);
    assert!(!pr_bad.ok);
    let pr_codes = codes(&pr_bad);
    assert!(pr_codes.contains(&"CS004"));
    assert!(pr_codes.contains(&"CS007"));
    assert!(pr_codes.contains(&"CS008"));
    assert!(pr_codes.contains(&"CS009"));

    let good_tag = "\
release(v5.0.0): host governance kernel v5.0.0

- Stateless MCP 2026-07-28 and strict schema v5 contracts
- Zero-alloc SipHash numeric ring ledger and streaming session archive
Verification: main CI green and release.yml gates verified (PASS)
Checksums: SHA256SUMS-v5.0.0.txt
SBOM: maint-v5.0.0-sbom.cdx.json (CycloneDX 1.5)";
    let tag_ok = validate_release_tag_message("5.0.0", good_tag);
    assert!(
        tag_ok.ok,
        "unexpected tag violations: {:?}",
        tag_ok.violations
    );

    let bad_tag = "Release v5.0.0";
    let tag_bad = validate_release_tag_message("5.0.0", bad_tag);
    assert!(!tag_bad.ok);
    assert!(codes(&tag_bad).contains(&"CS002"));
    assert!(codes(&tag_bad).contains(&"CS006"));
    assert!(codes(&tag_bad).contains(&"CS007"));
    assert!(codes(&tag_bad).contains(&"CS008"));
}
