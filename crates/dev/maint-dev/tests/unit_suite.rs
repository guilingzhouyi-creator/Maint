//! External unit/contract tests for `maint-dev` (zero `#[cfg(test)]` in `src/`).

mod release_report_tests {
    use maint_core::{
        DeploymentLedgerEntry, append_deployment_ledger_jsonl, parse_deployment_ledger,
        render_deployments_index_markdown,
    };
    use maint_dev::release_report::{
        CheckStatus, ReleaseBenchSummary, ReleaseChangeSummary, ReleaseDossier,
        VerificationGateEntry, classify_repo_area, compute_artifact_delta,
        parse_cargo_test_summary, parse_git_numstat, render_release_dossier_markdown,
    };
    use std::collections::BTreeMap;

    #[test]
    fn parse_git_numstat_groups_by_crate_and_sorts_deterministically() {
        let raw = "\
12\t3\tcrates/domain/maint-core/src/changelog.rs
45\t10\tcrates/apps/maint-cli/src/ops_release.rs
8\t2\tdocs/agent-telemetry-contract.md
";
        let sum = parse_git_numstat(raw, Some("v0.2.4"), "HEAD", 3);
        assert_eq!(sum.files_changed, 3);
        assert_eq!(sum.insertions, 65);
        assert_eq!(sum.deletions, 15);
        assert_eq!(sum.areas[0].area, "maint-cli");
        assert_eq!(sum.areas[1].area, "maint-core");
        assert_eq!(sum.areas[2].area, "docs");
    }

    #[test]
    fn classify_repo_area_registers_maint_desk() {
        assert_eq!(
            classify_repo_area("crates/apps/maint-desk/src/lib.rs"),
            "maint-desk"
        );
    }

    #[test]
    fn parse_cargo_test_summary_aggregates_suites_objectively() {
        let raw = "\
test result: ok. 42 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 24.3s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 21 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.1s
";
        let s = parse_cargo_test_summary(raw);
        assert_eq!(
            s,
            "63 passed, 0 failed, 1 ignored across 2 active suites (3 total test targets)"
        );
    }

    #[test]
    fn render_release_dossier_marks_skipped_bench_explicitly_and_ledger_appends_cleanly() {
        let d = ReleaseDossier {
            schema: 1,
            version: "0.2.5".to_owned(),
            previous_version: "0.2.4".to_owned(),
            release_date: "2026-12-02".to_owned(),
            generated_at_utc: "2026-12-02T00:00:00Z".to_owned(),
            source_range: "v0.2.4..HEAD".to_owned(),
            toolchain: "stable-x86_64-pc-windows-gnu".to_owned(),
            zero_test: true,
            curated_summary: String::new(),
            commits: Vec::new(),
            changes: ReleaseChangeSummary {
                since_tag: Some("v0.2.4".to_owned()),
                to_ref: "HEAD".to_owned(),
                commit_count: 1,
                files_changed: 2,
                insertions: 10,
                deletions: 2,
                areas: Vec::new(),
            },
            artifacts: vec![compute_artifact_delta(
                "maint.exe",
                9_050_000,
                "abc",
                Some(9_059_840),
                Some("v0.2.4"),
            )],
            benchmarks: ReleaseBenchSummary {
                executed: false,
                ok: None,
                fail_count: 0,
                warn_count: 0,
                note: "--run-bench omitted".to_owned(),
                highlights: Vec::new(),
            },
            gates: vec![VerificationGateEntry {
                name: "cargo test".to_owned(),
                command: "cargo test --workspace".to_owned(),
                status: CheckStatus::NotRun,
                summary: "skipped via --skip-checks".to_owned(),
                duration_ms: None,
            }],
        };
        let md = render_release_dossier_markdown(&d);
        assert!(md.contains("**NOT_RUN**"));
        assert!(md.contains("-9840 B (-0.11%)"));
        assert!(!md.contains("TODO"));

        let mut shas = BTreeMap::new();
        shas.insert("maint.exe".to_owned(), "abc".to_owned());
        let row = DeploymentLedgerEntry {
            schema: 1,
            deployed_at_utc: "2026-12-02T00:05:00Z".to_owned(),
            op_id: "deploy-1".to_owned(),
            previous_deployed_version: Some("0.2.4".to_owned()),
            version: "0.2.5".to_owned(),
            source_git_commit: "deadbee".to_owned(),
            git_tag: "v0.2.5".to_owned(),
            toolchain: "stable-x86_64-pc-windows-gnu".to_owned(),
            target_home: r"C:\ProgramData\Maint".to_owned(),
            restart_daemons: true,
            artifact_sha256s: shas,
            dossier_file: "v0.2.5.md".to_owned(),
        };
        let jl = append_deployment_ledger_jsonl("", &row);
        assert!(jl.is_ok());
        if let Ok(text) = jl {
            let parsed = parse_deployment_ledger(&text);
            assert!(parsed.is_ok());
            if let Ok(list) = parsed {
                assert_eq!(list.len(), 1);
                let idx_md = render_deployments_index_markdown(&list);
                assert!(idx_md.contains("[v0.2.5.md](v0.2.5.md)"));
                assert!(idx_md.contains("`0.2.4`"));
            }
        }
    }
}
