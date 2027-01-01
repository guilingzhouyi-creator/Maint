//! External unit/contract tests for `maint-dev` (migrating inline `#[cfg(test)]` out of `src/`).

mod git_util_tests {
    use maint_dev::git_util::{
        INHERITED_GIT_REPO_ENV_VARS, clear_inherited_git_repo_env, is_safe_git_ref,
        is_safe_git_ref_name,
    };

    #[test]
    fn git_ref_validators_reject_flags_and_ranges() {
        assert!(is_safe_git_ref("HEAD~1"));
        assert!(is_safe_git_ref("origin/main"));
        assert!(!is_safe_git_ref(""));
        assert!(!is_safe_git_ref("--upload-pack=bad"));
        assert!(!is_safe_git_ref("a..b"));
        assert!(is_safe_git_ref_name("v2.5.0"));
        assert!(!is_safe_git_ref_name("HEAD~1"));
        assert!(!is_safe_git_ref_name("HEAD^2"));
    }

    #[test]
    fn clear_inherited_git_repo_env_removes_hook_location_vars() {
        let mut cmd = std::process::Command::new("git");
        cmd.env("GIT_DIR", "/parent/.git")
            .env("GIT_WORK_TREE", "/parent")
            .env("GIT_INDEX_FILE", "/parent/.git/index");
        clear_inherited_git_repo_env(&mut cmd);
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        for key in INHERITED_GIT_REPO_ENV_VARS {
            let entry = envs.get(std::ffi::OsStr::new(key));
            assert!(
                matches!(entry, Some(None)),
                "expected `{key}` to be explicitly removed, got {entry:?}"
            );
        }
    }
}

mod sarif_tests {
    use maint_dev::sarif::{SarifResultItem, SarifRuleMeta, build_sarif_2_1_0};

    #[test]
    fn sarif_builder_dedups_rules_and_clamps_line_numbers() {
        let meta = SarifRuleMeta {
            id: "MAINT001",
            name: "SampleRule",
            short_description: "Sample short",
            help_text: "Sample help",
        };
        let items = vec![
            SarifResultItem {
                rule_id: "MAINT001",
                level: "error",
                message: "first hit",
                file: "crates/maint-core/src/lib.rs",
                line: 0,
                rule_meta: Some(SarifRuleMeta { ..meta }),
            },
            SarifResultItem {
                rule_id: "MAINT001",
                level: "warning",
                message: "second hit",
                file: "crates/maint-ops/src/lib.rs",
                line: 42,
                rule_meta: Some(meta),
            },
        ];
        let val = build_sarif_2_1_0("maint-dev", "2.5.0", &items);
        assert_eq!(val["version"], "2.1.0");
        assert_eq!(
            val["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(
            val["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            1
        );
        assert_eq!(
            val["runs"][0]["results"][1]["locations"][0]["physicalLocation"]["region"]["startLine"],
            42
        );
    }
}

mod zip_bundle_tests {
    use flate2::read::DeflateDecoder;
    use maint_dev::zip_bundle::write_directory_zip;
    use std::fs;
    use std::io::Read;

    #[test]
    fn write_directory_zip_produces_valid_crc_and_deflate_payload() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let src = td.path().join("pkg");
        let _ = fs::create_dir_all(src.join("bin"));
        let sample = b"hello maint zip bundler repeated payload ".repeat(16);
        assert!(fs::write(src.join("bin").join("hello.txt"), &sample).is_ok());

        let zip_p = td.path().join("out.zip");
        let cnt = write_directory_zip(&src, "maint-v0.2.0", &zip_p);
        assert_eq!(cnt.ok(), Some(1));

        let Ok(bytes) = fs::read(&zip_p) else {
            return;
        };
        assert_eq!(&bytes[0..4], &0x0403_4B50_u32.to_le_bytes());
        let comp_sz = u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]) as usize;
        let uncomp_sz = u32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]) as usize;
        let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
        assert_eq!(uncomp_sz, sample.len());
        let name = String::from_utf8_lossy(&bytes[30..30 + name_len]);
        assert_eq!(name, "maint-v0.2.0/bin/hello.txt");

        let payload_start = 30 + name_len;
        let payload = &bytes[payload_start..payload_start + comp_sz];
        let mut dec = DeflateDecoder::new(payload);
        let mut inflated = Vec::new();
        assert!(dec.read_to_end(&mut inflated).is_ok());
        assert_eq!(inflated, sample);
    }
}

mod review_antigaming_tests {
    use maint_dev::review_antigaming::scan_antigaming_diff;

    #[test]
    fn antigaming_flags_symbolic_narrowing_assertion_drop_and_unjustified_stub() {
        let diff = "\
diff --git a/crates/dev/maint-formal-proofs/src/kani_demo.rs b/crates/dev/maint-formal-proofs/src/kani_demo.rs
--- a/crates/dev/maint-formal-proofs/src/kani_demo.rs
+++ b/crates/dev/maint-formal-proofs/src/kani_demo.rs
@@ -10,4 +10,5 @@
-    let x: u32 = kani::any();
-    assert!(x == roundtrip(x));
+    #[kani::stub(sha256, stub_sha256)]
+    let x: u32 = 42;
";
        let (gate_touched, findings) = scan_antigaming_diff(diff);
        assert!(gate_touched);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "AG001_SYMBOLIC_NARROWED")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "AG002_ASSERTION_DROPPED")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "AG004_UNJUSTIFIED_STUB")
        );
    }

    #[test]
    fn antigaming_accepts_symbolic_expansion_with_documented_stub() {
        let diff = "\
+++ b/crates/dev/maint-formal-proofs/src/kani_demo.rs
@@ -10,2 +10,5 @@
-    let x: u8 = kani::any();
+    // ALLOW_REASON: SHA-256 verified independently in kani_crypto shard.
+    #[kani::stub(sha256, stub_sha256)]
+    let x: u32 = kani::any();
+    assert_eq!(roundtrip(x), x);
";
        let (gate_touched, findings) = scan_antigaming_diff(diff);
        assert!(gate_touched);
        assert!(findings.is_empty());
    }
}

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
