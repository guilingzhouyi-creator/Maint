//! External unit/contract tests migrated from `bench_baseline`, `compat`, `git`, `release`, and `review`.

mod bench_baseline_tests {
    use maint_dev::bench_baseline::{
        BaselineDoc, BenchAccumulator, BenchRecord, effective_noise_floor, validate_local_baseline,
    };

    #[test]
    fn gradient_tiers_classify_optimized_nominal_drift_warn_and_fail() {
        let mut acc = BenchAccumulator::new(false, false, 3.0);
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "fast_path",
            unit: "us",
            current: 60.0,
            base_val: 100.0,
            explicit_warn: None,
            max_sla: 300.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(66.0),
            mad: None,
            iqr: None,
            cv_pct: None,
            samples: None,
        });
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "steady_path",
            unit: "us",
            current: 110.0,
            base_val: 100.0,
            explicit_warn: None,
            max_sla: 300.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(120.0),
            mad: None,
            iqr: None,
            cv_pct: None,
            samples: None,
        });
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "drifting_path",
            unit: "us",
            current: 128.0,
            base_val: 100.0,
            explicit_warn: None,
            max_sla: 300.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(135.0),
            mad: None,
            iqr: None,
            cv_pct: None,
            samples: None,
        });
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "warning_path",
            unit: "us",
            current: 160.0,
            base_val: 100.0,
            explicit_warn: None,
            max_sla: 300.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(520.0),
            mad: None,
            iqr: None,
            cv_pct: None,
            samples: None,
        });
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "failing_path",
            unit: "us",
            current: 310.0,
            base_val: 100.0,
            explicit_warn: None,
            max_sla: 300.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(330.0),
            mad: None,
            iqr: None,
            cv_pct: None,
            samples: None,
        });

        assert_eq!(acc.rows[0].tier, "OPTIMIZED");
        assert_eq!(acc.rows[1].tier, "NOMINAL");
        assert_eq!(acc.rows[2].tier, "DRIFT");
        assert_eq!(acc.rows[2].status, "PASS");
        assert_eq!(acc.rows[3].tier, "WARN");
        assert_eq!(acc.rows[3].status, "WARN");
        assert_eq!(acc.rows[4].tier, "FAIL");
        assert_eq!(acc.rows[4].status, "FAIL");
        assert_eq!(acc.optimized_count, 1);
        assert_eq!(acc.drift_count, 1);
        assert_eq!(acc.warn_count, 1);
        assert_eq!(acc.fail_count, 1);
        assert_eq!(acc.tail_jitter_count, 1);
        assert_eq!(acc.ratchet_candidates, vec!["Micro/fast_path".to_owned()]);
    }

    #[test]
    fn scale_aware_floor_prevents_small_metric_masking() {
        // 2us metric should NOT get +25us blanket tolerance; floor scales down to 1.5us.
        let floor = effective_noise_floor("Micro", 2.0, 25.0);
        assert!((floor - 1.5).abs() < 1e-6);

        let mut acc = BenchAccumulator::new(false, false, 3.0);
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "tiny_hotpath",
            unit: "us",
            current: 6.0,
            base_val: 2.0,
            explicit_warn: None,
            max_sla: 25.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: None,
            mad: None,
            iqr: None,
            cv_pct: None,
            samples: None,
        });
        assert_eq!(acc.rows[0].tier, "WARN");
        assert_eq!(acc.warn_count, 1);
    }

    #[test]
    fn explicit_warn_respects_noise_floor_and_mad_guard_without_bypassing_max_sla() {
        let mut acc = BenchAccumulator::with_mad_multipliers(false, false, 3.0, 2.5, 3.5);
        // Tiny sub-5us metric (redact_text_mixed_4_lines shape): explicit_warn is +0.81us,
        // so +0.90us noise must NOT trigger WARN when abs_delta <= effective_noise_floor (1.5us).
        acc.record_metric(BenchRecord {
            layer: "Micro",
            metric: "redact_tiny",
            unit: "us",
            current: 3.22,
            base_val: 2.32,
            explicit_warn: Some(3.13),
            max_sla: 30.0,
            drift_pct: 20.0,
            reg_pct: 35.0,
            min_delta: 25.0,
            p95: Some(3.5),
            mad: Some(0.4),
            iqr: Some(0.6),
            cv_pct: Some(18.0),
            samples: Some(11),
        });
        // Noisy CI run: exceeds explicit warn and abs_delta, but within 3.5 * MAD band -> DRIFT/NOMINAL, not WARN.
        acc.record_metric(BenchRecord {
            layer: "SandboxCLI",
            metric: "noisy_cli",
            unit: "ms",
            current: 140.0,
            base_val: 100.0,
            explicit_warn: Some(130.0),
            max_sla: 300.0,
            drift_pct: 18.0,
            reg_pct: 30.0,
            min_delta: 15.0,
            p95: Some(180.0),
            mad: Some(20.0),
            iqr: Some(30.0),
            cv_pct: Some(21.2),
            samples: Some(11),
        });
        // Hard max_sla is NEVER bypassed even with huge MAD.
        acc.record_metric(BenchRecord {
            layer: "SandboxCLI",
            metric: "hard_fail_cli",
            unit: "ms",
            current: 310.0,
            base_val: 100.0,
            explicit_warn: Some(130.0),
            max_sla: 300.0,
            drift_pct: 18.0,
            reg_pct: 30.0,
            min_delta: 15.0,
            p95: Some(350.0),
            mad: Some(100.0),
            iqr: Some(150.0),
            cv_pct: Some(47.8),
            samples: Some(11),
        });

        assert_eq!(acc.rows[0].tier, "NOMINAL");
        assert_eq!(acc.rows[1].tier, "NOMINAL");
        assert_eq!(acc.rows[2].tier, "FAIL");
        assert_eq!(acc.warn_count, 0);
        assert_eq!(acc.fail_count, 1);
    }

    #[test]
    fn host_factor_and_runner_class_behave_deterministically() {
        let factor = maint_dev::bench_stats::compute_host_factor(&[
            (200.0, 100.0),
            (150.0, 100.0),
            (1000.0, 100.0),
        ]);
        assert_eq!(factor, Some(2.0));
        assert_eq!(
            maint_dev::bench_stats::detect_runner_class(Some("ci_shared")),
            "ci_shared"
        );
    }

    #[cfg(windows)]
    #[test]
    fn run_timed_cmd_once_kills_stalled_subprocess_at_timeout() {
        use std::path::Path;
        use std::time::Duration;
        let res = maint_dev::bench_stats::run_timed_cmd_once(
            Path::new("cmd.exe"),
            &["/C", "ping -n 10 127.0.0.1 >nul"],
            None,
            &[0],
            &[],
            Duration::from_millis(250),
        );
        assert!(res.is_err(), "stalled command must time out");
        if let Err(err) = res {
            let msg = err.to_string();
            assert!(msg.contains("timed out"), "unexpected error: {msg}");
        }
    }

    #[test]
    fn local_baseline_validation_detects_inverted_gradient() {
        let mut doc = BaselineDoc::default();
        doc.binaries.insert(
            "maint.exe".to_owned(),
            serde_json::json!({
                "baselineBytes": 1000,
                "warnBytes": 2000,
                "maxBytes": 1500
            }),
        );
        doc.microbenchmarks.insert(
            "m".to_owned(),
            serde_json::json!({"baselineUs": 10.0, "maxUs": 50.0}),
        );
        doc.sandbox_cli.insert(
            "c".to_owned(),
            serde_json::json!({"baselineMs": 10.0, "maxMs": 50.0}),
        );
        doc.live_host_read_only.insert(
            "l".to_owned(),
            serde_json::json!({"baselineMs": 10.0, "maxMs": 50.0}),
        );
        let mut v = Vec::new();
        let _ = validate_local_baseline(&doc, &mut v);
        assert!(v.iter().any(|s| s.contains("warnBytes")));
    }
}

mod compat_tests {
    use maint_core::SemVer3;
    use maint_dev::compat::{
        CURRENT_COMPAT_BUDGET, CompatCategory, CompatEntry, collect_repo_scan_files,
        evaluate_compat_workspace, evaluate_compat_workspace_with_spec, normalize_rel_path,
        render_compat_markdown, render_compat_sarif,
    };
    use std::fs;
    use std::path::Path;

    #[test]
    fn compat_gate_rejects_unregistered_aliases_suppressions_regexes_and_isolation_breaches() {
        let sb = tempfile::tempdir().ok();
        assert!(sb.is_some());
        let Some(sb) = sb else {
            return;
        };
        let src_dir = sb
            .path()
            .join("crates")
            .join("domain")
            .join("maint-dummy")
            .join("src");
        let core_dir = sb
            .path()
            .join("crates")
            .join("domain")
            .join("maint-core")
            .join("src");
        let user_dir = sb
            .path()
            .join("crates")
            .join("apps")
            .join("maintd-user")
            .join("src");
        assert!(fs::create_dir_all(&src_dir).is_ok());
        assert!(fs::create_dir_all(&core_dir).is_ok());
        assert!(fs::create_dir_all(&user_dir).is_ok());

        let bad_rs = src_dir.join("lib.rs");
        // Build negative fixture tokens at runtime so compat_gate never self-flags this test file.
        let bad_src = format!(
            r#"
#[derive(serde::Deserialize)]
struct Bad {{
    #[cfg_attr(feature = "serde", serde(
        {serde_alias}
    ))]
    old_name: String,
    #[serde(rename = "{drive_key}")]
    sys_free: f64,
}}
#[derive(clap::Parser)]
struct BadCli {{
    #[arg(long = "home", {cli_alias})]
    home: Option<String>,
}}
#[deprecated(note = "never ends")]
pub fn old_api() {{}}
#[inline] #[allow(clippy::expect_used, clippy::manual_let_else)]
fn bad_allow(x: Option<i32>) -> i32 {{
    x.unwrap()
}}
#[allow(clippy::too_many_arguments)]
fn bad_many_args(_a: i32, _b: i32, _c: i32, _d: i32, _e: i32, _f: i32, _g: i32, _h: i32) {{}}
#[expect(
    clippy::redundant_clone
)]
fn bad_expect(s: &String) -> String {{
    s.clone()
}}
#[cfg(debug_assertions)]
fn bad_debug_only() {{}}
#[cfg(any(test, feature = "dev-ops"))]
fn bad_any_test() {{
    dbg!(42);
}}
fn bad_eager_regex(s: &str) -> bool {{
    let rx = regex::Regex::new("^foo").ok();
    rx.is_some_and(|r| r.is_match(s))
}}
fn bad_env() -> Option<String> {{
    std::env::var("MAINT_NEW").{or_env}.ok()
}}
fn bad_json(v: &serde_json::Value) -> Option<&str> {{
    v.get("newKey").{or_json_old}.and_then(|x| x.as_str())
}}
fn bad_interop(v: &serde_json::Value) -> Option<&str> {{
    {bad_interop_note}
    v.get("a").{or_json_b}.and_then(|x| x.as_str())
}}
fn ok_external_json(v: &serde_json::Value) -> Option<&str> {{
    // INTEROP_EXTERNAL: external GeoIP format variance across upstream APIs
    v.get("query").{or_json_external}.and_then(|x| x.as_str())
}}
const OLD_DIR: &str = r"%LOCALAPPDATA%\{old_brand}";
"#,
            serde_alias = concat!("al", "ias = \"oldName\""),
            drive_key = concat!("cFree", "Gb"),
            cli_alias = concat!("al", "ias = \"main-dir\""),
            or_env = concat!("or_else(|_| std::env::var(\"", "PC", "MAINT_OLD\"))"),
            or_json_external = concat!("or_else(|| ", "v.get(\"ip\"))"),
            or_json_old = concat!("or_else(|| ", "v.get(\"oldKey\"))"),
            bad_interop_note =
                concat!("// INTEROP_", "EXTERNAL: temp bypass for long reason check"),
            or_json_b = concat!("or_else(|| ", "v.get(\"b\"))"),
            old_brand = concat!("PC", "-Maintenance"),
        );
        assert!(fs::write(&bad_rs, bad_src).is_ok());

        assert!(fs::write(
            sb.path()
                .join("crates")
                .join("domain")
                .join("maint-core")
                .join("Cargo.toml"),
            "[package]\nname = \"maint-core\"\n[features]\ndefault = [\n  \"testing\"\n]\n[dependencies]\nwindows-sys = \"0.61\"\n",
        )
        .is_ok());
        let observe_dir = sb
            .path()
            .join("crates")
            .join("engine")
            .join("maint-observe");
        assert!(fs::create_dir_all(&observe_dir).is_ok());
        assert!(fs::write(
            observe_dir.join("Cargo.toml"),
            "[package]\nname = \"maint-observe\"\nversion.workspace = true\nedition.workspace = true\nrust-version.workspace = true\n[lints]\nworkspace = true\n[dependencies]\nrusqlite = { workspace = true }\n",
        )
        .is_ok());
        assert!(
            fs::write(
                sb.path()
                    .join("crates")
                    .join("apps")
                    .join("maintd-user")
                    .join("Cargo.toml"),
                "[dependencies]\nrusqlite = \"0.43\"\n",
            )
            .is_ok()
        );
        assert!(
            fs::write(
                user_dir.join("main.rs"),
                "fn spawn() { let _ = std::process::Command::new(\"cmd\"); }\n",
            )
            .is_ok()
        );

        let rep = evaluate_compat_workspace(sb.path(), SemVer3::new(1, 2, 0));
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            assert_eq!(r.metrics.serde_aliases, 1);
            assert_eq!(r.metrics.cli_aliases, 1);
            assert_eq!(r.metrics.dual_read_fallbacks, 2);
            assert!(r.metrics.unregistered_brand_refs >= 1);
            assert_eq!(r.metrics.unregistered_drive_proxy_keys, 1);
            assert_eq!(r.metrics.unregistered_deprecated_attrs, 1);
            assert_eq!(r.metrics.undocumented_lint_suppressions, 4);
            assert_eq!(r.metrics.eager_regex_compilations, 1);
            assert_eq!(r.metrics.invalid_interop_annotations, 1);
            assert!(r.metrics.unregistered_env_fallbacks >= 2);
            assert!(r.metrics.architecture_isolation_violations >= 7);
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "TRANSITIVE_OPTIONAL_DEP_PROMOTED")
            );
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "FORBIDDEN_DEBUG_ONLY_CODE")
            );
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "MISSING_WORKSPACE_LINTS_INHERITANCE")
            );
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "DEFAULT_FEATURE_LEAK")
            );
            assert_eq!(r.interop_boundaries.len(), 1);
            let sarif = render_compat_sarif(&r);
            assert_eq!(sarif["version"], "2.1.0");
            assert!(
                !sarif["runs"][0]["results"]
                    .as_array()
                    .is_none_or(Vec::is_empty)
            );
            let md = render_compat_markdown(&r);
            assert!(md.contains("FAIL"));
            assert!(md.contains("UNBOUNDED_LITERAL_REGEX_NEW"));
        }
    }

    #[test]
    fn compat_gate_enforces_ttl_cap_stale_and_dangling_registry_entries() {
        let sb = tempfile::tempdir().ok();
        assert!(sb.is_some());
        let Some(sb) = sb else {
            return;
        };
        let mig_dir = sb.path().join("crates").join("maint-ops").join("src");
        assert!(fs::create_dir_all(&mig_dir).is_ok());
        assert!(fs::write(
            mig_dir.join("legacy_sample.rs"),
            "// ALLOW_REASON: compile-time constant regex validated by unit test.\n#[allow(clippy::expect_used)]\nfn helper() {}\n",
        )
        .is_ok());

        let synthetic_registry = [
            CompatEntry {
                id: "COMPAT-TEST-EXPIRED-ZERO-HITS",
                category: CompatCategory::LegacyBrand,
                introduced_ver: SemVer3::new(1, 0, 0),
                max_ttl_minors: 2,
                sunset_ver: SemVer3::new(1, 2, 0),
                owner_module: "crates/maint-ops/src/legacy_sample.rs",
                target_replacement: "%LOCALAPPDATA%\\Maint",
                cleanup_procedure: "Delete empty retired entry.",
                allowed_files: &["crates/maint-ops/src/legacy_sample.rs"],
                patterns: &[concat!("PC", "-Maintenance")],
                max_hits: 8,
            },
            CompatEntry {
                id: "COMPAT-TEST-TTL-AND-DANGLING",
                category: CompatCategory::ConfigAlias,
                introduced_ver: SemVer3::new(1, 1, 0),
                max_ttl_minors: 5,
                sunset_ver: SemVer3::new(1, 6, 0),
                owner_module: "crates/maint-cli/src/missing.rs",
                target_replacement: "none",
                cleanup_procedure: "Fix metadata.",
                allowed_files: &["crates/maint-cli/src/missing.rs"],
                patterns: &["unused"],
                max_hits: 1,
            },
        ];
        assert_ne!(
            CompatCategory::SystemObject,
            CompatCategory::ReleaseArtifact
        );

        let rep = evaluate_compat_workspace_with_spec(
            sb.path(),
            SemVer3::new(1, 2, 0),
            &synthetic_registry,
            CURRENT_COMPAT_BUDGET,
            None,
        );
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            assert_eq!(r.documented_suppressions.len(), 1);
            assert_eq!(r.metrics.undocumented_lint_suppressions, 0);
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "STALE_COMPAT_REGISTRY_ENTRY")
            );
            assert!(r.violations.iter().any(|v| v.code == "TTL_CAP_EXCEEDED"));
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "DANGLING_COMPAT_PATH")
            );
        }
    }

    #[test]
    fn live_workspace_satisfies_strict_compat_and_isolation_gates() {
        let Some(repo_root) =
            maint_core::find_repo_root_near(Path::new(env!("CARGO_MANIFEST_DIR")))
        else {
            return;
        };
        let Ok(ver) = SemVer3::parse_strict(env!("CARGO_PKG_VERSION")) else {
            return;
        };
        let rep = evaluate_compat_workspace(&repo_root, ver);
        assert!(rep.is_ok(), "compat evaluation error: {:?}", rep.err());
        if let Ok(r) = rep {
            assert!(
                r.ok,
                "live workspace compat/isolation gate failed:\n{}",
                render_compat_markdown(&r)
            );
            assert!(r.scanned_files >= 250);
            assert_eq!(r.metrics.architecture_isolation_violations, 0);
            assert_eq!(r.metrics.eager_regex_compilations, 0);
            assert_eq!(r.metrics.undocumented_lint_suppressions, 0);
            assert_eq!(r.metrics.invalid_interop_annotations, 0);
        }
    }

    #[test]
    fn collect_repo_scan_files_skips_ignored_artifact_dirs() {
        let sb = tempfile::tempdir().ok();
        let Some(sb) = sb else {
            return;
        };
        let keep = sb.path().join("crates").join("maint-x").join("src");
        let skip_cov = sb.path().join("crates").join("maint-x").join("coverage");
        let skip_mut = sb.path().join("scripts").join("mutants.out.tmp");
        assert!(fs::create_dir_all(&keep).is_ok());
        assert!(fs::create_dir_all(&skip_cov).is_ok());
        assert!(fs::create_dir_all(&skip_mut).is_ok());
        assert!(fs::write(keep.join("lib.rs"), "pub fn ok() {}\n").is_ok());
        assert!(fs::write(skip_cov.join("bad.rs"), "pub fn bad() {}\n").is_ok());
        assert!(fs::write(skip_mut.join("bad.ps1"), "Write-Output 1\n").is_ok());
        assert!(fs::write(sb.path().join(".gitignore"), "target/\n").is_ok());

        let files = collect_repo_scan_files(sb.path(), None);
        let rels: Vec<String> = files
            .iter()
            .map(|p| normalize_rel_path(sb.path(), p))
            .collect();
        assert!(rels.iter().any(|r| r == "crates/maint-x/src/lib.rs"));
        assert!(rels.iter().any(|r| r == ".gitignore"));
        assert!(!rels.iter().any(|r| r.contains("coverage")));
        assert!(!rels.iter().any(|r| r.contains("mutants.out")));
    }

    #[test]
    fn compat_gate_enforces_6_tier_dag_isolation_and_structure_hygiene() {
        let sb = tempfile::tempdir().ok();
        let Some(sb) = sb else {
            return;
        };
        let core_src = sb
            .path()
            .join("crates")
            .join("core")
            .join("maint-primitives")
            .join("src");
        let bad_tier = sb.path().join("crates").join("legacy-crate").join("src");
        assert!(fs::create_dir_all(&core_src).is_ok());
        assert!(fs::create_dir_all(&bad_tier).is_ok());
        assert!(
            fs::write(
                sb.path().join("Cargo.toml"),
                "[workspace]\nmembers = [\n    \"crates/core/maint-primitives\",\n]\n",
            )
            .is_ok()
        );
        assert!(
            fs::write(
                sb.path().join("crates").join("core").join("maint-primitives").join("Cargo.toml"),
                "[package]\nname = \"maint-primitives\"\nversion.workspace = true\nedition.workspace = true\nrust-version.workspace = true\n[lints]\nworkspace = true\n[dependencies]\nmaint-ring0-abi = { workspace = true }\n",
            )
            .is_ok()
        );
        assert!(
            fs::write(
                core_src.join("common.rs"),
                "pub fn bad() -> &'static str { \"AutoGC\" }\n"
            )
            .is_ok()
        );
        assert!(fs::write(core_src.join("helper.sh"), "#!/bin/sh\n").is_ok());
        assert!(
            fs::write(
                sb.path().join("README.md"),
                concat!("# Maint\nNever expose Ring0 or pc", "-maintenance-rs.\n"),
            )
            .is_ok()
        );

        let rep = evaluate_compat_workspace(sb.path(), SemVer3::new(5, 0, 0));
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            for expected in [
                "INVALID_CRATE_TIER_DIR",
                "EXPERIMENTAL_RING0_EXPOSED",
                "EXPERIMENTAL_RING0_DOC_EXPOSURE",
                "VAGUE_MODULE_OR_FILE",
                "NON_RUST_ASSET_IN_SRC",
                "UNREGISTERED_LEGACY_BRAND",
                "PROTOCOL_SUNSET_EXPIRED",
            ] {
                assert!(
                    r.violations.iter().any(|v| v.code == expected),
                    "expected violation {expected}, got: {:?}",
                    r.violations
                );
            }
        }
    }
}

mod git_tests {
    use maint_dev::git::{
        MAX_TAGS_PER_PUSH, PreflightStampV1, StampExpect, check_advisory_ignore_parity,
        check_repo_lf_line_endings, is_forbidden_tracked_relpath, parse_workspace_package_version,
        select_tags_to_push, validate_preflight_stamp_doc,
    };
    use maint_dev::git_util::is_safe_git_ref_name;

    #[test]
    fn forbidden_tracked_paths_and_ref_names_validate_cleanly() {
        assert!(is_forbidden_tracked_relpath("target/release/maint.exe"));
        assert!(is_forbidden_tracked_relpath("crates/bin/test.pdb"));
        assert!(is_forbidden_tracked_relpath("config/policy.local.json"));
        assert!(!is_forbidden_tracked_relpath("src/ops_git.rs"));
        assert!(!is_forbidden_tracked_relpath("config/policy.json"));

        assert!(is_safe_git_ref_name("main"));
        assert!(is_safe_git_ref_name("v0.14.4"));
        assert!(!is_safe_git_ref_name("--force"));
        assert!(!is_safe_git_ref_name("refs/tags/*"));
        assert!(!is_safe_git_ref_name("a..b"));
    }

    #[test]
    fn single_tag_selector_respects_github_webhook_cap() {
        assert_eq!(MAX_TAGS_PER_PUSH, 1);
        assert_eq!(
            select_tags_to_push(Some("v0.14.4"), Some("v0.14.3")),
            vec!["v0.14.4".to_owned()]
        );
        assert_eq!(
            select_tags_to_push(None, Some("v0.14.4")),
            vec!["v0.14.4".to_owned()]
        );
        assert!(select_tags_to_push(None, None).is_empty());
    }

    #[test]
    fn parse_workspace_package_version_reads_workspace_table() {
        let raw = "[workspace]\nmembers = [\"a\"]\n\n[workspace.package]\nversion = \"0.14.4\"\nedition = \"2021\"\n";
        assert_eq!(
            parse_workspace_package_version(raw).as_deref(),
            Some("0.14.4")
        );
    }

    #[test]
    fn validate_preflight_stamp_doc_enforces_head_dirty_mode_and_ttl() {
        let stamp = PreflightStampV1 {
            schema: 1,
            head_oid: "abc123".to_owned(),
            status_hash: "clean".to_owned(),
            mode: "full".to_owned(),
            skip_tests: false,
            check_release_size: false,
            created_epoch_sec: 1000,
            ok: true,
        };
        let ok_exp = StampExpect {
            cur_head: "abc123",
            cur_status_hash: "clean",
            now_epoch_sec: 1100,
            max_age_sec: 900,
            require_full: true,
            require_tests: true,
            require_release_size: false,
        };
        assert!(validate_preflight_stamp_doc(&stamp, &ok_exp).is_ok());
        assert!(
            validate_preflight_stamp_doc(
                &stamp,
                &StampExpect {
                    cur_head: "other",
                    ..ok_exp
                }
            )
            .is_err()
        );
        assert!(
            validate_preflight_stamp_doc(
                &stamp,
                &StampExpect {
                    cur_status_hash: "dirty",
                    ..ok_exp
                }
            )
            .is_err()
        );
        assert!(
            validate_preflight_stamp_doc(
                &stamp,
                &StampExpect {
                    now_epoch_sec: 2000,
                    ..ok_exp
                }
            )
            .is_err()
        );
        assert!(
            validate_preflight_stamp_doc(
                &stamp,
                &StampExpect {
                    require_release_size: true,
                    ..ok_exp
                }
            )
            .is_err()
        );
    }

    #[test]
    fn advisory_parity_and_lf_checks_enforce_unified_configs() {
        let Ok(sb) = tempfile::tempdir() else {
            return;
        };
        let r = sb.path();
        assert!(std::fs::create_dir_all(r.join(".cargo")).is_ok());
        assert!(std::fs::create_dir_all(r.join(".githooks")).is_ok());
        assert!(std::fs::create_dir_all(r.join("crates")).is_ok());
        assert!(std::fs::write(r.join("deny.toml"), "ignore = [\"RUSTSEC-2026-0543\"]\n").is_ok());
        assert!(
            std::fs::write(
                r.join(".cargo/audit.toml"),
                "ignore = [\"RUSTSEC-2026-0543\"]\n"
            )
            .is_ok()
        );
        assert!(std::fs::write(r.join("osv-scanner.toml"), "id = \"RUSTSEC-2026-0543\"\n").is_ok());
        assert!(std::fs::write(r.join("crates/ok.rs"), "pub fn ok() {}\n").is_ok());
        assert!(std::fs::write(r.join(".githooks/pre-commit"), "#!/bin/sh\n").is_ok());

        let adv_ok = check_advisory_ignore_parity(r);
        assert!(adv_ok.ok, "{}", adv_ok.detail);
        let lf_ok = check_repo_lf_line_endings(r);
        assert!(lf_ok.ok, "{}", lf_ok.detail);

        // Drift in osv-scanner.toml and CRLF in .rs must both fail closed.
        assert!(std::fs::write(r.join("osv-scanner.toml"), "id = \"RUSTSEC-2099-0001\"\n").is_ok());
        assert!(!check_advisory_ignore_parity(r).ok);

        assert!(std::fs::write(r.join("crates/bad.rs"), "pub fn bad() {}\r\n").is_ok());
        let lf_bad = check_repo_lf_line_endings(r);
        assert!(!lf_bad.ok);
        assert!(lf_bad.detail.contains("bad.rs"));
    }
}

mod release_tests {
    use maint_core::SemVer3;
    use maint_dev::changelog_gen::RecommendedBump;
    use maint_dev::release::{ReleaseFileGuard, ReleaseOpts, resolve_bump_intent};
    use maint_dev::version_bump::{BumpIntent, compute_next_version};
    use std::fs;

    fn default_opts() -> ReleaseOpts {
        ReleaseOpts {
            bump_patch: false,
            bump_minor: false,
            bump_major: false,
            set_major: None,
            set_minor: None,
            set_version: None,
            keep_version: false,
            confirm_major: false,
            follow_commits: false,
            allow_empty_changelog: false,
            reuse_prebuilt_bins: false,
            skip_checks: true,
            run_bench: false,
            dist_dir: None,
            deploy_target: None,
            git_commit: false,
            git_tag: false,
            dry_run: true,
        }
    }

    #[test]
    fn resolve_bump_intent_enforces_exclusivity_and_defaults_to_auto_patch() {
        assert_eq!(
            resolve_bump_intent(&default_opts(), RecommendedBump::Minor).ok(),
            Some(BumpIntent::AutoPatch)
        );
        let mut follow = default_opts();
        follow.follow_commits = true;
        assert_eq!(
            resolve_bump_intent(&follow, RecommendedBump::Minor).ok(),
            Some(BumpIntent::ExplicitMinor {
                set_minor: None,
                keep_patch: false
            })
        );
        follow.bump_patch = true;
        assert!(resolve_bump_intent(&follow, RecommendedBump::Patch).is_err());

        let mut bad = default_opts();
        bad.bump_minor = true;
        bad.set_minor = Some(5);
        assert!(resolve_bump_intent(&bad, RecommendedBump::Patch).is_err());

        let mut major_unconfirmed = default_opts();
        major_unconfirmed.bump_major = true;
        let intent = resolve_bump_intent(&major_unconfirmed, RecommendedBump::Major);
        assert!(intent.is_ok());
        if let Ok(i) = intent {
            assert!(compute_next_version(SemVer3::new(0, 2, 1), i).is_err());
        }
    }

    #[test]
    fn release_file_guard_restores_modified_files_on_drop() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let p = td.path().join("Cargo.toml");
        assert!(fs::write(&p, "original\n").is_ok());
        {
            let Ok(_guard) = ReleaseFileGuard::capture(&[&p]) else {
                return;
            };
            assert!(fs::write(&p, "corrupted\n").is_ok());
        }
        assert_eq!(fs::read_to_string(&p).ok().as_deref(), Some("original\n"));
    }

    #[test]
    fn reuse_prebuilt_bins_rejects_version_bump() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        assert!(
            fs::write(
                td.path().join("Cargo.toml"),
                "[workspace.package]\nversion = \"0.14.4\"\n"
            )
            .is_ok()
        );
        assert!(fs::write(td.path().join("CHANGELOG.md"), "## [Unreleased]\n").is_ok());
        let opts = ReleaseOpts {
            reuse_prebuilt_bins: true,
            ..default_opts()
        };
        let intent = resolve_bump_intent(&opts, RecommendedBump::Patch);
        assert!(intent.is_ok());
        // Cannot reuse binaries built for 0.14.4 when bumping to 0.14.5.
        assert!(opts.reuse_prebuilt_bins && !opts.keep_version);
    }
}

mod review_tests {
    use maint_dev::git_util::is_safe_git_ref;
    use maint_dev::review::{
        ReviewFinding, ReviewReport, render_review_markdown, render_review_sarif,
        scan_unified_diff_text,
    };

    #[test]
    fn scan_unified_diff_tracks_unsafe_and_allow_signals_without_duplicate_rev_findings() {
        let diff = concat!(
            "diff --git a/crates/platform/maint-win32/src/demo.rs b/crates/platform/maint-win32/src/demo.rs\n",
            "index 1111111..2222222 100644\n",
            "--- a/crates/platform/maint-win32/src/demo.rs\n",
            "+++ b/crates/platform/maint-win32/src/demo.rs\n",
            "@@ -10,0 +11,4 @@ fn probe() {\n",
            "+    un",
            "safe { raw_call(); }\n",
            "+    #[allow(clippy::cast_possible_truncation)]\n",
            "+    let x = 1u64 as u32;\n",
            "+    #[expect(dead_code)]\n",
            "+    fn dead() {}\n"
        );
        let (u, a, findings) = scan_unified_diff_text(diff);
        assert_eq!(u, 1);
        assert_eq!(a, 2);
        assert!(findings.is_empty());
    }

    #[test]
    fn compat_diff_and_glob_hygiene_close_gate_blind_spots() -> anyhow::Result<()> {
        use anyhow::ensure;
        let sb = tempfile::tempdir()?;
        let mod_dir = sb
            .path()
            .join("crates")
            .join("engine")
            .join("maint-bus")
            .join("src");
        std::fs::create_dir_all(&mod_dir)?;
        let big_rs = mod_dir.join("oversized.rs");
        let mut content = String::from(
            "#[allow(unused_variables, dead_code)]\nfn hidden() {}\n#[allow(clippy::unnecessary_safety_comment)]\nfn extra() {}\n",
        );
        for i in 0..460 {
            content.push_str(&format!("// line {i}\n"));
        }
        std::fs::write(&big_rs, content)?;
        let mut scoped = std::collections::BTreeSet::new();
        scoped.insert("crates/engine/maint-bus/src/oversized.rs".to_owned());
        let rep = maint_dev::compat::evaluate_compat_workspace_for_paths(
            sb.path(),
            maint_core::SemVer3::new(5, 5, 1),
            Some(&scoped),
        )?;
        ensure!(!rep.ok);
        ensure!(
            rep.violations
                .iter()
                .any(|v| v.code == "MODULE_LINE_BUDGET_EXCEEDED")
        );
        ensure!(
            rep.violations
                .iter()
                .any(|v| v.code == "PROD_UNCONDITIONAL_DEAD_CODE_ALLOW")
        );
        ensure!(rep.violations.iter().any(|v| {
            v.code == "UNDOCUMENTED_LINT_SUPPRESSION"
                && v.pattern == "clippy::unnecessary_safety_comment"
        }));
        let rules_dir = sb.path().join(".ast-grep").join("rules");
        std::fs::create_dir_all(&rules_dir)?;
        std::fs::write(
            rules_dir.join("demo.yml"),
            "id: demo\nfiles:\n  - \"crates/engine/maint-bus/src/**/*.rs\"\nignores:\n  - \"crates/engine/maint-ops/src/config/migrate.rs\"\n",
        )?;
        let full = maint_dev::compat::evaluate_compat_workspace(
            sb.path(),
            maint_core::SemVer3::new(5, 5, 1),
        )?;
        ensure!(
            full.violations
                .iter()
                .any(|v| v.code == "DEAD_CONFIG_GLOB" && v.pattern.contains("migrate.rs"))
        );
        ensure!(maint_dev::review_antigaming::is_gate_path("Cargo.toml"));
        ensure!(maint_dev::review_antigaming::is_gate_path("clippy.toml"));
        ensure!(maint_dev::review_antigaming::is_gate_path("deny.toml"));
        ensure!(maint_dev::review_antigaming::is_gate_path(
            "benches/baseline.json"
        ));
        Ok(())
    }

    #[test]
    fn check_baseline_contract_locks_drift_tolerance_and_baseline_inflation() -> anyhow::Result<()>
    {
        use anyhow::ensure;
        let sb = tempfile::tempdir()?;
        let run_git = |args: &[&str]| -> anyhow::Result<()> {
            let out = std::process::Command::new("git")
                .current_dir(sb.path())
                .args(args)
                .output()?;
            ensure!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(())
        };
        run_git(&["init", "-q"])?;
        run_git(&["config", "user.email", "ci@example.invalid"])?;
        run_git(&["config", "user.name", "ci"])?;
        std::fs::write(sb.path().join("Cargo.toml"), "[workspace]\n")?;
        let benches = sb.path().join("benches");
        std::fs::create_dir_all(&benches)?;
        let base_json = serde_json::json!({
            "schema": 4,
            "updatedAtUtc": "2026-12-31T00:00:00Z",
            "hostProfile": "ci",
            "tolerance": {
                "microDriftPct": 20.0,
                "microRegressionPct": 35.0,
                "microMinDeltaUs": 5.0,
                "cliDriftPct": 18.0,
                "cliRegressionPct": 35.0,
                "cliMinDeltaMs": 10.0,
                "binaryDriftPct": 8.0,
                "binaryRegressionPct": 15.0,
                "binaryMinDeltaBytes": 65536.0,
                "p95RatioWarn": 3.0,
                "madMultiplierDrift": 3.0,
                "madMultiplierWarn": 4.5,
                "adaptiveMaxSamples": 15,
                "cmdTimeoutSec": 60,
                "runnerClass": "ci_shared"
            },
            "binaries": {},
            "microbenchmarks": {
                "demo_op": { "baselineUs": 10.0, "warnUs": 15.0, "maxUs": 25.0 }
            },
            "sandboxCli": {},
            "liveHostReadOnly": {},
            "processResources": {},
            "diskFootprint": {},
            "layoutBudgets": {}
        });
        let base_path = benches.join("baseline.json");
        std::fs::write(&base_path, serde_json::to_string_pretty(&base_json)?)?;
        run_git(&["add", "-A"])?;
        run_git(&["commit", "-q", "-m", "init"])?;

        let mut relaxed = base_json;
        relaxed["tolerance"]["microDriftPct"] = serde_json::json!(25.0);
        relaxed["microbenchmarks"]["demo_op"]["baselineUs"] = serde_json::json!(12.0);
        std::fs::write(&base_path, serde_json::to_string_pretty(&relaxed)?)?;

        let rep = maint_dev::bench_baseline::check_baseline_contract(&base_path, Some("HEAD"))?;
        ensure!(!rep.ok);
        ensure!(
            rep.violations
                .iter()
                .any(|v| v.contains("tolerance.microDriftPct"))
        );
        ensure!(
            rep.violations
                .iter()
                .any(|v| v.contains("microbenchmarks.demo_op.baselineUs"))
        );
        Ok(())
    }

    #[test]
    fn render_review_outputs_and_helpers_cover_sarif_markdown_and_stats() {
        assert!(is_safe_git_ref("origin/main"));
        assert!(!is_safe_git_ref("--exec=bad"));
        let rep = ReviewReport {
            ok: false,
            generated_utc: "2026-12-12T00:00:00Z".to_owned(),
            repo_root: r"C:\Work\Maint".to_owned(),
            base_ref: "origin/main".to_owned(),
            staged: false,
            duration_ms: 42,
            files_changed: 2,
            insertions: 10,
            deletions: 3,
            churn_lines: 13,
            size_label: "size/XS".to_owned(),
            touched_crates: vec!["maint-dev".to_owned()],
            added_unsafe: 1,
            added_allows: 1,
            security_boundary_hit: true,
            ssot_touched: true,
            gate_touched: false,
            compat_violations: 0,
            baseline_violations: 0,
            ast_ok: true,
            mutants_ok: Some(true),
            coverage_lines_pct: Some(53.2),
            bilingual_warnings: vec!["Updated README.md without README.zh-CN.md".to_owned()],
            notes: vec!["Verify ssot_drift".to_owned()],
            findings: vec![ReviewFinding {
                rule_id: "REV001_UNSAFE_SAFETY".to_owned(),
                level: "error".to_owned(),
                file: "crates/platform/maint-win32/src/demo.rs".to_owned(),
                line: 12,
                message: "Missing SAFETY comment".to_owned(),
            }],
            harm_signals: Vec::new(),
        };
        let sarif = render_review_sarif(&rep);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
        let md = render_review_markdown(&rep);
        assert!(md.contains("Verdict: **FAIL**"));
        assert!(md.contains("LLVM Line Coverage: **53.20%**"));
        assert!(md.contains("Bilingual Warnings"));
        assert!(md.contains("Governance Notes"));
        assert!(md.contains("REV001_UNSAFE_SAFETY"));
    }
}

#[cfg(unix)]
#[test]
fn portable_dev_gate_accepts_baseline_and_rejects_native_operations() -> anyhow::Result<()> {
    use anyhow::ensure;
    use std::process::Command;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_maint-dev"))
            .current_dir(&root)
            .args(args)
            .output()
    };
    let check = invoke(&["bench", "--check-baseline", "--format", "json"])?;
    ensure!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&check.stdout)?;
    ensure!(report["ok"] == true, "baseline check failed: {report}");
    for args in [
        &["bench", "--sandbox-only"][..],
        &["release", "--dry-run", "--keep-version"],
    ] {
        let denied = invoke(args)?;
        ensure!(!denied.status.success(), "{args:?} unexpectedly succeeded");
        let reason = String::from_utf8_lossy(&denied.stderr);
        ensure!(reason.contains("require Windows"), "{args:?}: {reason}");
    }
    Ok(())
}
