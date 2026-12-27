//! External unit tests migrated from `changelog_core`, `changelog_gen`, `version_bump`, and `hotspot/size_map`.

use maint_core::SemVer3;
use maint_dev::changelog_core::{
    RELEASE_PLACEHOLDER_MARKER, extract_version_section, lint_bilingual_changelogs,
    lint_changelog_text, validate_changelog_doc_inner,
};
use maint_dev::changelog_gen::{
    ChangeImpactTier, RecommendedBump, classify_bump_from_commits_and_diff,
    compose_release_body_with_diff, parse_commits_for_changelog, parse_git_log_records,
    recommend_bump_from_commits, render_commits_markdown, render_commits_markdown_localized,
    summarize_commit_categories, validate_commit_message,
};
use maint_dev::hotspot::size_map::{
    PeSectionRow, parse_cargo_llvm_lines, parse_lld_gnu_map, parse_llvm_size_sections,
};
use maint_dev::release_report::{AreaChangeStat, ReleaseChangeSummary};
use maint_dev::version_bump::{
    BumpIntent, compute_next_version, read_workspace_version, stamp_changelog_release,
    write_workspace_version_atomic,
};

#[test]
fn lint_changelogs_and_jargon_work_cleanly() {
    let good = "# Changelog\n\n## [Unreleased]\n\n## [0.2.2] - 2026-12-01\n\n### Added\n- Great feature\n\n## [0.2.1] - 2026-12-01\n\n### Changed\n- Kernel refactor\n";
    let rep = lint_changelog_text(good, Some(SemVer3::new(0, 2, 2)));
    assert!(rep.ok, "unexpected lint errors: {:?}", rep.errors);

    let dup_hdr = "# Changelog\n\n## [Unreleased]\n\n## [0.2.2] - 2026-12-01\n\n### Added\n- A\n\n### Added\n- B\n";
    let dup_rep = lint_changelog_text(dup_hdr, Some(SemVer3::new(0, 2, 2)));
    assert!(!dup_rep.ok);
    assert!(
        dup_rep
            .errors
            .iter()
            .any(|e| e.contains("duplicate category heading"))
    );

    let zh_good = "# 更新日志（Changelog）\n\n## [Unreleased]\n\n## [0.2.2] - 2026-12-01\n\n### 新增能力（Added）\n- A\n\n## [0.2.1] - 2026-12-01\n\n### 架构与变更（Changed）\n- B\n";
    let bi_ok = lint_bilingual_changelogs(good, zh_good, Some(SemVer3::new(0, 2, 2)));
    assert!(bi_ok.ok, "unexpected bilingual errors: {:?}", bi_ok.errors);
    assert_eq!(bi_ok.zh_ok, Some(true));

    let zh_missing = "# 更新日志（Changelog）\n\n## [Unreleased]\n\n## [0.2.2] - 2026-12-01\n\n### 新增能力（Added）\n- A\n";
    let bi_miss = lint_bilingual_changelogs(good, zh_missing, Some(SemVer3::new(0, 2, 2)));
    assert!(!bi_miss.ok);
    assert_eq!(bi_miss.zh_missing_versions, vec!["0.2.1".to_owned()]);

    let bad_placeholder = "# Changelog\n\n## [Unreleased]\n\n## [0.2.1] - 2026-12-01\n\n- Automated release package `v0.2.1`.\n";
    let bad_rep = lint_changelog_text(bad_placeholder, None);
    assert!(!bad_rep.ok);
    assert!(
        bad_rep
            .errors
            .iter()
            .any(|e| e.contains(RELEASE_PLACEHOLDER_MARKER))
    );

    let bad_jargon = "# Changelog\n\n## [Unreleased]\n\n### Added\n- Phase 3 cleanup\n\n## [0.2.1] - 2026-12-01\n\n### Changed\n- Stage 12 work\n";
    let bad_jargon_rep = lint_changelog_text(bad_jargon, None);
    assert!(!bad_jargon_rep.ok);
    assert!(bad_jargon_rep.errors.iter().any(|e| e.contains("Phase 3")));
    assert!(bad_jargon_rep.errors.iter().any(|e| e.contains("Stage 12")));

    let zh_bad_jargon = "# 更新日志（Changelog）\n\n## [Unreleased]\n\n## [0.2.1] - 2026-12-01\n\n### 架构与变更（Changed）\n- 零外挂第一阶段收敛\n";
    let zh_jargon_rep = validate_changelog_doc_inner(zh_bad_jargon, true, None);
    assert!(!zh_jargon_rep.ok);
    assert!(zh_jargon_rep.errors.iter().any(|e| e.contains("零外挂")));
    assert!(zh_jargon_rep.errors.iter().any(|e| e.contains("第一阶段")));

    let sec = extract_version_section(good, SemVer3::new(0, 2, 2));
    assert!(sec.is_some_and(|s| s.contains("### Added") && !s.contains("[0.2.1]")));
}

#[test]
fn auto_patch_increments_unbounded() {
    let v999 = SemVer3::new(0, 2, 999);
    assert_eq!(
        compute_next_version(v999, BumpIntent::AutoPatch).ok(),
        Some(SemVer3::new(0, 2, 1000))
    );
}

#[test]
fn bump_intent_enforces_explicit_major_and_minor_guards() {
    let cur = SemVer3::new(0, 2, 17);
    assert!(
        compute_next_version(
            cur,
            BumpIntent::ExplicitMajor {
                set_major: None,
                set_minor: None,
                confirm_major: false
            }
        )
        .is_err()
    );
    assert!(
        compute_next_version(
            cur,
            BumpIntent::Exact {
                target: SemVer3::new(1, 0, 0),
                confirm_major: false
            }
        )
        .is_err()
    );
    assert_eq!(
        compute_next_version(
            cur,
            BumpIntent::ExplicitMajor {
                set_major: None,
                set_minor: None,
                confirm_major: true
            }
        )
        .ok(),
        Some(SemVer3::new(1, 0, 0))
    );
    assert_eq!(
        compute_next_version(
            cur,
            BumpIntent::ExplicitMinor {
                set_minor: None,
                keep_patch: false
            }
        )
        .ok(),
        Some(SemVer3::new(0, 3, 0))
    );
    assert!(
        compute_next_version(
            cur,
            BumpIntent::ExplicitMinor {
                set_minor: Some(1),
                keep_patch: false
            }
        )
        .is_err()
    );
}

#[test]
fn workspace_toml_and_changelog_round_trip_cleanly() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let toml_p = td.path().join("Cargo.toml");
    let raw_toml = "[workspace]\nmembers = [\"crates/maint-core\"]\n\n[workspace.package]\nversion = \"0.1.9\" # comment\nedition = \"2021\"\n";
    assert!(std::fs::write(&toml_p, raw_toml).is_ok());
    assert_eq!(
        read_workspace_version(&toml_p).ok(),
        Some(SemVer3::new(0, 1, 9))
    );
    assert!(write_workspace_version_atomic(&toml_p, SemVer3::new(0, 2, 0)).is_ok());
    assert_eq!(
        read_workspace_version(&toml_p).ok(),
        Some(SemVer3::new(0, 2, 0))
    );
    let updated = std::fs::read_to_string(&toml_p).unwrap_or_default();
    assert!(updated.contains("# comment"));
    assert!(updated.contains("version = \"0.2.0\""));

    let cl_p = td.path().join("CHANGELOG.md");
    assert!(std::fs::write(
        &cl_p,
        "# Changelog\n\n## [Unreleased]\n\n- Added feature X\n\n## [0.1.0] - 2026-11-30\n\n- Init\n"
    )
    .is_ok());
    assert_eq!(
        stamp_changelog_release(&cl_p, SemVer3::new(0, 2, 0), "2026-12-01").ok(),
        Some(true)
    );
    assert_eq!(
        stamp_changelog_release(&cl_p, SemVer3::new(0, 2, 0), "2026-12-01").ok(),
        Some(false)
    );
    let cl_out = std::fs::read_to_string(&cl_p).unwrap_or_default();
    assert!(cl_out.contains("## [Unreleased]"));
    assert!(cl_out.contains("## [0.2.0] - 2026-12-01"));
    assert!(cl_out.contains("- Added feature X"));
}

#[test]
fn parses_llvm_size_sections_cleanly() {
    let sample = "target\\release\\maint.exe  :\nsection        size         addr\n.text       8117376   5368713216\n.rdata       794296   5376901120\nTotal       9381348\n";
    let rows = parse_llvm_size_sections(sample);
    assert_eq!(
        rows,
        vec![
            PeSectionRow {
                name: ".text".to_owned(),
                size_bytes: 8_117_376
            },
            PeSectionRow {
                name: ".rdata".to_owned(),
                size_bytes: 794_296
            },
        ]
    );
}

#[test]
fn parses_lld_gnu_map_crates_and_symbols() {
    let map = concat!(
        "Linker script and memory map\n",
        ".text           0x0000000140001000   0x1000\n",
        " .text          0x0000000140001000      0x600 R:/cargo-build/out/maint.maint_core-abc12345.maint_core.1-cgu.0.rcgu.o\n",
        "                0x0000000140001000                maint_core::hot_fn\n",
        " .text          0x0000000140001600      0xa00 R:/cargo-build/out/maint.serde_json-def45678.serde_json.1-cgu.0.rcgu.o\n",
        "                0x0000000140001600                serde_json::de::from_str\n",
    );
    let summary = parse_lld_gnu_map(map, 10);
    assert_eq!(summary.total_mapped_bytes, 0x600 + 0xa00);
    assert_eq!(summary.top_crates[0].crate_name, "serde_json");
    assert_eq!(summary.top_crates[0].bytes, 0xa00);
    assert_eq!(summary.top_symbols[0].symbol, "serde_json::de::from_str");
    assert_eq!(summary.top_symbols[0].bytes, 0xa00);
}

#[test]
fn parses_cargo_llvm_lines_table() {
    let sample = "  Lines                 Copies               Function name\n\
                  -----                 ------               -------------\n\
                  79241                 1578                 (TOTAL)\n\
                   8107 (10.2%, 10.2%)     1 (0.1%,  0.1%)   maint_cli::dispatch_admin\n";
    let parsed = parse_cargo_llvm_lines(sample, 10);
    assert_eq!(parsed.total_lines, 79241);
    assert_eq!(parsed.total_copies, 1578);
    assert_eq!(parsed.top_functions[0].lines_pct, 10.2);
    assert_eq!(
        parsed.top_functions[0].function,
        "maint_cli::dispatch_admin"
    );
}

#[test]
fn conventional_commit_parser_and_recommender_handle_all_tiers() {
    assert!(
        validate_commit_message(
            "feat(cli): add changelog lint\n\n- Add strict header and body validation\nVerification: cargo test -p maint-dev (PASS)\n\n# comment"
        )
        .is_ok()
    );
    assert!(validate_commit_message("Merge pull request #12 from main").is_ok());
    assert!(validate_commit_message("update random stuff").is_err());
    assert!(validate_commit_message("unknown(core): oops").is_err());
    assert!(
        validate_commit_message(
            "feat(cli): ship Stage 30 runtime update\n\n- Ship runtime update\nVerification: cargo test (PASS)"
        )
        .is_err()
    );
    assert!(
        validate_commit_message(
            "fix(core): harden Phase 3 retention\n\n- Harden retention rules\nVerification: cargo test (PASS)"
        )
        .is_err()
    );
    assert!(
        validate_commit_message(
            "fix(core): use two-phase commit verification\n\n- Verify commit phase ordering\nVerification: cargo test (PASS)"
        )
        .is_ok()
    );
    assert!(validate_commit_message("feat(cli): missing body line").is_err());
    assert!(
        validate_commit_message(
            "sec(core): legacy alias rejected\n\n- Tighten rule\nVerification: cargo test (PASS)"
        )
        .is_err()
    );

    let raw = "aaaa1111\x1faaaa111\x1ffeat(analytics): add ReFS CoW dedup\x1f- Wire DeviceIoControl extent cloning\n- Add dry-run safety guard\nCo-authored-by: bot <bot@example.com>\x1f2026-12-01\x1e\
               bbbb2222\x1fbbbb222\x1ffix(win32): handle BOM\x1f\x1f2026-12-01\x1e\
               cccc3333\x1fcccc333\x1fchore(release): v0.2.1\x1f\x1f2026-12-01\x1e";
    let inputs = parse_git_log_records(raw);
    assert_eq!(inputs.len(), 3);
    let parsed = parse_commits_for_changelog(&inputs);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].details.len(), 2);
    assert_eq!(recommend_bump_from_commits(&parsed), RecommendedBump::Minor);

    let md = render_commits_markdown(&parsed, "");
    assert!(md.contains("### Added"));
    assert!(md.contains("add ReFS CoW dedup (`aaaa111`)"));
    assert!(md.contains("  - Wire DeviceIoControl extent cloning"));
    assert!(!md.contains("Co-authored-by"));
    assert!(md.contains("### Fixed"));
    assert!(md.contains("handle BOM (`bbbb222`)"));
    assert!(!md.contains("v0.2.1"));

    let dedup_md = render_commits_markdown(&parsed, "- hand-picked (`aaaa111`)");
    assert!(!dedup_md.contains("aaaa111"));
    assert!(dedup_md.contains("bbbb222"));

    let docs_only = ReleaseChangeSummary {
        commit_count: 1,
        files_changed: 2,
        insertions: 40,
        deletions: 10,
        areas: vec![AreaChangeStat {
            area: "docs".to_owned(),
            files: 2,
            insertions: 40,
            deletions: 10,
            sample_paths: vec!["README.md".to_owned()],
            all_paths: vec!["README.md".to_owned()],
        }],
        ..Default::default()
    };
    let cls_docs = classify_bump_from_commits_and_diff(&parsed, &docs_only);
    assert_eq!(cls_docs.impact_tier, ChangeImpactTier::Small);
    assert_eq!(cls_docs.recommended, RecommendedBump::Patch);

    let cross_crate = ReleaseChangeSummary {
        commit_count: 2,
        files_changed: 4,
        insertions: 320,
        deletions: 40,
        areas: vec![
            AreaChangeStat {
                area: "maint-core".to_owned(),
                files: 2,
                insertions: 200,
                deletions: 20,
                sample_paths: vec!["crates/domain/maint-core/src/config/policy.rs".to_owned()],
                all_paths: vec!["crates/domain/maint-core/src/config/policy.rs".to_owned()],
            },
            AreaChangeStat {
                area: "maint-observe".to_owned(),
                files: 1,
                insertions: 60,
                deletions: 10,
                sample_paths: vec!["crates/engine/maint-observe/src/discovery.rs".to_owned()],
                all_paths: vec!["crates/engine/maint-observe/src/discovery.rs".to_owned()],
            },
            AreaChangeStat {
                area: "maint-cli".to_owned(),
                files: 1,
                insertions: 60,
                deletions: 10,
                sample_paths: vec!["crates/apps/maint-cli/src/mcp_server.rs".to_owned()],
                all_paths: vec!["crates/apps/maint-cli/src/mcp_server.rs".to_owned()],
            },
        ],
        ..Default::default()
    };
    let cls_feat = classify_bump_from_commits_and_diff(&parsed, &cross_crate);
    assert_eq!(cls_feat.impact_tier, ChangeImpactTier::Medium);
    assert_eq!(cls_feat.recommended, RecommendedBump::Minor);

    let breaking = parse_git_log_records(
        "dddd4444\x1fdddd444\x1ffeat(core)!: drop v1 schema\x1f\x1f2026-12-01\x1e",
    );
    let br_parsed = parse_commits_for_changelog(&breaking);
    assert_eq!(
        recommend_bump_from_commits(&br_parsed),
        RecommendedBump::Major
    );
}

#[test]
fn semantic_categories_merge_dedup_and_diff_scope_synthesis_work() {
    let raw = "1111aaaa\x1f1111aaa\x1fsecurity(mcp): gate mutations\x1f\x1f2026-12-04\x1e\
               2222bbbb\x1f2222bbb\x1fdocs(repo): update zh-CN guide\x1f\x1f2026-12-04\x1e\
               3333cccc\x1f3333ccc\x1fci(release): fix sbom quoting\x1f\x1f2026-12-04\x1e";
    let inputs = parse_git_log_records(raw);
    let parsed = parse_commits_for_changelog(&inputs);
    assert_eq!(parsed.len(), 3);
    let counts = summarize_commit_categories(&parsed);
    assert_eq!(counts.security, 1);
    assert_eq!(counts.documentation, 1);
    assert_eq!(counts.ci_build, 1);

    let zh = render_commits_markdown_localized(&parsed, "", true);
    assert!(zh.contains("### 安全加固（Security）"));
    assert!(zh.contains("### 文档完善（Documentation）"));
    assert!(zh.contains("### 工程与流水线（CI & Build）"));

    let cl = "# Changelog\n\n## [Unreleased]\n\n### Security\n- Existing item (`9999zzz`)\n";
    let merged = compose_release_body_with_diff(cl, &parsed, None, false);
    assert!(merged.is_ok());
    if let Ok(body) = merged {
        assert_eq!(body.matches("### Security").count(), 1);
        assert!(body.contains("Existing item"));
        assert!(body.contains("gate mutations"));
    }

    let sparse_summary = ReleaseChangeSummary {
        commit_count: 3,
        files_changed: 5,
        insertions: 80,
        deletions: 20,
        areas: vec![AreaChangeStat {
            area: "maint-core".to_owned(),
            files: 5,
            insertions: 80,
            deletions: 20,
            sample_paths: vec!["crates/maint-core/src/changelog.rs".to_owned()],
            all_paths: Vec::new(),
        }],
        ..Default::default()
    };
    let empty_cl = "# Changelog\n\n## [Unreleased]\n";
    let synthesized =
        compose_release_body_with_diff(empty_cl, &parsed, Some(&sparse_summary), false);
    assert!(synthesized.is_ok());
    if let Ok(body) = synthesized {
        assert!(body.contains("Scope & Changed Modules (5 files"));
        assert!(body.contains("changelog.rs"));
    }
}
