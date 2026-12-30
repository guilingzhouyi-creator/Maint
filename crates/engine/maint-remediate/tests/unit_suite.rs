//! Migrated external unit/contract tests for `maint-remediate` (zero `#[cfg(test)]` in `src/`).

#[cfg(all(windows, feature = "full-scanners"))]
mod autogc_tests {
    use maint_core::config::AutoGcCfg;
    use maint_remediate::autogc::{
        AutoGcCandidate, AutoGcOpts, collect_redundant_incremental_sessions,
        evaluate_dev_watermark, executors, run_auto_gc,
    };
    use std::fs;

    #[test]
    fn watermark_thresholds_classify_green_yellow_red() {
        let cfg = AutoGcCfg {
            watermark_yellow_gb: 35.0,
            watermark_red_gb: 22.0,
            ..Default::default()
        };
        assert_eq!(evaluate_dev_watermark(Some(43.0), None, &cfg), "GREEN");
        assert_eq!(evaluate_dev_watermark(Some(28.0), None, &cfg), "YELLOW");
        assert_eq!(evaluate_dev_watermark(Some(19.5), None, &cfg), "RED");
        assert_eq!(evaluate_dev_watermark(None, None, &cfg), "GREEN");
    }

    #[test]
    fn cargo_buckets_budget_titles_neg_zero_and_lru_cap() {
        use maint_remediate::autogc::cargo_buckets_budget::{
            compute_total_budget_excess, format_cargo_sweep_title, normalize_zero,
        };
        let t1 = format_cargo_sweep_title("WinRust", "R:", r"2c\263618a02c675d");
        let t2 = format_cargo_sweep_title("WinRust", "R:", r"7b\d7c9309f256f7d");
        assert_ne!(t1, t2);
        assert!(t1.ends_with("#263618a0"));
        assert!(t2.ends_with("#d7c9309f"));

        assert_eq!(normalize_zero(-0.0).to_bits(), 0.0_f64.to_bits());
        assert_eq!(normalize_zero(1.25), 1.25);

        // 3 buckets each 4 GiB post-inc (12 GiB total), total cap = 6 GiB -> oldest unlocked loses 4,
        // middle locked is skipped, newest loses 2 GiB so remaining == 6 GiB.
        let gib = 1024 * 1024 * 1024_u64;
        let entries = [
            (0, 4 * gib, false, 100),
            (0, 4 * gib, true, 50),
            (0, 4 * gib, false, 200),
        ];
        let ex = compute_total_budget_excess(&entries, Some(6 * gib));
        assert_eq!(ex, vec![4 * gib, 0, 2 * gib]);
        assert_eq!(compute_total_budget_excess(&entries, None), vec![0, 0, 0]);
    }

    #[test]
    fn watermark_pct_mode_and_unified_red_fallback_behave_consistently() {
        let mut cfg = AutoGcCfg {
            watermark_red_gb: 0.0,
            ..Default::default()
        };
        // Default gb mode uses unified 20.0GB red fallback when unset (no 22.0GB split).
        assert_eq!(
            maint_remediate::autogc::evaluate_dev_watermark(Some(21.0), Some(200.0), &cfg),
            "YELLOW"
        );
        assert_eq!(
            maint_remediate::autogc::evaluate_dev_watermark(Some(19.0), Some(200.0), &cfg),
            "RED"
        );

        // Pct mode switches dynamically based on volume size.
        cfg.watermark_mode = "pct".to_owned();
        cfg.watermark_yellow_pct = 30.0;
        cfg.watermark_red_pct = 15.0;
        // 50 / 200 = 25% -> YELLOW (<30%, >=15%)
        assert_eq!(
            maint_remediate::autogc::evaluate_dev_watermark(Some(50.0), Some(200.0), &cfg),
            "YELLOW"
        );
        // 25 / 200 = 12.5% -> RED (<15%)
        assert_eq!(
            maint_remediate::autogc::evaluate_dev_watermark(Some(25.0), Some(200.0), &cfg),
            "RED"
        );
        // 80 / 200 = 40% -> GREEN
        assert_eq!(
            maint_remediate::autogc::evaluate_dev_watermark(Some(80.0), Some(200.0), &cfg),
            "GREEN"
        );

        // Monotonic cap & pct validation.
        cfg.watermark_red_pct = 40.0;
        assert!(cfg.validate().is_err());
        cfg.watermark_red_pct = 15.0;
        cfg.sccache_cap_red_gb = 9.0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn watched_data_drives_evaluate_thresholds_and_validate() {
        let mut cfg = AutoGcCfg {
            watched_data_drives: vec!["d:\\".to_owned(), "D:".to_owned()],
            data_drive_yellow_gb: 50.0,
            data_drive_red_gb: 25.0,
            ..Default::default()
        };
        assert_eq!(cfg.resolved_watched_data_drives(), vec!["D:".to_owned()]);
        let mk_vol = |free_gb: f64| maint_win32::filesystem_ntfs::VolumeSpaceInfo {
            drive: "D:\\".to_owned(),
            fs: "NTFS".to_owned(),
            size_gb: 500.0,
            free_gb,
            free_pct: (free_gb / 500.0) * 100.0,
            used_pct: 100.0 - (free_gb / 500.0) * 100.0,
        };
        assert_eq!(
            maint_remediate::autogc::evaluate_watched_data_drives(&[mk_vol(60.0)], &cfg),
            (Some(60.0), "GREEN")
        );
        assert_eq!(
            maint_remediate::autogc::evaluate_watched_data_drives(&[mk_vol(42.5)], &cfg),
            (Some(42.5), "YELLOW")
        );
        assert_eq!(
            maint_remediate::autogc::evaluate_watched_data_drives(&[mk_vol(19.0)], &cfg),
            (Some(19.0), "RED")
        );

        cfg.data_drive_red_gb = 60.0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn dry_run_auto_gc_on_isolated_temp_out_dir_does_not_mutate() {
        let cfg_td = tempfile::tempdir().ok();
        let td = tempfile::tempdir().ok();
        assert!(cfg_td.is_some() && td.is_some());
        if let (Some(cfg_dir), Some(dir)) = (cfg_td, td) {
            let reg = maint_core::capabilities::build_capability_registry(
                maint_core::capabilities::ProbeSnapshot {
                    maint_home: cfg_dir.path().to_path_buf(),
                    home_source: "test".to_owned(),
                    out_dir: dir.path().to_path_buf(),
                    system_drive: "C:".to_owned(),
                    ..Default::default()
                },
            );
            assert!(maint_core::capabilities::init_maint_home(cfg_dir.path(), &reg, true).is_ok());
            let mut opts = AutoGcOpts::new(cfg_dir.path());
            opts.out_dir_override = Some(dir.path());
            opts.dry_run = true;
            opts.ignore_boot_quiet = true;
            let res = run_auto_gc(&opts);
            assert!(res.is_ok());
            if let Ok(rep) = res {
                assert_eq!(rep.schema_version, "2.2");
                assert_eq!(rep.mode, "DRY_RUN");
                assert!(rep.executed.is_empty());
                assert!(dir.path().join(r"reports\autogc-latest.json").is_file());
            }
        }
    }

    #[test]
    fn incremental_session_dedup_keeps_newest_and_prunes_older_duplicates() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let incr = dir.path().join(r"debug\incremental");
            let old_s = incr.join("my_crate-old00001");
            let new_s = incr.join("my_crate-new00002");
            let _ = fs::create_dir_all(&old_s);
            let _ = fs::create_dir_all(&new_s);
            let payload = vec![0u8; 4096];
            let _ = fs::write(old_s.join("dep.bin"), &payload);
            let _ = maint_win32::set_dir_modified(
                &old_s,
                std::time::SystemTime::now() - std::time::Duration::from_secs(120),
            );
            let _ = fs::write(new_s.join("dep.bin"), &payload);
            let (bytes, victims) = collect_redundant_incremental_sessions(dir.path(), 0.0, 1);
            assert!(bytes >= 4096);
            assert_eq!(victims, vec![old_s]);
        }
    }

    #[test]
    fn kondo_scanner_discovers_multi_ecosystem_and_prunes_leaf_trees() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let code_root = dir.path().join("code");
            let rust_ws = code_root.join("my_ws");
            let ws_crate = rust_ws.join("crates/core_lib");
            let node_app = code_root.join("web_app");
            let nested_ignored = node_app.join("src/nested");
            let py_app = code_root.join("ml_tool");
            assert!(fs::create_dir_all(ws_crate.join("src")).is_ok());
            assert!(fs::create_dir_all(node_app.join("node_modules/pkg")).is_ok());
            assert!(fs::create_dir_all(&nested_ignored).is_ok());
            assert!(fs::create_dir_all(py_app.join(".venv")).is_ok());

            assert!(
                fs::write(
                    rust_ws.join("Cargo.toml"),
                    "[workspace]\nmembers = [\"crates/core_lib\"]\n"
                )
                .is_ok()
            );
            assert!(
                fs::write(
                    ws_crate.join("Cargo.toml"),
                    "[package]\nname = \"core-lib\"\n"
                )
                .is_ok()
            );
            assert!(fs::write(node_app.join("package.json"), "{\"name\":\"web\"}\n").is_ok());
            assert!(
                fs::write(
                    nested_ignored.join("package.json"),
                    "{\"name\":\"should-prune\"}\n"
                )
                .is_ok()
            );
            assert!(fs::write(py_app.join("pyproject.toml"), "[project]\nname = \"ml\"\n").is_ok());

            let pol = maint_core::config::Policy {
                code_roots: vec![code_root.display().to_string()],
                ..Default::default()
            };
            let discovered =
                maint_remediate::autogc::scanners::discover_dev_projects_kondo(&pol, dir.path());
            let pairs: Vec<_> = discovered
                .iter()
                .map(|p| (p.ecosystem, p.pkg_name.as_str()))
                .collect();
            assert!(pairs.contains(&("rust", "core-lib")));
            assert!(pairs.contains(&("node", "web_app")));
            assert!(pairs.contains(&("python", "ml_tool")));
            assert!(!pairs.contains(&("node", "nested")));
        }
    }

    #[test]
    fn auto_safe_tier1_gate_blocks_unsafe_tier2_unless_approved() {
        let pol = maint_core::config::Policy::default();
        let dir = std::env::temp_dir();
        let tier2_cand = AutoGcCandidate {
            id: "GC-2".to_owned(),
            category: "OrphanBucket".to_owned(),
            title: "t2".to_owned(),
            path: dir.display().to_string(),
            total_bytes: None,
            total_gb: 3.0,
            total_mb: 3072.0,
            reclaimable_bytes: 3_000_000_000,
            reclaimable_gb: 2.8,
            reclaimable_mb: 2861.0,
            safe_auto: false,
            locked: false,
            soft_locked: false,
            reason: "gt 2GB".to_owned(),
            action_kind: "RemoveDir".to_owned(),
            action_meta: serde_json::json!({}),
            executed: false,
        };
        let mut opts_tier1 = AutoGcOpts::new(&dir);
        opts_tier1.auto_safe_tier1 = true;
        opts_tier1.ids = vec!["GC-2".to_owned()];
        assert!(!executors::can_execute_candidate(
            &opts_tier1,
            &pol,
            &tier2_cand
        ));

        let mut opts_approved = opts_tier1.clone();
        opts_approved.approve = true;
        assert!(executors::can_execute_candidate(
            &opts_approved,
            &pol,
            &tier2_cand
        ));

        let mut opts_dry = opts_approved;
        opts_dry.dry_run = true;
        assert!(!executors::can_execute_candidate(
            &opts_dry,
            &pol,
            &tier2_cand
        ));
    }

    #[test]
    fn cargo_sweep_args_use_maxsize_by_default_and_time_when_forced() {
        assert_eq!(
            executors::cargo_sweep_args(4096, 14, false),
            vec!["sweep", "--maxsize", "4096"]
        );
        assert_eq!(
            executors::cargo_sweep_args(4096, 7, true),
            vec!["sweep", "--time", "7"]
        );
        assert_eq!(
            executors::cargo_sweep_args(0, 14, false),
            vec!["sweep", "--time", "14"]
        );
    }

    #[test]
    fn bucket_top_level_crates_discovers_cross_target_fingerprints() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let fp = td
            .path()
            .join(r"aarch64-linux-android\release\.fingerprint\opentoys-desktop-abc123");
        assert!(fs::create_dir_all(&fp).is_ok());
        let found = maint_remediate::autogc::scanners::bucket_top_level_crates(td.path());
        assert!(found.iter().any(|c| c == "opentoys-desktop"));
    }

    #[test]
    fn mode_classification_distinguishes_audit_only_from_auto_safe() {
        let dir = std::env::temp_dir();
        let mut pol = maint_core::config::Policy::default();
        pol.autogc.auto_safe_tier1 = false;
        let opts = AutoGcOpts::new(&dir);
        assert_eq!(
            maint_remediate::autogc::runner::resolve_effective_mode_str(&opts, &pol),
            "AUDIT_ONLY"
        );
        pol.autogc.auto_safe_tier1 = true;
        assert_eq!(
            maint_remediate::autogc::runner::resolve_effective_mode_str(&opts, &pol),
            "AUTO_SAFE"
        );
    }

    #[test]
    fn lzx_lossless_allows_cold_agent_sessions_and_blocks_system_paths() {
        let pol = maint_core::config::Policy {
            protected_prefixes: vec![
                r"%USERPROFILE%\.my-agent\sessions".to_owned(),
                r"C:\ProgramData\Package Cache".to_owned(),
            ],
            agent_adapters: vec![maint_core::config::AgentAdapterSpec {
                id: "my-agent".to_owned(),
                kind: "light".to_owned(),
                store_paths: vec!["~/.my-agent".to_owned()],
                archive_dirs: vec!["~/.my-agent/archive".to_owned()],
                lzx_compress_enabled: true,
                enabled: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let home = std::path::Path::new(r"C:\Users\tester");
        let agent_sess = home.join(r".my-agent\sessions\abc\session.pb");
        let agent_arch = home.join(r".my-agent\archive\2026-11.json");
        let sys_win = std::path::Path::new(r"C:\Windows\System32\kernel32.dll");
        assert!(!executors::is_system_blocked_for_lzx(
            &pol,
            home,
            &agent_sess
        ));
        assert!(!executors::is_system_blocked_for_lzx(
            &pol,
            home,
            &agent_arch
        ));
        assert!(executors::is_system_blocked_for_lzx(&pol, home, sys_win));
        assert_eq!(
            executors::classify_lzx_source_with_policy(&pol, home, &agent_sess.to_string_lossy()),
            "my-agent"
        );
    }

    #[test]
    fn dotless_dev_drive_and_env_toolchain_paths_are_blocked_from_lzx_and_kondo_scans() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path().join("home");
        let dev = td.path().join("dev");
        let custom_cargo = td.path().join("env_cargo");
        let custom_rustup = td.path().join("env_rustup");
        let pol = maint_core::config::Policy {
            dev_drive_root: dev.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let matcher = executors::LzxPolicyMatcher::new_with_env(
            &pol,
            &home,
            &home,
            Some(&dev),
            Some(&custom_cargo),
            Some(&custom_rustup),
            None,
        );
        assert!(matcher.is_blocked(&dev.join(r"cargo\bin\rustc.exe")));
        assert!(matcher.is_blocked(&dev.join(r"cargo\bin\lib\meta.json")));
        assert!(matcher.is_blocked(&dev.join(r"rustup\toolchains\stable\bin\cargo.txt")));
        assert!(matcher.is_blocked(&custom_cargo.join(r"bin\helper.bin")));
        assert!(matcher.is_blocked(&custom_rustup.join(r"toolchains\nightly\lib\data.rlib")));
        assert!(!matcher.is_blocked(&home.join(r".codex\sessions\2025\01\rollout.jsonl")));

        let skip_roots = maint_remediate::autogc::scanners::resolve_toolchain_store_roots_with_env(
            &home,
            Some(&dev),
            Some(&custom_cargo),
            Some(&custom_rustup),
            None,
        );
        let dotless_cargo_norm =
            maint_core::config::normalize_win_path(&dev.join("cargo")).to_ascii_lowercase();
        let dotless_rustup_norm =
            maint_core::config::normalize_win_path(&dev.join("rustup")).to_ascii_lowercase();
        let env_cargo_norm =
            maint_core::config::normalize_win_path(&custom_cargo).to_ascii_lowercase();
        assert!(skip_roots.contains(&dotless_cargo_norm));
        assert!(skip_roots.contains(&dotless_rustup_norm));
        assert!(skip_roots.contains(&env_cargo_norm));
    }

    #[test]
    fn boot_quiet_gate_defers_and_preserves_existing_report_when_not_red() {
        let cfg_td = tempfile::tempdir().ok();
        let out_td = tempfile::tempdir().ok();
        assert!(cfg_td.is_some() && out_td.is_some());
        if let (Some(cfg_dir), Some(out_dir)) = (cfg_td, out_td) {
            let reg = maint_core::capabilities::build_capability_registry(
                maint_core::capabilities::ProbeSnapshot {
                    maint_home: cfg_dir.path().to_path_buf(),
                    home_source: "test".to_owned(),
                    out_dir: out_dir.path().to_path_buf(),
                    system_drive: "C:".to_owned(),
                    ..Default::default()
                },
            );
            assert!(maint_core::capabilities::init_maint_home(cfg_dir.path(), &reg, true).is_ok());
            // Configure absurdly large boot_quiet_minutes + permissive system_volume_free_critical_gib=0.1 so deferral triggers reliably.
            let pol_p = cfg_dir.path().join(r"config\policy.json");
            let pol_raw = fs::read_to_string(&pol_p).unwrap_or_default();
            if let Ok(mut pv) = serde_json::from_str::<serde_json::Value>(&pol_raw) {
                pv["autogc"]["boot_quiet_minutes"] = serde_json::json!(999_999.0);
                pv["thresholds"]["system_volume_free_critical_gib"] = serde_json::json!(0.1);
                let _ = fs::write(&pol_p, pv.to_string());
            }
            let rep_p = out_dir.path().join(r"reports\autogc-latest.json");
            let _ = fs::create_dir_all(out_dir.path().join("reports"));
            let _ = fs::write(&rep_p, "{\"sentinel\":true}\n");

            let mut q_opts = AutoGcOpts::new(cfg_dir.path());
            q_opts.out_dir_override = Some(out_dir.path());
            q_opts.auto_safe_tier1 = true;
            q_opts.auto_compact_cold = true;
            q_opts.interleaved = true;
            let res = run_auto_gc(&q_opts);
            assert!(res.is_ok());
            if let Ok(rep) = res {
                assert_eq!(rep.mode, "DEFERRED_BOOT_QUIET");
                assert!(rep.deferred_reason.is_some());
            }
            let kept = fs::read_to_string(&rep_p).unwrap_or_default();
            assert!(kept.contains("\"sentinel\":true"));
        }
    }

    #[test]
    fn kondo_discovery_prunes_frontend_src_while_keeping_nested_cargo_manifests() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let app = td.path().join("web-app");
        let nm = app.join("node_modules/pkg");
        let fe_src = app.join("src/components");
        let tauri_tgt = app.join("src-tauri/target/debug");
        let sub_rust = app.join("fractal-git/target/debug");
        let _ = fs::create_dir_all(&nm);
        let _ = fs::create_dir_all(&fe_src);
        let _ = fs::create_dir_all(&tauri_tgt);
        let _ = fs::create_dir_all(&sub_rust);
        let _ = fs::write(app.join("package.json"), "{}");
        let _ = fs::write(nm.join("index.js"), "x");
        let _ = fs::write(fe_src.join("App.tsx"), "x");
        let _ = fs::write(app.join("src-tauri/Cargo.toml"), "[package]\nname=\"t\"");
        let _ = fs::write(tauri_tgt.join("a.rlib"), "0123456789");
        let _ = fs::write(app.join("fractal-git/Cargo.toml"), "[package]\nname=\"f\"");
        let _ = fs::write(sub_rust.join("b.rlib"), "0123456789");

        let pol = maint_core::config::Policy {
            code_roots: vec![td.path().to_string_lossy().into_owned()],
            ..Default::default()
        };
        let found = maint_remediate::autogc::scanners::discover_dev_projects_kondo(&pol, td.path());
        let roots: Vec<String> = found
            .iter()
            .filter_map(|p| {
                p.root_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(ToOwned::to_owned)
            })
            .collect();
        assert!(roots.contains(&"web-app".to_owned()), "roots={roots:?}");
        assert!(roots.contains(&"src-tauri".to_owned()), "roots={roots:?}");
        assert!(roots.contains(&"fractal-git".to_owned()), "roots={roots:?}");
    }

    #[test]
    fn custom_deep_markers_safe_auto_protect_marker_and_dynamic_zones_work() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let deep_proj = td.path().join("group").join("sub").join("my-engine");
        let build_dir = deep_proj.join(".engine-cache");
        let protected_proj = td.path().join("group").join("locked-engine");
        let protected_build = protected_proj.join(".engine-cache");
        let _ = fs::create_dir_all(&build_dir);
        let _ = fs::create_dir_all(&protected_build);
        let _ = fs::write(deep_proj.join("engine.manifest"), "{}");
        let _ = fs::write(build_dir.join("blob.dat"), vec![b'E'; 2 * 1_048_576]);
        let _ = fs::write(protected_proj.join("engine.manifest"), "{}");
        let _ = fs::write(protected_build.join("blob.dat"), vec![b'P'; 2 * 1_048_576]);
        let _ = fs::write(protected_build.join("ACTIVE.lock"), b"busy");

        let mut pol = maint_core::config::Policy {
            code_roots: vec![td.path().to_string_lossy().into_owned()],
            ..Default::default()
        };
        pol.custom_project_markers
            .push(maint_core::config::CustomProjectMarkerSpec {
                marker_file: "engine.manifest".to_owned(),
                artifact_dir: ".engine-cache".to_owned(),
                kind: "engine".to_owned(),
                max_age_days: Some(0.0),
                safe_auto: true,
                min_mb: Some(1),
                protect_if_present: vec!["ACTIVE.lock".to_owned()],
            });

        let (hits, _) = maint_remediate::autogc::evaluate_ecosystem_artifacts(
            &pol,
            td.path(),
            0.0,
            1_048_576,
            false,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pkg_name, "my-engine");
        assert!(hits[0].safe_auto);
    }

    #[test]
    fn multi_module_monorepo_discovers_nested_dotnet_gradle_turbo_and_python_caches() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let mono = td.path().join("mono");
        let dotnet_sub = mono.join("services/api");
        let gradle_sub = mono.join("android/app");
        let py_sub = mono.join("ml/worker");
        let _ = fs::create_dir_all(dotnet_sub.join("bin/Debug"));
        let _ = fs::create_dir_all(dotnet_sub.join("obj/Debug"));
        let _ = fs::create_dir_all(gradle_sub.join(".gradle"));
        let _ = fs::create_dir_all(mono.join(".turbo/cache"));
        let _ = fs::create_dir_all(py_sub.join(".ruff_cache"));
        let _ = fs::write(mono.join("global.json"), "{}");
        let _ = fs::write(mono.join("settings.gradle.kts"), "");
        let _ = fs::write(dotnet_sub.join("api.csproj"), "<Project/>");
        let _ = fs::write(
            dotnet_sub.join("bin/Debug/api.dll"),
            vec![1u8; 2 * 1_048_576],
        );
        let _ = fs::write(gradle_sub.join(".gradle/cache.bin"), vec![2u8; 1_048_576]);
        let _ = fs::write(mono.join(".turbo/cache/t.dat"), vec![3u8; 1_048_576]);
        let _ = fs::write(py_sub.join("pyproject.toml"), "[project]");
        let _ = fs::write(py_sub.join(".ruff_cache/r.dat"), vec![4u8; 1_048_576]);

        let pol = maint_core::config::Policy {
            code_roots: vec![td.path().to_string_lossy().into_owned()],
            ..Default::default()
        };
        let found = maint_remediate::autogc::scanners::discover_dev_projects_kondo(&pol, td.path());
        let names: Vec<String> = found
            .iter()
            .filter_map(|p| {
                p.root_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(ToOwned::to_owned)
            })
            .collect();
        assert!(names.contains(&"mono".to_owned()), "names={names:?}");
        assert!(names.contains(&"api".to_owned()), "names={names:?}");
        assert!(names.contains(&"worker".to_owned()), "names={names:?}");
    }

    #[test]
    fn cross_target_incremental_sessions_collected_and_in_repo_target_pruned_safely() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let repo = td.path().join("rust-app");
        let tgt = repo.join("target");
        let prof = tgt.join("aarch64-unknown-linux-gnu").join("debug");
        let incr_old = prof.join("incremental").join("crate_x-0001");
        let incr_new = prof.join("incremental").join("crate_x-0002");
        let fp_old = prof.join(".fingerprint").join("crate_x-aaaa000011112222");
        let fp_new = prof.join(".fingerprint").join("crate_x-bbbb333344445555");
        let deps = prof.join("deps");
        let _ = fs::create_dir_all(&incr_old);
        let _ = fs::create_dir_all(&incr_new);
        let _ = fs::create_dir_all(&fp_old);
        let _ = fs::create_dir_all(&fp_new);
        let _ = fs::create_dir_all(&deps);
        let _ = fs::write(repo.join("Cargo.toml"), "[package]\nname=\"rust-app\"");
        let _ = fs::write(incr_old.join("dep.bin"), vec![0x11u8; 2 * 1_048_576]);
        let _ = fs::write(incr_new.join("dep.bin"), vec![0x22u8; 64 * 1024]);
        let _ = fs::write(
            deps.join("libcrate_x-aaaa000011112222.rlib"),
            vec![0x33u8; 2 * 1_048_576],
        );
        let _ = fs::write(prof.join("rust-app.exe"), b"MZ");

        let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(10 * 86_400);
        let _ = maint_win32::set_dir_modified(&incr_old, old_time);
        let _ = maint_win32::set_dir_modified(&fp_old, old_time);

        let (freed, victims) =
            maint_remediate::autogc::scanners::collect_redundant_incremental_sessions(&tgt, 1.0, 1);
        assert!(freed > 0);
        assert!(
            victims.iter().any(|p| p == &incr_old),
            "victims={victims:?}"
        );

        let pol = maint_core::config::Policy {
            code_roots: vec![td.path().to_string_lossy().into_owned()],
            ..Default::default()
        };
        let (hits, _) = maint_remediate::autogc::evaluate_ecosystem_artifacts(
            &pol,
            td.path(),
            0.0,
            512 * 1024,
            false,
        );
        assert!(
            hits.iter()
                .any(|h| h.ecosystem == "rust-target" && h.safe_auto),
            "hits={:?}",
            hits.iter().map(|h| &h.ecosystem).collect::<Vec<_>>()
        );
    }

    #[test]
    fn dormant_subcache_independent_age_nested_and_protected_advisory_behave_cleanly() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let repo = td.path().join("active-py-repo");
        let active_venv = repo.join(".venv").join("Lib");
        let nested_mypy = repo.join("app").join("svc").join(".mypy_cache");
        let _ = fs::create_dir_all(&active_venv);
        let _ = fs::create_dir_all(&nested_mypy);
        let _ = fs::write(
            repo.join("pyproject.toml"),
            "[project]\nname='active-py-repo'\n",
        );
        let _ = fs::write(active_venv.join("pkg.py"), vec![b'v'; 2 * 1_048_576]);
        let _ = fs::write(nested_mypy.join("mod.json"), vec![b'm'; 2 * 1_048_576]);

        let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(45 * 86_400);
        if let Ok(f) = fs::OpenOptions::new()
            .write(true)
            .open(nested_mypy.join("mod.json"))
        {
            let _ = f.set_modified(old_time);
        }
        let _ = maint_win32::set_dir_modified(&nested_mypy, old_time);

        let mut pol = maint_core::config::Policy {
            code_roots: vec![td.path().to_string_lossy().into_owned()],
            ..Default::default()
        };
        // Default off: neither nested cache nor recent root manifest triggers.
        let (hits_default, _) = maint_remediate::autogc::evaluate_ecosystem_artifacts(
            &pol,
            td.path(),
            30.0,
            512 * 1024,
            true,
        );
        assert!(hits_default.is_empty(), "hits_default={hits_default:?}");

        // Opt in nested discovery + independent subcache age: catches cold nested .mypy_cache while sparing active .venv.
        pol.autogc.dormant_include_nested_artifacts = true;
        pol.autogc.dormant_subcache_independent_age = true;
        let (hits_opt, _) = maint_remediate::autogc::evaluate_ecosystem_artifacts(
            &pol,
            td.path(),
            30.0,
            512 * 1024,
            false,
        );
        assert!(
            hits_opt
                .iter()
                .any(|h| h.path == nested_mypy && h.safe_auto && h.protected_by.is_none()),
            "hits_opt={hits_opt:?}"
        );
        assert!(
            !hits_opt.iter().any(|h| h.path == repo.join(".venv")),
            "active .venv must stay spared: {hits_opt:?}"
        );

        // With protected_prefixes + report_protected_dev_artifacts: surfaced strictly as read-only advisory.
        pol.protected_prefixes = vec![repo.to_string_lossy().into_owned()];
        pol.autogc.report_protected_dev_artifacts = true;
        let (hits_prot, _) = maint_remediate::autogc::evaluate_ecosystem_artifacts(
            &pol,
            td.path(),
            30.0,
            512 * 1024,
            false,
        );
        assert!(
            hits_prot.iter().any(|h| {
                h.path == nested_mypy
                    && !h.safe_auto
                    && h.effective_reclaimable_bytes == 0
                    && h.protected_by == Some("protected_prefixes")
            }),
            "hits_prot={hits_prot:?}"
        );
    }

    #[test]
    fn git_probe_candidates_respect_protected_prefixes_and_index_lock_fail_closed() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let repo = td.path().join("git-bloat-repo");
        let git_dir = repo.join(".git");
        let obj_aa = git_dir.join("objects").join("aa");
        let obj_pack = git_dir.join("objects").join("pack");
        let wt_dead = git_dir.join("worktrees").join("dead-wt");
        let _ = fs::create_dir_all(&obj_aa);
        let _ = fs::create_dir_all(&obj_pack);
        let _ = fs::create_dir_all(&wt_dead);
        let old_tm = std::time::SystemTime::now() - std::time::Duration::from_secs(10 * 3600);
        for obj in ["obj1", "obj2", "obj3"] {
            let p = obj_aa.join(obj);
            let _ = fs::write(&p, vec![b'1'; 2048]);
            if let Ok(f) = fs::OpenOptions::new().write(true).open(&p) {
                let _ = f.set_modified(old_tm);
            }
        }
        let tmp_p = obj_pack.join("tmp_pack_old");
        let _ = fs::write(&tmp_p, vec![b't'; 4096]);
        if let Ok(f) = fs::OpenOptions::new().write(true).open(&tmp_p) {
            let _ = f.set_modified(old_tm);
        }
        let missing = td.path().join("missing-wt").join(".git");
        let _ = fs::write(
            wt_dead.join("gitdir"),
            missing.to_string_lossy().replace('\\', "/"),
        );

        let mut pol = maint_core::config::Policy {
            code_roots: vec![td.path().to_string_lossy().into_owned()],
            ..Default::default()
        };
        pol.autogc.git_gc.enabled = true;
        pol.autogc.git_gc.loose_object_threshold = 2;
        pol.autogc.git_gc.safe_auto_prune_dead_worktrees = true;
        pol.autogc.git_gc.safe_auto_clean_tmp_objects = true;
        pol.autogc.git_gc.safe_auto_repack_loose = true;
        pol.autogc.git_gc.min_idle_hours = 0.0;

        let gc_roots = maint_remediate::autogc::GcRootsIndex::build(&pol, td.path(), &[]);
        let mut nid = 0usize;
        let mut alloc = || {
            nid += 1;
            format!("GC-{nid:02}")
        };
        let scan1 = maint_remediate::autogc::git_probe::scan_git_repositories_for_autogc(
            &pol,
            td.path(),
            &gc_roots,
            true,
            &[],
            &mut alloc,
        );
        assert_eq!(scan1.candidates.len(), 3, "cands={:?}", scan1.candidates);
        assert!(
            scan1
                .candidates
                .iter()
                .any(|c| c.action_kind == "RemovePathsSidecar" && c.safe_auto)
        );
        assert!(
            scan1
                .candidates
                .iter()
                .any(|c| c.action_kind == "GitMaintain" && c.safe_auto)
        );

        // Adding `.git/index.lock` forces every finding to `locked=true` and `safe_auto=false`.
        let _ = fs::write(git_dir.join("index.lock"), b"");
        let scan_locked = maint_remediate::autogc::git_probe::scan_git_repositories_for_autogc(
            &pol,
            td.path(),
            &gc_roots,
            true,
            &[],
            &mut alloc,
        );
        assert!(
            scan_locked
                .candidates
                .iter()
                .all(|c| c.locked && !c.safe_auto)
        );

        // Adding repo to `protected_prefixes` downgrades everything to read-only `None`.
        let _ = fs::remove_file(git_dir.join("index.lock"));
        pol.protected_prefixes = vec![repo.to_string_lossy().into_owned()];
        let gc_roots_prot = maint_remediate::autogc::GcRootsIndex::build(&pol, td.path(), &[]);
        let scan_prot = maint_remediate::autogc::git_probe::scan_git_repositories_for_autogc(
            &pol,
            td.path(),
            &gc_roots_prot,
            true,
            &[],
            &mut alloc,
        );
        assert!(!scan_prot.candidates.is_empty());
        assert!(
            scan_prot
                .candidates
                .iter()
                .all(|c| c.action_kind == "None" && !c.safe_auto && c.reclaimable_bytes == 0)
        );
    }

    #[test]
    fn deep_project_git_and_cargo_bucket_probes_handle_arbitrary_nesting() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let code_root = td.path().join("code");
        let deep_repo = code_root
            .join("org")
            .join("team")
            .join("domain")
            .join("suite")
            .join("group")
            .join("sub")
            .join("deep_rust_pkg");
        let target_dir = deep_repo.join("target");
        let git_dir = deep_repo.join(".git");
        assert!(fs::create_dir_all(&target_dir).is_ok());
        assert!(fs::create_dir_all(&git_dir).is_ok());
        assert!(
            fs::write(
                deep_repo.join("Cargo.toml"),
                "[package]\nname = \"deep_rust_pkg\"\nversion = \"0.1.0\"\n"
            )
            .is_ok()
        );

        // Nested repo inside parent monorepo root (8 levels deep total > old depth caps 5/6).
        let outer_git = code_root.join("org").join(".git");
        assert!(fs::create_dir_all(&outer_git).is_ok());

        let pol = maint_core::config::Policy {
            code_roots: vec![code_root.display().to_string()],
            ..Default::default()
        };
        let projects =
            maint_remediate::autogc::scanners::discover_dev_projects_kondo(&pol, td.path());
        assert!(
            projects.iter().any(|p| p.pkg_name == "deep_rust_pkg"),
            "deep project at depth 8 must be discovered (found={:?})",
            projects.iter().map(|p| &p.pkg_name).collect::<Vec<_>>()
        );

        let repos = maint_remediate::autogc::git_probe::discover_git_repositories(&pol);
        assert!(repos.iter().any(|(r, _)| r == &code_root.join("org")));
        assert!(
            repos.iter().any(|(r, _)| r == &deep_repo),
            "deep nested git repo at depth 8 must be discovered (repos={repos:?})"
        );

        // Multi-level cargo-build buckets (1-level, 2-level, 3-level).
        let cb = td.path().join("cargo-build");
        let b1 = cb.join("solo_bucket").join("debug").join(".fingerprint");
        let b2 = cb
            .join("grp")
            .join("two_level")
            .join("release")
            .join("deps");
        let b3 = cb
            .join("grp")
            .join("subgrp")
            .join("three_level")
            .join("ci")
            .join("incremental");
        for p in [&b1, &b2, &b3] {
            assert!(fs::create_dir_all(p).is_ok());
        }
        let buckets = maint_remediate::autogc::scanners::discover_cargo_build_buckets(&cb);
        assert_eq!(buckets.len(), 3, "buckets={buckets:?}");
    }
}

#[cfg(windows)]
mod governor_tests {
    use maint_remediate::governor::runtime_guards::{
        GovernorSpikeInput, PidSamplePoint, build_governor_spike_record, evaluate_pid_leak_growth,
    };
    use maint_remediate::governor::{GovernorOpts, run_runtime_governor};
    use maint_win32::memory_pdh::{MemCacheDelta, OsMemoryQuick, ProcessTableSoA};

    #[test]
    fn pid_leak_tracker_flags_sustained_growth() {
        let mut samples = maint_core::BoundedRing::new();
        for (ts, priv_mb) in [
            ("2026-11-30T00:00:00Z", 300.0),
            ("2026-11-30T00:05:00Z", 420.0),
            ("2026-11-30T00:10:00Z", 540.0),
            ("2026-11-30T00:15:00Z", 660.0),
        ] {
            samples.push(PidSamplePoint {
                ts: ts.to_owned(),
                priv_mb,
                ws_mb: 0.0,
                peak_mb: 0.0,
            });
        }
        assert_eq!(evaluate_pid_leak_growth(&samples, 4, 250.0), Some(360.0));
        assert_eq!(evaluate_pid_leak_growth(&samples, 4, 400.0), None);
    }

    #[test]
    fn dry_run_governor_does_not_create_runtime_state_in_temp_dir() {
        let cfg_td = tempfile::tempdir().ok();
        let td = tempfile::tempdir().ok();
        assert!(cfg_td.is_some() && td.is_some());
        if let (Some(cfg_dir), Some(dir)) = (cfg_td, td) {
            let reg = maint_core::capabilities::build_capability_registry(
                maint_core::capabilities::ProbeSnapshot {
                    maint_home: cfg_dir.path().to_path_buf(),
                    home_source: "test".to_owned(),
                    out_dir: dir.path().to_path_buf(),
                    system_drive: "C:".to_owned(),
                    ..Default::default()
                },
            );
            assert!(maint_core::capabilities::init_maint_home(cfg_dir.path(), &reg, true).is_ok());
            let res = run_runtime_governor(&GovernorOpts {
                main_dir: cfg_dir.path(),
                out_dir_override: Some(dir.path()),
                reason: "test",
                dry_run: true,
                force_memory_file_cache_report: false,
                force_log_distill: false,
                skip_wsl: true,
                wsl_only: false,
                inference_only: false,
                immediate_if_idle: false,
            });
            assert!(res.is_ok());
            assert!(
                !dir.path()
                    .join(r"logs\runtime-governor-state.json")
                    .exists()
            );
            assert!(!dir.path().join(r"logs\runtime-trend.jsonl").exists());
        }
    }

    #[test]
    fn governor_spike_record_uses_sorted_runtime_and_mem_wrapper() {
        let mut procs = ProcessTableSoA::with_capacity(2);
        procs.pids.push(0);
        procs.names.push(maint_core::CompactName::from("Idle"));
        procs
            .names_lower
            .push(maint_core::CompactName::from("idle"));
        procs.private_kb.push(100);
        procs.working_set_kb.push(100);
        procs.pids.push(4242);
        procs
            .names
            .push(maint_core::CompactName::from("Antigravity"));
        procs
            .names_lower
            .push(maint_core::CompactName::from("antigravity"));
        procs.private_kb.push((1850.5 * 1024.0) as u32);
        procs.working_set_kb.push((1920.0 * 1024.0) as u32);
        let os_mem = OsMemoryQuick {
            used_gb: 20.0,
            available_gb: 11.8,
            commit_pct: 55.0,
            ..Default::default()
        };
        let delta = MemCacheDelta {
            standby_gb: 10.2,
            cache_regime: "HEALTHY_WARM".to_owned(),
            ..Default::default()
        };
        let ranked = vec![1usize, 0usize];
        let rec = build_governor_spike_record(&GovernorSpikeInput {
            now_iso: "2026-11-30T10:00:00Z",
            triggers: &["PID_GROWTH(1)".to_owned()],
            os_mem: &os_mem,
            delta: &delta,
            comp_mb: 400.0,
            pf_used_mb: 64,
            procs: &procs,
            by_priv_desc_idx: &ranked,
            top_fam3: &["Antigravity:1850.5M".to_owned()],
            top_io3: &["rustc#4242:120.5MBs".to_owned()],
            spike_free_gb: 3.0,
        });
        assert_eq!(rec["source"], "resource_guard");
        assert_eq!(rec["mem"]["topRuntime"][0]["family"], "Antigravity");
        assert_eq!(rec["mem"]["topRuntime"][0]["pid"], 4242);
        assert_eq!(rec["mem"]["topIo3"][0], "rustc#4242:120.5MBs");
    }

    #[test]
    fn mcp_worker_python_returns_false_when_extra_tokens_unconfigured() {
        assert!(
            !maint_remediate::governor::runtime_guards::is_mcp_worker_python(
                std::process::id(),
                &[],
            )
        );
    }

    #[test]
    fn wsl_three_state_telemetry_ignores_configured_shims_and_plans_gentle_drop_caches() {
        let mut cfg = maint_core::WslGovCfg {
            distro: "Ubuntu".to_owned(),
            idle_shutdown_minutes: 15.0,
            min_consecutive_idle_probes: 3,
            enable_gentle_drop_caches: true,
            ignored_daemon_args_patterns: vec![
                "/opt/custom-relay.mjs".to_owned(),
                "/opt/container-shim.mjs".to_owned(),
                "unattended-upgrade-shutdown".to_owned(),
            ],
            ..Default::default()
        };
        let idle_raw = "\
    LOAD:0.08 0.05 0.02 1/180 1234
    MEM:Buffers=210000 Cached=2150000 SReclaimable=180000
    DOCKER:0
    CONNS:0
    PROCS_BEGIN
     0.0 /sbin/init
     0.0 /usr/bin/dockerd -H fd://
     0.0 /usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal
     0.0 /usr/local/bin/node /opt/container-shim.mjs
     0.0 /usr/local/bin/node /opt/custom-relay.mjs
     0.0 -zsh
    ";
        let sample =
            maint_remediate::governor::runtime_guards::parse_wsl_telemetry_output(idle_raw, &cfg);
        assert!(sample.is_some());
        if let Some(ref s) = sample {
            assert_eq!(
                s.activity,
                maint_remediate::governor::runtime_guards::WslActivityKind::TrueIdle
            );
            assert!(s.linux_reclaimable_cache_mb > 2400.0);
        }
        let drop_plan = maint_remediate::governor::runtime_guards::evaluate_wsl_action_plan(
            sample.as_ref(),
            &cfg,
            3500.0,
            maint_remediate::governor::runtime_guards::WslHostContext {
                standby_pressured: true,
                host_commit_pct: 62.0,
            },
            0,
            maint_remediate::governor::runtime_guards::WslTimingWindows {
                last_active_m: Some(5.0),
                last_spike_m: Some(4.0),
                drop_cooldown_m: None,
            },
        );
        assert_eq!(
            drop_plan,
            maint_remediate::governor::runtime_guards::WslActionDecision::GentleDropCaches {
                service_alive: false
            }
        );

        let svc_raw = idle_raw.replace("DOCKER:0", "DOCKER:1");
        let svc_sample =
            maint_remediate::governor::runtime_guards::parse_wsl_telemetry_output(&svc_raw, &cfg);
        assert_eq!(
            svc_sample.as_ref().map(|s| s.activity),
            Some(maint_remediate::governor::runtime_guards::WslActivityKind::ActiveService)
        );
        let svc_drop = maint_remediate::governor::runtime_guards::evaluate_wsl_action_plan(
            svc_sample.as_ref(),
            &cfg,
            3500.0,
            maint_remediate::governor::runtime_guards::WslHostContext {
                standby_pressured: false,
                host_commit_pct: 55.0,
            },
            0,
            maint_remediate::governor::runtime_guards::WslTimingWindows {
                last_active_m: Some(20.0),
                last_spike_m: Some(2.0),
                drop_cooldown_m: None,
            },
        );
        assert_eq!(
            svc_drop,
            maint_remediate::governor::runtime_guards::WslActionDecision::GentleDropCaches {
                service_alive: true
            }
        );

        let busy_raw = format!("{idle_raw} 92.4 /home/user/.cargo/bin/cargo build --release\n");
        let busy_sample =
            maint_remediate::governor::runtime_guards::parse_wsl_telemetry_output(&busy_raw, &cfg);
        assert_eq!(
            busy_sample.as_ref().map(|s| s.activity),
            Some(maint_remediate::governor::runtime_guards::WslActivityKind::ActiveCompute)
        );

        cfg.enable_gentle_drop_caches = false;
        let shut_plan = maint_remediate::governor::runtime_guards::evaluate_wsl_action_plan(
            sample.as_ref(),
            &cfg,
            1200.0,
            maint_remediate::governor::runtime_guards::WslHostContext::default(),
            2,
            maint_remediate::governor::runtime_guards::WslTimingWindows {
                last_active_m: Some(20.0),
                last_spike_m: None,
                drop_cooldown_m: None,
            },
        );
        assert_eq!(
            shut_plan,
            maint_remediate::governor::runtime_guards::WslActionDecision::ShutdownIdle
        );
    }

    #[test]
    fn ws_trim_candidates_respect_foreground_protected_and_cooldowns() {
        maint_win32::init_win32_pal_ports();
        let mut pol = maint_core::Policy::default();
        pol.runtime_monitoring.enable_idle_ws_trim = true;
        pol.runtime_monitoring.ws_trim_min_priv_mb = 200.0;
        pol.runtime_monitoring.ws_trim_min_idle_minutes = 10.0;

        let now_ft = 135_000_000_000_000_000_u64; // > 60m old relative to current FILETIME
        let old_ft = 130_000_000_000_000_000_u64;
        let mut soa = maint_win32::ProcessTableSoA::with_capacity(8);
        let push = |t: &mut maint_win32::ProcessTableSoA, pid: u32, nm: &str, mb: u32| {
            t.pids.push(pid);
            t.ppids.push(100);
            t.names.push(maint_core::CompactName::from(nm));
            t.names_lower
                .push(maint_core::CompactName::from(nm.to_ascii_lowercase()));
            t.private_kb.push(mb * 1024);
            t.working_set_kb.push(mb * 1024);
            t.peak_ws_kb.push(mb * 1024);
            t.handle_counts.push(100);
            t.threads.push(4);
            t.page_faults.push(100);
            t.create_filetime_100ns.push(old_ft);
            t.cpu_total_ms.push(10.0);
        };
        let _ = now_ft;
        push(&mut soa, 1000, "MsMpEng.exe", 900);
        push(&mut soa, 2000, "vmmemWSL", 4096);
        push(&mut soa, 3000, "Code.exe", 1200); // foreground PID -> skipped
        push(&mut soa, 4000, "msedgewebview2.exe", 800); // busy CPU -> skipped
        push(&mut soa, 5000, "msedge.exe", 750); // cooldown -> skipped
        push(&mut soa, 6000, "node.exe", 500); // eligible!

        let mut act = maint_core::FastHashMap::default();
        for pid in [1000, 2000, 3000, 5000, 6000] {
            act.insert(pid, maint_win32::ProcActivity::default());
        }
        act.insert(
            4000,
            maint_win32::ProcActivity {
                cpu_pct: 1.5,
                io_mb_sec: 0.0,
                faults_per_sec: 0.0,
            },
        );
        let mut st = maint_remediate::governor::GovernorState::default();
        st.ws_trim_cooldowns.insert(
            format!("5000|{old_ft}"),
            maint_core::UtcTimestamp::now().to_rfc3339(),
        );
        let cands = maint_remediate::governor::runtime_guards::select_ws_trim_candidates(
            &pol,
            std::path::Path::new("."),
            &soa,
            &act,
            Some(3000),
            &st,
        );
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].pid, 6000);
    }

    #[test]
    fn govern_idle_eco_qos_restores_pid_reuse_and_foreground_transitions() {
        let mut pol = maint_core::Policy::default();
        pol.runtime_monitoring.enable_idle_eco_qos = false;
        let mut soa = maint_win32::ProcessTableSoA::with_capacity(2);
        soa.pids.push(7777);
        soa.ppids.push(100);
        soa.names.push(maint_core::CompactName::from("node.exe"));
        soa.names_lower
            .push(maint_core::CompactName::from("node.exe"));
        soa.private_kb.push(128 * 1024);
        soa.working_set_kb.push(128 * 1024);
        soa.peak_ws_kb.push(128 * 1024);
        soa.handle_counts.push(10);
        soa.threads.push(1);
        soa.page_faults.push(10);
        soa.create_filetime_100ns.push(130_000_000_000_000_001);
        soa.cpu_total_ms.push(1.0);

        let act = maint_core::FastHashMap::default();
        let vis = maint_core::FastHashSet::default();
        let mut st = maint_remediate::governor::GovernorState::default();
        // Mismatched creation filetime simulates OS PID recycling -> dropped without touching target.
        st.eco_throttled_pids.push("7777|999".to_owned());
        st.eco_throttled_pids
            .push("7777|130000000000000001".to_owned());
        let gov_env = maint_remediate::governor::runtime_guards::GovRuntimeEnv {
            policy: &pol,
            main_dir: std::path::Path::new("."),
            procs: &soa,
            proc_activity: &act,
            foreground_pid: None,
            visible_pids: &vis,
            dry_run: true,
        };
        let (th, res) =
            maint_remediate::governor::runtime_guards::govern_idle_eco_qos(&gov_env, &mut st);
        assert_eq!(th, 0);
        assert_eq!(res, 1);
        assert!(st.eco_throttled_pids.is_empty());
    }

    #[test]
    fn standby_rescue_gate_blocks_type_a_spike_and_allows_type_b_bloat() {
        let cfg = maint_core::RuntimeMonCfg {
            enable_low_priority_standby_rescue: true,
            standby_rescue_commit_pct: 88.0,
            standby_warn_gb: 4.0,
            ..Default::default()
        };
        let lists_type_a = maint_win32::SystemMemoryListStats {
            zero_page_count: 1_048_576, // 4 GB Zero pages from freed VM
            free_page_count: 262_144,   // 1 GB Free pages
            low_priority_standby_gb: 3.2,
            high_priority_standby_gb: 0.8,
            standby_total_gb: 4.0,
            ..Default::default()
        };
        let dec_a = maint_win32::evaluate_low_priority_standby_rescue(
            &lists_type_a,
            91.0,
            &cfg,
            None,
            None,
        );
        assert!(!dec_a.should_purge);
        assert_eq!(
            dec_a.skip_reason,
            Some(maint_win32::StandbyRescueSkipReason::TypeAFreeZeroSpike)
        );

        let lists_type_b = maint_win32::SystemMemoryListStats {
            zero_page_count: 65_536, // 0.25 GB
            free_page_count: 32_768, // 0.125 GB
            low_priority_standby_gb: 5.5,
            high_priority_standby_gb: 1.0,
            standby_total_gb: 6.5,
            ..Default::default()
        };
        let dec_b = maint_win32::evaluate_low_priority_standby_rescue(
            &lists_type_b,
            91.0,
            &cfg,
            None,
            None,
        );
        assert!(dec_b.should_purge);
        assert_eq!(dec_b.skip_reason, None);

        // Cold Type-B standby bloat below 90% commit (>= 6.0 GB low-prio, >= 70% share) must not hit dead zone.
        let lists_cold = maint_win32::SystemMemoryListStats {
            zero_page_count: 65_536,
            free_page_count: 32_768,
            low_priority_standby_gb: 7.5,
            high_priority_standby_gb: 1.5,
            standby_total_gb: 9.0,
            ..Default::default()
        };
        let dec_cold =
            maint_win32::evaluate_low_priority_standby_rescue(&lists_cold, 76.0, &cfg, None, None);
        assert!(dec_cold.should_purge);
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod autogc_cargo_buckets {
    use maint_core::FastHashSet;
    use maint_core::config::Policy;
    use maint_core::math::{BYTES_PER_GIB_U64, BYTES_PER_MIB_U64};
    use maint_observe::autogc_scan::scanners::discover_live_cargo_projects;
    use maint_remediate::autogc::cargo_buckets::*;
    use maint_remediate::autogc::scanners::{LiveCargoProject, resolve_bucket_workspace_hint};
    use std::fs;
    use std::path::Path;

    #[test]
    fn resolve_bucket_prefers_enclosing_workspace_via_dep_info_and_majority_vote() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let ws_root = td.path().join("maint-workspace");
        let sub_root = ws_root.join("crates").join("engine").join("maint-observe");
        let bucket = td.path().join("cargo-build").join("47").join("deadbeef");
        let deps = bucket.join("debug").join("deps");
        let fp = bucket.join("debug").join(".fingerprint");
        if fs::create_dir_all(&ws_root).is_err()
            || fs::create_dir_all(&sub_root).is_err()
            || fs::create_dir_all(&deps).is_err()
            || fs::create_dir_all(fp.join("maint_observe-123")).is_err()
            || fs::create_dir_all(fp.join("maint_core-456")).is_err()
        {
            return;
        }
        let dep_line = format!(
            "{}: {} {}",
            deps.join("maint.d").display(),
            sub_root.join("src").join("lib.rs").display(),
            ws_root.join("Cargo.toml").display()
        );
        if fs::write(deps.join("maint.d"), dep_line).is_err() {
            return;
        }
        let projs = vec![
            LiveCargoProject {
                pkg_name: "maint-observe".to_owned(),
                root_dir: sub_root.clone(),
                norm_root_lower: maint_core::config::normalize_win_path(&sub_root)
                    .to_ascii_lowercase(),
                is_workspace: false,
                member_crates: FastHashSet::from_iter([
                    "maint-observe".to_owned(),
                    "maint_observe".to_owned(),
                ]),
                member_subpaths: Vec::new(),
            },
            LiveCargoProject {
                pkg_name: "maint-workspace".to_owned(),
                root_dir: ws_root.clone(),
                norm_root_lower: maint_core::config::normalize_win_path(&ws_root)
                    .to_ascii_lowercase(),
                is_workspace: true,
                member_crates: FastHashSet::from_iter([
                    "maint-observe".to_owned(),
                    "maint_observe".to_owned(),
                    "maint_core".to_owned(),
                ]),
                member_subpaths: Vec::new(),
            },
        ];
        let matched = resolve_bucket_workspace_hint(&bucket, &projs, None);
        assert_eq!(
            matched.as_ref().map(|(n, _)| n.as_str()),
            Some("maint-workspace")
        );
    }

    #[test]
    fn discover_monorepo_nested_cargo_workspace_and_relative_dep_attribution() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let code_root = td.path().join("CODE");
        let monorepo = code_root.join("vscode-extensions");
        let ws_root = monorepo.join("fractal-git");
        let member = ws_root.join("crates").join("fg-algorithms");
        if fs::create_dir_all(&member).is_err() {
            return;
        }
        if fs::write(monorepo.join("package.json"), "{}").is_err()
            || fs::write(
                ws_root.join("Cargo.toml"),
                "[workspace]\nmembers = [\"crates/fg-algorithms\"]\n",
            )
            .is_err()
            || fs::write(
                member.join("Cargo.toml"),
                "[package]\nname = \"fg-algorithms\"\nversion = \"0.1.0\"\n",
            )
            .is_err()
        {
            return;
        }
        let pol = Policy {
            code_roots: vec![code_root.display().to_string()],
            ..Default::default()
        };
        let live = discover_live_cargo_projects(&pol, td.path());
        assert!(
            live.iter()
                .any(|p| p.pkg_name == "fractal-git" && p.is_workspace),
            "expected nested workspace inside package.json monorepo: {live:?}"
        );

        let bkt = td.path().join("cargo-build").join("ca").join("8801e1d4");
        let deps = bkt.join("debug").join("deps");
        if fs::create_dir_all(&deps).is_err() {
            return;
        }
        // First 8 alphabetical build_script_*.d point to external registry; relative crate .d appears alongside.
        for i in 0..8usize {
            let _ = fs::write(
                deps.join(format!("build_script_build-{i:02}.d")),
                r"target\build.d: C:\Users\demo\.cargo\registry\src\a\build.rs",
            );
        }
        let _ = fs::write(
            deps.join("corrected_date_index.d"),
            r"R:/cargo-build/deps/corrected_date_index.d: crates\fg-algorithms\tests\unit.rs",
        );
        let matched = resolve_bucket_workspace_hint(&bkt, &live, None);
        assert_eq!(
            matched.as_ref().map(|(n, _)| n.as_str()),
            Some("fractal-git")
        );
    }

    #[test]
    fn cross_volume_usn_blindspot_never_skips_refs_dev_drive_buckets() {
        let c_dirty = vec![r"C:\Users\demo\AppData\Local\Temp\pkg".to_owned()];
        assert!(!usn_covers_root_volume(
            Path::new(r"R:\cargo-build"),
            &c_dirty
        ));
        assert!(usn_covers_root_volume(
            Path::new(r"C:\cargo-build"),
            &c_dirty
        ));
        let r_dirty = vec![r"R:\cargo-build\47\c1462c5cad47e9\debug".to_owned()];
        assert!(usn_covers_root_volume(
            Path::new(r"R:\cargo-build"),
            &r_dirty
        ));

        let bkt = Path::new(r"R:\cargo-build\47\c1462c5cad47e9");
        let empty_cache = maint_observe::scan_zones::ZoneAutoGcCacheEntry::default();
        assert!(!can_reuse_clean_dev_bucket(
            bkt,
            79 * BYTES_PER_GIB_U64,
            4096 * BYTES_PER_MIB_U64,
            &empty_cache,
        ));
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod autogc_cargo_pruner {
    use maint_core::config::Policy;
    use maint_remediate::autogc::cargo_pruner::*;
    use std::fs;
    use std::time::SystemTime;

    #[test]
    fn native_cargo_pruner_exec_drops_unreferenced_stale_deps_and_keeps_active_exe() {
        let Ok(td) = tempfile::tempdir() else { return };
        let tgt = td.path().join("target");
        let prof = tgt.join("x86_64-pc-windows-msvc").join("release");
        let fp_new = prof.join(".fingerprint").join("app-1111222233334444");
        let fp_old = prof.join(".fingerprint").join("app-aaaa0000bbbb1111");
        let deps = prof.join("deps");
        let incr_old = prof.join("incremental").join("app-old00001");
        let incr_new = prof.join("incremental").join("app-new00002");
        assert!(fs::create_dir_all(&fp_new).is_ok());
        assert!(fs::create_dir_all(&fp_old).is_ok());
        assert!(fs::create_dir_all(&deps).is_ok());
        assert!(fs::create_dir_all(&incr_old).is_ok());
        assert!(fs::create_dir_all(&incr_new).is_ok());

        let old_dep = deps.join("libapp-aaaa0000bbbb1111.rlib");
        let new_dep = deps.join("libapp-1111222233334444.rlib");
        let exe_p = prof.join("app.exe");
        assert!(fs::write(&old_dep, vec![0x41u8; 64 * 1024]).is_ok());
        assert!(fs::write(&new_dep, vec![0x42u8; 32 * 1024]).is_ok());
        assert!(fs::write(&exe_p, b"MZ-active-binary").is_ok());
        assert!(fs::write(incr_old.join("state.bin"), vec![0x11u8; 16 * 1024]).is_ok());
        assert!(fs::write(incr_new.join("state.bin"), vec![0x22u8; 16 * 1024]).is_ok());

        let old_time = SystemTime::now() - std::time::Duration::from_secs(10 * 86_400);
        let _ = maint_win32::set_dir_modified(&fp_old, old_time);
        let _ = maint_win32::set_dir_modified(&incr_old, old_time);

        let pol = Policy::default();
        let rep = prune_cargo_target_native(
            &pol,
            &tgt,
            NativeCargoPruneOpts {
                cap_mb: 0,
                max_age_days: 5,
                force_age_prune: true,
                preserve_binaries: true,
                keep_incremental_sessions: 1,
                dry_run: false,
            },
        );
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(r.pruned_entries >= 2);
            assert!(r.reclaimed_bytes > 0);
        }
        assert!(exe_p.is_file(), "active executable must be preserved");
        assert!(!old_dep.exists(), "stale unreferenced dep must be pruned");
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod clean {
    use maint_observe::clean_catalog::discover_rustup_tmp_roots_with_env;
    use maint_remediate::clean::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    #[test]
    fn decode_vscode_file_uri_handles_percent_encoding_and_ignores_remote() {
        assert_eq!(
            decode_vscode_file_uri("file:///c%3A/CODE_game-development/Small_WarThunder"),
            Some(PathBuf::from(r"c:\CODE_game-development\Small_WarThunder"))
        );
        assert_eq!(
            decode_vscode_file_uri("file:///d%3A/my%20docs/%E4%B8%AD%E6%96%87"),
            Some(PathBuf::from("d:\\my docs\\中文"))
        );
        assert_eq!(
            decode_vscode_file_uri("vscode-remote://wsl+Debian/home/devuser/dev"),
            None
        );
        assert_eq!(decode_vscode_file_uri("untitled:workspace"), None);
    }

    #[test]
    fn run_clean_fail_closes_when_protected_prefixes_empty() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path();
        let cfg_dir = home.join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        assert!(
            fs::write(
                cfg_dir.join("policy.json"),
                r#"{"protected_prefixes":[],"output_root":""}"#
            )
            .is_ok()
        );

        let dry = run_clean(CleanOpts {
            main_dir: home,
            out_dir_override: Some(home),
            categories: vec![],
            paths: vec![],
            approve: false,
            max_temp_days: 7,
            include_wsl: false,
        });
        assert!(
            dry.is_ok(),
            "dry-run must succeed even without safelist: {dry:?}"
        );

        let approved = run_clean(CleanOpts {
            main_dir: home,
            out_dir_override: Some(home),
            categories: vec!["os.user_temp".to_owned()],
            paths: vec![],
            approve: true,
            max_temp_days: 7,
            include_wsl: false,
        });
        assert!(
            approved.is_err(),
            "approve mutation must fail closed when safelist empty"
        );
    }

    #[test]
    fn discover_rustup_tmp_roots_honors_env_dev_root_and_dedups_canonical_targets() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path().join("home");
        let dev = td.path().join("dev");
        let custom_rustup = td.path().join("custom_rustup");
        assert!(fs::create_dir_all(custom_rustup.join("tmp")).is_ok());
        assert!(fs::create_dir_all(dev.join(r"rustup\tmp")).is_ok());
        assert!(fs::create_dir_all(home.join(r".rustup\tmp")).is_ok());

        let roots = discover_rustup_tmp_roots_with_env(&home, Some(&dev), Some(&custom_rustup));
        assert_eq!(roots.len(), 3);
        assert_eq!(roots[0], custom_rustup.join("tmp"));

        // Passing home/.rustup as rustup_home must deduplicate cleanly with fallback
        let dedup = discover_rustup_tmp_roots_with_env(&home, None, Some(&home.join(".rustup")));
        assert_eq!(dedup.len(), 1);
    }

    #[test]
    fn gc_drive_key_from_canonical_prefers_target_volume_over_junction_letter() {
        let k = gc_drive_key_from_canonical(
            Some(Path::new(r"\\?\R:\rustup\tmp")),
            r"C:\Users\dev\.rustup\tmp",
        );
        assert_eq!(k, "R");
    }
}

#[cfg(feature = "dedup")]
mod dedup {
    use maint_core::config::Policy;
    use maint_core::{FastHashSet, StreamFrameKind, VolumeScanBackend};
    use maint_remediate::dedup::*;
    use std::fs;
    use std::path::Path;

    #[test]
    fn dedup_finds_exact_duplicates_ignores_unique_and_git_and_respects_dry_run() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let sub = root.join("sub");
        let git_dir = root.join(".git");
        assert!(fs::create_dir_all(&sub).is_ok());
        assert!(fs::create_dir_all(&git_dir).is_ok());

        let mut payload_a = vec![b'A'; 70 * 1024];
        payload_a[70 * 1024 - 7] = b'Z';
        let mut payload_b = payload_a.clone();
        payload_b[35_000] = b'X'; // Same size & same 4KB head+tail, differs only in middle!

        let f1 = root.join("a1.bin");
        let f2 = sub.join("a2.bin");
        let f_mid_diff = sub.join("mid_diff.bin");
        let f_small = root.join("small.bin");
        let f_git = git_dir.join("pack.bin");

        assert!(fs::write(&f1, &payload_a).is_ok());
        assert!(fs::write(&f2, &payload_a).is_ok());
        // Hardlink of f1 must NOT be double-counted as reclaimable duplicate bytes on NTFS/ReFS.
        let f_hl = sub.join("a1_hardlink.bin");
        let hl_created = fs::hard_link(&f1, &f_hl).is_ok();
        assert!(fs::write(&f_mid_diff, &payload_b).is_ok());
        assert!(fs::write(&f_small, b"tiny").is_ok());
        assert!(fs::write(&f_git, &payload_a).is_ok());

        let pol = Policy {
            protected_prefixes: vec![r"C:\Windows".to_owned()],
            ..Default::default()
        };
        let cache_dir = root.join("cache_state");
        let rep = run_dedup(
            &pol,
            &DedupOpts {
                root: root.to_path_buf(),
                min_kb: 64,
                refs_clone: true,
                dry_run: true,
                cache_dir: Some(cache_dir.clone()),
                ..Default::default()
            },
        );
        assert!(rep.is_ok(), "dedup failed: {rep:?}");
        if let Ok(r) = rep {
            assert_eq!(r.scanned_files, 3);
            if hl_created {
                assert_eq!(r.hardlinks_skipped, 1);
            }
            assert_eq!(r.duplicate_groups, 1);
            assert_eq!(r.duplicate_files, 1);
            assert_eq!(r.reclaimable_bytes, 70 * 1024);
            assert_eq!(r.cloned_files, 0);
            assert!(r.dry_run);
            assert_eq!(r.groups[0].digest_algo, "blake3");
            assert_eq!(r.groups[0].digest.len(), 64);
        }
        assert!(cache_dir.join(EDGE_CACHE_FILE_BLAKE3).is_file());
        let rep2 = run_dedup(
            &pol,
            &DedupOpts {
                root: root.to_path_buf(),
                min_kb: 64,
                refs_clone: false,
                dry_run: true,
                cache_dir: Some(cache_dir.clone()),
                ..Default::default()
            },
        );
        assert!(rep2.is_ok());
        if let Ok(r2) = rep2 {
            assert_eq!(r2.duplicate_files, 1);
            assert_eq!(r2.digest_algo, "blake3");
        }
        assert!(cache_dir.join(EDGE_CACHE_FILE_BLAKE3).is_file());

        // Verify MDED06 header magic, CRC32C integrity, and single-bit flip rejection.
        let raw_cache = fs::read(cache_dir.join(EDGE_CACHE_FILE_BLAKE3)).unwrap_or_default();
        assert!(raw_cache.len() >= EDGE_CACHE_HEADER_LEN + EDGE_CACHE_RECORD_LEN);
        assert_eq!(&raw_cache[..6], b"MDED06");
        assert_eq!(
            (raw_cache.len() - EDGE_CACHE_HEADER_LEN) % EDGE_CACHE_RECORD_LEN,
            0
        );
        let parsed_ok = parse_mded06_edge_cache(&raw_cache);
        assert!(!parsed_ok.is_empty());
        let mut flipped = raw_cache.clone();
        flipped[EDGE_CACHE_HEADER_LEN + 5] ^= 0x01;
        assert!(parse_mded06_edge_cache(&flipped).is_empty());
        // Legacy MDED05 header returns empty cleanly to trigger gentle rebuild.
        let mut legacy = raw_cache;
        legacy[..6].copy_from_slice(b"MDED05");
        assert!(parse_mded06_edge_cache(&legacy).is_empty());

        #[cfg(windows)]
        if !maint_win32::is_refs_volume_path(root) {
            let link_rep = run_dedup(
                &pol,
                &DedupOpts {
                    root: root.to_path_buf(),
                    min_kb: 64,
                    execution_mode: DedupExecutionMode::NtfsImmutableHardlink,
                    dry_run: false,
                    ..Default::default()
                },
            );
            assert!(link_rep.is_ok(), "ntfs hardlink dedup failed: {link_rep:?}");
            if let Ok(lr) = link_rep {
                assert_eq!(lr.linked_files, 1);
                assert_eq!(lr.linked_bytes, 70 * 1024);
                assert_eq!(lr.execution_mode, "ntfs_immutable_hardlink");
            }
        }
    }

    #[test]
    fn dedup_3point_partial_hash_catches_middle_diff_above_12kb() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let p_a = td.path().join("a.bin");
        let p_b = td.path().join("b.bin");
        let p_small = td.path().join("small.bin");
        let len = 24 * 1024usize;
        let a = vec![0x55u8; len];
        let mut b = a.clone();
        b[len / 2] = 0xAA;
        assert!(fs::write(&p_a, &a).is_ok());
        assert!(fs::write(&p_b, &b).is_ok());
        assert!(fs::write(&p_small, vec![0x33u8; 10 * 1024]).is_ok());

        let h_a = partial_hash_blake3(&p_a, len as u64);
        let h_b = partial_hash_blake3(&p_b, len as u64);
        assert!(h_a.is_ok() && h_b.is_ok());
        assert_ne!(
            h_a.ok(),
            h_b.ok(),
            "3-point edge sample must differentiate mid block"
        );

        let ph_small = partial_hash_blake3(&p_small, 10 * 1024);
        let full_small = hash_file_stream_blake3(&p_small, 10 * 1024, 0);
        assert_eq!(
            ph_small.ok(),
            full_small.ok(),
            "<=12KiB must match full stream hash"
        );
    }

    #[test]
    fn mded05_binary_search_roundtrip_overwrites_and_bounds_entries() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let k1 = hash_path_lower128(Path::new(r"C:\Alpha\One.bin"));
        let k2 = hash_path_lower128(Path::new(r"c:\alpha\one.bin"));
        assert_eq!(k1, k2, "path key hash must normalize ASCII case");
        let k3 = hash_path_lower128(Path::new(r"C:\Alpha\Two.bin"));
        let mut live = FastHashSet::default();
        live.insert(k1);
        save_edge_cache(
            Some(td.path()),
            vec![EdgeCacheRecord {
                path_hash128: k1,
                len: 100,
                mtime_ft: 10,
                edge_blake3: [1u8; 32],
            }],
            vec![
                EdgeCacheRecord {
                    path_hash128: k1,
                    len: 200,
                    mtime_ft: 20,
                    edge_blake3: [2u8; 32],
                },
                EdgeCacheRecord {
                    path_hash128: k3,
                    len: 300,
                    mtime_ft: 30,
                    edge_blake3: [3u8; 32],
                },
            ],
            &live,
        );
        let idx = load_edge_cache(Some(td.path()));
        assert_eq!(idx.lookup(k1), Some((200, 20, [2u8; 32])));
        assert_eq!(idx.lookup(k3), Some((300, 30, [3u8; 32])));
    }

    #[test]
    fn dedup_with_sink_streams_items_and_honors_cancel() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let payload = vec![b'X'; 4096];
        assert!(std::fs::write(td.path().join("dup_a.bin"), &payload).is_ok());
        assert!(std::fs::write(td.path().join("dup_b.bin"), &payload).is_ok());
        let pol = Policy {
            protected_prefixes: Vec::new(),
            ..Default::default()
        };
        let opts = DedupOpts {
            root: td.path().to_path_buf(),
            min_kb: 1,
            scan_backend: VolumeScanBackend::WorkstealDirWalk,
            ..Default::default()
        };
        let mut sink = maint_testkit::VecStreamSink::new("dedup-test");
        assert_eq!(
            run_dedup_with_sink(&pol, &opts, Some(&mut sink))
                .map(|r| r.duplicate_groups)
                .ok(),
            Some(1)
        );
        assert!(sink.frames.iter().any(|f| f.frame == StreamFrameKind::Meta));
        assert!(sink.frames.iter().any(|f| f.frame == StreamFrameKind::Item));
        assert!(
            sink.frames
                .iter()
                .any(|f| f.frame == StreamFrameKind::Summary)
        );

        let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut cancelled_sink =
            maint_testkit::VecStreamSink::new("dedup-cancel").with_cancel_flag(cancel_flag);
        assert!(run_dedup_with_sink(&pol, &opts, Some(&mut cancelled_sink)).is_err());
    }

    #[test]
    fn fuzz_seed_regression_smoke() {
        let seeds: &[&[u8]] = &[
            b"",
            b"MDED05",
            b"MDED06\x06\x00\xff\xff\xff\xff\xff\xff\xff\xff",
            &[0u8; 64],
            &[0xFFu8; 128],
        ];
        for seed in seeds {
            let idx = parse_mded06_edge_cache(seed);
            assert!(idx.len() <= EDGE_CACHE_MAX_ENTRIES);
        }
    }
}

#[cfg(windows)]
mod governor_runner {
    use maint_remediate::governor::runner::in_boot_spike_window;

    #[test]
    fn boot_spike_window_respects_lower_upper_and_disabled_bounds() {
        assert!(in_boot_spike_window(15.0, 0.0));
        assert!(in_boot_spike_window(15.0, 14.99));
        assert!(in_boot_spike_window(15.0, 15.0));
        assert!(!in_boot_spike_window(15.0, 15.01));
        assert!(!in_boot_spike_window(0.0, 5.0));
        assert!(!in_boot_spike_window(15.0, -0.1));
    }
}

mod log_retention_retention {
    use maint_core::{TimeDelta, UtcTimestamp};
    use maint_data::save_boot_snapshot_entry;
    use maint_remediate::log_retention::retention::*;
    use serde_json::Value;
    use serde_json::json;
    use std::path::Path;

    #[test]
    fn boot_snapshots_merge_backfills_fields_and_preserves_peak_envelopes() {
        let Ok(td) = tempfile::tempdir() else { return };
        let p = td.path().join("boot-snapshots.jsonl");
        let early_sparse = json!({
            "bootTimeUtc": "2026-12-01T01:02:46Z",
            "capturedAt": "2026-12-01T01:04:00Z",
            "uptimeHours": 0.02,
            "coreBootPrivGb": 1.05,
            "earlyAppPrivGb": 0.04,
            "usedGb": 0.0
        });
        let spike_frame = json!({
            "bootTimeUtc": "2026-12-01T01:02:45Z",
            "capturedAt": "2026-12-01T01:08:00Z",
            "uptimeHours": 0.09,
            "usedGb": 11.8,
            "commitPct": 34.5,
            "standbyGb": 7.2,
            "earlyAppPrivGb": 2.4,
            "peakUsedGb": 11.8,
            "peakCommitPct": 34.5,
            "startupOffenders": ["MsMpEng#120(25s):850M", "Antigravity#99(110s):1200M"],
            "coreTopFamilies": [{"family": "MsMpEng", "privMb": 510.0}],
            "hiberbootEnabled": 0,
            "sysMainState": "Running/Automatic"
        });
        assert!(save_boot_snapshot_entry(&p, Some(&early_sparse), 10, 30).is_ok());
        let r2 = save_boot_snapshot_entry(&p, Some(&spike_frame), 10, 30);
        assert!(r2.is_ok());
        if let Ok(res) = r2 {
            assert_eq!(res.rows, 1);
        }

        let raw = std::fs::read_to_string(&p).ok();
        assert!(raw.is_some());
        let rows: Vec<Value> = raw
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row["uptimeHours"], json!(0.02));
        assert_eq!(row["coreBootPrivGb"], json!(1.05));
        assert_eq!(row["earlyAppPrivGb"], json!(2.4));
        assert_eq!(row["usedGb"], json!(11.8));
        assert_eq!(row["peakUsedGb"], json!(11.8));
        assert_eq!(row["peakCommitPct"], json!(34.5));
        assert_eq!(row["sysMainState"], json!("Running/Automatic"));
        assert_eq!(row["bootSamplesCount"], json!(2));
    }

    #[test]
    fn anomaly_seal_windows_preserve_plus_minus_adjacent_days() {
        let Ok(td) = tempfile::tempdir() else { return };
        let inc_dir = td.path().join("incidents");
        let _ = std::fs::create_dir_all(&inc_dir);
        let idx = json!({
            "incidents": [
                {"day": "2026-12-10", "id": "2026-12-10|maint"}
            ]
        });
        let _ = std::fs::write(inc_dir.join("incidents-index.json"), idx.to_string());
        let windows = collect_anomaly_seal_windows(&inc_dir, 3);
        let fallback = UtcTimestamp::now();

        let inside_before =
            parse_log_utc_date(Path::new("auto-gc-20261207T010203Z.log.gz"), fallback);
        let inside_after =
            parse_log_utc_date(Path::new("maintenance-20261213T000000Z.jsonl.gz"), fallback);
        let outside_old = parse_log_utc_date(Path::new("auto-gc-20261206-235959.log.gz"), fallback);
        let outside_future =
            parse_log_utc_date(Path::new("clean-20261214T000000Z.log.gz"), fallback);

        assert!(is_date_sealed_by_anomaly(inside_before, &windows));
        assert!(is_date_sealed_by_anomaly(inside_after, &windows));
        assert!(!is_date_sealed_by_anomaly(outside_old, &windows));
        assert!(!is_date_sealed_by_anomaly(outside_future, &windows));
    }

    #[test]
    fn trim_stream_preserves_jsonl_extension_with_compact_iso() {
        let Ok(td) = tempfile::tempdir() else { return };
        let stream = td.path().join("maintenance.jsonl");
        let arch = td.path().join("archive");
        let old_ts = (UtcTimestamp::now() - TimeDelta::days(10)).to_iso_z();
        let new_ts = UtcTimestamp::now().to_iso_z();
        let mut lines = Vec::new();
        for i in 0..30 {
            lines.push(format!(
                r#"{{"ts":"{old_ts}","level":"INFO","message":"old payload padding line index {i} xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}}"#
            ));
        }
        for i in 0..15 {
            lines.push(format!(
                r#"{{"ts":"{new_ts}","level":"INFO","message":"fresh payload padding line index {i} xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}}"#
            ));
        }
        let _ = std::fs::write(&stream, format!("{}\n", lines.join("\n")));
        let res = trim_stream_older_than_days(&stream, 3, &arch);
        assert!(res.is_some());
        let mut names = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&arch) {
            for e in rd.flatten() {
                if let Some(n) = e.file_name().to_str() {
                    names.push(n.to_owned());
                }
            }
        }
        #[cfg(feature = "full-scanners")]
        assert!(names.iter().any(|n| n.starts_with("maintenance-")
            && n.ends_with(".jsonl.gz")
            && n.contains('T')
            && n.contains("Z.jsonl.gz")));
        #[cfg(not(feature = "full-scanners"))]
        assert!(names.iter().any(|n| n.starts_with("maintenance-")
            && n.ends_with(".jsonl")
            && n.contains('T')
            && n.contains("Z.jsonl")));
    }

    #[test]
    fn retention_consolidates_loose_gz_and_evicts_7d_unsealed_only() {
        let Ok(td) = tempfile::tempdir() else { return };
        let log_dir = td.path().join("logs");
        let rep_dir = td.path().join("reports");
        let inc_dir = log_dir.join("incidents");
        let arch_dir = log_dir.join("archive");
        let main_dir = td.path().join("main");
        let _ = std::fs::create_dir_all(&log_dir);
        let _ = std::fs::create_dir_all(&rep_dir);
        let _ = std::fs::create_dir_all(&inc_dir);
        let _ = std::fs::create_dir_all(&main_dir);

        let now = UtcTimestamp::now();
        let day_10_ago = now - TimeDelta::days(10);
        let day_10_str = day_10_ago.to_compact_ymd();
        let inc_day_str = (now - TimeDelta::days(10)).to_ymd();
        // Record incident 10 days ago so logs around day_10_ago are sealed (+-3d)
        let _ = std::fs::write(
            inc_dir.join(format!("incident-{inc_day_str}-maint.md")),
            "# incident bundle\n",
        );
        let _ = std::fs::write(
            inc_dir.join("incidents-index.json"),
            json!({"incidents": [{"day": inc_day_str}]}).to_string(),
        );
        // Loose 2d old gz in root -> should be consolidated to archive/ and kept
        let loose_2d = log_dir.join(format!(
            "auto-gc-{}T000000Z.log.gz",
            (now - TimeDelta::days(2)).to_compact_ymd()
        ));
        let _ = std::fs::write(&loose_2d, b"gz-2d");
        let ft_2d = std::time::SystemTime::from(now - TimeDelta::days(2));
        if let Ok(f) = std::fs::File::options().write(true).open(&loose_2d) {
            let _ = f.set_modified(ft_2d);
        }
        // Sealed 10d old gz matching incident day -> should survive 7d eviction and land in archive/
        let sealed_10d = log_dir.join(format!("auto-gc-{day_10_str}T000000Z.log.gz"));
        let _ = std::fs::write(&sealed_10d, b"gz-sealed");
        let ft_10d = std::time::SystemTime::from(day_10_ago);
        if let Ok(f) = std::fs::File::options().write(true).open(&sealed_10d) {
            let _ = f.set_modified(ft_10d);
        }
        // Normal 10d old gz (different day far outside +-3d) -> should be evicted (>7d unsealed)
        let normal_20d_ago = now - TimeDelta::days(20);
        let unsealed_20d = log_dir.join(format!(
            "clean-{}T000000Z.log.gz",
            normal_20d_ago.to_compact_ymd()
        ));
        let _ = std::fs::write(&unsealed_20d, b"gz-old-normal");
        let ft_20d = std::time::SystemTime::from(normal_20d_ago);
        if let Ok(f) = std::fs::File::options().write(true).open(&unsealed_20d) {
            let _ = f.set_modified(ft_20d);
        }

        let res = invoke_maint_log_retention(Some(td.path()), &main_dir, true);
        assert!(res.is_ok());
        assert!(!loose_2d.exists());
        assert!(
            arch_dir
                .join(loose_2d.file_name().unwrap_or_default())
                .is_file()
        );
        assert!(!sealed_10d.exists());
        assert!(
            arch_dir
                .join(sealed_10d.file_name().unwrap_or_default())
                .is_file()
        );
        assert!(!unsealed_20d.exists());
        assert!(
            !arch_dir
                .join(unsealed_20d.file_name().unwrap_or_default())
                .exists()
        );
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod plan_engine {
    use maint_core::capabilities::{ProbeSnapshot, build_capability_registry, init_maint_home};
    use maint_core::{OutPaths, TimeDelta, UtcTimestamp};
    use maint_remediate::plan_engine::*;
    use serde_json::Value;
    use std::fs;
    use std::path::Path;

    #[test]
    fn load_and_validate_plan_accepts_ntfs_hardlink_dedup_step() {
        let Ok(td) = tempfile::tempdir() else { return };
        let home = td.path().join("home");
        let out_dir = td.path().join("out");
        let reg = build_capability_registry(ProbeSnapshot {
            maint_home: home.clone(),
            home_source: "test".to_owned(),
            out_dir: out_dir.clone(),
            system_drive: "C:".to_owned(),
            ..Default::default()
        });
        assert!(init_maint_home(&home, &reg, true).is_ok());

        let now = UtcTimestamp::now();
        let steps = vec![PlanStep {
            step_id: "S001".to_owned(),
            kind: PLAN_KIND_NTFS_HARDLINK_DEDUP.to_owned(),
            tier: maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
            action_id: td.path().join("src.bin").display().to_string(),
            target_path: td.path().join("dup.bin").display().to_string(),
            estimated_mb: 1.0,
            safe_auto: false,
        }];
        let created = now.to_rfc3339();
        let expires = (now + TimeDelta::minutes(30)).to_rfc3339();
        let home_s = home.display().to_string();
        let out_s = out_dir.display().to_string();
        let fp = compute_plan_fingerprint_sha256(&PlanFingerprintPayload {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: "plan-ntfs-dedup-test",
            created_at_utc: &created,
            expires_at_utc: &expires,
            maint_home: &home_s,
            out_dir: &out_s,
            target: "dedup",
            steps: &steps,
        })
        .unwrap_or_default();
        let plan = MaintPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: "plan-ntfs-dedup-test".to_owned(),
            created_at_utc: created,
            expires_at_utc: expires,
            maint_home: home_s,
            out_dir: out_s,
            target: "dedup".to_owned(),
            steps,
            fingerprint_sha256: fp,
        };
        let plan_p = td.path().join("plan.json");
        assert!(
            fs::write(
                &plan_p,
                maint_core::to_pretty_json(&plan).unwrap_or_default()
            )
            .is_ok()
        );
        assert!(load_and_validate_plan(&plan_p).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn apply_plan_writes_rollback_receipt_on_partial_locked_quarantine() {
        use std::os::windows::fs::OpenOptionsExt;
        let Ok(td) = tempfile::tempdir() else { return };
        let home = td.path().join("home");
        let out_dir = td.path().join("out");
        let reg = build_capability_registry(ProbeSnapshot {
            maint_home: home.clone(),
            home_source: "test".to_owned(),
            out_dir: out_dir.clone(),
            system_drive: "C:".to_owned(),
            ..Default::default()
        });
        assert!(init_maint_home(&home, &reg, true).is_ok());

        let target_dir = td.path().join("cache_partial");
        assert!(fs::create_dir_all(&target_dir).is_ok());
        let ok_file = target_dir.join("ok.bin");
        let locked_file = target_dir.join("busy.bin");
        assert!(fs::write(&ok_file, b"reclaimable").is_ok());
        assert!(fs::write(&locked_file, b"held").is_ok());
        let Ok(hold) = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_file)
        else {
            return;
        };

        let now = UtcTimestamp::now();
        let steps = vec![PlanStep {
            step_id: "S001".to_owned(),
            kind: PLAN_KIND_QUARANTINE_CLEAN.to_owned(),
            tier: maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL.to_owned(),
            action_id: "os.user_temp".to_owned(),
            target_path: target_dir.display().to_string(),
            estimated_mb: 0.01,
            safe_auto: true,
        }];
        let created = now.to_rfc3339();
        let expires = (now + TimeDelta::minutes(30)).to_rfc3339();
        let home_s = home.display().to_string();
        let out_s = out_dir.display().to_string();
        let fp = compute_plan_fingerprint_sha256(&PlanFingerprintPayload {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: "plan-partial-lock-test",
            created_at_utc: &created,
            expires_at_utc: &expires,
            maint_home: &home_s,
            out_dir: &out_s,
            target: "clean",
            steps: &steps,
        })
        .unwrap_or_default();
        let plan = MaintPlan {
            schema_version: PLAN_SCHEMA_VERSION,
            plan_id: "plan-partial-lock-test".to_owned(),
            created_at_utc: created,
            expires_at_utc: expires,
            maint_home: home_s,
            out_dir: out_s,
            target: "clean".to_owned(),
            steps,
            fingerprint_sha256: fp,
        };
        let plan_p = td.path().join("plan_partial.json");
        assert!(
            fs::write(
                &plan_p,
                maint_core::to_pretty_json(&plan).unwrap_or_default()
            )
            .is_ok()
        );

        let applied = apply_plan_file(&plan_p, &out_dir, false, true);
        assert!(applied.is_ok(), "apply_plan_file failed: {applied:?}");
        if let Ok(val) = applied {
            assert_eq!(val.get("ok").and_then(Value::as_bool), Some(true));
            assert!(
                val.get("rollbackManifest")
                    .and_then(Value::as_str)
                    .is_some_and(|p| Path::new(p).is_file())
            );
            let st = val
                .get("steps")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|s| s.get("status"))
                .and_then(Value::as_str);
            assert_eq!(st, Some("PARTIAL_QUARANTINED"));
        }
        assert!(!ok_file.exists());
        assert!(locked_file.is_file());
        drop(hold);
    }

    #[test]
    fn purge_expired_plan_quarantines_respects_ttl_and_dry_run() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let q_base = OutPaths::new(td.path()).quarantine_dir();
        let fresh = q_base.join("plan-fresh-1");
        assert!(fs::create_dir_all(&fresh).is_ok());
        assert!(fs::write(fresh.join("payload.bin"), vec![0u8; 4096]).is_ok());

        // Fresh directory is younger than 1 day -> must be skipped even with dry_run=false.
        let rep = purge_expired_plan_quarantines(td.path(), 1, false);
        assert!(rep.is_ok(), "purge failed: {rep:?}");
        if let Ok(r) = rep {
            assert_eq!(r.scanned_plans, 1);
            assert_eq!(r.eligible_plans, 0);
            assert_eq!(r.purged_plans, 0);
            assert_eq!(r.skipped_active_plans, 1);
            assert!(r.remaining_bytes >= 4096);
        }
        assert!(fresh.is_dir());

        let (cnt, bytes) = measure_quarantine_usage(td.path());
        assert_eq!(cnt, 1);
        assert!(bytes >= 4096);
    }

    #[test]
    fn purge_expired_plan_quarantines_for_home_uses_caller_policy_and_dry_run_matches_approve() {
        use std::time::{Duration, SystemTime};

        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let primary_home = td.path().join("primary-home");
        let secondary_home = td.path().join("secondary-home");
        let out_dir = td.path().join("out");
        let q_base = OutPaths::new(&out_dir).quarantine_dir();
        let expired = q_base.join("plan-expired-1");
        assert!(fs::create_dir_all(primary_home.join("config")).is_ok());
        assert!(fs::create_dir_all(secondary_home.join("config")).is_ok());
        assert!(fs::create_dir_all(&expired).is_ok());

        let receipt = expired.join(maint_core::config::catalog::FILE_ROLLBACK_JSON);
        let Ok(f) = fs::File::create(&receipt) else {
            return;
        };
        let _ = f.set_modified(SystemTime::now() - Duration::from_secs(10 * 86_400));
        drop(f);
        assert!(fs::write(expired.join("payload.bin"), vec![1u8; 2048]).is_ok());

        // Primary home protects an unrelated dir (allows purging `out_dir/quarantine`);
        // secondary home protects `out_dir/quarantine`.
        let unrelated = td.path().join("unrelated-protected");
        let primary_policy = serde_json::json!({
            "protected_prefixes": [unrelated.to_string_lossy()]
        });
        let secondary_policy = serde_json::json!({
            "protected_prefixes": [q_base.to_string_lossy()]
        });
        assert!(
            fs::write(
                primary_home.join("config").join("policy.json"),
                primary_policy.to_string()
            )
            .is_ok()
        );
        assert!(
            fs::write(
                secondary_home.join("config").join("policy.json"),
                secondary_policy.to_string()
            )
            .is_ok()
        );

        // Under secondary home, BOTH dry-run and approve must fail-closed with ERROR:.
        let sec_dry = maint_remediate::plan_engine::purge_expired_plan_quarantines_for_home(
            &secondary_home,
            &out_dir,
            7,
            true,
        );
        assert!(sec_dry.is_ok(), "secondary dry-run failed: {sec_dry:?}");
        if let Ok(r) = sec_dry {
            assert_eq!(r.eligible_plans, 1);
            assert_eq!(r.reclaimed_bytes, 0);
            assert_eq!(r.items.len(), 1);
            assert!(
                r.items[0].status.starts_with("ERROR:"),
                "dry-run must match protected refusal, got {:?}",
                r.items[0].status
            );
        }
        let sec_app = maint_remediate::plan_engine::purge_expired_plan_quarantines_for_home(
            &secondary_home,
            &out_dir,
            7,
            false,
        );
        assert!(sec_app.is_ok(), "secondary approve failed: {sec_app:?}");
        if let Ok(r) = sec_app {
            assert_eq!(r.purged_plans, 0);
            assert_eq!(r.items.len(), 1);
            assert!(
                r.items[0].status.starts_with("ERROR:"),
                "approve must refuse protected path, got {:?}",
                r.items[0].status
            );
        }
        assert!(expired.is_dir());

        // Under primary home, caller policy applies -> dry-run predicts purge and approve succeeds.
        let pri_dry = maint_remediate::plan_engine::purge_expired_plan_quarantines_for_home(
            &primary_home,
            &out_dir,
            7,
            true,
        );
        assert!(pri_dry.is_ok(), "primary dry-run failed: {pri_dry:?}");
        if let Ok(r) = pri_dry {
            assert_eq!(r.eligible_plans, 1);
            assert!(r.reclaimed_bytes >= 2048);
            assert_eq!(r.items.len(), 1);
            assert_eq!(r.items[0].status, "DRYRUN_WOULD_PURGE");
        }
        let pri_app = maint_remediate::plan_engine::purge_expired_plan_quarantines_for_home(
            &primary_home,
            &out_dir,
            7,
            false,
        );
        assert!(pri_app.is_ok(), "primary approve failed: {pri_app:?}");
        if let Ok(r) = pri_app {
            assert_eq!(r.purged_plans, 1);
            assert_eq!(r.items.len(), 1);
            assert_eq!(r.items[0].status, "PURGED");
        }
        assert!(!expired.exists());
    }

    #[test]
    fn load_and_validate_plan_rejects_legacy_v0_and_checks_streamed_fingerprint() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path().join("home");
        let out_dir = td.path().join("out");
        let reg = build_capability_registry(ProbeSnapshot {
            maint_home: home.clone(),
            home_source: "test".to_owned(),
            out_dir: out_dir.clone(),
            system_drive: "C:".to_owned(),
            ..Default::default()
        });
        assert!(init_maint_home(&home, &reg, true).is_ok());

        let now = UtcTimestamp::now();
        let created = now.to_rfc3339();
        let expires = (now + TimeDelta::minutes(30)).to_rfc3339();
        let home_s = home.display().to_string();
        let out_s = out_dir.display().to_string();
        let fp = compute_plan_fingerprint_sha256(&PlanFingerprintPayload {
            schema_version: 0,
            plan_id: "p-v0",
            created_at_utc: &created,
            expires_at_utc: &expires,
            maint_home: &home_s,
            out_dir: &out_s,
            target: "clean",
            steps: &[],
        })
        .unwrap_or_default();
        let v0_plan = MaintPlan {
            schema_version: 0,
            plan_id: "p-v0".to_owned(),
            created_at_utc: created,
            expires_at_utc: expires,
            maint_home: home_s,
            out_dir: out_s,
            target: "clean".to_owned(),
            steps: Vec::new(),
            fingerprint_sha256: fp,
        };
        let p_v0 = td.path().join("plan_v0.json");
        assert!(fs::write(&p_v0, serde_json::to_string(&v0_plan).unwrap_or_default()).is_ok());
        assert!(load_and_validate_plan(&p_v0).is_err());

        let ledger_out = td.path().join("ledger_out");
        assert!(fs::create_dir_all(&ledger_out).is_ok());
        let ev = maint_observe::storage_reclaim::ReclaimLedgerEvent {
            schema: 2,
            event_id: "reclaim|op-1".to_owned(),
            ts: UtcTimestamp::now().to_rfc3339(),
            day: UtcTimestamp::now().to_ymd(),
            source: "clean".to_owned(),
            mode: "AUTO".to_owned(),
            op_id: "op-1".to_owned(),
            disk_reclaimed_mib: 12.5,
            ..Default::default()
        };
        let first =
            maint_remediate::reclaim_ledger::write_reclaim_event(&ledger_out, &home, ev.clone());
        let dup = maint_remediate::reclaim_ledger::write_reclaim_event(&ledger_out, &home, ev);
        assert!(matches!(first, Ok(true)));
        assert!(matches!(dup, Ok(false)));
    }
}

#[cfg(all(windows, feature = "full-scanners", feature = "sqlite-sessions"))]
mod sessions_pipeline_adapters {
    use maint_core::FastHashMap;
    use maint_core::config::{AgentAdapterSpec, Policy};
    use maint_remediate::sessions_pipeline::adapters::*;
    use maint_sessions::core::WorkspaceNormCfg;
    use std::collections::HashSet;

    fn spec(
        id: &str,
        kind: &str,
        stores: &[&str],
        bins: &[&str],
        db_rel: &str,
        extra: &[&str],
        rollout: &str,
    ) -> maint_core::config::AgentAdapterSpec {
        maint_core::config::AgentAdapterSpec {
            id: id.to_owned(),
            kind: kind.to_owned(),
            store_paths: stores.iter().map(|s| (*s).to_owned()).collect(),
            bin_paths: bins.iter().map(|s| (*s).to_owned()).collect(),
            db_rel: db_rel.to_owned(),
            extra_cache_dirs: extra.iter().map(|s| (*s).to_owned()).collect(),
            rollout_rel: rollout.to_owned(),
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn custom_agent_adapter_spec_overrides_defaults_and_discovers_light_store() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(td) = dir else { return };
        let home = td.path();
        let custom_store = home.join(".my-agent");
        assert!(std::fs::create_dir_all(&custom_store).is_ok());
        assert!(std::fs::write(custom_store.join("trace.jsonl"), "{}\n").is_ok());

        let pol = Policy {
            agent_adapters: vec![
                spec("my-agent", "light", &["~/.my-agent"], &[], "", &[], ""),
                AgentAdapterSpec {
                    enabled: false,
                    ..spec(
                        "disabled-agent",
                        "light",
                        &["~/.disabled"],
                        &[],
                        "",
                        &[],
                        "",
                    )
                },
            ],
            ..Default::default()
        };
        let effective = maint_observe::discovery::resolve_effective_adapters(Some(&pol));
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].id, "my-agent");

        let mut db_cache = FastHashMap::default();
        let gob_stems = HashSet::new();
        let mp_ids = HashSet::new();
        let ledger_map = FastHashMap::default();
        let ws_norm = WorkspaceNormCfg::default();
        let roam = home.join("Roaming");
        let dist = td.path().join("dist");
        let mut args = AdapterCollectArgs {
            home,
            roam_app: &roam,
            mode: "audit",
            hot_days: 3,
            comp_days: 3,
            policy_cfg: &pol.agent_storage_governance,
            noise_keywords: &pol.memory_bridge.noise_keywords,
            gob_stems: &gob_stems,
            mp_distill_ids: &mp_ids,
            distilled_root: &dist,
            db_cache: &mut db_cache,
            active_conv: "",
            ledger_sess_map: &ledger_map,
            workspace_norm: &ws_norm,
        };
        let (_rows, stats) = collect_by_adapter_specs(&effective, &mut args);
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].agent, "my-agent");
    }

    #[test]
    fn auto_present_readonly_discovers_present_store_and_explicit_only_skips() {
        let Ok(td) = tempfile::tempdir() else { return };
        let home = td.path();
        let main_dir = home.join("maint-home");
        let cfg_dir = main_dir.join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        let doc = maint_core::config::CatalogOverridesDoc {
            agent_catalog: Some(maint_core::config::AgentCatalogOverrideCfg {
                adapters: vec![
                    spec(
                        "sample-agent",
                        "light",
                        &["~/.sample-agent"],
                        &[],
                        "",
                        &[],
                        "",
                    ),
                    spec(
                        "absent-agent",
                        "light",
                        &["~/.absent-agent"],
                        &[],
                        "",
                        &[],
                        "",
                    ),
                ],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            std::fs::write(
                cfg_dir.join("catalog-overrides.local.json"),
                serde_json::to_string(&doc).unwrap_or_default()
            )
            .is_ok()
        );

        let present_store = home.join(".sample-agent").join("projects").join("demo");
        assert!(std::fs::create_dir_all(&present_store).is_ok());
        assert!(std::fs::write(
            present_store.join("c1.jsonl"),
            r#"{"type":"user","cwd":"R:/CODE/demo","message":{"role":"user","content":"Fix WAL sidecar WOF check"}}"#
        )
        .is_ok());

        let roam = home.join("Roaming");
        let pol_auto = Policy::default();
        let discovered = maint_observe::discovery::resolve_effective_adapters_for_home(
            Some(&pol_auto),
            home,
            &roam,
            Some(&main_dir),
        );
        assert!(discovered.iter().any(|a| a.id == "sample-agent"));
        assert!(!discovered.iter().any(|a| a.id == "absent-agent"));

        let mut pol_explicit = Policy::default();
        pol_explicit.session_governance.adapter_discovery_mode = "explicit_only".to_owned();
        let skipped = maint_observe::discovery::resolve_effective_adapters_for_home(
            Some(&pol_explicit),
            home,
            &roam,
            Some(&main_dir),
        );
        assert!(skipped.is_empty());
    }
}

#[cfg(all(windows, feature = "full-scanners", feature = "sqlite-sessions"))]
mod sessions_pipeline {
    use maint_core::config::Policy;
    use maint_core::config::catalog::ACTION_KIND_SEAL_COLD_ARCHIVE;
    use maint_core::config::{AgentAdapterSpec, SessionLifecyclePreset, SubAgentGcCfg};
    use maint_remediate::sessions_pipeline::lifecycle::select_bounded_l4_seal_candidates;
    use maint_remediate::sessions_pipeline::subagent_gc::{
        execute_subagent_gc_items, select_bounded_subagent_gc_candidates,
    };
    use maint_remediate::sessions_pipeline::*;
    use std::path::Path;
    use tempfile::tempdir;

    #[test]
    fn lifecycle_tick_respects_opt_in_default_and_fail_closed_l4_seal_guard() {
        let Ok(td) = tempdir() else { return };
        let main_dir = td.path().join("home_cfg");
        let user_home = td.path().join("user");
        let out_dir = td.path().join("out");
        assert!(std::fs::create_dir_all(main_dir.join("config")).is_ok());
        assert!(std::fs::create_dir_all(user_home.join(".codex").join(".tmp")).is_ok());
        assert!(std::fs::create_dir_all(&out_dir).is_ok());

        let def_pol = Policy::default();
        let skipped = run_session_lifecycle_tick(&SessionLifecycleOpts {
            main_dir: &main_dir,
            home: &user_home,
            out_dir: &out_dir,
            policy: &def_pol,
            dry_run: false,
            approve: true,
            lifecycle_auto: true,
            force_interval: false,
            skip_gateway: true,
            full_ledger_sync: false,
            skip_ledger_write: true,
            mode_override: None,
            target_agents: &[],
            reclaim_categories: &[],
            include_l1_compact: None,
            include_l4_seal: None,
            sync_memory_bridge: Some(false),
            subagent_gc_mode_override: None,
            subagent_min_age_override: None,
            backfill_fts_limit: None,
        })
        .ok();
        assert!(
            skipped
                .as_ref()
                .is_some_and(|r| r.skipped && r.status == "SKIPPED_DISABLED")
        );

        let mut pol = Policy::default();
        pol.session_governance = maint_core::config::SessionGovernanceCfg::preset(
            &pol.session_governance,
            SessionLifecyclePreset::FullLifecycleVault,
        );
        pol.agent_adapters = vec![AgentAdapterSpec {
            id: "codex".to_owned(),
            kind: "codex".to_owned(),
            store_paths: vec![user_home.join(".codex").display().to_string()],
            enabled: true,
            ..Default::default()
        }];
        let cands = vec![
            ReclaimCandidateItem {
                rule_id: maint_core::config::catalog::RULE_SESSION_SUBAGENT_COLD.to_owned(),
                agent: "antigravity".to_owned(),
                title: "undistilled cold".to_owned(),
                path: user_home.join(".codex").display().to_string(),
                bytes: 4096,
                mb: 0.01,
                action_kind: ACTION_KIND_SEAL_COLD_ARCHIVE.to_owned(),
                tier: maint_core::config::catalog::ACCESS_TIER_ELEVATED_SYSTEM.to_owned(),
                safe_auto: false,
                session_id: "u1".to_owned(),
                age_days: 45.0,
                require_distilled: true,
                distilled_verified: false,
                is_subagent: true,
                role_label: String::new(),
                signal_score: 20,
                pinned: false,
                parent_active: false,
            },
            ReclaimCandidateItem {
                rule_id: maint_core::config::catalog::RULE_SESSION_SUBAGENT_COLD.to_owned(),
                agent: "antigravity".to_owned(),
                title: "distilled cold".to_owned(),
                path: user_home.join(".codex").display().to_string(),
                bytes: 4096,
                mb: 0.01,
                action_kind: ACTION_KIND_SEAL_COLD_ARCHIVE.to_owned(),
                tier: maint_core::config::catalog::ACCESS_TIER_ELEVATED_SYSTEM.to_owned(),
                safe_auto: false,
                session_id: "u2".to_owned(),
                age_days: 45.0,
                require_distilled: true,
                distilled_verified: true,
                is_subagent: true,
                role_label: String::new(),
                signal_score: 20,
                pinned: false,
                parent_active: false,
            },
        ];
        let filtered = select_bounded_l4_seal_candidates(&cands, &pol, &[], &[], &[]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].session_id, "u2");

        let dry = run_session_lifecycle_tick(&SessionLifecycleOpts {
            main_dir: &main_dir,
            home: &user_home,
            out_dir: &out_dir,
            policy: &pol,
            dry_run: true,
            approve: false,
            lifecycle_auto: true,
            force_interval: false,
            skip_gateway: true,
            full_ledger_sync: false,
            skip_ledger_write: true,
            mode_override: None,
            target_agents: &[],
            reclaim_categories: &[],
            include_l1_compact: None,
            include_l4_seal: None,
            sync_memory_bridge: Some(false),
            subagent_gc_mode_override: None,
            subagent_min_age_override: None,
            backfill_fts_limit: None,
        })
        .ok();
        assert!(dry.as_ref().is_some_and(|r| {
            r.dry_run
                && r.status == "DRY_RUN"
                && r.schema_version == "maint.distill.v1"
                && r.reclaim_executed_count == 0
        }));
        // Zero-adapter guard: preserve existing non-empty sessions-index.jsonl and emit warning.
        let idx_p = maint_core::config::OutPaths::new(&out_dir).sessions_index();
        if let Some(parent) = idx_p.parent() {
            assert!(std::fs::create_dir_all(parent).is_ok());
        }
        assert!(std::fs::write(&idx_p, b"{\"sessionId\":\"keep-me\"}\n").is_ok());
        let empty_pol = Policy {
            session_governance: maint_core::config::SessionGovernanceCfg {
                adapter_discovery_mode: "explicit_only".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        };
        let zero_rep = maint_remediate::sessions_pipeline::run_unified_pipeline(
            &maint_remediate::sessions_pipeline::UnifiedPipelineOpts {
                mode: "audit",
                home: &user_home,
                out_dir: &out_dir,
                policy_cfg: &empty_pol.agent_storage_governance,
                main_dir: Some(&main_dir),
                policy: Some(&empty_pol),
                skip_gateway: true,
                usage_csv_file: None,
                full_ledger_sync: false,
            },
        );
        assert!(zero_rep.is_ok(), "zero-adapter audit failed: {zero_rep:?}");
        if let Ok(rep) = zero_rep {
            assert_eq!(rep.schema_version, "maint.distill.v1");
            assert_eq!(rep.agents_detected, 0);
            assert!(
                rep.warnings
                    .iter()
                    .any(|w| w.contains("no agent adapters configured"))
            );
            assert!(
                rep.warnings
                    .iter()
                    .any(|w| w.contains("preserved existing non-empty"))
            );
        }
        let kept = std::fs::read_to_string(&idx_p).unwrap_or_default();
        assert!(kept.contains("keep-me"));
    }

    #[test]
    fn subagent_gc_respects_fail_closed_guards_and_quarantines_safely() {
        let Ok(td) = tempdir() else { return };
        let user_home = td.path().join("user");
        let out_dir = td.path().join("out");
        let root = user_home.join(".codex").join("sessions");
        assert!(std::fs::create_dir_all(&root).is_ok());
        assert!(std::fs::create_dir_all(&out_dir).is_ok());
        let mk = |name: &str| {
            let p = root.join(name);
            let _ = std::fs::write(&p, b"{}\n");
            p.display().to_string()
        };
        let p_undist = mk("undistilled.jsonl");
        let p_pinned = mk("pinned.jsonl");
        let p_highsig = mk("highsig.jsonl");
        let p_parent_hot = mk("parenthot.jsonl");
        let p_eligible = mk("eligible.jsonl");

        let pol = Policy {
            agent_adapters: vec![AgentAdapterSpec {
                id: "codex".to_owned(),
                kind: "codex".to_owned(),
                store_paths: vec![user_home.join(".codex").display().to_string()],
                enabled: true,
                ..Default::default()
            }],
            session_governance: maint_core::config::SessionGovernanceCfg {
                subagent_gc: SubAgentGcCfg {
                    enabled: true,
                    mode: "quarantine_after_distill".to_owned(),
                    min_age_days: 7,
                    require_distilled_backup: true,
                    require_parent_inactive: true,
                    preserve_pinned: true,
                    preserve_high_signal_above: 75,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let base = |id: &str, path: String| ReclaimCandidateItem {
            rule_id: "session.subagent_cold".to_owned(),
            agent: "codex".to_owned(),
            title: "subagent".to_owned(),
            path,
            bytes: 2048,
            mb: 0.01,
            action_kind: ACTION_KIND_SEAL_COLD_ARCHIVE.to_owned(),
            tier: maint_core::config::catalog::ACCESS_TIER_ELEVATED_SYSTEM.to_owned(),
            safe_auto: false,
            session_id: id.to_owned(),
            age_days: 14.0,
            require_distilled: true,
            distilled_verified: true,
            is_subagent: true,
            role_label: "reviewer".to_owned(),
            signal_score: 30,
            pinned: false,
            parent_active: false,
        };
        let mut c1 = base("s1", p_undist);
        c1.distilled_verified = false;
        let mut c2 = base("s2", p_pinned);
        c2.pinned = true;
        let mut c3 = base("s3", p_highsig);
        c3.signal_score = 80;
        let mut c4 = base("s4", p_parent_hot);
        c4.parent_active = true;
        let c5 = base("s5", p_eligible.clone());

        let cands = vec![c1, c2, c3, c4, c5];
        let picked = select_bounded_subagent_gc_candidates(
            &cands,
            &pol,
            "quarantine_after_distill",
            None,
            &[],
        );
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].session_id, "s5");

        let selected_owned: Vec<ReclaimCandidateItem> = picked.into_iter().cloned().collect();
        let (cnt, _mb, exec, rp, warn) = execute_subagent_gc_items(
            &out_dir,
            None,
            &pol,
            "quarantine_after_distill",
            &selected_owned,
        );
        assert!(warn.is_empty());
        assert_eq!(cnt, 1);
        assert_eq!(exec.len(), 1);
        assert!(rp.as_ref().is_some_and(|r| r.is_file()));
        assert!(!Path::new(&p_eligible).exists());
    }
}

#[cfg(all(windows, feature = "full-scanners", feature = "sqlite-sessions"))]
mod sessions_pipeline_report {
    use maint_core::config::Policy;
    use maint_remediate::sessions_pipeline::report::*;

    #[test]
    fn collect_gateway_memory_counts_aggregates_only_without_exposing_text() {
        let Ok(td) = tempfile::tempdir() else { return };
        let mdir = td.path().join(".config").join("gateway").join("memory");
        assert!(std::fs::create_dir_all(&mdir).is_ok());
        let idx = serde_json::json!({
            "version": 1,
            "files": {
                "m1.md": { "memory": { "scope": "global", "text": "secret preference" } },
                "m2.md": { "memory": { "scope": "project:github.com/a/b", "text": "repo fact" } }
            }
        });
        assert!(std::fs::write(mdir.join("index.json"), idx.to_string()).is_ok());
        let mut pol = Policy::default();
        pol.session_governance.gateway_interop.push(
            maint_core::config::session_cfg::GatewayInteropProfileCfg {
                id: "gateway".to_owned(),
                enabled: true,
                memory_index_json: "~/.config/gateway/memory/index.json".to_owned(),
                ..Default::default()
            },
        );
        assert_eq!(
            collect_gateway_memory_counts(td.path(), Some(&pol)),
            (2, 1, 1)
        );
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod wsl_clean {
    use maint_remediate::wsl_clean::*;

    #[test]
    fn parse_wsl_clean_stdout_collects_actions_and_freed_totals() {
        let sample = "\
    ACT|B3|/home/u/.cache/pip|10485760|CLEANED|cache pruned
    ACT|A10|/home/u/.vscode-server/bin/old|20971520|DRYRUN|stale vscode-server
    ";
        let rep = parse_wsl_clean_stdout("Ubuntu", sample);
        assert_eq!(rep.distro, "Ubuntu");
        assert_eq!(rep.actions.len(), 2);
        assert!((rep.total_freed_mb - 10.0).abs() < 0.01);
        assert_eq!(rep.actions[1].status, "DRYRUN");
    }

    #[test]
    fn build_wsl_clean_script_includes_b5_formal_cache_and_protects_toolchains() {
        let cfg = maint_core::config::WslCleanCfg {
            rules: vec![
                maint_core::config::WslCleanRuleSpec {
                    id: "B5_QEMU_STAGE".to_owned(),
                    kind: "delete_glob".to_owned(),
                    rel_path: ".cache/qemu-stage0".to_owned(),
                    keep_count: 0,
                    max_age_days: 7,
                    enabled: true,
                },
                maint_core::config::WslCleanRuleSpec {
                    id: "BAD_TRAVERSAL".to_owned(),
                    kind: "delete_glob".to_owned(),
                    rel_path: "../.ssh".to_owned(),
                    keep_count: 0,
                    max_age_days: 0,
                    enabled: true,
                },
                maint_core::config::WslCleanRuleSpec {
                    id: "PROTECTED_KANI".to_owned(),
                    kind: "delete_glob".to_owned(),
                    rel_path: ".kani/kani-0.68.0".to_owned(),
                    keep_count: 0,
                    max_age_days: 0,
                    enabled: true,
                },
            ],
            ..Default::default()
        };
        let gov = maint_core::config::WslGovCfg::default();
        let script = build_wsl_clean_script(&cfg, &gov, true);
        assert!(script.contains("# B5 WSL Rust / Formal / QEMU toolchain ephemeral build caches"));
        assert!(script.contains("$HOME/.cargo-target-wsl"));
        assert!(script.contains("$HOME/.cache/formal-kani-target"));
        assert!(script.contains("$HOME/.cache/qemu-stage0"));
        assert!(script.contains("$HOME/.cache/sccache"));
        assert!(script.contains("B5_QEMU_STAGE"));
        assert!(!script.contains("BAD_TRAVERSAL"));
        assert!(!script.contains("PROTECTED_KANI"));
        assert!(!script.contains("rm -rf \"$HOME/.rustup\""));
        assert!(!script.contains("rm -rf \"$HOME/.kani\""));

        let parsed = parse_wsl_clean_stdout(
            "Ubuntu",
            "ACT|B5|/home/u/.cargo-target-wsl|52428800|CLEANED|wsl cargo/formal build cache pruned\n",
        );
        assert_eq!(parsed.actions.len(), 1);
        assert_eq!(parsed.actions[0].id, "B5");
        assert!((parsed.total_freed_mb - 50.0).abs() < 0.01);
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod orphan_wal_opt_in_tests {
    use maint_core::config::Policy;
    use maint_core::config::catalog::RULE_SESSION_ORPHAN_WAL;
    use maint_remediate::sessions_pipeline::{
        allows_protected_orphan_wal_quarantine, is_verified_orphan_wal_sidecar,
    };

    #[test]
    fn orphan_wal_opt_in_is_default_off_strictly_validated_and_checks_parent_db() {
        let Ok(tmp) = maint_core::TempStageDir::create("maint_orphan_wal_opt_in") else {
            return;
        };
        let root = tmp.path();
        let active_db = root.join("active.db");
        let active_wal = root.join("active.db-wal");
        let orphan_wal = root.join("gone.db-wal");
        let orphan_shm = root.join("gone.sqlite-shm");
        let unrelated = root.join("notes.txt");
        assert!(std::fs::write(&active_db, b"db").is_ok());
        assert!(std::fs::write(&active_wal, b"wal").is_ok());
        assert!(std::fs::write(&orphan_wal, b"wal").is_ok());
        assert!(std::fs::write(&orphan_shm, b"shm").is_ok());
        assert!(std::fs::write(&unrelated, b"txt").is_ok());

        assert!(!is_verified_orphan_wal_sidecar(&active_wal));
        assert!(!is_verified_orphan_wal_sidecar(&unrelated));
        assert!(is_verified_orphan_wal_sidecar(&orphan_wal));
        assert!(is_verified_orphan_wal_sidecar(&orphan_shm));

        let mut pol = Policy::default();
        // Default OFF even when sidecar is verified orphan.
        assert!(!allows_protected_orphan_wal_quarantine(
            &pol,
            RULE_SESSION_ORPHAN_WAL,
            &orphan_wal
        ));

        // Validation rejects arbitrary rule IDs.
        pol.session_governance.protected_prefix_orphan_rules = vec!["session.other".to_owned()];
        assert!(pol.session_governance.validate().is_err());

        // Opt-in allows verified orphan WAL only (rejects wrong rule, active DB WAL, non-WAL file).
        pol.session_governance.protected_prefix_orphan_rules =
            vec![RULE_SESSION_ORPHAN_WAL.to_owned()];
        assert!(pol.session_governance.validate().is_ok());
        assert!(allows_protected_orphan_wal_quarantine(
            &pol,
            RULE_SESSION_ORPHAN_WAL,
            &orphan_wal
        ));
        assert!(!allows_protected_orphan_wal_quarantine(
            &pol,
            RULE_SESSION_ORPHAN_WAL,
            &active_wal
        ));
        assert!(!allows_protected_orphan_wal_quarantine(
            &pol,
            RULE_SESSION_ORPHAN_WAL,
            &unrelated
        ));
        assert!(!allows_protected_orphan_wal_quarantine(
            &pol,
            "session.other",
            &orphan_wal
        ));
    }
}
