pub mod cargo_buckets;
pub mod cargo_pruner;
mod dormant_scan;
pub mod ecosystem;
pub mod executors;
pub mod git_probe;
pub mod rules;
pub mod runner;
pub mod scanners;

pub use ecosystem::{
    evaluate_ecosystem_artifacts, DeadToolchainBuildHit, EnrichedDormantArtifact, GcRootsIndex,
};
pub use rules::{AutoGcRuleSpec, AUTOGC_RULES};

pub use runner::{
    run_auto_gc, run_auto_gc_with_sink, AutoGcCandidate, AutoGcExecutedEntry, AutoGcOpts,
    AutoGcReport,
};
pub use scanners::{
    collect_redundant_incremental_sessions, discover_cargo_registry_src_roots,
    evaluate_dev_watermark, evaluate_watched_data_drives,
};

#[cfg(test)]
mod tests {
    use super::{
        collect_redundant_incremental_sessions, evaluate_dev_watermark, executors, run_auto_gc,
        AutoGcCandidate, AutoGcOpts,
    };
    use maint_core::config::AutoGcCfg;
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
    fn watermark_pct_mode_and_unified_red_fallback_behave_consistently() {
        let mut cfg = AutoGcCfg {
            watermark_red_gb: 0.0,
            ..Default::default()
        };
        // Default gb mode uses unified 20.0GB red fallback when unset (no 22.0GB split).
        assert_eq!(
            super::evaluate_dev_watermark(Some(21.0), Some(200.0), &cfg),
            "YELLOW"
        );
        assert_eq!(
            super::evaluate_dev_watermark(Some(19.0), Some(200.0), &cfg),
            "RED"
        );

        // Pct mode switches dynamically based on volume size.
        cfg.watermark_mode = "pct".to_owned();
        cfg.watermark_yellow_pct = 30.0;
        cfg.watermark_red_pct = 15.0;
        // 50 / 200 = 25% -> YELLOW (<30%, >=15%)
        assert_eq!(
            super::evaluate_dev_watermark(Some(50.0), Some(200.0), &cfg),
            "YELLOW"
        );
        // 25 / 200 = 12.5% -> RED (<15%)
        assert_eq!(
            super::evaluate_dev_watermark(Some(25.0), Some(200.0), &cfg),
            "RED"
        );
        // 80 / 200 = 40% -> GREEN
        assert_eq!(
            super::evaluate_dev_watermark(Some(80.0), Some(200.0), &cfg),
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
            super::evaluate_watched_data_drives(&[mk_vol(60.0)], &cfg),
            (Some(60.0), "GREEN")
        );
        assert_eq!(
            super::evaluate_watched_data_drives(&[mk_vol(42.5)], &cfg),
            (Some(42.5), "YELLOW")
        );
        assert_eq!(
            super::evaluate_watched_data_drives(&[mk_vol(19.0)], &cfg),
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

            assert!(fs::write(
                rust_ws.join("Cargo.toml"),
                "[workspace]\nmembers = [\"crates/core_lib\"]\n"
            )
            .is_ok());
            assert!(fs::write(
                ws_crate.join("Cargo.toml"),
                "[package]\nname = \"core-lib\"\n"
            )
            .is_ok());
            assert!(fs::write(node_app.join("package.json"), "{\"name\":\"web\"}\n").is_ok());
            assert!(fs::write(
                nested_ignored.join("package.json"),
                "{\"name\":\"should-prune\"}\n"
            )
            .is_ok());
            assert!(fs::write(py_app.join("pyproject.toml"), "[project]\nname = \"ml\"\n").is_ok());

            let pol = maint_core::config::Policy {
                code_roots: vec![code_root.display().to_string()],
                ..Default::default()
            };
            let discovered = super::scanners::discover_dev_projects_kondo(&pol, dir.path());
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
        let found = super::scanners::bucket_top_level_crates(td.path());
        assert!(found.iter().any(|c| c == "opentoys-desktop"));
    }

    #[test]
    fn mode_classification_distinguishes_audit_only_from_auto_safe() {
        let dir = std::env::temp_dir();
        let mut pol = maint_core::config::Policy::default();
        pol.autogc.auto_safe_tier1 = false;
        let opts = AutoGcOpts::new(&dir);
        assert_eq!(
            super::runner::resolve_effective_mode_str(&opts, &pol),
            "AUDIT_ONLY"
        );
        pol.autogc.auto_safe_tier1 = true;
        assert_eq!(
            super::runner::resolve_effective_mode_str(&opts, &pol),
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

        let skip_roots = super::scanners::resolve_toolchain_store_roots_with_env(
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
            // Configure absurdly large boot_quiet_minutes + permissive m1_full_gb=0 so deferral triggers reliably.
            let pol_p = cfg_dir.path().join(r"config\policy.json");
            let pol_raw = fs::read_to_string(&pol_p).unwrap_or_default();
            if let Ok(mut pv) = serde_json::from_str::<serde_json::Value>(&pol_raw) {
                pv["autogc"]["boot_quiet_minutes"] = serde_json::json!(999_999.0);
                pv["thresholds"]["m1_full_gb"] = serde_json::json!(0.1);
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
        let found = super::scanners::discover_dev_projects_kondo(&pol, td.path());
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

        let (hits, _) = super::evaluate_ecosystem_artifacts(&pol, td.path(), 0.0, 1_048_576, false);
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
        let found = super::scanners::discover_dev_projects_kondo(&pol, td.path());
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
            super::scanners::collect_redundant_incremental_sessions(&tgt, 1.0, 1);
        assert!(freed > 0);
        assert!(
            victims.iter().any(|p| p == &incr_old),
            "victims={victims:?}"
        );

        let pol = maint_core::config::Policy {
            code_roots: vec![td.path().to_string_lossy().into_owned()],
            ..Default::default()
        };
        let (hits, _) =
            super::evaluate_ecosystem_artifacts(&pol, td.path(), 0.0, 512 * 1024, false);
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
        let (hits_default, _) =
            super::evaluate_ecosystem_artifacts(&pol, td.path(), 30.0, 512 * 1024, true);
        assert!(hits_default.is_empty(), "hits_default={hits_default:?}");

        // Opt in nested discovery + independent subcache age: catches cold nested .mypy_cache while sparing active .venv.
        pol.autogc.dormant_include_nested_artifacts = true;
        pol.autogc.dormant_subcache_independent_age = true;
        let (hits_opt, _) =
            super::evaluate_ecosystem_artifacts(&pol, td.path(), 30.0, 512 * 1024, false);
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
        let (hits_prot, _) =
            super::evaluate_ecosystem_artifacts(&pol, td.path(), 30.0, 512 * 1024, false);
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

        let gc_roots = super::GcRootsIndex::build(&pol, td.path(), &[]);
        let mut nid = 0usize;
        let mut alloc = || {
            nid += 1;
            format!("GC-{nid:02}")
        };
        let scan1 = super::git_probe::scan_git_repositories_for_autogc(
            &pol,
            td.path(),
            &gc_roots,
            true,
            &[],
            &mut alloc,
        );
        assert_eq!(scan1.candidates.len(), 3, "cands={:?}", scan1.candidates);
        assert!(scan1
            .candidates
            .iter()
            .any(|c| c.action_kind == "RemovePathsSidecar" && c.safe_auto));
        assert!(scan1
            .candidates
            .iter()
            .any(|c| c.action_kind == "GitMaintain" && c.safe_auto));

        // Adding `.git/index.lock` forces every finding to `locked=true` and `safe_auto=false`.
        let _ = fs::write(git_dir.join("index.lock"), b"");
        let scan_locked = super::git_probe::scan_git_repositories_for_autogc(
            &pol,
            td.path(),
            &gc_roots,
            true,
            &[],
            &mut alloc,
        );
        assert!(scan_locked
            .candidates
            .iter()
            .all(|c| c.locked && !c.safe_auto));

        // Adding repo to `protected_prefixes` downgrades everything to read-only `None`.
        let _ = fs::remove_file(git_dir.join("index.lock"));
        pol.protected_prefixes = vec![repo.to_string_lossy().into_owned()];
        let gc_roots_prot = super::GcRootsIndex::build(&pol, td.path(), &[]);
        let scan_prot = super::git_probe::scan_git_repositories_for_autogc(
            &pol,
            td.path(),
            &gc_roots_prot,
            true,
            &[],
            &mut alloc,
        );
        assert!(!scan_prot.candidates.is_empty());
        assert!(scan_prot
            .candidates
            .iter()
            .all(|c| c.action_kind == "None" && !c.safe_auto && c.reclaimable_bytes == 0));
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
        assert!(fs::write(
            deep_repo.join("Cargo.toml"),
            "[package]\nname = \"deep_rust_pkg\"\nversion = \"0.1.0\"\n"
        )
        .is_ok());

        // Nested repo inside parent monorepo root (8 levels deep total > old depth caps 5/6).
        let outer_git = code_root.join("org").join(".git");
        assert!(fs::create_dir_all(&outer_git).is_ok());

        let pol = maint_core::config::Policy {
            code_roots: vec![code_root.display().to_string()],
            ..Default::default()
        };
        let projects = super::scanners::discover_dev_projects_kondo(&pol, td.path());
        assert!(
            projects.iter().any(|p| p.pkg_name == "deep_rust_pkg"),
            "deep project at depth 8 must be discovered (found={:?})",
            projects.iter().map(|p| &p.pkg_name).collect::<Vec<_>>()
        );

        let repos = super::git_probe::discover_git_repositories(&pol);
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
        let buckets = super::scanners::discover_cargo_build_buckets(&cb);
        assert_eq!(buckets.len(), 3, "buckets={buckets:?}");
    }
}
