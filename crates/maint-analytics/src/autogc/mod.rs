mod cargo_buckets;
pub mod executors;
pub mod rules;
pub mod runner;
pub mod scanners;

pub use rules::{AutoGcRuleSpec, AUTOGC_RULES};

pub use runner::{run_auto_gc, AutoGcCandidate, AutoGcExecutedEntry, AutoGcOpts, AutoGcReport};
pub use scanners::{
    collect_redundant_incremental_sessions, discover_cargo_registry_src_roots, evaluate_r_watermark,
};

#[cfg(test)]
mod tests {
    use super::{
        collect_redundant_incremental_sessions, evaluate_r_watermark, executors, run_auto_gc,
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
        assert_eq!(evaluate_r_watermark(Some(43.0), &cfg), "GREEN");
        assert_eq!(evaluate_r_watermark(Some(28.0), &cfg), "YELLOW");
        assert_eq!(evaluate_r_watermark(Some(19.5), &cfg), "RED");
        assert_eq!(evaluate_r_watermark(None, &cfg), "GREEN");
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
            let res = run_auto_gc(&AutoGcOpts {
                main_dir: cfg_dir.path(),
                out_dir_override: Some(dir.path()),
                approve: false,
                auto_safe_tier1: false,
                dry_run: true,
                include_dormant_scan: false,
                force_cargo_sweep: false,
                auto_compact_cold: false,
                skip_context_audit: true,
                ids: Vec::new(),
                categories: Vec::new(),
                compact_only: false,
                include_soft_locked: false,
                interleaved: false,
                all_zones: false,
            });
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
        let opts_tier1 = AutoGcOpts {
            main_dir: &dir,
            out_dir_override: None,
            approve: false,
            auto_safe_tier1: true,
            dry_run: false,
            include_dormant_scan: false,
            force_cargo_sweep: false,
            auto_compact_cold: false,
            skip_context_audit: true,
            ids: vec!["GC-2".to_owned()],
            categories: Vec::new(),
            compact_only: false,
            include_soft_locked: false,
            interleaved: false,
            all_zones: false,
        };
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
}
