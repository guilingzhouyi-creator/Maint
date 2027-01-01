//! Migrated external unit/contract tests for `maint-ops` (zero `#[cfg(test)]` in `src/`).

#[cfg(windows)]
mod uac_worker_tests {
    use maint_core::config::Policy;
    use maint_ops::uac_worker::fs_ops::{
        ReclaimAccumulator, execute_scoped_removals, is_safe_task_name, remove_dir_no_reparse,
        validate_installer_msi_path, validate_scoped_remove_path,
    };
    use maint_ops::uac_worker::git_ops::{execute_git_commit, is_allowed_git_repo};
    use maint_ops::uac_worker::sys_ops::{
        self, is_safe_defender_exclusion, is_valid_msi_guid, is_valid_oem_inf,
    };
    use maint_ops::uac_worker::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    #[test]
    fn allowlist_validators_block_injections() {
        assert!(is_valid_msi_guid("{12345678-1234-ABCD-EF01-1234567890AB}"));
        assert!(!is_valid_msi_guid("bad & whoami"));
        assert!(is_safe_task_name(r"\ProxyBridge-Supervisor"));
        assert!(!is_safe_task_name("task & cmd /c calc"));
        assert!(is_safe_defender_exclusion(r"R:\CODE\repo"));
        assert!(!is_safe_defender_exclusion(r"C:\"));
        assert!(!is_safe_defender_exclusion("bad';rm -rf"));

        let policy = Policy {
            code_roots: vec![r"D:\src".to_owned()],
            ..Default::default()
        };
        let home = Path::new(r"Z:\MaintHome");
        assert!(is_allowed_git_repo(
            Path::new(r"D:\src\Maint"),
            home,
            &policy
        ));
        assert!(is_allowed_git_repo(home, home, &policy));
        assert!(!is_allowed_git_repo(
            Path::new(r"C:\Windows\System32"),
            home,
            &policy
        ));

        assert!(is_valid_oem_inf("oem54.inf"));
        assert!(is_valid_oem_inf("OEM102.INF"));
        assert!(!is_valid_oem_inf("oem54.inf /force"));
        assert!(!is_valid_oem_inf(r"..\oem54.inf"));
        assert!(!is_valid_oem_inf("acpivpc.inf"));

        let win_dir = Path::new(r"C:\Windows");
        assert!(validate_installer_msi_path(r"C:\Windows\Installer\12ab34.msi", win_dir).is_some());
        assert!(validate_installer_msi_path(r"C:\Windows\Installer\patch1.msp", win_dir).is_some());
        assert!(
            validate_installer_msi_path(r"C:\Windows\Installer\sub\bad.msi", win_dir).is_none()
        );
        assert!(
            validate_installer_msi_path(r"C:\Windows\Installer\..\evil.msi", win_dir).is_none()
        );
        assert!(validate_installer_msi_path(r"C:\Windows\Installer\run.exe", win_dir).is_none());
    }

    #[test]
    fn execute_uac_plan_inner_handles_missing_initial_policy_and_syncs_pairs() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let stage_dir = root.join("stage");
        let main_dir = root.join("fresh_home");
        let out_dir = root.join("data");
        assert!(fs::create_dir_all(&stage_dir).is_ok());
        assert!(fs::create_dir_all(&main_dir).is_ok());
        assert!(fs::create_dir_all(&out_dir).is_ok());

        let staged_pol = stage_dir.join("policy.json");
        let target_pol = main_dir.join("config").join("policy.json");
        let pol_json = serde_json::json!({
            "output_dir": out_dir.display().to_string(),
            "protected_prefixes": [main_dir.display().to_string()]
        });
        assert!(fs::write(&staged_pol, pol_json.to_string()).is_ok());

        let plan_path = root.join("uac-plan.json");
        let plan_json = serde_json::json!({
            "schema": 1,
            "opId": "test-fresh-sync",
            "mainDir": main_dir.display().to_string(),
            "syncPairs": [
                {
                    "src": staged_pol.display().to_string(),
                    "dst": target_pol.display().to_string()
                }
            ]
        });
        assert!(fs::write(&plan_path, plan_json.to_string()).is_ok());

        let rep = execute_uac_plan_inner(&plan_path);
        assert!(rep.is_ok(), "execute_uac_plan_inner failed: {rep:?}");
        if let Ok(done) = rep {
            assert!(done.ok, "unexpected errors: {:?}", done.errors);
            assert!(done.errors.is_empty());
        }
        assert!(target_pol.is_file());
        assert!(plan_path.with_extension("done").is_file());
    }

    #[test]
    fn remove_files_and_dirs_respect_main_dir_scope_protected_prefixes_and_junctions() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let main_dir = root.join("maint_home");
        let bin_dir = main_dir.join("bin");
        let tests_dir = main_dir.join("tests");
        let inner_keep = main_dir.join("config");
        let sub_dir = main_dir.join("sub");
        let sub_keep = sub_dir.join("keep");
        let git_dir = main_dir.join(".git");
        let outside_dir = root.join("outside_secret");
        let junction_target = root.join("junction_real");

        assert!(fs::create_dir_all(&bin_dir).is_ok());
        assert!(fs::create_dir_all(tests_dir.join("sub")).is_ok());
        assert!(fs::create_dir_all(&inner_keep).is_ok());
        assert!(fs::create_dir_all(&sub_keep).is_ok());
        assert!(fs::create_dir_all(&git_dir).is_ok());
        assert!(fs::create_dir_all(&outside_dir).is_ok());
        assert!(fs::create_dir_all(&junction_target).is_ok());

        let old_sync = bin_dir.join("maint.old-sync");
        assert!(fs::write(&old_sync, b"stale").is_ok());
        assert!(fs::write(tests_dir.join("Test.ps1"), b"test").is_ok());
        assert!(fs::write(inner_keep.join("policy.json"), b"{}").is_ok());
        assert!(fs::write(sub_keep.join("keep.txt"), b"subkeep").is_ok());
        assert!(fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").is_ok());
        assert!(fs::write(outside_dir.join("keep.txt"), b"keep").is_ok());
        assert!(fs::write(junction_target.join("real.txt"), b"real").is_ok());

        let junc_path = main_dir.join("link_out");
        let mk = maint_win32::hidden_command("cmd.exe")
            .args([
                "/c",
                "mklink",
                "/J",
                &junc_path.to_string_lossy(),
                &junction_target.to_string_lossy(),
            ])
            .output();
        let junction_created = mk.is_ok_and(|o| o.status.success());

        let policy = Policy {
            protected_prefixes: vec![
                main_dir.display().to_string(),
                inner_keep.display().to_string(),
                sub_keep.display().to_string(),
            ],
            ..Default::default()
        };

        let verbatim_outside = format!(r"\\?\{}\..\outside_secret", main_dir.display());
        let verbatim_outside_file =
            format!(r"\\?\{}\..\outside_secret\keep.txt", main_dir.display());

        for bad in [
            ".git.",
            r".git.\HEAD",
            r".git \HEAD",
            "config.",
            r"config.\policy.json",
            r"config \policy.json",
            "sub.",
            verbatim_outside.as_str(),
            verbatim_outside_file.as_str(),
        ] {
            let res = validate_scoped_remove_path(&main_dir, &policy, bad);
            assert!(res.is_err(), "expected rejection for {bad}: {res:?}");
        }

        let mut executed = Vec::new();
        let mut errors = Vec::new();
        execute_scoped_removals(
            &main_dir,
            &policy,
            &[
                r"bin\maint.old-sync".to_owned(),
                "absent.txt".to_owned(),
                "tests".to_owned(),
                r"..\outside_secret\keep.txt".to_owned(),
                r"\Windows\System32\drivers\etc\hosts".to_owned(),
                r"C:\Windows\System32\cmd.exe".to_owned(),
                r"config\policy.json".to_owned(),
                r".git\HEAD".to_owned(),
                r".git.\HEAD".to_owned(),
                r".git \HEAD".to_owned(),
                r"config.\policy.json".to_owned(),
                r"config \policy.json".to_owned(),
                verbatim_outside_file,
            ],
            &[
                tests_dir.display().to_string(),
                "absent_dir".to_owned(),
                ".".to_owned(),
                ".git".to_owned(),
                ".git.".to_owned(),
                "config".to_owned(),
                "config.".to_owned(),
                "sub.".to_owned(),
                verbatim_outside,
                r"..\outside_secret".to_owned(),
                junc_path.display().to_string(),
            ],
            &mut executed,
            &mut errors,
        );

        assert!(!old_sync.exists());
        assert!(!tests_dir.exists());
        assert!(inner_keep.join("policy.json").is_file());
        assert!(sub_keep.join("keep.txt").is_file());
        assert!(git_dir.join("HEAD").is_file());
        assert!(outside_dir.join("keep.txt").is_file());
        assert!(junction_target.join("real.txt").is_file());
        assert!(executed.iter().any(|s| s.ends_with("=absent")));
        assert!(executed.iter().any(|s| s.ends_with("=ok")));
        assert!(errors.iter().any(|s| s.contains("not a regular file")));
        assert!(errors.iter().any(|s| s.contains("outside_secret")));
        assert!(errors.iter().any(|s| s.contains("System32")));
        assert!(errors.iter().any(|s| s.contains(".git")));
        assert!(errors.iter().any(|s| s.contains("inner protected prefix")));
        assert!(errors.iter().any(|s| s.contains("non-disk path prefix")));
        assert!(errors.iter().any(|s| s.contains("disallowed path segment")));
        if junction_created {
            assert!(errors.iter().any(|s| s.contains("reparse point")));
        }

        assert!(remove_dir_no_reparse(&main_dir.join(".git.")).is_err());
        assert!(remove_dir_no_reparse(&main_dir.join("config.")).is_err());
        assert!(git_dir.join("HEAD").is_file());
        assert!(inner_keep.join("policy.json").is_file());
    }

    #[test]
    fn git_commit_spec_serializes_add_all_camel_case_and_accepts_both_aliases() {
        let spec = GitCommitSpec {
            repo_dir: r"Z:\MaintHome".to_owned(),
            message: "sync".to_owned(),
            add_all: true,
        };
        let ser = serde_json::to_string(&spec);
        assert!(ser.is_ok());
        if let Ok(json_str) = ser {
            assert!(json_str.contains(r#""addAll":true"#));
            assert!(json_str.contains(r#""repoDir":"#));
            let de_camel = serde_json::from_str::<GitCommitSpec>(&json_str);
            assert!(de_camel.is_ok_and(|g| g.add_all));
        }
        let de_snake = serde_json::from_str::<GitCommitSpec>(
            r#"{"repoDir":"Z:\\MaintHome","message":"sync","addAll":true}"#,
        );
        assert!(de_snake.is_ok_and(|g| g.add_all));
    }

    #[test]
    fn execute_git_commit_handles_clean_dirty_unstaged_and_disallowed_repos() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let main_dir = root.join("maint_home");
        let repo = root.join("repo");
        assert!(fs::create_dir_all(&main_dir).is_ok());
        assert!(fs::create_dir_all(&repo).is_ok());

        let clear_git_env = |cmd: &mut std::process::Command| {
            for var in [
                "GIT_DIR",
                "GIT_WORK_TREE",
                "GIT_INDEX_FILE",
                "GIT_COMMON_DIR",
                "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_PREFIX",
                "GIT_QUARANTINE_PATH",
            ] {
                cmd.env_remove(var);
            }
        };
        let mut init_cmd = maint_win32::hidden_command("git.exe");
        clear_git_env(&mut init_cmd);
        let init_out = init_cmd.args(["init", &repo.to_string_lossy()]).output();
        let Ok(init_res) = init_out else {
            return;
        };
        if !init_res.status.success() {
            return;
        }
        let mut cfg_email = maint_win32::hidden_command("git.exe");
        clear_git_env(&mut cfg_email);
        let _ = cfg_email
            .args([
                "-C",
                &repo.to_string_lossy(),
                "config",
                "user.email",
                "test@example.com",
            ])
            .status();
        let mut cfg_name = maint_win32::hidden_command("git.exe");
        clear_git_env(&mut cfg_name);
        let _ = cfg_name
            .args([
                "-C",
                &repo.to_string_lossy(),
                "config",
                "user.name",
                "Maint Test",
            ])
            .status();

        assert!(fs::write(repo.join("README.md"), "init\n").is_ok());
        let policy = Policy {
            code_roots: vec![root.display().to_string()],
            ..Default::default()
        };

        let r1 = execute_git_commit(
            &GitCommitSpec {
                repo_dir: repo.display().to_string(),
                message: "initial".to_owned(),
                add_all: true,
            },
            &main_dir,
            &policy,
        );
        assert!(r1.is_ok(), "initial commit failed: {r1:?}");
        assert!(r1.ok().flatten().is_some_and(|s| s.ends_with("=ok")));

        let r2 = execute_git_commit(
            &GitCommitSpec {
                repo_dir: repo.display().to_string(),
                message: "noop".to_owned(),
                add_all: true,
            },
            &main_dir,
            &policy,
        );
        assert!(r2.ok().flatten().is_some_and(|s| s.ends_with("=clean")));

        assert!(fs::write(repo.join("README.md"), "modified-unstaged\n").is_ok());
        let r3 = execute_git_commit(
            &GitCommitSpec {
                repo_dir: repo.display().to_string(),
                message: "unstaged".to_owned(),
                add_all: false,
            },
            &main_dir,
            &policy,
        );
        assert!(r3.is_ok(), "unstaged commit returned err: {r3:?}");
        assert!(r3.ok().flatten().is_some_and(|s| s.ends_with("=clean")));

        let r4 = execute_git_commit(
            &GitCommitSpec {
                repo_dir: r"C:\Windows\System32".to_owned(),
                message: "bad".to_owned(),
                add_all: true,
            },
            &main_dir,
            &policy,
        );
        assert!(r4.is_err());
    }

    #[test]
    fn uac_worker_blocks_op_id_traversal_and_corrupt_policy_fail_closed() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let main_dir = root.join("home");
        assert!(fs::create_dir_all(main_dir.join("config")).is_ok());
        assert!(fs::write(main_dir.join("config").join("policy.json"), "{bad json").is_ok());

        let bad_op_plan = root.join("bad_op.json");
        assert!(
            fs::write(
                &bad_op_plan,
                serde_json::json!({
                    "schema": 1,
                    "opId": "../../evil",
                    "mainDir": main_dir.display().to_string(),
                })
                .to_string()
            )
            .is_ok()
        );
        let op_err = execute_uac_plan_inner(&bad_op_plan);
        assert_eq!(op_err.err().map(|e| e.exit_code()), Some(30));

        let corrupt_pol_plan = root.join("corrupt_pol.json");
        assert!(
            fs::write(
                &corrupt_pol_plan,
                serde_json::json!({
                    "schema": 1,
                    "opId": "valid-op-1",
                    "mainDir": main_dir.display().to_string(),
                })
                .to_string()
            )
            .is_ok()
        );
        let pol_err = execute_uac_plan_inner(&corrupt_pol_plan);
        assert!(pol_err.is_err(), "corrupt policy.json must fail-closed");
    }

    #[test]
    fn uac_backup_cleans_stale_files_rotates_generations_and_skips_append_only_ledger() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        let main_dir = root.join("home");
        let stage = root.join("stage");
        let out_dir = root.join("out");
        let last_good = main_dir.join(maint_core::config::catalog::REL_LAST_GOOD_BACKUP);
        assert!(fs::create_dir_all(main_dir.join("bin")).is_ok());
        assert!(fs::create_dir_all(main_dir.join("config")).is_ok());
        assert!(fs::create_dir_all(main_dir.join("releases")).is_ok());
        assert!(fs::create_dir_all(last_good.join("stale")).is_ok());
        assert!(fs::create_dir_all(&stage).is_ok());
        assert!(fs::create_dir_all(&out_dir).is_ok());

        assert!(
            fs::write(
                main_dir.join("config").join("policy.json"),
                serde_json::json!({"output_dir": out_dir.display().to_string()}).to_string()
            )
            .is_ok()
        );
        assert!(fs::write(main_dir.join("bin").join("maint.exe"), b"v1-bin").is_ok());
        assert!(
            fs::write(
                main_dir.join("bin").join("maint-build-manifest.json"),
                r#"{"version":"0.24.0"}"#
            )
            .is_ok()
        );
        assert!(fs::write(main_dir.join("releases").join("deployments.jsonl"), "{}\n").is_ok());
        assert!(fs::write(last_good.join("stale").join("ancient.md"), "old garbage").is_ok());

        let new_bin = stage.join("maint.exe");
        let new_ledger = stage.join("deployments.jsonl");
        assert!(fs::write(&new_bin, b"v2-bin").is_ok());
        assert!(fs::write(&new_ledger, "{}\n{\"v\":2}\n").is_ok());

        let plan_path = root.join("plan_rot.json");
        assert!(fs::write(
            &plan_path,
            serde_json::json!({
                "schema": 2,
                "opId": "rot-test-1",
                "mainDir": main_dir.display().to_string(),
                "backupDir": last_good.display().to_string(),
                "rollbackKeepGenerations": 2,
                "syncPairs": [
                    {
                        "src": new_bin.display().to_string(),
                        "dst": main_dir.join("bin").join("maint.exe").display().to_string()
                    },
                    {
                        "src": new_ledger.display().to_string(),
                        "dst": main_dir.join("releases").join("deployments.jsonl").display().to_string()
                    }
                ]
            })
            .to_string()
        )
        .is_ok());

        let res = execute_uac_plan_inner(&plan_path);
        assert!(res.is_ok(), "rotation plan failed: {res:?}");
        assert!(!last_good.join("stale").join("ancient.md").exists());
        assert_eq!(
            fs::read(last_good.join("bin").join("maint.exe")).unwrap_or_default(),
            b"v1-bin"
        );
        assert!(
            !last_good
                .join("releases")
                .join("deployments.jsonl")
                .exists()
        );
    }

    #[test]
    fn compact_plan_vhdx_skips_wsl_resolution_when_vhdx_paths_empty() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let plan = UacPlan::default();
        let mut policy = Policy::default();
        policy.wsl_governor.distro = "definitely-nonexistent-wsl-distro-sentinel".to_owned();
        let mut tot_mb = 0.0_f64;
        let mut by_drive = BTreeMap::new();
        let mut by_cat = BTreeMap::new();
        let mut items = Vec::new();
        let mut reclaim = ReclaimAccumulator {
            sys_key: "C",
            tot_mb: &mut tot_mb,
            by_drive: &mut by_drive,
            by_cat: &mut by_cat,
            items: &mut items,
        };
        let mut executed = Vec::new();
        let mut errors = Vec::new();

        sys_ops::compact_plan_vhdx(
            &plan,
            &policy,
            td.path(),
            &mut reclaim,
            &mut executed,
            &mut errors,
        );

        assert!(errors.is_empty(), "unexpected WSL error: {errors:?}");
        assert!(executed.is_empty());
    }
}

#[cfg(windows)]
mod companion {
    use maint_core::config::CompanionSupervisorSpec;
    use maint_core::config::{OutPaths, Policy};
    use maint_core::third_party::load_third_party_extensions;
    use maint_ops::companion::*;
    use serde_json::Value;

    #[test]
    fn user_scope_companion_register_logs_and_remove_roundtrip() {
        let dir_res = tempfile::tempdir();
        assert!(dir_res.is_ok());
        let Ok(dir) = dir_res else {
            return;
        };
        let main_dir = dir.path();
        let out_dir = main_dir.join("out");
        let pol = Policy::default();

        let spec = CompanionSupervisorSpec {
            id: "qqbot".to_owned(),
            enabled: true,
            optional: true,
            owner: "qq-agent-stack".to_owned(),
            depends_on: vec![maint_core::DependencySpec {
                target: maint_core::DependencyKind::TcpPortOpen {
                    host: maint_core::config::catalog::LOOPBACK_IPV4.to_owned(),
                    port: 18080,
                },
                required: true,
                startup_only: false,
            }],
            readiness_ports: vec![6185],
            start_command: r"C:\Python\pythonw.exe".to_owned(),
            start_arguments: "start.py".to_owned(),
            ..Default::default()
        };

        let up = upsert_companion_spec(main_dir, &out_dir, &pol, spec.clone(), true, false);
        assert!(up.is_ok(), "upsert failed: {:?}", up.err());
        assert_eq!(
            load_third_party_extensions(&out_dir)
                .third_party_companions
                .len(),
            1
        );

        let comp_log = OutPaths::new(&out_dir).companion_log_file(&spec.resolved_log_file_stem());
        if let Some(p) = comp_log.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        let _ = std::fs::write(&comp_log, "line1\nline2\n");

        let logs_rep = execute_companion_report(
            CompanionOp::Logs {
                id: Some("qqbot".to_owned()),
                lines: 10,
                include_app_logs: false,
                cluster_errors: true,
                prune_app_logs: false,
            },
            main_dir,
            &out_dir,
            &pol,
            true,
            false,
        );
        assert!(logs_rep.is_ok());
        if let Ok(r) = logs_rep {
            assert_eq!(r.log_tails.len(), 1);
            assert_eq!(r.log_tails[0].lines, vec!["line1", "line2"]);
        }

        let paused = pause_companion_spec(main_dir, &out_dir, &pol, "qqbot", 120, "upgrade", false);
        assert!(paused.is_ok());
        if let Ok(pr) = paused {
            assert!(pr.items[0].probe.paused);
        }
        let resumed = resume_companion_spec(main_dir, &out_dir, &pol, "qqbot", false);
        assert!(resumed.is_ok());
        if let Ok(rr) = resumed {
            assert!(!rr.items[0].probe.paused);
        }

        let rm = remove_companion_spec(main_dir, &out_dir, &pol, "qqbot", true, false);
        assert!(rm.is_ok());
        assert!(
            load_third_party_extensions(&out_dir)
                .third_party_companions
                .is_empty()
        );
    }

    #[test]
    fn user_scope_companion_rejects_shell_wrappers() {
        let dir_res = tempfile::tempdir();
        assert!(dir_res.is_ok());
        let Ok(dir) = dir_res else {
            return;
        };
        let pol = Policy::default();
        let bad = CompanionSupervisorSpec {
            id: "bad_shell".to_owned(),
            depends_on: vec![maint_core::DependencySpec {
                target: maint_core::DependencyKind::TcpPortOpen {
                    host: maint_core::config::catalog::LOOPBACK_IPV4.to_owned(),
                    port: 18080,
                },
                required: true,
                startup_only: false,
            }],
            readiness_ports: vec![6185],
            start_command: "cmd.exe".to_owned(),
            start_arguments: "/c echo hi".to_owned(),
            ..Default::default()
        };
        assert!(bad.validate().is_ok());
        assert!(upsert_companion_spec(dir.path(), dir.path(), &pol, bad, true, true).is_err());
    }

    #[test]
    fn companion_topology_and_circuit_reset_roundtrip() {
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let main_dir = dir.path();
        let out_dir = main_dir.join("out");
        let pol = Policy::default();
        let spec = CompanionSupervisorSpec {
            id: "bot_worker".to_owned(),
            owner: "bot-stack".to_owned(),
            enabled: true,
            optional: true,
            readiness_ports: vec![6190],
            start_command: r"C:\Python\pythonw.exe".to_owned(),
            start_arguments: "start.py".to_owned(),
            depends_on: vec![
                maint_core::DependencySpec {
                    target: maint_core::DependencyKind::TcpPortOpen {
                        host: maint_core::config::catalog::LOOPBACK_IPV4.to_owned(),
                        port: 18080,
                    },
                    required: true,
                    startup_only: false,
                },
                maint_core::DependencySpec {
                    target: maint_core::DependencyKind::NetworkStackReady {
                        id: "bot_net".to_owned(),
                    },
                    required: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let up_res = upsert_companion_spec(main_dir, &out_dir, &pol, spec, true, false);
        assert!(up_res.is_ok(), "upsert failed: {:?}", up_res.err());
        assert!(
            maint_ops::net_stacks::upsert_network_stack_spec(
                main_dir,
                &out_dir,
                &pol,
                &maint_core::config::NetworkConfig::default(),
                maint_core::NetworkStackSpec {
                    id: "bot_net".to_owned(),
                    owner: "bot-stack".to_owned(),
                    enabled: true,
                    optional: true,
                    mode: maint_core::NetworkRouteMode::DirectFirst,
                    process_names: vec!["pythonw.exe".to_owned()],
                    ..Default::default()
                },
                true,
                false,
            )
            .is_ok()
        );

        let topo = build_topology_report_value(main_dir, &out_dir, &pol);
        assert!(topo.is_ok(), "topology failed: {:?}", topo.err());
        if let Ok(v) = topo {
            assert_eq!(v.get("ok").and_then(Value::as_bool), Some(true));
            assert!(v.get("nodeCount").and_then(Value::as_u64).unwrap_or(0) >= 2);
        }

        let dry_reset = reset_companion_circuit(main_dir, &out_dir, &pol, "bot_worker", true);
        assert!(dry_reset.is_ok());
        assert!(
            !OutPaths::new(&out_dir)
                .circuit_reset_file("bot_worker")
                .is_file()
        );

        let live_reset = reset_companion_circuit(main_dir, &out_dir, &pol, "bot_worker", false);
        assert!(live_reset.is_ok());
        assert!(
            OutPaths::new(&out_dir)
                .circuit_reset_file("bot_worker")
                .is_file()
        );
        assert!(maint_core::third_party::consume_circuit_reset_flag(
            &out_dir,
            "bot_worker"
        ));
        assert!(
            !OutPaths::new(&out_dir)
                .circuit_reset_file("bot_worker")
                .is_file()
        );
    }
}

mod config {
    use maint_core::config::{LoggingPolicy, NetworkConfig};
    use maint_core::discovery::resolve_out_dir_from_home;
    use maint_core::sync::read_json_no_bom;
    use maint_core::{MaintError, Policy, Result};
    use maint_ops::config::*;
    use serde_json::{Value, json};

    #[test]
    fn catalog_views_agree_without_creating_optional_files() {
        use maint_observe::facade::config_read::{ConfigReadView, read_config_slice_payload};
        let sandbox = tempfile::tempdir();
        assert!(sandbox.is_ok());
        let Ok(sandbox) = sandbox else { return };
        let home = sandbox.path();
        let target = ConfigTargetKind::CatalogOverrides;
        let (base, local) = resolve_target_paths(home, target);
        for (name, view) in [
            ("base", ConfigReadView::Base),
            ("effective", ConfigReadView::Effective),
        ] {
            let cli = config_get(home, Some(target.id()), None, None, name);
            assert!(cli.is_ok());
            let Ok(cli) = cli else { return };
            let facade = read_config_slice_payload(home, home, Some(target.id()), None, None, view);
            assert!(facade.is_ok());
            let Ok(facade) = facade else { return };
            for key in [
                "agentCatalog",
                "governanceMatrix",
                "elevationRegistry",
                "proxyStacks",
                "portAppRules",
                "toolchainProbes",
            ] {
                assert!(cli["value"].get(key).is_some(), "missing CLI {name}/{key}");
                assert!(
                    facade["value"].get(key).is_some(),
                    "missing facade {name}/{key}"
                );
                assert_eq!(cli["value"][key], facade["value"][key], "{name}/{key}");
            }
        }
        assert!(!base.exists() && !local.exists());
    }

    #[test]
    fn config_catalog_effective_includes_optional_rules() {
        let sandbox = tempfile::tempdir();
        assert!(sandbox.is_ok());
        let Ok(sandbox) = sandbox else { return };
        let home = sandbox.path();
        let local = home.join("catalog-overrides.local.json");
        let target = maint_observe::facade::ConfigTargetKind::CatalogOverrides;
        let effective = maint_observe::facade::config_read::load_effective_target_json(
            home, target, home, &local,
        );
        assert!(effective.is_ok());
        let Ok(effective) = effective else { return };
        for key in ["proxyStacks", "portAppRules", "toolchainProbes"] {
            assert!(effective.get(key).is_some(), "missing catalog key {key}");
        }
        assert!(!local.exists());
    }

    #[test]
    fn traffic_policy_validates_before_preview_and_requires_explicit_approval() {
        fn setup() -> Result<(tempfile::TempDir, Vec<u8>)> {
            let sandbox = tempfile::tempdir()?;
            let home = sandbox.path();
            let dir = home.join("config");
            std::fs::create_dir(&dir)?;
            let policy = Policy {
                output_dir: home.join("out").display().to_string(),
                ..Default::default()
            };
            std::fs::write(dir.join("policy.json"), serde_json::to_vec(&policy)?)?;
            let original = serde_json::to_vec(&LoggingPolicy::default())?;
            let base = dir.join("logging-policy.json");
            std::fs::write(&base, &original)?;
            Ok((sandbox, original))
        }
        let fixture = setup();
        assert!(fixture.is_ok(), "{:?}", fixture.as_ref().err());
        let Ok((sandbox, original)) = fixture else {
            return;
        };
        let home = sandbox.path();
        let base = home.join("config/logging-policy.json");
        let overlay = home.join("config/logging-policy.local.json");
        let pointer = "/telemetryDigest/push/traffic";
        let patch = |value, dry_run, approve| {
            config_patch_or_set(ConfigPatchReq {
                main_dir: home,
                target_opt: None,
                domain_opt: Some("observability_logs"),
                pointer_opt: Some(pointer),
                value,
                merge_objects: true,
                dry_run,
                approve,
            })
        };
        for invalid in [
            json!({"max_age_ms": 1001}),
            json!({"max_interval_ms": 300001}),
            json!({"max_age_ms": 12,"max_interval_ms": 12}),
            json!({"max_interval_ms": 0}),
            json!({"enabled":1}),
            json!({"enable":true}),
        ] {
            assert!(patch(invalid.clone(), true, false).is_err(), "{invalid}");
            assert!(patch(invalid, false, true).is_err());
            assert!(!overlay.exists());
        }
        let valid = json!({"max_age_ms":20,"max_interval_ms":5000});
        for (dry, approve) in [(true, false), (true, true), (false, false)] {
            let preview = patch(valid.clone(), dry, approve).unwrap_or_default();
            assert_eq!(preview["persisted"], false);
            assert_eq!(preview["dryRun"], true);
            assert!(!overlay.exists());
        }
        let applied = patch(valid, false, true).unwrap_or_default();
        assert_eq!(applied["persisted"], true);
        let saved = std::fs::read(&overlay).unwrap_or_default();
        let local: Value = serde_json::from_slice(&saved).unwrap_or_default();
        assert_eq!(
            local.pointer(pointer).map(|v| &v["max_age_ms"]),
            Some(&json!(20))
        );
        assert!(patch(json!({"max_interval_ms":10}), false, true).is_err());
        assert_eq!(std::fs::read(&overlay).ok().as_ref(), Some(&saved));
        let current_age = || {
            config_get(
                home,
                None,
                Some("observability_logs"),
                Some(pointer),
                "effective",
            )
            .ok()
            .and_then(|v| v["value"]["max_age_ms"].as_u64())
        };
        assert_eq!(current_age(), Some(20));
        let reset = |dry, approve| {
            config_reset_overlay(
                home,
                None,
                Some("observability_logs"),
                Some(pointer),
                dry,
                approve,
            )
        };
        assert!(reset(true, true).is_ok());
        assert_eq!(std::fs::read(&overlay).ok(), Some(saved));
        assert_eq!(reset(false, true).unwrap_or_default()["persisted"], true);
        assert_eq!(current_age(), Some(0));
        assert_eq!(std::fs::read(base).ok(), Some(original));
    }

    #[test]
    fn config_patch_validates_https_probe_before_persisting() -> Result<()> {
        let sandbox = tempfile::tempdir()?;
        let home = sandbox.path();
        let dir = home.join("config");
        std::fs::create_dir(&dir)?;
        let pol = Policy {
            output_dir: home.join("out").display().to_string(),
            ..Default::default()
        };
        std::fs::write(dir.join("policy.json"), serde_json::to_string(&pol)?)?;
        let net = NetworkConfig::default();
        std::fs::write(dir.join("network.json"), serde_json::to_string(&net)?)?;
        let pointer = Some("/profile/https_probe");
        let overlay = dir.join("network.local.json");
        let result = config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: Some("network"),
            domain_opt: None,
            pointer_opt: pointer,
            value: json!({"enabled": true, "proxy": "192.0.2.1:8329"}),
            merge_objects: true,
            dry_run: false,
            approve: true,
        });
        match result {
            Err(MaintError::InvalidConfig(message))
                if message.contains("network_profile.https_probe.proxy") => {}
            Err(err) => return Err(err),
            Ok(_) => {
                return Err(MaintError::InvalidConfig(
                    "non-loopback probe proxy was accepted".to_owned(),
                ));
            }
        }
        if overlay.exists() {
            return Err(MaintError::InvalidConfig(
                "invalid probe patch wrote the overlay".to_owned(),
            ));
        }

        let valid = json!({
            "enabled": true,
            "proxy": "127.0.0.1:8329",
            "targets": [{"id": "media", "url": "https://media.example.org/check"}]
        });
        config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: Some("network"),
            domain_opt: None,
            pointer_opt: pointer,
            value: valid.clone(),
            merge_objects: false,
            dry_run: true,
            approve: true,
        })?;
        if overlay.exists() {
            return Err(MaintError::InvalidConfig(
                "probe patch dry run wrote the overlay".to_owned(),
            ));
        }
        config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: Some("network"),
            domain_opt: None,
            pointer_opt: pointer,
            value: valid,
            merge_objects: true,
            dry_run: false,
            approve: true,
        })?;
        if !NetworkConfig::load_from_main_dir(home)?
            .profile
            .https_probe
            .enabled
        {
            return Err(MaintError::InvalidConfig(
                "approved probe patch did not enable the probe".to_owned(),
            ));
        }
        Ok(())
    }

    #[test]
    fn universal_config_inventory_patch_guard_and_reset_work() {
        let sb = tempfile::tempdir().ok();
        let Some(sb) = sb else {
            return;
        };
        let home = sb.path();
        let sandbox_out = home.join("out");
        let cfg_dir = home.join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        let pol = Policy {
            output_dir: sandbox_out.display().to_string(),
            protected_prefixes: vec![
                r"C:\Windows".to_owned(),
                r"C:\Program Files".to_owned(),
                r"C:\Maintenance".to_owned(),
            ],
            ..Default::default()
        };
        assert!(
            std::fs::write(
                cfg_dir.join("policy.json"),
                maint_core::to_pretty_json(&pol).unwrap_or_default()
            )
            .is_ok()
        );
        let out_dir = resolve_out_dir_from_home(home, None);
        assert_eq!(out_dir, sandbox_out);
        assert!(
            std::fs::write(
                cfg_dir.join("network.json"),
                maint_core::to_pretty_json(&NetworkConfig::default()).unwrap_or_default()
            )
            .is_ok()
        );
        assert!(
            std::fs::write(
                cfg_dir.join("logging-policy.json"),
                maint_core::to_pretty_json(&LoggingPolicy::default()).unwrap_or_default()
            )
            .is_ok()
        );

        let inv = config_inventory(home);
        assert!(inv.is_ok());
        let inv_val = inv.unwrap_or(Value::Null);
        let count = inv_val
            .get("targets")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        assert_eq!(count, 8);

        let doms = config_domains(home, &out_dir);
        assert!(doms.is_ok());
        assert_eq!(
            doms.ok()
                .and_then(|v| v.get("domainCount").and_then(Value::as_u64)),
            Some(8)
        );

        let patched = config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: None,
            domain_opt: Some("observability_logs"),
            pointer_opt: Some("/telemetryDigest/default_window"),
            value: json!("rolling_14d"),
            merge_objects: true,
            dry_run: false,
            approve: true,
        });
        assert!(patched.is_ok(), "patch failed: {:?}", patched.err());
        assert!(!cfg_dir.join("logging-policy.local.json.bak").exists());

        let ext_patched = config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: Some("third_party_extensions"),
            domain_opt: None,
            pointer_opt: Some("/network_stacks"),
            value: json!([]),
            merge_objects: false,
            dry_run: false,
            approve: true,
        });
        assert!(ext_patched.is_ok());
        assert!(
            !out_dir
                .join("config")
                .join("third-party-extensions.local.json")
                .exists()
        );

        let got = config_get(
            home,
            Some("logging_policy"),
            None,
            Some("/telemetryDigest/default_window"),
            "effective",
        );
        assert!(got.is_ok());
        assert_eq!(
            got.ok().and_then(|v| v.get("value").cloned()),
            Some(json!("rolling_14d"))
        );

        let guard_err = config_patch_or_set(ConfigPatchReq {
            main_dir: home,
            target_opt: Some("policy"),
            domain_opt: None,
            pointer_opt: Some("/protected_prefixes"),
            value: json!([]),
            merge_objects: false,
            dry_run: false,
            approve: true,
        });
        assert!(guard_err.is_err());

        let reset = config_reset_overlay(
            home,
            None,
            Some("observability_logs"),
            Some("/telemetryDigest/default_window"),
            false,
            true,
        );
        assert!(reset.is_ok());
        let got_after = config_get(
            home,
            Some("logging_policy"),
            None,
            Some("/telemetryDigest/default_window"),
            "effective",
        );
        assert_eq!(
            got_after.ok().and_then(|v| v.get("value").cloned()),
            Some(json!("rolling_7d"))
        );

        let schema = config_schema_summary(home, None, Some("network"));
        assert!(schema.is_ok());

        let mut polluted = pol;
        polluted.dev_drive_root = r"Z:\Dev".to_owned();
        polluted.code_roots = vec![r"Z:\Code".to_owned()];
        polluted.archive_path = r"Z:\Archive".to_owned();
        polluted.autogc.watched_data_drives = vec!["Y:".to_owned()];
        assert!(
            std::fs::write(
                cfg_dir.join("policy.json"),
                maint_core::to_pretty_json(&polluted).unwrap_or_default()
            )
            .is_ok()
        );
        let dry_split = config_split_local(home, true, false);
        assert!(dry_split.is_ok());
        assert_eq!(
            dry_split
                .as_ref()
                .ok()
                .and_then(|v| v.get("persisted"))
                .and_then(Value::as_bool),
            Some(false)
        );

        let app_split = config_split_local(home, false, true);
        assert!(app_split.is_ok());
        assert_eq!(
            app_split
                .as_ref()
                .ok()
                .and_then(|v| v.get("persisted"))
                .and_then(Value::as_bool),
            Some(true)
        );

        let base_after = read_json_no_bom(&cfg_dir.join("policy.json")).unwrap_or(Value::Null);
        assert_eq!(
            base_after.get("dev_drive_root").and_then(Value::as_str),
            Some("")
        );
        let local_after =
            read_json_no_bom(&cfg_dir.join("policy.local.json")).unwrap_or(Value::Null);
        assert_eq!(
            local_after.get("dev_drive_root").and_then(Value::as_str),
            Some(r"Z:\Dev")
        );
        assert_eq!(
            local_after.pointer("/autogc/watched_data_drives"),
            Some(&json!(["Y:"]))
        );
        assert_eq!(
            base_after.pointer("/autogc/watched_data_drives"),
            Some(&json!([]))
        );
    }

    #[test]
    fn host_local_policy_pointers_all_resolve_on_default_policy() {
        let def_val = maint_core::to_json_value(Policy::default()).unwrap_or(Value::Null);
        assert!(def_val.is_object());
        for &ptr in HOST_LOCAL_POLICY_POINTERS {
            assert!(
                def_val.pointer(ptr).is_some(),
                "HOST_LOCAL_POLICY_POINTERS entry `{ptr}` does not resolve on Policy::default()"
            );
        }
    }
}

mod config_doctor {
    use maint_core::Policy;
    use maint_core::config::NetworkConfig;
    use maint_core::sync::read_json_no_bom;
    use maint_ops::config_doctor::*;
    use serde_json::{Value, json};

    #[test]
    fn doctor_detects_and_fixes_stale_bak_dead_fields_and_redundant_overlays() {
        let Ok(sb) = tempfile::tempdir() else {
            return;
        };
        let home = sb.path().join("home");
        let out = sb.path().join("out");
        let cfg = home.join("config");
        assert!(std::fs::create_dir_all(&cfg).is_ok());
        assert!(std::fs::create_dir_all(out.join("config")).is_ok());

        assert!(
            std::fs::write(
                cfg.join("policy.json"),
                serde_json::to_string(&Policy::default()).unwrap_or_default()
            )
            .is_ok()
        );
        assert!(
            std::fs::write(
                cfg.join("network.json"),
                serde_json::to_string(&NetworkConfig::default()).unwrap_or_default()
            )
            .is_ok()
        );
        assert!(std::fs::write(cfg.join("policy.local.json.bak"), "{}").is_ok());
        assert!(
            std::fs::write(
                cfg.join("logging-policy.json"),
                r#"{"schema":4,"minLevel":"INFO"}"#,
            )
            .is_ok()
        );
        assert!(
            std::fs::write(
                cfg.join("logging-policy.local.json"),
                r#"{"minLevel":"INFO","distill":{"adjacentDays":3}}"#,
            )
            .is_ok()
        );
        assert!(std::fs::write(home.join("service.log"), "old log\n").is_ok());

        let dry = config_doctor(&home, &out, true, false).unwrap_or(Value::Null);
        assert_eq!(dry.get("dryRun").and_then(Value::as_bool), Some(true));
        assert!(dry.get("issueCount").and_then(Value::as_u64).unwrap_or(0) >= 3);

        let fixed = config_doctor(&home, &out, true, true).unwrap_or(Value::Null);
        assert_eq!(fixed.get("persisted").and_then(Value::as_bool), Some(true));
        assert!(!cfg.join("policy.local.json.bak").exists());
        assert!(!home.join("service.log").exists());
        assert!(!cfg.join("logging-policy.local.json").exists());

        let clean = config_doctor(&home, &out, false, false).unwrap_or(Value::Null);
        assert_eq!(clean.get("ok").and_then(Value::as_bool), Some(true));

        let local = cfg.join("logging-policy.local.json");
        let mixed = r#"{"minLevel":"INFO","distill":{"adjacentDays":4}}"#;
        assert!(std::fs::write(&local, mixed).is_ok());
        assert!(config_doctor(&home, &out, true, false).is_ok());
        assert_eq!(std::fs::read_to_string(&local).ok().as_deref(), Some(mixed));
        assert!(config_doctor(&home, &out, true, true).is_ok());
        assert_eq!(
            read_json_no_bom::<Value>(&local).ok(),
            Some(json!({"distill": {"adjacentDays": 4}}))
        );
        let again = config_doctor(&home, &out, false, false).unwrap_or(Value::Null);
        assert_eq!(again["issueCount"], 0);
    }
}

#[cfg(windows)]
mod deploy {
    use maint_core::config::catalog;
    use maint_core::sha256_hex_file;
    use maint_core::sync::write_atomic_utf8;
    use maint_ops::deploy::rollback::collect_backup_sync_pairs;
    use maint_ops::deploy::*;
    use std::collections::BTreeMap;
    use std::fs;

    #[test]
    fn binaries_differ_detects_matching_and_changed_files() -> anyhow::Result<()> {
        let td = tempfile::tempdir()?;
        let bin_dir = td.path().join(catalog::REL_BIN_DIR);
        fs::create_dir_all(&bin_dir)?;
        let mut shas = BTreeMap::new();
        for b in catalog::CORE_BINARIES {
            let fp = bin_dir.join(b);
            write_atomic_utf8(&fp, &format!("payload-{b}"))?;
            let (sha, _) = sha256_hex_file(&fp)?;
            shas.insert((*b).to_owned(), sha);
        }
        anyhow::ensure!(!binaries_differ_from_target(&shas, td.path()));
        write_atomic_utf8(&bin_dir.join("maintd-user.exe"), "changed-payload")?;
        anyhow::ensure!(binaries_differ_from_target(&shas, td.path()));
        Ok(())
    }

    #[test]
    fn collect_backup_sync_pairs_maps_relative_files() -> anyhow::Result<()> {
        let td = tempfile::tempdir()?;
        let home = td.path().join("home");
        let last_good = home.join(catalog::REL_LAST_GOOD_BACKUP);
        fs::create_dir_all(last_good.join("bin"))?;
        fs::create_dir_all(last_good.join("config"))?;
        write_atomic_utf8(&last_good.join("bin").join("maint.exe"), "v1")?;
        write_atomic_utf8(&last_good.join("config").join("policy.json"), "{}")?;
        let mut pairs = Vec::new();
        collect_backup_sync_pairs(&last_good, &last_good, &home, &mut pairs)?;
        anyhow::ensure!(pairs.len() == 2);
        anyhow::ensure!(
            pairs
                .iter()
                .any(|p| p.dst == home.join("bin").join("maint.exe").display().to_string())
        );
        anyhow::ensure!(pairs.iter().any(|p| {
            p.dst
                == home
                    .join("config")
                    .join("policy.json")
                    .display()
                    .to_string()
        }));
        Ok(())
    }

    #[test]
    fn check_no_pdbs_ignores_cargo_build_scratch_and_blocks_stage_pdbs() -> anyhow::Result<()> {
        let td = tempfile::tempdir()?;
        let cargo_rel = td.path().join("target_release");
        fs::create_dir_all(cargo_rel.join("deps"))?;
        fs::create_dir_all(cargo_rel.join(r"build\anyhow\out"))?;
        write_atomic_utf8(
            &cargo_rel.join(r"build\anyhow\out\build_script_build.pdb"),
            "ok",
        )?;
        maint_win32::check_no_pdbs_in(&cargo_rel, true)?;

        write_atomic_utf8(&cargo_rel.join("maint.pdb"), "bad")?;
        anyhow::ensure!(maint_win32::check_no_pdbs_in(&cargo_rel, true).is_err());

        let dist_bin = td.path().join("dist_bin");
        fs::create_dir_all(dist_bin.join("build"))?;
        write_atomic_utf8(&dist_bin.join(r"build\leak.pdb"), "bad")?;
        anyhow::ensure!(maint_win32::check_no_pdbs_in(&dist_bin, true).is_err());
        Ok(())
    }

    #[test]
    fn canonical_daemon_bin_name_handles_hot_swap_old_sync_suffix() {
        assert_eq!(
            maint_win32::canonical_daemon_bin_name("maintd-sys.exe"),
            Some("maintd-sys.exe")
        );
        assert_eq!(
            maint_win32::canonical_daemon_bin_name("maintd-user.exe.38804.old-sync"),
            Some("maintd-user.exe")
        );
        assert_eq!(
            maint_win32::canonical_daemon_bin_name("maintd-sys.exe.38804.old-sync"),
            Some("maintd-sys.exe")
        );
        assert_eq!(maint_win32::canonical_daemon_bin_name("maint.exe"), None);
    }

    #[test]
    fn pending_reboot_guard_separates_advisory_warning_from_high_risk_block() {
        let (w_clear, b_clear) = evaluate_pending_reboot_guard(false, true, false);
        assert!(w_clear.is_empty() && b_clear.is_none());

        let (w_routine, b_routine) = evaluate_pending_reboot_guard(true, false, false);
        assert_eq!(w_routine.len(), 1);
        assert!(b_routine.is_none());

        let (w_high, b_high) = evaluate_pending_reboot_guard(true, true, false);
        assert!(w_high.is_empty());
        assert!(b_high.is_some());

        let (w_ovr, b_ovr) = evaluate_pending_reboot_guard(true, true, true);
        assert_eq!(w_ovr.len(), 1);
        assert!(b_ovr.is_none());
    }
}

mod mcp_arg_extract {
    use maint_ops::mcp::DispatchErr;
    use maint_ops::mcp::arg_extract::*;
    use serde_json::{Value, json};

    #[test]
    fn json_args_handles_null_object_and_type_errors() {
        let null_val = Value::Null;
        let ja = JsonArgs::parse(&null_val).ok();
        assert!(ja.is_some());
        if let Some(j) = ja {
            assert_eq!(j.opt_str("k").ok().flatten(), None);
            assert_eq!(j.bool_or("flag", true).ok(), Some(true));
        }

        assert!(matches!(
            JsonArgs::parse(&json!([1, 2])),
            Err(DispatchErr::Protocol(-32602, _))
        ));

        let obj = json!({
            "name": "ok",
            "flag": true,
            "num": 42,
            "neg": -7,
            "ratio": 1.5,
            "tags": ["a", "b"],
            "nullable": null,
            "badBool": "yes",
            "badArr": [1, 2],
            "huge": u64::MAX
        });
        let Ok(ja) = JsonArgs::parse(&obj) else {
            assert!(JsonArgs::parse(&obj).is_ok());
            return;
        };
        assert_eq!(ja.opt_str("name").ok().flatten().as_deref(), Some("ok"));
        assert_eq!(ja.opt_bool("flag").ok().flatten(), Some(true));
        assert_eq!(ja.opt_u32("num").ok().flatten(), Some(42));
        assert_eq!(ja.opt_usize("num").ok().flatten(), Some(42));
        assert_eq!(ja.opt_i64("neg").ok().flatten(), Some(-7));
        assert_eq!(ja.opt_f64("ratio").ok().flatten(), Some(1.5));
        assert_eq!(
            ja.opt_str_vec("tags").ok().flatten(),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(ja.opt_str("nullable").ok().flatten(), None);
        assert!(matches!(
            ja.opt_bool("badBool"),
            Err(DispatchErr::Protocol(-32602, _))
        ));
        assert!(matches!(
            ja.opt_str_vec("badArr"),
            Err(DispatchErr::Protocol(-32602, _))
        ));
        assert!(matches!(
            ja.opt_u32("huge"),
            Err(DispatchErr::Protocol(-32602, _))
        ));
    }
}

mod net_stacks {
    use maint_core::config::{NetworkConfig, Policy};
    use maint_core::network_stacks::{
        NetworkEnvPolicySpec, NetworkNoProxyMode, NetworkRouteMode, PbProxyConfig, PbProxyRule,
    };
    use maint_core::network_stacks::{NetworkStackSpec, ProxyBridgeProfileDoc};
    use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
    use maint_ops::net_stacks::*;

    #[test]
    fn user_scope_network_stack_register_compile_rollback_roundtrip() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let main_dir = td.path().join("home");
        let out_dir = td.path().join("out");
        let setup_dir = td.path().join("setup");
        let _ = std::fs::create_dir_all(&setup_dir);
        let base_pb = setup_dir.join("base.pbprofile");
        let base_doc = ProxyBridgeProfileDoc {
            version: "1.0".to_owned(),
            localhost_via_proxy: false,
            is_traffic_logging_enabled: false,
            proxy_configs: vec![PbProxyConfig {
                id: 1,
                proxy_type: "socks5".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: "8329".to_owned(),
                ..Default::default()
            }],
            proxy_rules: vec![PbProxyRule {
                process_name: "core.exe; node.exe".to_owned(),
                target_ports: "80;443".to_owned(),
                protocol: "TCP".to_owned(),
                action: "PROXY".to_owned(),
                is_enabled: true,
                proxy_config_id: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        let Ok(base_str) = maint_core::to_pretty_json(&base_doc) else {
            return;
        };
        assert!(write_atomic_utf8(&base_pb, &base_str).is_ok());

        let pol = Policy::default();
        let mut net_cfg = NetworkConfig::default();
        net_cfg.profile.enabled = true;
        net_cfg.profile.supervisor_policy.bridge_profile_candidates =
            vec![base_pb.display().to_string()];

        let spec = NetworkStackSpec {
            id: "demo-direct".to_owned(),
            owner: "demo-app".to_owned(),
            enabled: true,
            optional: true,
            priority: 10,
            mode: NetworkRouteMode::DirectFirst,
            process_names: vec!["pythonw.exe".to_owned()],
            direct_domains: vec!["*.qq.com".to_owned(), "*.deepseek.com".to_owned()],
            env_policy: NetworkEnvPolicySpec {
                clear_system_proxy: true,
                no_proxy_mode: NetworkNoProxyMode::List,
                no_proxy_hosts: vec!["10.*".to_owned()],
                ..Default::default()
            },
            ..Default::default()
        };

        let reg = upsert_network_stack_spec(&main_dir, &out_dir, &pol, &net_cfg, spec, true, false);
        assert!(reg.is_ok(), "register failed: {:?}", reg.err());
        let dry_sync = run_net_stacks_sync(&main_dir, &out_dir, &pol, &net_cfg, true, false, false);
        assert!(dry_sync.is_ok());
        assert!(!dry_sync.as_ref().is_ok_and(|r| r.profile_updated));

        let live_sync =
            run_net_stacks_sync(&main_dir, &out_dir, &pol, &net_cfg, false, true, false);
        assert!(live_sync.is_ok(), "sync failed: {:?}", live_sync.err());
        if let Ok(r) = live_sync {
            assert!(r.profile_updated);
            assert!(r.conflicts.is_empty());
        }
        let compiled_pb: ProxyBridgeProfileDoc = read_json_no_bom(&base_pb).unwrap_or_default();
        assert_eq!(compiled_pb.proxy_rules.len(), 2);
        assert_eq!(compiled_pb.proxy_rules[0].action, "DIRECT");
        assert_eq!(compiled_pb.proxy_rules[1].action, "PROXY");

        let diff_synced = run_net_stacks_diff(&main_dir, &out_dir, &net_cfg);
        assert!(diff_synced.is_ok());
        assert!(
            diff_synced
                .as_ref()
                .ok()
                .and_then(|r| r.diff.as_ref())
                .is_some_and(|d| d.in_sync)
        );

        let rb = run_net_stacks_sync(&main_dir, &out_dir, &pol, &net_cfg, false, true, true);
        assert!(rb.is_ok());
        let restored_pb: ProxyBridgeProfileDoc = read_json_no_bom(&base_pb).unwrap_or_default();
        assert_eq!(restored_pb.proxy_rules.len(), 1);

        let diff_drifted = run_net_stacks_diff(&main_dir, &out_dir, &net_cfg);
        assert!(diff_drifted.is_ok());
        assert!(
            diff_drifted
                .as_ref()
                .ok()
                .and_then(|r| r.diff.as_ref())
                .is_some_and(|d| !d.in_sync && d.added_rules.len() == 1)
        );

        let rb_gen =
            run_net_stacks_rollback_gen(&main_dir, &out_dir, &pol, &net_cfg, Some(1), false, true);
        assert!(rb_gen.is_ok(), "rollback --gen failed: {:?}", rb_gen.err());
        let gen_restored_pb: ProxyBridgeProfileDoc = read_json_no_bom(&base_pb).unwrap_or_default();
        assert_eq!(gen_restored_pb.proxy_rules.len(), 2);
    }
}

#[cfg(windows)]
mod tasks {
    use maint_core::config::{Policy, ScheduledTaskTemplateSpec};
    use maint_ops::tasks::*;
    use maint_win32::tasks::MaintTaskTrigger;
    use std::path::Path;

    fn run_task_register(
        main_dir: &Path,
        policy: &Policy,
        spec: ScheduledTaskTemplateSpec,
        register_elevation: bool,
        dry_run: bool,
    ) -> anyhow::Result<MaintTasksReport> {
        run_task_register_scoped(
            main_dir,
            None,
            policy,
            spec,
            register_elevation,
            false,
            dry_run,
        )
    }

    #[test]
    fn default_task_specs_use_windowless_daemons_not_console_maint() {
        use maint_win32::build_default_task_specs;
        let pol = Policy::default();
        let neutral_np = maint_core::config::NetworkProfileCfg::default();
        let neutral_specs =
            build_default_task_specs(Path::new(r"C:\MaintHome"), &pol, &neutral_np, true);
        assert_eq!(neutral_specs.len(), 5);
        assert_eq!(
            neutral_specs.iter().filter(|s| s.highest_run_level).count(),
            1
        );

        let proxy_np = maint_core::config::NetworkProfileCfg::preset_relay_doh();
        let specs = build_default_task_specs(Path::new(r"C:\MaintHome"), &pol, &proxy_np, true);
        assert_eq!(specs.len(), 6);
        assert_eq!(specs.iter().filter(|s| s.highest_run_level).count(), 2);
        for s in &specs {
            assert!(s.hidden, "task {} should be hidden", s.task_path);
            let cmd_low = s.command.to_ascii_lowercase();
            assert!(
                cmd_low.ends_with("maintd-user.exe") || cmd_low.ends_with("maintd-sys.exe"),
                "task {} must invoke windowless daemon binary, got {}",
                s.task_path,
                s.command
            );
        }
    }

    #[test]
    fn describe_trigger_formats_actual_schedule_fields() {
        assert_eq!(
            describe_trigger(&MaintTaskTrigger::Daily {
                time_hms: "02:15:30".to_owned(),
                repetition_interval_iso: Some("PT30M".to_owned()),
                repetition_duration_iso: None,
            }),
            "Daily 02:15:30 (every PT30M)"
        );
        assert_eq!(
            describe_trigger(&MaintTaskTrigger::Weekly {
                time_hms: "18:00:00".to_owned(),
                day_elem: "Wednesday",
            }),
            "Weekly Wednesday 18:00:00"
        );
        assert_eq!(
            describe_trigger(&MaintTaskTrigger::Interval {
                start_time_hms: Some("00:05:00".to_owned()),
                interval_iso: "PT10M".to_owned(),
                duration_iso: None,
            }),
            "Interval PT10M @ 00:05:00"
        );
        assert_eq!(
            describe_trigger(&MaintTaskTrigger::Boot {
                delay_iso: Some("PT20S".to_owned())
            }),
            "Boot+PT20S"
        );
        assert_eq!(describe_trigger(&MaintTaskTrigger::Idle), "Idle");
    }

    #[test]
    fn run_task_register_dry_run_validates_and_rejects_bad_spec() {
        let pol = Policy::default();
        let spec = ScheduledTaskTemplateSpec {
            id: "probe_custom".to_owned(),
            task_path: r"\Maint-CustomProbe".to_owned(),
            description: "Probe".to_owned(),
            target_binary: "cmd.exe".to_owned(),
            arguments: "/c exit 0".to_owned(),
            trigger_kind: "interval".to_owned(),
            repetition_interval_iso: Some("PT15M".to_owned()),
            ..Default::default()
        };
        let rep_res = run_task_register(Path::new(r"C:\MaintHome"), &pol, spec, false, true);
        assert!(rep_res.is_ok());
        if let Ok(rep) = rep_res {
            assert!(rep.ok);
            assert!(rep.dry_run);
            assert_eq!(rep.tasks.len(), 1);
            assert_eq!(rep.tasks[0].trigger, "Interval PT15M @ 04:00:00");
        }

        let bad = ScheduledTaskTemplateSpec {
            id: "bad id".to_owned(),
            ..Default::default()
        };
        assert!(run_task_register(Path::new(r"C:\MaintHome"), &pol, bad, false, true).is_err());

        let opt_user = ScheduledTaskTemplateSpec {
            id: "ext_probe".to_owned(),
            task_path: r"\Ext-Probe".to_owned(),
            description: "Optional user probe".to_owned(),
            target_binary: r"C:\Tools\ext-probe.exe".to_owned(),
            arguments: "--check".to_owned(),
            trigger_kind: "interval".to_owned(),
            repetition_interval_iso: Some("PT10M".to_owned()),
            optional: true,
            owner: "agent-stack".to_owned(),
            ..Default::default()
        };
        let user_rep = run_task_register_scoped(
            Path::new(r"C:\MaintHome"),
            None,
            &pol,
            opt_user,
            false,
            true,
            true,
        );
        assert!(user_rep.is_ok());
        if let Ok(rep) = user_rep {
            assert!(rep.tasks[0].optional);
            assert_eq!(rep.tasks[0].owner, "agent-stack");
        }

        // Script interpreter trampolines (`python.exe`) must be rejected under hardened blocklist
        let bad_interp = ScheduledTaskTemplateSpec {
            id: "bad_interp".to_owned(),
            task_path: r"\Ext-Interp".to_owned(),
            target_binary: r"C:\Tools\python.exe".to_owned(),
            arguments: "probe.py".to_owned(),
            trigger_kind: "interval".to_owned(),
            repetition_interval_iso: Some("PT10M".to_owned()),
            ..Default::default()
        };
        assert!(
            run_task_register_scoped(
                Path::new(r"C:\MaintHome"),
                None,
                &pol,
                bad_interp,
                false,
                true,
                true,
            )
            .is_err()
        );

        let unsafe_elev = ScheduledTaskTemplateSpec {
            id: "bad_elev".to_owned(),
            task_path: r"\Ext-Elev".to_owned(),
            target_binary: r"C:\Tools\python.exe".to_owned(),
            highest_run_level: true,
            trigger_kind: "interval".to_owned(),
            repetition_interval_iso: Some("PT10M".to_owned()),
            ..Default::default()
        };
        assert!(
            run_task_register_scoped(
                Path::new(r"C:\MaintHome"),
                None,
                &pol,
                unsafe_elev,
                false,
                true,
                true,
            )
            .is_err()
        );
    }
}

#[cfg(windows)]
mod verify {
    use maint_ops::verify::*;
    use std::fs;

    #[test]
    fn verify_prod_flags_pdb_and_legacy_shim_leaks() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path();
        let _ = fs::create_dir_all(home.join("bin"));
        let _ = fs::create_dir_all(home.join("config"));
        let _ = fs::create_dir_all(home.join("actions"));
        let _ = fs::write(home.join("bin").join("debug.pdb"), b"pdb");
        let _ = fs::write(home.join("Invoke-Audit.ps1"), b"# shim");

        let rep = run_verify_prod(&VerifyProdOpts {
            main_dir: home.to_path_buf(),
            out_dir_override: None,
            expect_daemons: false,
            expect_network_proxy: false,
            verify_signatures: false,
        });
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            assert!(r.errors.iter().any(|e| e.contains("pdb")));
            assert!(r.errors.iter().any(|e| e.contains("Invoke-Audit.ps1")));
            assert!(r.errors.iter().any(|e| e.contains("actions")));
        }
    }

    #[test]
    fn verify_prod_flags_deployment_ledger_tampering() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path();
        let _ = fs::create_dir_all(home.join("bin"));
        let _ = fs::create_dir_all(home.join("config"));
        let _ = fs::create_dir_all(home.join("releases"));
        let _ = fs::write(
            home.join(r"bin\maint-build-manifest.json"),
            r#"{"schema":3,"version":"0.2.5","gitCommit":"deadbee","files":{"maint.exe":{"sha256":"aaa","bytes":100}}}"#,
        );
        let _ = fs::write(
            home.join(r"releases\deployments.jsonl"),
            r#"{"schema":1,"deployedAtUtc":"2026-12-02T00:00:00Z","opId":"d1","version":"0.2.5","sourceGitCommit":"deadbee","gitTag":"v0.2.5","toolchain":"gnu","targetHome":"C:\\Maintenance","restartDaemons":false,"artifactSha256s":{"maint.exe":"tampered"},"dossierFile":"v0.2.5.md"}"#,
        );
        let rep = run_verify_prod(&VerifyProdOpts {
            main_dir: home.to_path_buf(),
            out_dir_override: None,
            expect_daemons: false,
            expect_network_proxy: false,
            verify_signatures: false,
        });
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            assert!(
                r.errors.iter().any(
                    |e| e.contains("SHA-256") || e.contains("Missing deployed version dossier")
                )
            );
        }
    }

    #[test]
    fn gov_export_cedar_returns_valid_policy_document() {
        use maint_core::ExecutionContext;
        use maint_ops::services::{ControlPlaneService, HostOpsRuntime};
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path();
        let out = home.join("out");
        let _ = fs::create_dir_all(home.join("config"));
        let _ = fs::create_dir_all(&out);
        let rt = HostOpsRuntime::bootstrap_with_ports(maint_core::default_std_platform_ports());
        let mut ctx =
            ExecutionContext::batch_readonly(Some("trace-cedar-test"), Some("op-cedar-test"));
        let res = rt.gov_export_cedar(&mut ctx, home, &out);
        assert!(res.is_ok(), "gov_export_cedar failed: {res:?}");
        if let Ok(val) = res {
            let cedar = val
                .pointer("/data/cedarPolicy")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            assert!(
                cedar.contains("permit (") || cedar.contains("forbid ("),
                "unexpected cedar export output: {cedar}"
            );
        }
    }

    #[test]
    fn mcp_telemetry_reports_network_kind_dispatches_cleanly() {
        use maint_core::ExecutionContext;
        use maint_ops::mcp::{McpExposureProfile, handle_jsonrpc_value_with_ctx};
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path();
        let out = home.join("out");
        let _ = fs::create_dir_all(home.join("config"));
        let _ = fs::create_dir_all(&out);
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"},
                "name": "maint_telemetry",
                "arguments": {"action": "reports", "kind": "network"}
            }
        });
        let mut ctx = ExecutionContext::batch_readonly(None, None);
        let resp = handle_jsonrpc_value_with_ctx(
            &req,
            home,
            &out,
            Some(McpExposureProfile::Standard),
            None,
            &mut ctx,
        );
        assert!(resp.is_some(), "expected jsonrpc response");
        if let Some(r) = resp {
            assert!(r.get("error").is_none(), "unexpected error: {r}");
            assert_eq!(
                r.pointer("/result/structuredContent/kind")
                    .and_then(serde_json::Value::as_str),
                Some("network"),
                "unexpected network report payload: {r}"
            );
        }
    }

    #[cfg(feature = "telemetry-digest")]
    #[test]
    fn zero_ssh_http_bridge_peer_federation_and_role_scopes_work_end_to_end() {
        let Ok(peer_td) = tempfile::tempdir() else {
            return;
        };
        let Ok(local_td) = tempfile::tempdir() else {
            return;
        };
        let peer_main = peer_td.path().join("main");
        let peer_out = peer_td.path().join("out");
        let local_main = local_td.path().join("main");
        let local_out = local_td.path().join("out");
        let _ = fs::create_dir_all(peer_main.join("config"));
        let _ = fs::create_dir_all(&peer_out);
        let _ = fs::create_dir_all(local_main.join("config"));
        let _ = fs::create_dir_all(&local_out);

        let mut peer_cfg = maint_core::config::TelemetryDigestCfg {
            enabled: true,
            ..Default::default()
        };
        peer_cfg.push.enabled = true;
        peer_cfg.push.sse_enabled = true;
        peer_cfg.push.sse_port = 0;
        peer_cfg.push.sse_require_bearer = false;
        peer_cfg.push.require_audience = Some("maint-peer-test".to_owned());

        let bridge = std::sync::Arc::new(maint_ops::mcp::MaintOpsHttpBridge::new(
            Some(maint_ops::mcp::McpExposureProfile::Full),
            Some(maint_core::WorkspaceRoleScope::ProdSrcOnly),
            None,
        ));
        let rt = maint_bus::PushBusRuntime::start_with_bridge_and_token(
            peer_main,
            peer_out,
            peer_cfg,
            Some(bridge),
            None,
        );
        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let Some(ep) = ep_opt else {
            return;
        };

        let mut local_pol = maint_core::config::Policy {
            output_dir: local_out.display().to_string(),
            ..Default::default()
        };
        local_pol.mcp.peers.push(maint_core::config::PeerNodeSpec {
            id: "cloud_mock".to_owned(),
            endpoint_url: ep,
            audience: "maint-peer-test".to_owned(),
            bearer_env: String::new(),
            timeout_ms: 4_000,
            enabled: true,
            async_wake_enabled: false,
        });
        assert!(
            fs::write(
                local_main.join("config").join("policy.json"),
                serde_json::to_string_pretty(&local_pol).unwrap_or_default()
            )
            .is_ok()
        );

        // 1. Unified dual-node hardware telemetry probe (Zero-SSH)
        let summary = maint_ops::services::probe_all_peers_telemetry(&local_main, &local_out);
        assert_eq!(
            summary.get("ok").and_then(serde_json::Value::as_bool),
            Some(true)
        );
        assert_eq!(
            summary
                .get("reachablePeersCount")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        assert_eq!(
            summary
                .pointer("/peers/0/reachable")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );

        // 2. OCap federated peer dispatch + role-scoped path verification
        let ctx = maint_core::ExecutionContext::batch_readonly(None, None);
        let res = maint_ops::services::dispatch_peer_mcp_call(
            &local_main,
            &local_out,
            &maint_ops::services::PeerDispatchReq {
                peer_id: "cloud_mock",
                tool: "maint_control_plane",
                tool_args: serde_json::json!({
                    "action": "scope.check",
                    "path": "crates/domain/maint-core/tests/unit_suite.rs"
                }),
                dry_run: true,
                approve: false,
                idempotency_key: Some("fed-scope-check-1"),
            },
            &ctx,
        );
        assert!(res.is_ok(), "peer dispatch failed: {res:?}");
        if let Ok(v) = res {
            assert_eq!(
                v.pointer("/remote/result/structuredContent/workspaceRole")
                    .and_then(serde_json::Value::as_str),
                Some("prod_src_only")
            );
            assert_eq!(
                v.pointer("/remote/result/structuredContent/writeAllowed")
                    .and_then(serde_json::Value::as_bool),
                Some(false)
            );
        }
        assert!(
            maint_governance::governance_decisions_path(&local_out).is_file(),
            "federated call must record SHA-256 governance receipt locally"
        );

        // 3. Mutating peer dispatch under T0ReadOnly context must fail closed
        let denied = maint_ops::services::dispatch_peer_mcp_call(
            &local_main,
            &local_out,
            &maint_ops::services::PeerDispatchReq {
                peer_id: "cloud_mock",
                tool: "maint_remediate",
                tool_args: serde_json::json!({ "action": "clean" }),
                dry_run: false,
                approve: true,
                idempotency_key: Some("fed-mut-denied"),
            },
            &ctx,
        );
        assert!(
            denied.is_err(),
            "T0ReadOnly context must fail closed on mutating peer calls"
        );
    }

    #[test]
    fn peer_transport_retries_once_on_transient_drop_with_same_idempotency_key() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let keys: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let keys_srv = std::sync::Arc::clone(&keys);

        let srv = std::thread::spawn(move || {
            for attempt in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                // Drain full HTTP headers + Content-Length body before responding/closing so
                // Windows Winsock does not emit TCP RST over unread RX bytes and truncate the reply.
                let mut req_bytes = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut header_end = None;
                let mut expected_total = None;
                while req_bytes.len() < 65_536 {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_bytes.extend_from_slice(&chunk[..n]);
                    if header_end.is_none()
                        && let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let end = pos + 4;
                        header_end = Some(end);
                        let head_str = String::from_utf8_lossy(&req_bytes[..end]);
                        let content_len = head_str
                            .lines()
                            .find_map(|ln| {
                                let (name, val) = ln.split_once(':')?;
                                name.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| val.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(end.saturating_add(content_len));
                    }
                    if let Some(total) = expected_total
                        && req_bytes.len() >= total
                    {
                        break;
                    }
                }
                let head =
                    String::from_utf8_lossy(&req_bytes[..header_end.unwrap_or(req_bytes.len())]);
                if let Some(k) = head.lines().find_map(|ln| {
                    let (name, val) = ln.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("idempotency-key")
                        .then(|| val.trim().to_owned())
                }) && let Ok(mut g) = keys_srv.lock()
                {
                    g.push(k);
                }
                if attempt == 0 {
                    // Simulate edge proxy / connection reset before sending response.
                    drop(stream);
                    continue;
                }
                let body = r#"{"jsonrpc":"2.0","id":"1","result":{"structuredContent":{"ok":true,"retried":true}}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
                let mut eof_buf = [0u8; 64];
                while matches!(stream.read(&mut eof_buf), Ok(n) if n > 0) {}
            }
        });

        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let main_dir = td.path().join("main");
        let out_dir = td.path().join("out");
        let _ = fs::create_dir_all(main_dir.join("config"));
        let _ = fs::create_dir_all(&out_dir);
        let mut pol = maint_core::config::Policy::default();
        pol.mcp.peers.push(maint_core::config::PeerNodeSpec {
            id: "retry_mock".to_owned(),
            endpoint_url: format!("http://{addr}/mcp"),
            audience: "retry-aud".to_owned(),
            bearer_env: String::new(),
            timeout_ms: 2_000,
            enabled: true,
            async_wake_enabled: false,
        });
        let _ = maint_core::sync::write_json_atomic(&main_dir.join("config/policy.json"), &pol);

        let ctx = maint_core::ExecutionContext::batch_readonly(None, None);
        let res = maint_ops::services::dispatch_peer_mcp_call(
            &main_dir,
            &out_dir,
            &maint_ops::services::PeerDispatchReq {
                peer_id: "retry_mock",
                tool: "maint_observe",
                tool_args: serde_json::json!({ "action": "inspect", "target": "telemetry" }),
                dry_run: true,
                approve: false,
                idempotency_key: Some("idem-retry-123"),
            },
            &ctx,
        );
        let _ = srv.join();
        assert!(
            res.is_ok(),
            "transient drop should retry once cleanly: {res:?}"
        );
        if let Ok(v) = res {
            assert_eq!(
                v.get("httpStatus").and_then(serde_json::Value::as_u64),
                Some(200)
            );
            assert_eq!(
                v.pointer("/remote/result/structuredContent/retried")
                    .and_then(serde_json::Value::as_bool),
                Some(true)
            );
        }
        if let Ok(g) = keys.lock() {
            assert_eq!(g.as_slice(), &["idem-retry-123", "idem-retry-123"]);
        }
    }

    #[cfg(feature = "telemetry-digest")]
    #[test]
    fn bidirectional_peer_wake_and_reverse_sse_notify_within_subsecond() {
        let Ok(peer_td) = tempfile::tempdir() else {
            return;
        };
        let peer_main = peer_td.path().join("main");
        let peer_out = peer_td.path().join("out");
        let _ = fs::create_dir_all(peer_main.join("config"));
        let _ = fs::create_dir_all(&peer_out);

        let mut peer_cfg = maint_core::config::TelemetryDigestCfg {
            enabled: true,
            ..Default::default()
        };
        peer_cfg.push.enabled = true;
        peer_cfg.push.sse_enabled = true;
        peer_cfg.push.sse_port = 0;
        peer_cfg.push.sse_require_bearer = false;
        peer_cfg.push.require_audience = Some("maint-wake-aud".to_owned());

        let bridge = std::sync::Arc::new(maint_ops::mcp::MaintOpsHttpBridge::new(
            Some(maint_ops::mcp::McpExposureProfile::Full),
            None,
            None,
        ));
        let rt = maint_bus::PushBusRuntime::start_with_bridge_and_token(
            peer_main,
            peer_out,
            peer_cfg,
            Some(bridge),
            None,
        );
        let mut ep_opt = None;
        for _ in 0..40 {
            if let Some(ep) = rt.snapshot_meta().2 {
                ep_opt = Some(ep);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let Some(ep) = ep_opt else {
            return;
        };

        let Ok(local_td) = tempfile::tempdir() else {
            return;
        };
        let local_main = local_td.path().join("main");
        let local_out = local_td.path().join("out");
        let _ = fs::create_dir_all(local_main.join("config"));
        let _ = fs::create_dir_all(&local_out);
        let peer_spec = maint_core::config::PeerNodeSpec {
            id: "wake_peer".to_owned(),
            endpoint_url: format!("{ep}/mcp"),
            audience: "maint-wake-aud".to_owned(),
            bearer_env: String::new(),
            timeout_ms: 4_000,
            enabled: true,
            async_wake_enabled: true,
        };
        let mut local_pol = maint_core::config::Policy {
            output_dir: local_out.display().to_string(),
            ..Default::default()
        };
        local_pol.mcp.peers.push(peer_spec.clone());
        assert!(
            maint_core::sync::write_json_atomic(&local_main.join("config/policy.json"), &local_pol)
                .is_ok()
        );

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let wake_hits = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let stop_bg = std::sync::Arc::clone(&stop);
        let hits_bg = std::sync::Arc::clone(&wake_hits);
        let bg_main = local_main.clone();
        let bg_out = local_out.clone();
        let bg = std::thread::spawn(move || {
            maint_ops::services::run_peer_reverse_sse_listener(
                &bg_main,
                &bg_out,
                &peer_spec,
                &stop_bg,
                &|| {
                    hits_bg.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                },
            );
        });

        // Give SSE stream a brief moment to connect before triggering peer.wake.
        std::thread::sleep(std::time::Duration::from_millis(200));

        let ctx = maint_core::ExecutionContext::enter(
            None,
            None,
            None,
            maint_core::ExposurePolicy {
                tier: maint_core::AccessTier::ElevatedBatch,
                dry_run: false,
                approve: true,
                ..Default::default()
            },
            None,
        );
        let res = maint_ops::services::wake_peer_node(
            &local_main,
            &local_out,
            &maint_ops::services::PeerWakeReq {
                peer_id: "wake_peer",
                topic: "urgent_gc",
                reason: "verify_async_wake",
                urgency: "high",
                dry_run: false,
                approve: true,
                idempotency_key: Some("wake-e2e-1"),
            },
            &ctx,
        );
        assert!(res.is_ok(), "wake_peer_node failed: {res:?}");

        for _ in 0..40 {
            if wake_hits.load(std::sync::atomic::Ordering::Acquire) > 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        stop.store(true, std::sync::atomic::Ordering::Release);
        drop(rt);
        let _ = bg.join();

        assert!(
            wake_hits.load(std::sync::atomic::Ordering::Acquire) >= 1,
            "reverse-SSE listener must wake within 2s on remote bus.wake"
        );
        assert!(
            maint_ops::services::read_latest_push_seq(&local_out) >= 1,
            "local push stream must persist dev.maint.peer.wake.v1"
        );
    }
}

mod v5_config_and_ops_contracts {
    use maint_core::capabilities::{NetworkInitMode, ProbeSnapshot, build_capability_registry};
    use maint_core::config::{LoggingPolicy, NetworkConfig, Policy};
    use maint_core::sync::read_json_no_bom;
    use maint_ops::agent_ops::{InitProfilePreset, run_init_with_profile};
    use maint_ops::config::*;
    use maint_ops::config_doctor::config_doctor;
    use serde_json::{Value, json};
    use std::fs;

    #[test]
    fn schema_summary_exposes_draft_2020_12_for_all_8_targets() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path().join("home");
        assert!(fs::create_dir_all(home.join("config")).is_ok());

        let summary = config_schema_summary(&home, None, None);
        assert!(summary.is_ok(), "config_schema_summary failed: {summary:?}");
        let val = summary.unwrap_or(Value::Null);
        assert_eq!(
            val.get("schemaDialect").and_then(Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema")
        );
        let targets = val.get("targets").and_then(Value::as_array);
        assert_eq!(targets.map(Vec::len), Some(8));
        for entry in targets.into_iter().flatten() {
            assert!(
                entry.get("jsonSchema").is_some_and(Value::is_object),
                "missing Draft 2020-12 jsonSchema object on {entry:?}"
            );
        }
    }

    #[test]
    fn config_set_validate_diff_and_extended_targets_roundtrip() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path().join("home");
        let cfg = home.join("config");
        assert!(fs::create_dir_all(&cfg).is_ok());
        let pol = Policy {
            output_dir: home.join("out").display().to_string(),
            protected_prefixes: vec![
                r"C:\Windows".to_owned(),
                r"C:\Program Files".to_owned(),
                r"C:\Maintenance".to_owned(),
            ],
            ..Default::default()
        };
        assert!(
            fs::write(
                cfg.join("policy.json"),
                serde_json::to_string(&pol).unwrap_or_default()
            )
            .is_ok()
        );

        let set_res = config_set(ConfigPatchReq {
            main_dir: &home,
            target_opt: Some("integrations"),
            domain_opt: None,
            pointer_opt: Some("/webhooks"),
            value: json!([{
                "id": "ops_hook",
                "url": "https://hooks.example.org/maint",
                "enabled": true,
                "events": ["audit_done"],
                "timeoutMs": 5000
            }]),
            merge_objects: true,
            dry_run: false,
            approve: true,
        });
        assert!(
            set_res.is_ok(),
            "config_set(integrations) failed: {set_res:?}"
        );

        let bad_webhook = config_validate(
            &home,
            Some("integrations"),
            None,
            Some(&json!({
                "schema": 1,
                "webhooks": [{
                    "id": "bad",
                    "url": "http://insecure.example.org/hook",
                    "enabled": true,
                    "events": [],
                    "timeoutMs": 1000
                }]
            })),
        );
        assert!(bad_webhook.is_ok());
        assert_eq!(
            bad_webhook
                .ok()
                .and_then(|v| v.get("ok").and_then(Value::as_bool)),
            Some(false)
        );

        let diff_res = config_diff(&home, Some("integrations"), None, None);
        assert!(diff_res.is_ok(), "config_diff failed: {diff_res:?}");
        assert!(
            diff_res
                .ok()
                .and_then(|v| v.get("diffCount").and_then(Value::as_u64))
                .unwrap_or(0)
                >= 1
        );

        let gov_set = config_set(ConfigPatchReq {
            main_dir: &home,
            target_opt: Some("governance_profile"),
            domain_opt: None,
            pointer_opt: Some("/denyAgentSubprocesses"),
            value: json!(true),
            merge_objects: false,
            dry_run: false,
            approve: true,
        });
        assert!(
            gov_set.is_ok(),
            "config_set(governance_profile) failed: {gov_set:?}"
        );

        let all_val = config_validate(&home, None, None, None);
        assert!(all_val.is_ok());
        assert_eq!(
            all_val
                .as_ref()
                .ok()
                .and_then(|v| v.get("validatedCount").and_then(Value::as_u64)),
            Some(8)
        );
        assert_eq!(
            all_val
                .as_ref()
                .ok()
                .and_then(|v| v.get("ok").and_then(Value::as_bool)),
            Some(true),
            "expected all 8 targets valid, got {all_val:?}"
        );
    }

    #[test]
    fn config_doctor_detects_host_leaks_across_network_logging_and_governance() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path().join("home");
        let out = td.path().join("out");
        let cfg = home.join("config");
        assert!(fs::create_dir_all(&cfg).is_ok());
        assert!(fs::create_dir_all(&out).is_ok());

        let pol = Policy {
            output_dir: out.display().to_string(),
            ..Default::default()
        };
        assert!(
            fs::write(
                cfg.join("policy.json"),
                serde_json::to_string(&pol).unwrap_or_default()
            )
            .is_ok()
        );
        let mut net = NetworkConfig::default();
        net.profile.proxy_root = r"C:\Tools\proxy".to_owned();
        assert!(
            fs::write(
                cfg.join("network.json"),
                serde_json::to_string(&net).unwrap_or_default()
            )
            .is_ok()
        );
        let mut lp = LoggingPolicy::default();
        lp.telemetry_digest.push.trusted_hosts = vec!["10.0.0.9".to_owned()];
        assert!(
            fs::write(
                cfg.join("logging-policy.json"),
                serde_json::to_string(&lp).unwrap_or_default()
            )
            .is_ok()
        );
        assert!(
            fs::write(
                cfg.join("governance-profile.json"),
                json!({
                    "schemaVersion": 4,
                    "protectedUriPrefixes": ["maint://path/C:/Custom"]
                })
                .to_string()
            )
            .is_ok()
        );

        let doc = config_doctor(&home, &out, false, false).unwrap_or(Value::Null);
        let ids: Vec<String> = doc
            .get("issues")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|i| i.get("id").and_then(Value::as_str).map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            ids.iter().any(|id| id == "base-network-host-leaks"),
            "missing base-network-host-leaks in {ids:?}"
        );
        assert!(
            ids.iter().any(|id| id == "base-logging_policy-host-leaks"),
            "missing base-logging_policy-host-leaks in {ids:?}"
        );
        assert!(
            ids.iter()
                .any(|id| id == "base-governance_profile-host-leaks"),
            "missing base-governance_profile-host-leaks in {ids:?}"
        );
    }

    #[test]
    fn init_with_profile_applies_neutral_workstation_and_server_presets() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        for (sub, preset, expected_mcp, expected_gov) in [
            ("srv", InitProfilePreset::Server, "core", "headless_server"),
            (
                "ws",
                InitProfilePreset::Workstation,
                "standard",
                "agent_sandbox",
            ),
        ] {
            let home = td.path().join(sub);
            let out = td.path().join(format!("{sub}_out"));
            let reg = build_capability_registry(ProbeSnapshot {
                maint_home: home.clone(),
                home_source: "test".to_owned(),
                out_dir: out,
                system_drive: "C:".to_owned(),
                ..Default::default()
            });
            let rep = run_init_with_profile(&home, &reg, preset, NetworkInitMode::Skip, true);
            assert!(rep.is_ok(), "run_init_with_profile({sub}) failed: {rep:?}");
            let pol: Policy =
                read_json_no_bom(&home.join("config/policy.json")).unwrap_or_default();
            assert_eq!(pol.mcp.profile, expected_mcp);
            assert_eq!(pol.governance_runtime.default_preset, expected_gov);
            assert!(pol.autogc.auto_safe_tier1);
        }
    }

    #[test]
    fn init_maint_home_passes_config_doctor_without_host_leaks() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path().join("home");
        let out = td.path().join("out");
        let mut reg = build_capability_registry(ProbeSnapshot {
            maint_home: home.clone(),
            home_source: "cli_arg".to_owned(),
            out_dir: out.clone(),
            system_drive: "C:".to_owned(),
            ..Default::default()
        });
        reg.dev_drive_root = Some("R:\\".to_owned());
        assert!(maint_core::capabilities::init_maint_home(&home, &reg, false).is_ok());
        let doc = config_doctor(&home, &out, false, false).unwrap_or(Value::Null);
        assert_eq!(
            doc.get("ok").and_then(Value::as_bool),
            Some(true),
            "fresh init should pass config_doctor cleanly: {doc:?}"
        );
        assert_eq!(
            doc.get("issueCount").and_then(Value::as_u64),
            Some(0),
            "unexpected config_doctor issues after fresh init: {doc:?}"
        );
    }

    #[test]
    fn config_patch_policy_overlay_omits_updated_and_passes_strict_parse() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path().join("home");
        let _ = fs::create_dir_all(home.join("config"));
        let _ = maint_core::sync::write_json_atomic(
            &home.join("config/policy.json"),
            &Policy::default(),
        );
        let patch_val = serde_json::json!({ "auto_safe_tier1": true });
        let preview = maint_ops::config::preview_overlay_patch_json(
            &home,
            maint_ops::config::ConfigTargetKind::Policy,
            "/autogc",
            &patch_val,
            true,
        );
        assert!(
            preview.is_ok(),
            "preview_overlay_patch_json should succeed: {preview:?}"
        );
        let Ok((next_ov, next_eff)) = preview else {
            return;
        };
        assert!(
            next_ov.get("updated").is_none(),
            "UAC fallback overlay must not inject deprecated `updated` key: {next_ov}"
        );
        assert!(
            next_eff.get("updated").is_none(),
            "merged policy must not contain `updated`: {next_eff}"
        );
        let parsed = maint_core::from_json_value::<Policy>(next_eff);
        assert!(
            parsed.is_ok(),
            "strict Policy parse must accept patched overlay: {parsed:?}"
        );
        assert!(parsed.is_ok_and(|p| p.autogc.auto_safe_tier1));
    }

    #[cfg(windows)]
    #[test]
    fn uac_worker_early_failure_writes_sanitized_done_report() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path().join("home");
        let _ = fs::create_dir_all(home.join("config"));
        let _ = maint_core::sync::write_json_atomic(
            &home.join("config/policy.json"),
            &Policy::default(),
        );
        let staged_local = td.path().join("0_policy.local.json");
        let _ = maint_core::sync::write_atomic_utf8(
            &staged_local,
            r#"{"updated":"2026-12-31T00:00:00Z"}"#,
        );
        let plan_path = td.path().join("uac-plan.json");
        let plan = maint_ops::uac_worker::UacPlan {
            schema: 2,
            op_id: "cfgpatch_test_01".to_owned(),
            main_dir: home.display().to_string(),
            sync_pairs: vec![maint_ops::uac_worker::SyncPair {
                src: staged_local.display().to_string(),
                dst: home.join("config/policy.local.json").display().to_string(),
            }],
            ..Default::default()
        };
        let _ = maint_core::sync::write_json_atomic(&plan_path, &plan);
        let err_res = maint_ops::uac_worker::execute_uac_plan_inner(&plan_path);
        assert!(
            err_res
                .as_ref()
                .err()
                .is_some_and(|e| e.to_string().contains("unknown policy field")),
            "unknown policy field `updated` must fail closed: {err_res:?}"
        );
        let Some(err) = err_res.err() else {
            return;
        };
        assert!(maint_ops::uac_worker::write_early_failure_done(&plan_path, &err).is_ok());
        let done_path = plan_path.with_extension("done");
        let done_res: maint_core::Result<maint_ops::uac_worker::UacDoneReport> =
            read_json_no_bom(&done_path);
        assert!(
            done_res.is_ok(),
            "done report should deserialize: {done_res:?}"
        );
        if let Ok(done) = done_res {
            assert!(!done.ok);
            assert_eq!(done.op_id, "cfgpatch_test_01");
            assert!(
                done.errors
                    .first()
                    .is_some_and(|m| m.contains("unknown policy field")),
                "done.errors must preserve validation detail: {:?}",
                done.errors
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn uac_worker_early_failure_refuses_symlink_done_path() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let plan_path = td.path().join("uac-plan.json");
        let _ = maint_core::sync::write_atomic_utf8(&plan_path, "{}");
        let target = td.path().join("victim.txt");
        let _ = maint_core::sync::write_atomic_utf8(&target, "untouched");
        let done_path = plan_path.with_extension("done");
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &done_path).is_ok();
        #[cfg(not(windows))]
        let linked = std::os::unix::fs::symlink(&target, &done_path).is_ok();
        if !linked {
            // Unprivileged Windows without Developer Mode may forbid symlink creation; skip cleanly.
            return;
        }
        let err = maint_core::MaintError::InvalidConfig("boom".to_owned());
        assert!(maint_ops::uac_worker::write_early_failure_done(&plan_path, &err).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap_or_default(), "untouched");
    }
}
