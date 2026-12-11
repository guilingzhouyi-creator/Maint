use super::fs_ops::{
    is_safe_task_name, remove_dir_no_reparse, validate_installer_msi_path,
    validate_scoped_remove_path,
};
use super::git_ops::is_allowed_git_repo;
use super::sys_ops::{is_safe_defender_exclusion, is_valid_msi_guid, is_valid_oem_inf};
use super::*;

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
        code_roots: vec![r"R:\CODE".to_owned()],
        ..Default::default()
    };
    let home = Path::new(r"Z:\MaintHome");
    assert!(is_allowed_git_repo(
        Path::new(r"R:\CODE\pc-maintenance-rs"),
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
    assert!(validate_installer_msi_path(r"C:\Windows\Installer\sub\bad.msi", win_dir).is_none());
    assert!(validate_installer_msi_path(r"C:\Windows\Installer\..\evil.msi", win_dir).is_none());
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
    let verbatim_outside_file = format!(r"\\?\{}\..\outside_secret\keep.txt", main_dir.display());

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
    assert!(errors.iter().any(|s| s.contains("unsafe path segment")));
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

    let init_out = maint_win32::hidden_command("git.exe")
        .args(["init", &repo.to_string_lossy()])
        .output();
    let Ok(init_res) = init_out else {
        return;
    };
    if !init_res.status.success() {
        return;
    }
    let _ = maint_win32::hidden_command("git.exe")
        .args([
            "-C",
            &repo.to_string_lossy(),
            "config",
            "user.email",
            "test@example.com",
        ])
        .status();
    let _ = maint_win32::hidden_command("git.exe")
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
    assert!(fs::write(
        &bad_op_plan,
        serde_json::json!({
            "schema": 1,
            "opId": "../../evil",
            "mainDir": main_dir.display().to_string(),
        })
        .to_string()
    )
    .is_ok());
    let op_err = execute_uac_plan_inner(&bad_op_plan);
    assert_eq!(op_err.err().map(|e| e.exit_code()), Some(30));

    let corrupt_pol_plan = root.join("corrupt_pol.json");
    assert!(fs::write(
        &corrupt_pol_plan,
        serde_json::json!({
            "schema": 1,
            "opId": "valid-op-1",
            "mainDir": main_dir.display().to_string(),
        })
        .to_string()
    )
    .is_ok());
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

    assert!(fs::write(
        main_dir.join("config").join("policy.json"),
        serde_json::json!({"output_dir": out_dir.display().to_string()}).to_string()
    )
    .is_ok());
    assert!(fs::write(main_dir.join("bin").join("maint.exe"), b"v1-bin").is_ok());
    assert!(fs::write(
        main_dir.join("bin").join("maint-build-manifest.json"),
        r#"{"version":"0.24.0"}"#
    )
    .is_ok());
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
    assert!(!last_good
        .join("releases")
        .join("deployments.jsonl")
        .exists());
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
