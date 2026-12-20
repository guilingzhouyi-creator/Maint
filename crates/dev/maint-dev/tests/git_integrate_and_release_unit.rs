use maint_core::TempStageDir;
use maint_dev::commit_spec::validate_release_tag_message;
use maint_dev::git_integrate::classify_change_route;
use maint_dev::release_tag::{render_default_release_tag_message, run_release_readiness};
use std::fs;
use std::path::Path;
use std::process::Command;

fn run_git(dir: &Path, args: &[&str]) -> anyhow::Result<()> {
    let mut cmd = Command::new("git");
    maint_dev::git_util::clear_inherited_git_repo_env(&mut cmd);
    let out = cmd
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()?;
    anyhow::ensure!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn write_file(path: &Path, content: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

fn init_fixture_repo() -> anyhow::Result<TempStageDir> {
    let td = TempStageDir::create("maint_gov_git_fixture")?;
    let root = td.path();
    run_git(root, &["init", "-b", "main"])?;
    run_git(root, &["config", "user.name", "Test User"])?;
    run_git(root, &["config", "user.email", "test@example.com"])?;
    write_file(
        &root.join("Cargo.toml"),
        "[workspace.package]\nversion = \"5.0.0\"\n",
    )?;
    write_file(
        &root.join("CHANGELOG.md"),
        "# Changelog\n\n## [5.0.0] - 2026-12-19\n\n- Standardized stateless MCP 2026-07-28 contracts\n- Added unified commit specification validator\n",
    )?;
    write_file(
        &root.join("CHANGELOG.zh-CN.md"),
        "# 变更日志\n\n## [5.0.0] - 2026-12-19\n\n- 标准化无状态 MCP 2026-07-28 契约\n- 新增统一提交规范校验器\n",
    )?;
    write_file(
        &root.join("crates/core/maint-primitives/src/lib.rs"),
        "pub fn alpha() -> u32 { 1 }\n",
    )?;
    run_git(root, &["add", "."])?;
    run_git(
        root,
        &[
            "commit",
            "-m",
            "chore(repo): initialize fixture\n\n- Seed workspace files\nVerification: fixture (PASS)",
        ],
    )?;
    run_git(root, &["update-ref", "refs/remotes/origin/main", "HEAD"])?;
    Ok(td)
}

#[test]
fn route_classifier_separates_small_local_changes_from_pr_only_changes() -> anyhow::Result<()> {
    let td = init_fixture_repo()?;
    let root = td.path();

    // Small low-risk branch -> local_main
    run_git(root, &["checkout", "-b", "small-fix"])?;
    write_file(
        &root.join("crates/core/maint-primitives/src/lib.rs"),
        "pub fn alpha() -> u32 { 2 }\n",
    )?;
    run_git(root, &["add", "."])?;
    run_git(
        root,
        &[
            "commit",
            "-m",
            "fix(primitives): return constant two\n\n- Update alpha return value\nVerification: cargo test (PASS)",
        ],
    )?;
    let small = classify_change_route(root, "main", "small-fix")?;
    anyhow::ensure!(
        small.ok_for_local_main,
        "unexpected reasons: {:?}",
        small.reasons
    );
    anyhow::ensure!(small.route == "local_main");
    anyhow::ensure!(small.files_changed == 1);

    // High-risk gate path branch -> pull_request
    run_git(root, &["checkout", "-b", "gate-change", "main"])?;
    write_file(&root.join(".github/workflows/test.yml"), "name: test\n")?;
    run_git(root, &["add", "."])?;
    run_git(
        root,
        &[
            "commit",
            "-m",
            "ci(workflows): add test workflow\n\n- Add workflow file\nVerification: actionlint (PASS)",
        ],
    )?;
    let gate = classify_change_route(root, "main", "gate-change")?;
    anyhow::ensure!(!gate.ok_for_local_main);
    anyhow::ensure!(gate.route == "pull_request");
    anyhow::ensure!(gate.risk_triggers.iter().any(|r| r == "gate-touched"));

    // >5 files branch -> pull_request
    run_git(root, &["checkout", "-b", "many-files", "main"])?;
    for i in 0..6 {
        write_file(&root.join(format!("notes/n{i}.txt")), "sample line\n")?;
    }
    run_git(root, &["add", "."])?;
    run_git(
        root,
        &[
            "commit",
            "-m",
            "docs(notes): add six note files\n\n- Add note fixtures\nVerification: docs (SKIPPED)",
        ],
    )?;
    let many = classify_change_route(root, "main", "many-files")?;
    anyhow::ensure!(!many.ok_for_local_main);
    anyhow::ensure!(many.route == "pull_request");
    Ok(())
}

#[test]
fn release_readiness_and_default_tag_message_validate_cleanly() -> anyhow::Result<()> {
    let td = init_fixture_repo()?;
    let root = td.path();

    let rep = run_release_readiness(root, None, false)?;
    anyhow::ensure!(rep.ok, "unexpected blockers: {:?}", rep.blockers);
    anyhow::ensure!(rep.version == "5.0.0");
    anyhow::ensure!(rep.tag == "v5.0.0");
    anyhow::ensure!(rep.head_on_origin_main);
    anyhow::ensure!(rep.changelog_en_ok);
    anyhow::ensure!(rep.changelog_zh_ok);
    anyhow::ensure!(!rep.tag_already_exists);

    let msg = render_default_release_tag_message(root, "5.0.0")?;
    let tag_rep = validate_release_tag_message("5.0.0", &msg);
    anyhow::ensure!(
        tag_rep.ok,
        "invalid generated tag message: {:?}",
        tag_rep.violations
    );

    let mismatch = run_release_readiness(root, Some("5.1.0"), false)?;
    anyhow::ensure!(!mismatch.ok);
    anyhow::ensure!(!mismatch.blockers.is_empty());

    // Off origin/main HEAD should block
    run_git(root, &["checkout", "-b", "unmerged"])?;
    write_file(&root.join("README.md"), "# temp\n")?;
    run_git(root, &["add", "."])?;
    run_git(
        root,
        &[
            "commit",
            "-m",
            "docs(readme): add title header\n\n- Add fixture readme\nVerification: docs (SKIPPED)",
        ],
    )?;
    let off_main = run_release_readiness(root, None, false)?;
    anyhow::ensure!(!off_main.ok);
    anyhow::ensure!(!off_main.head_on_origin_main);
    Ok(())
}
