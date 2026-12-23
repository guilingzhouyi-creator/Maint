use crate::audit_ledger::{
    AuditLedgerEntryV1, StageTiming, collect_sccache_snapshot, git_head_and_branch,
    record_ledger_entry_best_effort,
};
use crate::changelog::run_changelog_lint;
use crate::hidden_command;
use maint_core::error::MaintError;
use maint_core::sha256_hex_bytes;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_observe::audit::verify_docs_contract_with_jargon;
use maint_ops::deploy::resolve_repo_root;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Maximum tags allowed per single `git push` so GitHub Actions tag-push webhooks are never throttled (`>3` skips CI).
pub(crate) const MAX_TAGS_PER_PUSH: usize = 1;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitGateCheck {
    pub name: String,
    pub ok: bool,
    pub skipped: bool,
    pub duration_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitToolReadiness {
    pub tool: String,
    pub available: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitInstallHooksReport {
    pub ok: bool,
    pub dry_run: bool,
    pub repo_root: String,
    pub hooks_path: String,
    pub configured_before: String,
    pub configured_after: String,
    pub hook_files: Vec<String>,
    pub missing_hooks: Vec<String>,
    pub tools: Vec<GitToolReadiness>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitPreflightReport {
    pub ok: bool,
    pub repo_root: String,
    pub mode: String,
    pub checks: Vec<GitGateCheck>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightStampV1 {
    pub schema: u32,
    pub head_oid: String,
    pub status_hash: String,
    pub mode: String,
    pub skip_tests: bool,
    pub check_release_size: bool,
    pub created_epoch_sec: i64,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StampVerifyReport {
    pub ok: bool,
    pub stamp_path: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_oid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_sec: Option<i64>,
}

pub struct GitPushOpts {
    pub remote: String,
    pub branch: Option<String>,
    pub tag: Option<String>,
    pub follow_latest_tag: bool,
    pub skip_preflight: bool,
    pub full_preflight: bool,
    pub dry_run: bool,
    pub approve: bool,
    pub main_dir: PathBuf,
    pub out_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitPushReport {
    pub ok: bool,
    pub dry_run: bool,
    pub persisted: bool,
    pub repo_root: String,
    pub remote: String,
    pub branch: String,
    pub head_commit: String,
    pub pushed_branch: bool,
    pub pushed_tags: Vec<String>,
    pub planned_commands: Vec<String>,
    pub preflight: Option<GitPreflightReport>,
    pub detail: String,
}

fn git_stdout_trim(repo_root: &Path, args: &[&str]) -> anyhow::Result<String> {
    let out = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .args(args)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(
            MaintError::InvalidConfig(format!("git {} failed: {stderr}", args.join(" "))).into(),
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn tool_is_available(bin_name: &str, version_arg: &[&str]) -> bool {
    hidden_command(bin_name)
        .args(version_arg)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn is_forbidden_tracked_relpath(rel: &str) -> bool {
    let low = rel.trim().replace('\\', "/").to_ascii_lowercase();
    low.ends_with(".exe")
        || low.ends_with(".pdb")
        || low.ends_with(".dll")
        || low.ends_with(".local.json")
        || low.starts_with("target/")
        || low.starts_with("dist/")
}

use crate::git_util::is_safe_git_ref_name;

fn parse_workspace_package_version(cargo_toml: &str) -> Option<String> {
    let mut in_ws_pkg = false;
    for line in cargo_toml.lines() {
        let tr = line.trim();
        if tr.starts_with('[') {
            in_ws_pkg = tr == "[workspace.package]" || tr == "[package]";
            continue;
        }
        if in_ws_pkg
            && tr.starts_with("version")
            && let Some((_, rhs)) = tr.split_once('=')
        {
            let clean = rhs.trim().trim_matches('"').trim_matches('\'');
            if !clean.is_empty() {
                return Some(clean.to_owned());
            }
        }
    }
    None
}

fn verify_release_tag_object(repo_root: &Path, tag: &str) -> anyhow::Result<()> {
    let ref_name = format!("refs/tags/{tag}");
    let obj_type = git_stdout_trim(repo_root, &["cat-file", "-t", &ref_name])?;
    if obj_type != "tag" {
        return Err(MaintError::InvalidConfig(format!(
            "release tag `{tag}` must be an annotated tag (`git tag -a {tag} -m \"Release {tag}\"`), found `{obj_type}`"
        ))
        .into());
    }
    if let Some(raw_ver) = tag.strip_prefix('v')
        && maint_core::SemVer3::parse_cli(raw_ver).is_ok()
    {
        let spec = format!("{ref_name}^{{commit}}:Cargo.toml");
        let cargo_toml = git_stdout_trim(repo_root, &["show", &spec])?;
        let found = parse_workspace_package_version(&cargo_toml);
        if found.as_deref() != Some(raw_ver) {
            return Err(MaintError::InvalidConfig(format!(
                "release tag `{tag}` points to Cargo.toml version `{}` instead of `{raw_ver}`",
                found.as_deref().unwrap_or("<missing>")
            ))
            .into());
        }
    }
    Ok(())
}

fn should_disable_incremental_for_sccache(repo_root: &Path) -> bool {
    if std::env::var_os("CARGO_INCREMENTAL").is_some() {
        return false;
    }
    if let Ok(w) = std::env::var("RUSTC_WRAPPER")
        && w.to_ascii_lowercase().contains("sccache")
    {
        return true;
    }
    if let Ok(ch) = std::env::var("CARGO_HOME") {
        let cfg = PathBuf::from(ch).join("config.toml");
        if let Ok(txt) = std::fs::read_to_string(cfg)
            && txt.to_ascii_lowercase().contains("sccache")
        {
            return true;
        }
    }
    let repo_cfg = repo_root.join(".cargo").join("config.toml");
    std::fs::read_to_string(repo_cfg)
        .ok()
        .is_some_and(|txt| txt.to_ascii_lowercase().contains("sccache"))
}

fn run_step_cmd_with_sccache(
    repo_root: &Path,
    name: &str,
    program: &str,
    args: &[&str],
    disable_incremental: bool,
) -> anyhow::Result<GitGateCheck> {
    let sw = Instant::now();
    let mut cmd = hidden_command(program);
    cmd.current_dir(repo_root).args(args);
    if program == "cargo" && disable_incremental {
        cmd.env("CARGO_INCREMENTAL", "0");
    }
    let out = cmd.output()?;
    let ms = sw.elapsed().as_millis() as u64;
    let ok = out.status.success();
    let combined = if ok {
        format!("{} {} passed", program, args.join(" "))
    } else {
        let err_txt = String::from_utf8_lossy(&out.stderr);
        let out_txt = String::from_utf8_lossy(&out.stdout);
        let snippet: String = err_txt
            .lines()
            .chain(out_txt.lines())
            .filter(|l| !l.trim().is_empty())
            .take(8)
            .collect::<Vec<_>>()
            .join(" | ");
        format!("exit={}: {snippet}", out.status.code().unwrap_or(-1))
    };
    Ok(GitGateCheck {
        name: name.to_owned(),
        ok,
        skipped: false,
        duration_ms: ms,
        detail: combined,
    })
}

fn run_step_cmd(
    repo_root: &Path,
    name: &str,
    program: &str,
    args: &[&str],
) -> anyhow::Result<GitGateCheck> {
    run_step_cmd_with_sccache(repo_root, name, program, args, false)
}

fn preflight_stamp_path(repo_root: &Path) -> PathBuf {
    if let Ok(gd) = git_stdout_trim(repo_root, &["rev-parse", "--git-dir"]) {
        let p = PathBuf::from(&gd);
        let dir = if p.is_absolute() {
            p
        } else {
            repo_root.join(p)
        };
        return dir.join("maint-preflight-stamp.json");
    }
    repo_root.join(".git").join("maint-preflight-stamp.json")
}

fn compute_worktree_status_hash(repo_root: &Path) -> String {
    let raw = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(repo_root)
        .args(["status", "--porcelain=v1", "-uall"])
        .output()
        .map(|o| o.stdout)
        .unwrap_or_default();
    sha256_hex_bytes(&raw)
}

#[derive(Clone, Copy)]
struct StampExpect<'a> {
    cur_head: &'a str,
    cur_status_hash: &'a str,
    now_epoch_sec: i64,
    max_age_sec: u64,
    require_full: bool,
    require_tests: bool,
    require_release_size: bool,
}

fn validate_preflight_stamp_doc(
    stamp: &PreflightStampV1,
    exp: &StampExpect<'_>,
) -> std::result::Result<i64, String> {
    if stamp.schema != 1 || !stamp.ok {
        return Err("stamp is invalid or failed".to_owned());
    }
    if stamp.head_oid != exp.cur_head {
        return Err(format!(
            "HEAD changed ({} -> {})",
            stamp.head_oid, exp.cur_head
        ));
    }
    if stamp.status_hash != exp.cur_status_hash {
        return Err("working tree or index changed since stamp was recorded".to_owned());
    }
    if exp.require_full && stamp.mode != "full" {
        return Err("stamp was recorded in fast mode, full mode required".to_owned());
    }
    if exp.require_tests && stamp.skip_tests {
        return Err("stamp skipped tests".to_owned());
    }
    if exp.require_release_size && !stamp.check_release_size {
        return Err("stamp omitted --check-release-size".to_owned());
    }
    let age = exp.now_epoch_sec.saturating_sub(stamp.created_epoch_sec);
    if age < 0 || age as u64 > exp.max_age_sec {
        return Err(format!(
            "stamp expired (age={age}s, max={}s)",
            exp.max_age_sec
        ));
    }
    Ok(age)
}

pub fn verify_preflight_stamp(
    max_age_sec: u64,
    require_full: bool,
    require_tests: bool,
    require_release_size: bool,
) -> anyhow::Result<StampVerifyReport> {
    let root = resolve_repo_root()?;
    let stamp_p = preflight_stamp_path(&root);
    let stamp_str = stamp_p.display().to_string();
    let Ok(stamp) = read_json_no_bom::<PreflightStampV1>(&stamp_p) else {
        return Ok(StampVerifyReport {
            ok: false,
            stamp_path: stamp_str,
            reason: "missing or unreadable preflight stamp".to_owned(),
            head_oid: None,
            age_sec: None,
        });
    };
    let cur_head = git_stdout_trim(&root, &["rev-parse", "HEAD"]).unwrap_or_default();
    let cur_status = compute_worktree_status_hash(&root);
    let now_sec = maint_core::UtcTimestamp::now().timestamp();
    let exp = StampExpect {
        cur_head: &cur_head,
        cur_status_hash: &cur_status,
        now_epoch_sec: now_sec,
        max_age_sec,
        require_full,
        require_tests,
        require_release_size,
    };
    match validate_preflight_stamp_doc(&stamp, &exp) {
        Ok(age) => Ok(StampVerifyReport {
            ok: true,
            stamp_path: stamp_str,
            reason: format!("verified preflight stamp ({} mode, age={age}s)", stamp.mode),
            head_oid: Some(cur_head),
            age_sec: Some(age),
        }),
        Err(reason) => Ok(StampVerifyReport {
            ok: false,
            stamp_path: stamp_str,
            reason,
            head_oid: Some(cur_head),
            age_sec: Some(now_sec.saturating_sub(stamp.created_epoch_sec)),
        }),
    }
}

pub fn run_git_install_hooks(
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<GitInstallHooksReport> {
    let root = resolve_repo_root()?;
    let hooks_dir = root.join(".githooks");
    if !hooks_dir.is_dir() {
        return Err(MaintError::InvalidConfig(format!(
            "missing repository hooks directory {}",
            hooks_dir.display()
        ))
        .into());
    }
    let expected_hooks = ["commit-msg", "pre-commit", "pre-push"];
    let mut hook_files = Vec::new();
    let mut missing_hooks = Vec::new();
    for h in expected_hooks {
        let p = hooks_dir.join(h);
        if p.is_file() {
            hook_files.push(h.to_owned());
        } else {
            missing_hooks.push(h.to_owned());
        }
    }

    let configured_before = git_stdout_trim(&root, &["config", "--get", "core.hooksPath"])
        .unwrap_or_else(|_| String::new());
    let eff_dry = dry_run || !approve;
    let configured_after = if !eff_dry && configured_before != ".githooks" {
        let _ = git_stdout_trim(&root, &["config", "--local", "core.hooksPath", ".githooks"])?;
        ".githooks".to_owned()
    } else {
        configured_before.clone()
    };

    let tools = vec![
        GitToolReadiness {
            tool: "cargo-audit".to_owned(),
            available: tool_is_available("cargo-audit", &["--version"]),
        },
        GitToolReadiness {
            tool: "cargo-deny".to_owned(),
            available: tool_is_available("cargo-deny", &["--version"]),
        },
        GitToolReadiness {
            tool: "cargo-nextest".to_owned(),
            available: tool_is_available("cargo-nextest", &["--version"]),
        },
        GitToolReadiness {
            tool: "cargo-llvm-cov".to_owned(),
            available: tool_is_available("cargo", &["llvm-cov", "--version"]),
        },
        GitToolReadiness {
            tool: "cargo-bloat".to_owned(),
            available: tool_is_available("cargo", &["bloat", "--version"]),
        },
        GitToolReadiness {
            tool: "cargo-hack".to_owned(),
            available: tool_is_available("cargo", &["hack", "--version"]),
        },
        GitToolReadiness {
            tool: "typos".to_owned(),
            available: tool_is_available("typos", &["--version"]),
        },
        GitToolReadiness {
            tool: "ast-grep".to_owned(),
            available: tool_is_available("ast-grep", &["--version"]),
        },
        GitToolReadiness {
            tool: "cargo-mutants".to_owned(),
            available: tool_is_available("cargo", &["mutants", "--version"]),
        },
        GitToolReadiness {
            tool: "actionlint".to_owned(),
            available: tool_is_available("actionlint", &["--version"]),
        },
        GitToolReadiness {
            tool: "zizmor".to_owned(),
            available: tool_is_available("zizmor", &["--version"]),
        },
    ];

    let mut hooks_lf_clean = true;
    for h in &hook_files {
        let p = hooks_dir.join(h);
        if let Ok(bytes) = std::fs::read(&p)
            && (bytes.starts_with(b"\xEF\xBB\xBF") || bytes.windows(2).any(|w| w == b"\r\n"))
        {
            if !eff_dry {
                let clean: Vec<u8> = bytes
                    .strip_prefix(b"\xEF\xBB\xBF")
                    .unwrap_or(&bytes)
                    .iter()
                    .copied()
                    .filter(|&b| b != b'\r')
                    .collect();
                let _ = std::fs::write(&p, clean);
            } else {
                hooks_lf_clean = false;
            }
        }
    }

    Ok(GitInstallHooksReport {
        ok: missing_hooks.is_empty()
            && hooks_lf_clean
            && (eff_dry || configured_after == ".githooks"),
        dry_run: eff_dry,
        repo_root: root.display().to_string(),
        hooks_path: hooks_dir.display().to_string(),
        configured_before,
        configured_after,
        hook_files,
        missing_hooks,
        tools,
    })
}

pub fn run_git_preflight(
    main_dir: &Path,
    out_dir: &Path,
    full: bool,
    skip_tests: bool,
    check_release_size: bool,
) -> anyhow::Result<GitPreflightReport> {
    let total_sw = Instant::now();
    let root = resolve_repo_root()?;
    let disable_inc = should_disable_incremental_for_sccache(&root);
    let mut checks = Vec::new();
    let mut warnings = Vec::new();

    let hooks_cfg = git_stdout_trim(&root, &["config", "--get", "core.hooksPath"])
        .unwrap_or_else(|_| String::new());
    if hooks_cfg != ".githooks" {
        warnings.push(
            "git core.hooksPath is not set to `.githooks` (run `maint-dev git install-hooks --approve`)"
                .to_owned(),
        );
    }
    checks.push(GitGateCheck {
        name: "git.hooksPath".to_owned(),
        ok: true,
        skipped: false,
        duration_ms: 0,
        detail: if hooks_cfg.is_empty() {
            "unset (advisory warning)".to_owned()
        } else {
            hooks_cfg
        },
    });

    // Block forbidden tracked artifacts (binaries, debug PDBs, local private overlays).
    let sw_tracked = Instant::now();
    let tracked_raw = git_stdout_trim(&root, &["ls-files"])?;
    let bad_tracked: Vec<&str> = tracked_raw
        .lines()
        .map(str::trim)
        .filter(|rel| is_forbidden_tracked_relpath(rel))
        .collect();
    checks.push(GitGateCheck {
        name: "tracked-artifacts-hygiene".to_owned(),
        ok: bad_tracked.is_empty(),
        skipped: false,
        duration_ms: sw_tracked.elapsed().as_millis() as u64,
        detail: if bad_tracked.is_empty() {
            "zero tracked binaries or local overlays".to_owned()
        } else {
            format!("forbidden tracked files: {}", bad_tracked.join(", "))
        },
    });

    checks.push(run_step_cmd_with_sccache(
        &root,
        "cargo-fmt",
        "cargo",
        &["fmt", "--all", "--", "--check"],
        disable_inc,
    )?);
    checks.push(run_step_cmd_with_sccache(
        &root,
        "cargo-clippy-workspace",
        "cargo",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        disable_inc,
    )?);

    if full {
        for (label, extra_args) in [
            (
                "cargo-clippy-testkit-formal",
                vec![
                    "clippy",
                    "-p",
                    "maint-testkit",
                    "-p",
                    "maint-formal-proofs",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            (
                "cargo-clippy-sessions-sqlite",
                vec![
                    "clippy",
                    "-p",
                    "maint-sessions",
                    "--no-default-features",
                    "--features",
                    "sqlite-sessions",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            (
                "cargo-clippy-observe-minimal",
                vec![
                    "clippy",
                    "-p",
                    "maint-observe",
                    "--no-default-features",
                    "--features",
                    "telemetry-digest",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            (
                "cargo-clippy-bus-minimal",
                vec![
                    "clippy",
                    "-p",
                    "maint-bus",
                    "--no-default-features",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            (
                "cargo-clippy-remediate-minimal",
                vec![
                    "clippy",
                    "-p",
                    "maint-remediate",
                    "--no-default-features",
                    "--features",
                    "telemetry-digest",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            (
                "cargo-clippy-cli",
                vec![
                    "clippy",
                    "-p",
                    "maint-cli",
                    "--features",
                    "mimalloc-alloc",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            (
                "cargo-clippy-prof",
                vec![
                    "clippy",
                    "-p",
                    "maint-prof",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            (
                "cargo-clippy-dev",
                vec![
                    "clippy",
                    "-p",
                    "maint-dev",
                    "--features",
                    "mimalloc-alloc",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            (
                "cargo-clippy-user-daemon",
                vec![
                    "clippy",
                    "-p",
                    "maintd-user",
                    "--features",
                    "mimalloc-alloc",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
            (
                "cargo-clippy-sys-daemon",
                vec![
                    "clippy",
                    "-p",
                    "maintd-sys",
                    "--features",
                    "mimalloc-alloc",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ],
            ),
        ] {
            checks.push(run_step_cmd_with_sccache(
                &root,
                label,
                "cargo",
                &extra_args,
                disable_inc,
            )?);
        }

        // Strict intra-doc link verification with RUSTDOCFLAGS=-D warnings
        let sw_doc = Instant::now();
        let mut doc_cmd = hidden_command("cargo");
        doc_cmd
            .current_dir(&root)
            .env("RUSTDOCFLAGS", "-D warnings")
            .args(["doc", "--workspace", "--no-deps", "--quiet"]);
        if disable_inc {
            doc_cmd.env("CARGO_INCREMENTAL", "0");
        }
        let doc_out = doc_cmd.output()?;
        let doc_ok = doc_out.status.success();
        let doc_msg = if doc_ok {
            "RUSTDOCFLAGS=-D warnings passed across workspace".to_owned()
        } else {
            String::from_utf8_lossy(&doc_out.stderr)
                .lines()
                .rev()
                .take(8)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ")
        };
        checks.push(GitGateCheck {
            name: "cargo-doc-strict".to_owned(),
            ok: doc_ok,
            skipped: false,
            duration_ms: sw_doc.elapsed().as_millis() as u64,
            detail: doc_msg,
        });
    }

    if skip_tests {
        checks.push(GitGateCheck {
            name: "workspace-tests".to_owned(),
            ok: true,
            skipped: true,
            duration_ms: 0,
            detail: "skipped via --skip-tests".to_owned(),
        });
    } else if tool_is_available("cargo-nextest", &["--version"]) {
        checks.push(run_step_cmd_with_sccache(
            &root,
            "cargo-nextest",
            "cargo",
            &["nextest", "run", "--workspace", "--no-fail-fast"],
            disable_inc,
        )?);
        checks.push(run_step_cmd_with_sccache(
            &root,
            "cargo-test-doc",
            "cargo",
            &["test", "--doc", "--workspace"],
            disable_inc,
        )?);
        if full {
            checks.push(run_step_cmd_with_sccache(
                &root,
                "cargo-nextest-observe-minimal",
                "cargo",
                &[
                    "nextest",
                    "run",
                    "-p",
                    "maint-observe",
                    "--no-default-features",
                    "--features",
                    "telemetry-digest",
                    "--no-tests=pass",
                ],
                disable_inc,
            )?);
            checks.push(run_step_cmd_with_sccache(
                &root,
                "cargo-nextest-remediate-minimal",
                "cargo",
                &[
                    "nextest",
                    "run",
                    "-p",
                    "maint-remediate",
                    "--no-default-features",
                    "--features",
                    "telemetry-digest",
                    "--no-tests=pass",
                ],
                disable_inc,
            )?);
            checks.push(run_step_cmd_with_sccache(
                &root,
                "cargo-nextest-sessions-sqlite",
                "cargo",
                &[
                    "nextest",
                    "run",
                    "-p",
                    "maint-sessions",
                    "--features",
                    "sqlite-sessions",
                ],
                disable_inc,
            )?);
            checks.push(run_step_cmd_with_sccache(
                &root,
                "cargo-nextest-user-daemon",
                "cargo",
                &["nextest", "run", "-p", "maintd-user"],
                disable_inc,
            )?);
            checks.push(run_step_cmd_with_sccache(
                &root,
                "cargo-nextest-sys-daemon",
                "cargo",
                &["nextest", "run", "-p", "maintd-sys"],
                disable_inc,
            )?);
        }
    } else {
        checks.push(run_step_cmd_with_sccache(
            &root,
            "cargo-test-workspace",
            "cargo",
            &["test", "--workspace", "--no-fail-fast"],
            disable_inc,
        )?);
    }

    let baseline_file = root.join("benches").join("baseline.json");
    let has_cargo_deny =
        root.join("deny.toml").is_file() && tool_is_available("cargo-deny", &["--version"]);
    let has_cargo_audit = tool_is_available("cargo-audit", &["--version"]);
    let has_ast_grep =
        root.join("sgconfig.yml").is_file() && tool_is_available("ast-grep", &["--version"]);
    let has_workflows = root.join(".github/workflows").is_dir();
    let has_machete = tool_is_available("cargo-machete", &["--version"]);
    let has_typos = tool_is_available("typos", &["--version"]) && root.join("typos.toml").is_file();
    let has_actionlint = has_workflows && tool_is_available("actionlint", &["--version"]);
    let has_zizmor = has_workflows && tool_is_available("zizmor", &["--version"]);

    let mut compat_violations_count: Option<usize> = None;
    let mut compat_interop_count: Option<usize> = None;

    let (
        (cl_chk, cg_res, dv_chk, bl_chk),
        (ast_chk, sha_chk, typos_chk, act_chk, ziz_chk),
        (mach_chk, audit_chk),
    ) = std::thread::scope(|s| {
        let h_contracts = s.spawn(|| {
            let sw_cl = Instant::now();
            let cl_c = match run_changelog_lint(&root, true) {
                Ok(cl_rep) => GitGateCheck {
                    name: "changelog-lint".to_owned(),
                    ok: cl_rep.ok,
                    skipped: false,
                    duration_ms: sw_cl.elapsed().as_millis() as u64,
                    detail: if cl_rep.ok {
                        "CHANGELOG.md matches Cargo.toml".to_owned()
                    } else {
                        cl_rep.errors.join("; ")
                    },
                },
                Err(err) => GitGateCheck {
                    name: "changelog-lint".to_owned(),
                    ok: false,
                    skipped: false,
                    duration_ms: sw_cl.elapsed().as_millis() as u64,
                    detail: format!("changelog lint error: {err}"),
                },
            };

            let sw_cg = Instant::now();
            let cg_out = (|| -> anyhow::Result<(GitGateCheck, usize, usize)> {
                let cg_ver = crate::version_bump::read_workspace_version(
                    &maint_core::config::RepoPaths::new(&root).cargo_toml(),
                )?;
                let cg_rep = crate::compat::evaluate_compat_workspace(&root, cg_ver)?;
                let v_cnt = cg_rep.violations.len();
                let i_cnt = cg_rep.interop_boundaries.len();
                let chk = GitGateCheck {
                    name: "compat-gate".to_owned(),
                    ok: cg_rep.ok,
                    skipped: false,
                    duration_ms: sw_cg.elapsed().as_millis() as u64,
                    detail: if cg_rep.ok {
                        format!(
                            "{} files scanned, aliases={}, brand={}, env={}, deprecated={}, suppressions={}, eager_regex={}, isolation={}, interop_boundaries={}, violations=0",
                            cg_rep.scanned_files,
                            cg_rep.metrics.serde_aliases + cg_rep.metrics.cli_aliases,
                            cg_rep.metrics.unregistered_brand_refs,
                            cg_rep.metrics.unregistered_env_fallbacks,
                            cg_rep.metrics.unregistered_deprecated_attrs,
                            cg_rep.metrics.undocumented_lint_suppressions,
                            cg_rep.metrics.eager_regex_compilations,
                            cg_rep.metrics.architecture_isolation_violations,
                            i_cnt
                        )
                    } else {
                        format!("{v_cnt} violation(s)")
                    },
                };
                Ok((chk, v_cnt, i_cnt))
            })();

            let sw_dv = Instant::now();
            let dv_c = match verify_docs_contract_with_jargon(
                &root,
                Some(main_dir),
                Some(&crate::changelog_core::format_jargon_violations),
            ) {
                Ok(dv_rep) => GitGateCheck {
                    name: "docs-verify".to_owned(),
                    ok: dv_rep.failed_count == 0,
                    skipped: false,
                    duration_ms: sw_dv.elapsed().as_millis() as u64,
                    detail: format!(
                        "{} files, {} passed, {} failed",
                        dv_rep.checked_files, dv_rep.passed_count, dv_rep.failed_count
                    ),
                },
                Err(err) => GitGateCheck {
                    name: "docs-verify".to_owned(),
                    ok: false,
                    skipped: false,
                    duration_ms: sw_dv.elapsed().as_millis() as u64,
                    detail: format!("docs-verify error: {err}"),
                },
            };

            let bl_c = if baseline_file.is_file() {
                let sw_bl = Instant::now();
                let origin_ref =
                    git_stdout_trim(&root, &["rev-parse", "--verify", "--quiet", "origin/main"])
                        .ok()
                        .map(|_| "origin/main".to_owned());
                let bl_res = crate::bench_baseline::check_baseline_contract(
                    &baseline_file,
                    origin_ref.as_deref(),
                );
                let (ok, detail) = match bl_res {
                    Ok(rep) if rep.ok => (
                        true,
                        format!(
                            "{} metrics, tightened={}, added={}, violations=0",
                            rep.total_metrics, rep.tightened_count, rep.added_count
                        ),
                    ),
                    Ok(rep) => (false, rep.violations.join("; ")),
                    Err(err) => (false, format!("baseline check error: {err}")),
                };
                Some(GitGateCheck {
                    name: "bench-baseline-lock".to_owned(),
                    ok,
                    skipped: false,
                    duration_ms: sw_bl.elapsed().as_millis() as u64,
                    detail,
                })
            } else {
                None
            };

            (cl_c, cg_out, dv_c, bl_c)
        });

        let h_static = s.spawn(|| {
            let ast_c = if has_ast_grep {
                run_step_cmd(&root, "ast-grep-rules", "ast-grep", &["scan", "--error"]).ok()
            } else {
                None
            };
            let sha_c = if has_workflows {
                let sw_sha = Instant::now();
                let mut unpinned = Vec::new();
                if let Ok(entries) = std::fs::read_dir(root.join(".github/workflows")) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                        if !matches!(ext, "yml" | "yaml") {
                            continue;
                        }
                        if let Ok(txt) = std::fs::read_to_string(&p) {
                            let fname =
                                p.file_name().and_then(|s| s.to_str()).unwrap_or("workflow");
                            for (idx, line) in txt.lines().enumerate() {
                                let t = line.trim();
                                let rest = t.strip_prefix("- ").unwrap_or(t).trim_start();
                                let Some(after_uses) = rest.strip_prefix("uses:") else {
                                    continue;
                                };
                                let target = after_uses.split_whitespace().next().unwrap_or("");
                                if target.is_empty()
                                    || target.starts_with("./")
                                    || target.starts_with("docker://")
                                {
                                    continue;
                                }
                                let is_sha = target.split_once('@').is_some_and(|(_, rev)| {
                                    rev.len() == 40
                                        && rev
                                            .bytes()
                                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                                });
                                if !is_sha {
                                    unpinned.push(format!("{fname}:{}:{target}", idx + 1));
                                }
                            }
                        }
                    }
                }
                Some(GitGateCheck {
                    name: "workflow-sha-pin".to_owned(),
                    ok: unpinned.is_empty(),
                    skipped: false,
                    duration_ms: sw_sha.elapsed().as_millis() as u64,
                    detail: if unpinned.is_empty() {
                        "all GitHub Actions uses are 40-char SHA pinned".to_owned()
                    } else {
                        format!("unpinned workflow actions: {}", unpinned.join(", "))
                    },
                })
            } else {
                None
            };
            let typos_c = if has_typos {
                run_step_cmd(&root, "typos", "typos", &["--config", "typos.toml"]).ok()
            } else {
                None
            };
            let act_c = if has_actionlint {
                run_step_cmd(&root, "actionlint-workflows", "actionlint", &[]).ok()
            } else {
                None
            };
            let ziz_c = if has_zizmor {
                run_step_cmd(&root, "zizmor-workflows", "zizmor", &[".github/workflows"]).ok()
            } else {
                None
            };
            (ast_c, sha_c, typos_c, act_c, ziz_c)
        });

        let h_extra = s.spawn(|| {
            let mach_c = if has_machete {
                run_step_cmd(
                    &root,
                    "cargo-machete",
                    "cargo-machete",
                    &["--skip-target-dir"],
                )
                .ok()
            } else {
                None
            };
            let aud_c = if has_cargo_audit && (!has_cargo_deny || full) {
                run_step_cmd(
                    &root,
                    "cargo-audit",
                    "cargo",
                    &["audit", "--deny", "warnings"],
                )
                .ok()
            } else {
                None
            };
            (mach_c, aud_c)
        });

        let contracts_res = h_contracts.join().unwrap_or_else(|_| {
            (
                GitGateCheck {
                    name: "changelog-lint".to_owned(),
                    ok: false,
                    skipped: false,
                    duration_ms: 0,
                    detail: "worker panic".to_owned(),
                },
                Err(anyhow::anyhow!("compat worker panic")),
                GitGateCheck {
                    name: "docs-verify".to_owned(),
                    ok: false,
                    skipped: false,
                    duration_ms: 0,
                    detail: "worker panic".to_owned(),
                },
                None,
            )
        });
        let static_res = h_static.join().unwrap_or((None, None, None, None, None));
        let extra_res = h_extra.join().unwrap_or((None, None));
        (contracts_res, static_res, extra_res)
    });

    checks.push(cl_chk);
    match cg_res {
        Ok((chk, v_cnt, i_cnt)) => {
            compat_violations_count = Some(v_cnt);
            compat_interop_count = Some(i_cnt);
            checks.push(chk);
        }
        Err(err) => checks.push(GitGateCheck {
            name: "compat-gate".to_owned(),
            ok: false,
            skipped: false,
            duration_ms: 0,
            detail: format!("compat gate error: {err}"),
        }),
    }
    checks.push(dv_chk);
    if let Some(bl_c) = bl_chk {
        checks.push(bl_c);
    }

    let sw_tree = Instant::now();
    let tree_rules: &[(&str, &[&str], &[&str])] = &[
        (
            "maint-core",
            &[
                "tree",
                "--locked",
                "-p",
                "maint-core",
                "--all-features",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "windows ",
                "windows-sys ",
                "winreg ",
                "maint-protocol ",
                "maint-data ",
                "maint-governance ",
                "maint-bus ",
                "parking_lot ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maint-primitives",
            &[
                "tree",
                "--locked",
                "-p",
                "maint-primitives",
                "--all-features",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "windows ",
                "windows-sys ",
                "winreg ",
                "maint-core ",
                "maint-win32 ",
                "rusqlite ",
                "rayon ",
                "parking_lot ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maint-data",
            &[
                "tree",
                "--locked",
                "-p",
                "maint-data",
                "--all-features",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "windows ",
                "windows-sys ",
                "winreg ",
                "maint-win32 ",
                "maint-observe ",
                "maint-bus ",
                "maint-remediate ",
                "maint-ops ",
                "rusqlite ",
                "rayon ",
                "parking_lot ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maint-governance",
            &[
                "tree",
                "--locked",
                "-p",
                "maint-governance",
                "--all-features",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "windows ",
                "windows-sys ",
                "winreg ",
                "maint-win32 ",
                "maint-observe ",
                "maint-bus ",
                "maint-remediate ",
                "maint-ops ",
                "rusqlite ",
                "rayon ",
                "parking_lot ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maint-sessions",
            &[
                "tree",
                "--locked",
                "-p",
                "maint-sessions",
                "--all-features",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "windows ",
                "windows-sys ",
                "winreg ",
                "maint-win32 ",
                "maint-observe ",
                "maint-bus ",
                "maint-remediate ",
                "maint-ops ",
                "parking_lot ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maint-bus(no-default-features)",
            &[
                "tree",
                "--locked",
                "-p",
                "maint-bus",
                "--no-default-features",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "maint-remediate ",
                "maint-ops ",
                "maint-sessions ",
                "rusqlite ",
                "libsqlite3-sys ",
                "zstd ",
                "ruzstd ",
                "blake3 ",
                "fastcdc ",
                "rayon ",
                "parking_lot ",
                "regex ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maint-observe(no-default-features)",
            &[
                "tree",
                "--locked",
                "-p",
                "maint-observe",
                "--no-default-features",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "maint-remediate ",
                "maint-sessions ",
                "rusqlite ",
                "libsqlite3-sys ",
                "zstd ",
                "ruzstd ",
                "blake3 ",
                "fastcdc ",
                "parking_lot ",
                "regex ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maintd-user(no-default-features)",
            &[
                "tree",
                "--locked",
                "-p",
                "maintd-user",
                "--no-default-features",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "maint-sessions ",
                "rusqlite ",
                "libsqlite3-sys ",
                "zstd ",
                "ruzstd ",
                "blake3 ",
                "fastcdc ",
                "parking_lot ",
                "regex ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maintd-user",
            &[
                "tree",
                "--locked",
                "-p",
                "maintd-user",
                "--features",
                "mimalloc-alloc",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "maint-sessions ",
                "rusqlite ",
                "libsqlite3-sys ",
                "zstd ",
                "ruzstd ",
                "blake3 ",
                "fastcdc ",
                "parking_lot ",
                "regex ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maintd-sys(all-features)",
            &[
                "tree",
                "--locked",
                "-p",
                "maintd-sys",
                "--all-features",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "maint-protocol ",
                "maint-observe ",
                "maint-remediate ",
                "maint-sessions ",
                "rusqlite ",
                "rayon ",
                "zstd ",
                "ruzstd ",
                "blake3 ",
                "parking_lot ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maintd-sys(mimalloc-alloc)",
            &[
                "tree",
                "--locked",
                "-p",
                "maintd-sys",
                "--features",
                "mimalloc-alloc",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "maint-protocol ",
                "maint-observe ",
                "maint-remediate ",
                "maint-sessions ",
                "rusqlite ",
                "rayon ",
                "zstd ",
                "ruzstd ",
                "blake3 ",
                "regex ",
                "parking_lot ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maint-ops",
            &[
                "tree",
                "--locked",
                "-p",
                "maint-ops",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "maint-cli ",
                "maint-dev ",
                "parking_lot ",
                "ruzstd ",
                "tempfile ",
                "chrono ",
            ],
        ),
        (
            "maint-cli",
            &[
                "tree",
                "--locked",
                "-p",
                "maint-cli",
                "--features",
                "mimalloc-alloc",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ],
            &[
                "maint-dev ",
                "parking_lot ",
                "ruzstd ",
                "tempfile ",
                "chrono ",
            ],
        ),
    ];
    let mut tree_violations = Vec::new();
    for (pkg, args, banned) in tree_rules {
        match hidden_command("cargo")
            .current_dir(&root)
            .args(*args)
            .output()
        {
            Ok(out) if out.status.success() => {
                let txt = String::from_utf8_lossy(&out.stdout);
                for b in *banned {
                    let needle = b.trim();
                    if txt
                        .lines()
                        .any(|ln| ln.split_whitespace().next() == Some(needle))
                    {
                        tree_violations.push(format!("{pkg} leaked forbidden dep `{needle}`"));
                    }
                }
            }
            Ok(out) => tree_violations.push(format!(
                "cargo tree {pkg} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(err) => tree_violations.push(format!("cargo tree {pkg} error: {err}")),
        }
    }
    checks.push(GitGateCheck {
        name: "crate-isolation-tree".to_owned(),
        ok: tree_violations.is_empty(),
        skipped: false,
        duration_ms: sw_tree.elapsed().as_millis() as u64,
        detail: if tree_violations.is_empty() {
            "maint-core/maint-protocol/maint-observe/maint-remediate/maint-ops/maintd-user/maintd-sys/maint-cli isolation verified"
                .to_owned()
        } else {
            tree_violations.join("; ")
        },
    });

    let sw_dup = Instant::now();
    match hidden_command("cargo")
        .current_dir(&root)
        .args([
            "tree", "-d", "--locked", "--edges", "normal", "--depth", "0", "--prefix", "none",
            "--format", "{p}",
        ])
        .output()
    {
        Ok(out) if out.status.success() => {
            let txt = String::from_utf8_lossy(&out.stdout);
            let mut unexpected = Vec::new();
            for line in txt.lines() {
                let Some(pkg) = line.split_whitespace().next() else {
                    continue;
                };
                if pkg != "windows-link" && !unexpected.iter().any(|p| p == pkg) {
                    unexpected.push(pkg.to_owned());
                }
            }
            checks.push(GitGateCheck {
                name: "duplicate-crates-audit".to_owned(),
                ok: unexpected.is_empty(),
                skipped: false,
                duration_ms: sw_dup.elapsed().as_millis() as u64,
                detail: if unexpected.is_empty() {
                    "no unexpected duplicate crate versions in Cargo.lock".to_owned()
                } else {
                    format!("unexpected duplicate crates: {}", unexpected.join(", "))
                },
            });
        }
        Ok(out) => {
            checks.push(GitGateCheck {
                name: "duplicate-crates-audit".to_owned(),
                ok: false,
                skipped: false,
                duration_ms: sw_dup.elapsed().as_millis() as u64,
                detail: format!(
                    "cargo tree -d failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            });
        }
        Err(err) => {
            checks.push(GitGateCheck {
                name: "duplicate-crates-audit".to_owned(),
                ok: false,
                skipped: false,
                duration_ms: sw_dup.elapsed().as_millis() as u64,
                detail: format!("cargo tree -d error: {err}"),
            });
        }
    }

    checks.push(check_advisory_ignore_parity(&root));
    checks.push(check_repo_lf_line_endings(&root));

    if full {
        let sw_hs = Instant::now();
        let has_llvm_lines = tool_is_available("cargo-llvm-lines", &["--version"]);
        let hs_res = crate::hotspot::size_map::run_hotspot_size(
            &crate::hotspot::size_map::SizeHotspotOpts {
                package: "maint-cli".to_owned(),
                bin_name: "maint".to_owned(),
                profile: "size-audit".to_owned(),
                top_n: 10,
                with_lld_map: true,
                with_llvm_lines: has_llvm_lines,
                with_cargo_bloat: false,
            },
        );
        let (ok, detail) = match hs_res {
            Ok(rep) => {
                let top_crate = rep
                    .lld_map
                    .as_ref()
                    .and_then(|m| m.top_crates.first())
                    .map_or_else(
                        || "none".to_owned(),
                        |c| format!("{}:{}B", c.crate_name, c.bytes),
                    );
                let ir_lines = rep.llvm_lines.as_ref().map_or(0, |l| l.total_lines);
                (
                    rep.ok,
                    format!(
                        "topCrate={top_crate}, llvmIrLines={ir_lines}, warnings={}",
                        rep.warnings.len()
                    ),
                )
            }
            Err(err) => (false, format!("size-audit hotspot check failed: {err}")),
        };
        checks.push(GitGateCheck {
            name: "hotspot-size-audit-llvm-lines".to_owned(),
            ok,
            skipped: false,
            duration_ms: sw_hs.elapsed().as_millis() as u64,
            detail,
        });
    }

    if check_release_size {
        let sw_sz = Instant::now();
        let rel_maint = root
            .join("target")
            .join("release")
            .join(maint_core::config::catalog::BIN_MAINT_EXE);
        let sz_res = crate::bench::run_bench_gate(&crate::bench_baseline::BenchGateOpts {
            record: false,
            ratchet: false,
            exe_path: Some(rel_maint),
            live_home: main_dir.to_owned(),
            baseline_path: Some(baseline_file),
            sandbox_only: true,
            binaries_only: true,
            include_live_host_readonly: false,
            skip_micro: true,
            strict_baseline: false,
            strict_drift: false,
            iterations: 1,
            out_json: None,
            out_md: None,
        });
        let (ok, detail) = match sz_res {
            Ok(rep) => (
                rep.ok,
                format!(
                    "binaries={}, failures={}, warnings={}",
                    rep.results.len(),
                    rep.fail_count,
                    rep.warn_count
                ),
            ),
            Err(err) => (false, format!("release binary check failed: {err}")),
        };
        checks.push(GitGateCheck {
            name: "release-binary-size-sla".to_owned(),
            ok,
            skipped: false,
            duration_ms: sw_sz.elapsed().as_millis() as u64,
            detail,
        });
    }

    if has_cargo_deny {
        checks.push(run_step_cmd(
            &root,
            "cargo-deny",
            "cargo",
            &["deny", "--locked", "check"],
        )?);
    } else if !has_cargo_audit {
        checks.push(GitGateCheck {
            name: "supply-chain-audit".to_owned(),
            ok: true,
            skipped: true,
            duration_ms: 0,
            detail: "neither cargo-deny nor cargo-audit found on PATH".to_owned(),
        });
    }

    if let Some(c) = audit_chk {
        checks.push(c);
    }
    if let Some(c) = ast_chk {
        checks.push(c);
    }
    if let Some(c) = sha_chk {
        checks.push(c);
    }
    if let Some(c) = mach_chk {
        checks.push(c);
    }
    if let Some(c) = typos_chk {
        checks.push(c);
    }
    if let Some(c) = act_chk {
        checks.push(c);
    }
    if let Some(c) = ziz_chk {
        checks.push(c);
    }

    let ok = checks.iter().all(|c| c.ok || c.skipped);
    let total_ms = total_sw.elapsed().as_millis() as u64;
    let mode_str = if full { "full" } else { "fast" };

    let (head, branch) = git_head_and_branch(&root);
    let stages: Vec<StageTiming> = checks
        .iter()
        .map(|c| StageTiming {
            name: c.name.clone(),
            ok: c.ok,
            skipped: c.skipped,
            duration_ms: c.duration_ms,
        })
        .collect();
    record_ledger_entry_best_effort(
        out_dir,
        &AuditLedgerEntryV1 {
            schema: 1,
            ts_utc: maint_core::now_iso_utc(),
            git_head: head,
            branch,
            kind: "preflight".to_owned(),
            ok,
            total_duration_ms: total_ms,
            stages,
            sccache: collect_sccache_snapshot(),
            compat_violations: compat_violations_count,
            compat_interop_boundaries: compat_interop_count,
            note: format!("mode={mode_str} skip_tests={skip_tests}"),
            ..Default::default()
        },
    );

    if ok && let Ok(head_oid) = git_stdout_trim(&root, &["rev-parse", "HEAD"]) {
        let stamp = PreflightStampV1 {
            schema: 1,
            head_oid,
            status_hash: compute_worktree_status_hash(&root),
            mode: mode_str.to_owned(),
            skip_tests,
            check_release_size,
            created_epoch_sec: maint_core::UtcTimestamp::now().timestamp(),
            ok: true,
        };
        if let Ok(pretty) = maint_core::to_pretty_json(&stamp) {
            let _ = write_atomic_utf8(&preflight_stamp_path(&root), &format!("{pretty}\n"));
        }
    }

    Ok(GitPreflightReport {
        ok,
        repo_root: root.display().to_string(),
        mode: mode_str.to_owned(),
        checks,
        warnings,
    })
}

fn select_tags_to_push(explicit_tag: Option<&str>, latest_local_tag: Option<&str>) -> Vec<String> {
    if let Some(t) = explicit_tag.map(str::trim).filter(|s| !s.is_empty()) {
        return vec![t.to_owned()];
    }
    if let Some(t) = latest_local_tag.map(str::trim).filter(|s| !s.is_empty()) {
        return vec![t.to_owned()];
    }
    Vec::new()
}

pub fn run_git_push(opts: &GitPushOpts) -> anyhow::Result<GitPushReport> {
    let root = resolve_repo_root()?;
    let remote = opts.remote.trim();
    if !is_safe_git_ref_name(remote) {
        return Err(MaintError::InvalidConfig(format!("unsafe remote name `{remote}`")).into());
    }
    let current_branch = git_stdout_trim(&root, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    let branch = opts
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&current_branch)
        .to_owned();
    if !is_safe_git_ref_name(&branch) || branch == "HEAD" {
        return Err(MaintError::InvalidConfig(format!(
            "cannot safely push detached or invalid branch `{branch}`"
        ))
        .into());
    }

    let head_commit = git_stdout_trim(&root, &["rev-parse", "--short", "HEAD"])?;
    let latest_tag = if opts.follow_latest_tag {
        git_stdout_trim(&root, &["describe", "--tags", "--abbrev=0"]).ok()
    } else {
        None
    };
    let tags = select_tags_to_push(opts.tag.as_deref(), latest_tag.as_deref());
    for t in &tags {
        if !is_safe_git_ref_name(t) {
            return Err(MaintError::InvalidConfig(format!("unsafe tag name `{t}`")).into());
        }
        verify_release_tag_object(&root, t)?;
    }

    let mut planned_commands = vec![format!("git push {remote} HEAD:{branch}")];
    for chunk in tags.chunks(MAX_TAGS_PER_PUSH) {
        for tag in chunk {
            planned_commands.push(format!("git push {remote} refs/tags/{tag}"));
        }
    }

    let preflight = if opts.skip_preflight {
        None
    } else {
        let pf = run_git_preflight(
            &opts.main_dir,
            &opts.out_dir,
            opts.full_preflight,
            false,
            false,
        )?;
        let pf_ok = pf.ok;
        if !pf_ok {
            return Ok(GitPushReport {
                ok: false,
                dry_run: opts.dry_run || !opts.approve,
                persisted: false,
                repo_root: root.display().to_string(),
                remote: remote.to_owned(),
                branch,
                head_commit,
                pushed_branch: false,
                pushed_tags: Vec::new(),
                planned_commands,
                preflight: Some(pf),
                detail: "aborted before git push because preflight gates failed".to_owned(),
            });
        }
        Some(pf)
    };

    let eff_dry = opts.dry_run || !opts.approve;
    if eff_dry {
        return Ok(GitPushReport {
            ok: true,
            dry_run: true,
            persisted: false,
            repo_root: root.display().to_string(),
            remote: remote.to_owned(),
            branch,
            head_commit,
            pushed_branch: false,
            pushed_tags: tags,
            planned_commands,
            preflight,
            detail: "dry-run passed (pass --approve to execute non-force push)".to_owned(),
        });
    }

    let refspec_branch = format!("HEAD:{branch}");
    let push_br_out = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(&root)
        .args(["push", remote, &refspec_branch])
        .output()?;
    if !push_br_out.status.success() {
        let stderr = String::from_utf8_lossy(&push_br_out.stderr);
        return Err(MaintError::InvalidConfig(format!(
            "git push {remote} {refspec_branch} failed: {stderr}"
        ))
        .into());
    }

    let mut pushed_tags = Vec::new();
    for chunk in tags.chunks(MAX_TAGS_PER_PUSH) {
        for tag in chunk {
            let refspec_tag = format!("refs/tags/{tag}");
            let push_tag_out = hidden_command(maint_core::config::catalog::EXE_GIT)
                .current_dir(&root)
                .args(["push", remote, &refspec_tag])
                .output()?;
            if !push_tag_out.status.success() {
                let stderr = String::from_utf8_lossy(&push_tag_out.stderr);
                return Err(MaintError::InvalidConfig(format!(
                    "git push {remote} {refspec_tag} failed: {stderr}"
                ))
                .into());
            }
            pushed_tags.push(tag.clone());
        }
    }

    Ok(GitPushReport {
        ok: true,
        dry_run: false,
        persisted: true,
        repo_root: root.display().to_string(),
        remote: remote.to_owned(),
        branch,
        head_commit,
        pushed_branch: true,
        pushed_tags,
        planned_commands,
        preflight,
        detail: "branch and single-tag webhook-safe push completed".to_owned(),
    })
}

fn extract_rustsec_ids(raw: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut rest = raw;
    while let Some(idx) = rest.find("RUSTSEC-") {
        let cand = &rest[idx..];
        let end = cand
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .unwrap_or(cand.len());
        let token = &cand[..end];
        if token.len() >= 13 {
            out.insert(token.to_owned());
        }
        rest = &cand[end.max(1)..];
    }
    out
}

fn check_advisory_ignore_parity(repo_root: &Path) -> GitGateCheck {
    let sw = Instant::now();
    let files = [
        ("deny.toml", repo_root.join("deny.toml")),
        (
            ".cargo/audit.toml",
            repo_root.join(".cargo").join("audit.toml"),
        ),
        ("osv-scanner.toml", repo_root.join("osv-scanner.toml")),
    ];
    let mut sets: Vec<(&str, std::collections::BTreeSet<String>)> = Vec::with_capacity(files.len());
    for (label, p) in &files {
        let Ok(raw) = std::fs::read_to_string(p) else {
            return GitGateCheck {
                name: "advisory-ignore-parity".to_owned(),
                ok: false,
                skipped: false,
                duration_ms: sw.elapsed().as_millis() as u64,
                detail: format!("missing or unreadable advisory config `{label}`"),
            };
        };
        sets.push((*label, extract_rustsec_ids(&raw)));
    }
    let baseline = &sets[0].1;
    let mismatches: Vec<String> = sets
        .iter()
        .skip(1)
        .filter(|(_, s)| s != baseline)
        .map(|(label, s)| format!("{label}={s:?} vs {}={baseline:?}", sets[0].0))
        .collect();
    GitGateCheck {
        name: "advisory-ignore-parity".to_owned(),
        ok: mismatches.is_empty(),
        skipped: false,
        duration_ms: sw.elapsed().as_millis() as u64,
        detail: if mismatches.is_empty() {
            format!(
                "deny.toml/.cargo/audit.toml/osv-scanner.toml aligned ({} ignored id(s))",
                baseline.len()
            )
        } else {
            format!("advisory ignore drift: {}", mismatches.join("; "))
        },
    }
}

fn check_repo_lf_line_endings(repo_root: &Path) -> GitGateCheck {
    let sw = Instant::now();
    let mut stack = vec![repo_root.to_path_buf()];
    let mut bad = Vec::new();
    let mut checked = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if crate::should_skip_repo_scan_dir(name) {
                    continue;
                }
                if let Ok(rel) = p.strip_prefix(repo_root) {
                    let rel_unix = rel.to_string_lossy().replace('\\', "/");
                    if rel_unix == "fuzz/target" {
                        continue;
                    }
                }
                stack.push(p);
                continue;
            }
            let Ok(rel) = p.strip_prefix(repo_root) else {
                continue;
            };
            let rel_unix = rel.to_string_lossy().replace('\\', "/");
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.ends_with(".local.json") || fname == ".mcp.json" {
                continue;
            }
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            let is_hook = rel_unix.starts_with(".githooks/");
            let is_lf_ext = crate::LF_ENFORCED_EXTS
                .iter()
                .any(|e| ext.eq_ignore_ascii_case(e));
            let is_lf_root = crate::LF_ENFORCED_ROOT_NAMES.contains(&fname);
            if !(is_hook || is_lf_ext || is_lf_root) {
                continue;
            }
            checked += 1;
            if let Ok(bytes) = std::fs::read(&p)
                && bytes.windows(2).any(|w| w == b"\r\n")
            {
                bad.push(rel_unix);
            }
        }
    }
    bad.sort();
    GitGateCheck {
        name: "lf-line-endings".to_owned(),
        ok: bad.is_empty(),
        skipped: false,
        duration_ms: sw.elapsed().as_millis() as u64,
        detail: if bad.is_empty() {
            format!("{checked} LF-enforced files verified (0 CRLF)")
        } else {
            format!("CRLF found in LF-enforced files: {}", bad.join(", "))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
