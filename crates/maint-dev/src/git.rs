use crate::changelog::run_changelog_lint;
use maint_analytics::audit::verify_docs_contract;
use maint_core::error::MaintError;
use maint_ops::deploy::resolve_repo_root;
use maint_win32::hidden_command;
use serde::Serialize;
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

#[derive(Debug, Clone)]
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
    let out = hidden_command("git.exe")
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

fn is_safe_git_ref_name(name: &str) -> bool {
    let t = name.trim();
    !t.is_empty()
        && !t.starts_with('-')
        && !t.contains("..")
        && !t.contains('*')
        && !t.contains('?')
        && !t.contains(':')
        && !t.contains(' ')
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

fn parse_workspace_package_version(cargo_toml: &str) -> Option<String> {
    let mut in_ws_pkg = false;
    for line in cargo_toml.lines() {
        let tr = line.trim();
        if tr.starts_with('[') {
            in_ws_pkg = tr == "[workspace.package]" || tr == "[package]";
            continue;
        }
        if in_ws_pkg && tr.starts_with("version") {
            if let Some((_, rhs)) = tr.split_once('=') {
                let clean = rhs.trim().trim_matches('"').trim_matches('\'');
                if !clean.is_empty() {
                    return Some(clean.to_owned());
                }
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
    if let Some(raw_ver) = tag.strip_prefix('v') {
        if maint_core::SemVer3::parse_cli(raw_ver).is_ok() {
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
    }
    Ok(())
}

fn run_step_cmd(
    repo_root: &Path,
    name: &str,
    program: &str,
    args: &[&str],
) -> anyhow::Result<GitGateCheck> {
    let sw = Instant::now();
    let out = hidden_command(program)
        .current_dir(repo_root)
        .args(args)
        .output()?;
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
        if let Ok(bytes) = std::fs::read(&p) {
            if bytes.starts_with(b"\xEF\xBB\xBF") || bytes.windows(2).any(|w| w == b"\r\n") {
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
    full: bool,
    skip_tests: bool,
    check_release_size: bool,
) -> anyhow::Result<GitPreflightReport> {
    let root = resolve_repo_root()?;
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

    checks.push(run_step_cmd(
        &root,
        "cargo-fmt",
        "cargo",
        &["fmt", "--all", "--", "--check"],
    )?);
    checks.push(run_step_cmd(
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
    )?);

    if full {
        for (label, extra_args) in [
            (
                "cargo-clippy-core-testing",
                vec![
                    "clippy",
                    "-p",
                    "maint-core",
                    "--features",
                    "testing",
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
                "cargo-clippy-ops",
                vec![
                    "clippy",
                    "-p",
                    "maint-ops",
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
            checks.push(run_step_cmd(&root, label, "cargo", &extra_args)?);
        }

        // Strict intra-doc link verification with RUSTDOCFLAGS=-D warnings
        let sw_doc = Instant::now();
        let doc_out = hidden_command("cargo")
            .current_dir(&root)
            .env("RUSTDOCFLAGS", "-D warnings")
            .args(["doc", "--workspace", "--no-deps", "--quiet"])
            .output()?;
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
        checks.push(run_step_cmd(
            &root,
            "cargo-nextest",
            "cargo",
            &[
                "nextest",
                "run",
                "--workspace",
                "--features",
                "maint-core/testing",
                "--no-fail-fast",
            ],
        )?);
        checks.push(run_step_cmd(
            &root,
            "cargo-test-doc",
            "cargo",
            &["test", "--doc", "--workspace"],
        )?);
        if full {
            checks.push(run_step_cmd(
                &root,
                "cargo-test-analytics-minimal",
                "cargo",
                &[
                    "test",
                    "-p",
                    "maint-analytics",
                    "--no-default-features",
                    "--lib",
                ],
            )?);
            checks.push(run_step_cmd(
                &root,
                "cargo-nextest-cli-testing",
                "cargo",
                &[
                    "nextest",
                    "run",
                    "-p",
                    "maint-cli",
                    "--features",
                    "testing",
                    "--no-fail-fast",
                ],
            )?);
            checks.push(run_step_cmd(
                &root,
                "cargo-nextest-ops",
                "cargo",
                &["nextest", "run", "-p", "maint-ops", "--no-fail-fast"],
            )?);
            checks.push(run_step_cmd(
                &root,
                "cargo-nextest-dev",
                "cargo",
                &["nextest", "run", "-p", "maint-dev", "--no-fail-fast"],
            )?);
            checks.push(run_step_cmd(
                &root,
                "cargo-test-analytics-dedup",
                "cargo",
                &[
                    "test",
                    "-p",
                    "maint-analytics",
                    "--features",
                    "dedup",
                    "--quiet",
                ],
            )?);
            checks.push(run_step_cmd(
                &root,
                "cargo-test-sessions-sqlite",
                "cargo",
                &[
                    "test",
                    "-p",
                    "maint-sessions",
                    "--features",
                    "sqlite-sessions",
                    "--quiet",
                ],
            )?);
            checks.push(run_step_cmd(
                &root,
                "cargo-test-user-daemon",
                "cargo",
                &[
                    "test",
                    "-p",
                    "maintd-user",
                    "--features",
                    "testing",
                    "--quiet",
                ],
            )?);
            checks.push(run_step_cmd(
                &root,
                "cargo-test-sys-daemon",
                "cargo",
                &[
                    "test",
                    "-p",
                    "maintd-sys",
                    "--features",
                    "testing",
                    "--quiet",
                ],
            )?);
        }
    } else {
        checks.push(run_step_cmd(
            &root,
            "cargo-test-workspace",
            "cargo",
            &[
                "test",
                "--workspace",
                "--features",
                "maint-core/testing",
                "--no-fail-fast",
            ],
        )?);
    }

    let sw_cl = Instant::now();
    let cl_rep = run_changelog_lint(&root, true)?;
    checks.push(GitGateCheck {
        name: "changelog-lint".to_owned(),
        ok: cl_rep.ok,
        skipped: false,
        duration_ms: sw_cl.elapsed().as_millis() as u64,
        detail: if cl_rep.ok {
            "CHANGELOG.md matches Cargo.toml".to_owned()
        } else {
            cl_rep.errors.join("; ")
        },
    });

    let sw_cg = Instant::now();
    let cg_ver = crate::version_bump::read_workspace_version(
        &maint_core::config::RepoPaths::new(&root).cargo_toml(),
    )?;
    let cg_rep = crate::compat::evaluate_compat_workspace(&root, cg_ver)?;
    checks.push(GitGateCheck {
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
                cg_rep.interop_boundaries.len()
            )
        } else {
            format!("{} violation(s)", cg_rep.violations.len())
        },
    });

    let sw_dv = Instant::now();
    let dv_rep = verify_docs_contract(&root, Some(main_dir))?;
    checks.push(GitGateCheck {
        name: "docs-verify".to_owned(),
        ok: dv_rep.failed_count == 0,
        skipped: false,
        duration_ms: sw_dv.elapsed().as_millis() as u64,
        detail: format!(
            "{} files, {} passed, {} failed",
            dv_rep.checked_files, dv_rep.passed_count, dv_rep.failed_count
        ),
    });

    let baseline_file = root.join("benches").join("baseline.json");
    if baseline_file.is_file() {
        let sw_bl = Instant::now();
        let origin_ref =
            git_stdout_trim(&root, &["rev-parse", "--verify", "--quiet", "origin/main"])
                .ok()
                .map(|_| "origin/main".to_owned());
        let bl_res =
            crate::bench_baseline::check_baseline_contract(&baseline_file, origin_ref.as_deref());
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
        checks.push(GitGateCheck {
            name: "bench-baseline-lock".to_owned(),
            ok,
            skipped: false,
            duration_ms: sw_bl.elapsed().as_millis() as u64,
            detail,
        });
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
            &["windows ", "windows-sys ", "winreg "],
        ),
        (
            "maint-analytics(no-default-features)",
            &[
                "tree",
                "--locked",
                "-p",
                "maint-analytics",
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
                "regex ",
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
                "blake3 ",
                "fastcdc ",
                "parking_lot ",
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
                "blake3 ",
                "fastcdc ",
                "parking_lot ",
            ],
        ),
        (
            "maintd-sys",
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
                "maint-analytics ",
                "maint-sessions ",
                "rusqlite ",
                "rayon ",
                "zstd ",
                "blake3 ",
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
            &["parking_lot "],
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
            "maint-core/maintd-user/maintd-sys/maint-cli isolation verified".to_owned()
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
                if !matches!(pkg, "cpufeatures" | "syn") && !unexpected.iter().any(|p| p == pkg) {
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

    if check_release_size {
        let sw_sz = Instant::now();
        let rel_maint = root.join("target").join("release").join("maint.exe");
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

    if root.join("deny.toml").is_file() && tool_is_available("cargo-deny", &["--version"]) {
        checks.push(run_step_cmd(
            &root,
            "cargo-deny",
            "cargo",
            &["deny", "--locked", "check"],
        )?);
        if full && tool_is_available("cargo-audit", &["--version"]) {
            checks.push(run_step_cmd(
                &root,
                "cargo-audit",
                "cargo",
                &["audit", "--deny", "warnings"],
            )?);
        }
    } else if tool_is_available("cargo-audit", &["--version"]) {
        checks.push(run_step_cmd(
            &root,
            "cargo-audit",
            "cargo",
            &["audit", "--deny", "warnings"],
        )?);
    } else {
        checks.push(GitGateCheck {
            name: "supply-chain-audit".to_owned(),
            ok: true,
            skipped: true,
            duration_ms: 0,
            detail: "neither cargo-deny nor cargo-audit found on PATH".to_owned(),
        });
    }

    if root.join("sgconfig.yml").is_file() && tool_is_available("ast-grep", &["--version"]) {
        checks.push(run_step_cmd(
            &root,
            "ast-grep-rules",
            "ast-grep",
            &["scan", "--error"],
        )?);
    }

    if root.join(".github/workflows").is_dir() {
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
                    let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("workflow");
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
                                && rev.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                        });
                        if !is_sha {
                            unpinned.push(format!("{fname}:{}:{target}", idx + 1));
                        }
                    }
                }
            }
        }
        checks.push(GitGateCheck {
            name: "workflow-sha-pin".to_owned(),
            ok: unpinned.is_empty(),
            skipped: false,
            duration_ms: sw_sha.elapsed().as_millis() as u64,
            detail: if unpinned.is_empty() {
                "all GitHub Actions uses are 40-char SHA pinned".to_owned()
            } else {
                format!("unpinned workflow actions: {}", unpinned.join(", "))
            },
        });
    }

    if tool_is_available("cargo-machete", &["--version"]) {
        checks.push(run_step_cmd(
            &root,
            "cargo-machete",
            "cargo-machete",
            &["--skip-target-dir"],
        )?);
    }

    if tool_is_available("typos", &["--version"]) && root.join("typos.toml").is_file() {
        checks.push(run_step_cmd(
            &root,
            "typos",
            "typos",
            &["--config", "typos.toml"],
        )?);
    }

    if tool_is_available("actionlint", &["--version"]) && root.join(".github/workflows").is_dir() {
        checks.push(run_step_cmd(
            &root,
            "actionlint-workflows",
            "actionlint",
            &[],
        )?);
    }

    if tool_is_available("zizmor", &["--version"]) && root.join(".github/workflows").is_dir() {
        checks.push(run_step_cmd(
            &root,
            "zizmor-workflows",
            "zizmor",
            &[".github/workflows"],
        )?);
    }

    let ok = checks.iter().all(|c| c.ok || c.skipped);
    Ok(GitPreflightReport {
        ok,
        repo_root: root.display().to_string(),
        mode: if full { "full" } else { "fast" }.to_owned(),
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
        let pf = run_git_preflight(&opts.main_dir, opts.full_preflight, false, false)?;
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
    let push_br_out = hidden_command("git.exe")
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
            let push_tag_out = hidden_command("git.exe")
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
}
