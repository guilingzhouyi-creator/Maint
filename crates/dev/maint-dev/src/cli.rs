use crate::audit_ledger::{
    AuditLedgerEntryV1, StatsOpts, git_head_and_branch, record_ledger_entry_best_effort,
    render_stats_markdown, run_stats_report,
};
use crate::bench::{BenchGateOpts, format_bench_table, run_bench_gate, run_check_baseline_gate};
use crate::changelog::{
    run_changelog_lint, run_changelog_notes, run_changelog_preview, run_changelog_report,
    run_changelog_sync, run_commit_spec_lint_file, run_commit_spec_lint_range,
};
use crate::compat::render_compat_markdown;
use crate::compat_ops::run_compat_audit_with_opts;
use crate::git::{
    GitPushOpts, run_crate_isolation_tree, run_duplicate_crates_audit, run_git_install_hooks,
    run_git_preflight, run_git_push, verify_preflight_stamp,
};
use crate::release::{ReleaseOpts, run_release};
use crate::review::{ReviewOpts, render_review_markdown, run_review};
use maint_core::discovery::resolve_maint_home;
use maint_core::error::MaintError;
use maint_ops::deploy::resolve_repo_root;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DevOutFormat {
    Human,
    Json,
    Jsonl,
    Md,
}

impl DevOutFormat {
    fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            "md" | "markdown" => Ok(Self::Md),
            "human" | "text" => Ok(Self::Human),
            other => {
                anyhow::bail!("unsupported `--format` `{other}` (expected json|jsonl|md|human)")
            }
        }
    }
}

pub(crate) fn print_val<T: Serialize>(v: &T, fmt: DevOutFormat) -> anyhow::Result<()> {
    match fmt {
        DevOutFormat::Jsonl => {
            println!("{}", serde_json::to_string(v)?);
        }
        DevOutFormat::Json | DevOutFormat::Human | DevOutFormat::Md => {
            println!("{}", maint_core::to_pretty_json(v)?);
        }
    }
    Ok(())
}

pub(crate) fn take_val(args: &[String], idx: &mut usize, flag: &str) -> anyhow::Result<String> {
    let next = *idx + 1;
    let Some(v) = args.get(next) else {
        anyhow::bail!("missing value for `{flag}`");
    };
    *idx = next;
    Ok(v.clone())
}

fn help_text() -> &'static str {
    "maint-dev — Maint developer gates, compatibility sunset checker, benchmarks & release orchestrator\n\
     USAGE:\n\
       maint-dev [GLOBAL OPTIONS] <SUBCOMMAND> [OPTIONS]\n\n\
     GLOBAL OPTIONS:\n\
       --home, -m <DIR>       Override MAINT_HOME\n\
       --out-dir, -o <DIR>    Override output dir\n\
       --format <FMT>         Output format (json | jsonl | md | human)\n\
       --agent                Compact JSON output\n\
       --dry-run              Preview without mutating state\n\
       --approve              Explicit approval for git/changelog/hook mutations\n\
       --quiet, -q            Suppress normal stdout output\n\
       -h, --help             Print help\n\
       -V, --version          Print version\n\n\
     SUBCOMMANDS:\n\
       compat       [inventory | audit | diff | gate]\n\
       changelog    [preview | sync | lint | lint-commit | notes | report]\n\
       bench        [--record | --ratchet | --check-baseline] ...\n\
       review       [--base <REF>] [--staged] [--harm-first] [--pr-digest <MD>] [--pr-digest-json <JSON>] [--with-mutants] [--with-coverage] [--sarif <FILE>] [--md <FILE>]\n\
       stats        [--limit <N>] [--since-ver <X.Y.Z>] [--out-md <FILE>]\n\
       hotspot      [size | deps | alloc | cpu | timings]\n\
       docs-verify  [--setup-dir <DIR>]\n\
       git          [install-hooks | preflight | crate-isolation-tree | route | check-range | integrate | merge-pr | push]\n\
       release      [readiness | cut-tag | verify-live | --bump-patch | --bump-minor | --bump-major | --set-version X.Y.Z | --keep-version]\n"
}

pub fn run_dev_cli_entrypoint() -> i32 {
    maint_ops::services::init_host_runtime();
    match run_inner() {
        Ok(code) => code,
        Err(e) => {
            if let Some(me) = e.downcast_ref::<MaintError>() {
                eprintln!("error[{}]: {}", me.error_code(), me);
                me.exit_code()
            } else {
                eprintln!("error: {e:#}");
                1
            }
        }
    }
}

fn run_inner() -> anyhow::Result<i32> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty() || matches!(raw_args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", help_text());
        return Ok(0);
    }
    if matches!(raw_args[0].as_str(), "-V" | "--version") {
        println!("maint-dev {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }

    let mut main_dir_opt: Option<PathBuf> = None;
    let mut out_dir_opt: Option<PathBuf> = None;
    let mut fmt_opt: Option<DevOutFormat> = None;
    let mut agent = false;
    let mut dry_run = false;
    let mut approve = false;
    let mut quiet = false;
    let mut rest: Vec<String> = Vec::new();

    let mut i = 0;
    while i < raw_args.len() {
        let a = &raw_args[i];
        if rest.is_empty() {
            match a.as_str() {
                "--home" | "-m" => {
                    main_dir_opt = Some(PathBuf::from(take_val(&raw_args, &mut i, a)?));
                }
                "--out-dir" | "-o" => {
                    out_dir_opt = Some(PathBuf::from(take_val(&raw_args, &mut i, a)?));
                }
                "--format" => {
                    fmt_opt = Some(DevOutFormat::parse(&take_val(&raw_args, &mut i, a)?)?);
                }
                "--agent" => agent = true,
                "--dry-run" => dry_run = true,
                "--approve" => approve = true,
                "--quiet" | "-q" => quiet = true,
                _ => rest.push(a.clone()),
            }
        } else {
            // Also accept trailing global flags passed after the subcommand.
            match a.as_str() {
                "--format" => {
                    fmt_opt = Some(DevOutFormat::parse(&take_val(&raw_args, &mut i, a)?)?);
                }
                "--agent" => agent = true,
                "--dry-run" => dry_run = true,
                "--approve" => approve = true,
                "--quiet" | "-q" => quiet = true,
                _ => rest.push(a.clone()),
            }
        }
        i += 1;
    }

    if rest.is_empty() {
        print!("{}", help_text());
        return Ok(0);
    }
    let exe = std::env::current_exe().ok();
    let home = resolve_maint_home(main_dir_opt.as_deref(), exe.as_deref());
    let main_dir = home.main_dir.clone();
    let out_dir = out_dir_opt.unwrap_or_else(|| home.out_dir.clone());
    let out_fmt = fmt_opt.unwrap_or(if agent {
        DevOutFormat::Jsonl
    } else {
        DevOutFormat::Human
    });

    let sub = rest[0].as_str();
    let tail = &rest[1..];
    match sub {
        "compat" => run_compat_cmd(tail, &out_dir, fmt_opt, quiet),
        "changelog" => run_changelog_cmd(tail, fmt_opt, out_fmt, dry_run, approve, quiet),
        "bench" => run_bench_cmd(
            tail,
            &main_dir,
            &out_dir,
            fmt_opt.is_some() || agent,
            out_fmt,
        ),
        "review" => run_review_cmd(tail, &out_dir, out_fmt),
        "stats" | "audit-ledger" => run_stats_cmd(tail, &out_dir, out_fmt),
        "hotspot" => crate::hotspot::run_hotspot_cmd(tail, out_fmt),
        "git" => run_git_cmd(tail, &main_dir, &out_dir, dry_run, approve, out_fmt),
        "docs-verify" => run_docs_verify_cmd(tail, &main_dir, out_fmt),
        "release" => run_release_cmd(tail, dry_run, approve, fmt_opt.is_some() || agent, out_fmt),
        other => anyhow::bail!("unknown maint-dev subcommand `{other}` (run `--help`)"),
    }
}

fn run_compat_cmd(
    args: &[String],
    out_dir: &std::path::Path,
    fmt_opt: Option<DevOutFormat>,
    quiet: bool,
) -> anyhow::Result<i32> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!(
            "USAGE: maint-dev compat <inventory|audit|diff|gate> [--base <REF>] [--sarif <FILE>] [--markdown-out <FILE>] [--advisory]"
        );
        return Ok(0);
    }
    let action = args[0].as_str();
    let mut base: Option<String> = None;
    let mut sarif: Option<PathBuf> = None;
    let mut md_out: Option<PathBuf> = None;
    let mut advisory = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => base = Some(take_val(args, &mut i, "--base")?),
            "--sarif" => sarif = Some(PathBuf::from(take_val(args, &mut i, "--sarif")?)),
            "--markdown-out" => {
                md_out = Some(PathBuf::from(take_val(args, &mut i, "--markdown-out")?))
            }
            "--advisory" => advisory = true,
            other => anyhow::bail!("unknown `compat {action}` arg `{other}`"),
        }
        i += 1;
    }
    let (fail_on_breach, base_ref) = match action {
        "inventory" | "audit" => (false, base),
        "diff" => (
            !advisory,
            Some(base.ok_or_else(|| anyhow::anyhow!("`compat diff` requires `--base <REF>`"))?),
        ),
        "gate" => (true, base),
        other => anyhow::bail!("unknown `compat` subcommand `{other}`"),
    };
    let (code, rep) = run_compat_audit_with_opts(
        fail_on_breach,
        base_ref.as_deref(),
        sarif.as_deref(),
        md_out.as_deref(),
    )?;
    if action == "gate"
        && let Ok(root) = resolve_repo_root()
    {
        let (head, branch) = git_head_and_branch(&root);
        record_ledger_entry_best_effort(
            out_dir,
            &AuditLedgerEntryV1 {
                schema: 1,
                ts_utc: maint_core::now_iso_utc(),
                git_head: head,
                branch,
                kind: "compat".to_owned(),
                ok: rep.ok,
                compat_violations: Some(rep.violations.len()),
                compat_interop_boundaries: Some(rep.interop_boundaries.len()),
                ..Default::default()
            },
        );
    }
    if !quiet {
        if matches!(fmt_opt, Some(DevOutFormat::Md | DevOutFormat::Human)) {
            println!("{}", render_compat_markdown(&rep));
        } else {
            print_val(&rep, fmt_opt.unwrap_or(DevOutFormat::Json))?;
        }
    }
    Ok(code)
}

fn run_changelog_cmd(
    args: &[String],
    fmt_opt: Option<DevOutFormat>,
    out_fmt: DevOutFormat,
    dry_run: bool,
    approve: bool,
    quiet: bool,
) -> anyhow::Result<i32> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!("USAGE: maint-dev changelog <preview|sync|lint|lint-commit|notes|report> ...");
        return Ok(0);
    }
    let action = args[0].as_str();
    let mut since: Option<String> = None;
    let mut to = "HEAD".to_owned();
    let mut strict_version = false;
    let mut file: Option<PathBuf> = None;
    let mut mode: Option<String> = None;
    let mut range: Option<String> = None;
    let mut title: Option<String> = None;
    let mut version: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut write = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--since" => since = Some(take_val(args, &mut i, "--since")?),
            "--to" => to = take_val(args, &mut i, "--to")?,
            "--strict-version" => strict_version = true,
            "--file" => file = Some(PathBuf::from(take_val(args, &mut i, "--file")?)),
            "--mode" => mode = Some(take_val(args, &mut i, "--mode")?),
            "--range" => range = Some(take_val(args, &mut i, "--range")?),
            "--title" => title = Some(take_val(args, &mut i, "--title")?),
            "--version" => version = Some(take_val(args, &mut i, "--version")?),
            "--out" => out = Some(PathBuf::from(take_val(args, &mut i, "--out")?)),
            "--write" => write = true,
            other => anyhow::bail!("unknown `changelog {action}` arg `{other}`"),
        }
        i += 1;
    }
    match action {
        "lint-commit" => {
            let eff_mode = match mode.as_deref() {
                Some(raw) => {
                    crate::commit_spec::CommitSpecMode::parse_cli(raw).ok_or_else(|| {
                        anyhow::anyhow!(
                            "invalid `--mode` `{raw}` (expected commit|squash|pr-body|release-tag)"
                        )
                    })?
                }
                None => crate::commit_spec::CommitSpecMode::Commit,
            };
            if let Some(rng) = range.as_deref() {
                let root = resolve_repo_root()?;
                let rep = run_commit_spec_lint_range(&root, rng, eff_mode)?;
                if !quiet {
                    if matches!(out_fmt, DevOutFormat::Human | DevOutFormat::Md) {
                        for entry in &rep.commits {
                            if !entry.report.ok {
                                eprintln!(
                                    "commit {} FAILED:\n{}",
                                    &entry.sha[..entry.sha.len().min(12)],
                                    crate::commit_spec::format_violations_summary(&entry.report)
                                );
                            }
                        }
                        if rep.ok {
                            println!(
                                "commit-spec range `{}` OK ({} commit(s) checked)",
                                rep.range, rep.checked_count
                            );
                        }
                    } else {
                        print_val(&rep, out_fmt)?;
                    }
                }
                return Ok(if rep.ok { 0 } else { 1 });
            }
            let f = file.ok_or_else(|| {
                anyhow::anyhow!("`lint-commit` requires `--file <PATH>` or `--range <BASE..HEAD>`")
            })?;
            let rep =
                run_commit_spec_lint_file(&f, eff_mode, title.as_deref(), version.as_deref())?;
            if !quiet {
                if matches!(out_fmt, DevOutFormat::Human | DevOutFormat::Md) {
                    if rep.ok {
                        println!("commit-spec `{}` OK ({})", f.display(), eff_mode.as_str());
                    } else {
                        eprintln!(
                            "commit-spec `{}` FAILED ({}):\n{}",
                            f.display(),
                            eff_mode.as_str(),
                            crate::commit_spec::format_violations_summary(&rep)
                        );
                    }
                } else {
                    print_val(&rep, out_fmt)?;
                }
            }
            Ok(if rep.ok { 0 } else { 1 })
        }
        "preview" => {
            let root = resolve_repo_root()?;
            let rep = run_changelog_preview(&root, since.as_deref(), &to)?;
            if matches!(fmt_opt, Some(DevOutFormat::Md)) {
                println!("{}", rep.rendered_notes);
            } else {
                print_val(&rep, out_fmt)?;
            }
            Ok(0)
        }
        "sync" => {
            let root = resolve_repo_root()?;
            let rep = run_changelog_sync(&root, since.as_deref(), dry_run, approve)?;
            print_val(&rep, out_fmt)?;
            Ok(0)
        }
        "lint" => {
            let root = resolve_repo_root()?;
            let rep = run_changelog_lint(&root, strict_version)?;
            if !quiet {
                print_val(&rep, out_fmt)?;
            }
            Ok(if rep.ok { 0 } else { 30 })
        }
        "notes" => {
            let root = resolve_repo_root()?;
            let rep = run_changelog_notes(&root, version.as_deref(), out.as_deref())?;
            if matches!(fmt_opt, Some(DevOutFormat::Md)) {
                println!("{}", rep.notes);
            } else {
                print_val(&rep, out_fmt)?;
            }
            Ok(0)
        }
        "report" => {
            let root = resolve_repo_root()?;
            let rep = run_changelog_report(
                &root,
                version.as_deref(),
                since.as_deref(),
                Some(&to),
                write,
                dry_run,
            )?;
            if matches!(fmt_opt, Some(DevOutFormat::Md | DevOutFormat::Human)) {
                println!("{}", rep.markdown);
            } else {
                print_val(&rep, out_fmt)?;
            }
            Ok(0)
        }
        other => anyhow::bail!("unknown `changelog` subcommand `{other}`"),
    }
}

fn run_bench_cmd(
    args: &[String],
    main_dir: &std::path::Path,
    out_dir: &std::path::Path,
    machine_fmt: bool,
    out_fmt: DevOutFormat,
) -> anyhow::Result<i32> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "USAGE: maint-dev bench [--record|--ratchet|--check-baseline] [--base <REF>] [--exe-path <PATH>] [--baseline <PATH>] [--sandbox-only] [--binaries-only] [--include-live-host-readonly] [--skip-micro] [--strict-baseline] [--strict-drift] [--iterations <N>] [--runner-class <CLASS>] [--out-json <PATH>] [--out-md <PATH>]"
        );
        return Ok(0);
    }
    let mut record = false;
    let mut ratchet = false;
    let mut check_baseline = false;
    let mut base: Option<String> = None;
    let mut exe_path: Option<PathBuf> = None;
    let mut baseline: Option<PathBuf> = None;
    let mut sandbox_only = false;
    let mut binaries_only = false;
    let mut include_live_host_readonly = false;
    let mut skip_micro = false;
    let mut strict_baseline = false;
    let mut strict_drift = false;
    let mut iterations = 5usize;
    let mut runner_class: Option<String> = None;
    let mut out_json: Option<PathBuf> = None;
    let mut out_md: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--record" => record = true,
            "--ratchet" => ratchet = true,
            "--check-baseline" => check_baseline = true,
            "--base" => base = Some(take_val(args, &mut i, "--base")?),
            "--exe-path" => exe_path = Some(PathBuf::from(take_val(args, &mut i, "--exe-path")?)),
            "--baseline" => baseline = Some(PathBuf::from(take_val(args, &mut i, "--baseline")?)),
            "--sandbox-only" => sandbox_only = true,
            "--binaries-only" => binaries_only = true,
            "--include-live-host-readonly" => include_live_host_readonly = true,
            "--skip-micro" => skip_micro = true,
            "--strict-baseline" => strict_baseline = true,
            "--strict-drift" => strict_drift = true,
            "--iterations" => {
                iterations = take_val(args, &mut i, "--iterations")?.parse::<usize>()?;
            }
            "--runner-class" => {
                runner_class = Some(take_val(args, &mut i, "--runner-class")?);
            }
            "--out-json" => out_json = Some(PathBuf::from(take_val(args, &mut i, "--out-json")?)),
            "--out-md" => out_md = Some(PathBuf::from(take_val(args, &mut i, "--out-md")?)),
            other => anyhow::bail!("unknown `bench` arg `{other}`"),
        }
        i += 1;
    }
    if check_baseline {
        let rep =
            run_check_baseline_gate(exe_path.as_deref(), baseline.as_deref(), base.as_deref())?;
        if machine_fmt {
            print_val(&rep, out_fmt)?;
        } else {
            println!(
                "BASELINE_CHECK_{} metrics={} tightened={} added={} violations={}",
                if rep.ok { "PASS" } else { "FAIL" },
                rep.total_metrics,
                rep.tightened_count,
                rep.added_count,
                rep.violations.len()
            );
            for v in &rep.violations {
                println!("  - {v}");
            }
        }
        return Ok(if rep.ok { 0 } else { 1 });
    }
    let rep = run_bench_gate(&BenchGateOpts {
        record,
        ratchet,
        exe_path,
        live_home: main_dir.to_owned(),
        baseline_path: baseline,
        sandbox_only,
        binaries_only,
        include_live_host_readonly,
        skip_micro,
        strict_baseline,
        strict_drift,
        iterations,
        runner_class,
        out_json,
        out_md,
    })?;
    if let Ok(root) = resolve_repo_root() {
        let (head, branch) = git_head_and_branch(&root);
        record_ledger_entry_best_effort(
            out_dir,
            &AuditLedgerEntryV1 {
                schema: 1,
                ts_utc: rep.generated_utc.clone(),
                git_head: head,
                branch,
                kind: "bench".to_owned(),
                ok: rep.ok,
                bench_fail_count: Some(rep.fail_count),
                bench_warn_count: Some(rep.warn_count),
                bench_ratchet_candidates: rep.ratchet_candidates.clone(),
                note: format!("mode={}", rep.mode),
                ..Default::default()
            },
        );
    }
    if machine_fmt {
        print_val(&rep, out_fmt)?;
    } else {
        println!("{}", format_bench_table(&rep));
    }
    Ok(if rep.ok { 0 } else { 1 })
}

fn run_git_cmd(
    args: &[String],
    main_dir: &std::path::Path,
    out_dir: &std::path::Path,
    dry_run: bool,
    approve: bool,
    out_fmt: DevOutFormat,
) -> anyhow::Result<i32> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!(
            "USAGE: maint-dev git <install-hooks|preflight|crate-isolation-tree|route|check-range|integrate|merge-pr|push> ..."
        );
        return Ok(0);
    }
    let action = args[0].as_str();
    let mut full = false;
    let mut skip_tests = false;
    let mut check_release_size = false;
    let mut verify_stamp = false;
    let mut max_age_sec = 900u64;
    let mut remote = "origin".to_owned();
    let mut branch: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut follow_latest_tag = false;
    let mut skip_preflight = false;
    let mut base = "main".to_owned();
    let mut head = "HEAD".to_owned();
    let mut mode: Option<String> = None;
    let mut from_branch: Option<String> = None;
    let mut target_branch = "main".to_owned();
    let mut message_file: Option<PathBuf> = None;
    let mut push = false;
    let mut pr_number: Option<u64> = None;
    let mut match_head: Option<String> = None;
    let mut match_base: Option<String> = None;
    let mut review_note: Option<PathBuf> = None;
    let mut auto_receipt = false;
    let mut auto_merge = false;
    let mut agent_actor: Option<String> = None;
    let mut harm_cleared = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--full" => full = true,
            "--skip-tests" => skip_tests = true,
            "--check-release-size" => check_release_size = true,
            "--verify-stamp" => verify_stamp = true,
            "--max-age-sec" => {
                max_age_sec = take_val(args, &mut i, "--max-age-sec")?.parse()?;
            }
            "--remote" => remote = take_val(args, &mut i, "--remote")?,
            "--branch" => branch = Some(take_val(args, &mut i, "--branch")?),
            "--tag" => tag = Some(take_val(args, &mut i, "--tag")?),
            "--follow-latest-tag" => follow_latest_tag = true,
            "--skip-preflight" => skip_preflight = true,
            "--base" => base = take_val(args, &mut i, "--base")?,
            "--head" => head = take_val(args, &mut i, "--head")?,
            "--mode" => mode = Some(take_val(args, &mut i, "--mode")?),
            "--from" => from_branch = Some(take_val(args, &mut i, "--from")?),
            "--target" => target_branch = take_val(args, &mut i, "--target")?,
            "--message-file" => {
                message_file = Some(PathBuf::from(take_val(args, &mut i, "--message-file")?))
            }
            "--push" => push = true,
            "--pr" => pr_number = Some(take_val(args, &mut i, "--pr")?.parse()?),
            "--match-head" => match_head = Some(take_val(args, &mut i, "--match-head")?),
            "--match-base" => match_base = Some(take_val(args, &mut i, "--match-base")?),
            "--review-note" => {
                review_note = Some(PathBuf::from(take_val(args, &mut i, "--review-note")?))
            }
            "--auto-receipt" => auto_receipt = true,
            "--auto" => auto_merge = true,
            "--agent-actor" => agent_actor = Some(take_val(args, &mut i, "--agent-actor")?),
            "--harm-cleared" => harm_cleared = true,
            other => anyhow::bail!("unknown `git {action}` arg `{other}`"),
        }
        i += 1;
    }
    match action {
        "install-hooks" => {
            let rep = run_git_install_hooks(dry_run, approve)?;
            print_val(&rep, out_fmt)?;
            Ok(if rep.ok { 0 } else { 1 })
        }
        "preflight" => {
            if verify_stamp {
                let rep =
                    verify_preflight_stamp(max_age_sec, full, !skip_tests, check_release_size)?;
                print_val(&rep, out_fmt)?;
                return Ok(if rep.ok { 0 } else { 1 });
            }
            let rep = run_git_preflight(main_dir, out_dir, full, skip_tests, check_release_size)?;
            print_val(&rep, out_fmt)?;
            Ok(if rep.ok { 0 } else { 1 })
        }
        "crate-isolation-tree" => {
            let root = resolve_repo_root()?;
            let tree = run_crate_isolation_tree(&root);
            let purity = crate::dev_domain_purity::run_dev_domain_purity(&root);
            let dups = run_duplicate_crates_audit(&root);
            let ok = tree.ok && purity.ok && dups.ok;
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct IsolationTreeReport {
                ok: bool,
                checks: Vec<crate::git::GitGateCheck>,
            }
            print_val(
                &IsolationTreeReport {
                    ok,
                    checks: vec![tree, purity, dups],
                },
                out_fmt,
            )?;
            Ok(if ok { 0 } else { 1 })
        }
        "route" => {
            let root = resolve_repo_root()?;
            let rep = crate::git_integrate::classify_change_route(&root, &base, &head)?;
            print_val(&rep, out_fmt)?;
            Ok(0)
        }
        "check-range" => {
            let root = resolve_repo_root()?;
            let eff_mode = match mode.as_deref() {
                Some(raw) => {
                    crate::commit_spec::CommitSpecMode::parse_cli(raw).ok_or_else(|| {
                        anyhow::anyhow!("invalid `--mode` `{raw}` (expected commit|squash)")
                    })?
                }
                None => crate::commit_spec::CommitSpecMode::Commit,
            };
            let rng = format!("{base}..{head}");
            let rep = run_commit_spec_lint_range(&root, &rng, eff_mode)?;
            print_val(&rep, out_fmt)?;
            Ok(if rep.ok { 0 } else { 1 })
        }
        "integrate" => {
            let from = from_branch
                .ok_or_else(|| anyhow::anyhow!("`git integrate` requires `--from <BRANCH>`"))?;
            let msg = message_file.ok_or_else(|| {
                anyhow::anyhow!("`git integrate` requires `--message-file <FILE>`")
            })?;
            let rep =
                crate::git_integrate::run_git_integrate(&crate::git_integrate::GitIntegrateOpts {
                    from_branch: from,
                    target_branch,
                    message_file: msg,
                    push,
                    dry_run,
                    approve,
                    skip_preflight,
                    main_dir: main_dir.to_owned(),
                    out_dir: out_dir.to_owned(),
                })?;
            print_val(&rep, out_fmt)?;
            Ok(if rep.ok { 0 } else { 1 })
        }
        "merge-pr" => {
            let pr = pr_number
                .ok_or_else(|| anyhow::anyhow!("`git merge-pr` requires `--pr <NUMBER>`"))?;
            let mh = match_head
                .ok_or_else(|| anyhow::anyhow!("`git merge-pr` requires `--match-head <SHA>`"))?;
            let rep = crate::git_merge_pr::run_git_merge_pr(&crate::git_merge_pr::MergePrOpts {
                pr_number: pr,
                match_head_sha: mh,
                match_base_sha: match_base,
                review_note_file: review_note,
                auto_receipt,
                auto_merge,
                agent_actor,
                harm_cleared,
                dry_run,
                approve,
            })?;
            print_val(&rep, out_fmt)?;
            Ok(if rep.ok { 0 } else { 1 })
        }
        "push" => {
            let rep = run_git_push(&GitPushOpts {
                remote,
                branch,
                tag,
                follow_latest_tag,
                skip_preflight,
                full_preflight: full,
                dry_run,
                approve,
                main_dir: main_dir.to_owned(),
                out_dir: out_dir.to_owned(),
            })?;
            print_val(&rep, out_fmt)?;
            Ok(if rep.ok { 0 } else { 1 })
        }
        other => anyhow::bail!("unknown `git` subcommand `{other}`"),
    }
}

fn run_review_cmd(
    args: &[String],
    out_dir: &std::path::Path,
    out_fmt: DevOutFormat,
) -> anyhow::Result<i32> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "USAGE: maint-dev review [--base <REF>] [--staged] [--with-mutants] [--with-coverage] [--sarif <FILE>] [--md <FILE>]"
        );
        return Ok(0);
    }
    let mut base_ref = "origin/main".to_owned();
    let mut staged = false;
    let mut with_mutants = false;
    let mut with_coverage = false;
    let mut sarif_out: Option<PathBuf> = None;
    let mut md_out: Option<PathBuf> = None;
    let mut harm_first = false;
    let mut digest_out: Option<PathBuf> = None;
    let mut digest_json_out: Option<PathBuf> = None;
    let mut pr_number: Option<u64> = None;
    let mut pr_title: Option<String> = None;
    let mut base_sha: Option<String> = None;
    let mut head_sha: Option<String> = None;
    let mut is_cross_repo = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => base_ref = take_val(args, &mut i, "--base")?,
            "--staged" => staged = true,
            "--with-mutants" => with_mutants = true,
            "--with-coverage" => with_coverage = true,
            "--sarif" => sarif_out = Some(PathBuf::from(take_val(args, &mut i, "--sarif")?)),
            "--md" => md_out = Some(PathBuf::from(take_val(args, &mut i, "--md")?)),
            "--harm-first" => harm_first = true,
            "--pr-digest" => {
                digest_out = Some(PathBuf::from(take_val(args, &mut i, "--pr-digest")?))
            }
            "--pr-digest-json" => {
                digest_json_out = Some(PathBuf::from(take_val(args, &mut i, "--pr-digest-json")?))
            }
            "--pr" => pr_number = Some(take_val(args, &mut i, "--pr")?.parse()?),
            "--pr-title" => pr_title = Some(take_val(args, &mut i, "--pr-title")?),
            "--base-sha" => base_sha = Some(take_val(args, &mut i, "--base-sha")?),
            "--head-sha" => head_sha = Some(take_val(args, &mut i, "--head-sha")?),
            "--cross-repo" => is_cross_repo = true,
            other => anyhow::bail!("unknown `review` arg `{other}`"),
        }
        i += 1;
    }
    let repo_root = resolve_repo_root()?;
    let rep = run_review(&ReviewOpts {
        repo_root,
        out_dir: out_dir.to_owned(),
        base_ref,
        staged,
        with_mutants,
        with_coverage,
        sarif_out,
        md_out,
        harm_first,
        digest_out,
        digest_json_out,
        pr_number,
        pr_title,
        base_sha,
        head_sha,
        is_cross_repo,
    })?;
    if matches!(out_fmt, DevOutFormat::Md | DevOutFormat::Human) {
        print!("{}", render_review_markdown(&rep));
    } else {
        print_val(&rep, out_fmt)?;
    }
    Ok(if rep.ok { 0 } else { 1 })
}

fn run_stats_cmd(
    args: &[String],
    out_dir: &std::path::Path,
    out_fmt: DevOutFormat,
) -> anyhow::Result<i32> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("USAGE: maint-dev stats [--limit <N>] [--since-ver <X.Y.Z>] [--out-md <FILE>]");
        return Ok(0);
    }
    let mut limit = 100usize;
    let mut since_ver: Option<String> = None;
    let mut out_md: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--limit" => limit = take_val(args, &mut i, "--limit")?.parse()?,
            "--since-ver" => since_ver = Some(take_val(args, &mut i, "--since-ver")?),
            "--out-md" => out_md = Some(PathBuf::from(take_val(args, &mut i, "--out-md")?)),
            other => anyhow::bail!("unknown `stats` arg `{other}`"),
        }
        i += 1;
    }
    let repo_root = resolve_repo_root()?;
    let rep = run_stats_report(&StatsOpts {
        repo_root,
        out_dir: out_dir.to_owned(),
        limit,
        since_ver,
        out_md,
    })?;
    if matches!(out_fmt, DevOutFormat::Md | DevOutFormat::Human) {
        print!("{}", render_stats_markdown(&rep));
    } else {
        print_val(&rep, out_fmt)?;
    }
    Ok(if rep.ok { 0 } else { 1 })
}

fn run_release_cmd(
    args: &[String],
    dry_run: bool,
    approve: bool,
    machine_fmt: bool,
    out_fmt: DevOutFormat,
) -> anyhow::Result<i32> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!(
            "USAGE: maint-dev release [readiness|cut-tag] [--version <X.Y.Z>] [--message-file <FILE>] [--push] [--allow-unknown-ci] [--bump-patch|--bump-minor|--bump-major|--set-major <N>|--set-minor <N>|--set-version <X.Y.Z>|--keep-version] [--confirm-major] [--follow-commits] [--allow-empty-changelog] [--reuse-prebuilt-bins] [--skip-checks] [--run-bench] [--dist-dir <PATH>] [--deploy-target <PATH>] [--git-commit] [--git-tag]"
        );
        return Ok(0);
    }
    if let Some(first) = args.first().map(String::as_str)
        && (first == "readiness" || first == "cut-tag" || first == "verify-live")
    {
        let mut version: Option<String> = None;
        let mut tag_arg: Option<String> = None;
        let mut message_file: Option<PathBuf> = None;
        let mut push = false;
        let mut allow_unknown_ci = false;
        let mut skip_ci = false;
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--version" => version = Some(take_val(args, &mut i, "--version")?),
                "--tag" => tag_arg = Some(take_val(args, &mut i, "--tag")?),
                "--message-file" => {
                    message_file = Some(PathBuf::from(take_val(args, &mut i, "--message-file")?))
                }
                "--push" => push = true,
                "--allow-unknown-ci" => allow_unknown_ci = true,
                "--skip-ci" => skip_ci = true,
                other => anyhow::bail!("unknown `release {first}` arg `{other}`"),
            }
            i += 1;
        }
        if first == "verify-live" {
            let t = tag_arg
                .or(version)
                .ok_or_else(|| anyhow::anyhow!("`release verify-live` requires `--tag vX.Y.Z`"))?;
            let rep = crate::release_verify::run_release_verify_live(&t)?;
            print_val(&rep, out_fmt)?;
            return Ok(if rep.ok { 0 } else { 1 });
        }
        if first == "readiness" {
            let root = resolve_repo_root()?;
            let rep =
                crate::release_tag::run_release_readiness(&root, version.as_deref(), !skip_ci)?;
            print_val(&rep, out_fmt)?;
            return Ok(if rep.ok { 0 } else { 1 });
        }
        let rep = crate::release_tag::run_release_cut_tag(&crate::release_tag::CutTagOpts {
            version,
            message_file,
            push,
            allow_unknown_ci,
            dry_run,
            approve,
        })?;
        print_val(&rep, out_fmt)?;
        return Ok(if rep.ok { 0 } else { 1 });
    }
    let mut opts = ReleaseOpts {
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
        skip_checks: false,
        run_bench: false,
        dist_dir: None,
        deploy_target: None,
        git_commit: false,
        git_tag: false,
        dry_run,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bump-patch" => opts.bump_patch = true,
            "--bump-minor" => opts.bump_minor = true,
            "--bump-major" => opts.bump_major = true,
            "--set-major" => opts.set_major = Some(take_val(args, &mut i, "--set-major")?.parse()?),
            "--set-minor" => opts.set_minor = Some(take_val(args, &mut i, "--set-minor")?.parse()?),
            "--set-version" => opts.set_version = Some(take_val(args, &mut i, "--set-version")?),
            "--keep-version" => opts.keep_version = true,
            "--confirm-major" => opts.confirm_major = true,
            "--follow-commits" => opts.follow_commits = true,
            "--allow-empty-changelog" => opts.allow_empty_changelog = true,
            "--reuse-prebuilt-bins" => opts.reuse_prebuilt_bins = true,
            "--skip-checks" => opts.skip_checks = true,
            "--run-bench" => opts.run_bench = true,
            "--dist-dir" => {
                opts.dist_dir = Some(PathBuf::from(take_val(args, &mut i, "--dist-dir")?))
            }
            "--deploy-target" => {
                opts.deploy_target = Some(PathBuf::from(take_val(args, &mut i, "--deploy-target")?))
            }
            "--git-commit" => opts.git_commit = true,
            "--git-tag" => opts.git_tag = true,
            other => anyhow::bail!("unknown `release` arg `{other}`"),
        }
        i += 1;
    }
    let rep = run_release(&opts)?;
    if machine_fmt {
        print_val(&rep, out_fmt)?;
    } else if rep.dry_run {
        println!(
            "RELEASE_DRY_RUN prev={} next={} zip={}",
            rep.previous_version, rep.version, rep.zip_path
        );
    } else {
        println!(
            "RELEASE_OK prev={} version={} zip={} bytes={} sha256={}",
            rep.previous_version,
            rep.version,
            rep.zip_path,
            rep.zip_bytes,
            rep.zip_sha256.as_deref().unwrap_or("-")
        );
    }
    Ok(if rep.ok { 0 } else { 1 })
}

fn run_docs_verify_cmd(
    args: &[String],
    main_dir: &std::path::Path,
    out_fmt: DevOutFormat,
) -> anyhow::Result<i32> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("USAGE: maint-dev docs-verify [--setup-dir <DIR>]");
        return Ok(0);
    }
    let mut setup_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--setup-dir" => {
                setup_dir = Some(PathBuf::from(take_val(args, &mut i, "--setup-dir")?))
            }
            other => anyhow::bail!("unknown `docs-verify` arg `{other}`"),
        }
        i += 1;
    }
    let target_dir = match setup_dir {
        Some(p) => p,
        None => resolve_repo_root()?,
    };
    let rep = maint_observe::audit::verify_docs_contract_with_jargon(
        &target_dir,
        Some(main_dir),
        Some(&crate::changelog_core::format_jargon_violations),
    )?;
    print_val(&rep, out_fmt)?;
    Ok(if rep.failed_count == 0 { 0 } else { 1 })
}
