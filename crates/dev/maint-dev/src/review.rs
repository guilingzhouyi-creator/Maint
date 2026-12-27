//! Diff-Aware Automated Code & PR Review Engine (`maint-dev review`).

use crate::audit_ledger::{
    AuditLedgerEntryV1, git_head_and_branch, record_ledger_entry_best_effort,
};
use crate::bench_baseline::check_baseline_contract;
use crate::compat::evaluate_compat_workspace_for_paths;
use crate::hidden_command;
use crate::release_report::classify_repo_area;
use crate::version_bump::read_workspace_version;
use maint_core::TempStageDir;
use maint_core::config::RepoPaths;
use maint_core::error::MaintError;
use maint_core::sync::write_atomic_utf8;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct ReviewOpts {
    pub repo_root: PathBuf,
    pub out_dir: PathBuf,
    pub base_ref: String,
    pub staged: bool,
    pub with_mutants: bool,
    pub with_coverage: bool,
    pub sarif_out: Option<PathBuf>,
    pub md_out: Option<PathBuf>,
    pub harm_first: bool,
    pub digest_out: Option<PathBuf>,
    pub digest_json_out: Option<PathBuf>,
    pub pr_number: Option<u64>,
    pub pr_title: Option<String>,
    pub base_sha: Option<String>,
    pub head_sha: Option<String>,
    pub is_cross_repo: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReviewFinding {
    pub rule_id: String,
    pub level: String,
    pub file: String,
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewReport {
    pub ok: bool,
    pub generated_utc: String,
    pub repo_root: String,
    pub base_ref: String,
    pub staged: bool,
    pub duration_ms: u64,
    pub files_changed: usize,
    pub insertions: usize,
    pub deletions: usize,
    pub churn_lines: usize,
    pub size_label: String,
    pub touched_crates: Vec<String>,
    pub added_unsafe: usize,
    pub added_allows: usize,
    pub security_boundary_hit: bool,
    pub ssot_touched: bool,
    pub gate_touched: bool,
    pub compat_violations: usize,
    pub baseline_violations: usize,
    pub ast_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mutants_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_lines_pct: Option<f64>,
    pub bilingual_warnings: Vec<String>,
    pub notes: Vec<String>,
    pub findings: Vec<ReviewFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub harm_signals: Vec<crate::review_harm::HarmSignal>,
}

use crate::git_util::is_safe_git_ref;

/// Shared path-based governance risk classification reused by `review` and `git route`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PathRiskSignals {
    pub security_boundary: bool,
    pub ssot: bool,
    pub benches: bool,
    pub baseline_json: bool,
    pub cargo_lock: bool,
    pub os_or_fuzz: bool,
    pub governance_tooling: bool,
}

#[must_use]
pub(crate) fn detect_path_risk_signals(touched_files: &[String]) -> PathRiskSignals {
    let mut s = PathRiskSignals::default();
    for f in touched_files {
        if f.starts_with("crates/platform/maint-win32/")
            || f.contains("uac_worker")
            || f.ends_with("rules.rs")
            || f.ends_with("prefix_trie.rs")
            || f.contains("/deploy/")
        {
            s.security_boundary = true;
        }
        if f.ends_with("audit/rules.rs")
            || f.contains("clean_catalog/")
            || f.contains("crates/domain/maint-core/src/config/")
            || f == "crates/engine/maint-ops/src/config.rs"
        {
            s.ssot = true;
        }
        if f.starts_with("benches/") {
            s.benches = true;
        }
        if f == "benches/baseline.json" {
            s.baseline_json = true;
        }
        if f == "Cargo.lock" || f.ends_with("/Cargo.lock") {
            s.cargo_lock = true;
        }
        if f.starts_with("os/") || f.starts_with("fuzz/") {
            s.os_or_fuzz = true;
        }
        if f.starts_with(".github/")
            || f.starts_with(".githooks/")
            || f.starts_with(".ast-grep/")
            || f.starts_with("crates/dev/maint-formal-proofs/")
            || f.starts_with("crates/dev/maint-dev/src/compat/")
            || f.starts_with("crates/dev/maint-dev/src/review")
            || f.starts_with("crates/dev/maint-dev/src/commit_spec/")
            || f == "crates/dev/maint-dev/src/git_integrate.rs"
            || f == "crates/dev/maint-dev/src/release_tag.rs"
            || f == "justfile"
            || f == "clippy.toml"
            || f == "rustfmt.toml"
        {
            s.governance_tooling = true;
        }
    }
    s
}

fn resolve_effective_base_ref(repo_root: &Path, requested: &str) -> anyhow::Result<String> {
    if !is_safe_git_ref(requested) {
        return Err(MaintError::InvalidConfig(format!("unsafe git base ref `{requested}`")).into());
    }
    for cand in [requested, "HEAD~1", "HEAD"] {
        if hidden_command(maint_core::config::catalog::EXE_GIT)
            .current_dir(repo_root)
            .args(["rev-parse", "--verify", "--quiet", cand])
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Ok(cand.to_owned());
        }
    }
    Ok("HEAD".to_owned())
}

fn size_bucket_label(churn: usize) -> &'static str {
    if churn <= 20 {
        "size/XS"
    } else if churn <= 100 {
        "size/S"
    } else if churn <= 350 {
        "size/M"
    } else if churn <= 1000 {
        "size/L"
    } else {
        "size/XL"
    }
}

fn is_test_like_path(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    low.ends_with("/tests.rs")
        || low.contains("/tests/")
        || low.contains("/benches/")
        || low.starts_with("fuzz/")
}

fn contains_word_unsafe(line: &str) -> bool {
    for (idx, _) in line.match_indices("unsafe") {
        let before_ok = idx == 0
            || !line.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && line.as_bytes()[idx - 1] != b'_';
        let after = idx + "unsafe".len();
        let after_ok = after == line.len()
            || (!line.as_bytes()[after].is_ascii_alphanumeric() && line.as_bytes()[after] != b'_');
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

/// Inspect unified diff hunks (`git diff -U3`) for newly added `unsafe`, `#[allow]`, or panic calls.
pub fn scan_unified_diff_text(diff_text: &str) -> (usize, usize, Vec<ReviewFinding>) {
    let mut findings = Vec::new();
    let mut added_unsafe = 0usize;
    let mut added_allows = 0usize;
    let mut cur_file = String::new();
    let mut new_line = 0usize;
    let mut in_test_mod = false;
    let mut prev_context: std::collections::VecDeque<String> =
        std::collections::VecDeque::with_capacity(4);

    for raw_line in diff_text.lines() {
        if let Some(rest) = raw_line.strip_prefix("+++ b/") {
            cur_file = rest.trim().replace('\\', "/");
            in_test_mod = is_test_like_path(&cur_file);
            prev_context.clear();
            continue;
        }
        if raw_line.starts_with("+++ /dev/null") {
            cur_file.clear();
            prev_context.clear();
            continue;
        }
        if let Some(hunk) = raw_line.strip_prefix("@@ ") {
            if let Some(plus_part) = hunk.split(" +").nth(1) {
                let num_str = plus_part.split([',', ' ']).next().unwrap_or("1");
                new_line = num_str.parse::<usize>().unwrap_or(1);
            }
            prev_context.clear();
            continue;
        }
        if cur_file.is_empty() || !cur_file.ends_with(".rs") {
            continue;
        }
        if raw_line.starts_with('-') && !raw_line.starts_with("---") {
            continue;
        }

        let is_added = raw_line.starts_with('+') && !raw_line.starts_with("+++");
        let content = raw_line
            .strip_prefix('+')
            .or_else(|| raw_line.strip_prefix(' '))
            .unwrap_or(raw_line);
        let trimmed = content.trim();

        if trimmed.starts_with("#[cfg(test)]") {
            in_test_mod = true;
        }

        if is_added && !trimmed.starts_with("//") {
            let is_unsafe_decl_exempt = trimmed.starts_with("unsafe trait")
                || trimmed.starts_with("unsafe extern ")
                || (trimmed.starts_with("type ") && trimmed.contains("= unsafe extern "))
                || (trimmed.starts_with("pub type ") && trimmed.contains("= unsafe extern "));
            let is_unsafe_fn_with_doc = (trimmed.starts_with("unsafe fn ")
                || trimmed.starts_with("pub unsafe fn ")
                || trimmed.starts_with("pub(crate) unsafe fn ")
                || trimmed.starts_with("pub(super) unsafe fn ")
                || trimmed.starts_with("unsafe extern \"system\" fn ")
                || trimmed.starts_with("unsafe extern \"C\" fn "))
                && prev_context
                    .iter()
                    .any(|l| l.contains("# Safety") || l.contains("SAFETY:"));
            if contains_word_unsafe(trimmed) {
                added_unsafe = added_unsafe.saturating_add(1);
                let has_safety = trimmed.contains("SAFETY:")
                    || prev_context.iter().any(|l| l.contains("SAFETY:"));
                if !has_safety && !is_unsafe_decl_exempt && !is_unsafe_fn_with_doc {
                    findings.push(ReviewFinding {
                        rule_id: "REV001_UNSAFE_SAFETY".to_owned(),
                        level: "error".to_owned(),
                        file: cur_file.clone(),
                        line: new_line,
                        message: "Added `unsafe` without adjacent `// SAFETY:` justification."
                            .to_owned(),
                    });
                }
            }
            if trimmed.starts_with("#[allow(") || trimmed.starts_with("#![allow(") {
                added_allows = added_allows.saturating_add(1);
                let has_reason = prev_context.iter().any(|l| l.contains("ALLOW_REASON:"));
                if !has_reason && !in_test_mod {
                    findings.push(ReviewFinding {
                        rule_id: "REV002_ALLOW_REASON".to_owned(),
                        level: "warning".to_owned(),
                        file: cur_file.clone(),
                        line: new_line,
                        message: "Added `#[allow(...)]` outside tests without `// ALLOW_REASON:`."
                            .to_owned(),
                    });
                }
            }
            if !in_test_mod
                && (trimmed.contains(".unwrap()")
                    || trimmed.contains(".expect(")
                    || trimmed.contains("panic!("))
            {
                findings.push(ReviewFinding {
                    rule_id: "REV003_PANIC_API".to_owned(),
                    level: "warning".to_owned(),
                    file: cur_file.clone(),
                    line: new_line,
                    message: "Added `.unwrap()` / `.expect()` / `panic!()` in non-test code."
                        .to_owned(),
                });
            }
        }

        if prev_context.len() >= 6 {
            prev_context.pop_front();
        }
        prev_context.push_back(content.to_owned());
        new_line = new_line.saturating_add(1);
    }

    (added_unsafe, added_allows, findings)
}

fn check_bilingual_doc_pairs(files: &[String]) -> Vec<String> {
    let set: HashSet<&str> = files.iter().map(String::as_str).collect();
    let mut warnings = Vec::new();
    let doc_roots = [
        "README.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "SUPPORT.md",
        "CHANGELOG.md",
    ];
    for f in files {
        let is_root_doc = doc_roots
            .iter()
            .any(|r| f == r || f.replace(".zh-CN.md", ".md") == *r);
        let is_docs_md =
            f.starts_with("docs/") && !f.starts_with("docs/releases/") && f.ends_with(".md");
        if !(is_root_doc || is_docs_md) {
            continue;
        }
        if let Some(stem) = f.strip_suffix(".zh-CN.md") {
            let en = format!("{stem}.md");
            if !set.contains(en.as_str()) {
                warnings.push(format!("Updated `{f}` without matching `{en}`."));
            }
        } else if let Some(stem) = f.strip_suffix(".md") {
            let zh = format!("{stem}.zh-CN.md");
            if !set.contains(zh.as_str()) {
                warnings.push(format!("Updated `{f}` without matching `{zh}`."));
            }
        }
    }
    warnings
}

fn parse_cov_summary_lines_pct(raw: &str) -> Option<f64> {
    if let Ok(val) = serde_json::from_str::<Value>(raw)
        && let Some(pct) = val
            .pointer("/data/0/totals/lines/percent")
            .and_then(Value::as_f64)
    {
        return Some((pct * 100.0).round() / 100.0);
    }
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("TOTAL")
            && let Some(last_pct) = trimmed
                .split_whitespace()
                .rev()
                .find(|tok| tok.ends_with('%'))
            && let Ok(v) = last_pct.trim_end_matches('%').parse::<f64>()
        {
            return Some((v * 100.0).round() / 100.0);
        }
    }
    None
}

pub fn run_review(opts: &ReviewOpts) -> anyhow::Result<ReviewReport> {
    let sw = Instant::now();
    let root = &opts.repo_root;
    let eff_base = if opts.staged {
        "HEAD".to_owned()
    } else {
        resolve_effective_base_ref(root, &opts.base_ref)?
    };

    let numstat_args: Vec<&str> = if opts.staged {
        vec!["diff", "--cached", "--numstat"]
    } else {
        vec!["diff", "--numstat", &eff_base]
    };
    let numstat_out = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(root)
        .args(&numstat_args)
        .output()?;
    let mut insertions = 0usize;
    let mut deletions = 0usize;
    let mut touched_files: Vec<String> = Vec::new();
    let mut touched_crates_set: BTreeSet<String> = BTreeSet::new();

    if numstat_out.status.success() {
        for line in String::from_utf8_lossy(&numstat_out.stdout).lines() {
            let mut parts = line.split('\t');
            let ins_s = parts.next().unwrap_or("0");
            let del_s = parts.next().unwrap_or("0");
            let path_s = parts.next().unwrap_or("").trim().replace('\\', "/");
            if path_s.is_empty() {
                continue;
            }
            insertions = insertions.saturating_add(ins_s.parse::<usize>().unwrap_or(0));
            deletions = deletions.saturating_add(del_s.parse::<usize>().unwrap_or(0));
            touched_crates_set.insert(classify_repo_area(&path_s).to_owned());
            touched_files.push(path_s);
        }
    }

    let diff_args: Vec<&str> = if opts.staged {
        vec!["diff", "--cached", "-U3"]
    } else {
        vec!["diff", "-U3", &eff_base]
    };
    let diff_out = hidden_command(maint_core::config::catalog::EXE_GIT)
        .current_dir(root)
        .args(&diff_args)
        .output()?;
    let diff_text = String::from_utf8_lossy(&diff_out.stdout);
    let (added_unsafe, added_allows, mut findings) = scan_unified_diff_text(&diff_text);
    let harm_signals =
        if opts.harm_first || opts.digest_out.is_some() || opts.digest_json_out.is_some() {
            crate::review_harm::scan_harm_signals(&touched_files, &diff_text)
        } else {
            Vec::new()
        };
    let (gate_touched_diff, antigaming_findings) =
        crate::review_antigaming::scan_antigaming_diff(&diff_text);
    findings.extend(antigaming_findings);
    let gate_touched = gate_touched_diff
        || touched_files
            .iter()
            .any(|f| crate::review_antigaming::is_gate_path(f));

    let risk_signals = detect_path_risk_signals(&touched_files);
    let security_boundary_hit = risk_signals.security_boundary;
    let ssot_touched = risk_signals.ssot;
    let benches_touched = risk_signals.benches;
    let churn_lines = insertions.saturating_add(deletions);
    let size_label = size_bucket_label(churn_lines).to_owned();
    let bilingual_warnings = check_bilingual_doc_pairs(&touched_files);

    let mut notes = Vec::new();
    if ssot_touched {
        notes.push(
            "SSOT / policy pointers touched: verify `ssot_drift` and `maint-ops config::tests`."
                .to_owned(),
        );
    }
    if security_boundary_hit {
        notes.push("Security / Win32 / UAC boundary touched: inspect unsafe invariants and privilege separation.".to_owned());
    }
    if gate_touched {
        notes.push("Verification gate / formal-proof path touched (`gate-touched`): verify anti-gaming & trusted base overlay gates.".to_owned());
    }
    if benches_touched {
        notes.push("`benches/` touched: SLA thresholds must never be relaxed.".to_owned());
    }
    if touched_files.iter().any(|f| f.starts_with("crates/"))
        && (!touched_files.iter().any(|f| f == "CHANGELOG.md")
            || !touched_files.iter().any(|f| f == "CHANGELOG.zh-CN.md"))
    {
        notes.push("Crate sources modified without both `CHANGELOG.md` and `CHANGELOG.zh-CN.md` `[Unreleased]` updates.".to_owned());
    }

    // AST-Grep check on changed .rs files (or full repo when .ast-grep rules changed).
    let mut ast_ok = true;
    let ast_rules_touched = touched_files
        .iter()
        .any(|f| f == "sgconfig.yml" || f.starts_with(".ast-grep/"));
    let rs_files: Vec<&str> = touched_files
        .iter()
        .map(String::as_str)
        .filter(|f| f.ends_with(".rs") && root.join(f).is_file())
        .collect();
    if root.join("sgconfig.yml").is_file() && (ast_rules_touched || !rs_files.is_empty()) {
        let mut cmd = hidden_command("ast-grep");
        cmd.current_dir(root).args(["scan", "--error"]);
        if !ast_rules_touched {
            cmd.args(&rs_files);
        }
        if let Ok(out) = cmd.output()
            && !out.status.success()
        {
            ast_ok = false;
            let detail = String::from_utf8_lossy(&out.stderr)
                .lines()
                .chain(String::from_utf8_lossy(&out.stdout).lines())
                .filter(|l| !l.trim().is_empty())
                .take(5)
                .collect::<Vec<_>>()
                .join(" | ");
            findings.push(ReviewFinding {
                rule_id: "AST_GREP_SCAN".to_owned(),
                level: "error".to_owned(),
                file: rs_files
                    .first()
                    .copied()
                    .unwrap_or("sgconfig.yml")
                    .to_owned(),
                line: 1,
                message: if detail.is_empty() {
                    "ast-grep scan reported structural violations.".to_owned()
                } else {
                    detail
                },
            });
        }
    }

    // Incremental compat & architecture isolation diff check.
    let ver = read_workspace_version(&RepoPaths::new(root).cargo_toml())?;
    let path_set: BTreeSet<String> = touched_files.iter().cloned().collect();
    let compat_rep = evaluate_compat_workspace_for_paths(root, ver, Some(&path_set))?;
    let compat_violations = compat_rep.violations.len();
    for v in &compat_rep.violations {
        findings.push(ReviewFinding {
            rule_id: v.code.to_owned(),
            level: "error".to_owned(),
            file: v.file.clone(),
            line: v.line.max(1),
            message: v.message.clone(),
        });
    }

    // Baseline anti-relaxation check when benches/baseline.json changed.
    let mut baseline_violations = 0usize;
    let baseline_file = maint_core::RepoPaths::new(root).baseline_json();
    if benches_touched && baseline_file.is_file() {
        let bl = check_baseline_contract(&baseline_file, Some(&eff_base))?;
        baseline_violations = bl.violations.len();
        for msg in bl.violations {
            findings.push(ReviewFinding {
                rule_id: "BASELINE_SLA_RELAXED".to_owned(),
                level: "error".to_owned(),
                file: "benches/baseline.json".to_owned(),
                line: 1,
                message: msg,
            });
        }
    }

    let mut mutants_ok = None;
    if opts.with_mutants
        && root.join(".config").join("mutants.toml").is_file()
        && let Ok(td) = TempStageDir::create("maint_review_diff")
    {
        let diff_p = td.path().join("review.diff");
        if write_atomic_utf8(&diff_p, &diff_text).is_ok()
            && let Ok(out) = hidden_command("cargo")
                .current_dir(root)
                .args(["mutants", "--config", ".config/mutants.toml", "--in-diff"])
                .arg(&diff_p)
                .args(["--baseline", "skip"])
                .output()
        {
            let passed = out.status.success();
            mutants_ok = Some(passed);
            if !passed {
                findings.push(ReviewFinding {
                    rule_id: "CARGO_MUTANTS_SURVIVED".to_owned(),
                    level: "error".to_owned(),
                    file: ".config/mutants.toml".to_owned(),
                    line: 1,
                    message: "Targeted `cargo mutants --in-diff` reported missed/failing mutants."
                        .to_owned(),
                });
            }
        }
    }

    let mut coverage_lines_pct = None;
    if opts.with_coverage
        && let Ok(out) = hidden_command("cargo")
            .current_dir(root)
            .args([
                "llvm-cov",
                "nextest",
                "--workspace",
                "--summary-only",
                "--json",
            ])
            .output()
        && out.status.success()
    {
        coverage_lines_pct = parse_cov_summary_lines_pct(&String::from_utf8_lossy(&out.stdout));
    }

    let has_errors = !ast_ok
        || compat_violations > 0
        || baseline_violations > 0
        || mutants_ok == Some(false)
        || findings.iter().any(|f| f.level == "error");
    let duration_ms = sw.elapsed().as_millis() as u64;

    let rep = ReviewReport {
        ok: !has_errors,
        generated_utc: maint_core::now_iso_utc(),
        repo_root: root.display().to_string(),
        base_ref: eff_base,
        staged: opts.staged,
        duration_ms,
        files_changed: touched_files.len(),
        insertions,
        deletions,
        churn_lines,
        size_label,
        touched_crates: touched_crates_set.into_iter().collect(),
        added_unsafe,
        added_allows,
        security_boundary_hit,
        ssot_touched,
        gate_touched,
        compat_violations,
        baseline_violations,
        ast_ok,
        mutants_ok,
        coverage_lines_pct,
        bilingual_warnings,
        notes,
        findings,
        harm_signals,
    };

    if opts.digest_out.is_some() || opts.digest_json_out.is_some() {
        let base_sha = opts
            .base_sha
            .clone()
            .unwrap_or_else(|| rep.base_ref.clone());
        let head_sha = opts
            .head_sha
            .clone()
            .unwrap_or_else(|| git_head_and_branch(root).0);
        let title = opts.pr_title.as_deref().unwrap_or("");
        let digest = crate::pr_digest::build_pr_digest(&crate::pr_digest::PrDigestInput {
            pr: opts.pr_number,
            pr_title: title,
            base_sha: &base_sha,
            head_sha: &head_sha,
            is_cross_repo: opts.is_cross_repo,
            touched_files: &touched_files,
            report: &rep,
            harm_signals: &rep.harm_signals,
            failed_gates: &[],
        });
        if let Some(ref dp) = opts.digest_out {
            write_atomic_utf8(dp, &crate::pr_digest::render_pr_digest_markdown(&digest))?;
        }
        if let Some(ref djp) = opts.digest_json_out {
            write_atomic_utf8(djp, &format!("{}\n", maint_core::to_pretty_json(&digest)?))?;
        }
    }

    if let Some(ref sp) = opts.sarif_out {
        write_atomic_utf8(
            sp,
            &format!(
                "{}\n",
                maint_core::to_pretty_json(&render_review_sarif(&rep))?
            ),
        )?;
    }
    if let Some(ref mp) = opts.md_out {
        write_atomic_utf8(mp, &render_review_markdown(&rep))?;
    }

    let (head, branch) = git_head_and_branch(root);
    record_ledger_entry_best_effort(
        &opts.out_dir,
        &AuditLedgerEntryV1 {
            schema: 1,
            ts_utc: rep.generated_utc.clone(),
            git_head: head,
            branch,
            kind: "review".to_owned(),
            ok: rep.ok,
            total_duration_ms: duration_ms,
            compat_violations: Some(rep.compat_violations),
            review_churn_lines: Some(rep.churn_lines),
            review_added_unsafe: Some(rep.added_unsafe),
            review_added_allows: Some(rep.added_allows),
            coverage_lines_pct: rep.coverage_lines_pct,
            note: format!("base={} files={}", rep.base_ref, rep.files_changed),
            ..Default::default()
        },
    );

    Ok(rep)
}

#[must_use]
pub fn render_review_sarif(rep: &ReviewReport) -> Value {
    let items: Vec<crate::sarif::SarifResultItem<'_>> = rep
        .findings
        .iter()
        .map(|f| crate::sarif::SarifResultItem {
            rule_id: &f.rule_id,
            level: if f.level == "error" {
                "error"
            } else {
                "warning"
            },
            message: &f.message,
            file: &f.file,
            line: f.line,
            rule_meta: None,
        })
        .collect();
    crate::sarif::build_sarif_2_1_0("maint-dev-review", env!("CARGO_PKG_VERSION"), &items)
}

#[must_use]
pub fn render_review_markdown(rep: &ReviewReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "## `Maint` Automated Diff Review");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- Verdict: **{}** | Scope: `{}` (`{}`) | Duration: `{} ms`",
        if rep.ok { "PASS" } else { "FAIL" },
        if rep.staged {
            "staged"
        } else {
            rep.base_ref.as_str()
        },
        rep.size_label,
        rep.duration_ms
    );
    let _ = writeln!(
        out,
        "- Churn: **{}** files (`+{}` / `-{}` = `{}` lines) | Crates: {}",
        rep.files_changed,
        rep.insertions,
        rep.deletions,
        rep.churn_lines,
        if rep.touched_crates.is_empty() {
            "none".to_owned()
        } else {
            rep.touched_crates.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "- Signals: `unsafe+`={} | `allow+`={} | `security_boundary`={} | `ssot`={} | `compat_violations`={} | `ast_ok`={}",
        rep.added_unsafe,
        rep.added_allows,
        rep.security_boundary_hit,
        rep.ssot_touched,
        rep.compat_violations,
        rep.ast_ok
    );
    let _ = writeln!(out, "- Gate Touched: `{}`", rep.gate_touched);
    if let Some(cov) = rep.coverage_lines_pct {
        let _ = writeln!(out, "- LLVM Line Coverage: **{cov:.2}%**");
    }

    if !rep.bilingual_warnings.is_empty() {
        let _ = writeln!(out, "\n### Bilingual Warnings");
        for w in &rep.bilingual_warnings {
            let _ = writeln!(out, "- {w}");
        }
    }
    if !rep.notes.is_empty() {
        let _ = writeln!(out, "\n### Governance Notes");
        for n in &rep.notes {
            let _ = writeln!(out, "- {n}");
        }
    }
    if !rep.findings.is_empty() {
        let _ = writeln!(out, "\n### Findings ({})", rep.findings.len());
        let _ = writeln!(out, "| Level | Rule | Location | Message |");
        let _ = writeln!(out, "| :--- | :--- | :--- | :--- |");
        for f in &rep.findings {
            let _ = writeln!(
                out,
                "| **{}** | `{}` | `{}:{}` | {} |",
                f.level.to_ascii_uppercase(),
                f.rule_id,
                f.file,
                f.line,
                f.message
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_unified_diff_detects_missing_safety_and_allow_reason() {
        let diff = "\
diff --git a/crates/platform/maint-win32/src/demo.rs b/crates/platform/maint-win32/src/demo.rs\n\
index 1111111..2222222 100644\n\
--- a/crates/platform/maint-win32/src/demo.rs\n\
+++ b/crates/platform/maint-win32/src/demo.rs\n\
@@ -10,0 +11,4 @@ fn probe() {\n\
+    unsafe { raw_call(); }\n\
+    #[allow(clippy::cast_possible_truncation)]\n\
+    let x = 1u64 as u32;\n\
+    let y = Some(1).unwrap();\n";
        let (u, a, findings) = scan_unified_diff_text(diff);
        assert_eq!(u, 1);
        assert_eq!(a, 1);
        assert!(findings.iter().any(|f| f.rule_id == "REV001_UNSAFE_SAFETY"));
        assert!(findings.iter().any(|f| f.rule_id == "REV002_ALLOW_REASON"));
        assert!(findings.iter().any(|f| f.rule_id == "REV003_PANIC_API"));
    }

    #[test]
    fn scan_unified_diff_accepts_adjacent_safety_and_allow_reason() {
        let diff = "\
+++ b/crates/platform/maint-win32/src/demo.rs\n\
@@ -1,0 +2,4 @@ fn probe() {\n\
+    // SAFETY: pointer validated non-null above.\n\
+    unsafe { raw_call(); }\n\
+    // ALLOW_REASON: intentional truncation for low 32-bit mask.\n\
+    #[allow(clippy::cast_possible_truncation)]\n\
+    let x = 1u64 as u32;\n";
        let (u, a, findings) = scan_unified_diff_text(diff);
        assert_eq!(u, 1);
        assert_eq!(a, 1);
        assert!(findings.is_empty());
    }

    #[test]
    fn scan_unified_diff_exempts_extern_and_documented_unsafe_fn() {
        let diff = "\
+++ b/crates/platform/maint-win32/src/demo.rs\n\
@@ -1,0 +2,8 @@\n\
+#[link(name = \"kernel32.dll\", kind = \"raw-dylib\", modifiers = \"+verbatim\")]\n\
+unsafe extern \"system\" {\n\
+    fn CloseHandle(h: *mut core::ffi::c_void) -> i32;\n\
+}\n\
+type CbFn = unsafe extern \"system\" fn(u32) -> i32;\n\
+/// # Safety\n\
+/// `h` must be valid.\n\
+pub unsafe fn close_checked(h: *mut core::ffi::c_void) {}\n";
        let (_u, _a, findings) = scan_unified_diff_text(diff);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn render_review_outputs_and_helpers_cover_sarif_markdown_and_stats() {
        assert!(is_safe_git_ref("origin/main"));
        assert!(!is_safe_git_ref("--exec=bad"));
        let rep = ReviewReport {
            ok: false,
            generated_utc: "2026-12-12T00:00:00Z".to_owned(),
            repo_root: r"C:\Work\Maint".to_owned(),
            base_ref: "origin/main".to_owned(),
            staged: false,
            duration_ms: 42,
            files_changed: 2,
            insertions: 10,
            deletions: 3,
            churn_lines: 13,
            size_label: "size/XS".to_owned(),
            touched_crates: vec!["maint-dev".to_owned()],
            added_unsafe: 1,
            added_allows: 1,
            security_boundary_hit: true,
            ssot_touched: true,
            gate_touched: false,
            compat_violations: 0,
            baseline_violations: 0,
            ast_ok: true,
            mutants_ok: Some(true),
            coverage_lines_pct: Some(53.2),
            bilingual_warnings: vec!["Updated README.md without README.zh-CN.md".to_owned()],
            notes: vec!["Verify ssot_drift".to_owned()],
            findings: vec![ReviewFinding {
                rule_id: "REV001_UNSAFE_SAFETY".to_owned(),
                level: "error".to_owned(),
                file: "crates/platform/maint-win32/src/demo.rs".to_owned(),
                line: 12,
                message: "Missing SAFETY comment".to_owned(),
            }],
            harm_signals: Vec::new(),
        };
        let sarif = render_review_sarif(&rep);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
        let md = render_review_markdown(&rep);
        assert!(md.contains("Verdict: **FAIL**"));
        assert!(md.contains("LLVM Line Coverage: **53.20%**"));
        assert!(md.contains("Bilingual Warnings"));
        assert!(md.contains("Governance Notes"));
        assert!(md.contains("REV001_UNSAFE_SAFETY"));
    }
}
