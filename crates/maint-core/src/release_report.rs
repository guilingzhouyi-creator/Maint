#[cfg(feature = "dev-ops")]
use crate::changelog::{render_commits_markdown, ParsedCommit};
use crate::error::{MaintError, Result};
#[cfg(feature = "dev-ops")]
use crate::math::round_n;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(feature = "dev-ops")]
use std::collections::BTreeSet;
use std::fmt::Write as _;

#[cfg(feature = "dev-ops")]
/// Objective pass/fail/not-run state for automated release verification gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckStatus {
    Pass,
    Fail,
    NotRun,
}

#[cfg(feature = "dev-ops")]
impl CheckStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::NotRun => "NOT_RUN",
        }
    }
}

#[cfg(feature = "dev-ops")]
/// One measured release verification step (`fmt`, `clippy`, `cargo test`, `PE32+`, `bench`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationGateEntry {
    pub name: String,
    pub command: String,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(rename = "durationMs", skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

#[cfg(feature = "dev-ops")]
/// Per-subsystem code diff aggregation derived strictly from `git diff --numstat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AreaChangeStat {
    pub area: String,
    pub files: usize,
    pub insertions: usize,
    pub deletions: usize,
    #[serde(rename = "samplePaths", default, skip_serializing_if = "Vec::is_empty")]
    pub sample_paths: Vec<String>,
    #[serde(rename = "allPaths", default, skip_serializing_if = "Vec::is_empty")]
    pub all_paths: Vec<String>,
}

#[cfg(feature = "dev-ops")]
/// Full git diff provenance summary across a release range.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReleaseChangeSummary {
    #[serde(rename = "sinceTag", skip_serializing_if = "Option::is_none")]
    pub since_tag: Option<String>,
    #[serde(rename = "toRef")]
    pub to_ref: String,
    #[serde(rename = "commitCount")]
    pub commit_count: usize,
    #[serde(rename = "filesChanged")]
    pub files_changed: usize,
    pub insertions: usize,
    pub deletions: usize,
    #[serde(default)]
    pub areas: Vec<AreaChangeStat>,
}

#[cfg(feature = "dev-ops")]
/// Binary artifact size, SHA-256 fingerprint, and objective delta vs prior baseline/release.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactDelta {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
    #[serde(rename = "prevBytes", skip_serializing_if = "Option::is_none")]
    pub prev_bytes: Option<u64>,
    #[serde(rename = "prevSource", skip_serializing_if = "Option::is_none")]
    pub prev_source: Option<String>,
    #[serde(rename = "deltaBytes", skip_serializing_if = "Option::is_none")]
    pub delta_bytes: Option<i64>,
    #[serde(rename = "deltaPct", skip_serializing_if = "Option::is_none")]
    pub delta_pct: Option<f64>,
}

#[cfg(feature = "dev-ops")]
/// Highlighted benchmark observation recorded from `maint bench`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchDeltaHighlight {
    pub layer: String,
    pub metric: String,
    pub unit: String,
    pub baseline: f64,
    pub current: f64,
    #[serde(rename = "maxSla")]
    pub max_sla: f64,
    #[serde(rename = "deltaPct")]
    pub delta_pct: f64,
    pub status: String,
}

#[cfg(feature = "dev-ops")]
/// Summary of benchmark execution for a release (or explicit `executed=false` when skipped).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ReleaseBenchSummary {
    pub executed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(rename = "failCount")]
    pub fail_count: usize,
    #[serde(rename = "warnCount")]
    pub warn_count: usize,
    pub note: String,
    #[serde(default)]
    pub highlights: Vec<BenchDeltaHighlight>,
}

#[cfg(feature = "dev-ops")]
/// Dual machine/human release report describing exact changes, verified improvements, and checksums.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReleaseDossier {
    pub schema: u32,
    pub version: String,
    #[serde(rename = "previousVersion")]
    pub previous_version: String,
    #[serde(rename = "releaseDate")]
    pub release_date: String,
    #[serde(rename = "generatedAtUtc")]
    pub generated_at_utc: String,
    #[serde(rename = "sourceRange")]
    pub source_range: String,
    pub toolchain: String,
    #[serde(rename = "zeroTest")]
    pub zero_test: bool,
    #[serde(rename = "curatedSummary", default)]
    pub curated_summary: String,
    #[serde(default)]
    pub commits: Vec<ParsedCommit>,
    pub changes: ReleaseChangeSummary,
    #[serde(default)]
    pub artifacts: Vec<ArtifactDelta>,
    pub benchmarks: ReleaseBenchSummary,
    #[serde(default)]
    pub gates: Vec<VerificationGateEntry>,
}

/// Append-only production deployment provenance row written inside `<target_home>\releases\deployments.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentLedgerEntry {
    pub schema: u32,
    #[serde(rename = "deployedAtUtc")]
    pub deployed_at_utc: String,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(
        rename = "previousDeployedVersion",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_deployed_version: Option<String>,
    pub version: String,
    #[serde(rename = "sourceGitCommit")]
    pub source_git_commit: String,
    #[serde(rename = "gitTag")]
    pub git_tag: String,
    pub toolchain: String,
    #[serde(rename = "targetHome")]
    pub target_home: String,
    #[serde(rename = "restartDaemons")]
    pub restart_daemons: bool,
    #[serde(rename = "artifactSha256s")]
    pub artifact_sha256s: BTreeMap<String, String>,
    #[serde(rename = "dossierFile")]
    pub dossier_file: String,
}

#[cfg(feature = "dev-ops")]
/// Map a repository-relative path into a deterministic logical subsystem bucket.
#[must_use]
pub fn classify_repo_area(rel_path: &str) -> &'static str {
    let norm = rel_path.trim().replace('\\', "/");
    if norm.starts_with("crates/maint-core/") {
        "maint-core"
    } else if norm.starts_with("crates/maint-win32/") {
        "maint-win32"
    } else if norm.starts_with("crates/maint-analytics/") {
        "maint-analytics"
    } else if norm.starts_with("crates/maint-cli/") {
        "maint-cli"
    } else if norm.starts_with("crates/maintd-sys/") {
        "maintd-sys"
    } else if norm.starts_with("crates/maintd-user/") {
        "maintd-user"
    } else if norm.starts_with("docs/") || norm.ends_with(".md") {
        "docs"
    } else {
        "ci-and-config"
    }
}

#[cfg(feature = "dev-ops")]
/// Parse `git diff --numstat` output into deterministic per-area file and line change statistics.
#[must_use]
pub fn parse_git_numstat(
    raw: &str,
    since_tag: Option<&str>,
    to_ref: &str,
    commit_count: usize,
) -> ReleaseChangeSummary {
    let mut files_changed = 0usize;
    let mut insertions = 0usize;
    let mut deletions = 0usize;
    let mut by_area: BTreeMap<&'static str, (usize, usize, usize, BTreeSet<String>)> =
        BTreeMap::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.splitn(3, '\t');
        let Some(add_raw) = cols.next().map(str::trim) else {
            continue;
        };
        let Some(del_raw) = cols.next().map(str::trim) else {
            continue;
        };
        let Some(path_raw) = cols.next().map(str::trim) else {
            continue;
        };
        if path_raw.is_empty() {
            continue;
        }
        let add = add_raw.parse::<usize>().unwrap_or(0);
        let del = del_raw.parse::<usize>().unwrap_or(0);
        files_changed += 1;
        insertions += add;
        deletions += del;

        let area = classify_repo_area(path_raw);
        let ent = by_area
            .entry(area)
            .or_insert_with(|| (0, 0, 0, BTreeSet::new()));
        ent.0 += 1;
        ent.1 += add;
        ent.2 += del;
        ent.3.insert(path_raw.replace('\\', "/"));
    }

    let mut areas: Vec<AreaChangeStat> = by_area
        .into_iter()
        .map(|(area, (files, add, del, paths))| {
            let all_paths: Vec<String> = paths.iter().cloned().collect();
            let sample_paths: Vec<String> = all_paths.iter().take(6).cloned().collect();
            AreaChangeStat {
                area: area.to_owned(),
                files,
                insertions: add,
                deletions: del,
                sample_paths,
                all_paths,
            }
        })
        .collect();
    areas.sort_by(|a, b| {
        (b.insertions + b.deletions)
            .cmp(&(a.insertions + a.deletions))
            .then_with(|| a.area.cmp(&b.area))
    });

    ReleaseChangeSummary {
        since_tag: since_tag.map(str::to_owned),
        to_ref: to_ref.to_owned(),
        commit_count,
        files_changed,
        insertions,
        deletions,
        areas,
    }
}

#[cfg(feature = "dev-ops")]
/// Extract an objective pass/fail/ignored summary from captured `cargo test` stdout/stderr.
#[must_use]
pub fn parse_cargo_test_summary(raw_output: &str) -> String {
    let mut suites = 0usize;
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut ignored = 0usize;
    let mut nonempty_suites = 0usize;

    for line in raw_output.lines() {
        let tr = line.trim();
        if !tr.starts_with("test result:") {
            continue;
        }
        suites += 1;
        let mut s_pass = 0usize;
        let mut s_fail = 0usize;
        let mut s_ign = 0usize;
        for part in tr.split(';') {
            let toks: Vec<&str> = part.split_whitespace().collect();
            for win in toks.windows(2) {
                let Ok(n) = win[0].parse::<usize>() else {
                    continue;
                };
                match win[1] {
                    "passed" => s_pass = n,
                    "failed" => s_fail = n,
                    "ignored" => s_ign = n,
                    _ => {}
                }
            }
        }
        if s_pass + s_fail + s_ign > 0 {
            nonempty_suites += 1;
        }
        passed += s_pass;
        failed += s_fail;
        ignored += s_ign;
    }

    if suites == 0 {
        return "command exited cleanly (no `test result:` summary captured)".to_owned();
    }
    format!(
        "{passed} passed, {failed} failed, {ignored} ignored across {nonempty_suites} active suites ({suites} total test targets)"
    )
}

#[cfg(feature = "dev-ops")]
/// Compute exact binary byte/percent delta against a reference byte count when available.
#[must_use]
pub fn compute_artifact_delta(
    name: &str,
    bytes: u64,
    sha256: &str,
    prev_bytes: Option<u64>,
    prev_source: Option<&str>,
) -> ArtifactDelta {
    let (delta_bytes, delta_pct) = match prev_bytes {
        Some(prev) if prev > 0 => {
            let db =
                (bytes as i128 - prev as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
            let pct = round_n((db as f64 / prev as f64) * 100.0, 2);
            (Some(db), Some(pct))
        }
        _ => (None, None),
    };
    ArtifactDelta {
        name: name.to_owned(),
        bytes,
        sha256: sha256.to_owned(),
        prev_bytes,
        prev_source: prev_source.map(str::to_owned),
        delta_bytes,
        delta_pct,
    }
}

#[cfg(feature = "dev-ops")]
/// Render an objective, human-readable release dossier (`docs/releases/vX.Y.Z.md`) with zero fabricated metrics.
#[must_use]
pub fn render_release_dossier_markdown(d: &ReleaseDossier) -> String {
    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "# Release v{} ({})", d.version, d.release_date);
    out.push('\n');
    let _ = writeln!(out, "## 1. 版本概览与溯源范围 (Overview & Provenance)");
    out.push('\n');
    let _ = writeln!(out, "| 字段 | 值 |");
    let _ = writeln!(out, "|---|---|");
    let _ = writeln!(
        out,
        "| 版本号 | `{}` (前版 `{}`) |",
        d.version, d.previous_version
    );
    let _ = writeln!(out, "| 源码范围 | `{}` |", d.source_range);
    let _ = writeln!(
        out,
        "| 编译工具链 | `{}` (`zeroTest={}`) |",
        d.toolchain, d.zero_test
    );
    let _ = writeln!(
        out,
        "| 代码变更量 | `{}` 个提交 · `{}` 个文件 · `+{}` / `-{}` 行 |",
        d.changes.commit_count, d.changes.files_changed, d.changes.insertions, d.changes.deletions
    );
    let _ = writeln!(out, "| 报告生成时间 (UTC) | `{}` |", d.generated_at_utc);
    out.push('\n');

    out.push_str("## 2. 核心改动与说明 (What Changed)\n\n");
    let has_curated = !d.curated_summary.trim().is_empty();
    if has_curated {
        out.push_str("### Curated Highlights\n\n");
        out.push_str(d.curated_summary.trim());
        out.push_str("\n\n");
    }
    let rendered_commits = render_commits_markdown(&d.commits, &d.curated_summary);
    if !rendered_commits.is_empty() {
        out.push_str(&rendered_commits);
        out.push_str("\n\n");
    } else if !has_curated {
        out.push_str("- 无额外常规提交记录（维护型/基线对齐发布）。\n\n");
    }

    out.push_str("## 3. 优化成效与客观度量 (Measured Changes & Benchmarks)\n\n");
    if d.artifacts.is_empty() {
        out.push_str("- 二进制制品对比：NOT_RUN / 历史档案缺失。\n\n");
    } else {
        out.push_str("### 二进制体积对比 (Stripped PE32+)\n\n");
        out.push_str("| 制品 | 当前体积 | 对比基线 | 变化量 | SHA-256 |\n");
        out.push_str("|---|---:|---:|---:|---|\n");
        for a in &d.artifacts {
            let prev_col = match (a.prev_bytes, a.prev_source.as_deref()) {
                (Some(pb), Some(src)) => format!("`{pb} B` ({src})"),
                (Some(pb), None) => format!("`{pb} B`"),
                _ => "-".to_owned(),
            };
            let delta_col = match (a.delta_bytes, a.delta_pct) {
                (Some(db), Some(dp)) => {
                    let sign = if db > 0 { "+" } else { "" };
                    format!("{sign}{db} B ({sign}{dp}%)")
                }
                _ => "-".to_owned(),
            };
            let _ = writeln!(
                out,
                "| `{}` | `{}` B | {} | {} | `{}` |",
                a.name, a.bytes, prev_col, delta_col, a.sha256
            );
        }
        out.push('\n');
    }

    out.push_str("### 性能基准实测 (Sandbox / Binary Benchmark)\n\n");
    if !d.benchmarks.executed {
        let _ = writeln!(out, "- 状态：**NOT_RUN**（{}）\n", d.benchmarks.note);
    } else {
        let verdict = match d.benchmarks.ok {
            Some(true) => "PASS",
            Some(false) => "FAIL",
            None => "UNKNOWN",
        };
        let _ = writeln!(
            out,
            "- 执行结果：**{verdict}**（`failCount={}`, `warnCount={}` · {}）\n",
            d.benchmarks.fail_count, d.benchmarks.warn_count, d.benchmarks.note
        );
        if !d.benchmarks.highlights.is_empty() {
            out.push_str("| 层级 | 指标 | 基线 | 实测 | 阈值 SLA | 变化率 | 状态 |\n");
            out.push_str("|---|---|---:|---:|---:|---:|---|\n");
            for h in &d.benchmarks.highlights {
                let sign = if h.delta_pct > 0.0 { "+" } else { "" };
                let _ = writeln!(
                    out,
                    "| {} | `{}` | {} {} | {} {} | <= {} {} | {sign}{}% | {} |",
                    h.layer,
                    h.metric,
                    h.baseline,
                    h.unit,
                    h.current,
                    h.unit,
                    h.max_sla,
                    h.unit,
                    h.delta_pct,
                    h.status
                );
            }
            out.push('\n');
        }
    }

    out.push_str("## 4. 验证门禁记录 (Verification Gates)\n\n");
    if d.gates.is_empty() {
        out.push_str("- 无自动化门禁记录（NOT_RUN）。\n\n");
    } else {
        out.push_str("| 检查项 | 状态 | 实测结论 |\n");
        out.push_str("|---|---|---|\n");
        for g in &d.gates {
            let _ = writeln!(
                out,
                "| `{}` | **{}** | {} |",
                g.name,
                g.status.as_str(),
                g.summary
            );
        }
        out.push('\n');
    }

    out.push_str("## 5. 受影响模块与改动分布 (Module & Diff Breakdown)\n\n");
    if d.changes.areas.is_empty() {
        out.push_str("- 无代码差异记录或无可解析 Diff 范围。\n");
    } else {
        out.push_str("| 模块/域 | 改动文件数 | 新增行 | 删除行 | 代表文件 |\n");
        out.push_str("|---|---:|---:|---:|---|\n");
        for a in &d.changes.areas {
            let samples = if a.sample_paths.is_empty() {
                "-".to_owned()
            } else {
                a.sample_paths
                    .iter()
                    .map(|p| format!("`{p}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(
                out,
                "| `{}` | {} | +{} | -{} | {} |",
                a.area, a.files, a.insertions, a.deletions, samples
            );
        }
    }
    out
}

/// Parse append-only `deployments.jsonl` entries strictly line by line.
pub fn parse_deployment_ledger(raw_jsonl: &str) -> Result<Vec<DeploymentLedgerEntry>> {
    let mut entries = Vec::new();
    for (idx, line) in raw_jsonl.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ent = serde_json::from_str::<DeploymentLedgerEntry>(trimmed).map_err(|e| {
            MaintError::InvalidConfig(format!(
                "invalid deployment ledger JSON at line {}: {e}",
                idx + 1
            ))
        })?;
        entries.push(ent);
    }
    Ok(entries)
}

/// Append a deployment entry idempotently (dedup by `op_id`) and serialize as compact JSONL.
pub fn append_deployment_ledger_jsonl(
    existing_jsonl: &str,
    entry: &DeploymentLedgerEntry,
) -> Result<String> {
    let mut entries = parse_deployment_ledger(existing_jsonl)?;
    if let Some(pos) = entries.iter().position(|e| e.op_id == entry.op_id) {
        entries[pos] = entry.clone();
    } else {
        entries.push(entry.clone());
    }
    let mut out = String::new();
    for e in &entries {
        let line = serde_json::to_string(e)?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// Render human-readable rollout summary index (`releases/README.md`) from deployment ledger rows.
#[must_use]
pub fn render_deployments_index_markdown(entries: &[DeploymentLedgerEntry]) -> String {
    let mut out = String::from(
        "# PC-Maintenance 现网部署与版本溯源总表\n\n本目录由 `maint deploy` 原子同步，记录每次上线的版本切换链路、源码提交、守护进程切换状态与客观报告。\n\n| 部署时间 (UTC) | 版本 | 前序部署版本 | 源码提交 | Tag | 守护重启 | 详细报告 |\n|---|---|---|---|---|---|---|\n",
    );
    for e in entries.iter().rev() {
        let prev = e.previous_deployed_version.as_deref().unwrap_or("-");
        let _ = writeln!(
            out,
            "| `{}` | **`{}`** | `{}` | `{}` | `{}` | `{}` | [{}]({}) |",
            e.deployed_at_utc,
            e.version,
            prev,
            e.source_git_commit,
            e.git_tag,
            e.restart_daemons,
            e.dossier_file,
            e.dossier_file
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "dev-ops")]
    #[test]
    fn parse_git_numstat_groups_by_crate_and_sorts_deterministically() {
        let raw = "\
12\t3\tcrates/maint-core/src/changelog.rs
45\t10\tcrates/maint-cli/src/ops_release.rs
8\t2\tdocs/agent-telemetry-contract.md
";
        let sum = parse_git_numstat(raw, Some("v0.2.4"), "HEAD", 3);
        assert_eq!(sum.files_changed, 3);
        assert_eq!(sum.insertions, 65);
        assert_eq!(sum.deletions, 15);
        assert_eq!(sum.areas[0].area, "maint-cli");
        assert_eq!(sum.areas[1].area, "maint-core");
        assert_eq!(sum.areas[2].area, "docs");
    }

    #[cfg(feature = "dev-ops")]
    #[test]
    fn parse_cargo_test_summary_aggregates_suites_objectively() {
        let raw = "\
test result: ok. 42 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 24.3s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 21 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.1s
";
        let s = parse_cargo_test_summary(raw);
        assert_eq!(
            s,
            "63 passed, 0 failed, 1 ignored across 2 active suites (3 total test targets)"
        );
    }

    #[cfg(feature = "dev-ops")]
    #[test]
    fn render_release_dossier_marks_skipped_bench_explicitly_and_ledger_appends_cleanly() {
        let d = ReleaseDossier {
            schema: 1,
            version: "0.2.5".to_owned(),
            previous_version: "0.2.4".to_owned(),
            release_date: "2026-12-02".to_owned(),
            generated_at_utc: "2026-12-02T00:00:00Z".to_owned(),
            source_range: "v0.2.4..HEAD".to_owned(),
            toolchain: "stable-x86_64-pc-windows-gnu".to_owned(),
            zero_test: true,
            curated_summary: String::new(),
            commits: Vec::new(),
            changes: ReleaseChangeSummary {
                since_tag: Some("v0.2.4".to_owned()),
                to_ref: "HEAD".to_owned(),
                commit_count: 1,
                files_changed: 2,
                insertions: 10,
                deletions: 2,
                areas: Vec::new(),
            },
            artifacts: vec![compute_artifact_delta(
                "maint.exe",
                9_050_000,
                "abc",
                Some(9_059_840),
                Some("v0.2.4"),
            )],
            benchmarks: ReleaseBenchSummary {
                executed: false,
                ok: None,
                fail_count: 0,
                warn_count: 0,
                note: "--run-bench omitted".to_owned(),
                highlights: Vec::new(),
            },
            gates: vec![VerificationGateEntry {
                name: "cargo test".to_owned(),
                command: "cargo test --workspace --features maint-core/testing".to_owned(),
                status: CheckStatus::NotRun,
                summary: "skipped via --skip-checks".to_owned(),
                duration_ms: None,
            }],
        };
        let md = render_release_dossier_markdown(&d);
        assert!(md.contains("**NOT_RUN**"));
        assert!(md.contains("-9840 B (-0.11%)"));
        assert!(!md.contains("TODO"));

        let mut shas = BTreeMap::new();
        shas.insert("maint.exe".to_owned(), "abc".to_owned());
        let row = DeploymentLedgerEntry {
            schema: 1,
            deployed_at_utc: "2026-12-02T00:05:00Z".to_owned(),
            op_id: "deploy-1".to_owned(),
            previous_deployed_version: Some("0.2.4".to_owned()),
            version: "0.2.5".to_owned(),
            source_git_commit: "deadbee".to_owned(),
            git_tag: "v0.2.5".to_owned(),
            toolchain: "stable-x86_64-pc-windows-gnu".to_owned(),
            target_home: r"C:\Maintenance".to_owned(),
            restart_daemons: true,
            artifact_sha256s: shas,
            dossier_file: "v0.2.5.md".to_owned(),
        };
        let jl = append_deployment_ledger_jsonl("", &row);
        assert!(jl.is_ok());
        if let Ok(text) = jl {
            let parsed = parse_deployment_ledger(&text);
            assert!(parsed.is_ok());
            if let Ok(list) = parsed {
                assert_eq!(list.len(), 1);
                let idx_md = render_deployments_index_markdown(&list);
                assert!(idx_md.contains("[v0.2.5.md](v0.2.5.md)"));
                assert!(idx_md.contains("`0.2.4`"));
            }
        }
    }

    #[test]
    fn deployment_ledger_jsonl_and_index_round_trip_without_dev_ops() {
        let mut shas = BTreeMap::new();
        shas.insert("maint.exe".to_owned(), "abc".to_owned());
        let row = DeploymentLedgerEntry {
            schema: 1,
            deployed_at_utc: "2026-12-02T00:05:00Z".to_owned(),
            op_id: "deploy-1".to_owned(),
            previous_deployed_version: Some("0.9.0".to_owned()),
            version: "0.10.0".to_owned(),
            source_git_commit: "deadbee".to_owned(),
            git_tag: "v0.10.0".to_owned(),
            toolchain: "stable-x86_64-pc-windows-gnu".to_owned(),
            target_home: r"C:\Maintenance".to_owned(),
            restart_daemons: true,
            artifact_sha256s: shas,
            dossier_file: "v0.10.0.md".to_owned(),
        };
        let jl = append_deployment_ledger_jsonl("", &row);
        assert!(jl.is_ok());
        if let Ok(text) = jl {
            let parsed = parse_deployment_ledger(&text);
            assert!(parsed.is_ok());
            if let Ok(list) = parsed {
                assert_eq!(list.len(), 1);
                let idx_md = render_deployments_index_markdown(&list);
                assert!(idx_md.contains("[v0.10.0.md](v0.10.0.md)"));
            }
        }
    }
}
