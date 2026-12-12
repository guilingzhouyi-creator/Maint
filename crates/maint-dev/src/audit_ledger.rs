//! Cumulative Quantitative Audit Ledger & Historical Release Corpus Analytics (`maint-dev stats`).

use crate::bench_baseline::{resolve_default_baseline, round2, BaselineDoc};
use crate::release_report::ReleaseDossier;
use maint_core::math::round_n;
use maint_core::store::RollingStore;
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_core::SemVer3;
use maint_win32::hidden_command;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const AUDIT_LEDGER_MAX_ROWS: usize = 500;
const AUDIT_LEDGER_SLACK: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StageTiming {
    pub name: String,
    pub ok: bool,
    pub skipped: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SccacheSnapshot {
    pub compile_requests: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hit_rate_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct AuditLedgerEntryV1 {
    pub schema: u32,
    pub ts_utc: String,
    pub git_head: String,
    pub branch: String,
    pub kind: String,
    pub ok: bool,
    pub total_duration_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<StageTiming>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sccache: Option<SccacheSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compat_violations: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compat_interop_boundaries: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bench_fail_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bench_warn_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bench_ratchet_candidates: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_churn_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_added_unsafe: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_added_allows: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_lines_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrateHotspotStat {
    pub area: String,
    pub release_touches: usize,
    pub total_files: usize,
    pub total_insertions: usize,
    pub total_deletions: usize,
    pub net_loc: i64,
    pub churn_share_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryVersionPoint {
    pub version: String,
    pub release_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maint_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sys_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BinarySlaHeadroom {
    pub binary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warn_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warn_headroom_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_headroom_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RatchetStreakStat {
    pub layer: String,
    pub metric: String,
    pub unit: String,
    pub consecutive_under_10pct: usize,
    pub latest_delta_pct: f64,
    pub latest_current: f64,
    pub baseline: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GateDurationStat {
    pub name: String,
    pub samples: usize,
    pub median_ms: u64,
    pub latest_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseCorpusSummary {
    pub release_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_version: Option<String>,
    pub total_commits: usize,
    pub total_files_changed: usize,
    pub total_insertions: usize,
    pub total_deletions: usize,
    pub net_loc_delta: i64,
    pub crate_hotspots: Vec<CrateHotspotStat>,
    pub binary_trajectory: Vec<BinaryVersionPoint>,
    pub binary_headroom: Vec<BinarySlaHeadroom>,
    pub ratchet_streaks: Vec<RatchetStreakStat>,
    pub gate_durations: Vec<GateDurationStat>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalLedgerTrend {
    pub entries_read: usize,
    pub ledger_path: String,
    pub preflight_runs: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_preflight_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub median_preflight_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preflight_delta_pct: Option<f64>,
    pub review_runs: usize,
    pub bench_runs: usize,
    pub total_failures: usize,
    #[serde(default)]
    pub recent_entries: Vec<AuditLedgerEntryV1>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CumulativeAuditReport {
    pub ok: bool,
    pub generated_utc: String,
    pub repo_root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_sccache: Option<SccacheSnapshot>,
    pub corpus: ReleaseCorpusSummary,
    pub local_ledger: LocalLedgerTrend,
    #[serde(default)]
    pub alerts: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct StatsOpts {
    pub repo_root: PathBuf,
    pub out_dir: PathBuf,
    pub limit: usize,
    pub since_ver: Option<String>,
    pub out_md: Option<PathBuf>,
}

#[must_use]
pub fn ledger_path(out_dir: &Path) -> PathBuf {
    out_dir.join("dev").join("audit-ledger.jsonl")
}

/// Resolve current Git short SHA and branch name safely without failing on detached or non-git sandboxes.
#[must_use]
pub fn git_head_and_branch(repo_root: &Path) -> (String, String) {
    let head = hidden_command("git.exe")
        .current_dir(repo_root)
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    let branch = hidden_command("git.exe")
        .current_dir(repo_root)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    (head, branch)
}

#[must_use]
pub fn parse_sccache_stats_text(raw: &str) -> Option<SccacheSnapshot> {
    let mut compile_requests = None;
    let mut cache_hits = None;
    let mut cache_misses = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Compile requests") {
            if !rest.trim_start().starts_with("executed") && !rest.trim_start().starts_with("not") {
                compile_requests = rest
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok());
            }
        } else if let Some(rest) = trimmed.strip_prefix("Cache hits") {
            if !rest.trim_start().starts_with("rate")
                && !rest.trim_start().starts_with('(')
                && cache_hits.is_none()
            {
                cache_hits = rest
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok());
            }
        } else if let Some(rest) = trimmed.strip_prefix("Cache misses") {
            if !rest.trim_start().starts_with('(') && cache_misses.is_none() {
                cache_misses = rest
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok());
            }
        }
    }
    let reqs = compile_requests?;
    let hits = cache_hits.unwrap_or(0);
    let misses = cache_misses.unwrap_or(0);
    let total = hits.saturating_add(misses);
    let hit_rate_pct = (total > 0).then(|| round_n(hits as f64 * 100.0 / total as f64, 1));
    Some(SccacheSnapshot {
        compile_requests: reqs,
        cache_hits: hits,
        cache_misses: misses,
        hit_rate_pct,
    })
}

#[must_use]
pub fn collect_sccache_snapshot() -> Option<SccacheSnapshot> {
    let out = hidden_command("sccache")
        .args(["--show-stats"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let txt = String::from_utf8_lossy(&out.stdout);
    parse_sccache_stats_text(&txt)
}

pub fn record_ledger_entry_best_effort(out_dir: &Path, entry: &AuditLedgerEntryV1) {
    let store =
        RollingStore::<AuditLedgerEntryV1>::new(ledger_path(out_dir), AUDIT_LEDGER_MAX_ROWS)
            .with_compaction_slack(AUDIT_LEDGER_SLACK);
    let _ = store.append_serialized_capped(entry);
}

fn collect_manifest_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_manifest_files_recursive(&p, out);
        } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if name.starts_with("release-manifest-") && name.ends_with(".json") {
                out.push(p);
            }
        }
    }
}

fn median_u64(vals: &[u64]) -> Option<u64> {
    if vals.is_empty() {
        return None;
    }
    let mut sorted = vals.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    Some(if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        sorted[mid - 1].saturating_add(sorted[mid]) / 2
    })
}

pub fn collect_release_corpus_summary(
    repo_root: &Path,
    baseline: Option<&BaselineDoc>,
    since_ver: Option<&str>,
) -> anyhow::Result<ReleaseCorpusSummary> {
    let min_ver = match since_ver {
        Some(raw) => Some(SemVer3::parse_cli(raw)?),
        None => None,
    };
    let releases_root = maint_core::RepoPaths::new(repo_root).releases_docs_dir();
    let mut manifest_paths = Vec::new();
    if releases_root.is_dir() {
        collect_manifest_files_recursive(&releases_root, &mut manifest_paths);
    }

    let mut dossiers: Vec<(SemVer3, ReleaseDossier)> = Vec::new();
    for mp in manifest_paths {
        let Ok(doc) = read_json_no_bom::<ReleaseDossier>(&mp) else {
            continue;
        };
        let Ok(ver) = SemVer3::parse_cli(&doc.version) else {
            continue;
        };
        if min_ver.is_some_and(|floor| ver < floor) {
            continue;
        }
        dossiers.push((ver, doc));
    }
    dossiers.sort_by_key(|(v, _)| *v);

    let mut total_commits = 0usize;
    let mut total_files_changed = 0usize;
    let mut total_insertions = 0usize;
    let mut total_deletions = 0usize;

    struct StreakAccum {
        unit: String,
        count: usize,
        latest_delta_pct: f64,
        latest_current: f64,
        baseline: f64,
    }
    let mut area_acc: HashMap<String, (usize, usize, usize, usize)> = HashMap::new();
    let mut binary_trajectory: Vec<BinaryVersionPoint> = Vec::with_capacity(dossiers.len());
    let mut gate_acc: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut streak_acc: BTreeMap<(String, String), StreakAccum> = BTreeMap::new();

    for (_, d) in &dossiers {
        total_commits = total_commits.saturating_add(d.changes.commit_count);
        total_files_changed = total_files_changed.saturating_add(d.changes.files_changed);
        total_insertions = total_insertions.saturating_add(d.changes.insertions);
        total_deletions = total_deletions.saturating_add(d.changes.deletions);

        for a in &d.changes.areas {
            let entry = area_acc.entry(a.area.clone()).or_insert((0, 0, 0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(a.files);
            entry.2 = entry.2.saturating_add(a.insertions);
            entry.3 = entry.3.saturating_add(a.deletions);
        }

        let mut pt = BinaryVersionPoint {
            version: d.version.clone(),
            release_date: d.release_date.clone(),
            maint_bytes: None,
            user_bytes: None,
            sys_bytes: None,
        };
        for art in &d.artifacts {
            match art.name.as_str() {
                maint_core::config::catalog::BIN_MAINT_EXE => pt.maint_bytes = Some(art.bytes),
                maint_core::config::catalog::BIN_MAINTD_USER_EXE => pt.user_bytes = Some(art.bytes),
                maint_core::config::catalog::BIN_MAINTD_SYS_EXE => pt.sys_bytes = Some(art.bytes),
                _ => {}
            }
        }
        if pt.maint_bytes.is_some() || pt.user_bytes.is_some() || pt.sys_bytes.is_some() {
            binary_trajectory.push(pt);
        }

        for g in &d.gates {
            if let Some(ms) = g.duration_ms {
                gate_acc.entry(g.name.clone()).or_default().push(ms);
            }
        }

        if d.benchmarks.executed {
            for h in &d.benchmarks.highlights {
                let key = (h.layer.clone(), h.metric.clone());
                let cur_streak = streak_acc.get(&key).map_or(0, |v| v.count);
                let next_streak = if h.delta_pct <= -10.0 {
                    cur_streak.saturating_add(1)
                } else {
                    0
                };
                streak_acc.insert(
                    key,
                    StreakAccum {
                        unit: h.unit.clone(),
                        count: next_streak,
                        latest_delta_pct: h.delta_pct,
                        latest_current: h.current,
                        baseline: h.baseline,
                    },
                );
            }
        }
    }

    let total_churn = total_insertions.saturating_add(total_deletions);
    let mut crate_hotspots: Vec<CrateHotspotStat> = area_acc
        .into_iter()
        .map(|(area, (touches, files, ins, del))| {
            let churn = ins.saturating_add(del);
            let share = if total_churn > 0 {
                round_n(churn as f64 * 100.0 / total_churn as f64, 1)
            } else {
                0.0
            };
            CrateHotspotStat {
                area,
                release_touches: touches,
                total_files: files,
                total_insertions: ins,
                total_deletions: del,
                net_loc: ins as i64 - del as i64,
                churn_share_pct: share,
            }
        })
        .collect();
    crate_hotspots.sort_by(|a, b| {
        b.total_insertions
            .saturating_add(b.total_deletions)
            .cmp(&a.total_insertions.saturating_add(a.total_deletions))
    });

    let latest_pt = binary_trajectory.last();
    let binary_headroom: Vec<BinarySlaHeadroom> = maint_core::config::catalog::CORE_BINARIES
        .iter()
        .copied()
        .map(|bin_name| {
            let latest_bytes = latest_pt.and_then(|pt| match bin_name {
                maint_core::config::catalog::BIN_MAINT_EXE => pt.maint_bytes,
                maint_core::config::catalog::BIN_MAINTD_USER_EXE => pt.user_bytes,
                maint_core::config::catalog::BIN_MAINTD_SYS_EXE => pt.sys_bytes,
                _ => None,
            });
            let (warn_bytes, max_bytes) = baseline
                .and_then(|b| b.binaries.get(bin_name))
                .and_then(Value::as_object)
                .map_or((None, None), |obj| {
                    (
                        obj.get("warnBytes").and_then(Value::as_u64),
                        obj.get("maxBytes").and_then(Value::as_u64),
                    )
                });
            let warn_headroom_pct = match (latest_bytes, warn_bytes) {
                (Some(cur), Some(w)) if w > 0 => {
                    Some(round_n((w as f64 - cur as f64) * 100.0 / w as f64, 1))
                }
                _ => None,
            };
            let max_headroom_pct = match (latest_bytes, max_bytes) {
                (Some(cur), Some(m)) if m > 0 => {
                    Some(round_n((m as f64 - cur as f64) * 100.0 / m as f64, 1))
                }
                _ => None,
            };
            BinarySlaHeadroom {
                binary: bin_name.to_owned(),
                latest_version: latest_pt.map(|p| p.version.clone()),
                latest_bytes,
                warn_bytes,
                max_bytes,
                warn_headroom_pct,
                max_headroom_pct,
            }
        })
        .collect();

    let mut ratchet_streaks: Vec<RatchetStreakStat> = streak_acc
        .into_iter()
        .filter(|(_, st)| st.count >= 2)
        .map(|((layer, metric), st)| RatchetStreakStat {
            layer,
            metric,
            unit: st.unit,
            consecutive_under_10pct: st.count,
            latest_delta_pct: st.latest_delta_pct,
            latest_current: st.latest_current,
            baseline: st.baseline,
        })
        .collect();
    ratchet_streaks.sort_by(|a, b| {
        b.consecutive_under_10pct
            .cmp(&a.consecutive_under_10pct)
            .then_with(|| a.latest_delta_pct.total_cmp(&b.latest_delta_pct))
    });

    let gate_durations: Vec<GateDurationStat> = gate_acc
        .into_iter()
        .map(|(name, vals)| {
            let latest_ms = *vals.last().unwrap_or(&0);
            let median_ms = median_u64(&vals).unwrap_or(latest_ms);
            GateDurationStat {
                name,
                samples: vals.len(),
                median_ms,
                latest_ms,
            }
        })
        .collect();

    Ok(ReleaseCorpusSummary {
        release_count: dossiers.len(),
        from_version: dossiers.first().map(|(_, d)| d.version.clone()),
        to_version: dossiers.last().map(|(_, d)| d.version.clone()),
        total_commits,
        total_files_changed,
        total_insertions,
        total_deletions,
        net_loc_delta: total_insertions as i64 - total_deletions as i64,
        crate_hotspots,
        binary_trajectory,
        binary_headroom,
        ratchet_streaks,
        gate_durations,
    })
}

pub fn analyze_local_ledger(entries: &[AuditLedgerEntryV1], path: &Path) -> LocalLedgerTrend {
    let mut preflight_ms: Vec<u64> = Vec::new();
    let mut review_runs = 0usize;
    let mut bench_runs = 0usize;
    let mut total_failures = 0usize;
    for e in entries {
        if !e.ok {
            total_failures = total_failures.saturating_add(1);
        }
        match e.kind.as_str() {
            "preflight" => preflight_ms.push(e.total_duration_ms),
            "review" => review_runs = review_runs.saturating_add(1),
            "bench" => bench_runs = bench_runs.saturating_add(1),
            _ => {}
        }
    }
    let latest_preflight_ms = preflight_ms.last().copied();
    let prior_median = if preflight_ms.len() >= 2 {
        median_u64(&preflight_ms[..preflight_ms.len() - 1])
    } else {
        median_u64(&preflight_ms)
    };
    let preflight_delta_pct = match (latest_preflight_ms, prior_median) {
        (Some(cur), Some(med)) if med > 0 => {
            Some(round2((cur as f64 - med as f64) * 100.0 / med as f64))
        }
        _ => None,
    };
    let tail_start = entries.len().saturating_sub(10);
    LocalLedgerTrend {
        entries_read: entries.len(),
        ledger_path: path.display().to_string(),
        preflight_runs: preflight_ms.len(),
        latest_preflight_ms,
        median_preflight_ms: prior_median,
        preflight_delta_pct,
        review_runs,
        bench_runs,
        total_failures,
        recent_entries: entries[tail_start..].to_vec(),
    }
}

pub fn run_stats_report(opts: &StatsOpts) -> anyhow::Result<CumulativeAuditReport> {
    let exe_fallback = std::env::current_exe()
        .ok()
        .unwrap_or_else(|| opts.repo_root.clone());
    let baseline = resolve_default_baseline(&exe_fallback, None)
        .or_else(|| {
            let p = maint_core::RepoPaths::new(&opts.repo_root).baseline_json();
            p.is_file().then_some(p)
        })
        .and_then(|p| read_json_no_bom::<BaselineDoc>(&p).ok());

    let corpus = collect_release_corpus_summary(
        &opts.repo_root,
        baseline.as_ref(),
        opts.since_ver.as_deref(),
    )?;

    let lp = ledger_path(&opts.out_dir);
    let store = RollingStore::<AuditLedgerEntryV1>::new(lp.clone(), AUDIT_LEDGER_MAX_ROWS)
        .with_compaction_slack(AUDIT_LEDGER_SLACK);
    let entries = store.read_tail(opts.limit.max(1));
    let local_ledger = analyze_local_ledger(&entries, &lp);
    let live_sccache = collect_sccache_snapshot();

    let mut alerts = Vec::new();
    for bh in &corpus.binary_headroom {
        if let Some(hr) = bh.warn_headroom_pct {
            if hr < 5.0 {
                alerts.push(format!(
                    "Binary `{}` WarnSLA headroom is tight ({:.1}%).",
                    bh.binary, hr
                ));
            }
        }
    }
    if let Some(delta) = local_ledger.preflight_delta_pct {
        if delta > 25.0 {
            alerts.push(format!(
                "Latest preflight duration regressed by +{delta:.1}% vs prior local median."
            ));
        }
    }
    if let Some(ref sc) = live_sccache {
        if let Some(rate) = sc.hit_rate_pct {
            if sc.compile_requests >= 20 && rate < 30.0 {
                alerts.push(format!(
                    "sccache hit rate is low ({rate:.1}% across {} requests); verify CARGO_INCREMENTAL=0.",
                    sc.compile_requests
                ));
            }
        }
    }
    if !corpus.ratchet_streaks.is_empty() {
        let top: Vec<String> = corpus
            .ratchet_streaks
            .iter()
            .take(5)
            .map(|r| {
                format!(
                    "{}/{} ({} releases)",
                    r.layer, r.metric, r.consecutive_under_10pct
                )
            })
            .collect();
        alerts.push(format!(
            "Ratchet candidates consistently >=10% faster than baseline: {}",
            top.join(", ")
        ));
    }

    let rep = CumulativeAuditReport {
        ok: true,
        generated_utc: maint_core::now_iso_utc(),
        repo_root: opts.repo_root.display().to_string(),
        live_sccache,
        corpus,
        local_ledger,
        alerts,
    };

    if let Some(ref mp) = opts.out_md {
        write_atomic_utf8(mp, &render_stats_markdown(&rep))?;
    }
    Ok(rep)
}

#[must_use]
pub fn render_stats_markdown(rep: &CumulativeAuditReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "## `Maint` Cumulative Quantitative Audit Report");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- Generated UTC: `{}` | Releases Archived: **{}** (`{}` -> `{}`)",
        rep.generated_utc,
        rep.corpus.release_count,
        rep.corpus.from_version.as_deref().unwrap_or("-"),
        rep.corpus.to_version.as_deref().unwrap_or("-")
    );
    let _ = writeln!(
        out,
        "- Cumulative Code Throughput: **{}** commits | **{}** file-touches | `+{}` / `-{}` (net `{:+}` lines)",
        rep.corpus.total_commits,
        rep.corpus.total_files_changed,
        rep.corpus.total_insertions,
        rep.corpus.total_deletions,
        rep.corpus.net_loc_delta
    );
    if let Some(ref sc) = rep.live_sccache {
        let _ = writeln!(
            out,
            "- Live `sccache`: requests={} hits={} misses={} hit_rate={}%",
            sc.compile_requests,
            sc.cache_hits,
            sc.cache_misses,
            sc.hit_rate_pct
                .map_or_else(|| "n/a".to_owned(), |v| format!("{v:.1}"))
        );
    }
    let _ = writeln!(
        out,
        "- Local Rolling Ledger: `{}` (`{}` entries | preflight runs={} | median={} ms | latest={} ms | failures={})",
        rep.local_ledger.ledger_path,
        rep.local_ledger.entries_read,
        rep.local_ledger.preflight_runs,
        rep.local_ledger
            .median_preflight_ms
            .map_or_else(|| "-".to_owned(), |v| v.to_string()),
        rep.local_ledger
            .latest_preflight_ms
            .map_or_else(|| "-".to_owned(), |v| v.to_string()),
        rep.local_ledger.total_failures
    );

    if !rep.alerts.is_empty() {
        let _ = writeln!(out, "\n### Cumulative Alerts & Recommendations");
        for a in &rep.alerts {
            let _ = writeln!(out, "- {a}");
        }
    }

    if !rep.corpus.binary_headroom.is_empty() {
        let _ = writeln!(out, "\n### Latest Release Binary SLA Headroom");
        let _ = writeln!(
            out,
            "| Binary | Version | Latest Bytes | WarnSLA | MaxSLA | Warn Headroom | Max Headroom |"
        );
        let _ = writeln!(out, "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |");
        for b in &rep.corpus.binary_headroom {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} | {} | {} | {} | {} |",
                b.binary,
                b.latest_version.as_deref().unwrap_or("-"),
                b.latest_bytes
                    .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                b.warn_bytes
                    .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                b.max_bytes
                    .map_or_else(|| "-".to_owned(), |v| v.to_string()),
                b.warn_headroom_pct
                    .map_or_else(|| "-".to_owned(), |v| format!("{v:.1}%")),
                b.max_headroom_pct
                    .map_or_else(|| "-".to_owned(), |v| format!("{v:.1}%"))
            );
        }
    }

    if !rep.corpus.crate_hotspots.is_empty() {
        let _ = writeln!(out, "\n### Top Subsystem Churn Hotspots (Cumulative)");
        let _ = writeln!(
            out,
            "| Area | Releases | File Touches | Insertions | Deletions | Net LOC | Churn Share |"
        );
        let _ = writeln!(out, "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |");
        for h in rep.corpus.crate_hotspots.iter().take(10) {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | +{} | -{} | {:+} | {:.1}% |",
                h.area,
                h.release_touches,
                h.total_files,
                h.total_insertions,
                h.total_deletions,
                h.net_loc,
                h.churn_share_pct
            );
        }
    }

    if !rep.corpus.gate_durations.is_empty() {
        let _ = writeln!(out, "\n### Release Gate Timing History");
        let _ = writeln!(out, "| Gate | Samples | Median (ms) | Latest (ms) |");
        let _ = writeln!(out, "| :--- | ---: | ---: | ---: |");
        for g in &rep.corpus.gate_durations {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                g.name, g.samples, g.median_ms, g.latest_ms
            );
        }
    }

    if !rep.corpus.ratchet_streaks.is_empty() {
        let _ = writeln!(
            out,
            "\n### Consecutive Ratchet Candidates (>=2 Releases Below -10%)"
        );
        let _ = writeln!(
            out,
            "| Layer | Metric | Streak | Latest Delta | Current | Baseline |"
        );
        let _ = writeln!(out, "| :--- | :--- | ---: | ---: | ---: | ---: |");
        for r in &rep.corpus.ratchet_streaks {
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | {:.1}% | {} {} | {} {} |",
                r.layer,
                r.metric,
                r.consecutive_under_10pct,
                r.latest_delta_pct,
                r.latest_current,
                r.unit,
                r.baseline,
                r.unit
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sccache_stats_text_extracts_hits_and_misses() {
        let raw = "\
Compile requests                      128\n\
Compile requests executed             110\n\
Cache hits                             88\n\
Cache hits (Rust)                      88\n\
Cache misses                           22\n\
Cache misses (Rust)                    22\n\
Cache hits rate                     80.00 %\n";
        let snap = parse_sccache_stats_text(raw);
        assert_eq!(
            snap,
            Some(SccacheSnapshot {
                compile_requests: 128,
                cache_hits: 88,
                cache_misses: 22,
                hit_rate_pct: Some(80.0),
            })
        );
    }

    #[test]
    fn ledger_rolling_store_roundtrip_computes_preflight_trend() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        for (idx, ms) in [100_000u64, 110_000, 150_000].into_iter().enumerate() {
            record_ledger_entry_best_effort(
                td.path(),
                &AuditLedgerEntryV1 {
                    schema: 1,
                    ts_utc: format!("2026-12-12T00:0{idx}:00Z"),
                    git_head: "abc1234".to_owned(),
                    branch: "main".to_owned(),
                    kind: "preflight".to_owned(),
                    ok: true,
                    total_duration_ms: ms,
                    ..Default::default()
                },
            );
        }
        let lp = ledger_path(td.path());
        let store = RollingStore::<AuditLedgerEntryV1>::new(lp.clone(), 50);
        let entries = store.read_tail(10);
        assert_eq!(entries.len(), 3);
        let trend = analyze_local_ledger(&entries, &lp);
        assert_eq!(trend.preflight_runs, 3);
        assert_eq!(trend.median_preflight_ms, Some(105_000));
        assert_eq!(trend.latest_preflight_ms, Some(150_000));
        assert!(trend.preflight_delta_pct.is_some_and(|d| d > 40.0));
    }

    #[test]
    fn collect_release_corpus_summary_parses_repo_releases() {
        let Ok(root) = maint_ops::deploy::resolve_repo_root() else {
            return;
        };
        let res = collect_release_corpus_summary(&root, None, None);
        assert!(res.is_ok());
        if let Ok(summary) = res {
            assert!(summary.release_count > 0);
            assert!(summary.to_version.is_some());
        }
    }

    #[test]
    fn run_stats_renders_markdown_to_temp_output() {
        let Ok(root) = maint_ops::deploy::resolve_repo_root() else {
            return;
        };
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let out_md = td.path().join("stats.md");
        let rep = run_stats_report(&StatsOpts {
            repo_root: root,
            out_dir: td.path().to_path_buf(),
            limit: 5,
            since_ver: None,
            out_md: Some(out_md.clone()),
        });
        assert!(rep.is_ok(), "run_stats failed: {rep:?}");
        if let Ok(stats) = rep {
            assert!(stats.ok);
            assert!(out_md.is_file());
            let md = fs::read_to_string(&out_md).unwrap_or_default();
            assert!(md.contains("Cumulative Quantitative Audit Report"));
            assert!(md.contains("Latest Release Binary SLA Headroom"));
        }
    }
}
