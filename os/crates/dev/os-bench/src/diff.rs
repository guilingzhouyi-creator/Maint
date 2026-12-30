//! Snapshot baseline loading, stripped-Linux reference loading, git anti-relaxation
//! diff checking, and per-metric optimization delta classification for `os-bench`.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::envelope::{
    BinaryBaseline, BinaryCheck, FootprintBaseline, FootprintCheck, MetricBaseline, MetricSample,
    extract_f64_field, extract_str_field,
};

#[derive(Debug, Clone)]
pub struct ParsedBaselineSnapshot {
    pub binary_budget_epoch: u32,
    pub metrics: Vec<MetricBaseline>,
    pub footprints: Vec<FootprintBaseline>,
    pub binaries: Vec<BinaryBaseline>,
}

#[derive(Debug, Clone)]
pub struct LinuxRefEntry {
    pub metric: String,
    pub ref_name: String,
    pub ref_ns: f64,
}

#[derive(Debug, Clone)]
pub struct MetricDiffRow {
    pub name: &'static str,
    pub prev_baseline_ns: f64,
    pub live_p50_ns: f64,
    pub delta_ns: f64,
    pub delta_pct: f64,
    pub verdict: &'static str,
    pub ref_label: String,
}

pub fn load_linux_references(path: &Path) -> Vec<LinuxRefEntry> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut in_refs = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with("\"metricRefs\"") {
            in_refs = true;
            continue;
        }
        if in_refs && t.starts_with(']') {
            break;
        }
        if !in_refs || !t.starts_with('{') {
            continue;
        }
        if let (Some(metric), Some(ref_name), Some(ref_ns)) = (
            extract_str_field(t, "metric"),
            extract_str_field(t, "refName"),
            extract_f64_field(t, "refNs"),
        ) {
            out.push(LinuxRefEntry {
                metric,
                ref_name,
                ref_ns,
            });
        }
    }
    out
}

pub fn parse_baseline_snapshot(raw: &str) -> Result<ParsedBaselineSnapshot, String> {
    let mut binary_budget_epoch = 1u32;
    let mut metrics = Vec::new();
    let mut footprints = Vec::new();
    let mut binaries = Vec::new();
    let mut section = "";

    for line in raw.lines() {
        let t = line.trim();
        if section.is_empty() && t.starts_with("\"binaryBudgetEpoch\"") {
            if let Some(v) = extract_f64_field(t, "binaryBudgetEpoch") {
                binary_budget_epoch = (v as u32).max(1);
            }
            continue;
        }
        if t.starts_with("\"metrics\"") {
            section = "metrics";
            continue;
        } else if t.starts_with("\"footprints\"") {
            section = "footprints";
            continue;
        } else if t.starts_with("\"binaries\"") {
            section = "binaries";
            continue;
        }
        if !section.is_empty() && t.starts_with(']') {
            section = "";
            continue;
        }
        if !t.starts_with('{') {
            continue;
        }
        match section {
            "metrics" => {
                let name = extract_str_field(t, "name")
                    .ok_or_else(|| format!("missing metric name in: {t}"))?;
                let baseline_ns = extract_f64_field(t, "baselineNs")
                    .ok_or_else(|| format!("missing baselineNs in: {t}"))?;
                let warn_ns = extract_f64_field(t, "warnNs")
                    .ok_or_else(|| format!("missing warnNs in: {t}"))?;
                let max_ns = extract_f64_field(t, "maxNs")
                    .ok_or_else(|| format!("missing maxNs in: {t}"))?;
                let p95_ratio_warn = extract_f64_field(t, "p95RatioWarn").unwrap_or(3.0);
                let p99_ratio_warn = extract_f64_field(t, "p99RatioWarn").unwrap_or(4.0);
                let max_allocs = extract_f64_field(t, "maxAllocs").unwrap_or(0.0) as u64;
                metrics.push(MetricBaseline {
                    name,
                    baseline_ns,
                    warn_ns,
                    max_ns,
                    p95_ratio_warn,
                    p99_ratio_warn,
                    max_allocs,
                });
            }
            "footprints" => {
                let name = extract_str_field(t, "name")
                    .ok_or_else(|| format!("missing footprint name in: {t}"))?;
                let actual_bytes = extract_f64_field(t, "actualBytes").unwrap_or(0.0) as usize;
                let max_bytes = extract_f64_field(t, "maxBytes").unwrap_or(0.0) as usize;
                footprints.push(FootprintBaseline {
                    name,
                    actual_bytes,
                    max_bytes,
                });
            }
            "binaries" => {
                let name = extract_str_field(t, "name")
                    .ok_or_else(|| format!("missing binary name in: {t}"))?;
                let max_bytes = extract_f64_field(t, "maxBytes").unwrap_or(0.0) as u64;
                let recorded_bytes = extract_f64_field(t, "recordedBytes").unwrap_or(0.0) as u64;
                binaries.push(BinaryBaseline {
                    name,
                    max_bytes,
                    recorded_bytes,
                });
            }
            _ => {}
        }
    }
    if metrics.is_empty() {
        return Err("baseline contains 0 metrics".to_owned());
    }
    Ok(ParsedBaselineSnapshot {
        binary_budget_epoch,
        metrics,
        footprints,
        binaries,
    })
}

pub fn load_baseline_from_git(
    os_root: &Path,
    base_ref: &str,
    rel_path: &str,
) -> Result<Option<ParsedBaselineSnapshot>, String> {
    let repo_root = os_root.parent().unwrap_or(os_root);
    let prefix = if os_root != repo_root { "os/" } else { "" };
    let spec = format!("{base_ref}:{prefix}{rel_path}");
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .arg("show")
        .arg(&spec)
        .output()
    else {
        return Ok(None);
    };
    if !out.status.success() {
        return Ok(None);
    }
    let text =
        String::from_utf8(out.stdout).map_err(|e| format!("non-utf8 git baseline {spec}: {e}"))?;
    parse_baseline_snapshot(&text).map(Some)
}

fn strip_legacy_version_tag(name: &str) -> &str {
    if let Some(base) = name.strip_suffix("V2").or_else(|| name.strip_suffix("V3")) {
        base
    } else if let Some(base) = name
        .strip_suffix("_v2")
        .or_else(|| name.strip_suffix("_v3"))
    {
        base
    } else {
        name
    }
}

fn names_match_canonical(old_name: &str, new_name: &str) -> bool {
    if old_name == new_name {
        return true;
    }
    let norm_old = strip_legacy_version_tag(old_name);
    if norm_old == new_name {
        return true;
    }
    old_name.replace("_v2_", "_") == new_name
        || old_name.replace("_catppuccin_", "_palette_") == new_name
}

pub fn check_baseline_contract_vs_base(
    cur: &ParsedBaselineSnapshot,
    prev: &ParsedBaselineSnapshot,
    base_ref: &str,
) -> (Vec<String>, usize) {
    let mut violations = Vec::new();
    let mut tightened = 0usize;

    for old_m in &prev.metrics {
        let Some(new_m) = cur
            .metrics
            .iter()
            .find(|m| names_match_canonical(&old_m.name, &m.name))
        else {
            violations.push(format!(
                "[CONTRACT] metric `{}` removed vs `{base_ref}`",
                old_m.name
            ));
            continue;
        };
        if new_m.max_allocs > old_m.max_allocs {
            violations.push(format!(
                "[CONTRACT] {}.maxAllocs relaxed ({} -> {}) vs `{base_ref}`",
                old_m.name, old_m.max_allocs, new_m.max_allocs
            ));
        }
        if new_m.max_ns > old_m.max_ns + 1e-9 {
            violations.push(format!(
                "[CONTRACT] {}.maxNs relaxed ({:.2} -> {:.2}) vs `{base_ref}`",
                old_m.name, old_m.max_ns, new_m.max_ns
            ));
        } else if new_m.max_ns + 1e-9 < old_m.max_ns {
            tightened += 1;
        }
        if new_m.warn_ns > old_m.warn_ns + 1e-9 {
            violations.push(format!(
                "[CONTRACT] {}.warnNs relaxed ({:.2} -> {:.2}) vs `{base_ref}`",
                old_m.name, old_m.warn_ns, new_m.warn_ns
            ));
        } else if new_m.warn_ns + 1e-9 < old_m.warn_ns {
            tightened += 1;
        }
    }
    for old_f in &prev.footprints {
        let Some(new_f) = cur
            .footprints
            .iter()
            .find(|f| names_match_canonical(&old_f.name, &f.name))
        else {
            violations.push(format!(
                "[CONTRACT] footprint `{}` removed vs `{base_ref}`",
                old_f.name
            ));
            continue;
        };
        if old_f.max_bytes > 0 && (new_f.max_bytes == 0 || new_f.max_bytes > old_f.max_bytes) {
            violations.push(format!(
                "[CONTRACT] {}.maxBytes relaxed ({} -> {}) vs `{base_ref}`",
                old_f.name, old_f.max_bytes, new_f.max_bytes
            ));
        }
    }
    let epoch_ratified = cur.binary_budget_epoch == prev.binary_budget_epoch.saturating_add(1);
    if cur.binary_budget_epoch < prev.binary_budget_epoch
        || cur.binary_budget_epoch > prev.binary_budget_epoch.saturating_add(1)
    {
        violations.push(format!(
            "[CONTRACT] binaryBudgetEpoch jump invalid ({} -> {}) vs `{base_ref}`",
            prev.binary_budget_epoch, cur.binary_budget_epoch
        ));
    }
    for old_b in &prev.binaries {
        let Some(new_b) = cur.binaries.iter().find(|b| b.name == old_b.name) else {
            violations.push(format!(
                "[CONTRACT] binary `{}` removed vs `{base_ref}`",
                old_b.name
            ));
            continue;
        };
        let allowed_max = if epoch_ratified {
            (old_b.max_bytes.saturating_mul(130)) / 100
        } else {
            old_b.max_bytes
        };
        if new_b.max_bytes > allowed_max {
            violations.push(format!(
                "[CONTRACT] {}.maxBytes relaxed ({} -> {}, cap {}) vs `{base_ref}`",
                old_b.name, old_b.max_bytes, new_b.max_bytes, allowed_max
            ));
        } else if new_b.max_bytes < old_b.max_bytes {
            tightened += 1;
        }
    }
    (violations, tightened)
}

fn short_ref_tag(name: &str) -> &str {
    match name {
        "same_cpu_linux_getpid_syscall" => "linux-getpid",
        "sel4_fastpath_ipc_est" => "seL4-ipc",
        "linux_eevdf_context_switch_min" => "linux-ctx",
        "linux_io_uring_batched_op_est" => "io_uring",
        "linux_eventfd_roundtrip_same_cpu" => "eventfd",
        "linux_pipe_1b_roundtrip_same_cpu" => "pipe",
        other => other,
    }
}

pub fn build_metric_diff_rows(
    samples: &[MetricSample],
    ref_baseline: &[MetricBaseline],
    linux_refs: &[LinuxRefEntry],
) -> Vec<MetricDiffRow> {
    let mut rows = Vec::with_capacity(samples.len());
    for s in samples {
        let base_ns = ref_baseline
            .iter()
            .find(|m| m.name == s.name)
            .map_or(s.p50_ns, |m| m.baseline_ns);
        let delta_ns = s.p50_ns - base_ns;
        let delta_pct = if base_ns > 1e-6 {
            (delta_ns / base_ns) * 100.0
        } else {
            0.0
        };
        let verdict = if delta_pct <= -10.0 && delta_ns <= -0.5 {
            "IMPROVED"
        } else if delta_pct >= 15.0 && delta_ns >= 1.0 {
            "REGRESSED"
        } else {
            "NEUTRAL"
        };
        let ref_label = linux_refs.iter().find(|r| r.metric == s.name).map_or_else(
            || "-".to_owned(),
            |r| {
                let ratio = if s.p50_ns > 0.01 {
                    r.ref_ns / s.p50_ns
                } else {
                    0.0
                };
                format!(
                    "{:.0}ns/{} ({:.1}x)",
                    r.ref_ns,
                    short_ref_tag(&r.ref_name),
                    ratio
                )
            },
        );
        rows.push(MetricDiffRow {
            name: s.name,
            prev_baseline_ns: base_ns,
            live_p50_ns: s.p50_ns,
            delta_ns,
            delta_pct,
            verdict,
            ref_label,
        });
    }
    rows
}

pub fn print_diff_and_binaries(
    rows: &[MetricDiffRow],
    footprints: &[FootprintCheck],
    prev_footprints: Option<&[FootprintBaseline]>,
    binaries: &[BinaryCheck],
    prev_binaries: Option<&[BinaryBaseline]>,
    diff_label: &str,
) {
    println!("\nOptimization Diff vs {diff_label}:");
    println!(
        "{:<36} {:>9} {:>9} {:>9} {:>8} {:>9} {:<16}",
        "Metric", "Base(ns)", "Now(ns)", "Delta", "Pct%", "Status", "LinuxRef"
    );
    println!("{}", "-".repeat(104));
    for r in rows {
        println!(
            "{:<36} {:>9.2} {:>9.2} {:>+9.2} {:>+7.1}% {:>9} {:<16}",
            r.name,
            r.prev_baseline_ns,
            r.live_p50_ns,
            r.delta_ns,
            r.delta_pct,
            r.verdict,
            r.ref_label
        );
    }
    let improved = rows.iter().filter(|r| r.verdict == "IMPROVED").count();
    let regressed = rows.iter().filter(|r| r.verdict == "REGRESSED").count();
    let neutral = rows.len() - improved - regressed;
    println!("Diff summary: {improved} improved, {neutral} neutral, {regressed} regressed");

    println!("\nStruct & Binary Diff:");
    for f in footprints {
        let prev = prev_footprints
            .and_then(|list| list.iter().find(|p| p.name == f.name))
            .map(|p| p.actual_bytes);
        let delta_s = prev.map_or_else(
            || "new".to_owned(),
            |p| format!("{:+} B", f.actual_bytes as isize - p as isize),
        );
        println!(
            "  {:<24} {:>6} B (align {:>2} B)  diff={}",
            f.name, f.actual_bytes, f.actual_align, delta_s
        );
    }
    for b in binaries {
        let prev = prev_binaries
            .and_then(|list| list.iter().find(|p| p.name == b.name))
            .map(|p| p.recorded_bytes)
            .filter(|&v| v > 0);
        match b.actual_bytes {
            Some(sz) => {
                let delta_s = prev.map_or_else(
                    || "first".to_owned(),
                    |p| format!("{:+} B", sz as isize - p as isize),
                );
                println!(
                    "  {:<24} {:>6} B / ceiling {} B  diff={}",
                    b.name, sz, b.max_bytes, delta_s
                );
            }
            None => println!("  {:<24} not built (ceiling {} B)", b.name, b.max_bytes),
        }
    }
}
