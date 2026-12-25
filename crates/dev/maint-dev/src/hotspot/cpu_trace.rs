//! Unified CPU hotspot parser supporting Chrome Trace JSON (`trace-chrome`), `wperf --json`, and `samply` `.json.gz`.

use flate2::read::GzDecoder;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct CpuHotspotOpts {
    pub trace_chrome: Option<PathBuf>,
    pub wperf_json: Option<PathBuf>,
    pub samply_gz: Option<PathBuf>,
    pub samply_syms: Option<PathBuf>,
    pub top_n: usize,
}

impl Default for CpuHotspotOpts {
    fn default() -> Self {
        Self {
            trace_chrome: None,
            wperf_json: None,
            samply_gz: None,
            samply_syms: None,
            top_n: 20,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CpuSpanRow {
    pub name: String,
    pub category: String,
    pub count: u64,
    pub total_us: u64,
    pub max_us: u64,
    pub mean_us: f64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CpuHotspotReport {
    pub ok: bool,
    pub schema: u32,
    pub source: String,
    pub total_samples_or_spans: u64,
    pub top_hotspots: Vec<CpuSpanRow>,
}

pub fn parse_chrome_trace_json(raw: &str, top_n: usize) -> anyhow::Result<(u64, Vec<CpuSpanRow>)> {
    let val: Value = serde_json::from_str(raw)?;
    let events = val
        .get("traceEvents")
        // INTEROP_EXTERNAL: Chrome Trace Event format uses `traceEvents` (camelCase) or `trace_events`.
        .or_else(|| val.get("trace_events"))
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("missing `traceEvents` array"))?;

    let mut agg: HashMap<(String, String), (u64, u64, u64)> = HashMap::new();
    let mut total_spans = 0u64;
    for ev in events {
        let ph = ev.get("ph").and_then(Value::as_str).unwrap_or("");
        if ph != "X" {
            continue;
        }
        let name = ev.get("name").and_then(Value::as_str).unwrap_or("<anon>");
        let cat = ev.get("cat").and_then(Value::as_str).unwrap_or("default");
        let dur = ev.get("dur").and_then(Value::as_u64).unwrap_or(0);
        let entry = agg
            .entry((name.to_owned(), cat.to_owned()))
            .or_insert((0, 0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(dur);
        entry.2 = entry.2.max(dur);
        total_spans = total_spans.saturating_add(1);
    }

    let mut rows: Vec<CpuSpanRow> = agg
        .into_iter()
        .map(|((name, category), (count, total_us, max_us))| CpuSpanRow {
            name,
            category,
            count,
            total_us,
            max_us,
            mean_us: if count > 0 {
                (total_us as f64) / (count as f64)
            } else {
                0.0
            },
        })
        .collect();
    rows.sort_by(|a, b| {
        b.total_us
            .cmp(&a.total_us)
            .then_with(|| b.count.cmp(&a.count))
    });
    rows.truncate(top_n);
    Ok((total_spans, rows))
}

pub fn parse_wperf_report_json(raw: &str, top_n: usize) -> anyhow::Result<(u64, Vec<CpuSpanRow>)> {
    let val: Value = serde_json::from_str(raw)?;
    const WPERF_SHAPE_ERR: &str =
        "unrecognized wperf JSON shape (expected `samples`/`functions`/`rows`)";
    let items = val
        .get("samples")
        // INTEROP_EXTERNAL: 0cch/wperf JSON report schema uses `samples`, `functions`, or `rows` across modes.
        .or_else(|| val.get("functions"))
        // INTEROP_EXTERNAL: 0cch/wperf JSON report schema uses `samples`, `functions`, or `rows` across modes.
        .or_else(|| val.get("rows"))
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!(WPERF_SHAPE_ERR))?;
    let mut total = 0u64;
    let mut rows = Vec::new();
    for item in items {
        let name = item
            .get("symbol")
            // INTEROP_EXTERNAL: 0cch/wperf JSON rows store name under `symbol`, `function`, or `name`.
            .or_else(|| item.get("function"))
            // INTEROP_EXTERNAL: 0cch/wperf JSON rows store name under `symbol`, `function`, or `name`.
            .or_else(|| item.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("<unknown>")
            .to_owned();
        let cat = item
            .get("module")
            .and_then(Value::as_str)
            .unwrap_or("wperf")
            .to_owned();
        let count = item
            .get("samples")
            // INTEROP_EXTERNAL: 0cch/wperf JSON rows use `samples`, `selfSamples`, or `count`.
            .or_else(|| item.get("selfSamples"))
            // INTEROP_EXTERNAL: 0cch/wperf JSON rows use `samples`, `selfSamples`, or `count`.
            .or_else(|| item.get("count"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total_us = item.get("selfUs").and_then(Value::as_u64).unwrap_or(count);
        total = total.saturating_add(count);
        rows.push(CpuSpanRow {
            name,
            category: cat,
            count,
            total_us,
            max_us: total_us,
            mean_us: if count > 0 {
                (total_us as f64) / (count as f64)
            } else {
                0.0
            },
        });
    }
    rows.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.total_us.cmp(&a.total_us))
    });
    rows.truncate(top_n);
    Ok((total, rows))
}

pub fn parse_samply_profile_gz(
    gz_path: &Path,
    top_n: usize,
) -> anyhow::Result<(u64, Vec<CpuSpanRow>)> {
    let file = File::open(gz_path)?;
    let mut gz = GzDecoder::new(file);
    let mut raw = String::new();
    gz.read_to_string(&mut raw)?;
    let doc: Value = serde_json::from_str(&raw)?;

    let mut counts: HashMap<String, u64> = HashMap::new();
    let mut total = 0u64;
    if let Some(threads) = doc.get("threads").and_then(Value::as_array) {
        for th in threads {
            let Some(strings) = th.get("stringArray").and_then(Value::as_array) else {
                continue;
            };
            let Some(func_tbl) = th.get("funcTable") else {
                continue;
            };
            let Some(func_names) = func_tbl.get("name").and_then(Value::as_array) else {
                continue;
            };
            let Some(frame_tbl) = th.get("frameTable") else {
                continue;
            };
            let Some(frame_funcs) = frame_tbl.get("func").and_then(Value::as_array) else {
                continue;
            };
            let Some(stack_tbl) = th.get("stackTable") else {
                continue;
            };
            let Some(stack_frames) = stack_tbl.get("frame").and_then(Value::as_array) else {
                continue;
            };
            let Some(samples) = th
                .get("samples")
                .and_then(|s| s.get("stack"))
                .and_then(Value::as_array)
            else {
                continue;
            };
            for st in samples {
                let Some(stack_idx) = st.as_u64() else {
                    continue;
                };
                total = total.saturating_add(1);
                let frame_idx = stack_frames
                    .get(stack_idx as usize)
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let func_idx = frame_funcs
                    .get(frame_idx as usize)
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let str_idx = func_names
                    .get(func_idx as usize)
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let sym = strings
                    .get(str_idx as usize)
                    .and_then(Value::as_str)
                    .unwrap_or("<unknown>")
                    .to_owned();
                *counts.entry(sym).or_insert(0) += 1;
            }
        }
    }

    let mut rows: Vec<CpuSpanRow> = counts
        .into_iter()
        .map(|(name, count)| CpuSpanRow {
            name,
            category: "samply".to_owned(),
            count,
            total_us: count * 1000,
            max_us: 1000,
            mean_us: 1000.0,
        })
        .collect();
    rows.sort_by_key(|a| std::cmp::Reverse(a.count));
    rows.truncate(top_n);
    Ok((total, rows))
}

pub fn run_hotspot_cpu(opts: &CpuHotspotOpts) -> anyhow::Result<CpuHotspotReport> {
    if let Some(ref trace) = opts.trace_chrome {
        let raw = fs::read_to_string(trace)?;
        let (total, top_hotspots) = parse_chrome_trace_json(&raw, opts.top_n)?;
        return Ok(CpuHotspotReport {
            ok: true,
            schema: 1,
            source: "trace-chrome".to_owned(),
            total_samples_or_spans: total,
            top_hotspots,
        });
    }
    if let Some(ref wperf) = opts.wperf_json {
        let raw = fs::read_to_string(wperf)?;
        let (total, top_hotspots) = parse_wperf_report_json(&raw, opts.top_n)?;
        return Ok(CpuHotspotReport {
            ok: true,
            schema: 1,
            source: "wperf".to_owned(),
            total_samples_or_spans: total,
            top_hotspots,
        });
    }
    if let Some(ref gz) = opts.samply_gz {
        let _ = &opts.samply_syms;
        let (total, top_hotspots) = parse_samply_profile_gz(gz, opts.top_n)?;
        return Ok(CpuHotspotReport {
            ok: true,
            schema: 1,
            source: "samply".to_owned(),
            total_samples_or_spans: total,
            top_hotspots,
        });
    }
    anyhow::bail!("pass one of `--trace <file>`, `--wperf <file>`, or `--samply <profile.json.gz>`")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chrome_trace_and_wperf_json() {
        let trace = r#"{"traceEvents":[{"name":"audit.run","cat":"analytics","ph":"X","ts":10,"dur":1200,"pid":1,"tid":1},{"name":"audit.run","cat":"analytics","ph":"X","ts":20,"dur":800,"pid":1,"tid":1}]}"#;
        let parsed_trace = parse_chrome_trace_json(trace, 5);
        assert!(parsed_trace.is_ok(), "expected valid chrome trace");
        let Ok((total, rows)) = parsed_trace else {
            return;
        };
        assert_eq!(total, 2);
        assert_eq!(rows[0].total_us, 2000);
        assert_eq!(rows[0].count, 2);

        let wperf = r#"{"samples":[{"symbol":"hot::scan","module":"maint.exe","samples":42}]}"#;
        let parsed_wperf = parse_wperf_report_json(wperf, 5);
        assert!(parsed_wperf.is_ok(), "expected valid wperf json");
        let Ok((wt, wrows)) = parsed_wperf else {
            return;
        };
        assert_eq!(wt, 42);
        assert_eq!(wrows[0].name, "hot::scan");
    }
}
