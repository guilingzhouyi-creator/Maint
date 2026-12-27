//! DHAT v2 `dhat-heap.json` & `BenchRunner` allocation-per-iteration hotspot normalizer.

use crate::hidden_command;
use maint_core::TempStageDir;
use maint_ops::deploy::resolve_repo_root;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AllocSiteHotspot {
    pub total_bytes: u64,
    pub total_blocks: u64,
    pub max_bytes: u64,
    pub max_blocks: u64,
    pub bytes_per_block: u64,
    pub top_frames: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BenchAllocRow {
    pub suite: String,
    pub name: String,
    pub p50_us: f64,
    pub allocs_per_iter: f64,
    pub alloc_bytes_per_iter: f64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AllocHotspotReport {
    pub ok: bool,
    pub schema: u32,
    pub cmd: Option<String>,
    pub total_allocated_bytes: u64,
    pub total_allocated_blocks: u64,
    pub top_dhat_sites: Vec<AllocSiteHotspot>,
    pub top_bench_allocs: Vec<BenchAllocRow>,
}

pub fn parse_dhat_v2_json(
    raw: &str,
    top_n: usize,
) -> anyhow::Result<(Option<String>, u64, u64, Vec<AllocSiteHotspot>)> {
    let doc: Value = serde_json::from_str(raw)?;
    let cmd = doc.get("cmd").and_then(Value::as_str).map(str::to_owned);
    let ftbl: Vec<String> = doc
        .get("ftbl")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|v| v.as_str().unwrap_or("<unknown>").to_owned())
                .collect()
        })
        .unwrap_or_default();

    let mut total_bytes = 0u64;
    let mut total_blocks = 0u64;
    let mut sites = Vec::new();
    if let Some(pps) = doc.get("pps").and_then(Value::as_array) {
        for pp in pps {
            let tb = pp.get("tb").and_then(Value::as_u64).unwrap_or(0);
            let tbk = pp.get("tbk").and_then(Value::as_u64).unwrap_or(0);
            let mb = pp.get("mb").and_then(Value::as_u64).unwrap_or(0);
            let mbk = pp.get("mbk").and_then(Value::as_u64).unwrap_or(0);
            total_bytes = total_bytes.saturating_add(tb);
            total_blocks = total_blocks.saturating_add(tbk);
            let frames = pp
                .get("fs")
                .and_then(Value::as_array)
                .map(|fs| {
                    fs.iter()
                        .filter_map(|idx| idx.as_u64().and_then(|u| ftbl.get(u as usize)))
                        .take(8)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            sites.push(AllocSiteHotspot {
                total_bytes: tb,
                total_blocks: tbk,
                max_bytes: mb,
                max_blocks: mbk,
                bytes_per_block: tb.checked_div(tbk).unwrap_or(0),
                top_frames: frames,
            });
        }
    }
    sites.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| b.total_blocks.cmp(&a.total_blocks))
    });
    sites.truncate(top_n);
    Ok((cmd, total_bytes, total_blocks, sites))
}

#[must_use]
pub fn parse_bench_alloc_jsonl(raw: &str, top_n: usize) -> Vec<BenchAllocRow> {
    let mut rows = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(name) = v.get("name").and_then(Value::as_str) else {
            continue;
        };
        let suite = v
            .get("suite")
            .and_then(Value::as_str)
            .unwrap_or("bench")
            .to_owned();
        let p50_us = v.get("p50Us").and_then(Value::as_f64).unwrap_or(0.0);
        let allocs_per_iter = v
            .get("allocsPerIter")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let alloc_bytes_per_iter = v
            .get("allocBytesPerIter")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        rows.push(BenchAllocRow {
            suite,
            name: name.to_owned(),
            p50_us,
            allocs_per_iter,
            alloc_bytes_per_iter,
        });
    }
    rows.sort_by(|a, b| {
        b.alloc_bytes_per_iter
            .total_cmp(&a.alloc_bytes_per_iter)
            .then_with(|| b.allocs_per_iter.total_cmp(&a.allocs_per_iter))
    });
    rows.truncate(top_n);
    rows
}

pub fn run_hotspot_alloc(
    input_dhat: Option<&Path>,
    bench_json: Option<&Path>,
    run_cli_args: &[String],
    top_n: usize,
) -> anyhow::Result<AllocHotspotReport> {
    let td = TempStageDir::create("maint-hotspot-alloc")?;
    let dhat_path = if !run_cli_args.is_empty() {
        let root = resolve_repo_root()?;
        let generated = td.path().join("dhat-heap.json");
        let out = hidden_command("cargo")
            .current_dir(&root)
            .env("MAINT_DHAT_OUT", &generated)
            .args([
                "run",
                "--locked",
                "--profile",
                "size-audit",
                "-p",
                "maint-prof",
                "--bin",
                "maint-prof",
                "--",
            ])
            .args(run_cli_args)
            .output()?;
        if !out.status.success() {
            anyhow::bail!(
                "dhat-heap profiling run failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Some(generated)
    } else {
        input_dhat.map(Path::to_path_buf)
    };

    let mut cmd = None;
    let mut total_allocated_bytes = 0u64;
    let mut total_allocated_blocks = 0u64;
    let mut top_dhat_sites = Vec::new();
    if let Some(ref p) = dhat_path {
        let raw = fs::read_to_string(p)?;
        let (c, tb, tbk, sites) = parse_dhat_v2_json(&raw, top_n)?;
        cmd = c;
        total_allocated_bytes = tb;
        total_allocated_blocks = tbk;
        top_dhat_sites = sites;
    }

    let top_bench_allocs = if let Some(bp) = bench_json {
        let raw = fs::read_to_string(bp)?;
        parse_bench_alloc_jsonl(&raw, top_n)
    } else {
        Vec::new()
    };

    Ok(AllocHotspotReport {
        ok: true,
        schema: 1,
        cmd,
        total_allocated_bytes,
        total_allocated_blocks,
        top_dhat_sites,
        top_bench_allocs,
    })
}
