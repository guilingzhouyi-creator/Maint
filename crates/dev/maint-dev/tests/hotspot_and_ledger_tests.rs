//! External unit tests migrated from `maint-dev/src/hotspot/*` and `audit_ledger.rs`.

use maint_core::RollingStore;
use maint_dev::audit_ledger::{
    AuditLedgerEntryV1, SccacheSnapshot, StatsOpts, analyze_local_ledger,
    collect_release_corpus_summary, ledger_path, parse_sccache_stats_text,
    record_ledger_entry_best_effort, run_stats_report,
};
use maint_dev::hotspot::alloc_dhat::{parse_bench_alloc_jsonl, parse_dhat_v2_json};
use maint_dev::hotspot::cpu_trace::{parse_chrome_trace_json, parse_wperf_report_json};
use maint_dev::hotspot::timings::parse_cargo_timings_ndjson;
use std::fs;

#[test]
fn parses_dhat_v2_and_bench_alloc_jsonl() {
    let dhat_json = r#"{"dhatFileVersion":2,"cmd":"maint audit","ftbl":["[root]","foo::bar"],"pps":[{"tb":4096,"tbk":16,"mb":1024,"mbk":4,"fs":[1]}]}"#;
    let parsed = parse_dhat_v2_json(dhat_json, 5);
    assert!(parsed.is_ok(), "expected valid dhat json");
    let Ok((cmd, tb, tbk, sites)) = parsed else {
        return;
    };
    assert_eq!(cmd.as_deref(), Some("maint audit"));
    assert_eq!(tb, 4096);
    assert_eq!(tbk, 16);
    assert_eq!(sites[0].bytes_per_block, 256);

    let bench_lines = "{\"suite\":\"maint-core\",\"name\":\"hot_a\",\"p50Us\":12.5,\"allocsPerIter\":3.0,\"allocBytesPerIter\":512.0}\n";
    let rows = parse_bench_alloc_jsonl(bench_lines, 5);
    assert_eq!(rows[0].alloc_bytes_per_iter, 512.0);
}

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

#[test]
fn parses_cargo_timing_info_ndjson() {
    let ndjson = r#"{"reason":"timing-info","package_id":"path+file:///D:/src/Maint/crates/engine/maint-observe#3.20.0","target":{"name":"maint_observe"},"mode":"build","duration":4.25,"rmeta_time":1.5}"#;
    let rep = parse_cargo_timings_ndjson(ndjson, 5);
    assert_eq!(rep.unit_count, 1);
    assert_eq!(rep.slowest_units[0].target_name, "maint_observe");
    assert_eq!(rep.slowest_units[0].duration_sec, 4.25);
}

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
