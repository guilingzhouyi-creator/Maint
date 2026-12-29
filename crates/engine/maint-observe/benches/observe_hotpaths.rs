#[allow(dead_code)]
#[path = "../../../../benches/support/bench_harness.rs"]
mod common;

use common::BenchRunner;
use maint_core::config::WorkspaceAliasCfg;
use maint_core::{TimeDelta, UtcTimestamp};
use maint_data::save_boot_snapshot_entry;
use maint_observe::memory_file_cache::build_maint_memory_file_cache_report;
use maint_observe::scan_zones::build_usn_dirty_zone_mask;
use maint_sessions::core::{
    ExtractArtifactsInput, WorkspaceNormCfg, extract_engineering_artifacts, redact_secret_text,
    strip_boilerplate,
};
use maint_sessions::usage_ledger::{
    IngestStats, build_token_analytics, ingest_usage_csv, open_ledger,
};
use serde_json::{Value, json};
use std::fmt::Write as _;

fn main() {
    let mut runner = BenchRunner::new("maint-observe");

    let now = UtcTimestamp::now();
    #[cfg(windows)]
    {
        use maint_core::config::ScanZoneCfg;
        use maint_observe::scan_zones::{
            ScanZone, ZoneAuditCacheEntry, ZoneProbeInput, select_interleaved_zones,
        };
        use std::collections::BTreeMap;
        let zone_cfg = ScanZoneCfg::default();
        let mut zone_cache: BTreeMap<String, ZoneAuditCacheEntry> = BTreeMap::new();
        for (i, z) in ScanZone::all().into_iter().enumerate() {
            let age_h = if i == 1 { 15 } else { 1 };
            zone_cache.insert(
                z.as_str().to_owned(),
                ZoneAuditCacheEntry {
                    scanned_utc: (now - TimeDelta::hours(age_h)).to_rfc3339(),
                    duration_ms: 420,
                    system_free_gb: Some(120.0),
                    dev_free_gb: Some(300.0),
                    ..Default::default()
                },
            );
        }
        let mut cursor = 0usize;
        runner.run_batched("scan_zone_select_interleaved", 10, 40, 100, || {
            let sel = select_interleaved_zones(
                &zone_cache,
                &mut cursor,
                &ZoneProbeInput {
                    cfg: &zone_cfg,
                    now_utc: now,
                    system_free_gb: 120.0,
                    dev_free_gb: Some(300.0),
                    force_all: false,
                    emergency: false,
                    defer_heavy: false,
                    has_dev_drive: true,
                    system_usn_head: None,
                },
            );
            sel.scan_zones.len() + sel.cached_zones.len()
        });
    }

    let dirty_msg = "<system-reminder>internal context block</system-reminder><USER_REQUEST>Audit CON-PORT-04 in `crates/maint-cli/src/main.rs` token=secret_abcdef1234567890</USER_REQUEST>";
    let assistant_msg = "## Architecture Summary\nUpdated `crates/engine/maint-observe/src/scan_zones.rs` and validated `CON-DISK-01` plus `PdhSampler`.";
    let norm_cfg = WorkspaceNormCfg {
        aliases: vec![WorkspaceAliasCfg {
            from: "c:/legacy/repo".to_owned(),
            to: "d:/src/maint".to_owned(),
        }],
        code_roots: vec![r"D:\src".to_owned()],
        extra_roots: Vec::new(),
        ..Default::default()
    };
    runner.run_batched("sessions_extract_artifacts", 5, 30, 10, || {
        let cleaned = strip_boilerplate(dirty_msg);
        let redacted = redact_secret_text(&cleaned, 400, true);
        let art = extract_engineering_artifacts(&ExtractArtifactsInput {
            aliases: &norm_cfg.aliases,
            user_msgs: &[redacted],
            assistant_msgs: &[assistant_msg.to_owned()],
            commands: &["cargo test --workspace".to_owned()],
            raw_paths: &[r"D:\src\Maint\crates\engine\maint-observe\src\scan_zones.rs".to_owned()],
            workspace: r"D:\src\Maint",
            title: "Zoned interleaved scan optimization",
            errors: &[],
            noise_keywords: &[],
        });
        art.signal_score
    });

    if let Ok(td) = tempfile::tempdir() {
        let out_dir = td.path().join("out");
        let main_dir = td.path().join("home");
        let rep_dir = out_dir.join("reports");
        let log_dir = out_dir.join("logs");
        let cfg_dir = main_dir.join("config");
        let _ = std::fs::create_dir_all(&rep_dir);
        let _ = std::fs::create_dir_all(&log_dir);
        let _ = std::fs::create_dir_all(&cfg_dir);
        let _ = std::fs::write(cfg_dir.join("policy.json"), "{}\n");

        let mut trend_buf = String::with_capacity(3072 * 240);
        let base_dt = now - TimeDelta::hours(256);
        for i in 0..3072usize {
            let ts = (base_dt + TimeDelta::minutes((i as i64) * 5)).to_iso_z();
            let line = json!({
                "ts": ts,
                "reason": "scheduled",
                "usedGb": 15.0 + ((i % 20) as f64) * 0.1,
                "freeGb": 16.0,
                "commitPct": 38.0 + ((i % 10) as f64) * 0.4,
                "standbyGb": 15.2,
                "freeZeroGb": 1.1,
                "compMb": 180,
                "pagesInSec": 12.5,
                "copyActive": true,
                "copyOpsSec": 48.0,
                "copyHitPct": 98.4,
                "copyHitDeltaPct": 98.4,
                "copyBootPct": 97.5,
                "softHitPct": 99.1,
                "regime": "HEALTHY_WARM",
                "top3": ["Code#1:820M", "maintd-user#2:45M"]
            });
            let _ = writeln!(trend_buf, "{line}");
        }
        let _ = std::fs::write(rep_dir.join("runtime-trend.jsonl"), trend_buf);

        runner.run("memory_file_cache_3072_report_build", 2, 10, || {
            build_maint_memory_file_cache_report(&out_dir, &main_dir, 48, None)
                .map(|r| r.analytics.summary.window_samples)
                .unwrap_or(0)
        });

        let mut logs_buf = String::with_capacity(1000 * 220);
        for i in 0..1000usize {
            let ts = (now - TimeDelta::seconds((i as i64) * 30)).to_iso_z();
            let lvl = match i % 10 {
                0 => "ERROR",
                1..=3 => "WARN",
                _ => "INFO",
            };
            let comp = match i % 4 {
                0 => "audit",
                1 => "governor",
                2 => "autogc",
                _ => "proxy",
            };
            let row = json!({
                "ts": ts,
                "level": lvl,
                "component": comp,
                "event": format!("{comp}_tick_{}", i % 12),
                "message": format!("processed item={} bytes={} path=C:\\Temp\\job_{}.tmp", i, i * 4096, i % 16),
                "opId": format!("op-{:04}", i % 40),
                "traceId": format!("tr-{:04}", i % 20),
            });
            let _ = writeln!(logs_buf, "{row}");
        }
        let _ = std::fs::write(log_dir.join("maint-events.jsonl"), logs_buf);
        let log_opts = maint_observe::logs::LogFilterOpts {
            hours: 24,
            include_external: false,
            ..Default::default()
        };
        runner.run("log_analytics_1k_lines", 2, 15, || {
            maint_observe::logs::get_maint_log_analytics(Some(&out_dir), &main_dir, &log_opts)
                .map(|r| r.unique_clusters_count + r.warn_error_count)
                .unwrap_or(0)
        });

        let mut gc_buf = String::with_capacity(512 * 240);
        for i in 0..512usize {
            let ts = (now - TimeDelta::hours((i as i64) / 8)).to_iso_z();
            let drv = if i % 2 == 0 { "C:" } else { "R:" };
            let cat = match i % 5 {
                0 => "cargo_build",
                1 => "browser_cache",
                2 => "temp_aged",
                3 => "sessions_wof",
                _ => "pip_cache",
            };
            let row = json!({
                "eventId": format!("gc-evt-{i:04}"),
                "ts": ts,
                "source": "autogc",
                "opId": format!("gc-op-{i:04}"),
                "mode": "apply",
                "byVolumeMib": { drv: 48.5 + (i % 30) as f64 },
                "byCategoryMib": { cat: 48.5 + (i % 30) as f64 },
                "diskReclaimedMib": 48.5 + (i % 30) as f64,
                "memReclaimedMib": 120.0,
                "vramReclaimedMib": 0.0,
                "items": [{
                    "category": cat,
                    "volumeId": drv,
                    "mib": 48.5 + (i % 30) as f64,
                    "target": format!("{drv}\\cache\\{cat}_{}", i % 8),
                }]
            });
            let _ = writeln!(gc_buf, "{row}");
        }
        let _ = std::fs::write(
            maint_observe::storage_reclaim::reclaim_ledger_path(&out_dir),
            gc_buf,
        );
        runner.run("storage_reclaim_analytics_512_events", 2, 15, || {
            maint_observe::storage_reclaim::get_maint_storage_reclaim_analytics(
                &out_dir, &main_dir, 20,
            )
            .map(|r| r.summary.total_events + r.by_category.len())
            .unwrap_or(0)
        });

        let boot_path = log_dir.join("boot-snapshots.jsonl");
        let mut seed_boots = String::new();
        for d in 0..20i64 {
            let boot_ts = (now - TimeDelta::days(d)).to_iso_z();
            let row = json!({
                "bootTimeUtc": boot_ts,
                "capturedAt": boot_ts,
                "uptimeHours": 0.08,
                "usedGb": 15.1,
                "commitPct": 37.5,
                "standbyGb": 14.0,
                "compressedMb": 140.0,
                "peakBootCpuPct": 11.2,
                "peakHandleCount": 130000,
                "startupOffenders": ["MsMpEng#900(600s):980M"]
            });
            let _ = writeln!(seed_boots, "{row}");
        }
        let _ = std::fs::write(&boot_path, seed_boots);
        let merge_entry = json!({
            "bootTimeUtc": now.to_iso_z(),
            "capturedAt": (now + TimeDelta::minutes(4)).to_iso_z(),
            "uptimeHours": 0.09,
            "usedGb": 15.8,
            "commitPct": 39.2,
            "standbyGb": 15.4,
            "compressedMb": 165.0,
            "peakBootCpuPct": 14.8,
            "peakHandleCount": 138500,
            "startupOffenders": ["MsMpEng#900(600s):1020M", "Code#220(25s):450M"]
        });
        runner.run("boot_snapshot_envelope_merge", 2, 15, || {
            save_boot_snapshot_entry(&boot_path, Some(&merge_entry), 90, 60)
                .map(|r| r.rows)
                .unwrap_or(0)
        });
    }

    if let Ok(td) = tempfile::tempdir() {
        let mut csv_buf = String::from(
            "ts,source,agent,model,provider,session,input_tokens,output_tokens,cache_write_tokens,cache_read_tokens,reasoning_tokens,cost_usd,credits,duration_ms,ttft_ms,status\n",
        );
        for i in 0..1000usize {
            let _ = writeln!(
                csv_buf,
                "2026-12-01T02:{:02}:{:02}Z,magpie,antigravity,claude-sonnet-4,anthropic,sess-{},{},320,0,4800,0,0.012,0.0,850,180,200",
                (i / 60) % 60,
                i % 60,
                i % 25,
                1200 + (i % 500)
            );
        }
        let db_path = td.path().join("bench-ledger.sqlite");
        if let Ok(con) = open_ledger(&db_path) {
            let _ = ingest_usage_csv(&con, &csv_buf);
            runner.run("usage_ledger_query_analytics_1k", 2, 15, || {
                build_token_analytics(
                    &con,
                    td.path(),
                    IngestStats {
                        total_csv_rows: 1000,
                        inserted_rows: 0,
                        window: Some("bench".to_owned()),
                    },
                    None,
                )
                .map(|r| r.report.by_agent.len())
                .unwrap_or(0)
            });

            runner.run("usage_ledger_idempotent_reingest_1k", 2, 10, || {
                let st: Value = json!(ingest_usage_csv(&con, &csv_buf).ok());
                st.get("totalCsvRows").and_then(Value::as_u64).unwrap_or(0)
            });
        }
    }

    let sample_dirty: Vec<String> = (0..100usize)
        .map(|i| match i % 6 {
            0 => format!(r"C:\Users\dev\AppData\Local\Temp\pkg_{i}"),
            1 => format!(r"R:\.cargo\registry\src\crate_{i}"),
            2 => format!(r"C:\Users\dev\.codex\sessions\s_{i}"),
            3 => format!(r"C:\Users\dev\AppData\Local\NuGet\v3-cache\n_{i}"),
            4 => format!(r"C:\Users\dev\AppData\Local\JetBrains\CLion_{i}"),
            _ => format!(r"C:\Users\dev\.bun\install\cache\b_{i}"),
        })
        .collect();
    let dirty_pol = maint_core::config::Policy::default();
    runner.run_batched("usn_dirty_zone_mask_ac_100", 10, 40, 200, || {
        build_usn_dirty_zone_mask(&sample_dirty, &dirty_pol)
    });

    if let Ok(td) = tempfile::tempdir() {
        let out_dir = td.path().join("out");
        let main_dir = td.path().join("home");
        let _ = std::fs::create_dir_all(main_dir.join("config"));
        let _ = std::fs::create_dir_all(out_dir.join("reports"));
        let _ = std::fs::create_dir_all(out_dir.join("logs"));
        let _ = std::fs::create_dir_all(out_dir.join("state"));
        let _ = std::fs::write(main_dir.join("config").join("policy.json"), "{}\n");
        let q = maint_observe::telemetry_digest::DigestWindowQuery::default();
        runner.run("telemetry_digest_report_and_wire_std", 2, 15, || {
            maint_observe::telemetry_digest::build_telemetry_digest_report(
                &out_dir, &main_dir, &q, None, false,
            )
            .map(|b| {
                let om = maint_observe::telemetry_digest::render_openmetrics_1_0(&b.digest);
                let otlp = maint_observe::telemetry_digest::build_otlp_metrics_json(&b.digest);
                om.len() + otlp.to_string().len()
            })
            .unwrap_or(0)
        });

        let td_cfg = maint_core::config::TelemetryDigestCfg::default();
        runner.run("open_bus_discovery_and_mcp_ro", 3, 20, || {
            let disc = maint_observe::telemetry_digest::build_open_bus_discovery_payload(
                &main_dir,
                &out_dir,
                &td_cfg,
                Some("http://127.0.0.1:0"),
                None,
            );
            let tools = maint_protocol::project_open_bus_tools_cached();
            disc.to_string().len() + tools.to_string().len()
        });
    }

    let sample_findings: Vec<maint_observe::json_extract::AuditFinding> = (0..512usize)
        .map(|i| maint_observe::json_extract::AuditFinding {
            id: format!("C{i:03}"),
            name: format!("Item {i}"),
            path: format!(r"C:\Temp\item_{i}"),
            bytes: (i as u64 + 1) * 4096,
            gb: 0.0,
            mb: 0.01,
            approval: "是".to_owned(),
            elevate: i % 5 == 0,
            cleanable: i % 2 == 0,
            running_lock: i % 7 == 0,
            note: String::new(),
        })
        .collect();
    runner.run_batched("audit_finding_soa_projection_512", 5, 30, 20, || {
        let soa =
            maint_observe::json_extract::AuditFindingTableSoA::from_findings(&sample_findings);
        soa.sum_cleanable_bytes() as usize
    });

    runner.run("audit_finding_arena_soa_2048", 5, 30, || {
        let mut arena = maint_observe::json_extract::AuditFindingArena::with_capacity(2048);
        for i in 0..2048usize {
            let id = match i & 3 {
                0 => "A1",
                1 => "A2",
                2 => "B1",
                _ => "C1",
            };
            let name = match i & 3 {
                0 => "OS Temp",
                1 => "Browser Cache",
                2 => "Build Artifacts",
                _ => "Log Archive",
            };
            arena.push(
                id,
                name,
                "vfs://workspace/cache/entry.bin",
                (i as u64 + 1) * 4096,
                "否",
                i % 5 == 0,
                i % 2 == 0,
                i % 7 == 0,
                "",
            );
        }
        arena.sum_cleanable_bytes() as usize ^ arena.cleanable_count()
    });
}
