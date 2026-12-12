#[allow(dead_code)]
#[path = "../../maint-core/benches/support/common.rs"]
mod common;

use chrono::{Duration, Utc};
use common::BenchRunner;
use maint_analytics::logs::save_maint_boot_snapshot_entry;
use maint_analytics::memcache::build_maint_mem_cache_report;
use maint_analytics::scan_zones::{
    build_usn_dirty_zone_mask, select_interleaved_zones, ScanZone, ZoneAuditCacheEntry,
    ZoneProbeInput,
};
use maint_core::config::{ScanZoneCfg, WorkspaceAliasCfg};
use maint_sessions::core::{
    extract_engineering_artifacts, redact_secret_text, strip_boilerplate, ExtractArtifactsInput,
    WorkspaceNormCfg,
};
use maint_sessions::usage_ledger::{
    build_token_analytics, ingest_magpie_csv, open_ledger, IngestStats,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;

fn main() {
    let mut runner = BenchRunner::new("maint-analytics");

    let now = Utc::now();
    let zone_cfg = ScanZoneCfg::default();
    let mut zone_cache: BTreeMap<String, ZoneAuditCacheEntry> = BTreeMap::new();
    for (i, z) in ScanZone::all().into_iter().enumerate() {
        let age_h = if i == 1 { 15 } else { 1 };
        zone_cache.insert(
            z.as_str().to_owned(),
            ZoneAuditCacheEntry {
                scanned_utc: (now - Duration::hours(age_h)).to_rfc3339(),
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

    let dirty_msg = "<system-reminder>internal context block</system-reminder><USER_REQUEST>Audit CON-PORT-04 in `crates/maint-cli/src/main.rs` token=secret_abcdef1234567890</USER_REQUEST>";
    let assistant_msg = "## Architecture Summary\nUpdated `crates/maint-analytics/src/scan_zones.rs` and validated `CON-DISK-01` plus `PdhSampler`.";
    let norm_cfg = WorkspaceNormCfg {
        aliases: vec![WorkspaceAliasCfg {
            from: "c:/legacy/repo".to_owned(),
            to: "r:/code/pc-maintenance-rs".to_owned(),
        }],
        code_roots: vec![r"R:\CODE".to_owned()],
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
            raw_paths: &[
                r"R:\CODE\pc-maintenance-rs\crates\maint-analytics\src\scan_zones.rs".to_owned(),
            ],
            workspace: r"R:\CODE\pc-maintenance-rs",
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
        let base_dt = now - Duration::hours(256);
        for i in 0..3072usize {
            let ts = (base_dt + Duration::minutes((i as i64) * 5)).format("%Y-%m-%dT%H:%M:%SZ");
            let line = json!({
                "ts": ts.to_string(),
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

        runner.run("memcache_3072_report_build", 2, 10, || {
            build_maint_mem_cache_report(&out_dir, &main_dir, 48, None)
                .map(|r| r.analytics.summary.window_samples)
                .unwrap_or(0)
        });

        let boot_path = log_dir.join("boot-snapshots.jsonl");
        let mut seed_boots = String::new();
        for d in 0..20i64 {
            let boot_ts = (now - Duration::days(d)).format("%Y-%m-%dT%H:%M:%SZ");
            let row = json!({
                "bootTimeUtc": boot_ts.to_string(),
                "capturedAt": boot_ts.to_string(),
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
            "bootTimeUtc": now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "capturedAt": (now + Duration::minutes(4)).format("%Y-%m-%dT%H:%M:%SZ").to_string(),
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
            save_maint_boot_snapshot_entry(&boot_path, Some(&merge_entry), 90, 60)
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
            let _ = ingest_magpie_csv(&con, &csv_buf);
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
                let st: Value = json!(ingest_magpie_csv(&con, &csv_buf).ok());
                st.get("totalCsvRows").and_then(Value::as_u64).unwrap_or(0)
            });
        }
    }

    if let Ok(td) = tempfile::tempdir() {
        let pol = maint_core::config::Policy::default();
        for i in 0..120usize {
            let p = td.path().join(format!("blob_{i:03}.bin"));
            let tag = (i % 30) as u8;
            let mut data = vec![tag; 70 * 1024];
            data[35_000] = (i % 40) as u8;
            let _ = std::fs::write(&p, data);
        }
        let opts_blake3 = maint_analytics::dedup::DedupOpts {
            root: td.path().to_path_buf(),
            min_kb: 64,
            refs_clone: false,
            dry_run: true,
            ignore_hw_guard: false,
            cache_dir: None,
            ..Default::default()
        };
        runner.run("dedup_120_files_blake3", 2, 10, || {
            maint_analytics::dedup::run_dedup(&pol, &opts_blake3)
                .map(|r| r.duplicate_files)
                .unwrap_or(0)
        });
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

    runner.run_batched("mded05_edge_cache_lookup", 10, 40, 200, || {
        use maint_analytics::dedup::{EdgeCacheIndex, EdgeCacheRecord};
        let entry_count = 40_000usize;
        let queries = 128usize;
        let mut records = Vec::with_capacity(entry_count);
        for i in 0..entry_count {
            let mut key = [0u8; 16];
            key[..8].copy_from_slice(&(i as u64).to_be_bytes());
            records.push(EdgeCacheRecord {
                path_hash128: key,
                len: 4096 + i as u64,
                mtime_ft: 100,
                edge_blake3: [0xABu8; 32],
            });
        }
        let idx = EdgeCacheIndex::from_records(records);
        let mut hits = 0usize;
        for q in 0..queries {
            let mut needle = [0u8; 16];
            needle[..8].copy_from_slice(&(((q * 7919) % entry_count) as u64).to_be_bytes());
            if idx.lookup(needle).is_some() {
                hits += 1;
            }
        }
        hits
    });

    if let Ok(td) = tempfile::tempdir() {
        let tgt = td.path().join("target");
        let prof = tgt.join("x86_64-pc-windows-msvc").join("debug");
        let _ = std::fs::create_dir_all(prof.join(".fingerprint"));
        let _ = std::fs::create_dir_all(prof.join("deps"));
        let _ = std::fs::create_dir_all(prof.join("incremental"));
        for i in 0..40usize {
            let hash = format!("{i:016x}");
            let _ = std::fs::create_dir_all(
                prof.join(".fingerprint")
                    .join(format!("crate_{i:02}-{hash}")),
            );
            let _ = std::fs::write(
                prof.join("deps")
                    .join(format!("libcrate_{i:02}-{hash}.rlib")),
                vec![0x11u8; 4096],
            );
        }
        let pol = maint_core::config::Policy::default();
        let prune_opts = maint_analytics::autogc::cargo_pruner::NativeCargoPruneOpts {
            cap_mb: 1024,
            max_age_days: 14,
            force_age_prune: true,
            preserve_binaries: true,
            keep_incremental_sessions: 2,
            dry_run: true,
        };
        runner.run("native_cargo_pruner_fingerprint_graph", 3, 15, || {
            maint_analytics::autogc::cargo_pruner::prune_cargo_target_native(&pol, &tgt, prune_opts)
                .map(|r| r.protected_hashes + r.pruned_entries)
                .unwrap_or(0)
        });
    }

    if let Ok(td) = tempfile::tempdir() {
        let out_dir = td.path().join("out");
        let main_dir = td.path().join("home");
        let _ = std::fs::create_dir_all(main_dir.join("config"));
        let _ = std::fs::create_dir_all(out_dir.join("reports"));
        let _ = std::fs::create_dir_all(out_dir.join("logs"));
        let _ = std::fs::create_dir_all(out_dir.join("state"));
        let _ = std::fs::write(main_dir.join("config").join("policy.json"), "{}\n");
        let q = maint_analytics::telemetry_digest::DigestWindowQuery::default();
        runner.run("telemetry_digest_report_and_wire_std", 2, 15, || {
            maint_analytics::telemetry_digest::build_telemetry_digest_report(
                &out_dir, &main_dir, &q, None, false,
            )
            .map(|b| {
                let om = maint_analytics::telemetry_digest::render_openmetrics_1_0(&b.digest);
                let otlp = maint_analytics::telemetry_digest::build_otlp_metrics_json(&b.digest);
                om.len() + otlp.to_string().len()
            })
            .unwrap_or(0)
        });

        let td_cfg = maint_core::config::TelemetryDigestCfg::default();
        let mcp_ro_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        });
        runner.run("open_bus_discovery_and_mcp_ro", 3, 20, || {
            let disc = maint_analytics::telemetry_digest::build_open_bus_discovery_payload(
                &main_dir,
                &out_dir,
                &td_cfg,
                Some("http://127.0.0.1:0"),
                None,
            );
            let (_st, resp, _) =
                maint_analytics::telemetry_digest::push_bus::dispatch_open_bus_mcp_in_dirs(
                    main_dir.clone(),
                    out_dir.clone(),
                    &td_cfg,
                    &mcp_ro_req,
                    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                );
            disc.to_string().len() + resp.to_string().len()
        });
    }

    let sample_findings: Vec<maint_analytics::shared::AuditFinding> = (0..512usize)
        .map(|i| maint_analytics::shared::AuditFinding {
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
        let soa = maint_analytics::shared::AuditFindingTableSoA::from_findings(&sample_findings);
        soa.sum_cleanable_bytes() as usize
    });
}
