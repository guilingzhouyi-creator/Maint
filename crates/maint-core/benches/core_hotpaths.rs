#[allow(dead_code)]
#[path = "support/common.rs"]
mod common;

use common::BenchRunner;
use maint_core::config::load_json_with_local_overlay;
use maint_core::redaction::{anomaly_signature, redact_text};
use maint_core::store::RollingStore;
use serde_json::json;

fn main() {
    let mut runner = BenchRunner::new("maint-core");

    let sample_logs = [
        "https://alice:s3cr3t_token@example.com/api?token=abcd1234efgh5678 Bearer tok_live_9876543210",
        "WARN [audit] api_key=sk-proj-1234567890abcdef123456 user=dev status=ok",
        "GET http://127.0.0.1:3435/health?sig=mysignaturevalue99 ok 2ms",
        "Normal diagnostic line without secrets: usedGb=15.4 standbyGb=15.69 commitPct=38.2",
    ];
    runner.run_batched("redact_text_mixed_4_lines", 5, 30, 50, || {
        let mut out_len = 0usize;
        for line in &sample_logs {
            out_len += redact_text(line).len();
        }
        out_len
    });

    let anomaly_rows: Vec<String> = (0..1000usize)
        .map(|i| {
            format!(
                r#"{{"ts":"2026-12-01T03:{:02}:{:02}Z","level":"WARN","component":"runtime-governor","event":"runtime_mem_spike","pid":{},"message":"infPid={} privMb={:.1} vramAllocMb=2284.4 vramResMb=2706 usedGb=23.39 freeGb=8.41 commitPct=81.9 pagesInSec=4706.2 copyHitPct=100"}}"#,
                (i / 60) % 60,
                i % 60,
                1000 + i,
                4000 + (i % 7),
                2000.0 + ((i % 25) as f64) * 10.5
            )
        })
        .collect();
    runner.run("anomaly_signature_1k_lines", 3, 25, || {
        let mut total = 0usize;
        for row in &anomaly_rows {
            total += anomaly_signature(row).len();
        }
        total
    });

    if let Ok(td) = tempfile::tempdir() {
        #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
        struct TrendRowBench {
            ts: String,
            seq: usize,
            #[serde(rename = "usedGb")]
            used_gb: f64,
            #[serde(rename = "commitPct")]
            commit_pct: f64,
            #[serde(rename = "copyHitPct")]
            copy_hit_pct: f64,
        }
        let store_path = td.path().join("trend-bench.jsonl");
        let seed_rows: Vec<TrendRowBench> = (0..3072usize)
            .map(|i| TrendRowBench {
                ts: "2026-12-01T03:00:00Z".to_owned(),
                seq: i,
                used_gb: 15.4,
                commit_pct: 38.2,
                copy_hit_pct: 99.1,
            })
            .collect();
        let store = RollingStore::<TrendRowBench>::new(&store_path, 3072);
        let _ = store.write_capped(&seed_rows);
        let next_row = TrendRowBench {
            ts: "2026-12-01T03:05:00Z".to_owned(),
            seq: 3073,
            used_gb: 15.5,
            commit_pct: 38.4,
            copy_hit_pct: 99.0,
        };
        runner.run("rolling_store_3072_append_capped", 2, 12, || {
            let _ = store.write_capped(&seed_rows);
            store.append_capped(&next_row).unwrap_or(0)
        });
        runner.run("rolling_store_3072_read_tail_64", 3, 25, || {
            store.read_tail(64).len()
        });
    }

    if let Ok(td) = tempfile::tempdir() {
        let base = td.path().join("policy.json");
        let local = td.path().join("policy.local.json");
        let base_json = serde_json::to_string(&json!({
            "version": "2.0",
            "system_drive": "C:",
            "thresholds": { "m1_healthy_gb": 100.0, "m1_full_gb": 80.0 },
            "daemon_schedule": { "poll_active_sec": 3, "poll_idle_sec": 9, "trend_max_rows": 3072 },
            "scan_zones": { "interleaved_enabled": true, "os_temp_ttl_hours": 6.0 }
        }))
        .unwrap_or_default();
        let local_json = serde_json::to_string(&json!({
            "dev_drive_root": "R:\\",
            "thresholds": { "m1_full_gb": 75.0 },
            "daemon_schedule": { "governor_idle_sec": 600 }
        }))
        .unwrap_or_default();
        let _ = std::fs::write(&base, base_json);
        let _ = std::fs::write(&local, local_json);
        runner.run_batched("policy_overlay_deep_merge", 5, 30, 10, || {
            load_json_with_local_overlay(&base)
                .map(|v| v.as_object().map_or(0, serde_json::Map::len))
                .unwrap_or(0)
        });
    }

    let prefixes: Vec<String> = (0..32)
        .map(|i| format!(r"C:\ProtectedRoot\SubFolder_{i}\Data"))
        .chain([
            r"R:\CODE".to_owned(),
            r"C:\Maintenance".to_owned(),
            r"%LOCALAPPDATA%\Packages".to_owned(),
        ])
        .collect();
    let pol = maint_core::config::Policy {
        protected_prefixes: prefixes,
        ..Default::default()
    };
    let probe_paths: Vec<std::path::PathBuf> = (0..1000)
        .map(|i| {
            if i % 4 == 0 {
                std::path::PathBuf::from(format!(r"R:\CODE\proj_{i}\src\lib.rs"))
            } else {
                std::path::PathBuf::from(format!(r"R:\cargo-build\{i:02}\artifact\debug\a.obj"))
            }
        })
        .collect();
    runner.run("prefix_trie_1k_probes", 5, 30, || {
        let mut hits = 0usize;
        for p in &probe_paths {
            if pol.is_protected_path(p) {
                hits += 1;
            }
        }
        hits
    });

    let path_pool = maint_core::global_path_vec_pool();
    runner.run_batched("object_pool_path_vec_acquire_drop", 10, 50, 100, || {
        let mut g = path_pool.acquire();
        g.push(std::path::PathBuf::from(r"R:\cargo-build\47"));
        g.len()
    });

    let url_corpus = [
        "http://127.0.0.1:8329/health",
        "https://localhost:8443/v1/telemetry/snapshot",
        "http://[::1]:34020/mcp",
        "socks5://127.0.0.1:1080",
        "http://localhost.evil.com:8080/bypass",
        "https://api.github.com/repos/org/maint",
    ];
    runner.run_batched("net_url_loopback_parse_1k", 5, 30, 166, || {
        let mut ok = 0usize;
        for u in &url_corpus {
            if maint_core::net_url::parse_loopback_url_host_port(u, true).is_some() {
                ok += 1;
            }
            if maint_core::net_url::parse_http_url(u, true, true).is_ok() {
                ok += 1;
            }
        }
        ok
    });

    runner.run("mcp_contract_project_tools", 5, 30, || {
        let std_tools = maint_core::project_mcp_tools(maint_core::McpToolProjection::Stdio {
            is_core_profile: false,
            expose_mutations: true,
            expose_extensions: true,
            default_dry_run: false,
            summary_only_plans: false,
            inspect_targets: &["capabilities", "telemetry_discovery", "daemons"],
        });
        let ro_tools =
            maint_core::project_mcp_tools(maint_core::McpToolProjection::OpenBusReadOnly);
        std_tools.as_array().map_or(0, Vec::len) + ro_tools.as_array().map_or(0, Vec::len)
    });

    runner.run("ndjson_stream_sink_256_frames", 3, 25, || {
        use maint_core::{NdjsonWriterSink, StreamFrameKind, StreamSink};
        let buf: Vec<u8> = Vec::with_capacity(64 * 1024);
        let mut sink = NdjsonWriterSink::new(buf, "bench-stream-01");
        let payload = json!({
            "zone": "dev_drive",
            "path": r"C:\Users\dev\.cargo\registry\src\crate.rs",
            "bytes": 1048576,
            "note": "Bearer sk-test-1234567890abcdef123456"
        });
        for _ in 0..256 {
            let _ = sink.emit_frame_value(StreamFrameKind::Item, &payload);
        }
        sink.into_inner().map(|b| b.len()).unwrap_or(0)
    });

    if let Ok(td) = tempfile::tempdir() {
        let home = td.path().join("home");
        let cfg = home.join("config");
        let _ = std::fs::create_dir_all(&cfg);
        let _ = std::fs::write(cfg.join("policy.json"), "{}\n");
        let _ = std::fs::write(cfg.join("network.json"), "{}\n");
        let _ = std::fs::write(cfg.join("logging-policy.json"), "{}\n");
        let pool = maint_core::global_config_plane_pool();
        let _ = pool.snapshot_for(&home);
        runner.run_batched("config_plane_pool_hot_hit", 5, 30, 50, || {
            pool.snapshot_for(&home)
                .map(|s| s.policy.system_drive.len())
                .unwrap_or(0)
        });
    }
}
