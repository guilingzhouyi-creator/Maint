#[allow(dead_code)]
#[path = "support/common.rs"]
mod common;

use common::BenchRunner;
use maint_core::config::load_json_with_local_overlay;
use maint_core::redaction::{anomaly_signature, redact_text};
use maint_core::store::RollingStore;
use serde_json::{json, Value};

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
        let store_path = td.path().join("trend-bench.jsonl");
        let seed_rows: Vec<Value> = (0..3072usize)
            .map(|i| {
                json!({
                    "ts": "2026-12-01T03:00:00Z",
                    "seq": i,
                    "usedGb": 15.4,
                    "commitPct": 38.2,
                    "copyHitPct": 99.1,
                })
            })
            .collect();
        let store = RollingStore::<Value>::new(&store_path, 3072);
        let _ = store.write_capped(&seed_rows);
        let next_row = json!({
            "ts": "2026-12-01T03:05:00Z",
            "seq": 3073,
            "usedGb": 15.5,
            "commitPct": 38.4,
            "copyHitPct": 99.0,
        });
        runner.run("rolling_store_3072_append_capped", 2, 12, || {
            let _ = store.write_capped(&seed_rows);
            store.append_capped(&next_row).unwrap_or(0)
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
}
