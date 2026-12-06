pub mod audit;
pub mod audit_findings;
pub mod autogc;
pub mod charts;
pub mod clean;
pub mod clean_catalog;
pub mod compute_guard;
#[cfg(feature = "sqlite-sessions")]
pub mod context_telemetry;
pub mod dedup;
pub mod discovery;
pub mod gc;
pub mod governor;
pub mod logs;
pub mod memcache;
#[cfg(feature = "sqlite-sessions")]
pub mod plan_engine;
pub mod probe_engine;
pub mod scan_zones;
#[cfg(feature = "sqlite-sessions")]
pub mod sessions_antigravity;
#[cfg(feature = "sqlite-sessions")]
pub mod sessions_archive;
#[cfg(feature = "sqlite-sessions")]
pub mod sessions_catalog;
pub mod sessions_core;
#[cfg(feature = "sqlite-sessions")]
pub mod sessions_other;
#[cfg(feature = "sqlite-sessions")]
pub mod sessions_pipeline;
pub mod shared;
#[cfg(feature = "sqlite-sessions")]
pub mod sqlite_maint;
#[cfg(feature = "telemetry-digest")]
pub mod telemetry_digest;
#[cfg(feature = "sqlite-sessions")]
pub mod usage_ledger;
pub mod wsl_clean;

#[cfg(all(test, feature = "sqlite-sessions"))]
mod tests {
    use super::charts::{ascii_bar, ascii_line_chart, quantile, AsciiLineChartOpts};
    use super::gc::{gc_clean_category_name, gc_drive_key, write_maint_gc_event, GcLedgerEvent};
    use super::memcache::save_maint_runtime_trend_entry;
    use super::sessions_core::{
        extract_engineering_artifacts, normalize_to_repo_root_with, redact_secret_text,
        strip_boilerplate, ExtractArtifactsInput, WorkspaceNormCfg,
    };
    use super::usage_ledger::{build_token_analytics, ingest_magpie_csv, open_ledger, IngestStats};
    use maint_core::config::WorkspaceAliasCfg;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn quantile_and_ascii_charts_behave_deterministically() {
        assert_eq!(quantile(&[10.0, 20.0, 30.0, 40.0], 0.10), Some(13.0));
        assert_eq!(ascii_bar(50.0, 100.0, 10), "█████·····");
        let labels = vec!["10h".to_owned(), "11h".to_owned()];
        let vals = vec![50.0, 80.0];
        let lines = ascii_line_chart(&AsciiLineChartOpts {
            title: "TestChart",
            labels: &labels,
            values: &vals,
            unit: "%",
            min_val: 0.0,
            threshold_val: Some(70.0),
            threshold_label: "WARN",
            height: 5,
        });
        assert!(lines.len() >= 7);
        assert!(lines[0].contains("TestChart"));
    }

    #[test]
    fn session_extract_and_repo_normalization() {
        let dirty = "<system-reminder>ignore</system-reminder><USER_REQUEST>Fix CON-PORT-04 in `scripts/ps1/audit-all.ps1` with token=supersecret123456</USER_REQUEST>";
        let cleaned = strip_boilerplate(dirty);
        assert!(!cleaned.contains("ignore"));
        assert!(cleaned.contains("CON-PORT-04"));
        let redacted = redact_secret_text(&cleaned, 400, true);
        assert!(!redacted.contains("supersecret123456"));
        let norm_cfg = WorkspaceNormCfg {
            aliases: vec![WorkspaceAliasCfg {
                from: "c:/legacy_ws/extensions/webgames".to_owned(),
                to: "R:/Workspaces/extensions/WebGames".to_owned(),
            }],
            code_roots: vec![r"R:\Workspaces".to_owned()],
            extra_roots: Vec::new(),
        };
        assert_eq!(
            normalize_to_repo_root_with(r"C:\legacy_ws\extensions\WebGames\src", &norm_cfg),
            r"r:\Workspaces\extensions\WebGames"
        );
        assert_eq!(
            normalize_to_repo_root_with(r"R:\Workspaces\demo-app\src\main.rs", &norm_cfg),
            r"r:\Workspaces\demo-app"
        );
        let art = extract_engineering_artifacts(&ExtractArtifactsInput {
            aliases: &norm_cfg.aliases,
            user_msgs: &[redacted],
            assistant_msgs: &["## 架构结论\nFixed `WinDivert` bind inside `crates/maint-core/src/lib.rs` and `CON-PORT-04`.".to_owned()],
            commands: &[],
            raw_paths: &[],
            workspace: r"r:\Workspaces\extensions",
            title: "架构设计重构",
            errors: &[],
            noise_keywords: &[],
        });
        assert_eq!(art.kind_hint, "architecture");
        assert!(art.signal_score >= 40);
    }

    #[test]
    fn gc_classification_and_ledger_dedup() {
        assert_eq!(gc_drive_key(r"R:\cargo-build\foo", ""), "R");
        assert_eq!(gc_drive_key(r"F:\scratch\cache", ""), "F");
        assert_eq!(gc_drive_key(r"\\?\Z:\rustup\tmp", ""), "Z");
        assert_eq!(
            gc_clean_category_name("A1", r"C:\Temp\proc-macro-srv-1"),
            "ProcMacroSrv"
        );

        let dir = tempdir().ok();
        let Some(d) = dir else { return };
        let ev = GcLedgerEvent {
            event_id: "evt-1".to_owned(),
            ts: maint_core::now_iso_utc(),
            source: "clean".to_owned(),
            mode: "EXECUTE".to_owned(),
            op_id: "op-1".to_owned(),
            log_ref: r"logs\clean-20261130-000000Z.log".to_owned(),
            realm: "DISK".to_owned(),
            disk_reclaimed_mb: 128.5,
            ..Default::default()
        };
        let first = write_maint_gc_event(d.path(), d.path(), ev.clone()).ok();
        let dup = write_maint_gc_event(d.path(), d.path(), ev).ok();
        assert_eq!(first, Some(true));
        assert_eq!(dup, Some(false));
    }

    #[test]
    fn usage_ledger_sqlite_ingest_is_idempotent() {
        let dir = tempdir().ok();
        let Some(d) = dir else { return };
        let db_p = d.path().join("analytics").join("usage-ledger.sqlite");
        let Ok(con) = open_ledger(&db_p) else {
            return;
        };
        let csv = "time,source,agent,model,provider,session,input_tokens,output_tokens,cache_write_tokens,cache_read_tokens,reasoning_tokens,cost_usd,credits,duration_ms,ttft_ms,status,error\n\
                   2026-11-30T01:00:00Z,gateway,antigravity,claude-sonnet-4,anthropic,sess-1,1000,200,0,4000,0,0.012,0,350,120,200,\n";
        let s1 = ingest_magpie_csv(&con, csv).ok();
        let s2 = ingest_magpie_csv(&con, csv).ok();
        assert_eq!(s1.map(|s| s.inserted_rows), Some(1));
        assert_eq!(s2.map(|s| s.inserted_rows), Some(0));

        let built = build_token_analytics(
            &con,
            d.path(),
            IngestStats {
                total_csv_rows: 1,
                inserted_rows: 1,
                window: None,
            },
            Some(1796004000.0),
        );
        assert!(built.is_ok());
        assert!(d
            .path()
            .join("analytics")
            .join("sessions")
            .join("token-analytics-latest.json")
            .is_file());
    }

    #[test]
    fn runtime_trend_dedups_rapid_scheduled_samples() {
        let dir = tempdir().ok();
        let Some(d) = dir else { return };
        let tp = d.path().join("reports").join("runtime-trend.jsonl");
        let e1 = json!({"ts": "2026-11-30T01:00:00Z", "reason": "scheduled", "usedGb": 12.0});
        let e2 = json!({"ts": "2026-11-30T01:00:30Z", "reason": "scheduled", "usedGb": 12.1});
        let e3 = json!({"ts": "2026-11-30T01:05:00Z", "reason": "scheduled", "usedGb": 12.2});
        assert!(save_maint_runtime_trend_entry(&tp, &e1, 100, 120.0).is_ok());
        let r2 = save_maint_runtime_trend_entry(&tp, &e2, 100, 120.0).ok();
        assert_eq!(r2.as_ref().map(|r| r.deduped), Some(true));
        let r3 = save_maint_runtime_trend_entry(&tp, &e3, 100, 120.0).ok();
        assert_eq!(r3.as_ref().map(|r| r.rows), Some(2));
    }
}
