//! Migrated external unit/contract tests for `maint-data` (zero `#[cfg(test)]` in `src/`).

mod atomic_json {
    use maint_data::atomic_json::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleDoc {
        version: u32,
        label: String,
    }

    #[test]
    fn atomic_json_store_roundtrips_and_hashes() {
        let Ok(td) = tempfile::tempdir() else { return };
        let store = AtomicJsonStore::<SampleDoc>::new(td.path().join("doc.json"));
        assert!(store.load_optional().is_none());
        let doc = SampleDoc {
            version: 3,
            label: "v3-clean".to_owned(),
        };
        assert!(store.save(&doc).is_ok());
        assert_eq!(store.load().ok(), Some(doc));
        let h = store.sha256_hex();
        assert!(h.is_ok_and(|s| s.len() == 64));
    }
}

mod boot_snapshots {
    use maint_data::boot_snapshots::*;
    use serde_json::json;

    #[test]
    fn boot_snapshots_merge_backfills_fields_and_preserves_peak_envelopes() {
        let Ok(td) = tempfile::tempdir() else { return };
        let p = td.path().join("boot-snapshots.jsonl");
        let early_sparse = json!({
            "bootTimeUtc": "2026-12-01T01:02:46Z",
            "capturedAt": "2026-12-01T01:04:00Z",
            "uptimeHours": 0.02,
            "coreBootPrivGb": 1.05,
            "earlyAppPrivGb": 0.04,
            "usedGb": 0.0
        });
        let spike_frame = json!({
            "bootTimeUtc": "2026-12-01T01:02:45Z",
            "capturedAt": "2026-12-01T01:08:00Z",
            "uptimeHours": 0.09,
            "usedGb": 11.8,
            "commitPct": 34.5,
            "standbyGb": 7.2,
            "earlyAppPrivGb": 2.4,
            "peakUsedGb": 11.8,
            "peakCommitPct": 34.5,
            "startupOffenders": ["MsMpEng#120(25s):850M"],
            "hiberbootEnabled": 0,
            "sysMainState": "Running/Automatic"
        });
        assert!(save_boot_snapshot_entry(&p, Some(&early_sparse), 10, 30).is_ok());
        let r2 = save_boot_snapshot_entry(&p, Some(&spike_frame), 10, 30);
        assert!(r2.is_ok_and(|res| res.changed && res.rows == 1));
        let bytes_after_merge = std::fs::read(&p).ok();
        let replay_later = save_boot_snapshot_entry(&p, Some(&spike_frame), 10, 30);
        assert!(replay_later.is_ok_and(|res| !res.changed && res.rows == 1));
        let replay_earlier = save_boot_snapshot_entry(&p, Some(&early_sparse), 10, 30);
        assert!(replay_earlier.is_ok_and(|res| !res.changed && res.rows == 1));
        assert_eq!(std::fs::read(&p).ok(), bytes_after_merge);
        let parsed_line: Option<serde_json::Value> = std::fs::read_to_string(&p)
            .ok()
            .and_then(|s| s.lines().next().and_then(|l| serde_json::from_str(l).ok()));
        assert_eq!(
            parsed_line
                .as_ref()
                .and_then(|v| v.get("bootSamplesCount"))
                .and_then(serde_json::Value::as_u64),
            Some(2)
        );
        assert_eq!(
            parsed_line
                .as_ref()
                .and_then(|v| v.get("lastSampleAt"))
                .and_then(serde_json::Value::as_str),
            Some("2026-12-01T01:08:00Z")
        );
    }
}

mod catalog {
    use maint_core::OutPaths;
    use maint_data::catalog::*;
    use std::collections::HashSet;
    use std::path::Path;

    #[test]
    fn dataset_catalog_ids_are_unique_and_bounded() {
        let mut seen = HashSet::new();
        for c in DATASET_CATALOG {
            assert!(!c.id.is_empty());
            assert!(seen.insert(c.id), "duplicate dataset id: {}", c.id);
            assert!(c.max_budget_mb > 0, "dataset {} must have a budget", c.id);
            assert!(c.default_ttl_days > 0, "dataset {} must have a TTL", c.id);
        }
        assert!(find_dataset("governance.decisions").is_some());
        assert!(find_dataset("quarantine.plans").is_some());
    }

    #[test]
    fn audit_dataset_budgets_reports_over_budget_entries_readonly() {
        let Ok(td) = tempfile::tempdir() else { return };
        let logs = td.path().join("logs");
        assert!(std::fs::create_dir_all(&logs).is_ok());
        assert!(std::fs::write(logs.join("maintenance.jsonl"), b"{\"ok\":true}\n").is_ok());
        let rows = audit_dataset_budgets(td.path());
        assert_eq!(rows.len(), DATASET_CATALOG.len());
        let central = rows.iter().find(|r| r.id == "logs.central");
        assert!(central.is_some());
        if let Some(c) = central {
            assert_eq!(c.observed_bytes, 12);
            assert!(!c.over_budget);
        }
    }

    #[test]
    fn dataset_catalog_paths_align_1_to_1_with_out_and_home_paths() {
        let out_root = Path::new("out_root");
        let main_root = Path::new("main_root");
        let op = OutPaths::new(out_root);
        let hp = maint_core::HomePaths::new(main_root);

        let resolve_file = |id: &str| {
            find_dataset(id).map(|spec| {
                spec.resolve_dir(Some(main_root), out_root)
                    .join(spec.file_pattern)
            })
        };
        assert_eq!(resolve_file("logs.audit"), Some(op.audit_log()));
        assert_eq!(
            resolve_file("logs.boot_snapshots"),
            Some(op.boot_snapshots())
        );
        assert_eq!(
            resolve_file("governance.decisions"),
            Some(op.governance_decisions_jsonl())
        );
        assert_eq!(
            resolve_file("telemetry.push_events"),
            Some(op.telemetry_push_stream_jsonl())
        );
        assert_eq!(
            resolve_file("telemetry.push_dlq"),
            Some(op.analytics_dir().join("push-dlq.jsonl"))
        );
        assert_eq!(
            resolve_file("telemetry.history_metrics"),
            Some(op.history_metrics())
        );
        assert_eq!(
            resolve_file("state.dedup_edge_cache"),
            Some(op.dedup_edge_cache())
        );
        assert_eq!(
            resolve_file("sqlite.sessions_catalog"),
            Some(op.analytics_sessions_dir().join("sessions-catalog.sqlite*"))
        );
        assert_eq!(
            resolve_file("sqlite.usage_ledger"),
            Some(op.analytics_sessions_dir().join("usage-ledger.sqlite*"))
        );
        assert_eq!(
            resolve_file("deployments.ledger"),
            Some(hp.root().join("releases").join("deployments.jsonl"))
        );
        assert!(find_dataset("governance.profile").is_some());
        assert!(find_dataset("config.docs_contract").is_some());
        assert_eq!(DATASET_CATALOG.len(), 26);
    }

    #[test]
    fn quarantine_fifo_eviction_protects_active_rollback_window() {
        let Ok(td) = tempfile::tempdir() else { return };
        let q_dir = OutPaths::new(td.path()).quarantine_dir();
        let active_plan = q_dir.join("plan-active-recent");
        assert!(std::fs::create_dir_all(&active_plan).is_ok());
        assert!(std::fs::write(active_plan.join("payload.bin"), vec![0u8; 4096]).is_ok());

        // Even with a tight budget, a freshly created plan (<30m rollback window) is never planned for eviction.
        let plan = maint_data::plan_quarantine_fifo_eviction(
            td.path(),
            maint_core::UtcTimestamp::now(),
            7,
            128,
        );
        assert!(plan.actions.is_empty());

        // When simulated time advances past the 7d TTL, the same plan becomes eligible for eviction.
        let future = maint_core::UtcTimestamp::now() + maint_core::TimeDelta::days(10);
        let plan_aged = maint_data::plan_quarantine_fifo_eviction(td.path(), future, 7, 128);
        assert_eq!(plan_aged.actions.len(), 1);
        assert_eq!(plan_aged.actions[0].dataset_id, "quarantine.plans");
    }
}

mod lkg_ring {
    use maint_data::lkg_ring::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct CfgSnap {
        rev: u32,
    }

    #[test]
    fn snapshot_ring_rotates_and_recovers_previous_generation_on_corruption() {
        let Ok(td) = tempfile::tempdir() else { return };
        let ring = SnapshotRingStore::<CfgSnap>::for_out_dir(td.path(), "policy", 3);
        assert!(ring.commit(&CfgSnap { rev: 1 }).is_ok());
        assert!(ring.commit(&CfgSnap { rev: 2 }).is_ok());
        assert_eq!(ring.load_latest_valid(), Some(CfgSnap { rev: 2 }));

        // Corrupt primary generation -> seamlessly falls back to prev1 (rev 1)
        assert!(std::fs::write(ring.latest_path(), b"{broken-json").is_ok());
        assert_eq!(ring.load_latest_valid(), Some(CfgSnap { rev: 1 }));
    }
}

mod upcast {
    use maint_data::upcast::*;
    use serde_json::{Value, json};

    #[test]
    fn upcaster_chain_evolves_v1_to_v3_deterministically_on_read() {
        let mut chain = UpcasterChain::new();
        assert!(
            chain
                .register(FnUpcaster::new("audit_record", 1, 2, |mut v| {
                    if let Some(obj) = v.as_object_mut() {
                        let legacy = obj
                            .remove("drive")
                            .unwrap_or_else(|| Value::String("C:".to_owned()));
                        obj.insert("volume".to_owned(), legacy);
                    }
                    Ok(v)
                }))
                .is_ok()
        );
        assert!(
            chain
                .register(FnUpcaster::new("audit_record", 2, 3, |mut v| {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert("schemaTag".to_owned(), Value::String("v3".to_owned()));
                    }
                    Ok(v)
                }))
                .is_ok()
        );

        let v1 = VersionedEnvelope::new(1, "audit_record", json!({"drive": "R:", "ok": true}));
        let out = chain.upcast_to(v1, 3);
        assert!(out.is_ok());
        if let Ok(res) = out {
            assert_eq!(res.original_version, 1);
            assert_eq!(res.steps_applied, 2);
            assert_eq!(res.envelope.schema_version, 3);
            assert_eq!(res.envelope.payload["volume"], "R:");
            assert_eq!(res.envelope.payload["schemaTag"], "v3");
            assert!(res.envelope.payload.get("drive").is_none());
        }

        // Already at v3 -> idempotent 0-hop pass.
        let v3 = VersionedEnvelope::new(3, "audit_record", json!({"volume": "C:"}));
        let noop = chain.upcast_latest(v3);
        assert_eq!(noop.ok().map(|r| r.steps_applied), Some(0));
    }

    #[test]
    fn upcaster_chain_rejects_downgrades_gaps_and_duplicates() {
        let mut chain = UpcasterChain::new();
        assert!(chain.register(FnUpcaster::new("x", 2, 2, Ok)).is_err());
        assert!(chain.register(FnUpcaster::new("x", 1, 2, Ok)).is_ok());
        assert!(chain.register(FnUpcaster::new("x", 1, 3, Ok)).is_err());

        // Downgrade rejected.
        assert!(
            chain
                .upcast_to(VersionedEnvelope::new(3, "x", json!({})), 2)
                .is_err()
        );
        // Missing hop v2 -> v3 rejected.
        assert!(
            chain
                .upcast_to(VersionedEnvelope::new(1, "x", json!({})), 3)
                .is_err()
        );
    }
}
