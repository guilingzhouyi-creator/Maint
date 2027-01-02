//! Migrated external unit/contract tests for `maint-observe` (zero `#[cfg(test)]` in `src/`).

#[cfg(all(windows, feature = "full-scanners"))]
mod audit_tests {
    use maint_core::sync::write_atomic_utf8;
    use maint_observe::audit::{
        AuditConstraintRow, classify_constraints, parse_schtasks_xml_highest,
        parse_wsl_audit_output, verify_docs_contract,
    };
    use serde_json::json;

    #[test]
    fn con_constraint_verdict_classification_respects_severity() {
        let pass_only = vec![AuditConstraintRow {
            id: "storage.system_volume_free".to_owned(),
            pass: true,
            sev: std::borrow::Cow::Borrowed("info"),
            tier: std::borrow::Cow::Borrowed("reversible_local"),
            detail: "ok".to_owned(),
        }];
        assert_eq!(classify_constraints(&pass_only), ("HEALTHY", 0));

        let med = vec![AuditConstraintRow {
            id: "memory.pool_and_commit".to_owned(),
            pass: false,
            sev: std::borrow::Cow::Borrowed("medium"),
            tier: std::borrow::Cow::Borrowed("elevated_batch"),
            detail: "warn".to_owned(),
        }];
        assert_eq!(classify_constraints(&med), ("ATTENTION", 10));

        let crit = vec![AuditConstraintRow {
            id: "network.proxy_supervision".to_owned(),
            pass: false,
            sev: std::borrow::Cow::Borrowed("critical"),
            tier: std::borrow::Cow::Borrowed("elevated_batch"),
            detail: "crit".to_owned(),
        }];
        assert_eq!(classify_constraints(&crit), ("BLOCKED", 10));
    }

    #[test]
    fn evaluate_catalog_tasks_health_flags_failed_stuck_and_overdue_tasks() {
        use maint_core::config::{ScheduledTaskTemplateSpec, TaskHealthPolicyCfg};
        use maint_win32::tasks::{ScheduledTaskInfo, TaskRunState};
        let now = maint_core::parse_rfc3339("2026-12-08T12:00:00Z")
            .unwrap_or_else(maint_core::UtcTimestamp::now);
        let templates = vec![
            ScheduledTaskTemplateSpec {
                id: "ok_task".to_owned(),
                task_path: r"\T-Ok".to_owned(),
                health_check: TaskHealthPolicyCfg {
                    enabled: true,
                    expected_max_interval_sec: 3600,
                    ..Default::default()
                },
                ..Default::default()
            },
            ScheduledTaskTemplateSpec {
                id: "fail_task".to_owned(),
                task_path: r"\T-Fail".to_owned(),
                health_check: TaskHealthPolicyCfg {
                    enabled: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            ScheduledTaskTemplateSpec {
                id: "stuck_task".to_owned(),
                task_path: r"\T-Stuck".to_owned(),
                health_check: TaskHealthPolicyCfg {
                    enabled: true,
                    max_running_sec: 300,
                    ..Default::default()
                },
                ..Default::default()
            },
        ];
        let live = vec![
            ScheduledTaskInfo {
                uri: r"\T-Ok".to_owned(),
                name: "T-Ok".to_owned(),
                enabled: true,
                highest_run_level: false,
                state: TaskRunState::Ready,
                last_run_time: Some("2026-12-08T11:30:00Z".to_owned()),
                next_run_time: None,
                last_task_result: Some(0),
                missed_runs: Some(0),
                exec_command: None,
                exec_arguments: None,
            },
            ScheduledTaskInfo {
                uri: r"\T-Fail".to_owned(),
                name: "T-Fail".to_owned(),
                enabled: true,
                highest_run_level: false,
                state: TaskRunState::Ready,
                last_run_time: Some("2026-12-08T11:45:00Z".to_owned()),
                next_run_time: None,
                last_task_result: Some(42),
                missed_runs: Some(0),
                exec_command: None,
                exec_arguments: None,
            },
            ScheduledTaskInfo {
                uri: r"\T-Stuck".to_owned(),
                name: "T-Stuck".to_owned(),
                enabled: true,
                highest_run_level: false,
                state: TaskRunState::Running,
                last_run_time: Some("2026-12-08T11:00:00Z".to_owned()),
                next_run_time: None,
                last_task_result: Some(0x0004_1301),
                missed_runs: Some(0),
                exec_command: None,
                exec_arguments: None,
            },
        ];

        let summary = maint_observe::audit::evaluate_catalog_tasks_health(&templates, &live, now);
        assert_eq!(summary.total_enabled_templates, 3);
        assert_eq!(summary.registered_count, 3);
        assert_eq!(summary.monitored_count, 3);
        assert_eq!(summary.unhealthy_count, 2);
        assert_eq!(summary.failed_tasks, vec![r"\T-Fail".to_owned()]);
        assert_eq!(summary.stuck_tasks, vec![r"\T-Stuck".to_owned()]);

        let opt_missing = ScheduledTaskTemplateSpec {
            id: "opt_third_party".to_owned(),
            task_path: r"\Maint-Ext\OptBot".to_owned(),
            optional: true,
            owner: "demo-bot".to_owned(),
            health_check: TaskHealthPolicyCfg {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let opt_sum = maint_observe::audit::evaluate_catalog_tasks_health(&[opt_missing], &[], now);
        assert_eq!(opt_sum.unhealthy_count, 0);
        assert_eq!(opt_sum.optional_unregistered_count, 1);
        assert!(opt_sum.items[0].healthy);
        assert!(opt_sum.items[0].optional);
    }

    #[test]
    fn docs_verify_flags_retired_port_and_file_uri_regressions() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let net_json = json!({
                "schema": 1,
                "ports": {
                    "retired": [{ "port": 34011, "was": "old proxy" }]
                }
            });
            let cfg_dir = dir.path().join("config");
            let _ = std::fs::create_dir_all(&cfg_dir);
            let _ = write_atomic_utf8(&cfg_dir.join("network.json"), &net_json.to_string());
            let _ = write_atomic_utf8(
                &dir.path().join("AGENTS.md"),
                "# Bad\n> 最后验证：2026-11-30\nListening on 127.0.0.1:34011 and file:///C:/bad TODO [broken](docs/missing.md) §H999\n",
            );
            let docs_dir = dir.path().join("docs");
            let _ = std::fs::create_dir_all(&docs_dir);
            let _ = write_atomic_utf8(
                &docs_dir.join("evolution-and-architecture.md"),
                "# History\n> 最后验证：2026-11-30\n| H1 | x | y | z |\n",
            );
            let res = verify_docs_contract(dir.path(), None);
            assert!(res.is_ok());
            if let Ok(rep) = res {
                let failed_names: Vec<&str> = rep
                    .checks
                    .iter()
                    .filter(|c| !c.ok)
                    .map(|c| c.check.as_str())
                    .collect();
                for req in [
                    "no_file_uri",
                    "retired_port_34011",
                    "no_placeholders",
                    "relative_links",
                    "history_anchors",
                ] {
                    assert!(
                        failed_names.contains(&req),
                        "expected {req} failure, got {failed_names:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn docs_verify_passes_clean_minimal_setup_docs() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let _ = write_atomic_utf8(&dir.path().join("Cargo.toml"), "[workspace]\n");
            let _ = write_atomic_utf8(&dir.path().join("ports.json"), r#"{"schema":3}"#);
            let _ = write_atomic_utf8(
                &dir.path().join("AGENTS.md"),
                "# Agents\n> 最后验证：2026-11-30\n- See [History](docs/evolution-and-architecture.md) §H1\n",
            );
            let docs_dir = dir.path().join("docs");
            let _ = std::fs::create_dir_all(&docs_dir);
            let _ = write_atomic_utf8(
                &docs_dir.join("01-ports.md"),
                "# Ports\n> 最后验证：2026-11-30\n| k | v |\n|---|---|\n| up | 8329 |\n",
            );
            let _ = write_atomic_utf8(
                &docs_dir.join("evolution-and-architecture.md"),
                "# History\n> 最后验证：2026-11-30\n| # | a | b | c |\n|---|---|---|---|\n| H1 | x | y | z |\n",
            );
            let res = verify_docs_contract(dir.path(), None);
            assert!(res.is_ok());
            if let Ok(rep) = res {
                assert_eq!(rep.failed_count, 0, "unexpected failures: {:?}", rep.checks);
            }
        }
    }

    #[cfg(feature = "dev-docs-hooks")]
    #[test]
    fn docs_verify_jargon_hook_flags_phase_markers() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let _ = write_atomic_utf8(&dir.path().join("Cargo.toml"), "[workspace]\n");
            let docs_dir = dir.path().join("docs");
            let _ = std::fs::create_dir_all(&docs_dir);
            let _ = write_atomic_utf8(
                &docs_dir.join("01-ports.md"),
                "# Ports\n> 最后验证：2026-12-06\n- Phase 2 update\n| k | v |\n|---|---|\n| up | 8329 |\n",
            );
            let bad_res = maint_observe::audit::verify_docs_contract_with_jargon(
                dir.path(),
                None,
                Some(&|txt: &str| {
                    if txt.contains("Phase 2") {
                        vec!["L3:Phase 2".to_owned()]
                    } else {
                        Vec::new()
                    }
                }),
            );
            assert!(bad_res.is_ok());
            if let Ok(rep) = bad_res {
                assert!(
                    rep.checks
                        .iter()
                        .any(|c| c.check == "no_internal_jargon" && !c.ok)
                );
            }
        }
    }

    #[test]
    fn wsl_audit_output_parser_handles_pipe_delimited_fields() {
        let sample = "\
    SECTION=M3\n\
    WSL_USED_GB=12G|WSL_SIZE_GB=1007G|WSL_AVAIL_GB=944G|WSL_USE_PCT=2%\n\
    SECTION=M4\n\
    DEV_BYTES=536870912\n\
    SECTION=M5\n\
    WSL_OC_BYTES=10485760|WSL_OC_EVENT=42\n\
    SECTION=B1\n\
    WT|feat-branch|2048|2026-12-01|0|yes|wt|/home/u/repo\n\
    SECTION=A10_WSL\n\
    WSL_VSC_OLD|/home/u/.vscode-server/bin|2|2097152\n";
        let snap = parse_wsl_audit_output(sample);
        assert!(snap.is_some());
        if let Some(s) = snap {
            assert_eq!(s.used_gb, 12.0);
            assert_eq!(s.dev_gb, 0.5);
            assert_eq!(s.oc_mb, Some(10.0));
            assert_eq!(s.oc_events, Some(42));
            assert_eq!(s.worktrees.len(), 1);
            assert_eq!(s.worktrees[0].merged, "yes");
            assert_eq!(s.vscode_server_old_mb, 2.0);
        }
    }

    #[test]
    fn schtasks_xml_highest_filters_microsoft_and_lua_tasks() {
        let xml = r#"
    <Tasks>
    <Task><RegistrationInfo><URI>\Microsoft\Windows\Defrag</URI></RegistrationInfo><Principals><Principal><RunLevel>HighestAvailable</RunLevel></Principal></Principals></Task>
    <Task><RegistrationInfo><URI>\UserLuaTask</URI></RegistrationInfo><Principals><Principal><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>
    <Task><RegistrationInfo><URI>\ProxyBridge-Supervisor</URI></RegistrationInfo><Principals><Principal><RunLevel>HighestAvailable</RunLevel></Principal></Principals></Task>
    </Tasks>"#;
        let found = parse_schtasks_xml_highest(xml);
        assert_eq!(found, vec!["ProxyBridge-Supervisor".to_owned()]);
    }

    #[test]
    fn triage_routes_memory_anomalies_to_live_memory_file_cache_report_with_detail() {
        let rows = vec![AuditConstraintRow {
            id: "memory.process_anomalies".to_owned(),
            pass: false,
            sev: std::borrow::Cow::Borrowed("medium"),
            tier: std::borrow::Cow::Borrowed("reversible_local"),
            detail: "Ghost=1[worker(17628:573.1 MiB/3.81x)], HandleLeak=0, Standby=16.1 GiB, ProcPriv=14.2 GiB".to_owned(),
        }];
        let acts = maint_observe::audit::triage::build_next_actions(&rows, &json!({}), "C:");
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0]["id"], "inspect.memory.process_anomalies");
        assert!(
            acts[0]["reason"]
                .as_str()
                .is_some_and(|s| s.contains("worker(17628:573.1 MiB/3.81x)"))
        );
        assert_eq!(acts[0]["cliArgs"][0], "report");
        assert_eq!(acts[0]["cliArgs"][1], "memory-file-cache");
    }

    #[test]
    fn discover_host_vhdx_footprints_includes_docker_and_wsl_disks() {
        let Ok(td) = tempfile::tempdir() else { return };
        let docker_vhdx = td.path().join(r"Docker\wsl\disk\docker_data.vhdx");
        let wsl_vhdx = td.path().join(r"wsl\Ubuntu\ext4.vhdx");
        if let Some(p) = docker_vhdx.parent() {
            assert!(std::fs::create_dir_all(p).is_ok());
        }
        if let Some(p) = wsl_vhdx.parent() {
            assert!(std::fs::create_dir_all(p).is_ok());
        }
        assert!(std::fs::write(&docker_vhdx, vec![0u8; 4096]).is_ok());
        assert!(std::fs::write(&wsl_vhdx, vec![0u8; 2048]).is_ok());
        let found = maint_observe::audit::net_sec::discover_host_vhdx_footprints(
            &td.path().to_string_lossy(),
        );
        let kinds: Vec<&str> = found
            .iter()
            .filter_map(|v| v.get("kind").and_then(serde_json::Value::as_str))
            .collect();
        assert!(kinds.contains(&"docker_desktop_data"));
        assert!(kinds.contains(&"wsl2"));
    }

    #[test]
    fn evaluate_network_constraints_flags_proxy_hygiene_even_when_neutral() {
        let skipped_dirty = json!({
            "skipped": true,
            "reason": "network_profile.enabled=false",
            "proxyHygiene": {
                "ok": false,
                "issues": ["orphan_cascade_state", "dead_env_proxy(HTTP_PROXY)"]
            }
        });
        let mut rows = Vec::new();
        maint_observe::audit::evaluator::evaluate_network_constraints(
            &skipped_dirty,
            |id, pass, _esc, detail| rows.push((id.to_owned(), pass, detail)),
        );
        let con4 = rows.iter().find(|r| r.0 == "network.proxy_supervision");
        assert!(con4.is_some());
        if let Some((_, pass, detail)) = con4 {
            assert!(
                !pass,
                "network.proxy_supervision must fail on dirty proxyHygiene"
            );
            assert!(detail.contains("orphan_cascade_state"));
        }

        let skipped_clean = json!({
            "skipped": true,
            "reason": "network_profile.enabled=false",
            "proxyHygiene": { "ok": true, "issues": [] }
        });
        let mut clean_rows = Vec::new();
        maint_observe::audit::evaluator::evaluate_network_constraints(
            &skipped_clean,
            |id, pass, _esc, detail| clean_rows.push((id.to_owned(), pass, detail)),
        );
        assert!(clean_rows.iter().all(|r| r.1));

        let quick_dirty = json!({
            "skipped": true,
            "quickHygieneOnly": true,
            "reason": "scope=Quick (proxyHygiene)",
            "proxyHygiene": {
                "ok": false,
                "issues": ["dead_env_proxy(HTTP_PROXY)"]
            }
        });
        let mut quick_rows = Vec::new();
        maint_observe::audit::evaluator::evaluate_network_constraints(
            &quick_dirty,
            |id, pass, _esc, detail| quick_rows.push((id.to_owned(), pass, detail)),
        );
        assert_eq!(quick_rows.len(), 1);
        assert_eq!(quick_rows[0].0, "network.proxy_supervision");
        assert!(!quick_rows[0].1);
        assert!(quick_rows[0].2.contains("scope=Quick"));

        let triage_rows = vec![AuditConstraintRow {
            id: "network.proxy_supervision".to_owned(),
            pass: false,
            tier: std::borrow::Cow::Borrowed("elevated_batch"),
            sev: std::borrow::Cow::Borrowed("critical"),
            detail: quick_rows[0].2.clone(),
        }];
        let actions =
            maint_observe::audit::triage::build_next_actions(&triage_rows, &json!({}), "C:");
        assert!(
            actions.iter().any(
                |a| a.get("id").and_then(serde_json::Value::as_str) == Some("doh.restore_full")
            )
        );
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod audit_evaluator {
    use maint_observe::audit::evaluator::evaluate_network_constraints;
    use serde_json::json;

    #[test]
    fn con_port_04_avoids_proxybridge_false_positive_and_surfaces_tz_conflict() {
        let eval_one = |nv: serde_json::Value| -> Vec<(String, bool, String)> {
            let mut rows: Vec<(String, bool, String)> = Vec::new();
            let mut emit = |id: &str, ok: bool, _t: Option<&str>, detail: String| {
                rows.push((id.to_owned(), ok, detail));
            };
            evaluate_network_constraints(&nv, &mut emit);
            rows
        };

        // Case 1: Generic proxy without ProxyBridge (`proxyBridgeExpected=false`) passes CON-PORT-04.
        let r1 = eval_one(json!({
            "proxyOnline": true,
            "proxyBridgeExpected": false,
            "supervisorMutexAlive": false,
            "winDivertRunning": false,
            "wildcardViolations": [],
            "proxyHygiene": { "ok": true, "issues": [] },
            "toolchainTzProbe": { "baselineOverrideActive": false, "conflictDetected": false }
        }));
        assert!(r1.iter().all(|(_, passed, _)| *passed));

        // Case 2: ProxyBridge expected (`proxyBridgeExpected=true`) with WinDivert down fails network.proxy_supervision.
        let r2 = eval_one(json!({
            "proxyOnline": true,
            "proxyBridgeExpected": true,
            "supervisorMutexAlive": false,
            "winDivertRunning": false,
            "wildcardViolations": [],
            "proxyHygiene": { "ok": true, "issues": [] }
        }));
        assert!(
            r2.iter()
                .any(|(id, passed, _)| id == "network.proxy_supervision" && !*passed)
        );

        // Case 3: Active TZ override conflict fails network.proxy_supervision even in Quick hygiene mode.
        let r3 = eval_one(json!({
            "quickHygieneOnly": true,
            "proxyHygiene": { "ok": true, "issues": [] },
            "toolchainTzProbe": {
                "baselineOverrideActive": true,
                "conflictDetected": true,
                "conflictReasons": ["hkcu_env_tz_conflict(Asia/Shanghai != America/New_York)"]
            }
        }));
        let c4 = r3
            .iter()
            .find(|(id, _, _)| id == "network.proxy_supervision");
        assert!(c4.is_some_and(|(_, passed, detail)| !*passed && detail.contains("tzConflict=")));
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod audit_report {
    use maint_core::logging::LogLevel;
    use maint_observe::audit::report::*;
    use serde_json::json;

    #[test]
    fn summarize_agent_sessions_strips_bloated_arrays_and_keeps_rollups() {
        let full = json!({
            "schemaVersion": 3,
            "generatedAt": "2026-12-08T00:00:00Z",
            "mode": "audit",
            "totals": { "physicalGb": 5.2, "safeReclaimMb": 120.0 },
            "memoryBridge": { "activeTotal": 100 },
            "tokenStats": { "allTime": { "requests": 500 } },
            "reclaimCandidates": [{ "path": "a" }, { "path": "b" }],
            "lzxPendingPaths": ["p1", "p2", "p3"],
            "candidates": { "gemini": { "heavy": [1, 2, 3] } }
        });
        let compact = summarize_agent_sessions_for_audit(Some(&full));
        assert!(compact.is_some());
        if let Some(c) = compact {
            assert!(c.get("totals").is_some());
            assert!(c.get("memoryBridge").is_some());
            assert!(c.get("tokenStats").is_some());
            assert_eq!(
                c.get("reclaimCandidatesCount").and_then(|v| v.as_u64()),
                Some(2)
            );
            assert_eq!(c.get("lzxPendingCount").and_then(|v| v.as_u64()), Some(3));
            assert!(c.get("reclaimCandidates").is_none());
            assert!(c.get("lzxPendingPaths").is_none());
            assert!(c.get("candidates").is_none());
        }
    }

    #[test]
    fn audit_done_log_level_treats_healthy_exit_10_as_info() {
        assert!(matches!(audit_done_log_level("HEALTHY", 0), LogLevel::Info));
        assert!(matches!(
            audit_done_log_level("HEALTHY", 10),
            LogLevel::Info
        ));
        assert!(matches!(
            audit_done_log_level("HEALTHY", 20),
            LogLevel::Warn
        ));
        assert!(matches!(
            audit_done_log_level("ATTENTION", 10),
            LogLevel::Warn
        ));
        assert!(matches!(
            audit_done_log_level("ACTION_REQUIRED", 20),
            LogLevel::Warn
        ));
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod audit_findings {
    use maint_core::FastHashSet;
    use maint_core::config::Policy;
    use maint_observe::audit_findings::*;
    use std::fs;

    #[test]
    fn orphan_app_detector_respects_safelist_and_installed_names() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let app = td.path().join("VendorFooBar");
        let ms_dir = td.path().join("MicrosoftEdge");
        assert!(fs::create_dir_all(&app).is_ok());
        assert!(fs::create_dir_all(&ms_dir).is_ok());
        let pol = Policy::default();
        let installed = vec!["7-zip".to_owned(), "firefox".to_owned()];

        assert!(!is_orphan_app_candidate(
            &pol,
            &ms_dir,
            "microsoftedge",
            &installed
        ));
        assert!(!is_orphan_app_candidate(
            &pol,
            &app,
            "vendorfoobar",
            &installed
        ));
        let installed_with = vec!["vendorfoobar".to_owned()];
        assert!(!is_orphan_app_candidate(
            &pol,
            &app,
            "vendorfoobar",
            &installed_with
        ));
    }

    #[test]
    fn dism_parser_preserves_backup_size_and_ignores_package_count() {
        let sample = "\
    Backups and Disabled Features : 1.24 GB
    Reclaimable Packages : 2
    Component Store Cleanup Recommended : Yes
    ";
        let (rec, hint) = parse_dism_component_store_recommendation(sample);
        assert!(rec);
        assert_eq!(hint.as_deref(), Some("1.24 GB"));
        assert!(parse_human_size_bytes(hint.as_deref().unwrap_or("")) > 1_000_000_000);
    }

    #[test]
    fn nested_stale_venv_is_discovered_at_multi_level_depth() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let nested_venv = td
            .path()
            .join("group_a")
            .join("sub_team")
            .join("ml_app")
            .join(".venv");
        assert!(fs::create_dir_all(&nested_venv).is_ok());
        assert!(fs::write(
            nested_venv.join("pyvenv.cfg"),
            "home = Z:\\__nonexistent_python_dir_for_test__\ninclude-system-site-packages = false\n"
        )
        .is_ok());
        let pol = Policy {
            code_roots: vec![td.path().display().to_string()],
            ..Default::default()
        };
        let findings = collect_dev_stale_venvs(&pol);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "storage.stale_python_venv");
        assert!(findings[0].path.ends_with(".venv"));
    }

    #[test]
    fn blindspot_drilldown_pinpoints_multi_level_vendor_subdir() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let localapp = td.path().join("Local");
        let nested_cache = localapp
            .join("Microsoft")
            .join("Edge")
            .join("User Data")
            .join("Default")
            .join("Cache");
        assert!(fs::create_dir_all(&nested_cache).is_ok());
        assert!(fs::write(nested_cache.join("data_0.bin"), vec![0x42u8; 2 * 1_048_576]).is_ok());

        let mut pol = Policy::default();
        pol.thresholds.rule_default_min_mib = 1;
        let skip = FastHashSet::default();
        let findings = scan_blind_spot_dirs(
            &pol,
            td.path(),
            &localapp.display().to_string(),
            &td.path().join("Roaming").display().to_string(),
            &skip,
            None,
        );
        assert!(
            !findings.is_empty(),
            "expected multi-level blindspot drilldown"
        );
        assert!(findings[0].name.contains("Edge"));
        assert!(findings[0].name.contains("Cache"));
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod autogc_scan_cargo_pruner {
    use maint_core::config::Policy;
    use maint_observe::autogc_scan::cargo_pruner::*;
    use std::fs;
    use std::time::SystemTime;

    #[test]
    fn extract_cargo_metadata_hash_parses_standard_names() {
        assert_eq!(
            extract_cargo_metadata_hash("libserde-0123456789abcdef.rlib"),
            Some("0123456789abcdef")
        );
        assert_eq!(
            extract_cargo_metadata_hash("my_crate-fedcba9876543210"),
            Some("fedcba9876543210")
        );
        assert_eq!(extract_cargo_metadata_hash("maint.exe"), None);
    }

    #[test]
    fn native_cargo_pruner_drops_unreferenced_stale_deps_and_keeps_active_exe() {
        let Ok(td) = tempfile::tempdir() else { return };
        let tgt = td.path().join("target");
        let prof = tgt.join("x86_64-pc-windows-msvc").join("release");
        let fp_new = prof.join(".fingerprint").join("app-1111222233334444");
        let fp_old = prof.join(".fingerprint").join("app-aaaa0000bbbb1111");
        let deps = prof.join("deps");
        let incr_old = prof.join("incremental").join("app-old00001");
        let incr_new = prof.join("incremental").join("app-new00002");
        assert!(fs::create_dir_all(&fp_new).is_ok());
        assert!(fs::create_dir_all(&fp_old).is_ok());
        assert!(fs::create_dir_all(&deps).is_ok());
        assert!(fs::create_dir_all(&incr_old).is_ok());
        assert!(fs::create_dir_all(&incr_new).is_ok());

        let old_dep = deps.join("libapp-aaaa0000bbbb1111.rlib");
        let new_dep = deps.join("libapp-1111222233334444.rlib");
        let exe_p = prof.join("app.exe");
        assert!(fs::write(&old_dep, vec![0x41u8; 64 * 1024]).is_ok());
        assert!(fs::write(&new_dep, vec![0x42u8; 32 * 1024]).is_ok());
        assert!(fs::write(&exe_p, b"MZ-active-binary").is_ok());
        assert!(fs::write(incr_old.join("state.bin"), vec![0x11u8; 16 * 1024]).is_ok());
        assert!(fs::write(incr_new.join("state.bin"), vec![0x22u8; 16 * 1024]).is_ok());

        let old_time = SystemTime::now() - std::time::Duration::from_secs(10 * 86_400);
        let _ = maint_win32::set_dir_modified(&fp_old, old_time);
        let _ = maint_win32::set_dir_modified(&incr_old, old_time);

        let pol = Policy::default();
        let plan = plan_cargo_target_prune(
            &pol,
            &tgt,
            NativeCargoPruneOpts {
                cap_mb: 0,
                max_age_days: 5,
                force_age_prune: true,
                preserve_binaries: true,
                keep_incremental_sessions: 1,
                dry_run: true,
            },
        );
        assert!(plan.is_ok());
        if let Ok(p) = plan {
            assert!(p.report.pruned_entries >= 2);
            assert!(p.report.reclaimed_bytes > 0);
            assert!(p.targets.iter().any(|t| t.path == old_dep));
            assert!(!p.targets.iter().any(|t| t.path == exe_p));
        }
        // Pure read-only planner must never mutate files on disk
        assert!(exe_p.is_file(), "active executable must be preserved");
        assert!(new_dep.is_file(), "active dep must be preserved");
        assert!(old_dep.is_file(), "read-only planner must not delete files");
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod autogc_scan_ecosystem {
    use maint_core::config::Policy;
    use maint_observe::autogc_scan::ecosystem::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn rustc_info_matcher_flags_uninstalled_compiler_version() {
        let mut installed = BTreeSet::new();
        installed.insert("1.91.0".to_owned());
        installed.insert("stable-x86_64-pc-windows-gnu".to_owned());

        let alive = r#"{"rustc_fingerprint":123,"outputs":{"1":{"stdout":"rustc 1.91.0 (f8297e351 2026-10-01)\n"}}}"#;
        let dead = r#"{"rustc_fingerprint":999,"outputs":{"1":{"stdout":"rustc 1.72.1 (d5c2e9c34 2023-09-13)\n"}}}"#;

        assert!(rustc_info_matches_installed(alive, &installed).0);
        let (hit, ver) = rustc_info_matches_installed(dead, &installed);
        assert!(!hit);
        assert_eq!(ver, "1.72.1");
    }

    #[test]
    fn gc_roots_index_protects_locked_project_and_explicit_roots() {
        let mut pol = Policy::default();
        pol.autogc.gc_protected_roots = vec![r"Z:\ActiveStudio".to_owned()];
        let idx = GcRootsIndex::build(&pol, Path::new(r"Z:\Users\dev"), &[]);
        assert!(idx.is_protected(Path::new(r"Z:\ActiveStudio\repo\target")));
        assert!(!idx.is_protected(Path::new(r"Z:\Dormant\repo\target")));
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod autogc_scan_rules_layout_tests {
    use maint_observe::autogc_scan::rules::AutoGcAction;

    #[test]
    fn autogc_action_enum_stays_compact_at_16_bytes() {
        assert!(
            std::mem::size_of::<AutoGcAction>() <= 16,
            "AutoGcAction regressed to {} B",
            std::mem::size_of::<AutoGcAction>()
        );
    }
}

#[cfg(feature = "full-scanners")]
mod clean_catalog {
    use maint_core::config::catalog::{
        ACCESS_TIER_ELEVATED_SYSTEM, ACCESS_TIER_READ_ONLY, ACCESS_TIER_REVERSIBLE_LOCAL,
    };
    use maint_core::config::{CleanCatalogOverrideCfg, Policy};
    use maint_observe::clean_catalog::*;
    use std::collections::HashSet;

    #[test]
    fn clean_catalog_entries_are_well_formed_and_consistent() {
        for &(id, tier) in BUILTIN_SAFE_CLEAN_RULE_IDS {
            assert_eq!(tier, ACCESS_TIER_REVERSIBLE_LOCAL);
            assert!(!id.is_empty());
        }
        let builtin = builtin_registered_rules();
        assert!(builtin.len() >= 15);
        for r in &builtin {
            assert!(!r.id.is_empty());
            assert!(!r.name.is_empty());
            assert!(matches!(
                r.action_tier.as_str(),
                ACCESS_TIER_READ_ONLY | ACCESS_TIER_REVERSIBLE_LOCAL | ACCESS_TIER_ELEVATED_SYSTEM
            ));
        }
        let cat_ids: HashSet<&str> = builtin.iter().map(|r| r.id.as_str()).collect();
        assert!(cat_ids.contains("os.system_temp"));
        assert!(cat_ids.contains("os.shader_cache"));
        assert!(cat_ids.contains("os.package_manager_temp"));
        assert!(builtin.iter().any(|r| r.name.contains("Shader Cache")));
        assert!(builtin.iter().any(|r| r.name.contains("Crash Dumps")));

        assert!(!CORE_OS_RULES.is_empty());
        assert!(CORE_OS_RULES.iter().all(|r| r.is_core_os));
        assert!(OPTIONAL_APP_RULES.is_empty());
        assert!(OPTIONAL_EXT_RULES.is_empty());

        let ov = CleanCatalogOverrideCfg {
            disabled_packs: vec!["core_os".to_owned()],
            disabled_rules: vec!["os.user_crash_dumps".to_owned()],
            enable_packs: Vec::new(),
        };
        let filtered = effective_registered_rules_with_overrides(&Policy::default(), Some(&ov));
        assert!(filtered.iter().any(|r| r.id == "os.system_temp"));
        assert!(filtered.iter().any(|r| r.id == "os.user_crash_dumps"));
    }
}

#[cfg(windows)]
mod compute_guard {
    use maint_core::config::HardwareGuardCfg;
    use maint_observe::compute_guard::*;
    use maint_win32::PowerAndIdleStatus;

    #[test]
    fn guard_throttles_on_battery_fullscreen_and_nvme_heat_unless_red_or_ignored() {
        let cfg = HardwareGuardCfg::default();
        let ac_ok = PowerAndIdleStatus {
            on_ac_power: true,
            battery_pct: Some(100),
            power_saver: false,
            user_idle_sec: Some(30),
            foreground_fullscreen: false,
            foreground_pid: None,
        };
        let eval_ac = decide_guard_from_inputs(&cfg, &ac_ok, Some(42), 32, false, false, false);
        assert_eq!(eval_ac.effective_threads, 4);
        assert!(!eval_ac.defer_autogc);
        assert!(eval_ac.background_io_priority);

        let bat = PowerAndIdleStatus {
            on_ac_power: false,
            battery_pct: Some(62),
            ..ac_ok
        };
        let eval_bat = decide_guard_from_inputs(&cfg, &bat, Some(45), 32, false, false, false);
        assert_eq!(eval_bat.effective_threads, 2);
        assert!(eval_bat.defer_autogc);

        let eval_bat_red = decide_guard_from_inputs(&cfg, &bat, Some(45), 32, false, false, true);
        assert_eq!(eval_bat_red.effective_threads, 2);
        assert!(!eval_bat_red.defer_autogc);

        let eval_hot = decide_guard_from_inputs(&cfg, &ac_ok, Some(74), 32, false, false, false);
        assert_eq!(eval_hot.effective_threads, 1);
        assert!(eval_hot.defer_autogc);

        let eval_ignored = decide_guard_from_inputs(&cfg, &bat, Some(74), 32, true, true, false);
        assert_eq!(eval_ignored.effective_threads, 4);
        assert!(!eval_ignored.defer_autogc);
        assert!(!eval_ignored.background_io_priority);

        // Active build throttles down to 1 thread and defers AutoGC unless disk hit RED.
        let eval_build = decide_guard_from_inputs(&cfg, &ac_ok, Some(42), 32, true, false, false);
        assert_eq!(eval_build.effective_threads, 1);
        assert!(eval_build.defer_autogc);
        assert!(eval_build.active_build);
        assert_eq!(
            eval_build.defer_reason.as_deref(),
            Some("active_build_workload")
        );

        let eval_build_red =
            decide_guard_from_inputs(&cfg, &ac_ok, Some(42), 32, true, false, true);
        assert_eq!(eval_build_red.effective_threads, 1);
        assert!(!eval_build_red.defer_autogc);

        // Recent foreground user input throttles scan concurrency to <= 2 threads.
        let active_user = PowerAndIdleStatus {
            user_idle_sec: Some(2),
            ..ac_ok
        };
        let eval_input =
            decide_guard_from_inputs(&cfg, &active_user, Some(42), 32, false, false, false);
        assert_eq!(eval_input.effective_threads, 2);
        assert!(eval_input.active_user_input);
        assert!(!eval_input.defer_autogc);
    }
}

#[cfg(feature = "full-scanners")]
mod context_telemetry_probes {
    use maint_core::config::ContextGovCfg;
    use maint_core::config::MonitoredPluginSpec;
    use maint_observe::context_telemetry::probes::*;

    #[test]
    fn check_monitored_plugins_drift_honors_config_budgets() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg = td.path();
        let af = cfg.join("plugins").join("fast-plugin");
        let af_rules = af.join("rules");
        let dm = cfg.join("plugins").join("mem-plugin");
        let dm_rules = dm.join("rules");
        assert!(std::fs::create_dir_all(&af_rules).is_ok());
        assert!(std::fs::create_dir_all(&dm_rules).is_ok());

        let af_mcp = serde_json::json!({
            "mcpServers": {
                "fast": {
                    "tools": {
                        "batch_search": { "eager": true },
                        "apply_edits": { "eager": true },
                        "run_checks": { "eager": true }
                    }
                }
            }
        });
        assert!(std::fs::write(af.join("mcp_config.json"), af_mcp.to_string()).is_ok());
        assert!(std::fs::write(af.join("plugin.json"), r#"{"version":"0.3.3"}"#).is_ok());
        assert!(std::fs::write(af_rules.join("AGENTS.md"), "x".repeat(6236)).is_ok());

        let dm_mcp = serde_json::json!({
            "mcpServers": {
                "mem": {
                    "tools": {
                        "mem_recall": { "eager": true },
                        "mem_stats": { "eager": false }
                    }
                }
            }
        });
        assert!(std::fs::write(dm.join("mcp_config.json"), dm_mcp.to_string()).is_ok());
        assert!(std::fs::write(dm_rules.join("AGENTS.md"), "y".repeat(1237)).is_ok());

        let cg = ContextGovCfg {
            enabled: Some(true),
            config_dir: cfg.display().to_string(),
            monitored_plugins: vec![
                MonitoredPluginSpec {
                    id: "fast-plugin".to_owned(),
                    dir: af.display().to_string(),
                    server_key: "fast".to_owned(),
                    max_rule_bytes: 6500,
                    ..Default::default()
                },
                MonitoredPluginSpec {
                    id: "mem-plugin".to_owned(),
                    dir: dm.display().to_string(),
                    server_key: "mem".to_owned(),
                    max_rule_bytes: 1600,
                    forbidden_eager_tools: vec!["mem_stats".to_owned()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let res = check_monitored_plugins_drift(cfg, &cg);
        assert!(!res.drifted);
        assert_eq!(res.plugins.len(), 2);
        assert_eq!(res.plugins[0].version.as_deref(), Some("0.3.3"));
        assert_eq!(res.plugins[0].rule_bytes, 6236);
        assert_eq!(res.plugins[1].rule_bytes, 1237);
        let mut cfg_override = cg;
        let Some(plugin) = cfg_override.monitored_plugins.first_mut() else {
            return;
        };
        plugin.rules_rel = r"rules\AGENTS.md".to_owned();
        plugin.max_rule_bytes = 6235;
        let exceeded = check_monitored_plugins_drift(cfg, &cfg_override);
        assert!(exceeded.drifted);
        assert_eq!(exceeded.plugins[0].rule_bytes, 6236);
        assert!(exceeded.plugins[0].drifted);
        assert!(!exceeded.plugins[1].drifted);
        for invalid in [
            "../mem-plugin/rules/AGENTS.md",
            r"..\mem-plugin\rules\AGENTS.md",
            "/outside",
            "C:/outside",
        ] {
            if let Some(first) = cfg_override.monitored_plugins.first_mut() {
                first.rules_rel = invalid.to_owned();
            }
            let denied = check_monitored_plugins_drift(cfg, &cfg_override);
            assert!(denied.plugins[0].drifted);
            assert_eq!(denied.plugins[0].rule_bytes, 0);
        }
    }
}

#[cfg(feature = "full-scanners")]
mod context_telemetry_probes_mcp_audit_tests {
    use maint_core::config::{AgentAdapterSpec, ContextGovCfg};
    use maint_observe::context_telemetry::probes::*;

    #[test]
    fn audit_gateway_and_mcp_allows_bundled_namespaces_and_flags_stale_dirs() {
        let Ok(td) = tempfile::tempdir() else { return };
        let home = td.path();
        let main_dir = home.join("maint-home");
        let cfg_sub = main_dir.join("config");
        assert!(std::fs::create_dir_all(&cfg_sub).is_ok());
        assert!(std::fs::write(
            cfg_sub.join("catalog-overrides.local.json"),
            r#"{"agentCatalog":{"gateways":[{"id":"gateway","executable":"gateway-bin","bundled_mcp_servers":["gateway-artifacts","gateway-memory","fetch","time"]}]}}"#,
        )
        .is_ok());
        let mcp_root = home.join(".my-agy").join("mcp");
        let cfg_dir = home.join(".my-cfg");
        assert!(std::fs::create_dir_all(cfg_dir.join("plugins")).is_ok());
        assert!(
            std::fs::write(
                cfg_dir.join("mcp_config.json"),
                r#"{"mcpServers":{"gateway":{}}}"#,
            )
            .is_ok()
        );
        for d in [
            "gateway",
            "gateway-artifacts",
            "gateway-memory",
            "fetch",
            "time",
            "reverse-kit_rev",
        ] {
            assert!(std::fs::create_dir_all(mcp_root.join(d)).is_ok());
        }
        let cg = ContextGovCfg {
            enabled: Some(true),
            config_dir: cfg_dir.display().to_string(),
            expected_mcp_servers: vec!["gateway".to_owned()],
            ..Default::default()
        };
        let adapters = vec![AgentAdapterSpec {
            id: "my-agy".to_owned(),
            kind: "antigravity".to_owned(),
            store_paths: vec![home.join(".my-agy").display().to_string()],
            enabled: true,
            ..Default::default()
        }];
        let res = audit_gateway_and_mcp_for_main_dir(home, Some(&main_dir), &cg, &adapters);
        assert_eq!(res.mcp_schema_dir_count, 6);
        assert_eq!(res.stale_mcp_dirs, vec!["reverse-kit_rev".to_owned()]);
    }
}

#[cfg(feature = "full-scanners")]
mod context_telemetry_cli_filter {
    use maint_core::sha256_hex_bytes;
    use maint_observe::context_telemetry::cli_filter_audit::*;

    #[test]
    fn check_cli_filter_trust_verifies_sha256_and_empty_store() {
        let Ok(td) = tempfile::tempdir() else { return };
        let flt = td.path().join("filters.toml");
        let trust = td.path().join("trusted_filters.json");
        assert!(std::fs::write(&flt, "schema_version = 1\n").is_ok());
        assert!(std::fs::write(&trust, r#"{"version":1,"trusted":{}}"#).is_ok());
        assert_eq!(check_cli_filter_trust(&flt, &trust), (false, 0));

        let sha = sha256_hex_bytes(b"schema_version = 1\n");
        let canon = std::fs::canonicalize(&flt)
            .unwrap_or_else(|_| flt.clone())
            .to_string_lossy()
            .into_owned();
        let payload = serde_json::json!({
            "version": 1,
            "trusted": { canon: { "sha256": sha, "trusted_at": "2026-11-30T00:00:00Z" } }
        });
        assert!(std::fs::write(&trust, payload.to_string()).is_ok());
        assert_eq!(check_cli_filter_trust(&flt, &trust), (true, 1));
    }
}

#[cfg(feature = "full-scanners")]
mod context_telemetry_transcript {
    use maint_observe::context_telemetry::count_batch_tool_logical_ops;
    use serde_json::json;

    #[test]
    fn count_batch_tool_logical_ops_handles_both_object_and_stringified_arguments() {
        assert_eq!(
            count_batch_tool_logical_ops(
                "batch_search",
                &json!(
                    "{\"queries\":[{\"type\":\"text\",\"pattern\":\"a\"},{\"type\":\"glob\",\"pattern\":\"*\"}]}"
                )
            ),
            2
        );
        assert_eq!(
            count_batch_tool_logical_ops(
                "apply_edits",
                &json!({"edits": "[{\"path\":\"a.rs\",\"hunks\":[]},{\"path\":\"b.rs\",\"hunks\":[]},{\"path\":\"c.rs\",\"hunks\":[]}]"})
            ),
            3
        );
    }
}

#[cfg(windows)]
mod discovery {
    use maint_observe::discovery::*;
    use std::collections::BTreeMap;

    #[test]
    fn parse_go_env_text_fills_missing_go_cache_without_overwriting_env() {
        let mut map = BTreeMap::new();
        map.insert("go_cache".to_owned(), r"D:\env-go-cache".to_owned());
        parse_go_env_text(
            "# comment\nGOCACHE=R:\\ignored\nGOMODCACHE=\"R:\\go-mod\"\nOTHER=1\n",
            &mut map,
        );
        assert_eq!(
            map.get("go_cache").map(String::as_str),
            Some(r"D:\env-go-cache")
        );
        assert_eq!(
            map.get("go_mod_cache").map(String::as_str),
            Some(r"R:\go-mod")
        );
    }
}

mod storage_reclaim_analytics {
    use maint_core::config::AutoGcCfg;
    use maint_observe::storage_reclaim::analytics::{
        is_lzx_category, resolve_live_watermark_with_size,
    };

    #[test]
    fn is_lzx_category_matches_ntfs_compact_categories() {
        assert!(is_lzx_category("AgentNtfsCompact"));
        assert!(is_lzx_category("CustomNtfsCompact"));
        assert!(!is_lzx_category("LZX Compact"));
        assert!(!is_lzx_category("CargoSweep"));
    }

    #[test]
    fn resolve_live_watermark_overrides_stale_cached_value_when_live_probe_present() {
        let cfg = AutoGcCfg {
            watermark_yellow_gb: 35.0,
            watermark_red_gb: 20.0,
            ..Default::default()
        };
        assert_eq!(
            resolve_live_watermark_with_size(Some(47.39), None, "YELLOW", Some(&cfg)),
            "GREEN"
        );
        assert_eq!(
            resolve_live_watermark_with_size(Some(28.5), None, "GREEN", Some(&cfg)),
            "YELLOW"
        );
        assert_eq!(
            resolve_live_watermark_with_size(Some(16.0), None, "GREEN", Some(&cfg)),
            "RED"
        );
        assert_eq!(
            resolve_live_watermark_with_size(None, None, "YELLOW", Some(&cfg)),
            "YELLOW"
        );
    }
}

mod storage_reclaim_types_layout_tests {
    use maint_observe::storage_reclaim::types::ReclaimLedgerEvent;

    #[test]
    fn reclaim_ledger_event_respects_compact_layout_budget() {
        assert!(
            std::mem::size_of::<ReclaimLedgerEvent>() <= 328,
            "ReclaimLedgerEvent regressed to {} B",
            std::mem::size_of::<ReclaimLedgerEvent>()
        );
    }
}

mod logs_analytics {
    use maint_core::UtcTimestamp;
    use maint_observe::logs::LogFilterOpts;
    use maint_observe::logs::analytics::*;

    #[test]
    fn op_trace_reads_archived_jsonl_gz_and_records_real_shard_name() {
        let Ok(td) = tempfile::tempdir() else { return };
        let log_dir = td.path().join("logs");
        let arch_dir = log_dir.join("archive");
        let main_dir = td.path().join("main");
        let _ = std::fs::create_dir_all(&arch_dir);
        let _ = std::fs::create_dir_all(&main_dir);
        let shard_plain = arch_dir.join("maintenance-20261206T010203Z.jsonl");
        let row = r#"{"ts":"2026-12-06T01:02:03Z","opId":"audit-20261206T010203Z-abcd","level":"INFO","component":"audit","event":"audit_done","message":"scope=Quick verdict=HEALTHY"}"#;
        let _ = std::fs::write(&shard_plain, format!("{row}\n"));
        let gz_res = maint_core::logging::compress_file_to_gz(&shard_plain, true);
        #[cfg(feature = "full-scanners")]
        let expected_src = {
            assert!(gz_res.is_ok());
            "maintenance-20261206T010203Z.jsonl.gz"
        };
        #[cfg(not(feature = "full-scanners"))]
        let expected_src = {
            assert!(gz_res.is_err());
            let _ = std::fs::write(log_dir.join("maintenance.jsonl"), format!("{row}\n"));
            "maintenance.jsonl"
        };
        let opts = LogFilterOpts {
            op_id: "audit-20261206T010203Z-abcd".to_owned(),
            ..Default::default()
        };
        let rep = get_maint_log_analytics(Some(td.path()), &main_dir, &opts);
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert_eq!(r.op_trace.len(), 1);
            assert_eq!(r.op_trace[0].source.as_ref(), expected_src);
        }
    }

    #[test]
    fn trace_id_and_precomputed_fields_and_log_health_work() {
        let Ok(td) = tempfile::tempdir() else { return };
        let log_dir = td.path().join("logs");
        let main_dir = td.path().join("main");
        let _ = std::fs::create_dir_all(&log_dir);
        let _ = std::fs::create_dir_all(&main_dir);
        let row1 = r#"{"ts":"2026-12-08T01:02:03Z","opId":"op-a","traceId":"tr-xyz","level":"WARN","sev":13,"component":"maintd-user","event":"proxy_retry","domain":"NET","sigId":"NET-deadbeef","suppressedCount":4,"message":"proxy warning"}"#;
        let row2 = r#"{"ts":"2026-12-08T01:02:05Z","opId":"op-b","traceId":"tr-xyz","parentOpId":"op-a","level":"ERROR","sev":17,"component":"uac","event":"uac_step","domain":"UAC","sigId":"UAC-cafebabe","outcome":"failure","durationMs":42,"message":"step fail"}"#;
        let _ = std::fs::write(
            log_dir.join("maintenance.jsonl"),
            format!("{row1}\n{row2}\n"),
        );

        let rep = get_maint_log_analytics(
            Some(td.path()),
            &main_dir,
            &LogFilterOpts {
                trace_id: "tr-xyz".to_owned(),
                ..Default::default()
            },
        );
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert_eq!(r.triage_verdict, "ERROR_ACTIVE");
            assert_eq!(r.op_trace.len(), 2);
            assert_eq!(r.op_trace[1].parent_op_id.as_deref(), Some("op-a"));
            assert_eq!(r.op_trace[1].duration_ms, Some(42));
            assert_eq!(r.warn_error_clusters[0].sig_id.as_ref(), "UAC-cafebabe");
            assert_eq!(r.warn_error_clusters[1].suppressed_total, 4);
            assert!(r.log_health.central_jsonl_bytes > 0);
        }
    }

    #[test]
    fn source_scope_separates_core_and_third_party_events() {
        let Ok(td) = tempfile::tempdir() else { return };
        let log_dir = td.path().join("logs");
        let comp_dir = log_dir.join("companions");
        let main_dir = td.path().join("main");
        let _ = std::fs::create_dir_all(&comp_dir);
        let _ = std::fs::create_dir_all(&main_dir);
        let now_ts = UtcTimestamp::now().to_iso_z();
        let core_row = format!(
            r#"{{"ts":"{now_ts}","opId":"op-core","level":"INFO","component":"maintd-user","event":"gov_tick","domain":"NET","message":"core ok"}}"#
        );
        let tp_row = format!(
            r#"{{"ts":"{now_ts}","opId":"op-tp","level":"WARN","component":"companion:qq-agent-stack","event":"liveness_failed","domain":"EXT","sourceScope":"third_party","message":"onebot logged out"}}"#
        );
        let _ = std::fs::write(
            log_dir.join("maintenance.jsonl"),
            format!("{core_row}\n{tp_row}\n"),
        );
        let _ = std::fs::write(
            comp_dir.join("qq-agent-stack.log"),
            "sample companion line\n",
        );

        let all_rep = get_maint_log_analytics(
            Some(td.path()),
            &main_dir,
            &LogFilterOpts {
                hours: 24,
                ..Default::default()
            },
        );
        assert!(all_rep.is_ok());
        if let Ok(r) = all_rep {
            assert_eq!(r.total_matched_events, 2);
            assert_eq!(r.by_source_scope.get("core").copied(), Some(1));
            assert_eq!(r.by_source_scope.get("third_party").copied(), Some(1));
            assert_eq!(r.log_health.third_party_log_files, 1);
        }

        let tp_only = get_maint_log_analytics(
            Some(td.path()),
            &main_dir,
            &LogFilterOpts {
                hours: 24,
                source_scope: Some("third_party".to_owned()),
                ..Default::default()
            },
        );
        assert!(tp_only.is_ok());
        if let Ok(r) = tp_only {
            assert_eq!(r.total_matched_events, 1);
            assert_eq!(r.by_domain.get("EXT").map(|d| d.warn_error), Some(1));
        }
    }

    #[test]
    fn log_health_aggregates_daemon_runtime_metrics() {
        let Ok(td) = tempfile::tempdir() else { return };
        let state_dir = td.path().join("state");
        let main_dir = td.path().join("main");
        let _ = std::fs::create_dir_all(&state_dir);
        let _ = std::fs::create_dir_all(&main_dir);
        let _ = std::fs::write(
            state_dir.join("daemon-user-state.json"),
            r#"{"logMetrics":{"written":42,"suppressedStorm":3,"rotations":1}}"#,
        );
        let _ = std::fs::write(
            state_dir.join("daemon-sys-state.json"),
            r#"{"logMetrics":{"written":8,"winEventWrites":2}}"#,
        );
        let snap = build_log_health_snapshot(Some(td.path()), &main_dir);
        assert!(snap.runtime_metrics.written >= 50);
        assert!(snap.runtime_metrics.suppressed_storm >= 3);
        assert!(snap.runtime_metrics.rotations >= 1);
        assert!(snap.runtime_metrics.win_event_writes >= 2);
    }
}

mod logs_format {
    use maint_observe::logs::format::*;
    use maint_observe::logs::types::{DomainCount, LogCluster};
    use serde_json::Value;
    use std::collections::BTreeMap;

    #[test]
    fn agent_summary_omits_empty_sections_and_dedups_equal_hms_span() {
        let mut by_dom = BTreeMap::new();
        by_dom.insert(
            "NET".to_owned(),
            DomainCount {
                total: 10,
                warn_error: 2,
            },
        );
        by_dom.insert(
            "OTHER".to_owned(),
            DomainCount {
                total: 5,
                warn_error: 0,
            },
        );
        let rep = maint_observe::logs::LogAnalyticsReport {
            schema: 2,
            schema_version: "4.0".to_owned(),
            contract: "utc".to_owned(),
            window_hours: 24,
            triage_verdict: "WARN_ACTIVE".to_owned(),
            triage_reason: "core_warn".to_owned(),
            total_matched_events: 15,
            by_level: BTreeMap::new(),
            by_component: BTreeMap::new(),
            by_domain: by_dom,
            warn_error_count: 2,
            unique_clusters_count: 1,
            warn_error_clusters: vec![LogCluster {
                sig_id: "NET-1234abcd".into(),
                domain: "NET".into(),
                level: "WARN".into(),
                component: "maintd-user".into(),
                event: "tz_flap_circuit_open".into(),
                count: 2,
                suppressed_total: 0,
                first_ts: "2026-12-05T10:00:01.000Z".into(),
                last_ts: "2026-12-05T10:00:01.500Z".into(),
                latest_op_id: "usr-1".into(),
                op_count: 1,
                sample_msg: "circuit breaker open".into(),
                hint_cmd: "maint audit --scope Network".into(),
                source_scope: "core".into(),
            }],
            recent_warn_errors: Vec::new(),
            correlated_spikes: Vec::new(),
            external_anomalies: Vec::new(),
            op_trace: Vec::new(),
            last_by_component: BTreeMap::new(),
            recent_incidents: Vec::new(),
            by_source_scope: BTreeMap::new(),
            log_health: Default::default(),
            top_next_cmd: "maint audit --scope Network".to_owned(),
        };
        let v = format_logs_agent_summary_value(&rep, "");
        assert!(v.get("externalAnomalies").is_none());
        assert!(v.get("spikes").is_none());
        assert!(v.get("incidents").is_none());
        assert_eq!(
            v.pointer("/clusters/0/span").and_then(Value::as_str),
            Some("10:00:01")
        );
        assert!(v.pointer("/warnByDomain/OTHER").is_none());
        assert_eq!(
            v.pointer("/warnByDomain/NET").and_then(Value::as_str),
            Some("2/10")
        );
    }
}

mod logs_types_layout_tests {
    use maint_observe::logs::types::{
        CorrelatedSpikeSummary, LogCluster, OpTraceEntry, RecentWarnErr,
    };

    #[test]
    fn logs_hot_types_respect_compact_layout_budgets() {
        assert!(
            std::mem::size_of::<CorrelatedSpikeSummary>() <= 64,
            "CorrelatedSpikeSummary regressed to {} B",
            std::mem::size_of::<CorrelatedSpikeSummary>()
        );
        assert!(
            std::mem::size_of::<RecentWarnErr>() <= 144,
            "RecentWarnErr regressed to {} B",
            std::mem::size_of::<RecentWarnErr>()
        );
        assert!(
            std::mem::size_of::<LogCluster>() <= 208,
            "LogCluster regressed to {} B",
            std::mem::size_of::<LogCluster>()
        );
        assert!(
            std::mem::size_of::<OpTraceEntry>() <= 224,
            "OpTraceEntry regressed to {} B",
            std::mem::size_of::<OpTraceEntry>()
        );
    }
}

mod memory_file_cache_types_layout_tests {
    use maint_observe::memory_file_cache::trend_types::TrendPt;
    use maint_observe::memory_file_cache::types::McSpikeRecord;

    #[test]
    fn trend_pt_and_spike_record_respect_compact_layout_budgets() {
        assert!(
            std::mem::size_of::<TrendPt>() <= 144,
            "TrendPt regressed to {} bytes",
            std::mem::size_of::<TrendPt>()
        );
        assert!(
            std::mem::size_of::<McSpikeRecord>() <= 216,
            "McSpikeRecord regressed to {} bytes",
            std::mem::size_of::<McSpikeRecord>()
        );
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod probe_engine {
    use maint_core::config::Policy;
    use maint_observe::probe_engine::find_safe_program_cache_subdir;

    #[test]
    fn programs_binary_root_helper_emits_only_advisory_or_safe_cache_subdir() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let app_root = td.path().join("DummyApp");
        let cache_dir = app_root.join(r"Cache\Cache_Data");
        assert!(std::fs::create_dir_all(&cache_dir).is_ok());
        assert!(std::fs::write(app_root.join("DummyApp.exe"), vec![0u8; 64 * 1024]).is_ok());
        let big_cache = cache_dir.join("data_1");
        assert!(std::fs::write(&big_cache, vec![1u8; 34 * 1024 * 1024]).is_ok());

        let pol = Policy::default();
        let hit = find_safe_program_cache_subdir(&app_root, &pol);
        assert!(hit.is_some());
        if let Some((p, bytes)) = hit {
            assert!(p.ends_with(r"Cache\Cache_Data"));
            assert!(bytes >= 32 * 1024 * 1024);
        }

        let no_cache_root = td.path().join("PureApp");
        assert!(std::fs::create_dir_all(&no_cache_root).is_ok());
        assert!(find_safe_program_cache_subdir(&no_cache_root, &pol).is_none());
    }
}

#[cfg(all(windows, feature = "full-scanners"))]
mod scan_zones {
    use maint_core::TimeDelta;
    use maint_core::UtcTimestamp;
    use maint_core::config::ScanZoneCfg;
    use maint_core::rules::{ZONE_DEV_DRIVE, builtin_recognition_zones};
    use maint_observe::scan_zones::*;
    use maint_win32::usn_journal::UsnJournalHead;
    use std::collections::BTreeMap;
    use std::path::Path;

    #[test]
    fn interleaved_zones_rotate_fairly_and_reuse_fresh_cache() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut cache: BTreeMap<String, ZoneAuditCacheEntry> = BTreeMap::new();
        for z in ScanZone::all() {
            cache.insert(
                z.as_str().to_owned(),
                ZoneAuditCacheEntry {
                    scanned_utc: (now - TimeDelta::hours(25)).to_rfc3339(),
                    duration_ms: 50,
                    system_free_gb: Some(160.0),
                    dev_free_gb: Some(40.0),
                    ..Default::default()
                },
            );
        }

        let mut cursor = 0usize;
        let p1 = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert_eq!(p1.scan_zones, vec![ScanZone::OsTemp]);
        assert_eq!(p1.cached_zones.len(), 3);
        assert_eq!(cursor, 1);

        // Next call skips fresh OsTemp and advances cleanly to DevDrive.
        if let Some(e) = cache.get_mut(ScanZone::OsTemp.as_str()) {
            e.scanned_utc = now.to_rfc3339();
        }
        let p2 = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert_eq!(p2.scan_zones, vec![ScanZone::DevDrive]);
        assert_eq!(cursor, 2);

        // Battery/fullscreen deferral skips heavy CachesBlindspot unless >=2x overdue.
        for z in [ScanZone::OsTemp, ScanZone::DevDrive, ScanZone::AiAgents] {
            if let Some(e) = cache.get_mut(z.as_str()) {
                e.scanned_utc = now.to_rfc3339();
            }
        }
        if let Some(e) = cache.get_mut(ScanZone::CachesBlindspot.as_str()) {
            e.scanned_utc = (now - TimeDelta::hours(26)).to_rfc3339();
        }
        cursor = 3;
        let deferred = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: true,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert!(deferred.scan_zones.is_empty());
        assert!(deferred.deferred_zones.contains(&ScanZone::CachesBlindspot));
    }

    #[test]
    fn emergency_or_volume_delta_overrides_cache_appropriately() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut cache: BTreeMap<String, ZoneAuditCacheEntry> = BTreeMap::new();
        for z in ScanZone::all() {
            cache.insert(
                z.as_str().to_owned(),
                ZoneAuditCacheEntry {
                    scanned_utc: (now - TimeDelta::minutes(10)).to_rfc3339(),
                    duration_ms: 50,
                    system_free_gb: Some(160.0),
                    dev_free_gb: Some(40.0),
                    ..Default::default()
                },
            );
        }
        let mut cursor = 0usize;
        // Drop R: by 2.0 GB (> 0.5 GB delta_thresh) -> DevDrive immediately selected despite 10m age.
        let picked = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(38.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert_eq!(picked.scan_zones, vec![ScanZone::DevDrive]);

        // Emergency scans all zones immediately.
        let emerg = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(18.0),
                force_all: false,
                emergency: true,
                defer_heavy: true,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert_eq!(emerg.scan_zones.len(), 4);

        // Emergency with sub-120s fresh cache and unchanged volumes reuses cache instead of thrashing.
        for ent in cache.values_mut() {
            ent.scanned_utc = (now - TimeDelta::seconds(20)).to_rfc3339();
            ent.dev_free_gb = Some(18.0);
        }
        let emerg_fresh = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(18.0),
                force_all: false,
                emergency: true,
                defer_heavy: true,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert!(emerg_fresh.scan_zones.is_empty());
        assert_eq!(emerg_fresh.cached_zones.len(), 4);
    }

    #[test]
    fn usn_journal_cursor_suppresses_idle_reprobe_and_triggers_on_churn() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut cache: BTreeMap<String, ZoneAuditCacheEntry> = BTreeMap::new();
        for z in ScanZone::all() {
            let age_h = if z == ScanZone::OsTemp { 8 } else { 13 };
            cache.insert(
                z.as_str().to_owned(),
                ZoneAuditCacheEntry {
                    scanned_utc: (now - TimeDelta::hours(age_h)).to_rfc3339(),
                    duration_ms: 40,
                    system_free_gb: Some(160.0),
                    dev_free_gb: Some(40.0),
                    usn_journal_id: Some(777),
                    usn_next: Some(100_000),
                    findings: Vec::new(),
                    ..Default::default()
                },
            );
        }
        // DevDrive uses R:; C: zones (OsTemp 8h vs 6h TTL, AiAgents 13h vs 12h TTL) stay cached via usn_quiet (< 2x TTL).
        if let Some(e) = cache.get_mut(ScanZone::DevDrive.as_str()) {
            e.scanned_utc = now.to_rfc3339();
        }
        let mut cursor = 0usize;
        let quiet = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: Some(UsnJournalHead {
                    journal_id: 777,
                    next_usn: 100_512,
                    lowest_valid_usn: 0,
                }),
            },
        );
        assert!(quiet.scan_zones.is_empty());

        // Large USN churn (>= 32 MiB) forces immediate OsTemp re-probe despite fresh timestamp.
        if let Some(e) = cache.get_mut(ScanZone::OsTemp.as_str()) {
            e.scanned_utc = (now - TimeDelta::minutes(5)).to_rfc3339();
        }
        let churned = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: Some(UsnJournalHead {
                    journal_id: 777,
                    next_usn: 100_000 + 40 * 1024 * 1024,
                    lowest_valid_usn: 0,
                }),
            },
        );
        assert_eq!(churned.scan_zones, vec![ScanZone::OsTemp]);
    }

    #[test]
    fn usn_dirty_prefixes_target_touched_zones_and_keep_others_quiet() {
        use maint_core::rules::ZONE_AI_AGENTS;
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut policy = maint_core::config::Policy::default();
        policy
            .registered_zones
            .push(maint_core::rules::RecognitionZoneSpec {
                id: ZONE_AI_AGENTS.to_owned(),
                usn_watch_prefixes: vec![r"\.agent-store".to_owned()],
                ..Default::default()
            });
        let mut cache: BTreeMap<String, ZoneAuditCacheEntry> = BTreeMap::new();
        for z in ScanZone::all() {
            cache.insert(
                z.as_str().to_owned(),
                ZoneAuditCacheEntry {
                    scanned_utc: (now - TimeDelta::minutes(10)).to_rfc3339(),
                    duration_ms: 25,
                    system_free_gb: Some(160.0),
                    dev_free_gb: Some(40.0),
                    usn_journal_id: Some(888),
                    usn_next: Some(50_000),
                    findings: Vec::new(),
                    ..Default::default()
                },
            );
        }
        let dirty = vec![r"C:\Users\tester\.agent-store\scratch".to_owned()];
        let mask = build_usn_dirty_zone_mask(&dirty, &policy);
        let mut cursor = 0usize;
        let sel = select_interleaved_zones_with_dirty(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: Some(UsnJournalHead {
                    journal_id: 888,
                    next_usn: 51_024,
                    lowest_valid_usn: 0,
                }),
            },
            mask,
        );
        assert_eq!(sel.scan_zones, vec![ScanZone::AiAgents]);
        assert!(sel.cached_zones.contains(&ScanZone::OsTemp));
        assert!(sel.cached_zones.contains(&ScanZone::CachesBlindspot));
    }

    #[test]
    fn per_volume_usn_detects_non_system_volume_rotation_and_bucket_dirtiness() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut cache: BTreeMap<String, ZoneAutoGcCacheEntry> = BTreeMap::new();
        let mut prev_vols = BTreeMap::new();
        prev_vols.insert(
            "D:".to_owned(),
            UsnJournalHead {
                journal_id: 901,
                next_usn: 100_000,
                lowest_valid_usn: 0,
            },
        );
        for z in ScanZone::all() {
            cache.insert(
                z.as_str().to_owned(),
                ZoneAutoGcCacheEntry {
                    scanned_utc: (now - TimeDelta::minutes(10)).to_rfc3339(),
                    system_free_gb: Some(150.0),
                    dev_free_gb: Some(80.0),
                    volume_usn_heads: prev_vols.clone(),
                    ..Default::default()
                },
            );
        }
        let mut cur_vols = BTreeMap::new();
        cur_vols.insert(
            "D:".to_owned(),
            UsnJournalHead {
                journal_id: 901,
                next_usn: 100_000 + 80 * 1024 * 1024,
                lowest_valid_usn: 0,
            },
        );
        let zones = builtin_recognition_zones(&cfg);
        let mut cursor = 0usize;
        let sel = select_dynamic_zones_with_dirty_prefixes_and_volumes(
            &cache,
            &mut cursor,
            &zones,
            None,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 150.0,
                dev_free_gb: Some(80.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: None,
            },
            &DynamicZoneSignals {
                volume_usn_heads: Some(&cur_vols),
                ..Default::default()
            },
        );
        assert!(sel.scan_zone_ids.contains(&ZONE_DEV_DRIVE.to_owned()));

        let dirty = vec![r"R:\cargo-build\proj-a\debug".to_owned()];
        assert!(is_bucket_dirty_by_usn(
            Path::new(r"R:\cargo-build\proj-a"),
            &dirty
        ));
        assert!(!is_bucket_dirty_by_usn(
            Path::new(r"R:\cargo-build\proj-b"),
            &dirty
        ));
        let policy = maint_core::config::Policy::default();
        let mask = build_usn_dirty_zone_mask(&[r"C:\Users\u\.m2\repository".to_owned()], &policy);
        assert_ne!(mask & ZONE_BIT_CACHES_BLINDSPOT, 0);
    }

    #[test]
    fn refs_dev_drive_without_non_sys_usn_does_not_double_ttl_at_13h() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut prev_vols = BTreeMap::new();
        prev_vols.insert(
            "C:".to_owned(),
            UsnJournalHead {
                journal_id: 777,
                next_usn: 10_000,
                lowest_valid_usn: 0,
            },
        );
        let mut cache: BTreeMap<String, ZoneAutoGcCacheEntry> = BTreeMap::new();
        for z in ScanZone::all() {
            let age = if z == ScanZone::DevDrive {
                // 13h exceeds default 12h TTL; only doubled 24h TTL would wrongly skip DevDrive.
                TimeDelta::hours(13)
            } else {
                TimeDelta::minutes(5)
            };
            cache.insert(
                z.as_str().to_owned(),
                ZoneAutoGcCacheEntry {
                    scanned_utc: (now - age).to_rfc3339(),
                    system_free_gb: Some(150.0),
                    dev_free_gb: Some(40.0),
                    usn_journal_id: Some(777),
                    usn_next: Some(10_000),
                    volume_usn_heads: prev_vols.clone(),
                    ..Default::default()
                },
            );
        }
        let zones = builtin_recognition_zones(&cfg);
        let mut cursor = 0usize;
        let sel = select_dynamic_zones_with_dirty_prefixes_and_volumes(
            &cache,
            &mut cursor,
            &zones,
            None,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 150.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: Some(UsnJournalHead {
                    journal_id: 777,
                    next_usn: 10_100,
                    lowest_valid_usn: 0,
                }),
            },
            &DynamicZoneSignals {
                volume_usn_heads: Some(&prev_vols),
                ..Default::default()
            },
        );
        assert!(sel.scan_zone_ids.contains(&ZONE_DEV_DRIVE.to_owned()));
    }
}

mod session_lifecycle {
    use maint_core::config::Policy;
    use maint_core::config::SessionLifecyclePreset;
    use maint_observe::session_lifecycle::*;
    use tempfile::tempdir;

    #[test]
    fn lifecycle_due_evaluation_respects_disabled_default_and_cooldown() {
        let Ok(td) = tempdir() else { return };
        let out_dir = td.path();
        let def_pol = Policy::default();
        let st_off = evaluate_session_lifecycle_due(out_dir, &def_pol);
        assert!(!st_off.enabled);
        assert!(!st_off.due);
        assert_eq!(st_off.preset, "disabled_readonly");

        let mut on_pol = Policy::default();
        on_pol.session_governance = maint_core::config::SessionGovernanceCfg::preset(
            &on_pol.session_governance,
            SessionLifecyclePreset::BalancedHygiene,
        );
        let st_first = evaluate_session_lifecycle_due(out_dir, &on_pol);
        assert!(st_first.enabled);
        assert!(st_first.due);
        assert_eq!(st_first.preset, "balanced_hygiene");

        let now_str = maint_core::now_iso_utc();
        let st_path = maint_core::OutPaths::new(out_dir).session_lifecycle_state();
        if let Some(par) = st_path.parent() {
            let _ = std::fs::create_dir_all(par);
        }
        let st_val = SessionLifecycleState {
            schema: 1,
            last_run_utc: Some(now_str),
            last_mode: "clean".to_owned(),
            last_preset: "balanced_hygiene".to_owned(),
            last_status: "OK".to_owned(),
            ..Default::default()
        };
        assert!(
            std::fs::write(
                st_path,
                maint_core::to_pretty_json(&st_val).unwrap_or_default()
            )
            .is_ok()
        );
        let st_cool = evaluate_session_lifecycle_due(out_dir, &on_pol);
        assert!(!st_cool.due);
        assert!(st_cool.hours_until_next_run > 11.0);
    }
}

mod shared {
    use maint_observe::json_extract::classify_process_family_with;
    use std::collections::BTreeMap;

    static EMPTY_CUSTOM_FAMILIES: BTreeMap<String, String> = BTreeMap::new();

    fn classify_process_family(raw_name: &str) -> &str {
        classify_process_family_with(raw_name, &EMPTY_CUSTOM_FAMILIES)
    }

    #[test]
    fn classify_process_family_normalizes_general_dev_runtimes() {
        assert_eq!(classify_process_family("vmmemWSL"), "WSL2");
        assert_eq!(classify_process_family("com.docker.backend.exe"), "Docker");
        assert_eq!(classify_process_family("podman.exe"), "Podman");
        assert_eq!(
            classify_process_family("rust-analyzer.exe"),
            "RustToolchain"
        );
        assert_eq!(
            classify_process_family("llama-server.exe"),
            "LocalInference"
        );
        assert_eq!(classify_process_family("unknown-app.exe"), "unknown-app");
    }

    #[test]
    fn classify_process_family_with_honors_custom_map_case_insensitively() {
        let mut custom = BTreeMap::new();
        custom.insert("my-agent.exe".to_owned(), "CustomAgent".to_owned());
        custom.insert("browser".to_owned(), "BrowserPool".to_owned());
        assert_eq!(
            classify_process_family_with("MY-AGENT.exe", &custom),
            "CustomAgent"
        );
        assert_eq!(
            classify_process_family_with("browser.exe", &custom),
            "BrowserPool"
        );
        assert_eq!(
            classify_process_family_with("llama-server.exe", &custom),
            "LocalInference"
        );
    }

    #[test]
    fn audit_finding_soa_sum_matches_row_iteration() {
        let rows = vec![
            maint_observe::json_extract::AuditFinding {
                id: "A1".to_owned(),
                name: "temp".to_owned(),
                path: r"C:\Temp".to_owned(),
                bytes: 1_000_000,
                gb: 0.0,
                mb: 1.0,
                approval: "safe".to_owned(),
                elevate: false,
                cleanable: true,
                running_lock: false,
                note: String::new(),
            },
            maint_observe::json_extract::AuditFinding {
                id: "A2".to_owned(),
                name: "locked".to_owned(),
                path: r"C:\Busy".to_owned(),
                bytes: 5_000_000,
                gb: 0.0,
                mb: 5.0,
                approval: "locked".to_owned(),
                elevate: true,
                cleanable: false,
                running_lock: true,
                note: String::new(),
            },
        ];
        let soa = maint_observe::json_extract::AuditFindingTableSoA::from_findings(&rows);
        assert_eq!(soa.len(), 2);
        assert!(!soa.is_empty());
        assert_eq!(soa.sum_cleanable_bytes(), 1_000_000);
    }
}

#[cfg(feature = "telemetry-digest")]
mod telemetry_digest_aggregator {
    use maint_core::UtcTimestamp;
    use maint_core::{CivilDate, TimeDelta};
    use maint_observe::telemetry_digest::aggregator::DenseBucketIndex;
    use maint_observe::telemetry_digest::types::DigestWindowQuery;
    use maint_observe::telemetry_digest::window::{bucket_key_for_dt, resolve_digest_window};

    #[test]
    fn dense_bucket_index_matches_bucket_key_for_dt() {
        let cfg = maint_core::config::TelemetryDigestCfg {
            timezone_mode: "offset".to_owned(),
            ..Default::default()
        };
        for (preset, tz_min) in [
            ("rolling_24h", 480i32),
            ("rolling_7d", -300),
            ("rolling_7d", 0),
        ] {
            let q = DigestWindowQuery {
                preset: Some(preset.to_owned()),
                tz_offset_minutes: Some(tz_min),
                ..Default::default()
            };
            let now = CivilDate::from_ymd_opt(2026, 12, 10)
                .and_then(|d| d.and_hms_utc(14, 30, 0, 0))
                .unwrap_or_else(UtcTimestamp::now);
            let Ok(win) = resolve_digest_window(&q, &cfg, now) else {
                continue;
            };
            let idx = DenseBucketIndex::from_window(&win);
            let mut probe = win.from_utc;
            while probe <= win.to_utc {
                let bk = bucket_key_for_dt(probe, win.tz_offset_minutes, &win.bucket_kind);
                let expected = win.resolved.bucket_keys.iter().position(|k| k == &bk);
                assert_eq!(
                    idx.index_of(probe),
                    expected,
                    "mismatch for preset={preset} tz={tz_min} probe={probe} bk={bk}"
                );
                probe = probe + TimeDelta::minutes(35);
            }
        }
    }
}

#[cfg(feature = "telemetry-digest")]
mod telemetry_digest {
    use maint_core::{CivilDate, OutPaths, UtcTimestamp};
    use maint_observe::storage_reclaim::ledger_io::reclaim_ledger_path;
    use maint_observe::storage_reclaim::types::ReclaimLedgerEvent;
    use maint_observe::telemetry_digest::*;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Write as _;
    use tempfile::tempdir;

    fn append_test_reclaim_event(out_dir: &std::path::Path, ev: &ReclaimLedgerEvent) {
        let lp = reclaim_ledger_path(out_dir);
        if let Some(par) = lp.parent() {
            let _ = fs::create_dir_all(par);
        }
        let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&lp) else {
            return;
        };
        if let Ok(line) = serde_json::to_string(ev) {
            let _ = writeln!(f, "{line}");
        }
    }

    #[test]
    fn headless_openmetrics_otlp_cloudevents_and_schema_contracts_work() {
        let Ok(out_dir) = tempdir() else { return };
        let Ok(main_dir) = tempdir() else { return };
        let cfg_dir = main_dir.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        let mut obs = maint_core::config::LoggingPolicy::default();
        obs.telemetry_digest.enabled = true;
        obs.telemetry_digest.timezone_mode = "utc".to_owned();
        assert!(
            fs::write(
                cfg_dir.join("logging-policy.json"),
                maint_core::to_pretty_json(&obs).unwrap_or_default()
            )
            .is_ok()
        );

        let now = CivilDate::from_ymd_opt(2026, 12, 5).and_then(|d| d.and_hms_utc(10, 0, 0, 0));
        assert!(now.is_some());
        let Some(now_dt) = now else { return };

        let mut by_vol = BTreeMap::new();
        by_vol.insert("R".to_owned(), 2048.0);
        by_vol.insert("LZX".to_owned(), 512.0);
        let mut by_cat = BTreeMap::new();
        by_cat.insert("CargoSweep".to_owned(), 2048.0);
        append_test_reclaim_event(
            out_dir.path(),
            &ReclaimLedgerEvent {
                schema: 2,
                event_id: "cur-1".to_owned(),
                ts: "2026-12-04T12:00:00Z".to_owned(),
                day: "2026-12-04".to_owned(),
                source: "autogc".to_owned(),
                mode: "AUTO_SAFE".to_owned(),
                op_id: "op-cur".to_owned(),
                realm: "DISK".to_owned(),
                disk_reclaimed_mib: 2048.0,
                by_volume_mib: by_vol.clone(),
                by_category_mib: by_cat.clone(),
                ..Default::default()
            },
        );
        append_test_reclaim_event(
            out_dir.path(),
            &ReclaimLedgerEvent {
                schema: 2,
                event_id: "prev-1".to_owned(),
                ts: "2026-11-26T12:00:00Z".to_owned(),
                day: "2026-11-26".to_owned(),
                source: "autogc".to_owned(),
                mode: "AUTO_SAFE".to_owned(),
                op_id: "op-prev".to_owned(),
                realm: "DISK".to_owned(),
                disk_reclaimed_mib: 1024.0,
                by_volume_mib: by_vol,
                by_category_mib: by_cat,
                ..Default::default()
            },
        );

        let rep_dir = OutPaths::new(out_dir.path()).reports_dir();
        assert!(fs::create_dir_all(&rep_dir).is_ok());
        assert!(
            fs::write(
                OutPaths::new(out_dir.path()).history_metrics(),
                format!(
                    "{}\n",
                    json!({
                        "ts": "2026-12-05T08:00:00Z",
                        "verdict": "HEALTHY",
                        "constraintsPass": 14,
                        "constraintsTot": 14,
                        "systemFreeGib": 165.0,
                        "devFreeGib": 84.0
                    })
                )
            )
            .is_ok()
        );

        let built = build_telemetry_digest_report(
            out_dir.path(),
            main_dir.path(),
            &DigestWindowQuery {
                days: Some(7.0),
                ..Default::default()
            },
            Some(now_dt),
            false,
        );
        assert!(built.is_ok());
        let Ok(built) = built else { return };
        assert_eq!(built.digest.kpis.storage_reclaimed_gib, 2.0);
        assert_eq!(built.digest.domains.storage_reclaim.reclaimed_prev_gib, 1.0);
        assert_eq!(built.digest.kpis.storage_delta_pct, Some(100.0));
        assert_eq!(built.digest.kpis.audit_healthy_pct, Some(100.0));
        assert_eq!(
            built
                .digest
                .domains
                .storage_reclaim
                .by_volume_gib
                .get("R")
                .copied(),
            Some(2.0)
        );
        assert!(built.digest.artifacts.json.ends_with(".json"));

        let om = render_openmetrics_1_0(&built.digest);
        assert!(om.contains("# TYPE maint_storage_reclaimed_bytes gauge"));
        assert!(om.contains("# TYPE maint_series_storage_cumulative_bytes counter"));
        assert!(om.contains("# UNIT maint_series_storage_cumulative_bytes bytes"));
        assert!(om.contains("maint_series_storage_cumulative_bytes_total{"));
        assert!(!om.contains("_gb_bytes"));
        assert!(!om.contains("_pct_ratio"));
        assert!(om.contains("maint_telemetry_push_last_latency_seconds "));
        assert!(om.contains("volume=\"R\""));
        assert!(om.ends_with("# EOF\n"));

        let otlp = build_otlp_metrics_json(&built.digest);
        assert!(
            otlp.pointer("/resourceMetrics/0/scopeMetrics/0/metrics/0/name")
                .and_then(serde_json::Value::as_str)
                .is_some()
        );
        assert!(
            otlp.pointer(
                "/resourceMetrics/0/scopeMetrics/0/metrics/0/sum/dataPoints/0/startTimeUnixNano"
            )
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| s != "0")
        );
        let res_attrs = otlp
            .pointer("/resourceMetrics/0/resource/attributes")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(
            res_attrs
                .iter()
                .all(|a| a.get("key").and_then(|k| k.as_str()) != Some("maint.window.kind")),
            "maint.window.kind must live on data point attributes, not resource.attributes"
        );
        let traces = build_otlp_traces_json(out_dir.path(), main_dir.path(), 24, 10);
        assert_eq!(
            traces
                .pointer("/resourceSpans/0/scopeSpans/0/spans")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len),
            0,
            "OTLP traces must not fabricate synthetic spans"
        );

        let schema = build_telemetry_json_schema_2020_12();
        assert_eq!(
            schema.get("$schema").and_then(serde_json::Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema")
        );
        assert!(schema.pointer("/$defs/TelemetryCloudEventDataV1").is_some());
        assert_eq!(
            schema
                .pointer("/$defs/TelemetryCloudEventV1/properties/dataschema/format")
                .and_then(serde_json::Value::as_str),
            Some("uri")
        );
        let asyncapi = build_telemetry_asyncapi_3_1();
        assert!(asyncapi.contains("asyncapi: '3.1.0'"));
        let expected_default_ipc = format!(
            "host: '{}'",
            maint_core::config::catalog::default_digest_ipc_endpoint()
        );
        assert!(asyncapi.contains(&expected_default_ipc));
        assert!(asyncapi.contains("/v1/telemetry/stream"));
        assert!(
            asyncapi.contains("channels:\n  telemetryPushSse:\n    address: /v1/telemetry/stream")
        );
        assert!(asyncapi.contains("operations:\n  receiveTelemetrySse:\n    action: receive"));
        assert!(!asyncapi.contains("/mcp/notifications"));
        assert!(!asyncapi.contains("/v1/telemetry/health"));
        assert!(!asyncapi.contains("/v1/telemetry/snapshot"));
        assert!(asyncapi.contains("TelemetryCloudEventV1:"));
        let quoted = maint_observe::telemetry_digest::build_telemetry_asyncapi_3_1_with(
            "http://[::1]:4000",
            "unix:///tmp/owner's.sock\nchannels: override",
        );
        assert!(quoted.contains("    host: '[::1]:4000'"));
        assert!(quoted.contains("    address: 'unix:///tmp/owner''s.sock channels: override'"));
        assert_eq!(quoted.matches("\nchannels:").count(), 1);

        let ce_data = build_digest_cloud_event_data(&built.digest);
        let ce_res = build_cloud_event_envelope(
            1,
            maint_core::open_bus::CLOUD_EVENT_DIGEST_READY,
            &built.digest.window.kind,
            ce_data,
            None,
            Some(now_dt),
        );
        assert!(
            ce_res.is_ok(),
            "cloud event build failed: {:?}",
            ce_res.err()
        );
        let Ok(ce) = ce_res else { return };
        for invalid in ["", "digest_ready", "dev.maint..v1", "dev.maint.bad\nname"] {
            assert!(
                build_cloud_event_envelope(1, invalid, "fixture", ce.data.clone(), None, None)
                    .is_err()
            );
        }
        assert_eq!(ce.time, now_dt.format_iso_nanos_z_stack(&mut [0; 30]));
        assert_eq!(ce.specversion, "1.0");
        assert_eq!(
            ce.event_type,
            maint_core::open_bus::CLOUD_EVENT_DIGEST_READY
        );
        assert_eq!(ce.datacontenttype, "application/json");
        assert_eq!(
            ce.dataschema,
            format!("{DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI}#/$defs/TelemetryCloudEventDataV1")
        );
        assert!(serialize_cloud_event_json(&ce).is_ok());
        assert!(
            build_cloud_event_dataschema(Some("/relative/path"), None).is_err(),
            "CloudEvents v1.0.2 dataschema must reject non-absolute URIs"
        );

        // Disabling compare_previous_period suppresses previous-period delta calculation
        let Ok(main_dir_no_prev) = tempdir() else {
            return;
        };
        let cfg_dir_no_prev = main_dir_no_prev.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir_no_prev).is_ok());
        obs.telemetry_digest.compare_previous_period = false;
        assert!(
            fs::write(
                cfg_dir_no_prev.join("logging-policy.json"),
                maint_core::to_pretty_json(&obs).unwrap_or_default()
            )
            .is_ok()
        );
        let no_prev = compute_telemetry_digest(
            out_dir.path(),
            main_dir_no_prev.path(),
            &DigestWindowQuery {
                days: Some(7.0),
                ..Default::default()
            },
            Some(now_dt),
        );
        assert!(no_prev.is_ok());
        if let Ok(d) = no_prev {
            assert_eq!(d.domains.storage_reclaim.reclaimed_prev_gib, 0.0);
            assert_eq!(d.kpis.storage_delta_pct, None);
        }
    }

    #[test]
    fn otlp_logs_and_openmetrics_log_counters_work() {
        let Ok(td) = tempfile::tempdir() else { return };
        let out_dir = td.path().join("out");
        let main_dir = td.path().join("main");
        let logs_dir = OutPaths::new(&out_dir).logs_dir();
        let _ = std::fs::create_dir_all(&logs_dir);
        let _ = std::fs::create_dir_all(&main_dir);
        let ts = UtcTimestamp::now().to_iso_z();
        let line = json!({
            "ts": ts,
            "level": "WARN",
            "sev": 13,
            "component": "maintd-user",
            "event": "tz_flap",
            "opId": "op-1",
            "traceId": "0123456789abcdef0123456789abcdef",
            "domain": "NET",
            "sigId": "NET-11223344",
            "outcome": "failure",
            "message": "Bearer secret_tok_99 failure",
        });
        let _ = std::fs::write(logs_dir.join("maintenance.jsonl"), format!("{line}\n"));

        let otlp = build_otlp_logs_json(&out_dir, &main_dir, 24, 50);
        let recs = otlp
            .pointer("/resourceLogs/0/scopeLogs/0/logRecords")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0]["severityNumber"], 13);
        assert_eq!(recs[0]["traceId"], "0123456789abcdef0123456789abcdef");
        let body = recs[0]["body"]["stringValue"].as_str().unwrap_or("");
        assert!(!body.contains("secret_tok_99"));
        assert!(body.contains("Bearer ***"));

        let built = build_telemetry_digest_report(
            &out_dir,
            &main_dir,
            &DigestWindowQuery::default(),
            None,
            false,
        );
        assert!(built.is_ok());
        if let Ok(b) = built {
            let om = render_openmetrics_1_0(&b.digest);
            assert!(om.contains("maint_log_events_total"));
        }
    }

    #[test]
    fn telemetry_json_schema_matches_serialized_digest_and_cloudevent_1_to_1() {
        let schema = build_telemetry_json_schema_2020_12();
        let snap_def = schema.pointer("/$defs/MaintTelemetrySnapshotV1");
        let ce_def = schema.pointer("/$defs/TelemetryCloudEventV1");
        assert!(snap_def.is_some() && ce_def.is_some());

        let sample = MaintTelemetryDigestV1 {
            schema_version: "1.0".to_owned(),
            generated_at_utc: "2026-12-07T00:00:00Z".to_owned(),
            window: ResolvedDigestWindow {
                kind: "rolling_7d".to_owned(),
                label: "last 7d".to_owned(),
                from_utc: "2026-11-30T00:00:00Z".to_owned(),
                to_utc: "2026-12-07T00:00:00Z".to_owned(),
                prev_from_utc: "2026-11-23T00:00:00Z".to_owned(),
                prev_to_utc: "2026-11-30T00:00:00Z".to_owned(),
                duration_hours: 168.0,
                bucket_kind: "day".to_owned(),
                tz_offset_minutes: 0,
                bucket_keys: vec!["2026-12-07".to_owned()],
            },
            kpis: DigestKpis::default(),
            domains: DigestDomains {
                storage_reclaim: Default::default(),
                memory_file_cache: Default::default(),
                audit_health: Default::default(),
                ai_sessions: Default::default(),
                network_health: Default::default(),
            },
            curves: vec![QuantitativeCurve {
                id: "storage_reclaimed_daily".to_owned(),
                title: "Storage".to_owned(),
                domain: "storage_reclaim".to_owned(),
                metric_kind: "gauge".to_owned(),
                aggregation: "sum".to_owned(),
                unit: "GiB".to_owned(),
                secondary_unit: None,
                thresholds: vec![CurveThreshold {
                    label: "t".to_owned(),
                    value: 1.0,
                    severity: "green".to_owned(),
                }],
                points: vec![CurvePoint {
                    bucket: "2026-12-07".to_owned(),
                    label: "12-07".to_owned(),
                    value: Some(1.5),
                    prev_value: None,
                    secondary: None,
                    min: None,
                    max: None,
                }],
                stats: CurveSummaryStats::default(),
            }],
            insights: vec![DigestInsightItem {
                code: "DIGEST-OK".to_owned(),
                severity: "info".to_owned(),
                message: "healthy".to_owned(),
            }],
            artifacts: DigestArtifactRefs {
                json: "a.json".to_owned(),
                openmetrics: "a.prom".to_owned(),
                otlp_json: "a-otlp.json".to_owned(),
                history_jsonl: "hist.jsonl".to_owned(),
            },
        };
        let v = maint_core::to_json_value(&sample).unwrap_or(serde_json::Value::Null);
        let check_required = |obj: &serde_json::Value, req_ptr: &str| {
            let req = schema
                .pointer(req_ptr)
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default();
            for r in req {
                if let Some(k) = r.as_str() {
                    assert!(
                        obj.get(k).is_some(),
                        "missing required key `{k}` for {req_ptr}"
                    );
                }
            }
        };
        check_required(&v, "/$defs/MaintTelemetrySnapshotV1/required");
        if let Some(win) = v.get("window") {
            check_required(
                win,
                "/$defs/MaintTelemetrySnapshotV1/properties/window/required",
            );
        }
        if let Some(ins0) = v.pointer("/insights/0") {
            check_required(
                ins0,
                "/$defs/MaintTelemetrySnapshotV1/properties/insights/items/required",
            );
        }
        if let Some(art) = v.get("artifacts") {
            check_required(
                art,
                "/$defs/MaintTelemetrySnapshotV1/properties/artifacts/required",
            );
        }
        if let Some(c0) = v.pointer("/curves/0") {
            check_required(
                c0,
                "/$defs/MaintTelemetrySnapshotV1/properties/curves/items/required",
            );
        }
        if let Some(p0) = v.pointer("/curves/0/points/0") {
            check_required(p0, "/$defs/CurvePointV1/required");
        }
        if let Some(kpis_v) = v.get("kpis") {
            check_required(kpis_v, "/$defs/DigestKpisV1/required");
        }
        for dom_k in [
            "storageReclaim",
            "memoryFileCache",
            "auditHealth",
            "aiSessions",
        ] {
            if let Some(dom_v) = v.pointer(&format!("/domains/{dom_k}")) {
                check_required(
                    dom_v,
                    &format!(
                        "/$defs/MaintTelemetrySnapshotV1/properties/domains/properties/{dom_k}/required"
                    ),
                );
            }
        }
        let ce = TelemetryCloudEventV1 {
            specversion: "1.0".to_owned(),
            id: "ce-schema-1".to_owned(),
            source: "urn:maint:host-kernel".to_owned(),
            event_type: "dev.maint.telemetry.digest.ready.v1".to_owned(),
            subject: "rolling_7d".to_owned(),
            time: "2026-12-09T00:00:00Z".to_owned(),
            datacontenttype: "application/json".to_owned(),
            dataschema: format!(
                "{DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI}#/$defs/TelemetryCloudEventDataV1"
            ),
            maintseq: 1,
            data: TelemetryCloudEventDataV1 {
                window_kind: "rolling_7d".to_owned(),
                window_label: "Rolling 7d".to_owned(),
                kpis: DigestKpis::default(),
                series_ids: vec!["storage_reclaimed_gib".to_owned()],
                delta_highlights: vec!["ok".to_owned()],
            },
        };
        let ce_val = maint_core::to_json_value(&ce).unwrap_or(serde_json::Value::Null);
        check_required(&ce_val, "/$defs/TelemetryCloudEventV1/required");
        if let Some(ce_data) = ce_val.get("data") {
            check_required(ce_data, "/$defs/TelemetryCloudEventDataV1/required");
        }
        let lh = maint_observe::logs::LogHealthSnapshot::default();
        let lh_val = maint_core::to_json_value(&lh).unwrap_or(serde_json::Value::Null);
        check_required(&lh_val, "/$defs/LogHealthV1/required");
        if let Some(rm) = lh_val.get("runtimeMetrics") {
            check_required(rm, "/$defs/LogHealthV1/properties/runtimeMetrics/required");
        }
    }

    #[test]
    fn digest_reads_token_analytics_and_splits_ai_curves() {
        let Ok(out_dir) = tempfile::tempdir() else {
            return;
        };
        let Ok(main_dir) = tempfile::tempdir() else {
            return;
        };
        let sess_dir = OutPaths::new(out_dir.path()).analytics_sessions_dir();
        assert!(fs::create_dir_all(&sess_dir).is_ok());

        let today = UtcTimestamp::now().to_ymd();
        let tok_json = serde_json::json!({
            "schemaVersion": 1,
            "generatedAt": UtcTimestamp::now().to_rfc3339(),
            "last7d": {
                "requests": 120,
                "errorRequests": 2,
                "inTokens": 50000,
                "outTokens": 10000,
                "cacheReadTokens": 950000,
                "reasoningTokens": 500,
                "cacheHitPct": 95.0,
                "costUsd": 12.3456
            },
            "byAgent": [
                {
                    "agent": "antigravity",
                    "requests": 100,
                    "inTokens": 40000,
                    "outTokens": 8000,
                    "cacheReadTokens": 800000,
                    "cacheHitPct": 95.2,
                    "costUsd": 10.5
                }
            ],
            "daily14d": [
                {
                    "day": today,
                    "requests": 120,
                    "cacheHitPct": 95.0,
                    "costUsd": 12.34
                }
            ]
        });
        assert!(
            fs::write(
                OutPaths::new(out_dir.path()).token_analytics_latest(),
                tok_json.to_string()
            )
            .is_ok()
        );

        let d_cached = compute_telemetry_digest(
            out_dir.path(),
            main_dir.path(),
            &DigestWindowQuery::default(),
            None,
        );
        assert!(d_cached.is_ok());
        if let Ok(d) = d_cached {
            #[cfg(feature = "sqlite-sessions")]
            {
                assert_eq!(d.domains.ai_sessions.data_source, "sqlite_usage_ledger");
                assert_eq!(d.kpis.ai_requests, 0);
            }
            #[cfg(not(feature = "sqlite-sessions"))]
            {
                assert_eq!(d.domains.ai_sessions.data_source, "cached_token_analytics");
                assert_eq!(d.kpis.ai_requests, 120);
                assert!(d.curves.iter().any(|c| c.id == "ai_cache_hit_ratio"));
                assert!(d.curves.iter().any(|c| c.id == "ai_cost_usd"));
            }
        }
    }
}

#[cfg(feature = "telemetry-digest")]
mod telemetry_digest_push_reader {
    use maint_core::OutPaths;
    use maint_observe::telemetry_digest::{
        DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI, TelemetryCloudEventDataV1, TelemetryCloudEventV1,
        read_push_stream_since,
    };

    #[test]
    fn read_push_stream_since_tail_scan_respects_after_seq_and_limit() {
        let Ok(td) = tempfile::tempdir() else { return };
        let stream_p = OutPaths::new(td.path()).telemetry_push_stream_jsonl();
        if let Some(par) = stream_p.parent() {
            let _ = std::fs::create_dir_all(par);
        }
        let mut lines = String::with_capacity(64 * 1024);
        for seq in 1..=350u64 {
            let ev = TelemetryCloudEventV1 {
                specversion: "1.0".to_owned(),
                id: format!("ce-{seq:04}"),
                source: "urn:maint:host-kernel".to_owned(),
                event_type: "dev.maint.telemetry.digest.ready.v1".to_owned(),
                subject: format!("subject-padding-{}", "x".repeat(160)),
                time: "2026-12-06T00:00:00Z".to_owned(),
                datacontenttype: "application/json".to_owned(),
                dataschema: format!(
                    "{DEFAULT_CLOUDEVENT_SCHEMA_BASE_URI}#/$defs/TelemetryCloudEventDataV1"
                ),
                maintseq: seq,
                data: TelemetryCloudEventDataV1 {
                    window_kind: "1h".to_owned(),
                    window_label: "last 1h".to_owned(),
                    kpis: Default::default(),
                    series_ids: vec!["cpu".to_owned()],
                    delta_highlights: vec!["ok".to_owned()],
                },
            };
            if let Ok(js) = serde_json::to_string(&ev) {
                lines.push_str(&js);
                lines.push('\n');
            }
        }
        assert!(std::fs::write(&stream_p, lines).is_ok());

        let got_tail = read_push_stream_since(td.path(), 346, 50);
        assert_eq!(
            got_tail.iter().map(|e| e.maintseq).collect::<Vec<_>>(),
            vec![347, 348, 349, 350]
        );
        assert!(read_push_stream_since(td.path(), 350, 50).is_empty());

        let got_limited = read_push_stream_since(td.path(), 10, 5);
        assert_eq!(
            got_limited.iter().map(|e| e.maintseq).collect::<Vec<_>>(),
            vec![11, 12, 13, 14, 15]
        );
    }
}
