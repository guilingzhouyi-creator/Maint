pub mod docs;
pub mod evaluator;
mod hw_probe;
pub mod net_sec;
mod probe_helpers;
pub mod report;
pub mod rules;
pub mod runner;
pub mod triage;

pub use docs::{verify_docs_contract, DocCheckItem, DocsVerifyReport};
pub use evaluator::classify_constraints;
pub use net_sec::{
    evaluate_catalog_tasks_health, parse_schtasks_xml_highest, parse_wsl_audit_output,
    ManagedTaskHealthItem, TaskCatalogHealthSummary, WslAuditSnapshot, SCHED_NON_FAILURE_CODES,
};
pub use rules::{ConstraintRegistry, ConstraintSpec, CONSTRAINT_SPECS};
pub use runner::{
    run_audit, run_audit_with_sink, AuditConstraintRow, AuditOpts, AuditRunResult, AuditScope,
};

#[cfg(test)]
mod tests {
    use super::{
        classify_constraints, parse_schtasks_xml_highest, parse_wsl_audit_output,
        verify_docs_contract, AuditConstraintRow,
    };
    use maint_core::sync::write_atomic_utf8;
    use serde_json::json;

    #[test]
    fn con_constraint_verdict_classification_respects_severity() {
        let pass_only = vec![AuditConstraintRow {
            id: "CON-DISK-01".to_owned(),
            pass: true,
            sev: std::borrow::Cow::Borrowed("S0_INFO"),
            tier: std::borrow::Cow::Borrowed("T2"),
            detail: "ok".to_owned(),
        }];
        assert_eq!(classify_constraints(&pass_only), ("HEALTHY", 0));

        let med = vec![AuditConstraintRow {
            id: "CON-MEM-01".to_owned(),
            pass: false,
            sev: std::borrow::Cow::Borrowed("S2_MEDIUM"),
            tier: std::borrow::Cow::Borrowed("T3"),
            detail: "warn".to_owned(),
        }];
        assert_eq!(classify_constraints(&med), ("ATTENTION", 10));

        let crit = vec![AuditConstraintRow {
            id: "CON-PORT-04".to_owned(),
            pass: false,
            sev: std::borrow::Cow::Borrowed("S4_CRITICAL"),
            tier: std::borrow::Cow::Borrowed("T3"),
            detail: "crit".to_owned(),
        }];
        assert_eq!(classify_constraints(&crit), ("BLOCKED", 10));
    }

    #[test]
    fn evaluate_catalog_tasks_health_flags_failed_stuck_and_overdue_tasks() {
        use maint_core::config::{ScheduledTaskTemplateSpec, TaskHealthPolicyCfg};
        use maint_win32::win_tasks::{ScheduledTaskInfo, TaskRunState};
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-08T12:00:00Z")
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or_else(|_| chrono::Utc::now());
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

        let summary = super::evaluate_catalog_tasks_health(&templates, &live, now);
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
        let opt_sum = super::evaluate_catalog_tasks_health(&[opt_missing], &[], now);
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
                &docs_dir.join("08-history.md"),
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
            let _ = write_atomic_utf8(&dir.path().join("ports.json"), r#"{"schema":3}"#);
            let _ = write_atomic_utf8(
                &dir.path().join("AGENTS.md"),
                "# Agents\n> 最后验证：2026-11-30\n- See [History](docs/08-history.md) §H1\n",
            );
            let docs_dir = dir.path().join("docs");
            let _ = std::fs::create_dir_all(&docs_dir);
            let _ = write_atomic_utf8(
                &docs_dir.join("01-ports.md"),
                "# Ports\n> 最后验证：2026-11-30\n| k | v |\n|---|---|\n| up | 8329 |\n",
            );
            let _ = write_atomic_utf8(
                &docs_dir.join("08-history.md"),
                "# History\n> 最后验证：2026-11-30\n| # | a | b | c |\n|---|---|---|---|\n| H1 | x | y | z |\n",
            );
            let res = verify_docs_contract(dir.path(), None);
            assert!(res.is_ok());
            if let Ok(rep) = res {
                assert_eq!(rep.failed_count, 0, "unexpected failures: {:?}", rep.checks);
            }

            let _ = write_atomic_utf8(
                &docs_dir.join("01-ports.md"),
                "# Ports\n> 最后验证：2026-12-06\n- Phase 2 update\n| k | v |\n|---|---|\n| up | 8329 |\n",
            );
            let bad_res = verify_docs_contract(dir.path(), None);
            assert!(bad_res.is_ok());
            if let Ok(rep) = bad_res {
                assert!(rep
                    .checks
                    .iter()
                    .any(|c| c.check == "no_internal_jargon" && !c.ok));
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
    fn triage_routes_con_mem_03_to_live_memcache_report_with_detail() {
        let rows = vec![AuditConstraintRow {
            id: "CON-MEM-03".to_owned(),
            pass: false,
            sev: std::borrow::Cow::Borrowed("S2_WARN"),
            tier: std::borrow::Cow::Borrowed("T1_USER_AUTO_SAFE"),
            detail: "Ghost=1[msedgewebview2(17628:573.1MB/3.81x)], HandleLeak=0, Standby=16.1GB, ProcPriv=14.2GB".to_owned(),
        }];
        let acts = super::triage::build_next_actions(&rows, &json!({}), "C:");
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0]["id"], "inspect.con-mem-03");
        assert!(acts[0]["reason"]
            .as_str()
            .is_some_and(|s| s.contains("msedgewebview2(17628:573.1MB/3.81x)")));
        assert_eq!(acts[0]["cliArgs"][0], "report");
        assert_eq!(acts[0]["cliArgs"][1], "memcache");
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
        let found = super::net_sec::discover_host_vhdx_footprints(&td.path().to_string_lossy());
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
        super::evaluator::evaluate_network_constraints(&skipped_dirty, |id, pass, _esc, detail| {
            rows.push((id.to_owned(), pass, detail))
        });
        let con4 = rows.iter().find(|r| r.0 == "CON-PORT-04");
        assert!(con4.is_some());
        if let Some((_, pass, detail)) = con4 {
            assert!(!pass, "CON-PORT-04 must fail on dirty proxyHygiene");
            assert!(detail.contains("orphan_cascade_state"));
        }

        let skipped_clean = json!({
            "skipped": true,
            "reason": "network_profile.enabled=false",
            "proxyHygiene": { "ok": true, "issues": [] }
        });
        let mut clean_rows = Vec::new();
        super::evaluator::evaluate_network_constraints(&skipped_clean, |id, pass, _esc, detail| {
            clean_rows.push((id.to_owned(), pass, detail))
        });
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
        super::evaluator::evaluate_network_constraints(&quick_dirty, |id, pass, _esc, detail| {
            quick_rows.push((id.to_owned(), pass, detail))
        });
        assert_eq!(quick_rows.len(), 1);
        assert_eq!(quick_rows[0].0, "CON-PORT-04");
        assert!(!quick_rows[0].1);
        assert!(quick_rows[0].2.contains("scope=Quick"));

        let triage_rows = vec![AuditConstraintRow {
            id: "CON-PORT-04".to_owned(),
            pass: false,
            tier: std::borrow::Cow::Borrowed("T3_ELEVATED_BATCH"),
            sev: std::borrow::Cow::Borrowed("S4_CRITICAL"),
            detail: quick_rows[0].2.clone(),
        }];
        let actions = super::triage::build_next_actions(&triage_rows, &json!({}), "C:");
        assert!(actions
            .iter()
            .any(|a| a.get("id").and_then(serde_json::Value::as_str) == Some("doh.restore_full")));
    }
}
