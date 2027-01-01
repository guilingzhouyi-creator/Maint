//! Migrated external unit/contract tests for `maint-core` (zero `#[cfg(test)]` in `src/`).

mod capabilities {
    use maint_core::capabilities::*;

    #[test]
    fn parse_wslconfig_settings_extracts_reclaim_and_sparse_flags() {
        let raw = "\
    # global WSL settings
    [wsl2]
    memory=12GB
    [experimental]
    autoMemoryReclaim=gradual # reclaim idle page cache
    sparseVhd = true
    ";
        let (reclaim, sparse) = parse_wslconfig_settings(raw);
        assert_eq!(reclaim.as_deref(), Some("gradual"));
        assert_eq!(sparse, Some(true));
    }
}

mod config_catalog_paths {
    use maint_core::config::catalog::paths::*;
    use maint_core::version::SemVer3;
    use std::path::Path;

    #[test]
    fn path_library_resolvers_build_expected_canonical_paths() {
        let home = Path::new(r"C:\Maintenance");
        let hp = HomePaths::new(home);
        assert_eq!(hp.policy(), home.join("config").join("policy.json"));
        assert_eq!(
            hp.policy_local(),
            home.join("config").join("policy.local.json")
        );
        let expected_maint = format!("maint{}", maint_core::platform_ports().identity.exe_suffix);
        assert_eq!(hp.maint_exe(), home.join("bin").join(expected_maint));
        assert_eq!(
            hp.deployments_ledger(),
            home.join("releases").join("deployments.jsonl")
        );

        let out = Path::new(r"C:\Out");
        let op = OutPaths::new(out);
        assert_eq!(
            op.usage_ledger_sqlite(),
            out.join("analytics")
                .join("sessions")
                .join("usage-ledger.sqlite")
        );
        assert_eq!(
            op.scan_zones_cache(),
            out.join("state").join("scan-zones-cache.json")
        );
        assert_eq!(op.incidents_dir(), out.join("logs").join("incidents"));
        assert_eq!(
            op.distill_index(),
            out.join("logs")
                .join("incidents")
                .join("distill-index.json")
        );
        assert_eq!(
            op.context_analytics_latest(),
            out.join("analytics")
                .join("context")
                .join("context-analytics-latest.json")
        );
        assert_eq!(
            op.context_audit_latest_json(),
            out.join("reports").join("context-audit-latest.json")
        );

        let repo = Path::new(r"D:\src\Maint");
        let rp = RepoPaths::new(repo);
        let v = SemVer3::new(0, 13, 1);
        assert_eq!(
            rp.baseline_json(),
            repo.join("benches").join("baseline.json")
        );
        assert_eq!(
            rp.release_dossier_md(v),
            repo.join("docs")
                .join("releases")
                .join("v0.x")
                .join("v0.13.1.md")
        );
    }
}

mod config_overlay_tests {
    use maint_core::config::{ExternalReadOnlySourceSpec, LoggingPolicy, Policy};

    #[test]
    fn optional_overlay_blanks_are_absent_but_core_is_strict() {
        let Ok(dir) = maint_core::sync::TempStageDir::create("maint_overlay_blank") else {
            return;
        };
        let base = dir
            .path()
            .join(maint_core::config::catalog::FILE_POLICY_JSON);
        let local = dir
            .path()
            .join(maint_core::config::catalog::FILE_POLICY_LOCAL_JSON);
        assert!(maint_core::sync::write_atomic_utf8(&base, r#"{"keep":true}"#).is_ok());
        for blank in ["", " \r\n\t", "\u{feff} \n"] {
            assert!(maint_core::sync::write_atomic_utf8(&local, blank).is_ok());
            assert_eq!(
                maint_core::config::load_json_with_local_overlay(&base).ok(),
                Some(serde_json::json!({"keep":true}))
            );
        }
        assert!(maint_core::sync::write_atomic_utf8(&base, " ").is_ok());
        assert!(maint_core::config::load_json_with_local_overlay(&base).is_err());
    }

    #[test]
    fn invalid_overlay_survives_patch_and_partial_reset() {
        let Ok(dir) = maint_core::sync::TempStageDir::create("maint_overlay_invalid") else {
            return;
        };
        let base = dir
            .path()
            .join(maint_core::config::catalog::FILE_POLICY_JSON);
        let local = dir
            .path()
            .join(maint_core::config::catalog::FILE_POLICY_LOCAL_JSON);
        for invalid in ["{", "null", "[]", "false"] {
            assert!(maint_core::sync::write_atomic_utf8(&local, invalid).is_ok());
            assert!(
                maint_core::pool::update_config_local_overlay(
                    &base,
                    &[("/key", true.into())],
                    false
                )
                .is_err()
            );
            assert!(maint_core::pool::reset_config_local_overlay(&base, &["/key"]).is_err());
            assert_eq!(
                maint_core::sync::read_utf8_no_bom(&local).ok().as_deref(),
                Some(invalid)
            );
        }
    }

    #[test]
    fn policy_and_logging_load_merge_site_local_overlays_recursively() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg_dir = td.path().join("config");
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());

        let base_pol = serde_json::json!({
            "version": "2.0",
            "system_drive": "C:",
            "dev_drive_root": "",
            "thresholds": {
                "system_volume_free_healthy_gib": 100.0,
                "system_volume_free_critical_gib": 80.0
            },
            "code_roots": []
        });
        let local_pol = serde_json::json!({
            "dev_drive_root": "D:\\",
            "thresholds": {
                "system_volume_free_critical_gib": 75.0
            },
            "code_roots": ["D:\\Work"]
        });
        assert!(std::fs::write(cfg_dir.join("policy.json"), base_pol.to_string()).is_ok());
        assert!(std::fs::write(cfg_dir.join("policy.local.json"), local_pol.to_string()).is_ok());

        let loaded = Policy::load_from_main_dir(td.path());
        assert!(loaded.is_ok(), "overlay policy failed: {:?}", loaded.err());
        if let Ok(pol) = loaded {
            assert_eq!(pol.version, "2.0");
            assert_eq!(pol.dev_drive_root, r"D:\");
            assert!((pol.thresholds.system_volume_free_healthy_gib - 100.0).abs() < 1e-6);
            assert!((pol.thresholds.system_volume_free_critical_gib - 75.0).abs() < 1e-6);
            assert_eq!(pol.code_roots, vec![r"D:\Work".to_owned()]);
        }

        let base_log = serde_json::json!({
            "schema": 3,
            "distill": {
                "enabled": true,
                "adjacentDays": 3,
                "externalReadOnlySources": ["%LOCALAPPDATA%\\base.log"]
            }
        });
        let local_log = serde_json::json!({
            "distill": {
                "externalReadOnlySources": ["D:\\site\\extra.log"]
            }
        });
        assert!(std::fs::write(cfg_dir.join("logging-policy.json"), base_log.to_string()).is_ok());
        assert!(
            std::fs::write(
                cfg_dir.join("logging-policy.local.json"),
                local_log.to_string()
            )
            .is_ok()
        );

        let lp = LoggingPolicy::load_or_default(td.path());
        assert!(lp.distill.enabled);
        assert_eq!(lp.distill.adjacent_days, 3);
        assert_eq!(
            lp.distill.external_read_only_sources,
            vec![ExternalReadOnlySourceSpec::Path(
                r"D:\site\extra.log".to_owned()
            )]
        );
    }
}

mod config_network_cfg {
    use maint_core::config::network_cfg::*;

    #[test]
    fn normalized_port_map_handles_scattered_ports_and_custom_proxies_in_o1() {
        let observed = vec![
            (
                10808,
                "custom-proxy-a.exe".to_owned(),
                "LoopbackOnly".to_owned(),
            ),
            (
                3435,
                "llama-server.exe".to_owned(),
                "LoopbackOnly".to_owned(),
            ),
            (5432, "postgres.exe".to_owned(), "LoopbackOnly".to_owned()),
            (3000, "node.exe".to_owned(), "LoopbackOnly".to_owned()),
            (
                2080,
                "custom-proxy-b.exe".to_owned(),
                "LoopbackOnly".to_owned(),
            ),
        ];
        // Neutral baseline has no built-in vendor proxies until supplied via overrides or ports.json.
        let neutral_map = NormalizedPortMap::from_ports_and_observed(None, &observed);
        assert!(neutral_map.detected_proxies().is_empty());
        assert_eq!(
            neutral_map.lookup(10808).map(|e| e.category),
            Some(PortAppCategory::LocalService)
        );

        let ov = maint_core::config::CatalogOverridesDoc {
            proxy_stacks: Some(maint_core::config::ProxyStackCatalogOverrideCfg {
                disable_ids: Vec::new(),
                stacks: vec![
                    maint_core::config::ProxyStackOverrideSpec {
                        id: "proxy-a".to_owned(),
                        label: "Custom Proxy A".to_owned(),
                        process_names: vec!["custom-proxy-a".to_owned()],
                        default_ports: vec![10808],
                        default_protocol: "socks5".to_owned(),
                        is_bridge: false,
                    },
                    maint_core::config::ProxyStackOverrideSpec {
                        id: "proxy-b".to_owned(),
                        label: "Custom Proxy B".to_owned(),
                        process_names: vec!["custom-proxy-b".to_owned()],
                        default_ports: vec![2080],
                        default_protocol: "mixed".to_owned(),
                        is_bridge: false,
                    },
                ],
            }),
            ..Default::default()
        };
        let map =
            NormalizedPortMap::from_ports_and_observed_with_overrides(None, &observed, Some(&ov));
        assert_eq!(
            map.lookup(10808).map(|e| e.category),
            Some(PortAppCategory::ProxyUpstream)
        );
        assert_eq!(
            map.lookup(10808).and_then(|e| e.proxy_stack_id.as_deref()),
            Some("proxy-a")
        );
        assert_eq!(
            map.lookup(2080).and_then(|e| e.proxy_stack_id.as_deref()),
            Some("proxy-b")
        );
        assert_eq!(
            map.lookup(3435).map(|e| e.category),
            Some(PortAppCategory::AiInference)
        );
        assert_eq!(
            map.lookup(5432).map(|e| e.category),
            Some(PortAppCategory::Database)
        );
        assert_eq!(
            map.lookup(3000).map(|e| e.category),
            Some(PortAppCategory::DevServer)
        );
        assert_eq!(map.detected_proxies().len(), 2);

        let tpl = PortsConfig::build_neutral_managed_template(&observed);
        assert!(tpl.bands.contains_key("localServices"));
        assert!(tpl.bands.contains_key("aiInference"));
        assert!(tpl.bands.contains_key("databaseCache"));
        assert!(tpl.bands.contains_key("devTooling"));
        assert_eq!(tpl.band_plan.len(), 1);
    }

    #[test]
    fn custom_port_app_rules_preserve_open_category_band_and_protocol() {
        let mut ov = maint_core::config::CatalogOverridesDoc::default();
        ov.port_app_rules
            .push(maint_core::config::PortAppRuleOverrideSpec {
                process_substr: "my-custom-broker".to_owned(),
                category_id: "EventBroker".to_owned(),
                band_id: "messagingMesh".to_owned(),
                protocol: "grpc".to_owned(),
            });
        let cls = classify_observed_listener_with_overrides(
            &ov,
            9092,
            "my-custom-broker.exe",
            "LoopbackOnly",
        );
        assert_eq!(cls.category_label.as_ref(), "EventBroker");
        assert_eq!(cls.band_id.as_ref(), "messagingMesh");
        assert_eq!(cls.protocol.as_ref(), "grpc");
    }
}

mod config_policy_https_probe_cfg {
    use maint_core::config::policy::https_probe_cfg::*;
    use maint_core::config::{NetworkConfig, NetworkProfileCfg};
    use maint_core::error::{MaintError, Result};
    use serde_json::json;
    use std::fs;

    fn enabled_probe() -> HttpsProbeCfg {
        HttpsProbeCfg {
            enabled: true,
            proxy: "127.0.0.1:8329".to_owned(),
            targets: vec![HttpsProbeTarget {
                id: "media".to_owned(),
                url: "https://media.example.org/check".to_owned(),
            }],
            ..HttpsProbeCfg::default()
        }
    }

    #[test]
    fn network_presets_default_to_a_disabled_https_probe() {
        for profile in [
            NetworkProfileCfg::default(),
            NetworkProfileCfg::preset_auto_proxy(),
            NetworkProfileCfg::preset_local_ports(),
            NetworkProfileCfg::preset_relay_doh(),
        ] {
            assert_eq!(profile.https_probe, HttpsProbeCfg::default());
            assert!(!profile.https_probe.enabled);
            assert!(profile.https_probe.validate().is_ok());
        }
    }

    #[test]
    fn https_probe_rejects_invalid_targets_proxies_and_thresholds() {
        let valid = enabled_probe();
        assert!(valid.validate().is_ok());
        for proxy in ["", "192.0.2.8:8329", "127.0.0.1:0", "localhost:8329"] {
            let mut cfg = valid.clone();
            cfg.proxy = proxy.to_owned();
            assert!(cfg.validate().is_err(), "proxy {proxy:?}");
        }
        for url in [
            "http://media.example.org/check",
            "https://user@media.example.org/check",
            "https://127.0.0.1/check",
            "https://[::1]/check",
            "https://localhost/check",
            "https://a.localhost/check",
            "https://media.example.org:0/check",
            "https://media.example.org:65536/check",
            "https://media.example.org/check?x=y",
            "https://media.example.org/check#x",
            "https://media.example.org\\check",
            "https://media.example.org/%xx",
        ] {
            let mut cfg = valid.clone();
            cfg.targets[0].url = url.to_owned();
            assert!(cfg.validate().is_err(), "URL {url}");
        }
        let mut cfg = valid.clone();
        cfg.targets.push(HttpsProbeTarget {
            id: "other".to_owned(),
            url: "https://MEDIA.example.org:443/check".to_owned(),
        });
        assert!(cfg.validate().is_err());
        cfg.targets[1].url = "https://other.example.org/".to_owned();
        assert!(cfg.validate().is_ok());
        cfg.targets[1].id = cfg.targets[0].id.clone();
        assert!(cfg.validate().is_err());
        for invalid_fields in [
            json!({"interval_secs": 29}),
            json!({"interval_secs": 601}),
            json!({"failure_threshold": 0}),
            json!({"recovery_threshold": 0}),
            json!({"slow_threshold_ms": 0}),
            json!({"targets": []}),
        ] {
            let mut merged = json!(valid);
            maint_core::config::merge_json_overlay(&mut merged, invalid_fields);
            let cfg = maint_core::config::parse_json_value::<HttpsProbeCfg>(&merged);
            assert!(matches!(cfg, Ok(cfg) if cfg.validate().is_err()));
        }
    }

    #[test]
    fn https_probe_local_overlay_is_merged_and_validated() -> Result<()> {
        let home = tempfile::tempdir()?;
        let config_dir = home.path().join("config");
        fs::create_dir(&config_dir)?;
        let mut net = NetworkConfig {
            profile: NetworkProfileCfg::preset_relay_doh(),
            ..NetworkConfig::default()
        };
        net.profile.https_probe.proxy = "[::1]:8329".to_owned();
        fs::write(
            config_dir.join("network.json"),
            serde_json::to_string(&net)?,
        )?;
        let local_path = config_dir.join("network.local.json");
        fs::write(
            &local_path,
            serde_json::to_string(&json!({
                "profile": { "https_probe": {
                    "enabled": true,
                    "targets": enabled_probe().targets,
                    "interval_secs": 30,
                } }
            }))?,
        )?;
        let effective = NetworkConfig::load_from_main_dir(home.path())?;
        if effective.profile.preset != "relay_doh" {
            return Err(MaintError::InvalidConfig(
                "probe overlay changed the network preset".to_owned(),
            ));
        }
        let expected = HttpsProbeCfg {
            proxy: "[::1]:8329".to_owned(),
            interval_secs: 30,
            ..enabled_probe()
        };
        if effective.profile.https_probe != expected {
            return Err(MaintError::InvalidConfig(format!(
                "unexpected merged probe configuration: {:?}",
                effective.profile.https_probe
            )));
        }
        fs::write(
            local_path,
            r#"{"profile":{"https_probe":{"enabled":true}}}"#,
        )?;
        match NetworkConfig::load_from_main_dir(home.path()) {
            Err(MaintError::InvalidConfig(message))
                if message.contains("network_profile.https_probe.targets") =>
            {
                Ok(())
            }
            Err(err) => Err(err),
            Ok(_) => Err(MaintError::InvalidConfig(
                "probe overlay missing targets was accepted".to_owned(),
            )),
        }
    }
}

mod config_policy_task_catalog_cfg {
    use maint_core::config::policy::task_catalog_cfg::*;

    #[test]
    fn tasks_catalog_validation_accepts_interval_boot_idle_and_rejects_bad_inputs() {
        let mut cat = TasksCatalogCfg::default();
        assert!(cat.validate().is_ok());

        cat.custom_specs.push(ScheduledTaskTemplateSpec {
            id: "probe_interval".to_owned(),
            task_path: r"\Maint-ProbeInterval".to_owned(),
            target_binary: "cmd.exe".to_owned(),
            arguments: "/c exit 0".to_owned(),
            trigger_kind: "interval".to_owned(),
            repetition_interval_iso: Some("PT15M".to_owned()),
            execution_time_limit_iso: Some("PT5M".to_owned()),
            health_check: TaskHealthPolicyCfg {
                enabled: true,
                restart_on_failure: true,
                restart_cooldown_sec: 60,
                ..Default::default()
            },
            ..Default::default()
        });
        assert!(cat.validate().is_ok());

        let mut bad = cat.clone();
        bad.custom_specs[0].task_path = r"\Microsoft\Windows\Evil".to_owned();
        assert!(bad.validate().is_err());

        let mut bad_iv = cat.clone();
        bad_iv.custom_specs[0].repetition_interval_iso = Some("PT0S".to_owned());
        assert!(bad_iv.validate().is_err());

        let mut dup = cat.clone();
        let second = dup.custom_specs[0].clone();
        dup.custom_specs.push(second);
        assert!(dup.validate().is_err());

        // Cross-OS task identifiers: POSIX path, custom Rust-OS scheme, and systemd timer unit.
        for valid_path in [
            "/maint/governor",
            "sys://tasks/governor",
            "maint-governor.timer",
        ] {
            let mut cross = cat.clone();
            cross.custom_specs[0].task_path = valid_path.to_owned();
            assert!(
                cross.validate().is_ok(),
                "expected `{valid_path}` to be accepted"
            );
        }
        for bad_path in ["", "/", r"\", r"\Maint\..\Evil", "/maint/", "sys://"] {
            let mut cross = cat.clone();
            cross.custom_specs[0].task_path = bad_path.to_owned();
            assert!(
                cross.validate().is_err(),
                "expected `{bad_path}` to be rejected"
            );
        }
    }
}

mod config_policy {
    use maint_core::config::policy::*;

    #[test]
    fn default_policy_has_neutral_extension_defaults() {
        let pol = Policy::default();
        assert!(pol.validate().is_ok());
        assert!(pol.agent_adapters.is_empty());
        assert!(pol.custom_measures.is_empty());
        assert!(pol.memory_bridge.script_path.is_empty());
        assert_eq!(pol.memory_bridge.enabled, None);
        assert!(!pol.wsl_clean.clean_opencode_events);
        assert!(pol.context_governance.monitored_plugins.is_empty());
        assert!(!pol.context_governance.cli_filter_audit_enabled);
        assert_eq!(pol.mcp.extensions_exposure, "auto");
    }

    #[test]
    fn custom_measure_rejects_shell_wrappers_and_metacharacters() {
        let mut pol = Policy::default();
        pol.custom_measures.push(CustomCommandMeasureSpec {
            id: "bad_shell".to_owned(),
            executable: "powershell.exe".to_owned(),
            phase: "probe".to_owned(),
            timeout_sec: 10,
            ..Default::default()
        });
        assert!(pol.validate().is_err());

        pol.custom_measures[0].executable = "tool.exe & whoami".to_owned();
        assert!(pol.validate().is_err());

        pol.custom_measures[0].executable = "cargo-cache.exe".to_owned();
        pol.custom_measures[0].args = vec!["--list".to_owned()];
        assert!(pol.validate().is_ok());
    }

    #[test]
    fn autogc_presets_and_root_guards_work_cleanly() {
        let base = AutoGcCfg::default();
        let ro = AutoGcCfg::preset_read_only(&base);
        assert_eq!(ro.detected_preset(), "read_only");
        assert!(!ro.auto_safe_tier1);
        assert!(!ro.governor_auto_trigger);

        let sh = AutoGcCfg::preset_silent_hygiene(&base);
        assert_eq!(sh.detected_preset(), "silent_hygiene");
        assert!(sh.auto_safe_tier1);
        assert!(sh.governor_auto_trigger);
        assert!(sh.auto_dedup_refs_clone);
        assert!(!sh.auto_clean_dormant_artifacts);

        let ag = AutoGcCfg::preset_dev_aggressive(&base);
        assert_eq!(ag.detected_preset(), "dev_aggressive");
        assert!(ag.auto_clean_dormant_artifacts);

        let mut pol = Policy::default();
        pol.autogc.immutable_dedup_roots = vec![r"C:\Windows".to_owned()];
        assert!(pol.validate().is_err());

        pol.autogc.immutable_dedup_roots = vec![r"R:\packages".to_owned()];
        pol.autogc.gc_protected_roots = vec![r"R:\active-workspace".to_owned()];
        assert!(pol.validate().is_ok());

        // `Policy::validate()` rejects shallow OS / protected origins even without an injected `HostPathEnv`.
        let mut unsafe_rule_pol = Policy {
            protected_prefixes: vec![r"C:\Windows\System32".to_owned()],
            ..Default::default()
        };
        unsafe_rule_pol
            .registered_autogc_paths
            .push(maint_core::rules::AutoGcPathRuleSpec {
                id: "bad_win_rule".to_owned(),
                origin: maint_core::rules::PathOriginSpec::Absolute {
                    path: r"C:\Windows\System32".to_owned(),
                },
                action_kind: "RemoveDir".to_owned(),
                ..Default::default()
            });
        assert!(unsafe_rule_pol.validate().is_err());

        let mut shallow_rule_pol = Policy::default();
        shallow_rule_pol
            .registered_autogc_paths
            .push(maint_core::rules::AutoGcPathRuleSpec {
                id: "bad_shallow_rule".to_owned(),
                origin: maint_core::rules::PathOriginSpec::Absolute {
                    path: r"C:\Windows".to_owned(),
                },
                action_kind: "RemoveDir".to_owned(),
                ..Default::default()
            });
        assert!(shallow_rule_pol.validate().is_err());
    }

    #[test]
    fn git_gc_defaults_validation_and_read_only_preset() {
        let mut pol = Policy::default();
        assert!(!pol.autogc.git_gc.enabled);
        assert!(!pol.autogc.git_gc.safe_auto_clean_tmp_objects);
        assert!(!pol.autogc.git_gc.safe_auto_prune_dead_worktrees);
        assert!(!pol.autogc.git_gc.safe_auto_repack_loose);
        assert!(!pol.autogc.dormant_subcache_independent_age);
        assert!(!pol.autogc.dormant_include_nested_artifacts);
        assert!(!pol.autogc.report_protected_dev_artifacts);
        assert_eq!(
            pol.autogc.git_gc.resolved_vcs_dirs(),
            vec![".git".to_owned()]
        );
        assert!(pol.validate().is_ok());

        pol.autogc.git_gc.safe_auto_repack_loose = true;
        pol.autogc.git_gc.safe_auto_prune_dead_worktrees = true;
        pol.autogc.git_gc.safe_auto_clean_tmp_objects = true;
        let ro = AutoGcCfg::preset_read_only(&pol.autogc);
        assert!(!ro.git_gc.safe_auto_repack_loose);
        assert!(!ro.git_gc.safe_auto_prune_dead_worktrees);
        assert!(!ro.git_gc.safe_auto_clean_tmp_objects);

        pol.autogc.git_gc.extra_repo_roots = vec![r"C:\Windows".to_owned()];
        assert!(pol.validate().is_err());
        pol.autogc.git_gc.extra_repo_roots = vec![r"..\escape".to_owned()];
        assert!(pol.validate().is_err());
        pol.autogc.git_gc.extra_repo_roots.clear();
        pol.autogc.git_gc.include_vcs_dirs = vec![r"foo/bar".to_owned()];
        assert!(pol.validate().is_err());
    }
}

mod config_prefix_trie {
    use maint_core::config::prefix_trie::*;
    use maint_core::config::{expand_env_vars, normalize_win_path};
    use std::path::Path;

    fn linear_is_protected(prefixes: &[String], candidate: &Path) -> bool {
        let norm_target = normalize_win_path(candidate);
        if norm_target.is_empty() {
            return true;
        }
        let target_lower = norm_target.to_ascii_lowercase();
        for raw_pref in prefixes {
            let expanded = expand_env_vars(raw_pref);
            let norm_pref = normalize_win_path(Path::new(&expanded)).to_ascii_lowercase();
            if norm_pref.is_empty() {
                continue;
            }
            if target_lower == norm_pref {
                return true;
            }
            let with_sep = if norm_pref.ends_with('\\') {
                norm_pref
            } else {
                format!("{norm_pref}\\")
            };
            if target_lower.starts_with(&with_sep) {
                return true;
            }
        }
        false
    }

    #[test]
    fn prefix_trie_matches_linear_semantics_across_unicode_and_case() {
        let prefixes = vec![
            r"D:\src".to_owned(),
            r"C:\Maintenance".to_owned(),
            r"%LOCALAPPDATA%\Packages".to_owned(),
            r"C:\定期保养手册-给AI助手执行.md".to_owned(),
        ];
        let trie = PathPrefixTrie::compile(&prefixes);
        let probes = [
            r"D:\src",
            r"D:/src/Maint/src/main.rs",
            r"D:\cargo-build\abc",
            r"C:\Maintenance\bin\maint.exe",
            r"c:\maintenance_other\foo",
            r"C:\定期保养手册-给AI助手执行.md",
            r"\\?\D:\src\demo",
        ];
        for p in probes {
            let path = Path::new(p);
            assert_eq!(
                trie.contains_or_is_descendant(path),
                linear_is_protected(&prefixes, path),
                "parity mismatch on {p}"
            );
        }
        assert!(trie.is_ancestor_or_equal(Path::new(r"D:\")));
        assert!(trie.is_ancestor_or_equal(Path::new(r"C:\Maintenance")));
        assert!(!trie.is_ancestor_or_equal(Path::new(r"D:\cargo-build")));
    }
}

mod config_session_cfg {
    use maint_core::config::session_cfg::*;

    #[test]
    fn auto_lifecycle_defaults_opt_in_and_presets_validate() {
        let cfg = SessionGovernanceCfg::default();
        assert!(!cfg.auto_lifecycle.enabled);
        assert!(!cfg.auto_lifecycle.auto_l1_wof_compact);
        assert!(!cfg.auto_lifecycle.auto_l2_quarantine_clean);
        assert!(!cfg.auto_lifecycle.auto_l4_cold_seal);
        assert!(!cfg.auto_lifecycle.auto_sync_memory_bridge);
        assert_eq!(cfg.detected_lifecycle_preset(), "disabled_readonly");
        assert!(cfg.validate().is_ok());

        let lzx = SessionGovernanceCfg::preset(&cfg, SessionLifecyclePreset::DistillAndLzx);
        assert!(lzx.auto_lifecycle.enabled);
        assert!(lzx.auto_lifecycle.auto_l1_wof_compact);
        assert!(!lzx.auto_lifecycle.auto_l2_quarantine_clean);
        assert_eq!(lzx.detected_lifecycle_preset(), "distill_and_lzx");
        assert!(lzx.validate().is_ok());

        let bal = SessionGovernanceCfg::preset(&cfg, SessionLifecyclePreset::BalancedHygiene);
        assert!(bal.auto_lifecycle.enabled);
        assert!(bal.auto_lifecycle.auto_l2_quarantine_clean);
        assert!(!bal.auto_lifecycle.auto_l4_cold_seal);
        assert_eq!(bal.detected_lifecycle_preset(), "balanced_hygiene");
        assert!(bal.validate().is_ok());

        let full = SessionGovernanceCfg::preset(&cfg, SessionLifecyclePreset::FullLifecycleVault);
        assert!(full.auto_lifecycle.auto_l4_cold_seal);
        assert!(full.auto_lifecycle.seal_require_distilled);
        assert!(full.auto_lifecycle.seal_min_age_days >= 30);
        assert_eq!(full.detected_lifecycle_preset(), "full_lifecycle_vault");
        assert!(full.validate().is_ok());

        let mut bad = full;
        bad.auto_lifecycle.seal_min_age_days = 3;
        assert!(bad.validate().is_err());

        let mut bad_iv = bal;
        bad_iv.auto_lifecycle.interval_hours = 0.25;
        assert!(bad_iv.validate().is_err());
    }

    #[test]
    fn subagent_gc_defaults_opt_in_and_validates_bounds() {
        let cfg = SessionGovernanceCfg::default();
        assert!(!cfg.subagent_gc.enabled);
        assert_eq!(cfg.subagent_gc.resolved_mode(), "off");
        assert!(!cfg.subagent_gc.sync_with_autogc);
        assert!(!cfg.subagent_gc.compact_analytics_dbs);
        assert_eq!(cfg.subagent_gc.preserve_high_signal_above, 75);
        assert!(cfg.validate().is_ok());

        let mut invalid_age = cfg.clone();
        invalid_age.subagent_gc.enabled = true;
        invalid_age.subagent_gc.mode = "quarantine_after_distill".to_owned();
        invalid_age.subagent_gc.min_age_days = 1;
        assert!(invalid_age.validate().is_err());

        let mut invalid_vault = cfg;
        invalid_vault.archive_vault.enabled = false;
        invalid_vault.subagent_gc.enabled = true;
        invalid_vault.subagent_gc.mode = "seal_cold_vault".to_owned();
        assert!(invalid_vault.validate().is_err());
    }
}

mod config_telemetry_cfg {
    use maint_core::config::telemetry_cfg::*;

    #[test]
    fn telemetry_digest_cfg_validates_loopback_pipe_and_windows() {
        let def = TelemetryDigestCfg::default();
        assert!(def.validate().is_ok());

        let mut bad_bind = def.clone();
        bad_bind.push.sse_bind_addr = "0.0.0.0".to_owned();
        assert!(bad_bind.validate().is_err());

        let mut bad_pipe = def.clone();
        bad_pipe.push.pipe_name = r"\\.\pipe\OtherApp".to_owned();
        assert!(bad_pipe.validate().is_err());

        let mut bad_wh = def.clone();
        bad_wh.push.webhooks.push(DigestWebhookSpec {
            id: "ext".to_owned(),
            url: "http://example.com/hook".to_owned(),
            enabled: true,
            ..Default::default()
        });
        assert!(bad_wh.validate().is_err());

        let mut good_wh = def.clone();
        good_wh.push.webhooks.push(DigestWebhookSpec {
            id: "local-ui".to_owned(),
            url: "http://127.0.0.1:4100/hook".to_owned(),
            enabled: true,
            ..Default::default()
        });
        assert!(good_wh.validate().is_ok());

        let mut wildcard_host = def.clone();
        wildcard_host
            .push
            .trusted_hosts
            .push("*.example.com".to_owned());
        assert!(wildcard_host.validate().is_err());

        let mut no_bearer_trusted = def;
        no_bearer_trusted
            .push
            .trusted_hosts
            .push("peer.example.test:443".to_owned());
        no_bearer_trusted.push.sse_require_bearer = false;
        assert!(no_bearer_trusted.validate().is_err());
    }

    #[test]
    fn peer_node_spec_and_workspace_role_scope_enforce_boundaries() {
        let mut peer = maint_core::config::PeerNodeSpec {
            id: "cloud_debian".to_owned(),
            endpoint_url: "http://example.com/mcp".to_owned(),
            enabled: true,
            ..Default::default()
        };
        assert!(peer.validate().is_err());
        peer.endpoint_url = "https://maint-cloud.example.test".to_owned();
        assert!(peer.validate().is_ok());

        let src_role = maint_core::WorkspaceRoleScope::ProdSrcOnly;
        assert!(src_role.allows_write_path("crates/domain/maint-core/src/lib.rs"));
        assert!(!src_role.allows_write_path("crates/domain/maint-core/tests/unit_suite.rs"));
        assert!(!src_role.allows_write_path("crates/dev/maint-formal-proofs/src/kani_gov_wire.rs"));
        assert!(!src_role.allows_write_path("crates/../tests/cheat.rs"));

        let test_role = maint_core::WorkspaceRoleScope::TestsVerifyOnly;
        assert!(test_role.allows_write_path("crates/domain/maint-core/tests/unit_suite.rs"));
        assert!(test_role.allows_write_path("crates/dev/maint-formal-proofs/src/kani_gov_wire.rs"));
        assert!(!test_role.allows_write_path("crates/domain/maint-core/src/lib.rs"));
    }
}

mod config_plane_contract {
    use maint_core::config::logging_cfg::LoggingPolicy;
    use maint_core::config::network_cfg::NetworkConfig;
    use maint_core::config::policy::Policy;
    use maint_core::config_plane::contract::*;
    use serde_json::json;

    #[test]
    fn default_policy_and_observability_pass_contract_validation() {
        let p = Policy::default();
        assert!(validate_policy_contract(&p).ok);
        let obs = LoggingPolicy::default();
        assert!(validate_observability_contract(&obs).ok);
        let net = NetworkConfig::default();
        assert!(validate_network_contract(&net).ok);
    }

    #[test]
    fn network_contract_rejects_port_loop_when_enabled() {
        let mut net = NetworkConfig::default();
        net.profile.enabled = true;
        net.profile.upstream_role = "up".to_owned();
        net.profile.bridge_role = "br".to_owned();
        net.ports.roles.insert(
            "up".to_owned(),
            maint_core::config::PortRole {
                port: 7897,
                ..Default::default()
            },
        );
        net.ports.roles.insert(
            "br".to_owned(),
            maint_core::config::PortRole {
                port: 7897,
                ..Default::default()
            },
        );
        let rep = validate_network_contract(&net);
        assert!(!rep.ok);
        assert!(rep.violations.iter().any(|v| v.code == "E_PORT_LOOP"));
    }

    #[test]
    fn json_patch_diff_detects_add_replace_remove() {
        let a = json!({ "clean": { "ttl": 7, "legacy": true }, "mode": "safe" });
        let b = json!({ "clean": { "ttl": 14, "extra": "x" }, "mode": "safe" });
        let diff = compute_json_patch_diff(&a, &b);
        assert_eq!(diff.len(), 3);
        assert!(
            diff.iter()
                .any(|d| d.op == "add" && d.path == "/clean/extra")
        );
        assert!(
            diff.iter()
                .any(|d| d.op == "remove" && d.path == "/clean/legacy")
        );
        assert!(
            diff.iter()
                .any(|d| d.op == "replace" && d.path == "/clean/ttl")
        );
    }
}

mod config_plane {
    use maint_core::config::HomePaths;
    use maint_core::config_plane::*;

    #[test]
    fn logging_policy_cache_keeps_valid_overlay_on_failure()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let hp = maint_core::config::HomePaths::new(root);
        std::fs::create_dir_all(root.join(maint_core::config::catalog::DIR_CONFIG))?;
        let local = hp.logging_policy_local();
        std::fs::write(&local, r#"{"lifecycle":{"uncompressedLogWarnDays":37}}"#)?;
        let first = maint_core::pool::cached_logging_policy(root);
        if first.resolved_uncompressed_log_warn_days() != 37 {
            return Err("expected initial warn days 37".into());
        }
        std::fs::write(&local, "{")?;
        let fallback = maint_core::pool::cached_logging_policy(root);
        if !std::sync::Arc::ptr_eq(&first, &fallback) {
            return Err("expected invalid overlay to keep cached policy".into());
        }
        std::fs::write(&local, r#"{"lifecycle":{"uncompressedLogWarnDays":101}}"#)?;
        if maint_core::pool::cached_logging_policy(root).resolved_uncompressed_log_warn_days()
            != 101
        {
            return Err("expected updated warn days 101".into());
        }
        Ok(())
    }

    #[test]
    fn inventory_hashes_each_policy_layer_once()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let hp = HomePaths::new(root);
        let out = root.join("out");
        std::fs::create_dir_all(root.join(maint_core::config::catalog::DIR_CONFIG))?;
        let files = [
            hp.policy(),
            hp.policy_local(),
            hp.network(),
            hp.network_local(),
            hp.logging_policy(),
            hp.logging_policy_local(),
            hp.catalog_overrides_local(),
            maint_core::config::OutPaths::new(&out).third_party_extensions(),
        ];
        for file in &files {
            std::fs::create_dir_all(file.parent().ok_or("missing parent")?)?;
            std::fs::write(file, "{}")?;
        }
        let mut hashes = Vec::new();
        let rows = inventory_rows(root, Some(&out), DomainGenerationSet::default(), |path| {
            hashes.push(path.to_owned());
            Some(path.display().to_string())
        });
        if hashes.len() != files.len() {
            return Err("expected each policy layer file hashed once".into());
        }
        for file in files {
            if !hashes.contains(&file) {
                return Err(format!("missing {file:?}").into());
            }
        }
        for row in rows {
            if row.base_exists && row.base_sha256.as_deref() != Some(row.base_path.as_str()) {
                return Err("base_sha256 mismatch".into());
            }
            if row.overlay_exists
                && row.overlay_sha256.as_deref() != Some(row.overlay_path.as_str())
            {
                return Err("overlay_sha256 mismatch".into());
            }
        }
        Ok(())
    }

    #[test]
    fn config_domain_specs_cover_all_ids_with_canonical_paths() {
        assert_eq!(CONFIG_DOMAIN_SPECS.len(), ConfigDomainId::ALL.len());
        for dom in ConfigDomainId::ALL {
            let spec = domain_spec(dom);
            assert_eq!(spec.id, dom.id());
            assert_eq!(ConfigDomainId::parse(dom.id()).ok(), Some(dom));
            assert!(
                !spec.base_file.is_empty() || !spec.overlay_file.is_empty(),
                "domain `{}` missing both base_file and overlay_file",
                spec.id
            );
        }
        let Ok(sb) = tempfile::tempdir() else {
            return;
        };
        let rows = build_domain_inventory(sb.path(), Some(sb.path()));
        assert_eq!(rows.len(), ConfigDomainId::ALL.len());
        assert!(
            rows.iter()
                .any(|r| r.id == "governance_ssot" && r.base_path == "compiled-in://ssot")
        );
    }
}

mod json_val {
    use maint_core::json_val::*;
    use serde::Serialize;
    use serde_json::Value;

    #[derive(Serialize)]
    struct FieldOrderSample<'a> {
        z_first: Vec<&'a str>,
        a_empty_obj: serde_json::Map<String, Value>,
        m_empty_arr: Vec<i32>,
        b_escaped: &'a str,
        c_nested: InnerSample,
    }

    #[derive(Serialize)]
    struct InnerSample {
        flag: bool,
        count: u64,
        none: Option<String>,
    }

    #[test]
    fn to_pretty_json_matches_serde_json_pretty_byte_for_byte() {
        let sample = FieldOrderSample {
            z_first: vec!["one", "two:three", "{[a,b]}"],
            a_empty_obj: serde_json::Map::new(),
            m_empty_arr: Vec::new(),
            b_escaped: "quote:\" slash:\\\\ nested:\\\"[]{} 中文",
            c_nested: InnerSample {
                flag: true,
                count: 42,
                none: None,
            },
        };
        let expected = serde_json::to_string_pretty(&sample).unwrap_or_default();
        let actual = to_pretty_json(&sample).unwrap_or_default();
        assert_eq!(actual, expected);
        assert_eq!(
            to_pretty_json(&serde_json::json!({})).unwrap_or_default(),
            "{}"
        );
        assert_eq!(
            to_pretty_json(&serde_json::json!([])).unwrap_or_default(),
            "[]"
        );
    }
}

mod tests {
    use maint_core::*;
    use std::path::Path;

    #[test]
    fn sha256_parts_hex_into_matches_concatenated_hex_bytes() {
        let mut buf = String::new();
        let parts: [&[u8]; 5] = [b"gateway", b"|", b"2026-12-07T00:00:00Z", b"|", b"ok"];
        let streamed = sha256_parts_hex_into(&parts, &mut buf);
        assert_eq!(
            streamed,
            sha256_hex_bytes(b"gateway|2026-12-07T00:00:00Z|ok")
        );
    }

    #[test]
    fn bom_helpers_strip_leading_bom_and_parse_json() {
        assert_eq!(strip_utf8_bom("\u{FEFF}{\"ok\":true}"), "{\"ok\":true}");
        assert_eq!(strip_utf8_bom("plain"), "plain");
        if let Ok(td) = tempfile::tempdir() {
            let jp = td.path().join("bom.json");
            assert!(std::fs::write(&jp, "\u{FEFF}{\"k\":42}\n").is_ok());
            let v: Result<serde_json::Value> = read_json_no_bom(&jp);
            assert_eq!(
                v.ok().and_then(|x| x.get("k").and_then(|k| k.as_i64())),
                Some(42)
            );
        }
    }

    #[test]
    fn redaction_strips_credentials_and_tokens() {
        let out = redact_text("https://alice:s3cr3t@example.com Bearer tok_abc_123 api_key=xyz999");
        assert!(!out.contains("s3cr3t"));
        assert!(!out.contains("tok_abc_123"));
        assert!(!out.contains("xyz999"));
        assert!(out.contains("https://***@example.com"));
        assert!(out.contains("Bearer ***"));
        assert!(out.contains("api_key=***"));
    }

    #[test]
    fn anomaly_domain_matches_powershell_matrix() {
        assert_eq!(anomaly_domain("mem-audit", "Ghost=2"), "MEM");
        assert_eq!(
            anomaly_domain("runtime-governor", "infPid=123 privMb=7000 vramResMb=6000"),
            "MEM"
        );
        assert_eq!(
            anomaly_domain(
                "runtime-governor",
                "Process foo#100 monotonic growth dPriv=+320MB"
            ),
            "MEM"
        );
        assert_eq!(anomaly_domain("gpu-audit", "VRAM=96%"), "GPU");
        assert_eq!(anomaly_domain("disk-audit", "Lat=50ms"), "DISK");
        assert_eq!(
            anomaly_domain("dev-memory", "inference_server op=rerank priv=7000MB"),
            "AGENT"
        );
    }

    #[test]
    fn anomaly_signatures_collapse_identical_incidents() {
        let s1 = anomaly_signature(
            r#"{"ts":"2026-11-27T01:14:09.465Z","level":"WARN","component":"mem-audit","event":"mem_threshold_warn","opId":"audit-20261127-011238Z-d98e","pid":35484,"message":"used=11.78GB commit=71.4% Ghosts=[python#30612:845.5M/7.67x]"}"#,
        );
        let s2 = anomaly_signature(
            r#"{"ts":"2026-11-27T01:25:12.901Z","level":"WARN","component":"mem-audit","event":"mem_threshold_warn","opId":"audit-20261127-012423Z-d5e3","pid":18512,"message":"used=13.09GB commit=72.8% Ghosts=[python#99999:840.9M/7.63x]"}"#,
        );
        assert_eq!(s1, s2);

        let i1 = anomaly_signature(
            r#"{"ts":"2026-11-27T12:38:01.000Z","level":"WARN","component":"dev-memory","event":"inference_mem_spike","pid":1001,"message":"inference_server op=rerank items=20 hits=0 misses=20 maxTokens=1800 dur=900ms priv=7100.5MB vramAlloc=2280.0MB vramPeakRes=6200.0MB"}"#,
        );
        let i2 = anomaly_signature(
            r#"{"ts":"2026-11-27T12:48:01.000Z","level":"WARN","component":"dev-memory","event":"inference_mem_spike","pid":2002,"message":"inference_server op=rerank items=20 hits=12 misses=8 maxTokens=1800 dur=950ms priv=8400.1MB vramAlloc=2284.4MB vramPeakRes=7500.0MB"}"#,
        );
        assert_eq!(i1, i2);

        let m1 = anomaly_signature(
            r#"{"ts":"2026-11-28T07:19:33Z","level":"WARN","component":"runtime-governor","event":"runtime_mem_spike","pid":1,"message":"infPid=45196 privMb=5112.1 vramAllocMb=2284.4 vramResMb=2706 usedGb=23.39 freeGb=8.41 commitPct=81.9 pagesInSec=4706.2 copyHitPct=100 top=[pythonw#45196:5112M]"}"#,
        );
        let m2 = anomaly_signature(
            r#"{"ts":"2026-11-28T08:49:33Z","level":"WARN","component":"runtime-governor","event":"runtime_mem_spike","pid":2,"message":"infPid=24416 privMb=2397.8 vramAllocMb=8.1 vramResMb=20 usedGb=27.33 freeGb=4.47 commitPct=85.1 pagesInSec=242684.5 copyHitPct=0 top=[rust-analyzer#22212:2293M]"}"#,
        );
        assert_eq!(m1, m2);
    }

    #[test]
    fn protected_path_guard_enforces_prefixes_case_insensitively() {
        let pol = Policy {
            protected_prefixes: vec![r"C:\Maintenance".to_owned(), r"R:\CODE".to_owned()],
            ..Default::default()
        };
        assert!(pol.is_protected_path(Path::new(r"c:\maintenance\AGENTS.md")));
        assert!(pol.is_protected_path(Path::new(r"r:/code/")));
        assert!(!pol.is_protected_path(Path::new(r"R:\cargo-build\abc")));
        assert!(pol.is_ancestor_of_protected(Path::new(r"C:\")));
        assert!(pol.ensure_safe_to_delete_tree(Path::new(r"C:\")).is_err());
        assert!(pol.ensure_safe_to_delete_tree(Path::new(r"R:\")).is_err());
        assert!(
            pol.ensure_safe_to_delete_tree(Path::new(r"R:\cargo-build\abc"))
                .is_ok()
        );
    }

    #[test]
    fn redaction_strips_structured_json_data_and_tokens() {
        let mut payload = serde_json::json!({
            "msg": "key sk-abcdefghijklmnopqrstuvwxyz123456 leaked",
            "apiKey": "raw_secret_val",
            "inTokens": 5000,
            "nested": ["AIzaSyDummyGoogleKey1234567890", "ghp_1234567890abcdefghij123456"]
        });
        redact_json_value(&mut payload);
        assert_eq!(payload["apiKey"], "***");
        assert_eq!(payload["inTokens"], 5000);
        let serialized = payload.to_string();
        assert!(!serialized.contains("abcdefghijklmnopqrstuvwxyz"));
        assert!(!serialized.contains("AIzaSyDummy"));
        assert!(!serialized.contains("ghp_12345678"));
    }

    #[test]
    fn named_mutex_and_atomic_write_work() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        if let Some(d) = dir {
            let p = d.path().join("sub").join("test.json");
            assert!(write_atomic_utf8(&p, "{\"ok\":true}\n").is_ok());
            assert_eq!(
                std::fs::read_to_string(&p).ok().as_deref(),
                Some("{\"ok\":true}\n")
            );
        }
        let expected_prefix = maint_core::pal::platform_ports().profile.ipc_mutex_prefix();
        assert_eq!(
            named_mutex_key("Local\\X"),
            format!("{expected_prefix}Local_X")
        );
        let hashed = path_mutex_name("a/b");
        assert!(hashed.starts_with(expected_prefix));
        assert_eq!(hashed.len(), expected_prefix.len() + 16);
    }

    #[test]
    fn resolve_maint_home_honors_explicit_and_exe_parent_precedence() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(td) = dir else { return };
        let fake_home = td.path().join("custom-home");
        let bin_dir = fake_home.join("bin");
        let cfg_dir = fake_home.join("config");
        assert!(std::fs::create_dir_all(&bin_dir).is_ok());
        assert!(std::fs::create_dir_all(&cfg_dir).is_ok());
        assert!(write_atomic_utf8(&cfg_dir.join("policy.json"), "{}\n").is_ok());

        let fake_exe = bin_dir.join("maint.exe");
        let res_exe = resolve_maint_home(None, Some(&fake_exe));
        assert_eq!(res_exe.main_dir, fake_home);
        assert_eq!(res_exe.source, "exe_parent");
        assert!(res_exe.initialized);

        let res_cli = resolve_maint_home(Some(Path::new(r"Z:\OverrideHome")), Some(&fake_exe));
        assert_eq!(res_cli.source, "cli_arg");
        assert_eq!(res_cli.main_dir, Path::new(r"Z:\OverrideHome"));
    }

    #[test]
    fn policy_validate_rejects_inverted_thresholds_and_bad_regex() {
        let mut p = Policy::default();
        p.thresholds.system_volume_free_healthy_gib = 40.0;
        p.thresholds.system_volume_free_critical_gib = 50.0;
        assert!(p.validate().is_err());

        p.thresholds.system_volume_free_critical_gib = 20.0;
        p.temp_exclude_regex = "[unclosed".to_owned();
        assert!(p.validate().is_err());

        p.temp_exclude_regex = r"^foo$".to_owned();
        assert!(p.validate().is_ok());
    }

    #[test]
    fn init_maint_home_bootstraps_clean_empty_directory() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(td) = dir else { return };
        let home = td.path().join("fresh-home");
        let reg = build_capability_registry(ProbeSnapshot {
            maint_home: home.clone(),
            home_source: "cli_arg".to_owned(),
            out_dir: td.path().join("data"),
            system_drive: "C:".to_owned(),
            ..Default::default()
        });
        let rep = init_maint_home(&home, &reg, false);
        assert!(rep.is_ok());
        let loaded = Policy::load_from_main_dir(&home);
        assert!(loaded.is_ok());
        if let Ok(pol) = loaded {
            assert_eq!(pol.resolved_system_drive(), "C:");
            assert!(pol.resolved_dev_drive().is_none());
            assert!(!pol.autogc.auto_safe_tier1);
            assert!(pol.scan_zones.interleaved_enabled);
            assert_eq!(pol.daemon_schedule.governor_idle_interval_sec, 600);
            assert_eq!(pol.daemon_schedule.governor_pressure_interval_sec, 120);
            assert_eq!(pol.daemon_schedule.stable_poll_sleep_ms, 15000);
            assert!(pol.hardware_guard.enabled);
            assert_eq!(pol.hardware_guard.max_scan_threads, 4);
        }
        let obs = LoggingPolicy::load_or_default(&home);
        assert_eq!(obs.resolved_trend_max_rows(), 3072);
    }

    #[test]
    fn hardware_guard_validation_and_redaction_memchr_parity() {
        let mut hg = HardwareGuardCfg::default();
        assert!(hg.validate().is_ok());
        hg.simd_mode = "avx512".to_owned();
        assert!(hg.validate().is_err());
        hg.simd_mode = "auto".to_owned();
        hg.nvme_temp_defer_c = 50;
        hg.nvme_temp_throttle_c = 65;
        assert!(hg.validate().is_err());

        // Redaction prefilter parity across clean and secret-bearing strings
        let clean = "2026-12-02T10:00:00Z [INFO] [audit] usedGb=12.4 standbyGb=14.2";
        assert_eq!(redact_text(clean), clean);
        let secret = "https://u:p@host/api?token=abc Bearer t1 sk-1234567890abcdef123 AIza1234567890abcdefghij ghp_1234567890abcdefghij123";
        let red = redact_text(secret);
        assert!(!red.contains("u:p@"));
        assert!(!red.contains("t1"));
        assert!(!red.contains("sk-1234567890"));
        assert!(!red.contains("AIza1234567890"));
        assert!(!red.contains("ghp_1234567890"));

        // memchr line streaming with CRLF, BOM, and missing trailing LF
        let raw = "\u{FEFF}line1\r\nline2\nlast";
        let mut got = Vec::new();
        let res = for_each_line_memchr(std::io::Cursor::new(raw.as_bytes()), |idx, b| {
            got.push((idx, String::from_utf8_lossy(b).into_owned()));
        });
        assert!(res.is_ok());
        assert_eq!(
            got,
            vec![
                (0, "line1".to_owned()),
                (1, "line2".to_owned()),
                (2, "last".to_owned())
            ]
        );
    }

    #[test]
    fn fuzz_seed_regression_smoke() {
        let adv_strings = [
            "",
            "\0\u{FFFD}\r\n",
            "***???***",
            "Bearer \0secret\tghp_abc12345678901234567890",
            r#"{"a":{"b":{"c":[]}},"arr":[1,true,null,"中文{[}]\\\""]}"#,
        ];
        for seed in adv_strings {
            let _ = redact_text(seed);
            let _ = rules::glob_match_ci(seed, "SampleFile.log");
            let _ = rules::glob_match_ci("*Sample*", seed);
            let _ = to_pretty_json(&seed);
        }
        let mut base = serde_json::json!({ "version": "2.0", "nested": { "k": 1 } });
        for overlay in [
            serde_json::Value::Null,
            serde_json::json!({ "nested": { "k": 2, "extra": [1, 2] } }),
            serde_json::json!([1, 2, 3]),
        ] {
            config::merge_json_overlay(&mut base, overlay);
        }
    }
}

mod lifecycle_circuit {
    use maint_core::lifecycle::circuit::*;

    #[test]
    fn circuit_breaker_trips_opens_half_opens_and_recovers() {
        let pol = CircuitBreakerPolicyCfg {
            enabled: true,
            failure_threshold: 2,
            cooldown_base_sec: 10,
            cooldown_max_sec: 80,
            backoff_factor: 2,
            jitter_pct: 0,
            half_open_success_threshold: 2,
            success_reset_sec: 60,
        };
        let mut cb = CircuitBreaker::default();
        assert!(cb.allow_attempt(&pol, 100));

        assert_eq!(
            cb.record_failure(&pol, 100, 1),
            CircuitTransition::Unchanged(CircuitStateKind::Closed)
        );
        assert_eq!(
            cb.record_failure(&pol, 105, 2),
            CircuitTransition::TrippedOpen {
                cooldown_sec: 10,
                trip_count: 1
            }
        );
        assert!(!cb.allow_attempt(&pol, 110));
        assert_eq!(cb.remaining_cooldown_sec(110), 5);
        assert!(cb.allow_attempt(&pol, 115));
        assert_eq!(cb.state, CircuitStateKind::HalfOpen);

        // Fail inside HalfOpen immediately re-trips with doubled cooldown (20s).
        assert_eq!(
            cb.record_failure(&pol, 116, 3),
            CircuitTransition::TrippedOpen {
                cooldown_sec: 20,
                trip_count: 2
            }
        );
        assert!(!cb.allow_attempt(&pol, 130));
        assert!(cb.allow_attempt(&pol, 136));
        assert_eq!(
            cb.record_success(&pol, 137),
            CircuitTransition::Unchanged(CircuitStateKind::HalfOpen)
        );
        assert_eq!(
            cb.record_success(&pol, 138),
            CircuitTransition::ClosedRecovered
        );
        assert_eq!(cb.state, CircuitStateKind::Closed);

        // Sustained health decays trip_count after success_reset_sec (60s).
        assert_eq!(
            cb.record_success(&pol, 200),
            CircuitTransition::Unchanged(CircuitStateKind::Closed)
        );
        assert_eq!(cb.trip_count, 0);
    }
}

mod lifecycle_dag {
    use maint_core::lifecycle::dag::*;

    #[test]
    fn dag_builds_tiers_and_rejects_cycles() {
        let nodes = vec![
            DagNodeInput {
                id: "llbot".to_owned(),
                kind: ManagedUnitKind::Companion,
                owner: "qq-agent-stack".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::NetworkStackReady {
                        id: "qq-agent-stack".to_owned(),
                    },
                    required: true,
                    startup_only: false,
                }],
            },
            DagNodeInput {
                id: "astrbot".to_owned(),
                kind: ManagedUnitKind::Companion,
                owner: "qq-agent-stack".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::CompanionHealthy {
                        id: "llbot".to_owned(),
                    },
                    required: true,
                    startup_only: false,
                }],
            },
        ];
        let dag = DependencyDag::build(&nodes).ok();
        assert!(dag.is_some());
        if let Some(d) = dag {
            assert_eq!(d.topo_tiers, vec![vec!["llbot"], vec!["astrbot"]]);
            assert_eq!(d.upstream_blockers("astrbot", |_| false), vec!["llbot"]);
            assert!(d.upstream_blockers("astrbot", |_| true).is_empty());
        }

        let cyc = vec![
            DagNodeInput {
                id: "a".to_owned(),
                kind: ManagedUnitKind::Companion,
                owner: "t".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::CompanionHealthy { id: "b".to_owned() },
                    required: true,
                    startup_only: false,
                }],
            },
            DagNodeInput {
                id: "b".to_owned(),
                kind: ManagedUnitKind::Companion,
                owner: "t".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::CompanionHealthy { id: "a".to_owned() },
                    required: true,
                    startup_only: false,
                }],
            },
        ];
        let err = DependencyDag::build(&cyc).err();
        assert!(err.is_some());
        assert!(
            err.map(|e| e.to_string().contains("cycle"))
                .unwrap_or(false)
        );
    }

    #[test]
    fn dag_allows_shared_companion_and_network_stack_id_without_false_self_cycle() {
        let nodes = vec![
            DagNodeInput {
                id: "net:qq-agent-stack".to_owned(),
                kind: ManagedUnitKind::NetworkStack,
                owner: "qq-agent-stack".to_owned(),
                dependencies: Vec::new(),
            },
            DagNodeInput {
                id: "qq-agent-stack".to_owned(),
                kind: ManagedUnitKind::Companion,
                owner: "qq-agent-stack".to_owned(),
                dependencies: vec![DependencySpec {
                    target: DependencyKind::NetworkStackReady {
                        id: "qq-agent-stack".to_owned(),
                    },
                    required: true,
                    startup_only: false,
                }],
            },
        ];
        let dag = DependencyDag::build(&nodes);
        assert!(dag.is_ok(), "unexpected error: {:?}", dag.err());
        if let Ok(d) = dag {
            assert_eq!(
                d.topo_tiers,
                vec![vec!["net:qq-agent-stack"], vec!["qq-agent-stack"]]
            );
            assert_eq!(
                d.upstream_blockers("qq-agent-stack", |n| n != "net:qq-agent-stack"),
                vec!["net:qq-agent-stack"]
            );
        }
    }
}

mod lifecycle_reconciler {
    use maint_core::lifecycle::CircuitBreakerPolicyCfg;
    use maint_core::lifecycle::reconciler::*;

    #[test]
    fn reconciler_tracks_generation_and_circuit_state() {
        let mut slot = ManagedSlotState::new("qq-agent-stack", ManagedResourceKind::Companion, 111);
        assert!(slot.has_pending_spec_drift());
        assert!(!slot.sync_spec(111));
        assert!(slot.sync_spec(222));
        assert_eq!(slot.spec_generation, 2);

        let cb_pol = CircuitBreakerPolicyCfg {
            failure_threshold: 2,
            cooldown_base_sec: 30,
            cooldown_max_sec: 120,
            jitter_pct: 0,
            ..Default::default()
        };
        let step_unhealthy = ReconcileStepInput {
            enabled: true,
            keep_alive: true,
            stop_on_deps_down: true,
            deps_satisfied: true,
            upstream_blockers: &[],
            all_up: false,
            any_up: false,
            liveness_ok: true,
            failing_liveness_id: None,
            paused: false,
            has_stop_cmd: true,
            startup_grace_sec: 0,
            down_grace_sec: 5,
            restart_cooldown_sec: 0,
            unhealthy_threshold: 1,
            circuit_policy: cb_pol,
            now_sec: 100,
        };
        let (act1, _) = slot.evaluate_step(step_unhealthy.clone());
        assert_eq!(act1, ReconcileAction::Start);
        slot.record_action_exit(&cb_pol, 1, 101, 7);
        let (act2, _) = slot.evaluate_step(ReconcileStepInput {
            now_sec: 102,
            ..step_unhealthy.clone()
        });
        assert_eq!(act2, ReconcileAction::Start);
        slot.record_action_exit(&cb_pol, 1, 103, 9);
        assert_eq!(slot.phase, LifecyclePhase::CircuitOpen);

        // Circuit open blocks immediate restart.
        let (act3, _) = slot.evaluate_step(ReconcileStepInput {
            now_sec: 110,
            ..step_unhealthy
        });
        assert_eq!(act3, ReconcileAction::None);
        assert_eq!(slot.phase, LifecyclePhase::CircuitOpen);
    }

    #[test]
    fn reconciler_covers_boot_pause_flap_and_dep_exit() {
        let mut st = ManagedSlotState::new("demo", ManagedResourceKind::Companion, 1);
        let cb = CircuitBreakerPolicyCfg {
            failure_threshold: 5,
            cooldown_base_sec: 30,
            cooldown_max_sec: 120,
            jitter_pct: 0,
            ..Default::default()
        };
        let base = ReconcileStepInput {
            enabled: true,
            keep_alive: true,
            stop_on_deps_down: true,
            deps_satisfied: true,
            upstream_blockers: &[],
            all_up: false,
            any_up: false,
            liveness_ok: true,
            failing_liveness_id: None,
            paused: false,
            has_stop_cmd: true,
            startup_grace_sec: 2,
            down_grace_sec: 15,
            restart_cooldown_sec: 60,
            unhealthy_threshold: 1,
            circuit_policy: cb,
            now_sec: 100,
        };
        assert_eq!(st.evaluate_step(base.clone()).0, ReconcileAction::None);
        assert_eq!(
            st.evaluate_step(ReconcileStepInput {
                paused: true,
                now_sec: 103,
                ..base.clone()
            })
            .0,
            ReconcileAction::None
        );
        assert_eq!(
            st.evaluate_step(ReconcileStepInput {
                paused: false,
                now_sec: 104,
                ..base.clone()
            })
            .0,
            ReconcileAction::Start
        );

        let mut st_flap = ManagedSlotState::new("flap", ManagedResourceKind::Companion, 2);
        let flap = ReconcileStepInput {
            unhealthy_threshold: 3,
            now_sec: 105,
            ..base.clone()
        };
        assert_eq!(st_flap.evaluate_step(flap.clone()).0, ReconcileAction::None);
        assert_eq!(
            st_flap
                .evaluate_step(ReconcileStepInput {
                    now_sec: 120,
                    ..flap.clone()
                })
                .0,
            ReconcileAction::None
        );
        assert_eq!(
            st_flap
                .evaluate_step(ReconcileStepInput {
                    now_sec: 135,
                    ..flap.clone()
                })
                .0,
            ReconcileAction::None
        );
        assert_eq!(
            st_flap
                .evaluate_step(ReconcileStepInput {
                    now_sec: 150,
                    ..flap
                })
                .0,
            ReconcileAction::Start
        );

        assert_eq!(
            st.evaluate_step(ReconcileStepInput {
                deps_satisfied: false,
                all_up: true,
                any_up: true,
                now_sec: 110,
                ..base.clone()
            })
            .0,
            ReconcileAction::None
        );
        assert_eq!(
            st.evaluate_step(ReconcileStepInput {
                deps_satisfied: false,
                all_up: true,
                any_up: true,
                now_sec: 120,
                ..base.clone()
            })
            .0,
            ReconcileAction::None
        );
        assert_eq!(
            st.evaluate_step(ReconcileStepInput {
                deps_satisfied: false,
                all_up: true,
                any_up: true,
                now_sec: 126,
                ..base
            })
            .0,
            ReconcileAction::Stop
        );
    }
}

mod logging {
    use maint_core::logging::*;
    use maint_core::pal::NoopLockPort;
    use serde_json::Value;

    #[test]
    fn write_maint_event_with_redacts_secrets_and_writes_dual_logs() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        if let Some(dir) = td {
            let payload = serde_json::json!({ "apiKey": "secret_123456" });
            let ev = MaintEvent {
                out_dir: Some(dir.path()),
                main_dir: dir.path(),
                component: "core-test",
                event: "unit",
                message: "Bearer tok_secret_999",
                level: LogLevel::Info,
                op_id: "op-1",
                data: Some(&payload),
            };
            assert!(write_maint_event_with(ev, &NoopLockPort, false).is_ok());
            let jsonl = std::fs::read_to_string(dir.path().join("logs").join("maintenance.jsonl"))
                .unwrap_or_default();
            assert!(!jsonl.contains("tok_secret_999"));
            assert!(!jsonl.contains("secret_123456"));
            assert!(jsonl.contains("Bearer ***"));
            let record: Value = serde_json::from_str(&jsonl).unwrap_or_default();
            let ts = record["ts"].as_str().unwrap_or_default();
            assert_eq!(ts.len(), 30);
            let text = std::fs::read_to_string(dir.path().join("logs/maintenance.log"))
                .unwrap_or_default();
            assert!(text.starts_with(ts));
            assert_eq!(
                get_line_utc(&jsonl, maint_core::UtcTimestamp::UNIX_EPOCH),
                get_line_utc(&text, maint_core::UtcTimestamp::UNIX_EPOCH)
            );
        }
    }

    #[test]
    fn utc_compact_iso_helpers_and_op_id_emit_canonical_z_format() {
        let stamp = utc_compact_iso_stamp();
        assert_eq!(stamp.len(), 16);
        assert_eq!(&stamp[8..9], "T");
        assert!(stamp.ends_with('Z'));
        let oid = new_op_id("audit");
        assert!(oid.starts_with("audit-"));
        assert!(oid.contains("T"));
        assert!(oid.contains("Z-"));
    }

    #[test]
    fn logging_policy_v3_backcompat_and_level_validation() {
        use maint_core::config::LoggingPolicy;
        let v3_json = r#"{"schema":3,"centralJsonl":"maintenance.jsonl","maxFileBytes":1048576}"#;
        let parsed: std::result::Result<LoggingPolicy, _> = serde_json::from_str(v3_json);
        assert!(parsed.is_ok());
        if let Ok(pol) = parsed {
            assert_eq!(pol.resolved_min_level("audit"), LogLevel::Info);
            assert!(pol.validate().is_ok());
        }
        let bad = LoggingPolicy {
            min_level: "LOUD".to_owned(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn agent_fields_trace_scope_storm_dedup_and_deferred_rotation_work() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        let Some(dir) = td else { return };
        let cfg_dir = dir.path().join("config");
        let _ = std::fs::create_dir_all(&cfg_dir);
        let pol_json = serde_json::json!({
            "schema": 4,
            "maxFileBytes": 240,
            "keepArchives": 3,
            "stormDedupSecs": 60,
            "minLevel": "INFO",
            "componentLevels": { "verbose_mod": "DEBUG" }
        });
        let _ = std::fs::write(cfg_dir.join("logging-policy.json"), pol_json.to_string());
        maint_core::pool::global_logging_policy_cache().invalidate(dir.path());

        let _scope = TraceScope::enter("0123456789abcdef0123456789abcdef", Some("parent-op-1"));
        // Debug filtered out for normal component under INFO policy:
        assert!(
            write_maint_event_with(
                MaintEvent {
                    out_dir: Some(dir.path()),
                    main_dir: dir.path(),
                    component: "audit",
                    event: "trace_skip",
                    message: "should drop debug",
                    level: LogLevel::Debug,
                    op_id: "op-dbg",
                    data: None,
                },
                &NoopLockPort,
                false
            )
            .is_ok()
        );

        // Identical WARN bursts collapse after 1st occurrence within stormDedupSecs:
        for idx in 0..3 {
            let oid = format!("op-net-{idx}");
            assert!(
                write_maint_event_with(
                    MaintEvent {
                        out_dir: Some(dir.path()),
                        main_dir: dir.path(),
                        component: "maintd-user",
                        event: "tz_flap",
                        message: "CON-PORT warning exit=1",
                        level: LogLevel::Warn,
                        op_id: &oid,
                        data: None,
                    },
                    &NoopLockPort,
                    false
                )
                .is_ok()
            );
        }
        let jsonl = std::fs::read_to_string(dir.path().join("logs").join("maintenance.jsonl"))
            .unwrap_or_default();
        let rows: Vec<Value> = jsonl
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["sev"], 13);
        assert_eq!(rows[0]["traceId"], "0123456789abcdef0123456789abcdef");
        assert_eq!(rows[0]["parentOpId"], "parent-op-1");
        assert_eq!(rows[0]["domain"], "NET");
        assert!(
            rows[0]["sigId"]
                .as_str()
                .is_some_and(|s| s.starts_with("NET-"))
        );
        assert!(rows[0]["hintCmd"].as_str().is_some());

        // Trigger O(1) pending rename & out-of-lock flush -> .gz:
        let comp_log = dir.path().join("logs").join("maintd-sys.log");
        append_rotating_component_lines_with(
            AppendComponentLogOpts {
                main_dir: dir.path(),
                out_dir: Some(dir.path()),
                log_path: &comp_log,
                component: "maintd-sys",
                level: "ERROR",
                msgs: ["Bearer tok_comp_leak failure"].into_iter(),
                elevated: true,
            },
            &NoopLockPort,
        );
        let comp_txt = std::fs::read_to_string(&comp_log).unwrap_or_default();
        assert!(!comp_txt.contains("tok_comp_leak"));
        assert!(comp_txt.contains("Bearer ***"));

        let logs_dir = dir.path().join("logs");
        let seed_pending = logs_dir.join("maintenance.20261208T010203Z.jsonl.pending");
        let _ = std::fs::write(&seed_pending, "{\"ts\":\"2026-12-08T01:02:03Z\"}\n");
        let flushed = flush_pending_rotated_archives(&logs_dir);
        assert!(flushed >= 1);
        assert!(!seed_pending.exists());
        #[cfg(feature = "gzip-logs")]
        assert!(
            logs_dir
                .join("maintenance.20261208T010203Z.jsonl.gz")
                .is_file()
        );
        #[cfg(not(feature = "gzip-logs"))]
        assert!(
            logs_dir
                .join("maintenance.20261208T010203Z.jsonl")
                .is_file()
        );
    }
}

mod logging_storm_guard {
    use maint_core::logging::storm_guard::*;

    #[test]
    fn storm_guard_evicts_lru_without_wiping_active_slots() {
        let mut g = LogStormGuard::new();
        for i in 0..8u64 {
            let (allow, _) = g.check(i + 1, 60, 8);
            assert!(allow);
        }
        // Hit k-8 again so k-1 becomes LRU victim; burst must stay suppressed after k-9 inserts.
        assert_eq!(g.check(8, 60, 8), (false, None));
        let (allow_new, _) = g.check(9, 60, 8);
        assert!(allow_new);
        assert_eq!(g.len(), 8);
        assert!(!g.contains_key(1));
        assert!(g.contains_key(8));
        assert_eq!(g.check(8, 60, 8), (false, None));

        let mut det = LogStormGuard::new();
        assert_eq!(det.check_and_record(10, 100, 60, 2), (true, None));
        assert_eq!(det.check_and_record(10, 110, 60, 2), (false, None));
        assert_eq!(det.check_and_record(20, 120, 60, 2), (true, None));
        assert_eq!(det.check_and_record(30, 130, 60, 2), (true, None));
        assert!(det.len() <= 2);
        assert_eq!(det.check_and_record(30, 200, 60, 2), (true, None));
    }
}

mod manual {
    use maint_core::manual::*;

    #[test]
    fn append_history_preserves_frontmatter_and_inserts_inside_fence() {
        let doc = "---\nmanual_version: 6.0\n---\n\n> **Latest Snapshot (old)**: M1=100 GB\n\n## 历史记录\n\n```\n[v5.15|2026-11-24] old1\n[v5.16|2026-12-02] old2\n```\n";
        let res_app = append_manual_history_line(doc, "[v6.0|2026-12-02] new3");
        assert!(res_app.is_ok(), "append failed: {:?}", res_app.err());
        let Ok(updated) = res_app else { return };
        assert!(updated.starts_with("---\nmanual_version: 6.0\n---"));
        assert!(updated.contains("[v5.16|2026-12-02] old2\n[v6.0|2026-12-02] new3\n```"));

        let res_snap =
            update_manual_snapshot_line(&updated, "> **Latest Snapshot (new)**: M1=167 GB");
        assert!(res_snap.is_ok(), "snapshot failed: {:?}", res_snap.err());
        let Ok(snap) = res_snap else { return };
        assert!(snap.contains("> **Latest Snapshot (new)**: M1=167 GB\n"));
        assert!(!snap.contains("Latest Snapshot (old)"));
    }

    #[test]
    fn archive_excess_entries_appends_idempotently_into_archive_fence() {
        let doc =
            "## 历史记录\n\n```\n[v5.14|a] e1\n[v5.15|b] e2\n[v5.16|c] e3\n[v6.0|d] e4\n```\n";
        let arch = "# Archive\n\n```\n[v5.13|0] e0\n```\n";
        let res = archive_excess_history_entries(doc, arch, 3);
        assert!(res.is_ok(), "archive failed: {:?}", res.err());
        let Ok((m2, a2, moved)) = res else { return };
        assert_eq!(moved, 1);
        assert!(!m2.contains("[v5.14|a] e1"));
        assert!(m2.contains("[v5.15|b] e2\n[v5.16|c] e3\n[v6.0|d] e4\n```"));
        assert!(a2.contains("[v5.13|0] e0\n[v5.14|a] e1\n```"));
    }

    #[test]
    fn validate_utf8_no_bom_rejects_bom() {
        let bom = b"\xEF\xBB\xBFhello";
        assert!(validate_utf8_no_bom_nl(bom).is_err());
        assert_eq!(validate_utf8_no_bom_nl(b"a\nb").ok(), Some(("a\nb", "\n")));
    }

    #[test]
    fn rewrite_unresolvable_doc_links_preserves_existing_targets() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let _ = std::fs::create_dir_all(td.path().join("docs"));
        let _ = std::fs::write(td.path().join("docs/agent-telemetry-contract.md"), "# ok\n");
        let rewritten = rewrite_unresolvable_doc_links_for_prod(
            "See [`README.zh-CN.md`](README.zh-CN.md) and [contract](docs/agent-telemetry-contract.md).\n",
            td.path(),
        );
        assert!(rewritten.contains("`README.zh-CN.md`"));
        assert!(!rewritten.contains("(README.zh-CN.md)"));
        assert!(rewritten.contains("[contract](docs/agent-telemetry-contract.md)"));
    }
}

mod math {
    use maint_core::math::*;

    #[test]
    fn round_and_percent_decode_work() {
        assert_eq!(round_n(12.3456, 2), 12.35);
        assert_eq!(round_n(f64::NAN, 2), 0.0);
        assert_eq!(percent_decode("c%3A/dev%20repo"), "c:/dev repo");
        assert!(now_iso_utc().ends_with('Z'));
        assert_eq!(quantile(&[10.0, 20.0, 30.0, 40.0], 0.10), Some(13.0));
        assert_eq!(fmt_commas_u64(1_234_567), "1,234,567");
        assert_eq!(fmt_commas_usd(-1234.5), "-1,234.50");
    }

    #[test]
    fn bounded_ring_topk_and_running_stats_behave_deterministically() {
        let mut ring = BoundedRing::<u32, 3>::new();
        for x in 1..=5 {
            ring.push(x);
        }
        let got: Vec<u32> = ring.iter().copied().collect();
        assert_eq!(got, vec![3, 4, 5]);
        let json = serde_json::to_string(&ring).unwrap_or_default();
        assert_eq!(json, "[3,4,5]");
        let parsed: BoundedRing<u32, 3> = serde_json::from_str("[1,2,3,4]").unwrap_or_default();
        assert_eq!(parsed.iter().copied().collect::<Vec<_>>(), vec![2, 3, 4]);

        let mut top3 = BoundedTopK::new(3);
        for v in [10, 95, 3, 42, 108, 77, 15] {
            top3.push_by(v, Ord::cmp);
        }
        assert_eq!(top3.into_sorted_vec(), vec![108, 95, 77]);
        assert_eq!(
            select_top_k_unstable_by([10, 95, 3, 42, 108, 77, 15], 3, |a, b| b.cmp(a)),
            vec![108, 95, 77]
        );

        let mut st = RunningStats::default();
        st.record(f64::NAN);
        st.record(10.0);
        st.record(30.0);
        assert_eq!(st.count, 2);
        assert_eq!(st.min, Some(10.0));
        assert_eq!(st.max, Some(30.0));
        assert_eq!(st.mean(), 20.0);
    }
}

mod net_url {
    use maint_core::net_url::*;

    #[test]
    fn loopback_checks_reject_spoofed_localhost_domains() {
        assert!(is_loopback_url("http://127.0.0.1:8329/health", false));
        assert!(is_loopback_url("HTTPS://localhost:443/api", false));
        assert!(is_loopback_url("http://[::1]:34020/v1/health", false));
        assert!(is_loopback_url("socks5://127.0.0.1:1080", true));
        assert!(!is_loopback_url("http://localhost.evil.com:8080/", false));
        assert!(!is_loopback_url("https://127.example.com/", false));
        assert!(!is_loopback_url("socks5://127.0.0.1:1080", false));
        assert_eq!(parse_loopback_http_port("http://[::1]"), Some(80));
        assert_eq!(parse_loopback_http_port("https://127.0.0.2"), Some(443));
        assert_eq!(sanitize_path_component("a/b:c?d.log"), "a_b_c_d.log");
    }
}

mod network_stacks_lkg_ring {
    use maint_core::network_stacks::lkg_ring::*;
    use maint_core::sync::sha256_hex_bytes;
    use std::collections::BTreeMap;

    #[test]
    fn lkg_ring_records_evicts_and_verifies_generations() {
        let Ok(sb) = tempfile::tempdir() else {
            return;
        };
        let ring_dir = sb.path().join("ring");
        for g in 1..=4u64 {
            let profile = maint_core::network_stacks::ProxyBridgeProfileDoc {
                version: format!("1.0.{g}"),
                ..Default::default()
            };
            let mut snap = NetworkCompileSnapshot {
                schema: 1,
                generation: g,
                compiled_at_utc: "2026-12-10T10:00:00Z".to_owned(),
                source_sha256: String::new(),
                profile_sha256: String::new(),
                profile,
                provenance: Vec::new(),
                conflicts: Vec::new(),
                merged_stack_ids: vec!["stack-a".to_owned()],
                process_aliases: Vec::new(),
                resolved_envs: BTreeMap::new(),
            };
            let rendered = snap.render_profile_json().unwrap_or_default();
            let sha = sha256_hex_bytes(rendered.as_bytes());
            snap.source_sha256 = sha.clone();
            snap.profile_sha256 = sha;
            assert!(LkgCompileRing::record_snapshot(&ring_dir, snap, 2).is_ok());
        }
        let entries = LkgCompileRing::list_entries(&ring_dir);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].generation, 4);
        assert_eq!(entries[1].generation, 3);
        let loaded3 = LkgCompileRing::load_generation(&ring_dir, Some(3)).ok();
        assert_eq!(loaded3.map(|s| s.generation), Some(3));
        assert!(LkgCompileRing::load_generation(&ring_dir, Some(1)).is_err());
    }
}

mod network_stacks {
    use maint_core::network_stacks::*;
    use std::collections::BTreeMap;

    fn sample_base_profile() -> ProxyBridgeProfileDoc {
        ProxyBridgeProfileDoc {
            version: "1.0".to_owned(),
            localhost_via_proxy: false,
            is_traffic_logging_enabled: false,
            proxy_configs: vec![PbProxyConfig {
                id: 1,
                proxy_type: "socks5".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: "8329".to_owned(),
                ..Default::default()
            }],
            proxy_rules: vec![
                PbProxyRule {
                    process_name: "app-core.exe; node.exe".to_owned(),
                    target_ports: "80;443".to_owned(),
                    protocol: "TCP".to_owned(),
                    action: "PROXY".to_owned(),
                    is_enabled: true,
                    proxy_config_id: 1,
                    ..Default::default()
                },
                PbProxyRule {
                    process_name: "app-core.exe; node.exe".to_owned(),
                    protocol: "TCP".to_owned(),
                    action: "DIRECT".to_owned(),
                    is_enabled: true,
                    proxy_config_id: 0,
                    ..Default::default()
                },
            ],
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn alias_isolates_shared_runtime_and_eliminates_collision() {
        let base = sample_base_profile();
        let doc = NetworkStacksDoc {
            schema: 1,
            preserve_base_rules: true,
            base_profile_path: String::new(),
            stacks: vec![NetworkStackSpec {
                id: "demo-bot".to_owned(),
                owner: "demo-bot".to_owned(),
                enabled: true,
                priority: 10,
                mode: NetworkRouteMode::DirectFirst,
                process_names: vec!["pythonw.exe".to_owned(), "node.exe".to_owned()],
                process_aliases: vec![NetworkProcessAliasSpec {
                    source_exe: r"C:\Tools\Node\node.exe".to_owned(),
                    alias_exe: r"R:\Apps\bot\bin\node-bot.exe".to_owned(),
                }],
                direct_domains: vec!["*.qq.com".to_owned(), "*.deepseek.com".to_owned()],
                ..Default::default()
            }],
        };

        let Ok(compiled) = compile_network_stacks(&base, &doc, None) else {
            return;
        };
        assert!(
            compiled.conflicts.is_empty(),
            "conflicts: {:?}",
            compiled.conflicts
        );
        assert_eq!(compiled.profile.proxy_rules.len(), 3);
        assert_eq!(
            compiled.profile.proxy_rules[0].process_name,
            "pythonw.exe; node-bot.exe"
        );
        assert_eq!(compiled.profile.proxy_rules[0].action, "DIRECT");
        assert_eq!(
            compiled.profile.proxy_rules[0].target_domains,
            "*.qq.com; *.deepseek.com"
        );
        assert_eq!(compiled.profile.proxy_rules[1].action, "PROXY");
    }

    #[test]
    fn detects_raw_shared_process_collision_against_base_proxy() {
        let base = sample_base_profile();
        let doc = NetworkStacksDoc {
            schema: 1,
            preserve_base_rules: true,
            base_profile_path: String::new(),
            stacks: vec![NetworkStackSpec {
                id: "raw-node-direct".to_owned(),
                owner: "demo".to_owned(),
                enabled: true,
                priority: 5,
                mode: NetworkRouteMode::DirectOnly,
                process_names: vec!["node.exe".to_owned()],
                ..Default::default()
            }],
        };

        let Ok(compiled) = compile_network_stacks(&base, &doc, None) else {
            return;
        };
        assert_eq!(compiled.conflicts.len(), 1);
        assert_eq!(compiled.conflicts[0].process_name, "node.exe");
        assert_eq!(
            compiled.conflicts[0].conflict_kind,
            "shared_process_name_in_base_proxy"
        );
    }

    #[test]
    fn resolves_companion_env_for_direct_first_and_proxy_first() {
        let doc = NetworkStacksDoc {
            schema: 1,
            preserve_base_rules: true,
            base_profile_path: String::new(),
            stacks: vec![
                NetworkStackSpec {
                    id: "domestic".to_owned(),
                    mode: NetworkRouteMode::DirectFirst,
                    direct_domains: vec!["*.example.cn".to_owned()],
                    env_policy: NetworkEnvPolicySpec {
                        no_proxy_mode: NetworkNoProxyMode::List,
                        no_proxy_hosts: vec!["10.*".to_owned()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
                NetworkStackSpec {
                    id: "overseas".to_owned(),
                    mode: NetworkRouteMode::ProxyFirst,
                    ..Default::default()
                },
            ],
        };

        let dom = resolve_companion_network_env("domestic", 8329, &doc);
        assert!(dom.is_some());
        if let Some(d) = dom {
            assert!(d.unset_vars.contains(&"HTTP_PROXY".to_owned()));
            assert_eq!(
                d.set_vars.get("NO_PROXY").map(String::as_str),
                Some("127.0.0.1,localhost,::1,10.*,.example.cn")
            );
        }

        let ov = resolve_companion_network_env("overseas", 8329, &doc);
        assert!(ov.is_some());
        if let Some(o) = ov {
            assert_eq!(
                o.set_vars.get("HTTPS_PROXY").map(String::as_str),
                Some("http://127.0.0.1:8329")
            );
        }
    }

    #[test]
    fn third_party_validation_rejects_non_loopback_proxy_and_traversal() {
        let mut spec = NetworkStackSpec {
            id: "ext-bot".to_owned(),
            env_policy: NetworkEnvPolicySpec {
                set_http_proxy: "http://198.51.100.10:8080".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(validate_network_stack_spec(&spec, true).is_err());

        spec.env_policy.set_http_proxy = "http://127.0.0.1:8329".to_owned();
        spec.process_aliases.push(NetworkProcessAliasSpec {
            source_exe: r"C:\Tools\..\node.exe".to_owned(),
            alias_exe: r"R:\bin\node-bot.exe".to_owned(),
        });
        assert!(validate_network_stack_spec(&spec, true).is_err());
    }
}

mod network_stacks_radix_rules {
    use maint_core::network_stacks::radix_rules::*;
    use maint_core::network_stacks::{NetworkRuleProvenance, PbProxyRule};

    #[test]
    fn cidr_domain_and_port_matchers_detect_shadowed_rules() {
        let rules = vec![
            PbProxyRule {
                process_name: "node-bot.exe".to_owned(),
                target_domains: "*.example.com".to_owned(),
                protocol: "TCP".to_owned(),
                action: "DIRECT".to_owned(),
                is_enabled: true,
                ..Default::default()
            },
            PbProxyRule {
                process_name: "node-bot.exe".to_owned(),
                target_domains: "bot.example.com".to_owned(),
                target_ports: "443".to_owned(),
                protocol: "TCP".to_owned(),
                action: "PROXY".to_owned(),
                is_enabled: true,
                proxy_config_id: 1,
                ..Default::default()
            },
        ];
        let prov = vec![
            NetworkRuleProvenance {
                rule_index: 0,
                source_stack_id: "s1".to_owned(),
                source_owner: "o1".to_owned(),
                protocol: "TCP".to_owned(),
                action: "DIRECT".to_owned(),
                process_name: "node-bot.exe".to_owned(),
                target_hosts: String::new(),
                target_domains: "*.example.com".to_owned(),
                target_ports: String::new(),
            },
            NetworkRuleProvenance {
                rule_index: 1,
                source_stack_id: "s2".to_owned(),
                source_owner: "o2".to_owned(),
                protocol: "TCP".to_owned(),
                action: "PROXY".to_owned(),
                process_name: "node-bot.exe".to_owned(),
                target_hosts: String::new(),
                target_domains: "bot.example.com".to_owned(),
                target_ports: "443".to_owned(),
            },
        ];
        let mut conflicts = Vec::new();
        analyze_compiled_rule_shadows(&rules, &prov, &[], &mut conflicts);
        assert!(conflicts.iter().any(|c| c.conflict_kind == "shadowed_rule"));
    }
}

mod pool {
    use maint_core::pool::*;
    use std::fs;

    #[test]
    fn regex_and_byte_buffer_pools_track_hits_and_reuse() {
        let rx_pool = RegexPool::new(8);
        let a = rx_pool.get_or_compile(r"^foo-\d+$");
        let b = rx_pool.get_or_compile(r"^foo-\d+$");
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(rx_pool.stats().misses, 1);
        assert_eq!(rx_pool.stats().hits, 1);

        let buf_pool = ByteBufferPool::new(4096, 2);
        {
            let b1 = buf_pool.acquire();
            assert_eq!(b1.len(), 4096);
        }
        {
            let b2 = buf_pool.acquire();
            assert_eq!(b2.len(), 4096);
        }
        assert_eq!(buf_pool.stats().misses, 1);
        assert_eq!(buf_pool.stats().hits, 1);
        assert_eq!(buf_pool.stats().entries, 1);
    }

    #[test]
    fn config_snapshot_pool_caches_and_preserves_lkg_on_corrupt_reload() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg_dir = td.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        assert!(
            fs::write(
                cfg_dir.join("policy.json"),
                r#"{"version":"2.0","system_drive":"C:"}"#
            )
            .is_ok()
        );

        let pool = ConfigSnapshotPool::new();
        let s1 = pool.snapshot_for(td.path());
        assert!(s1.is_ok());
        let g1 = s1.as_ref().map_or(0, |s| s.generation);
        assert_eq!(g1, 1);

        let s2 = pool.snapshot_for(td.path());
        assert!(s2.is_ok());
        assert_eq!(s2.as_ref().map_or(0, |s| s.generation), 1);
        assert!(pool.stats().hits >= 1);

        // Modify file mtime/copy with identical content -> content-hash hit refreshes `stat_sig`,
        // so the subsequent lookup hits fast stat path without incrementing reloads.
        let cur_raw = fs::read(cfg_dir.join("policy.json")).unwrap_or_default();
        std::thread::sleep(std::time::Duration::from_millis(25));
        assert!(fs::write(cfg_dir.join("policy.json"), cur_raw).is_ok());
        let misses_before_touch = pool.stats().misses;
        let _ = pool.snapshot_for(td.path());
        let _ = pool.snapshot_for(td.path());
        assert_eq!(pool.stats().misses, misses_before_touch);
        assert!(pool.stats().hits >= 3);

        // Corrupt policy.local.json and ensure snapshot falls back cleanly to Last-Known-Good.
        assert!(fs::write(cfg_dir.join("policy.local.json"), "{ invalid json").is_ok());
        let s3 = pool.force_reload(td.path());
        assert!(s3.is_ok());
        if let Ok(snap) = s3 {
            assert!(snap.loaded_from_lkg);
            assert!(snap.last_error.is_some());
            assert_eq!(snap.generation, 1);
            assert_eq!(snap.policy.version, "2.0");
        }
    }

    #[test]
    fn scratch_pools_work() {
        {
            let slab = global_aligned_u64_pool().acquire();
            assert!(slab.len() >= 8192);
            let mut u16buf = global_u16_scratch_pool().acquire();
            u16buf.extend("hello".encode_utf16());
            assert_eq!(u16buf.len(), 5);
        }
        let summary = all_core_pool_stats();
        assert!(summary.aligned_u64.entries >= 1);
        assert!(summary.u16_scratch.entries >= 1);
    }

    #[test]
    fn json_pointer_overlay_and_reset_work_for_network_target() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg_dir = td.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        let net_p = cfg_dir.join("network.json");
        let cfg = maint_core::config::NetworkConfig::default();
        assert!(fs::write(&net_p, maint_core::to_pretty_json(&cfg).unwrap_or_default()).is_ok());

        let local_p = update_config_local_overlay(
            &net_p,
            &[("/updated", serde_json::json!("2026-12-31"))],
            true,
        )
        .unwrap_or_default();
        assert!(local_p.is_file());
        let loaded = maint_core::config::NetworkConfig::load(&net_p);
        assert!(loaded.is_ok());
        if let Ok(nc) = loaded {
            assert_eq!(nc.updated, "2026-12-31");
        }

        let (_, changed) =
            reset_config_local_overlay(&net_p, &["/updated"]).unwrap_or((local_p.clone(), false));
        assert!(changed);
        assert!(!local_p.is_file());
        let reloaded = maint_core::config::NetworkConfig::load(&net_p);
        if let Ok(nc) = reloaded {
            assert_eq!(nc.updated, cfg.updated);
        }
    }

    #[test]
    fn invalidate_aux_config_caches_preserves_policy_generation() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg_dir = td.path().join("config");
        assert!(fs::create_dir_all(&cfg_dir).is_ok());
        assert!(fs::write(cfg_dir.join("policy.json"), r#"{"version":"2.0"}"#).is_ok());
        let s1 = global_policy_pool().snapshot_for(td.path());
        let g1 = s1.as_ref().map_or(0, |s| s.generation);
        assert!(g1 >= 1);
        let s2 = global_policy_pool().force_reload(td.path());
        let g2 = s2.as_ref().map_or(0, |s| s.generation);
        assert!(g2 > g1);
        let cp1 = maint_core::config_plane::global_config_plane_pool().snapshot_for(td.path());
        let cpg1 = cp1.as_ref().map_or(0, |s| s.generations.core);
        assert!(cpg1 >= 1);
        invalidate_aux_config_caches(td.path());
        let s3 = global_policy_pool().snapshot_for(td.path());
        assert_eq!(s3.as_ref().map_or(0, |s| s.generation), g2);
        let cp2 = maint_core::config_plane::global_config_plane_pool().snapshot_for(td.path());
        assert_eq!(cp2.as_ref().map_or(0, |s| s.generations.core), cpg1);
        global_policy_pool().invalidate(td.path());
        maint_core::config_plane::global_config_plane_pool().invalidate(td.path());
    }
}

mod redaction {
    use maint_core::redaction::*;

    #[test]
    fn net_domain_and_signature_collapse_dynamic_ips_and_cooldowns() {
        assert_eq!(
            anomaly_domain(
                "maintd-user",
                "[TZ_FLAP_CIRCUIT_OPEN] target=Asia/Tokyo cooldown_remaining_sec=112"
            ),
            "NET"
        );
        assert_eq!(
            anomaly_domain(
                "maintd-sys",
                "[SYS_TZ_SYNC] target=Tokyo Standard Time iana=Asia/Tokyo"
            ),
            "NET"
        );

        let a = r#"{"component":"maintd-user","event":"tz_stabilize","message":"exit ip=198.51.100.12 target=America/New_York hit=1/2 rem=12s"}"#;
        let b = r#"{"component":"maintd-user","event":"tz_stabilize","message":"exit ip=203.0.113.99 target=Europe/London hit=2/2 rem=0s"}"#;
        assert_eq!(anomaly_signature(a), anomaly_signature(b));

        // Loopback 127.0.0.1 remains visible while exit IPv4 collapses cleanly.
        let loop_line = r#"{"component":"maintd-user","event":"proxy","message":"listen 127.0.0.1 exit 198.51.100.44"}"#;
        let sig = anomaly_signature(loop_line);
        assert!(sig.contains("127.0.0.1"));
        assert!(sig.contains("<IP>"));
        assert!(!sig.contains("198.51.100.44"));

        // Different constraint pass ratios & PID_GROWTH deltas collapse into one cluster each, keeping proc family.
        let ad1 = r#"{"component":"audit","event":"audit_done","message":"scope=Full verdict=ATTENTION constraints=17/20 cFree=164.1GB"}"#;
        let ad2 = r#"{"component":"audit","event":"audit_done","message":"scope=Full verdict=ATTENTION constraints=19/20 cFree=166.08GB"}"#;
        assert_eq!(anomaly_signature(ad1), anomaly_signature(ad2));

        let sp1 = r#"{"component":"governor","event":"spike_alert","message":"triggers=[PID_GROWTH(1:34656|134409182518835824|Antigravity +574.4MB)] commit=46.7% used=17.12G standby=13.72G regime=HEALTHY_WARM"}"#;
        let sp2 = r#"{"component":"governor","event":"spike_alert","message":"triggers=[PID_GROWTH(1:41020|134409999999999999|Antigravity +719.1MB)] commit=52.1% used=18.2G standby=11.0G regime=HEALTHY_WARM"}"#;
        let sp_other = r#"{"component":"governor","event":"spike_alert","message":"triggers=[PID_GROWTH(1:6248|134409955512785026|MsMpEng +308.1MB)] commit=50% used=16.91G standby=14.33G regime=HEALTHY_WARM"}"#;
        let sig_sp1 = anomaly_signature(sp1);
        assert_eq!(sig_sp1, anomaly_signature(sp2));
        assert!(sig_sp1.contains("Antigravity"));
        assert_ne!(sig_sp1, anomaly_signature(sp_other));
    }

    #[test]
    fn expanded_redaction_covers_jwt_headers_pem_and_user_paths() {
        let jwt = "Authorization: Bearer tok_1 token=abc eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let red_jwt = redact_text(jwt);
        assert!(!red_jwt.contains("eyJhbGci"));
        assert!(red_jwt.contains("eyJ***"));
        assert!(red_jwt.contains("Authorization: ***"));

        let cookie = "cookie=session_secret_value; x-api-key: raw_key_xyz";
        let red_hdr = redact_text(cookie);
        assert!(!red_hdr.contains("session_secret_value"));
        assert!(!red_hdr.contains("raw_key_xyz"));

        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let red_pem = redact_text(pem);
        assert_eq!(red_pem, "[REDACTED_PRIVATE_KEY]");

        let up = redact_user_paths_cow(r"C:\Users\alice\AppData\Local\Maint\logs");
        assert_eq!(up.as_ref(), r"C:\Users\***\AppData\Local\Maint\logs");
    }
}

mod release_report {
    use maint_core::release_report::*;
    use std::collections::BTreeMap;

    #[test]
    fn deployment_ledger_jsonl_and_index_round_trip_without_dev_ops() {
        let mut shas = BTreeMap::new();
        shas.insert("maint.exe".to_owned(), "abc".to_owned());
        let row = DeploymentLedgerEntry {
            schema: 1,
            deployed_at_utc: "2026-12-02T00:05:00Z".to_owned(),
            op_id: "deploy-1".to_owned(),
            previous_deployed_version: Some("0.9.0".to_owned()),
            version: "0.10.0".to_owned(),
            source_git_commit: "deadbee".to_owned(),
            git_tag: "v0.10.0".to_owned(),
            toolchain: "stable-x86_64-pc-windows-gnu".to_owned(),
            target_home: r"C:\Maintenance".to_owned(),
            restart_daemons: true,
            artifact_sha256s: shas,
            dossier_file: "v0.10.0.md".to_owned(),
        };
        let jl = append_deployment_ledger_jsonl("", &row);
        assert!(jl.is_ok());
        if let Ok(text) = jl {
            let parsed = parse_deployment_ledger(&text);
            assert!(parsed.is_ok());
            if let Ok(list) = parsed {
                assert_eq!(list.len(), 1);
                let idx_md = render_deployments_index_markdown(&list);
                assert!(idx_md.contains("[v0.10.0.md](v0.10.0.md)"));
            }
        }
    }
}

mod store {
    use maint_core::store::*;
    use maint_core::utc_time::TimeDelta;
    use maint_core::utc_time::UtcTimestamp;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleRow {
        id: u32,
        ts: UtcTimestamp,
    }

    #[test]
    fn rolling_store_append_tail_and_prune_work() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(td) = dir else { return };
        let path = td.path().join("rolling.jsonl");
        let store = RollingStore::<SampleRow>::new(&path, 3);
        let now = UtcTimestamp::now();

        for id in 1..=5 {
            let ts = if id <= 2 {
                now - TimeDelta::days(10)
            } else {
                now
            };
            assert!(store.append_capped(&SampleRow { id, ts }).is_ok());
        }
        let all = store.read_all();
        assert_eq!(all.iter().map(|r| r.id).collect::<Vec<_>>(), vec![3, 4, 5]);
        assert_eq!(
            store.read_tail(2).iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![4, 5]
        );

        let store2 = RollingStore::<SampleRow>::new(td.path().join("age.jsonl"), 10);
        assert!(
            store2
                .write_capped(&[
                    SampleRow {
                        id: 1,
                        ts: now - TimeDelta::days(5)
                    },
                    SampleRow { id: 2, ts: now },
                ])
                .is_ok()
        );
        let removed = store2.prune_by_age(now - TimeDelta::days(1), |r| Some(r.ts));
        assert_eq!(removed.ok(), Some(1));
        assert_eq!(
            store2.read_all().iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![2]
        );

        // Exercise slack append + single-read compaction + in-place tail replacement
        let slack_path = td.path().join("slack.jsonl");
        let store3 = RollingStore::<SampleRow>::new(&slack_path, 3).with_compaction_slack(2);
        for id in 1..=6 {
            assert!(store3.append_capped(&SampleRow { id, ts: now }).is_ok());
        }
        assert_eq!(
            store3.read_all().iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![4, 5, 6]
        );
        let rep =
            store3.append_or_replace_last_capped(&SampleRow { id: 60, ts: now }, |r| r.id == 6);
        assert!(matches!(rep, Ok((3, true))));
        assert_eq!(
            store3.read_tail(1).iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![60]
        );
        let rows: Vec<SampleRow> = (1..=10).map(|id| SampleRow { id, ts: now }).collect();
        assert!(store3.write_capped(&rows).is_ok());
        let stopped = store3.read_tail_until(10, |r| r.id <= 7);
        let ids: Vec<u32> = stopped.into_iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![8, 9, 10]);
    }
}

mod sync {
    use maint_core::sync::*;
    use std::fs::OpenOptions;
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    #[test]
    fn sweep_stale_sync_artifacts_handles_old_tmp_dirs_and_missing_dirs() {
        let missing = Path::new(r"Z:\nonexistent-maint-sweep-dir-000");
        assert_eq!(
            sweep_stale_sync_artifacts_in(missing, Duration::from_secs(60)),
            0
        );

        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let dir = td.path();
        let old_file = dir.join("maint.old-sync");
        let fresh_tmp = dir.join("fresh.tmp-sync");
        let stale_tmp = dir.join("stale.tmp-sync");
        let prod_file = dir.join("maint.exe");
        let old_dir = dir.join("dir.old-sync");
        let tmp_dir = dir.join("dir.tmp-sync");

        assert!(std::fs::write(&old_file, b"old").is_ok());
        assert!(std::fs::write(&fresh_tmp, b"fresh").is_ok());
        assert!(std::fs::write(&stale_tmp, b"stale").is_ok());
        assert!(std::fs::write(&prod_file, b"exe").is_ok());
        assert!(std::fs::create_dir(&old_dir).is_ok());
        assert!(std::fs::create_dir(&tmp_dir).is_ok());

        let old_time = SystemTime::now() - Duration::from_secs(120);
        if let Ok(f) = OpenOptions::new().write(true).open(&stale_tmp) {
            assert!(f.set_modified(old_time).is_ok());
        } else {
            return;
        }

        #[cfg(unix)]
        {
            let alias = dir.join("linked");
            assert!(std::os::unix::fs::symlink(dir, &alias).is_ok());
            assert!(std::fs::write(old_dir.join("kept.old-sync"), b"safe").is_ok());
            assert_eq!(
                sweep_stale_sync_artifacts_in(&alias.join("dir.old-sync"), Duration::ZERO),
                0
            );
            assert!(old_dir.join("kept.old-sync").is_file());
            let link = dir.join("alias.OLD-sync");
            assert!(std::os::unix::fs::symlink(&prod_file, &link).is_ok());
        }
        let swept = sweep_stale_sync_artifacts_in(dir, Duration::from_secs(60));
        assert_eq!(swept, 2);
        assert!(!old_file.exists());
        assert!(!stale_tmp.exists());
        assert!(fresh_tmp.is_file());
        assert!(prod_file.is_file());
        assert!(old_dir.is_dir());
        assert!(tmp_dir.is_dir());
    }

    #[test]
    fn contains_local_file_uri_flags_concrete_uris_and_allows_scheme_prose() {
        assert!(contains_local_file_uri("open file:///C:/secret/a.md now"));
        assert!(contains_local_file_uri("vscode file:///c%3A/repo/x.rs"));
        assert!(contains_local_file_uri("bad [doc](file:///Users/me/a.md)"));
        assert!(contains_local_file_uri("unix file:///home/dev/x"));
        assert!(!contains_local_file_uri(
            "Tighten markdown file:/// URI regex"
        ));
        assert!(!contains_local_file_uri("free of `file:///` URIs"));
    }

    #[test]
    fn ascii_case_and_truncate_helpers_allocate_minimally() {
        assert!(starts_with_ignore_ascii_case(
            "Proc-Macro-Srv.EXE",
            "proc-macro"
        ));
        assert!(!starts_with_ignore_ascii_case("ab", "abc"));
        assert!(contains_ignore_ascii_case(
            r"R:\Cargo\Bin\rustc.exe",
            r"\cargo\bin\"
        ));
        assert_eq!(truncate_chars_ellipsis("hello", 10), "hello");
        assert_eq!(truncate_chars_ellipsis("abcdefghij", 7), "abcd...");
        assert_eq!(truncate_chars_ellipsis("中文字符测试数据", 5), "中文...");
    }

    #[cfg(feature = "gzip-logs")]
    fn build_test_zip(entries: &[(&str, u16, &[u8], u32)], force_crc_mismatch: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, method, raw, ext_attr) in entries {
            let crc = if force_crc_mismatch {
                crc32_update(0, raw) ^ 0x1234_5678
            } else {
                crc32_update(0, raw)
            };
            let payload: Vec<u8> = if method == 8 {
                use std::io::Write as _;
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                let _ = enc.write_all(raw);
                enc.finish().unwrap_or_default()
            } else {
                raw.to_vec()
            };
            let lfh_off = out.len() as u32;
            let nb = name.as_bytes();
            let nb_len = nb.len() as u16;
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(&nb_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(&payload);

            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&0x031eu16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            cd.extend_from_slice(&nb_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&ext_attr.to_le_bytes());
            cd.extend_from_slice(&lfh_off.to_le_bytes());
            cd.extend_from_slice(nb);
        }
        let cd_off = out.len() as u32;
        let cd_sz = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_sz.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[cfg(feature = "gzip-logs")]
    #[test]
    fn extract_zip_archive_safe_unpacks_deflate_and_stored_and_blocks_traversal() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let zip_ok = td.path().join("ok.zip");
        let bytes = build_test_zip(
            &[
                ("bin/hello.txt", 8, b"hello deflate world!!", 0),
                ("CHANGELOG.md", 0, b"# Changelog\n", 0),
            ],
            false,
        );
        if std::fs::write(&zip_ok, bytes).is_err() {
            return;
        }
        let dest = td.path().join("out");
        let extracted = extract_zip_archive_safe(&zip_ok, &dest, ZipExtractLimits::default());
        assert!(extracted.is_ok());
        assert_eq!(
            std::fs::read_to_string(dest.join("bin").join("hello.txt")).unwrap_or_default(),
            "hello deflate world!!"
        );
        assert_eq!(
            std::fs::read_to_string(dest.join("CHANGELOG.md")).unwrap_or_default(),
            "# Changelog\n"
        );

        let zip_slip = td.path().join("slip.zip");
        let bad_bytes = build_test_zip(&[("../outside.txt", 0, b"nope", 0)], false);
        if std::fs::write(&zip_slip, bad_bytes).is_err() {
            return;
        }
        assert!(extract_zip_archive_safe(&zip_slip, &dest, ZipExtractLimits::default()).is_err());

        let zip_sym = td.path().join("sym.zip");
        let sym_bytes = build_test_zip(&[("bin/link", 0, b"/etc/passwd", 0o120_000 << 16)], false);
        if std::fs::write(&zip_sym, sym_bytes).is_err() {
            return;
        }
        assert!(extract_zip_archive_safe(&zip_sym, &dest, ZipExtractLimits::default()).is_err());

        let zip_crc = td.path().join("crc.zip");
        let crc_bytes = build_test_zip(&[("bin/corrupt.txt", 8, b"bad crc", 0)], true);
        if std::fs::write(&zip_crc, crc_bytes).is_err() {
            return;
        }
        assert!(extract_zip_archive_safe(&zip_crc, &dest, ZipExtractLimits::default()).is_err());
    }
}

mod third_party {
    use maint_core::config::CompanionLivenessProbeSpec;
    use maint_core::config::{CompanionSupervisorSpec, Policy, ScheduledTaskTemplateSpec};
    use maint_core::third_party::*;

    fn sample_safe_task() -> ScheduledTaskTemplateSpec {
        ScheduledTaskTemplateSpec {
            id: "qq_agent_liveness".to_owned(),
            task_path: r"\Maint-Ext\QQAgent\Liveness".to_owned(),
            target_binary: r"C:\Tools\pythonw.exe".to_owned(),
            arguments: r#""R:\apps\liveness.py" --interval 180"#.to_owned(),
            working_dir: r"R:\apps".to_owned(),
            highest_run_level: false,
            trigger_kind: "logon".to_owned(),
            optional: true,
            owner: "qq-agent-stack".to_owned(),
            log_component: "ext-task:qq-agent-stack".to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn rejects_elevation_reserved_paths_and_shell_injection() {
        let mut t = sample_safe_task();
        t.highest_run_level = true;
        assert!(validate_third_party_safe_task(&t).is_err());

        let mut core_overwrite = sample_safe_task();
        core_overwrite.task_path = r"\Maint-RuntimeGovernor".to_owned();
        assert!(validate_third_party_safe_task(&core_overwrite).is_err());

        let mut bad_shell = sample_safe_task();
        bad_shell.target_binary = "powershell.exe".to_owned();
        assert!(validate_third_party_safe_task(&bad_shell).is_err());

        let mut chain = sample_safe_task();
        chain.arguments = "run.py && calc.exe".to_owned();
        assert!(validate_third_party_safe_task(&chain).is_err());
    }

    #[test]
    fn merges_valid_user_extensions_without_overwriting_admin_entries() {
        let mut pol = Policy::default();
        let mut comp = CompanionSupervisorSpec {
            id: "demo-bot".to_owned(),
            depends_on: vec![maint_core::DependencySpec {
                target: maint_core::DependencyKind::TcpPortOpen {
                    host: maint_core::config::catalog::LOOPBACK_IPV4.to_owned(),
                    port: 3425,
                },
                required: true,
                startup_only: false,
            }],
            start_command: r"C:\Tools\pythonw.exe".to_owned(),
            start_arguments: "bot.py".to_owned(),
            optional: true,
            owner: "demo-bot".to_owned(),
            ..Default::default()
        };
        comp.liveness_checks.push(CompanionLivenessProbeSpec {
            id: "onebot".to_owned(),
            url: "http://127.0.0.1:3000/get_status".to_owned(),
            ..Default::default()
        });
        let doc = ThirdPartyExtensionsDoc {
            schema: 1,
            third_party_tasks: vec![sample_safe_task()],
            third_party_companions: vec![comp],
            network_stacks: Vec::new(),
        };
        let warns = merge_user_extensions_into_policy(&mut pol, &doc);
        assert!(warns.is_empty(), "unexpected warns: {warns:?}");
        assert_eq!(pol.companion_supervisors.len(), 1);
        assert_eq!(pol.tasks_catalog.custom_specs.len(), 1);

        let mut bad_doc = doc;
        bad_doc.third_party_companions[0].liveness_checks[0].allow_non_loopback = true;
        let warns2 = merge_user_extensions_into_policy(&mut pol, &bad_doc);
        assert_eq!(warns2.len(), 2);
    }
}

mod tz_state {
    use maint_core::tz_state::*;

    #[test]
    fn parse_geoip_and_stabilizer_circuit_breaker() {
        let parsed = parse_geoip_json(
            br#"{"status":"success","query":"1.2.3.4","timezone":"Asia/Tokyo","countryCode":"jp"}"#,
        );
        assert_eq!(
            parsed,
            Some(ExitInfo {
                ip: "1.2.3.4".to_owned(),
                iana: "Asia/Tokyo".to_owned(),
                country_code: Some("JP".to_owned()),
            })
        );
        assert_eq!(dedup_semicolon_list("a; b ;a;;c"), "a;b;c");

        let mut stab = TzSwitchStabilizer::new(10, 2, 2, 120, 60);
        let jp = ExitInfo {
            ip: "1.1.1.1".to_owned(),
            iana: "Asia/Tokyo".to_owned(),
            country_code: Some("JP".to_owned()),
        };
        assert!(matches!(
            stab.observe(100, &jp),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
        assert_eq!(stab.observe(115, &jp), TzSwitchDecision::Commit(jp.clone()));
        assert_eq!(stab.observe(120, &jp), TzSwitchDecision::SameAsActive);
    }
}

mod utc_time {
    use maint_core::utc_time::*;
    use std::time::SystemTime;

    #[test]
    fn civil_days_round_trip_leap_century_and_negative_epochs() {
        for (y, m, d, expected_days) in [
            (1970, 1, 1, 0),
            (1969, 12, 31, -1),
            (1601, 1, 1, -134_774),
            (2000, 2, 29, 11_016),
            (2024, 2, 29, 19_782),
            (2026, 12, 12, 20_799),
        ] {
            let days = days_from_civil(y, m, d);
            assert_eq!(days, expected_days, "days mismatch for {y}-{m}-{d}");
            assert_eq!(civil_from_days(days), (y, m as u8, d as u8));
        }
        assert!(CivilDate::from_ymd_opt(1900, 2, 29).is_none());
        assert!(CivilDate::from_ymd_opt(2000, 2, 29).is_some());
        assert!(CivilDate::from_ymd_opt(2025, 2, 29).is_none());
        assert_eq!(
            CivilDate::from_ymd_opt(1970, 1, 1).map(|d| d.weekday()),
            Some(Weekday::Thu)
        );
    }

    #[test]
    fn rfc3339_offsets_formatters_and_system_time_round_trip() {
        let ts = parse_rfc3339("2026-12-12T08:30:15.125+09:00");
        assert!(ts.is_some());
        if let Some(t) = ts {
            assert_eq!(t.to_iso_z(), "2026-12-11T23:30:15Z");
            assert_eq!(t.to_iso_millis_z(), "2026-12-11T23:30:15.125Z");
            assert_eq!(t.to_compact_iso(), "20261211T233015Z");
            assert_eq!(t.to_compact_14(), "20261211233015");
            assert_eq!(t.to_ymd(), "2026-12-11");
            assert_eq!(t.to_ym(), "2026-12");
            assert_eq!(t.to_compact_ymd(), "20261211");
            assert_eq!(t.to_hms(), "23:30:15");
            assert_eq!(t.to_space_hms(), "2026-12-11 23:30:15");
            assert_eq!(t.to_space_hm(), "2026-12-11 23:30");
            assert_eq!(t.to_hour_key(), "2026-12-11T23");
            let off = t.with_offset_minutes(540);
            assert_eq!(
                off.map(|o| o.to_rfc3339()).as_deref(),
                Some("2026-12-12T08:30:15+09:00")
            );
            let st: SystemTime = t.into();
            let back = UtcTimestamp::from(st);
            assert_eq!(back, t);
        }
        assert!(parse_rfc3339("2026-02-29T00:00:00Z").is_none());
        assert!(parse_rfc3339("2026-12-12T25:00:00Z").is_none());
    }
}

mod version {
    use maint_core::version::*;

    #[test]
    fn semver3_parses_strict_and_allows_unbounded_patch_increments() {
        assert_eq!(
            SemVer3::parse_strict("0.2.0").ok(),
            Some(SemVer3::new(0, 2, 0))
        );
        assert_eq!(
            SemVer3::parse_strict("0.1.5245").ok(),
            Some(SemVer3::new(0, 1, 5245))
        );
        assert_eq!(
            SemVer3::parse_cli("v1.2.100000").ok(),
            Some(SemVer3::new(1, 2, 100_000))
        );
        assert!(SemVer3::parse_strict("01.2.3").is_err());
        assert!(SemVer3::parse_strict("0.2.0-beta.1").is_err());
        assert!(SemVer3::parse_strict("0.2").is_err());

        assert_eq!(
            SemVer3::new(0, 2, 70_000).to_win32_fixed_u16(),
            [0, 2, 65535, 0]
        );
    }
}

mod governance_runtime_and_redaction {
    use maint_core::config::GovernanceRuntimeCfg;
    use maint_core::redaction::sanitize_for_stderr_line;

    #[test]
    fn governance_runtime_cfg_resolves_and_validates_bounds() {
        let cfg = GovernanceRuntimeCfg::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.resolved_default_preset(), "agent_sandbox");
        assert!(cfg.resolved_profile_lkg_generations() >= 2);

        let bad_ttl = GovernanceRuntimeCfg {
            permit_ttl_sec: 99_999,
            ..Default::default()
        };
        assert!(bad_ttl.validate().is_err());

        let bad_gens = GovernanceRuntimeCfg {
            profile_lkg_generations: 1,
            ..Default::default()
        };
        assert!(bad_gens.validate().is_err());
    }

    #[test]
    fn sanitize_for_stderr_line_redacts_secrets_and_flattens_newlines() {
        let raw = "Authorization: Bearer abcdef1234567890\nnext token=sk-abcdefghijklmnop12345";
        let out = sanitize_for_stderr_line(raw, 256);
        assert!(!out.contains("abcdef1234567890"));
        assert!(!out.contains("sk-abcdefghijklmnop12345"));
        assert!(!out.contains('\n'));
    }

    #[test]
    fn v5_governance_contracts_reject_aliases_and_invalidate_policy_cache() {
        use maint_core::config::{CustomCommandMeasureSpec, PathPrefixTrie, Policy};
        use maint_core::config_plane::ConfigDomainId;
        use maint_core::{GovernancePolicyPort, UtcTimestamp};
        use std::path::Path;

        assert!(ConfigDomainId::parse("core").is_err());
        assert!(ConfigDomainId::parse("net").is_err());
        assert_eq!(
            ConfigDomainId::parse("core_host").ok(),
            Some(ConfigDomainId::CoreHost)
        );

        let bad_preset = GovernanceRuntimeCfg {
            default_preset: "nonexistent".to_owned(),
            ..Default::default()
        };
        assert!(bad_preset.validate().is_err());

        let bad_sess_cap = GovernanceRuntimeCfg {
            idempotency_max_entries: 16,
            idempotency_max_per_session: 32,
            ..Default::default()
        };
        assert!(bad_sess_cap.validate().is_err());

        let mut prefixes = vec![r"C:\ProtectedA\Inner".to_owned()];
        let trie = PathPrefixTrie::compile(&prefixes);
        assert!(trie.matches_current(&prefixes));
        assert!(trie.contains_or_is_descendant(Path::new(r"\\?\c:\protecteda\inner\leaf")));
        assert!(trie.contains_or_is_descendant(Path::new("C:/PROTECTEDA/INNER/leaf")));
        assert!(!trie.contains_or_is_descendant(Path::new(r"C:\ProtectedA\Inner_other\leaf")));
        let posix_trie = PathPrefixTrie::compile_with_style(
            &["/etc/maint".to_owned()],
            maint_primitives::PathStyle::POSIX,
        );
        assert!(posix_trie.contains_or_is_descendant(Path::new("/etc/maint/policy.json")));
        assert!(!posix_trie.contains_or_is_descendant(Path::new("/ETC/MAINT/policy.json")));
        prefixes[0] = r"C:\ProtectedB\Inner".to_owned();
        assert!(!trie.matches_current(&prefixes));

        let mut pol = Policy {
            version: "5.0.0".to_owned(),
            protected_prefixes: vec![r"C:\Users\dev\.ssh".to_owned()],
            ..Default::default()
        };
        let fp1 = pol.cached_fingerprint();
        assert_eq!(fp1.as_ref(), pol.policy_fingerprint_cow().as_ref());
        pol.custom_measures.push(CustomCommandMeasureSpec {
            id: "disk_probe".to_owned(),
            executable: "tool.exe".to_owned(),
            ..Default::default()
        });
        let fp2 = pol.cached_fingerprint();
        assert_ne!(fp1.as_ref(), fp2.as_ref());

        assert!(
            pol.ensure_safe_to_delete_tree(Path::new(r"C:\Users\dev"))
                .is_err()
        );
        assert!(
            pol.ensure_safe_to_delete_tree(Path::new(r"C:\Users\dev\.ssh\id_ed25519"))
                .is_err()
        );
        assert!(
            pol.ensure_safe_to_delete_tree(Path::new(r"C:\Users\dev\TempCache"))
                .is_ok()
        );

        let ts = UtcTimestamp::from_timestamp(1_700_000_000, 123_456_789);
        assert_eq!(
            ts.map(UtcTimestamp::to_unix_nanos),
            Some(1_700_000_000_123_456_789)
        );
    }
}
