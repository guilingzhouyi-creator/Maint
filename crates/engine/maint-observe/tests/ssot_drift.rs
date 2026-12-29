use maint_core::UtcTimestamp;
use maint_core::config::GovernanceMatrix;
use maint_core::pal::{ClockPort, FileSystemPort};
use maint_observe::audit::rules::{CONSTRAINT_SPECS, ConstraintRegistry};
use maint_testkit::{FakeFileSystem, FakeRegistry, FixedClockPort};
use std::collections::BTreeSet;
use std::path::Path;

const BUNDLED_MATRIX_JSON: &str = r#"{
  "schema": 2,
  "constraints": [
    { "id": "storage.system_volume_free", "tier": "medium", "rule": "System volume free >= threshold GiB" },
    { "id": "storage.wsl_footprint", "tier": "medium", "rule": "WSL + VHDX limits" },
    { "id": "storage.physical_disk_health", "tier": "medium", "rule": "Physical disk health & latency" },
    { "id": "compute.cpu_pressure", "tier": "medium", "rule": "CPU queue/DPC/throttle" },
    { "id": "compute.gpu_health", "tier": "medium", "rule": "GPU temp & adapter status" },
    { "id": "memory.pool_and_commit", "tier": "medium", "rule": "NonPaged/Commit/Hiberboot" },
    { "id": "memory.boot_baseline", "tier": "medium", "rule": "Core boot memory" },
    { "id": "memory.process_anomalies", "tier": "medium", "rule": "No ghost commits or handle leaks" },
    { "id": "memory.file_cache_efficiency", "tier": "medium", "rule": "Cache standby thrashing" },
    { "id": "network.port_bands_disjoint", "tier": "high", "rule": "Port band disjoint" },
    { "id": "network.port_exclusions_clear", "tier": "high", "rule": "Excluded port clearance" },
    { "id": "network.loopback_binding", "tier": "high", "rule": "LoopbackOnly binding check" },
    { "id": "network.proxy_supervision", "tier": "critical", "rule": "Proxy supervision live when active & loopback proxyHygiene clean" },
    { "id": "elevation.tasks_registered", "tier": "high", "rule": "Highest tasks registered" },
    { "id": "elevation.scripts_guarded", "tier": "medium", "rule": "Admin scripts guarded & clean temp" },
    { "id": "logging.retention_and_compression", "tier": "medium", "rule": "Incident bundles & gz logs" },
    { "id": "agents.storage_bounded", "tier": "medium", "rule": "Agent stores bounded & cold LZX" },
    { "id": "agents.distillation_ready", "tier": "medium", "rule": "Distillation & memory index ready" },
    { "id": "inference.runtime_idle_clean", "tier": "medium", "rule": "Inference idle unload" },
    { "id": "wsl.idle_shutdown_active", "tier": "medium", "rule": "WSL idle shutdown" },
    { "id": "context.rules_bounded", "tier": "medium", "rule": "Global context size bounds" },
    { "id": "context.cache_hit_trend", "tier": "low", "rule": "Context cache hit trend" }
  ]
}"#;

fn assert_bidirectional_parity(matrix: &GovernanceMatrix) {
    let spec_ids: BTreeSet<&str> = CONSTRAINT_SPECS.iter().map(|s| s.id).collect();
    let matrix_ids: BTreeSet<&str> = matrix.constraints.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        spec_ids, matrix_ids,
        "SSOT drift between CONSTRAINT_SPECS and governance-matrix.json"
    );

    let reg = ConstraintRegistry::from_matrix(matrix);
    for m in &matrix.constraints {
        let row = reg.resolve_row(&m.id, false, None, "drift-check".to_owned());
        assert_eq!(
            row.sev, m.tier,
            "severity drift on constraint {} between matrix and ConstraintRegistry",
            m.id
        );
    }
}

#[test]
fn ssot_constraint_specs_match_governance_matrix_bidirectionally() {
    let bundled: GovernanceMatrix = serde_json::from_str(BUNDLED_MATRIX_JSON)
        .ok()
        .unwrap_or_default();
    assert_eq!(bundled.constraints.len(), 22);
    assert_bidirectional_parity(&bundled);

    let generated_baseline = GovernanceMatrix::default_baseline();
    assert_eq!(generated_baseline.constraints.len(), 22);
    assert_bidirectional_parity(&generated_baseline);

    let reg_no_proxy = maint_core::config::ElevationRegistry::default_for_capabilities(
        false,
        Path::new(r"Z:\MaintHome"),
    );
    assert!(reg_no_proxy.admin_scripts.is_empty());
    assert!(reg_no_proxy.tiers.tier1_scheduled_highest.is_empty());
    let reg_with_proxy = maint_core::config::ElevationRegistry::default_for_capabilities(
        true,
        Path::new(r"Z:\MaintHome"),
    );
    assert_eq!(reg_with_proxy.tiers.tier1_scheduled_highest.len(), 2);
}

#[test]
fn ssot_access_tier_thresholds_logging_and_catalog_constants_stay_aligned() {
    use maint_core::config::catalog::{
        self, ACCESS_TIER_ELEVATED_BATCH, ACCESS_TIER_ELEVATED_SYSTEM, ACCESS_TIER_READ_ONLY,
        ACCESS_TIER_REVERSIBLE_LOCAL,
    };
    use maint_core::config::{
        AccessTier, DEFAULT_BOOT_CORE_PRIV_HEALTHY_GIB, DEFAULT_COMMIT_WARN_PERCENT,
        DEFAULT_MEMORY_COMMIT_WINDOW_MINUTES, DEFAULT_NONPAGED_POOL_HIGH_GIB,
        DEFAULT_NONPAGED_POOL_WARN_GIB, DEFAULT_SYSTEM_VOLUME_FREE_CRITICAL_GIB,
        DEFAULT_SYSTEM_VOLUME_FREE_HEALTHY_GIB, DEFAULT_TREND_MAX_ROWS,
        DEFAULT_WORKSPACE_VOLUME_FREE_HEALTHY_GIB, DEFAULT_WSL_DEV_HEALTHY_GIB,
        DEFAULT_WSL_GUEST_HEALTHY_GIB, DEFAULT_WSL_VHDX_HEALTHY_GIB, LoggingPolicy,
        TasksCatalogCfg, ThresholdsCfg,
    };

    assert_eq!(AccessTier::ReadOnly.as_str(), ACCESS_TIER_READ_ONLY);
    assert_eq!(
        AccessTier::ReversibleLocal.as_str(),
        ACCESS_TIER_REVERSIBLE_LOCAL
    );
    assert_eq!(
        AccessTier::ElevatedSystem.as_str(),
        ACCESS_TIER_ELEVATED_SYSTEM
    );
    assert_eq!(
        AccessTier::ElevatedBatch.as_str(),
        ACCESS_TIER_ELEVATED_BATCH
    );

    let th = ThresholdsCfg::default();
    assert_eq!(
        th.resolved_system_volume_free_healthy_gib(),
        DEFAULT_SYSTEM_VOLUME_FREE_HEALTHY_GIB
    );
    assert_eq!(
        th.resolved_system_volume_free_critical_gib(),
        DEFAULT_SYSTEM_VOLUME_FREE_CRITICAL_GIB
    );
    assert_eq!(
        th.resolved_workspace_volume_free_healthy_gib(),
        DEFAULT_WORKSPACE_VOLUME_FREE_HEALTHY_GIB
    );
    assert_eq!(
        th.resolved_wsl_vhdx_healthy_gib(),
        DEFAULT_WSL_VHDX_HEALTHY_GIB
    );
    assert_eq!(
        th.resolved_wsl_guest_healthy_gib(),
        DEFAULT_WSL_GUEST_HEALTHY_GIB
    );
    assert_eq!(
        th.resolved_wsl_dev_healthy_gib(),
        DEFAULT_WSL_DEV_HEALTHY_GIB
    );
    assert_eq!(
        th.resolved_nonpaged_pool_warn_gib(),
        DEFAULT_NONPAGED_POOL_WARN_GIB
    );
    assert_eq!(
        th.resolved_nonpaged_pool_high_gib(),
        DEFAULT_NONPAGED_POOL_HIGH_GIB
    );
    assert_eq!(
        th.resolved_commit_warn_percent(),
        DEFAULT_COMMIT_WARN_PERCENT
    );
    assert_eq!(
        th.resolved_memory_commit_window_minutes(),
        DEFAULT_MEMORY_COMMIT_WINDOW_MINUTES
    );
    assert_eq!(
        th.resolved_boot_core_priv_healthy_gib(),
        DEFAULT_BOOT_CORE_PRIV_HEALTHY_GIB
    );

    let lp = LoggingPolicy::default();
    assert_eq!(lp.resolved_trend_max_rows(), DEFAULT_TREND_MAX_ROWS);
    assert_eq!(
        lp.resolved_uncompressed_log_warn_days(),
        catalog::DEFAULT_UNCOMPRESSED_LOG_WARN_DAYS
    );
    let _tasks = TasksCatalogCfg::default();
    assert!(!catalog::TASK_RUNTIME_GOVERNOR.is_empty());
    assert!(!catalog::EXE_REG.is_empty());
    assert!(!catalog::EXE_NETSH.is_empty());
}

#[test]
fn fake_pal_doubles_simulate_isolated_ci_probes_without_os_side_effects() {
    let fs = FakeFileSystem::new();
    fs.insert_file(r"Z:\Home\config\policy.json", "{\"version\":\"test\"}");
    assert!(fs.exists(Path::new(r"Z:\Home\config\policy.json")));
    assert!(fs.is_dir(Path::new(r"Z:\Home\config")));

    let reg = FakeRegistry::new();
    reg.set_u64(r"HKLM\Dnscache\Doh\1.1.1.1", "Flags", 8);
    assert_eq!(reg.get_u64(r"HKLM\Dnscache\Doh\1.1.1.1", "Flags"), Some(8));

    let clk = FixedClockPort::new(UtcTimestamp::now());
    assert!(clk.now_utc().timestamp() > 0);
}

#[test]
fn ssot_toolchain_env_keys_agent_specs_and_ac_dirty_matcher_stay_in_sync() {
    use maint_core::config::Policy;
    use maint_core::config::catalog::{
        DEFAULT_PATH_FOCUS_CMDS, SYSTEM_VOLUME_RESERVED_DIRS, TOOLCHAIN_CACHE_ENV_KEYS,
        TOOLCHAIN_PROBES,
    };
    use maint_core::config::session_cfg::default_agent_catalog_doc;
    use maint_core::rules::ZONE_AI_AGENTS;
    use maint_observe::scan_zones::build_usn_dirty_zone_mask;

    let mut env_names = BTreeSet::new();
    let mut cache_keys = BTreeSet::new();
    for spec in TOOLCHAIN_CACHE_ENV_KEYS {
        assert!(!spec.cache_key.is_empty());
        assert!(!spec.env_var.is_empty());
        assert!(cache_keys.insert(spec.cache_key));
        assert!(env_names.insert(spec.env_var));
    }
    assert!(env_names.contains("BUN_INSTALL_CACHE_DIR"));
    assert!(env_names.contains("BUN_INSTALL"));
    assert!(env_names.contains("SCCACHE_DIR"));
    assert!(env_names.contains("GRADLE_USER_HOME"));
    assert!(env_names.contains("NUGET_HTTP_CACHE_PATH"));
    assert!(TOOLCHAIN_PROBES.contains(&"bun") && TOOLCHAIN_PROBES.contains(&"dotnet"));
    assert!(DEFAULT_PATH_FOCUS_CMDS.contains(&"maint"));

    let mut agent_ids = BTreeSet::new();
    for ad in &default_agent_catalog_doc().adapters {
        assert!(!ad.id.is_empty());
        assert!(!ad.store_paths.is_empty());
        assert!(agent_ids.insert(ad.id.as_str()));
    }
    assert!(
        agent_ids.is_empty(),
        "default_agent_catalog_doc must stay neutral with zero hardcoded vendor adapters"
    );

    assert!(SYSTEM_VOLUME_RESERVED_DIRS.contains(&"$recycle.bin"));
    assert!(SYSTEM_VOLUME_RESERVED_DIRS.contains(&"system volume information"));

    let mut pol = Policy::default();
    pol.registered_zones
        .push(maint_core::rules::RecognitionZoneSpec {
            id: ZONE_AI_AGENTS.to_owned(),
            usn_watch_prefixes: vec!["   ".to_owned(), r" /.agent-store ".to_owned()],
            ..Default::default()
        });
    let os_mask = build_usn_dirty_zone_mask(&[r"C:\Windows\Temp\foo".to_owned()], &pol);
    let dev_mask = build_usn_dirty_zone_mask(&[r"R:\.bun\install\cache\foo".to_owned()], &pol);
    let ag_mask = build_usn_dirty_zone_mask(&[r"C:\Users\u\.agent-store\tmp".to_owned()], &pol);
    let combined_mask = build_usn_dirty_zone_mask(
        &[
            r"C:\Users\u\unrelated".to_owned(),
            r"C:\Users\u\.AGENT-STORE\cache".to_owned(),
        ],
        &pol,
    );
    let blind_mask = build_usn_dirty_zone_mask(
        &["c:/users/u/appdata/local/app_cache/d3dscache".to_owned()],
        &pol,
    );
    assert_eq!(os_mask, 1);
    assert_eq!(dev_mask, 2);
    assert_eq!(ag_mask, 4);
    assert_eq!(combined_mask, 4);
    assert_eq!(blind_mask, 8);
}

#[test]
fn agent_catalog_ssot_and_session_governance_stay_declarative_and_generic() {
    use maint_core::config::{
        Policy, SessionGovernanceCfg, default_agent_catalog_doc, validate_readonly_select_sql,
    };

    let cat = default_agent_catalog_doc();
    assert!(
        cat.adapters.is_empty(),
        "default_agent_catalog_doc must stay neutral/empty by default"
    );
    assert!(cat.gateways.is_empty());
    assert!(cat.default_noise_keywords.is_empty());

    let mut seen_ids = BTreeSet::new();
    for ad in &cat.adapters {
        assert!(!ad.id.trim().is_empty());
        assert!(seen_ids.insert(ad.id.to_ascii_lowercase()));
        if let Some(parser) = &ad.parser
            && let Some(sq) = &parser.sqlite_spec
        {
            assert!(sq.validate().is_ok());
        }
    }

    assert!(validate_readonly_select_sql("test", "DELETE FROM sessions").is_err());
    assert!(validate_readonly_select_sql("test", "SELECT 1; DROP TABLE t").is_err());

    let sg = SessionGovernanceCfg::default();
    assert!(sg.is_auto_present_readonly());
    assert_eq!(sg.resolved_autogc_distill_mode(), "distill");
    assert!(Policy::default().validate().is_ok());
}

#[test]
fn safe_clean_categories_ssot_stays_consistent_with_clean_catalog() {
    use maint_core::config::Policy;
    use maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL;
    use maint_observe::clean_catalog::{default_safe_clean_categories, effective_registered_rules};

    let pol = Policy::default();
    let safe_ids: BTreeSet<String> = default_safe_clean_categories(&pol).into_iter().collect();
    let declarative_safe_ids: BTreeSet<String> = effective_registered_rules(&pol)
        .into_iter()
        .filter(|r| r.cleanable && r.action_tier == ACCESS_TIER_REVERSIBLE_LOCAL)
        .map(|r| r.id)
        .collect();
    assert_eq!(
        safe_ids, declarative_safe_ids,
        "default_safe_clean_categories drifted from cleanable reversible_local rules"
    );
}

#[cfg(windows)]
#[test]
fn ssot_ntfs_hardlink_limit_matches_catalog() {
    use maint_core::config::catalog;
    assert_eq!(
        maint_win32::constants::MAX_HARDLINK_TRACK_IDS,
        catalog::DEFAULT_MAX_HARDLINK_TRACK_IDS
    );
}

#[cfg(unix)]
#[test]
fn portable_doc_scan_obeys_depth_and_does_not_follow_links()
-> Result<(), Box<dyn std::error::Error>> {
    use std::fs;
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir()?;
    let docs = root.path().join("docs");
    let nested = docs.join("a/b/c/d");
    fs::create_dir_all(nested.join("e"))?;
    fs::write(nested.join("visible.MD"), "# Visible")?;
    fs::write(nested.join("e/hidden.md"), "# Too deep")?;
    fs::write(root.path().join("outside.md"), "# Outside")?;
    symlink(root.path().join("outside.md"), docs.join("linked.md"))?;
    symlink(root.path(), docs.join("cycle"))?;
    let report = maint_observe::audit::verify_docs_contract(root.path(), None)?;
    if report.checked_files != 1 || !report.checks.iter().any(|c| c.file.ends_with("visible.MD")) {
        return Err("expected only the visible document within the scan depth".into());
    }
    let redirected = tempfile::tempdir()?;
    symlink(&docs, redirected.path().join("docs"))?;
    if maint_observe::audit::verify_docs_contract(redirected.path(), None).is_ok() {
        return Err("the verifier followed a symlinked documentation root".into());
    }
    Ok(())
}
