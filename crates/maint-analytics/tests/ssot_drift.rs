use chrono::Utc;
use maint_analytics::audit::rules::{ConstraintRegistry, CONSTRAINT_SPECS};
use maint_core::config::GovernanceMatrix;
use maint_core::pal::testing::{
    FakeFileSystem, FakeHttpPort, FakePrivilegePort, FakeProcessPort, FakeRegistry, FixedClockPort,
};
use maint_core::pal::{
    ClockPort, CommandOutput, FileSystemPort, HttpPort, PalHttpResponse, PrivilegePort, ProcessPort,
};
use std::collections::BTreeSet;
use std::path::Path;

const BUNDLED_MATRIX_JSON: &str = r#"{
  "schema": 1,
  "constraints": [
    { "id": "CON-DISK-01", "tier": "S2_MEDIUM", "rule": "C free >= 100GB" },
    { "id": "CON-DISK-02", "tier": "S2_MEDIUM", "rule": "WSL + vhdx limits" },
    { "id": "CON-DISK-03", "tier": "S2_MEDIUM", "rule": "Physical disk health & latency" },
    { "id": "CON-CPU-01", "tier": "S2_MEDIUM", "rule": "CPU queue/DPC/throttle" },
    { "id": "CON-GPU-01", "tier": "S2_MEDIUM", "rule": "GPU temp & adapter status" },
    { "id": "CON-MEM-01", "tier": "S2_MEDIUM", "rule": "NonPaged/Commit/Hiberboot" },
    { "id": "CON-MEM-02", "tier": "S2_MEDIUM", "rule": "Core boot memory" },
    { "id": "CON-MEM-03", "tier": "S2_MEDIUM", "rule": "No ghost commits or handle leaks" },
    { "id": "CON-MEM-04", "tier": "S2_MEDIUM", "rule": "Cache standby thrashing" },
    { "id": "CON-PORT-01", "tier": "S3_HIGH", "rule": "Port band disjoint" },
    { "id": "CON-PORT-02", "tier": "S3_HIGH", "rule": "Excluded port clearance" },
    { "id": "CON-PORT-03", "tier": "S3_HIGH", "rule": "LoopbackOnly binding check" },
    { "id": "CON-PORT-04", "tier": "S4_CRITICAL", "rule": "Proxy supervision live when active & loopback proxyHygiene clean" },
    { "id": "CON-ELEV-01", "tier": "S3_HIGH", "rule": "Highest tasks registered" },
    { "id": "CON-ELEV-02", "tier": "S2_MEDIUM", "rule": "Admin scripts guarded & clean temp" },
    { "id": "CON-LOG-01", "tier": "S2_MEDIUM", "rule": "Incident bundles & gz logs" },
    { "id": "CON-AGENT-01", "tier": "S2_MEDIUM", "rule": "AI stores bounded & cold LZX" },
    { "id": "CON-AGENT-02", "tier": "S2_MEDIUM", "rule": "Distillation & memory index ready" },
    { "id": "CON-INF-01", "tier": "S2_MEDIUM", "rule": "Inference idle unload" },
    { "id": "CON-WSL-01", "tier": "S2_MEDIUM", "rule": "WSL idle shutdown" },
    { "id": "CON-CTX-01", "tier": "S2_MEDIUM", "rule": "Global context size bounds" },
    { "id": "CON-CTX-02", "tier": "S1_LOW", "rule": "Context cache hit trend" }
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

    let host_matrix_path = std::env::var_os("MAINT_HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| maint_core::discovery::resolve_maint_home(None, None).main_dir)
        .join(maint_core::config::catalog::REL_GOVERNANCE_MATRIX_JSON);
    if host_matrix_path.is_file() {
        let loaded = GovernanceMatrix::load(&host_matrix_path);
        assert!(
            loaded.is_ok(),
            "failed to parse host governance-matrix.json"
        );
        if let Ok(gm) = loaded {
            assert_bidirectional_parity(&gm);
        }
    }
}

#[test]
fn ssot_action_tier_thresholds_logging_and_catalog_constants_stay_aligned() {
    use maint_core::config::catalog;
    use maint_core::config::{
        ActionTier, LoggingPolicy, TasksCatalogCfg, ThresholdsCfg, DEFAULT_M2_HEALTHY_GB,
        DEFAULT_M3_HEALTHY_GB, DEFAULT_M4_HEALTHY_GB, DEFAULT_M6_COMMIT_WARN_PCT,
        DEFAULT_M6_CORE_BOOT_PRIV_HEALTHY_GB, DEFAULT_M6_CORE_WINDOW_MINUTES,
        DEFAULT_M6_NONPAGE_HIGH_GB, DEFAULT_M6_NONPAGE_WARN_GB, DEFAULT_TREND_MAX_ROWS,
    };

    assert_eq!(ActionTier::T0Readonly.as_str(), "T0_READONLY");
    assert_eq!(ActionTier::T1UserAutoSafe.as_str(), "T1_USER_AUTO_SAFE");
    assert_eq!(
        ActionTier::T2UserApprovalGated.as_str(),
        "T2_USER_APPROVAL_GATED"
    );
    assert_eq!(ActionTier::T3ElevatedBatch.as_str(), "T3_ELEVATED_BATCH");
    assert_eq!(
        ActionTier::parse_flex("T2"),
        ActionTier::T2UserApprovalGated
    );

    let th = ThresholdsCfg::default();
    assert_eq!(th.resolved_m2_healthy_gb(), DEFAULT_M2_HEALTHY_GB);
    assert_eq!(th.resolved_m3_healthy_gb(), DEFAULT_M3_HEALTHY_GB);
    assert_eq!(th.resolved_m4_healthy_gb(), DEFAULT_M4_HEALTHY_GB);
    assert_eq!(
        th.resolved_m6_nonpaged_warn_gb(),
        DEFAULT_M6_NONPAGE_WARN_GB
    );
    assert_eq!(
        th.resolved_m6_nonpaged_high_gb(),
        DEFAULT_M6_NONPAGE_HIGH_GB
    );
    assert_eq!(th.resolved_m6_commit_warn_pct(), DEFAULT_M6_COMMIT_WARN_PCT);
    assert_eq!(
        th.resolved_m6_core_window_minutes(),
        DEFAULT_M6_CORE_WINDOW_MINUTES
    );
    assert_eq!(
        th.resolved_m6_core_boot_priv_healthy_gb(),
        DEFAULT_M6_CORE_BOOT_PRIV_HEALTHY_GB
    );

    let lp = LoggingPolicy::default();
    assert_eq!(
        maint_core::Policy::default()
            .runtime_monitoring
            .resolved_trend_max_rows(),
        DEFAULT_TREND_MAX_ROWS
    );
    assert_eq!(
        lp.resolved_uncompressed_log_warn_days(),
        catalog::DEFAULT_UNCOMPRESSED_LOG_WARN_DAYS
    );
    assert_eq!(
        maint_win32::constants::MAX_HARDLINK_TRACK_IDS,
        catalog::DEFAULT_MAX_HARDLINK_TRACK_IDS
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

    let procs = FakeProcessPort::new();
    procs.push_response(
        "wsl.exe",
        CommandOutput {
            status_code: 0,
            success: true,
            stdout: "Debian\n".to_owned(),
            stderr: String::new(),
        },
    );
    let out = procs.run_capture("wsl.exe", &["-l", "--quiet"]);
    assert_eq!(out.ok().map(|o| o.stdout), Some("Debian\n".to_owned()));

    let http = FakeHttpPort::new();
    http.insert_response(
        "GET",
        "http://127.0.0.1:3435/health",
        PalHttpResponse {
            status: 200,
            body: br#"{"embed_ready":true}"#.to_vec(),
        },
    );
    let h = http.request("GET", "http://127.0.0.1:3435/health", None, None, 200);
    assert_eq!(h.ok().map(|r| r.status), Some(200));

    let priv_port = FakePrivilegePort::new(false);
    assert!(!priv_port.is_elevated());
    let clk = FixedClockPort::new(Utc::now());
    assert!(clk.now_utc().timestamp() > 0);
}

#[test]
fn ssot_toolchain_env_keys_agent_specs_and_ac_dirty_matcher_stay_in_sync() {
    use maint_analytics::scan_zones::build_usn_dirty_zone_mask;
    use maint_core::config::catalog::{
        DEFAULT_PATH_FOCUS_CMDS, KNOWN_AGENT_STORE_SPECS, SYSTEM_VOLUME_RESERVED_DIRS,
        TOOLCHAIN_CACHE_ENV_KEYS, TOOLCHAIN_PROBES,
    };
    use maint_core::config::Policy;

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
    for ad in KNOWN_AGENT_STORE_SPECS {
        assert!(!ad.id.is_empty());
        assert!(!ad.store_paths.is_empty());
        assert!(agent_ids.insert(ad.id));
    }
    assert!(agent_ids.contains("antigravity"));
    assert!(agent_ids.contains("magpie"));

    assert!(SYSTEM_VOLUME_RESERVED_DIRS.contains(&"$recycle.bin"));
    assert!(SYSTEM_VOLUME_RESERVED_DIRS.contains(&"system volume information"));

    let pol = Policy::default();
    let os_mask = build_usn_dirty_zone_mask(&[r"C:\Windows\Temp\foo".to_owned()], &pol);
    let dev_mask = build_usn_dirty_zone_mask(&[r"R:\.bun\install\cache\foo".to_owned()], &pol);
    let ag_mask = build_usn_dirty_zone_mask(&[r"C:\Users\u\.codex\tmp".to_owned()], &pol);
    let blind_mask = build_usn_dirty_zone_mask(
        &["c:/users/u/appdata/local/jetbrains/clion".to_owned()],
        &pol,
    );
    assert_eq!(os_mask, 1);
    assert_eq!(dev_mask, 2);
    assert_eq!(ag_mask, 4);
    assert_eq!(blind_mask, 8);
}

#[test]
fn agent_catalog_ssot_and_session_governance_stay_declarative_and_generic() {
    use maint_core::config::{
        default_agent_catalog_doc, validate_readonly_select_sql, Policy, SessionGovernanceCfg,
    };

    let cat = default_agent_catalog_doc();
    assert!(!cat.adapters.is_empty());
    assert!(!cat.gateways.is_empty());
    assert!(cat.default_noise_keywords.is_empty());

    let mut seen_ids = BTreeSet::new();
    for ad in &cat.adapters {
        assert!(!ad.id.trim().is_empty());
        assert!(seen_ids.insert(ad.id.to_ascii_lowercase()));
        if let Some(parser) = &ad.parser {
            if let Some(sq) = &parser.sqlite_spec {
                assert!(sq.validate().is_ok());
            }
        }
    }

    assert!(validate_readonly_select_sql("test", "DELETE FROM sessions").is_err());
    assert!(validate_readonly_select_sql("test", "SELECT 1; DROP TABLE t").is_err());

    let sg = SessionGovernanceCfg::default();
    assert!(sg.is_auto_present_readonly());
    assert_eq!(sg.resolved_autogc_distill_mode(), "distill");
    assert!(Policy::default().validate().is_ok());

    let digest_src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|crates_dir| {
            crates_dir
                .join("maint-sessions")
                .join("src")
                .join("sessions_core")
                .join("digest.rs")
        })
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    assert!(!digest_src.is_empty());
    assert!(!digest_src.contains("超星"));
    assert!(!digest_src.contains("学习通"));
}

#[test]
fn ssot_compatibility_sunset_gate_enforces_budget_and_zero_unregistered_drift() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent);
    assert!(repo_root.is_some());
    let Some(root) = repo_root else {
        return;
    };
    let ver = maint_core::SemVer3::parse_strict(env!("CARGO_PKG_VERSION"))
        .unwrap_or(maint_core::SemVer3::new(0, 19, 0));
    let rep = maint_core::evaluate_compat_workspace(root, ver);
    assert!(rep.is_ok(), "compat audit failed to run: {rep:?}");
    if let Ok(r) = rep {
        assert!(
            r.ok,
            "Compatibility Sunset Gate failed with {} violation(s): {:?}",
            r.violations.len(),
            r.violations.iter().take(10).collect::<Vec<_>>()
        );
    }
}
