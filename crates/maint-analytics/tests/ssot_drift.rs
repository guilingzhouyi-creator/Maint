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
    { "id": "CON-PORT-04", "tier": "S4_CRITICAL", "rule": "ProxyBridge + WinDivert live" },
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

    let host_matrix = Path::new(r"C:\Maintenance\config\governance-matrix.json");
    if host_matrix.is_file() {
        let loaded = GovernanceMatrix::load(host_matrix);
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
