use serde_json::Value;
use std::process::Command;

#[test]
fn standalone_home_init_audit_clean_and_env_discovery() {
    let home_td = tempfile::tempdir();
    let out_td = tempfile::tempdir();
    assert!(home_td.is_ok(), "failed to create temp home");
    assert!(out_td.is_ok(), "failed to create temp out dir");
    let (Ok(home_td), Ok(out_td)) = (home_td, out_td) else {
        return;
    };
    let home = home_td.path();
    let out_dir = out_td.path();
    let exe = env!("CARGO_BIN_EXE_maint");

    // 1. Bootstrap empty MAINT_HOME via `--home ... init --discover --agent-summary`
    let init_out = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .args(["init", "--discover", "--agent-summary"])
        .output();
    assert!(init_out.is_ok(), "failed to spawn maint init");
    let Ok(init_res) = init_out else {
        return;
    };
    assert!(
        init_res.status.success(),
        "maint init failed (code={:?}): stdout={} stderr={}",
        init_res.status.code(),
        String::from_utf8_lossy(&init_res.stdout),
        String::from_utf8_lossy(&init_res.stderr)
    );
    let init_json: Result<Value, _> = serde_json::from_slice(&init_res.stdout);
    assert!(init_json.is_ok(), "init stdout not valid JSON");
    if let Ok(v) = init_json {
        assert_eq!(v.get("ok").and_then(Value::as_bool), Some(true));
        assert_eq!(v.get("homeSource").and_then(Value::as_str), Some("cli_arg"));
        let vols = v
            .get("capabilities")
            .and_then(|c| c.get("volumes"))
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        assert!(vols > 0, "expected discovered fixed volumes > 0");
        assert!(
            v.pointer("/initialized/networkGovernanceNotice")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty()),
            "expected first-install networkGovernanceNotice disclosure"
        );
    }

    for rel in [
        r"config\policy.json",
        r"config\network.json",
        r"config\logging-policy.json",
    ] {
        assert!(home.join(rel).is_file(), "missing generated config: {rel}");
    }
    for legacy in [
        r"config\governance-matrix.json",
        r"config\elevation-registry.json",
        r"config\agent_catalog.default.json",
        r"config\ports.json",
        r"config\network-stacks.json",
    ] {
        assert!(
            !home.join(legacy).exists(),
            "unexpected legacy config on fresh v1.4 init: {legacy}"
        );
    }

    // 2. Verify `MAINT_HOME` environment variable discovery without explicit `--home`
    let cap_env_out = Command::new(exe)
        .env("MAINT_HOME", home)
        .args(["--format", "jsonl", "capabilities"])
        .output();
    assert!(cap_env_out.is_ok(), "failed to spawn maint capabilities");
    let Ok(cap_env_res) = cap_env_out else {
        return;
    };
    assert!(cap_env_res.status.success());
    let cap_env_json: Result<Value, _> = serde_json::from_slice(&cap_env_res.stdout);
    assert!(cap_env_json.is_ok());
    if let Ok(v) = cap_env_json {
        assert_eq!(
            v.get("homeSource").and_then(Value::as_str),
            Some("env:MAINT_HOME")
        );
        assert_eq!(v.get("initialized").and_then(Value::as_bool), Some(true));
        assert_eq!(
            v.pointer("/capabilities/homeSource")
                .and_then(Value::as_str),
            Some("env:MAINT_HOME")
        );
    }

    // 3. Verify Quick audit runs cleanly against the isolated fresh home without host coupling
    let audit_out = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .args(["audit", "--scope", "Quick", "--no-wsl", "--format", "json"])
        .output();
    assert!(audit_out.is_ok(), "failed to spawn maint audit");
    let Ok(audit_res) = audit_out else {
        return;
    };
    let code = audit_res.status.code().unwrap_or(-1);
    assert!(
        code == 0 || code == 10,
        "unexpected audit exit code {code}: {}",
        String::from_utf8_lossy(&audit_res.stderr)
    );
    let audit_json: Result<Value, _> = serde_json::from_slice(&audit_res.stdout);
    assert!(audit_json.is_ok(), "audit stdout not valid JSON");

    // 4. Verify read-only default `clean` runs against isolated home in dry-run mode
    let clean_out = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .arg("clean")
        .output();
    assert!(clean_out.is_ok(), "failed to spawn maint clean");
    let Ok(clean_res) = clean_out else {
        return;
    };
    assert!(clean_res.status.success());
    let clean_json: Result<Value, _> = serde_json::from_slice(&clean_res.stdout);
    assert!(clean_json.is_ok());
    if let Ok(v) = clean_json {
        assert_eq!(v.get("dryRun").and_then(Value::as_bool), Some(true));
    }

    // 5. Verify optional `sync-devmem` degrades gracefully as SKIPPED (exit 0)
    let dm_out = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .arg("sync-devmem")
        .output();
    assert!(dm_out.is_ok(), "failed to spawn maint sync-devmem");
    let Ok(dm_res) = dm_out else {
        return;
    };
    assert!(dm_res.status.success());
    let dm_json: Result<Value, _> = serde_json::from_slice(&dm_res.stdout);
    assert!(dm_json.is_ok());
    if let Ok(v) = dm_json {
        assert_eq!(v.get("status").and_then(Value::as_str), Some("SKIPPED"));
    }

    // 6. Verify agent-native endpoints (`capabilities`, `schema`, `daemon status`, `plan`/`apply --dry-run`)
    let cap_out = Command::new(exe)
        .args(["--home"])
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .args(["--format", "jsonl", "capabilities"])
        .output();
    assert!(cap_out.is_ok());
    if let Ok(co) = cap_out {
        assert!(co.status.success());
        let line = String::from_utf8_lossy(&co.stdout);
        let parsed: Result<Value, _> = serde_json::from_str(line.trim());
        assert!(parsed.is_ok(), "capabilities JSONL parse failed: {line}");
        assert_eq!(
            parsed.ok().and_then(|v| v
                .pointer("/catalogs/constraintCount")
                .and_then(Value::as_u64)),
            Some(22)
        );
    }

    let sch_out = Command::new(exe)
        .args(["--format", "json", "schema", "audit"])
        .output();
    assert!(sch_out.is_ok());
    if let Ok(so) = sch_out {
        assert!(so.status.success());
        let parsed: Result<Value, _> = serde_json::from_slice(&so.stdout);
        assert!(parsed.is_ok());
    }

    let dmn_out = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .args(["daemon", "status"])
        .output();
    assert!(dmn_out.is_ok());
    if let Ok(do_res) = dmn_out {
        assert!(do_res.status.success());
        let parsed: Result<Value, _> = serde_json::from_slice(&do_res.stdout);
        assert!(parsed.is_ok());
    }

    let plan_file = out_dir.join("test-plan.json");
    let plan_out = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .arg("plan")
        .args(["--target", "clean", "--out"])
        .arg(&plan_file)
        .output();
    assert!(plan_out.is_ok());
    if let Ok(po) = plan_out {
        assert!(po.status.success(), "maint plan failed");
        assert!(plan_file.is_file());
    }
    let apply_dry = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .args(["--dry-run", "apply", "--plan"])
        .arg(&plan_file)
        .output();
    assert!(apply_dry.is_ok());
    if let Ok(ad) = apply_dry {
        assert!(ad.status.success());
    }

    // 7. Invalid CLI args with `--format json` emit exit 30 + MaintErrorEnvelope
    let bad_out = Command::new(exe)
        .args([
            "--format",
            "json",
            "clean",
            "--include-protected-exceptions",
        ])
        .output();
    assert!(bad_out.is_ok());
    if let Ok(bo) = bad_out {
        assert_eq!(bo.status.code(), Some(30));
        let env_v: Result<Value, _> = serde_json::from_slice(&bo.stdout);
        assert!(env_v.is_ok());
        assert_eq!(
            env_v
                .ok()
                .and_then(|v| v.get("exitCode").and_then(Value::as_i64)),
            Some(30)
        );
    }

    // 8. Verify Stage 5 zero-shim native routes (`tasks --dry-run`, `uac-batch --dry-run`, and 22-constraint matrix via Config Plane)
    let gm_out = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .args([
            "config",
            "get",
            "--domain",
            "governance_ssot",
            "--pointer",
            "/governanceMatrix/constraints",
        ])
        .output();
    assert!(gm_out.is_ok(), "failed to spawn maint config get");
    if let Ok(gr) = gm_out {
        assert!(
            gr.status.success(),
            "maint config get governance_ssot failed"
        );
        let parsed: Result<Value, _> = serde_json::from_slice(&gr.stdout);
        assert_eq!(
            parsed
                .ok()
                .and_then(|v| v.get("value").and_then(Value::as_array).map(Vec::len)),
            Some(22)
        );
    }

    let dom_out = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .args(["config", "domains"])
        .output();
    assert!(dom_out.is_ok(), "failed to spawn maint config domains");
    if let Ok(dr) = dom_out {
        assert!(dr.status.success(), "maint config domains failed");
        let parsed: Result<Value, _> = serde_json::from_slice(&dr.stdout);
        assert_eq!(
            parsed
                .ok()
                .and_then(|v| v.get("domains").and_then(Value::as_array).map(Vec::len)),
            Some(8)
        );
    }

    let tasks_dry = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .args(["--dry-run", "tasks", "install", "--include-elevated"])
        .output();
    assert!(tasks_dry.is_ok());
    if let Ok(td_res) = tasks_dry {
        assert!(td_res.status.success(), "tasks install --dry-run failed");
        let parsed: Result<Value, _> = serde_json::from_slice(&td_res.stdout);
        assert_eq!(
            parsed
                .as_ref()
                .ok()
                .and_then(|v| v.get("ok").and_then(Value::as_bool)),
            Some(true)
        );
        assert_eq!(
            parsed
                .ok()
                .and_then(|v| v.get("tasks").and_then(Value::as_array).map(Vec::len)),
            Some(5)
        );
    }

    let uac_dry = Command::new(exe)
        .arg("--home")
        .arg(home)
        .arg("--out-dir")
        .arg(out_dir)
        .args([
            "--dry-run",
            "uac-batch",
            "--sys-temp",
            "--vss-check",
            "--git-commit-msg",
            "smoke",
        ])
        .output();
    assert!(uac_dry.is_ok());
    if let Ok(ur) = uac_dry {
        assert!(ur.status.success(), "uac-batch --dry-run failed");
        let parsed: Result<Value, _> = serde_json::from_slice(&ur.stdout);
        assert_eq!(
            parsed
                .as_ref()
                .ok()
                .and_then(|v| v.get("sysTemp").and_then(Value::as_bool)),
            Some(true)
        );
        assert_eq!(
            parsed
                .ok()
                .and_then(|v| v.get("vssCheck").and_then(Value::as_bool)),
            Some(true)
        );
    }
}
