//! Cross-OS integration tests verifying native `maint` CLI & stdio MCP 2.0 JSON-RPC execution
//! on Windows, Linux/POSIX, and future custom Rust OS platforms.

use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn portable_cli_help_capabilities_config_and_mcp_stdio_roundtrip() {
    let Ok(home_td) = tempfile::tempdir() else {
        return;
    };
    let Ok(out_td) = tempfile::tempdir() else {
        return;
    };
    let exe = env!("CARGO_BIN_EXE_maint");

    // 1. `--help` exits 0 cleanly
    let help = Command::new(exe).arg("--help").output();
    assert!(help.is_ok());
    if let Ok(out) = help {
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("capabilities"));
    }

    // 2. `capabilities --format json` returns valid JSON with open PlatformIdentity
    let cap = Command::new(exe)
        .arg("--home")
        .arg(home_td.path())
        .arg("--out-dir")
        .arg(out_td.path())
        .args(["capabilities", "--format", "json"])
        .output();
    assert!(cap.is_ok());
    if let Ok(out) = cap {
        assert!(
            out.status.success(),
            "capabilities failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Result<Value, _> = serde_json::from_slice(&out.stdout);
        assert!(parsed.is_ok());
        if let Ok(v) = parsed {
            assert_eq!(v.get("ok").and_then(Value::as_bool), Some(true));
            #[cfg(windows)]
            assert_eq!(
                v.pointer("/platform/family").and_then(Value::as_str),
                Some("windows")
            );
            #[cfg(all(unix, not(windows)))]
            assert_eq!(
                v.pointer("/platform/family").and_then(Value::as_str),
                Some("posix")
            );
        }
    }

    // 3. `mcp-serve` stdio stateless MCP 2026-07-28 `server/discover` + `tools/list` roundtrip
    let child_res = Command::new(exe)
        .arg("--home")
        .arg(home_td.path())
        .arg("--out-dir")
        .arg(out_td.path())
        .args(["mcp-serve", "--profile", "core"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    assert!(child_res.is_ok());
    if let Ok(mut child) = child_res {
        if let Some(mut stdin) = child.stdin.take() {
            let reqs = concat!(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"protocolVersion\":\"2026-07-28\",\"capabilities\":{},\"clientInfo\":{\"name\":\"cross-os-smoke\",\"version\":\"1.0\"}}}}\n",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n"
            );
            let _ = stdin.write_all(reqs.as_bytes());
        }
        let out = child.wait_with_output();
        assert!(out.is_ok());
        if let Ok(res) = out {
            assert!(
                res.status.success(),
                "mcp-serve stderr: {}",
                String::from_utf8_lossy(&res.stderr)
            );
            let stdout = String::from_utf8_lossy(&res.stdout);
            let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
            assert!(
                lines.len() >= 2,
                "expected >=2 JSON-RPC responses, got: {stdout}"
            );
            let discover_v: Value = serde_json::from_str(lines[0]).unwrap_or(Value::Null);
            assert_eq!(
                discover_v
                    .pointer("/result/supportedVersions/0")
                    .and_then(Value::as_str),
                Some("2026-07-28")
            );
            assert_eq!(
                discover_v
                    .pointer("/result/stateless")
                    .and_then(Value::as_bool),
                Some(true)
            );
            let tools_v: Value = serde_json::from_str(lines[1]).unwrap_or(Value::Null);
            let tools_cnt = tools_v
                .pointer("/result/tools")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            assert!(tools_cnt >= 3, "expected >=3 MCP tools, got {tools_cnt}");
        }
    }

    // Verify CLI `maint gov presets` & `maint gov inspect` emit ServiceEnvelope JSON parity.
    let cli_gov = Command::new(exe)
        .arg("--home")
        .arg(home_td.path())
        .arg("--out-dir")
        .arg(out_td.path())
        .args(["gov", "presets", "--format", "json"])
        .output();
    assert!(cli_gov.is_ok());
    if let Ok(out) = cli_gov {
        assert!(out.status.success());
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        assert_eq!(
            v.get("schema").and_then(Value::as_str),
            Some("maint.control.governance.presets.v5")
        );
        assert_eq!(v.pointer("/data/ok").and_then(Value::as_bool), Some(true));
    }
}

#[test]
fn inventory_describes_rules_without_a_root_and_refuses_approval() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let cfg = home.path().join("config");
    std::fs::create_dir(&cfg)?;
    let rule = |id: &str| serde_json::json!({"id":id,"artifact_dir":id,"markers":["project"],"evidence_files":["tag"],"idle_days":1,"min_files":2,"max_file_bytes":32});
    let mut policy = serde_json::json!({"project_cache_probe":{"rules":[rule("a"),rule("b")]},"mcp":{"profile":"standard","expose_mutation_tools":false}});
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_maint"))
            .arg("--home")
            .arg(home.path())
            .args(["inventory", "caches", "--describe"])
            .args(args)
            .output()
    };
    std::fs::write(cfg.join("policy.json"), policy.to_string())?;
    let response = run(&["--stream", "--rules", "b,a", "--chunk-size", "1"])?;
    anyhow::ensure!(response.status.success(), "{response:?}");
    let frames = std::str::from_utf8(&response.stdout)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<Value>, _>>()?;
    anyhow::ensure!(frames.len() == 4);
    for (n, f) in frames.iter().enumerate() {
        anyhow::ensure!(
            f["schema"] == "maint.stream.v1" && f["seq"] == n + 1 && f["opId"] == frames[0]["opId"]
        );
    }
    anyhow::ensure!(frames[0]["payload"]["source"] == "rules");
    anyhow::ensure!(frames[1]["payload"]["items"][0]["id"] == "a");
    anyhow::ensure!(frames[2]["payload"]["items"][0]["max_file_bytes"] == 32);
    anyhow::ensure!(frames[3]["payload"]["emitted"] == 2 && frames[3]["frame"] == "summary");
    anyhow::ensure!(!run(&["--approve"])?.status.success());
    anyhow::ensure!(!run(&["--limit", "1"])?.status.success());
    policy["mcp"]["profile"] = "core".into();
    std::fs::write(cfg.join("policy.json"), policy.to_string())?;
    anyhow::ensure!(!run(&[])?.status.success());
    Ok(())
}
