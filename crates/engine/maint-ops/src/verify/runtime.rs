use super::{VerifyProdOpts, run_cmd_capture, run_cmd_with_stdin};
use maint_core::TempStageDir;
use maint_core::error::MaintError;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

pub(super) fn verify_cli_sandbox_daemons_and_mcp(
    opts: &VerifyProdOpts,
    manifest_version: Option<maint_core::SemVer3>,
    check: &mut dyn FnMut(bool, String),
) -> anyhow::Result<usize> {
    let home = &opts.main_dir;
    let home_str = home.display().to_string();
    let maint_exe = maint_core::HomePaths::new(home).maint_exe();

    let cap = run_cmd_capture(
        &maint_exe,
        &["--home", &home_str, "--format", "jsonl", "capabilities"],
    );
    let cap_ok = cap.as_ref().is_ok_and(|(c, txt)| {
        *c == 0
            && maint_core::from_json_bytes::<Value>(txt.trim().as_bytes()).is_ok_and(|v| {
                v.get("ok").and_then(Value::as_bool) == Some(true)
                    && v.get("version")
                        .and_then(Value::as_str)
                        .is_some_and(|s| maint_core::SemVer3::parse_strict(s).is_ok())
                    && v.pointer("/catalogs/constraintCount")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        >= 22
            })
    });
    check(
        cap_ok,
        "maint capabilities failed or constraintCount < 22".to_owned(),
    );

    let sch = run_cmd_capture(&maint_exe, &["--format", "json", "schema", "audit"]);
    let sch_ok = sch.as_ref().is_ok_and(|(c, txt)| {
        *c == 0
            && maint_core::from_json_bytes::<Value>(txt.trim().as_bytes()).is_ok_and(|v| {
                v.get("commands")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
            })
    });
    check(sch_ok, "maint schema audit failed".to_owned());

    if opts.expect_network_proxy {
        let nv = run_cmd_capture(&maint_exe, &["--home", &home_str, "net-verify"]);
        let nv_ok = nv.as_ref().is_ok_and(|(c, txt)| {
            *c == 0
                && maint_core::from_json_bytes::<Value>(txt.trim().as_bytes()).is_ok_and(|v| {
                    v.get("ok").and_then(Value::as_bool) == Some(true)
                        && v.get("failedCount").and_then(Value::as_u64) == Some(0)
                })
        });
        check(nv_ok, "maint net-verify failed".to_owned());
    }

    let dv = run_cmd_capture(&maint_exe, &["--home", &home_str, "docs-verify"]);
    let dv_ok = dv.as_ref().is_ok_and(|(c, txt)| {
        *c == 0
            && maint_core::from_json_bytes::<Value>(txt.trim().as_bytes())
                .is_ok_and(|v| v.get("failedCount").and_then(Value::as_u64) == Some(0))
    });
    check(dv_ok, "maint docs-verify failed".to_owned());

    verify_sandbox(&maint_exe, &home_str, check)?;

    if opts.expect_daemons {
        verify_daemons(opts, &maint_exe, &home_str, manifest_version, check);
    }

    // Strict stateless MCP `2026-07-28` probe: `server/discover` + `tools/list`.
    let mcp_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
    let mcp = run_cmd_with_stdin(&maint_exe, &["--home", &home_str, "mcp-serve"], mcp_req);
    let mcp_lines: Vec<Value> = mcp
        .as_ref()
        .ok()
        .filter(|(c, _)| *c == 0)
        .map(|(_, txt)| {
            txt.lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| maint_core::from_json_bytes::<Value>(l.as_bytes()).ok())
                .collect()
        })
        .unwrap_or_default();
    let dev_docs_needle = maint_win32::dev_docs_hooks_marker_needle();
    let dev_jargon_needle = maint_win32::dev_jargon_check_marker_needle();
    let mcp_ok = mcp_lines.len() == 2
        && mcp_lines[0]
            .pointer("/result/stateless")
            .and_then(Value::as_bool)
            == Some(true)
        && mcp_lines[0]
            .pointer("/result/supportedVersions/0")
            .and_then(Value::as_str)
            == Some(maint_protocol::SUPPORTED_MCP_VERSIONS[0])
        && mcp_lines[0]
            .pointer("/result/_meta/io.modelcontextprotocol~1serverInfo/name")
            .and_then(Value::as_str)
            .is_some()
        && mcp_lines[1]
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .is_some_and(|tools| {
                !tools.is_empty()
                    && tools.iter().all(|t| {
                        let nm = t.get("name").and_then(Value::as_str).unwrap_or("");
                        let schema_s = t.to_string();
                        !nm.contains("self_test")
                            && !nm.contains("release")
                            && !nm.contains("bench")
                            && !schema_s.contains("\"changelog\"")
                            && !schema_s.contains(&dev_docs_needle)
                            && !schema_s.contains(&dev_jargon_needle)
                    })
            });
    check(
        mcp_ok,
        "maint mcp-serve server/discover + tools/list failed or exposed non-production schema"
            .to_owned(),
    );

    let logs = if let Some(ref ov) = opts.out_dir_override {
        let ov_str = ov.display().to_string();
        run_cmd_capture(
            &maint_exe,
            &[
                "--home",
                &home_str,
                "--out-dir",
                &ov_str,
                "report",
                "logs",
                "--hours",
                "24",
                "--agent-summary",
            ],
        )
    } else {
        run_cmd_capture(
            &maint_exe,
            &[
                "--home",
                &home_str,
                "report",
                "logs",
                "--hours",
                "24",
                "--agent-summary",
            ],
        )
    };
    let mut logs_bytes = 0usize;
    let logs_ok = logs.as_ref().is_ok_and(|(c, txt)| {
        let t = txt.trim();
        logs_bytes = t.len();
        *c == 0
            && logs_bytes < 4500
            && maint_core::from_json_bytes::<Value>(t.as_bytes()).is_ok_and(|v| {
                v.get("schemaVersion").and_then(Value::as_str) == Some(env!("CARGO_PKG_VERSION"))
            })
    });
    check(
        logs_ok,
        format!("maint report logs failed or bloated (bytes={logs_bytes})"),
    );

    Ok(logs_bytes)
}

fn verify_sandbox(
    maint_exe: &Path,
    home_str: &str,
    check: &mut dyn FnMut(bool, String),
) -> anyhow::Result<()> {
    let Ok(td) = TempStageDir::create("pc_maint_prod_chk") else {
        return Err(
            MaintError::InvalidConfig("failed to create sandbox tempdir".to_owned()).into(),
        );
    };
    let tmp_root = td.path();
    let _ = fs::create_dir_all(tmp_root.join("logs"));
    let _ = fs::create_dir_all(tmp_root.join("reports"));
    let out_str = tmp_root.display().to_string();

    let gov = run_cmd_capture(
        maint_exe,
        &[
            "--home",
            home_str,
            "--out-dir",
            &out_str,
            "governor",
            "--once",
            "--dry-run",
            "--skip-wsl",
        ],
    );
    let gov_ok = gov.as_ref().is_ok_and(|(c, txt)| {
        *c == 0
            && maint_core::from_json_bytes::<Value>(txt.trim().as_bytes()).is_ok_and(|v| {
                v.get("dryRun").and_then(Value::as_bool) == Some(true)
                    && !v
                        .get("cacheRegime")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .is_empty()
            })
    });
    check(gov_ok, "maint governor --once --dry-run failed".to_owned());

    let ag = run_cmd_capture(
        maint_exe,
        &[
            "--home",
            home_str,
            "--out-dir",
            &out_str,
            "autogc",
            "--dry-run",
            "--skip-context-audit",
        ],
    );
    let ag_ok = ag.as_ref().is_ok_and(|(c, txt)| {
        *c == 0
            && maint_core::from_json_bytes::<Value>(txt.trim().as_bytes()).is_ok_and(|v| {
                v.get("mode").and_then(Value::as_str) == Some("DRY_RUN")
                    && v.get("watermark").is_some()
            })
    });
    check(ag_ok, "maint autogc --dry-run failed".to_owned());

    let plan_file = tmp_root.join("test-plan.json");
    let pf_str = plan_file.display().to_string();
    let pl = run_cmd_capture(
        maint_exe,
        &[
            "--home",
            home_str,
            "--out-dir",
            &out_str,
            "plan",
            "--target",
            "clean",
            "--out",
            &pf_str,
        ],
    );
    check(
        pl.is_ok_and(|(c, _)| c == 0) && plan_file.is_file(),
        "maint plan failed".to_owned(),
    );

    let ap = run_cmd_capture(
        maint_exe,
        &[
            "--home",
            home_str,
            "--out-dir",
            &out_str,
            "--dry-run",
            "apply",
            "--plan",
            &pf_str,
        ],
    );
    let ap_ok = ap.as_ref().is_ok_and(|(c, txt)| {
        *c == 0
            && maint_core::from_json_bytes::<Value>(txt.trim().as_bytes())
                .is_ok_and(|v| v.get("dryRun").and_then(Value::as_bool) == Some(true))
    });
    check(ap_ok, "maint apply --dry-run failed".to_owned());

    let now = maint_core::UtcTimestamp::now();
    let r1 = json!({
        "ts": (now - maint_core::TimeDelta::minutes(60)).to_iso_z(),
        "reason": "scheduled", "usedGb": 18.0, "freeGb": 13.8, "commitPct": 55.0,
        "standbyGb": 12.0, "freeZeroGb": 1.0, "compMb": 200, "pagesInSec": 10.0,
        "copyActive": true, "copyOpsSec": 60.0, "copyHitPct": 99.0, "copyHitDeltaPct": 99.0,
        "copyBootPct": 96.0, "softHitPct": 99.0, "regime": "HEALTHY_WARM", "top3": ["Code#1:800M"]
    });
    let r2 = json!({
        "ts": (now - maint_core::TimeDelta::minutes(10)).to_iso_z(),
        "reason": "scheduled", "usedGb": 19.0, "freeGb": 12.8, "commitPct": 58.0,
        "standbyGb": 11.2, "freeZeroGb": 0.8, "compMb": 250, "pagesInSec": 25.0,
        "copyActive": true, "copyOpsSec": 90.0, "copyHitPct": 95.0, "copyHitDeltaPct": 95.0,
        "copyBootPct": 96.0, "softHitPct": 98.5, "regime": "HEALTHY_WARM", "top3": ["Code#1:850M"]
    });
    let _ = maint_core::sync::write_atomic_utf8(
        &tmp_root.join(r"reports\runtime-trend.jsonl"),
        &format!("{r1}\n{r2}\n"),
    );
    let mc = run_cmd_capture(
        maint_exe,
        &[
            "--home",
            home_str,
            "--out-dir",
            &out_str,
            "report",
            "memory-file-cache",
            "--hours",
            "24",
            "--agent-summary",
        ],
    );
    let mc_ok = mc.as_ref().is_ok_and(|(c, txt)| {
        *c == 0
            && maint_core::from_json_bytes::<Value>(txt.trim().as_bytes()).is_ok_and(|v| {
                v.get("schemaVersion").and_then(Value::as_str) == Some("2.0")
                    && v.pointer("/summary/windowSamples").and_then(Value::as_u64) == Some(2)
            })
    });
    check(
        mc_ok,
        "maint report memory-file-cache sandbox failed".to_owned(),
    );
    Ok(())
}

fn verify_daemons(
    opts: &VerifyProdOpts,
    maint_exe: &Path,
    home_str: &str,
    manifest_version: Option<maint_core::SemVer3>,
    check: &mut dyn FnMut(bool, String),
) {
    let home = &opts.main_dir;
    let dmn = run_cmd_capture(maint_exe, &["--home", home_str, "daemon", "status"]);
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(home)
        .ok();
    let pol_net_enabled = cfg_snap.as_ref().is_some_and(|s| s.network.profile.enabled);
    let verify_runtime_ver = cfg_snap
        .as_ref()
        .is_none_or(|s| s.policy.deploy_pipeline.verify_runtime_daemon_version);
    let expect_sys = opts.expect_network_proxy || pol_net_enabled;
    let dmn_val = dmn.as_ref().ok().and_then(|(c, txt)| {
        (*c == 0)
            .then(|| maint_core::from_json_bytes::<Value>(txt.trim().as_bytes()).ok())
            .flatten()
    });
    let dmn_ok = dmn_val.as_ref().is_some_and(|v| {
        let user_ok = v.pointer("/userDaemon/mutexAlive").and_then(Value::as_bool) == Some(true);
        let sys_ok = !expect_sys
            || v.pointer("/sysDaemon/mutexAlive").and_then(Value::as_bool) == Some(true);
        user_ok && sys_ok
    });
    check(
        dmn_ok,
        if expect_sys {
            "Expected both sysDaemon and userDaemon mutexAlive=true".to_owned()
        } else {
            "Expected userDaemon mutexAlive=true (sysDaemon optional while network_profile disabled)"
                .to_owned()
        },
    );
    if let Some(ref dv) = dmn_val {
        let no_purg_daemons = dv
            .get("purgatoryDaemons")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);
        check(
            no_purg_daemons,
            "Resident daemon (maintd-user/maintd-sys) is still executing from .deploy-backup\\purgatory (.old-sync)".to_owned(),
        );
        let u_lkg = dv
            .pointer("/userDaemon/snapshot/hotReloadLkg")
            .and_then(Value::as_bool)
            == Some(true);
        let s_lkg = expect_sys
            && dv
                .pointer("/sysDaemon/snapshot/hotReloadLkg")
                .and_then(Value::as_bool)
                == Some(true);
        check(
            !u_lkg && !s_lkg,
            "Resident daemon reports hotReloadLkg=true after deploy/verify".to_owned(),
        );
        if verify_runtime_ver && let Some(expected_ver) = manifest_version {
            let expected_str = expected_ver.to_string();
            let u_ver = dv
                .pointer("/userDaemon/snapshot/version")
                .and_then(Value::as_str);
            check(
                u_ver == Some(expected_str.as_str()),
                format!(
                    "Running userDaemon version `{:?}` mismatches deployed `{expected_str}`",
                    u_ver
                ),
            );
            if expect_sys {
                let s_ver = dv
                    .pointer("/sysDaemon/snapshot/version")
                    .and_then(Value::as_str);
                check(
                    s_ver == Some(expected_str.as_str()),
                    format!(
                        "Running sysDaemon version `{:?}` mismatches deployed `{expected_str}`",
                        s_ver
                    ),
                );
            }
        }
    }
}
