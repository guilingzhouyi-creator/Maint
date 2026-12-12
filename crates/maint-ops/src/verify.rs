use maint_core::config::catalog;
use maint_core::error::MaintError;
use maint_core::TempStageDir;
use maint_win32::hidden_command;
use maint_win32::network_win::query_best_ipv4_interface_index;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;

#[derive(Debug, Clone)]
pub struct VerifyProdOpts {
    pub main_dir: PathBuf,
    pub out_dir_override: Option<PathBuf>,
    pub expect_daemons: bool,
    pub expect_network_proxy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct VerifyProdReport {
    pub ok: bool,
    pub home: String,
    pub asserts: usize,
    #[serde(rename = "logsBytes")]
    pub logs_bytes: usize,
    pub errors: Vec<String>,
}

fn contains_dev_path_leak(raw: &str, extra_substrings: &[String]) -> bool {
    let low = raw.to_ascii_lowercase();
    low.contains(r"\target\release\")
        || low.contains("/target/release/")
        || low.contains(r"\.cargo\registry\")
        || low.contains("/.cargo/registry/")
        || extra_substrings.iter().any(|s| {
            let k = s.trim().to_ascii_lowercase();
            !k.is_empty() && low.contains(&k)
        })
}

fn contains_dev_leak(raw: &str, extra_substrings: &[String]) -> bool {
    contains_dev_path_leak(raw, extra_substrings)
}

fn collect_ps1_files_recursive(dir: &Path, hits: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !matches!(name, ".git" | ".deploy-backup") {
                collect_ps1_files_recursive(&p, hits);
            }
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ps1"))
        {
            hits.push(p.display().to_string());
        }
    }
}

pub fn contains_self_test(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    low.contains("self-test") || low.contains("selftest")
}

fn check_no_pdbs(dir: &Path, hits: &mut Vec<String>) {
    maint_win32::collect_pdb_files_in(dir, false, hits);
}

fn run_cmd_capture(exe: &Path, args: &[&str]) -> std::io::Result<(i32, String)> {
    let out = hidden_command(exe).args(args).output()?;
    let code = out.status.code().unwrap_or(1);
    let txt = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok((code, txt))
}

fn run_cmd_with_stdin(
    exe: &Path,
    args: &[&str],
    stdin_text: &str,
) -> std::io::Result<(i32, String)> {
    let mut child = hidden_command(exe)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(stdin_text.as_bytes());
    }
    let out = child.wait_with_output()?;
    let code = out.status.code().unwrap_or(1);
    let txt = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok((code, txt))
}

/// Native Rust replacement for `Test-ProdDeployment.ps1`: validates stripped PE32+ headers, zero tests/PDBs/shims, SSOT purity, and sandbox E2E health.
pub fn run_verify_prod(opts: &VerifyProdOpts) -> anyhow::Result<VerifyProdReport> {
    let home = &opts.main_dir;
    let hp = maint_core::HomePaths::new(home);
    let bin_dir = hp.bin_dir();
    let maint_exe = hp.maint_exe();
    let user_exe = hp.user_daemon_exe();
    let sys_exe = hp.sys_daemon_exe();

    let mut asserts = 0usize;
    let mut errors = Vec::new();
    let mut check = |cond: bool, msg: String| {
        asserts += 1;
        if !cond {
            errors.push(format!("ASSERT_FAIL (#{asserts}): {msg}"));
        }
    };

    check(
        maint_exe.is_file(),
        format!("Missing Rust CLI: {}", maint_exe.display()),
    );
    check(
        user_exe.is_file(),
        format!("Missing Rust User Daemon: {}", user_exe.display()),
    );
    check(
        sys_exe.is_file(),
        format!("Missing Rust Sys Daemon: {}", sys_exe.display()),
    );

    // 1. Tree hygiene: zero tests/, zero *.pdb, zero *.old-sync / *.tmp-sync, optional zero .ps1 shims
    check(
        !home.join("tests").exists(),
        format!(
            "Production home must NOT contain tests\\: {}",
            home.join("tests").display()
        ),
    );
    let mut pdbs = Vec::new();
    check_no_pdbs(home, &mut pdbs);
    check(
        pdbs.is_empty(),
        format!(
            "Production home must contain zero .pdb files: {}",
            pdbs.join(", ")
        ),
    );

    let leftover_sync: Vec<String> = fs::read_dir(&bin_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let low = n.to_ascii_lowercase();
            (low.ends_with(".old-sync") || low.ends_with(".tmp-sync")).then_some(n)
        })
        .collect();
    check(
        leftover_sync.is_empty(),
        format!(
            "Residual sync artifacts in bin: {}",
            leftover_sync.join(", ")
        ),
    );
    check(
        !bin_dir.join(catalog::BIN_MAINT_DEV_EXE).exists(),
        format!(
            "Production bin\\ must NOT contain developer binary {}",
            catalog::BIN_MAINT_DEV_EXE
        ),
    );

    {
        let shim = "Invoke-Audit.ps1";
        check(
            !home.join(shim).exists(),
            format!("Retired wrapper {shim} still exists in production home"),
        );
        let dir = "actions";
        check(
            !home.join(dir).exists(),
            format!("Retired wrapper directory {dir}\\ still exists in production home"),
        );
    }

    // 2. Native PE32+ zero-debug verification & zero self-test route surface
    for bin in [&maint_exe, &user_exe, &sys_exe] {
        match maint_win32::verify_stripped_pe32_plus(bin) {
            Ok(_) => check(true, format!("PE32+ clean: {}", bin.display())),
            Err(e) => check(
                false,
                format!("PE verification failed for {}: {e}", bin.display()),
            ),
        }
        if bin.is_file() {
            match maint_win32::verify_prod_pe_hygiene(bin, *bin != maint_exe) {
                Ok(()) => check(
                    true,
                    format!("PE test-marker hygiene clean: {}", bin.display()),
                ),
                Err(e) => check(false, e.to_string()),
            }
        }
    }

    if maint_exe.is_file() {
        let help = run_cmd_capture(&maint_exe, &["--help"]);
        check(
            help.as_ref()
                .is_ok_and(|(c, t)| *c == 0 && !contains_self_test(t)),
            "Production maint --help leaked self-test command".to_owned(),
        );
        let doh_help = run_cmd_capture(&maint_exe, &["doh", "--help"]);
        check(
            doh_help
                .as_ref()
                .is_ok_and(|(c, t)| *c == 0 && !contains_self_test(t)),
            "Production maint doh --help leaked selftest command".to_owned(),
        );
        // Production CLI normalizes clap parse/unknown-subcommand failures to exit code 30 (E_INVALID_ARGS).
        for (args, label) in [
            (&["self-test"][..], "self-test"),
            (&["doh", "selftest"][..], "doh selftest"),
            (
                &["release", "--help"][..],
                "release --help (stripped dev-ops domain)",
            ),
            (
                &["bench", "--help"][..],
                "bench --help (stripped dev-ops domain)",
            ),
            (
                &["changelog", "--help"][..],
                "changelog --help (stripped dev-ops domain)",
            ),
            (
                &["compat", "--help"][..],
                "compat --help (stripped dev-ops domain)",
            ),
            (
                &["git", "--help"][..],
                "git --help (stripped dev-ops domain)",
            ),
        ] {
            let probe = run_cmd_capture(&maint_exe, args);
            check(
                probe.as_ref().is_ok_and(|(c, _)| *c == 30),
                format!(
                    "Production maint {label} should exit 30, got {:?}",
                    probe.map(|(c, _)| c)
                ),
            );
        }
        let deploy_help = run_cmd_capture(&maint_exe, &["deploy", "--help"]);
        check(
            deploy_help
                .as_ref()
                .is_ok_and(|(c, t)| *c == 0 && !t.contains("--run-bench")),
            "Production maint deploy --help leaked dev-ops --run-bench flag".to_owned(),
        );
    }
    if user_exe.is_file() {
        let uhelp = run_cmd_capture(&user_exe, &["--help"]);
        check(
            uhelp
                .as_ref()
                .is_ok_and(|(c, t)| *c == 0 && !contains_self_test(t)),
            "Production maintd-user --help leaked --self-test flag".to_owned(),
        );
        let ust = run_cmd_capture(&user_exe, &["--self-test"]);
        check(
            ust.as_ref().is_ok_and(|(c, _)| *c == 2),
            format!(
                "Production maintd-user --self-test should exit 2, got {:?}",
                ust.map(|(c, _)| c)
            ),
        );
    }
    if sys_exe.is_file() && maint_win32::is_current_process_admin() {
        let shelp = run_cmd_capture(&sys_exe, &["--help"]);
        check(
            shelp
                .as_ref()
                .is_ok_and(|(c, t)| *c == 0 && !contains_self_test(t)),
            "Production maintd-sys --help leaked --self-test flag".to_owned(),
        );
        let sst = run_cmd_capture(&sys_exe, &["--self-test"]);
        check(
            sst.as_ref().is_ok_and(|(c, _)| *c == 2),
            format!(
                "Production maintd-sys --self-test should exit 2, got {:?}",
                sst.map(|(c, _)| c)
            ),
        );
    }

    // 3. SSOT configs, machine-agnostic core purity & legacy script absence
    {
        let mut ps_files = Vec::new();
        collect_ps1_files_recursive(home, &mut ps_files);
        check(
            ps_files.is_empty(),
            format!(
                "Production home must contain zero .ps1 scripts: {}",
                ps_files.join(", ")
            ),
        );
    }

    for cfg_name in catalog::CORE_CONFIG_FILES {
        let fp = home.join(catalog::REL_CONFIG_DIR).join(cfg_name);
        let parsed = maint_core::sync::read_json_no_bom::<Value>(&fp).ok();
        check(
            parsed.is_some(),
            format!("Missing or invalid JSON: {}", fp.display()),
        );
    }
    {
        let fp = home.join(catalog::REL_BUILD_MANIFEST);
        let parsed = maint_core::sync::read_json_no_bom::<Value>(&fp).ok();
        check(
            parsed.is_some(),
            format!("Missing or invalid JSON: {}", fp.display()),
        );
    }

    let leak_extra = maint_core::config::Policy::load_from_main_dir(home)
        .map(|p| p.release_leak_substrings)
        .unwrap_or_default();
    for core_rel in [
        catalog::REL_POLICY_JSON,
        catalog::REL_NETWORK_JSON,
        catalog::REL_LOGGING_POLICY_JSON,
    ] {
        let raw = fs::read_to_string(home.join(core_rel)).unwrap_or_default();
        check(
            !contains_dev_leak(&raw, &leak_extra),
            format!(
                "{core_rel} must stay machine-agnostic (no host paths or personal/vendor literals)"
            ),
        );
    }
    let mut manifest_version: Option<maint_core::SemVer3> = None;
    let mut manifest_git_commit: Option<String> = None;
    let mut manifest_shas: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    if let Ok(mv) = maint_core::sync::read_json_no_bom::<Value>(
        &bin_dir.join(maint_core::config::catalog::FILE_BUILD_MANIFEST_JSON),
    ) {
        check(
            mv.get("sourceWorkspace").is_none() || mv.get("sourceWorkspace") == Some(&Value::Null),
            "maint-build-manifest.json must omit dev sourceWorkspace".to_owned(),
        );
        let ver_parsed = mv
            .get("version")
            .and_then(Value::as_str)
            .and_then(|s| maint_core::SemVer3::parse_strict(s).ok());
        check(
            ver_parsed.is_some(),
            "maint-build-manifest.json must declare a strict three-part SemVer version".to_owned(),
        );
        manifest_version = ver_parsed;
        manifest_git_commit = mv
            .get("gitCommit")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        if let Some(files_obj) = mv.get("files").and_then(Value::as_object) {
            for (k, v) in files_obj {
                if let Some(s) = v.get("sha256").and_then(Value::as_str) {
                    manifest_shas.insert(k.clone(), s.to_owned());
                }
            }
        }
    }

    if let Some(expected_ver) = manifest_version {
        let expected_str = expected_ver.to_string();
        for (label, bin, is_admin_only) in [
            (
                maint_core::config::catalog::BIN_MAINT_EXE,
                &maint_exe,
                false,
            ),
            (
                maint_core::config::catalog::BIN_MAINTD_USER_EXE,
                &user_exe,
                false,
            ),
            (
                maint_core::config::catalog::BIN_MAINTD_SYS_EXE,
                &sys_exe,
                true,
            ),
        ] {
            if !bin.is_file() {
                continue;
            }
            let expected_level = if is_admin_only {
                "requireAdministrator"
            } else {
                "asInvoker"
            };
            let lvl_res = maint_win32::verify_pe_execution_level(bin, expected_level);
            check(
                lvl_res.is_ok(),
                format!(
                    "{label} UAC manifest check failed: {}",
                    lvl_res.err().map(|e| e.to_string()).unwrap_or_default()
                ),
            );
            let pe_ver = maint_win32::read_pe_file_version(bin);
            check(
                pe_ver.as_deref() == Some(expected_str.as_str()),
                format!(
                    "{label} PE FileVersion must match manifest version {expected_str}, got {:?}",
                    pe_ver
                ),
            );
            if let Some(expected_sha) = manifest_shas.get(label) {
                let disk_sha = maint_core::sha256_hex_file(bin).ok().map(|(s, _)| s);
                check(
                    disk_sha.as_deref() == Some(expected_sha.as_str()),
                    format!(
                        "{label} on-disk SHA-256 `{:?}` mismatches manifest `{expected_sha}`",
                        disk_sha
                    ),
                );
            }
            if !is_admin_only || maint_win32::is_current_process_admin() {
                let ver_probe = run_cmd_capture(bin, &["--version"]);
                let ver_ok = ver_probe.as_ref().is_ok_and(|(c, txt)| {
                    *c == 0
                        && txt
                            .split_whitespace()
                            .last()
                            .is_some_and(|tok| tok == expected_str)
                });
                check(
                    ver_ok,
                    format!(
                        "{label} --version must match manifest version {expected_str}, got {:?}",
                        ver_probe.map(|(c, t)| (c, t.trim().to_owned()))
                    ),
                );
            }
        }
        let cl_path = home.join("CHANGELOG.md");
        if cl_path.is_file() {
            if let Ok(cl_raw) = maint_core::sync::read_utf8_no_bom(&cl_path) {
                let lint_rep = maint_core::lint_changelog_text(&cl_raw, None);
                check(
                    lint_rep.ok,
                    format!(
                        "CHANGELOG.md lint failed in {}: {}",
                        cl_path.display(),
                        lint_rep.errors.join("; ")
                    ),
                );
                let has_cur_sec =
                    maint_core::extract_version_section(&cl_raw, expected_ver).is_some();
                check(
                    has_cur_sec,
                    format!(
                        "CHANGELOG.md must contain section for deployed version {expected_str}"
                    ),
                );
            }
        }

        let hp = maint_core::HomePaths::new(home);
        let rel_dir = hp.releases_dir();
        let ledger_p = hp.deployments_ledger();
        if ledger_p.is_file() {
            let parsed_ledger = maint_core::sync::read_utf8_no_bom(&ledger_p)
                .map_err(|e| e.to_string())
                .and_then(|raw| {
                    maint_core::parse_deployment_ledger(&raw).map_err(|e| e.to_string())
                });
            match parsed_ledger {
                Ok(entries) => {
                    check(
                        !entries.is_empty(),
                        "releases\\deployments.jsonl must not be empty when present".to_owned(),
                    );
                    if let Some(last) = entries.last() {
                        check(
                            last.version == expected_str,
                            format!(
                                "deployments.jsonl latest version `{}` != manifest version `{expected_str}`",
                                last.version
                            ),
                        );
                        if let Some(ref mg) = manifest_git_commit {
                            check(
                                last.source_git_commit == *mg,
                                format!(
                                    "deployments.jsonl latest sourceGitCommit `{}` != manifest gitCommit `{mg}`",
                                    last.source_git_commit
                                ),
                            );
                        }
                        let shas_match = manifest_shas.iter().all(|(bin_name, sha)| {
                            last.artifact_sha256s.get(bin_name) == Some(sha)
                        });
                        check(
                            shas_match,
                            "deployments.jsonl latest binary SHA-256 fingerprints must match maint-build-manifest.json"
                                .to_owned(),
                        );
                    }
                }
                Err(e) => check(
                    false,
                    format!("releases\\deployments.jsonl parse failed: {e}"),
                ),
            }

            let cur_dossier = rel_dir.join(format!("v{expected_str}.md"));
            check(
                cur_dossier.is_file(),
                format!("Missing deployed version dossier {}", cur_dossier.display()),
            );
            for rel_doc in [cur_dossier, rel_dir.join("README.md")] {
                if rel_doc.is_file() {
                    let raw = fs::read_to_string(&rel_doc).unwrap_or_default();
                    check(
                        !contains_dev_path_leak(&raw, &leak_extra)
                            && !maint_core::contains_local_file_uri(&raw),
                        format!(
                            "Deployed release doc {} leaked dev paths or file:/// URIs",
                            rel_doc.display()
                        ),
                    );
                }
            }
        }
    }

    // 4. Read-only protocol, schema, network, and doc contracts
    let home_str = home.display().to_string();
    let cap = run_cmd_capture(
        &maint_exe,
        &["--home", &home_str, "--format", "jsonl", "capabilities"],
    );
    let cap_ok = cap.as_ref().is_ok_and(|(c, txt)| {
        *c == 0
            && serde_json::from_str::<Value>(txt.trim()).is_ok_and(|v| {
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
            && serde_json::from_str::<Value>(txt.trim()).is_ok_and(|v| {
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
                && serde_json::from_str::<Value>(txt.trim()).is_ok_and(|v| {
                    v.get("ok").and_then(Value::as_bool) == Some(true)
                        && v.get("failedCount").and_then(Value::as_u64) == Some(0)
                })
        });
        check(nv_ok, "maint net-verify failed".to_owned());
    }

    let dv = run_cmd_capture(&maint_exe, &["--home", &home_str, "docs-verify"]);
    let dv_ok = dv.as_ref().is_ok_and(|(c, txt)| {
        *c == 0
            && serde_json::from_str::<Value>(txt.trim())
                .is_ok_and(|v| v.get("failedCount").and_then(Value::as_u64) == Some(0))
    });
    check(dv_ok, "maint docs-verify failed".to_owned());

    // 5. Isolated sandbox runtime checks
    if let Ok(td) = TempStageDir::create("pc_maint_prod_chk") {
        let tmp_root = td.path();
        let _ = fs::create_dir_all(tmp_root.join("logs"));
        let _ = fs::create_dir_all(tmp_root.join("reports"));
        let out_str = tmp_root.display().to_string();

        let gov = run_cmd_capture(
            &maint_exe,
            &[
                "--home",
                &home_str,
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
                && serde_json::from_str::<Value>(txt.trim()).is_ok_and(|v| {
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
            &maint_exe,
            &[
                "--home",
                &home_str,
                "--out-dir",
                &out_str,
                "autogc",
                "--dry-run",
                "--skip-context-audit",
            ],
        );
        let ag_ok = ag.as_ref().is_ok_and(|(c, txt)| {
            *c == 0
                && serde_json::from_str::<Value>(txt.trim()).is_ok_and(|v| {
                    v.get("mode").and_then(Value::as_str) == Some("DRY_RUN")
                        && v.get("watermark").is_some()
                })
        });
        check(ag_ok, "maint autogc --dry-run failed".to_owned());

        let plan_file = tmp_root.join("test-plan.json");
        let pf_str = plan_file.display().to_string();
        let pl = run_cmd_capture(
            &maint_exe,
            &[
                "--home",
                &home_str,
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
            &maint_exe,
            &[
                "--home",
                &home_str,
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
                && serde_json::from_str::<Value>(txt.trim())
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
            &maint_exe,
            &[
                "--home",
                &home_str,
                "--out-dir",
                &out_str,
                "report",
                "memcache",
                "--hours",
                "24",
                "--agent-summary",
            ],
        );
        let mc_ok = mc.as_ref().is_ok_and(|(c, txt)| {
            *c == 0
                && serde_json::from_str::<Value>(txt.trim()).is_ok_and(|v| {
                    v.get("v").and_then(Value::as_str) == Some("1.0")
                        && v.pointer("/summary/windowSamples").and_then(Value::as_u64) == Some(2)
                })
        });
        check(mc_ok, "maint report memcache sandbox failed".to_owned());
    } else {
        return Err(
            MaintError::InvalidConfig("failed to create sandbox tempdir".to_owned()).into(),
        );
    }

    // 6. Resident daemons, runtime version parity, purgatory process check, MCP serve, and logs
    if opts.expect_daemons {
        let dmn = run_cmd_capture(&maint_exe, &["--home", &home_str, "daemon", "status"]);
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
                .then(|| serde_json::from_str::<Value>(txt.trim()).ok())
                .flatten()
        });
        let dmn_ok = dmn_val.as_ref().is_some_and(|v| {
            let user_ok =
                v.pointer("/userDaemon/mutexAlive").and_then(Value::as_bool) == Some(true);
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
            if verify_runtime_ver {
                if let Some(expected_ver) = manifest_version {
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
    }

    let mcp_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
    let mcp = run_cmd_with_stdin(&maint_exe, &["--home", &home_str, "mcp-serve"], mcp_req);
    let mcp_lines: Vec<Value> = mcp
        .as_ref()
        .ok()
        .filter(|(c, _)| *c == 0)
        .map(|(_, txt)| {
            txt.lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .collect()
        })
        .unwrap_or_default();
    let mcp_ok = mcp_lines.len() == 2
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
                    })
            });
    check(
        mcp_ok,
        "maint mcp-serve tools/list failed or exposed non-production schema".to_owned(),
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
                "--no-external",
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
                "--no-external",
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
            && serde_json::from_str::<Value>(t)
                .is_ok_and(|v| v.get("v").and_then(Value::as_str) == Some("4.0"))
    });
    check(
        logs_ok,
        format!("maint report logs failed or bloated (bytes={logs_bytes})"),
    );

    let _ = query_best_ipv4_interface_index();
    Ok(VerifyProdReport {
        ok: errors.is_empty(),
        home: home_str,
        asserts,
        logs_bytes,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_prod_flags_pdb_and_legacy_shim_leaks() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path();
        let _ = fs::create_dir_all(home.join("bin"));
        let _ = fs::create_dir_all(home.join("config"));
        let _ = fs::create_dir_all(home.join("actions"));
        let _ = fs::write(home.join("bin").join("debug.pdb"), b"pdb");
        let _ = fs::write(home.join("Invoke-Audit.ps1"), b"# shim");

        let rep = run_verify_prod(&VerifyProdOpts {
            main_dir: home.to_path_buf(),
            out_dir_override: None,
            expect_daemons: false,
            expect_network_proxy: false,
        });
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            assert!(r.errors.iter().any(|e| e.contains("pdb")));
            assert!(r.errors.iter().any(|e| e.contains("Invoke-Audit.ps1")));
            assert!(r.errors.iter().any(|e| e.contains("actions")));
        }
    }

    #[test]
    fn verify_prod_flags_deployment_ledger_tampering() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let home = td.path();
        let _ = fs::create_dir_all(home.join("bin"));
        let _ = fs::create_dir_all(home.join("config"));
        let _ = fs::create_dir_all(home.join("releases"));
        let _ = fs::write(
            home.join(r"bin\maint-build-manifest.json"),
            r#"{"schema":3,"version":"0.2.5","gitCommit":"deadbee","files":{"maint.exe":{"sha256":"aaa","bytes":100}}}"#,
        );
        let _ = fs::write(
            home.join(r"releases\deployments.jsonl"),
            r#"{"schema":1,"deployedAtUtc":"2026-12-02T00:00:00Z","opId":"d1","version":"0.2.5","sourceGitCommit":"deadbee","gitTag":"v0.2.5","toolchain":"gnu","targetHome":"C:\\Maintenance","restartDaemons":false,"artifactSha256s":{"maint.exe":"tampered"},"dossierFile":"v0.2.5.md"}"#,
        );
        let rep = run_verify_prod(&VerifyProdOpts {
            main_dir: home.to_path_buf(),
            out_dir_override: None,
            expect_daemons: false,
            expect_network_proxy: false,
        });
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            assert!(r
                .errors
                .iter()
                .any(|e| e.contains("SHA-256") || e.contains("Missing deployed version dossier")));
        }
    }
}
