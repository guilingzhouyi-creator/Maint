use crate::agent_ops::discover_resident_daemons;
#[cfg(feature = "dev-ops")]
use crate::ops_bench::{run_bench_gate, BenchGateOpts};
use crate::ops_verify::{contains_self_test, run_verify_prod, VerifyProdOpts, VerifyProdReport};
use crate::uac_worker::{
    execute_uac_plan_inner, launch_uac_batch_with_worker, GitCommitSpec, SyncPair, UacDoneReport,
    UacPlan,
};
use chrono::Utc;
use maint_analytics::discovery::probe_capabilities;
use maint_core::capabilities::init_maint_home;
use maint_core::config::{catalog, expand_env_vars};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::sync::{read_json_no_bom, read_utf8_no_bom, write_atomic_utf8};
use maint_core::{
    append_deployment_ledger_jsonl, extract_version_section, find_repo_root_near,
    parse_deployment_ledger, render_deployments_index_markdown,
    rewrite_unresolvable_doc_links_for_doc, rewrite_unresolvable_doc_links_for_prod,
    sha256_hex_file, DeploymentLedgerEntry, MaintError, SemVer3, TempSandboxDir,
};
use maint_win32::hidden_command;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(crate) struct DeployOpts {
    pub source_bin_dir: Option<PathBuf>,
    pub target_home: PathBuf,
    pub out_dir_override: Option<PathBuf>,
    pub site_overlay_dir: Option<PathBuf>,
    pub git_commit_msg: Option<String>,
    pub include_devmem_bridge: bool,
    pub optimize_dev_drive_defender: bool,
    pub cleanup_legacy_shims: bool,
    pub install_tasks: bool,
    pub include_elevated_tasks: bool,
    pub with_statistics: bool,
    pub without_statistics: bool,
    pub run_bench: bool,
    pub rollback: bool,
    pub force_restart_daemons: bool,
    pub no_auto_rollback: bool,
    pub ignore_pending_reboot: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DeployReport {
    pub ok: bool,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "targetHome")]
    pub target_home: String,
    #[serde(rename = "sourceBinDir")]
    pub source_bin_dir: String,
    #[serde(rename = "hotReloaded")]
    pub hot_reloaded: bool,
    #[serde(rename = "rolledBack")]
    pub rolled_back: bool,
    pub plan: UacPlan,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uac: Option<UacDoneReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify: Option<VerifyProdReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Evaluate OS pending reboot readiness before running deploy / servicing steps.
/// Returns `(warnings, blocking_reason)` separating routine advisory notices from high-risk guards.
pub(crate) fn evaluate_pending_reboot_guard(
    pending_reboot: bool,
    has_high_risk_os_ops: bool,
    ignore_pending_reboot: bool,
) -> (Vec<String>, Option<String>) {
    if !pending_reboot {
        return (Vec::new(), None);
    }
    if ignore_pending_reboot {
        return (
            vec![
                "OS reports pending reboot; proceeding due to --ignore-pending-reboot.".to_owned(),
            ],
            None,
        );
    }
    if has_high_risk_os_ops {
        return (
            Vec::new(),
            Some(
                "OS reports pending reboot (CBS / Windows Update / PendingFileRenameOperations); reboot before running high-risk servicing operations or pass --ignore-pending-reboot".to_owned(),
            ),
        );
    }
    (
        vec!["OS reports pending reboot (CBS / Windows Update / PendingFileRenameOperations); reboot recommended after deployment.".to_owned()],
        None,
    )
}

pub(crate) fn resolve_git_short_rev(repo_root: Option<&Path>) -> String {
    let Some(root) = repo_root else {
        return "standalone".to_owned();
    };
    hidden_command("git.exe")
        .args(["-C"])
        .arg(root)
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

pub(crate) fn probe_binary_version(exe: &Path) -> anyhow::Result<maint_core::SemVer3> {
    if let Some(pe_ver_str) = maint_win32::read_pe_file_version(exe) {
        let pe_ver = maint_core::SemVer3::parse_strict(&pe_ver_str).map_err(|e| {
            anyhow::anyhow!(
                "invalid PE FileVersion resource in {}: {:?} ({e})",
                exe.display(),
                pe_ver_str
            )
        })?;
        // Verify CLI --version parity directly for Medium-IL binaries (maintd-sys carries requireAdministrator).
        let is_sys_daemon = exe
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("maintd-sys.exe"));
        if !is_sys_daemon || maint_win32::is_current_process_admin() {
            let cli_ver = probe_cli_version(exe)?;
            if cli_ver != pe_ver {
                return Err(MaintError::InvalidConfig(format!(
                    "version drift inside {}: PE FileVersion={pe_ver}, CLI --version={cli_ver}",
                    exe.display()
                ))
                .into());
            }
        }
        return Ok(pe_ver);
    }
    probe_cli_version(exe)
}

fn probe_cli_version(exe: &Path) -> anyhow::Result<maint_core::SemVer3> {
    let out = hidden_command(exe).arg("--version").output()?;
    if !out.status.success() {
        return Err(MaintError::ExternalCommand {
            cmd: format!("{} --version", exe.display()),
            exit_code: out.status.code().unwrap_or(1),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        }
        .into());
    }
    let txt = String::from_utf8_lossy(&out.stdout);
    let token = txt.split_whitespace().last().unwrap_or("");
    maint_core::SemVer3::parse_strict(token).map_err(|e| {
        anyhow::anyhow!(
            "invalid --version output from {}: {:?} ({e})",
            exe.display(),
            txt.trim()
        )
    })
}

pub(crate) fn detect_target_toolchain() -> &'static str {
    if cfg!(target_env = "msvc") {
        "stable-x86_64-pc-windows-msvc"
    } else {
        "stable-x86_64-pc-windows-gnu"
    }
}

#[derive(Serialize)]
struct BuildManifestSemVer {
    major: u64,
    minor: u64,
    patch: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BuildManifest {
    schema: u32,
    version: String,
    semver: BuildManifestSemVer,
    built_at: String,
    git_commit: String,
    toolchain: &'static str,
    zero_test: bool,
    files: BTreeMap<String, serde_json::Value>,
}

pub(crate) fn build_manifest_value(
    version: maint_core::SemVer3,
    repo_root: Option<&Path>,
    manifest_files: BTreeMap<String, serde_json::Value>,
) -> serde_json::Value {
    serde_json::to_value(BuildManifest {
        schema: 3,
        version: version.to_string(),
        semver: BuildManifestSemVer {
            major: version.major,
            minor: version.minor,
            patch: version.patch,
        },
        built_at: maint_core::now_iso_utc(),
        git_commit: resolve_git_short_rev(repo_root),
        toolchain: detect_target_toolchain(),
        zero_test: true,
        files: manifest_files,
    })
    .unwrap_or(serde_json::Value::Null)
}

fn check_no_pdbs_in(dir: &Path, allow_cargo_scratch: bool) -> anyhow::Result<()> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(());
    };
    let is_cargo_profile =
        allow_cargo_scratch && (dir.join("deps").is_dir() || dir.join(".cargo-lock").is_file());
    for ent in rd.flatten() {
        let p = ent.path();
        if ent.file_type().is_ok_and(|t| t.is_dir()) {
            let name_low = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if is_cargo_profile
                && matches!(
                    name_low.as_str(),
                    "build" | "deps" | "incremental" | ".fingerprint" | "examples"
                )
            {
                continue;
            }
            check_no_pdbs_in(&p, false)?;
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("pdb"))
        {
            return Err(MaintError::InvalidConfig(format!(
                "refusing deployment containing .pdb symbol file: {}",
                p.display()
            ))
            .into());
        }
    }
    Ok(())
}

fn detect_resident_daemons(target_home: &Path, pol: &maint_core::config::Policy) -> bool {
    discover_resident_daemons(target_home, pol).any_alive()
}

fn binaries_differ_from_target(stage_shas: &BTreeMap<String, String>, target_home: &Path) -> bool {
    let bin_dir = target_home.join(catalog::REL_BIN_DIR);
    for b in catalog::CORE_BINARIES {
        let tb = bin_dir.join(b);
        if !tb.is_file() {
            return true;
        }
        let Ok((target_sha, _)) = sha256_hex_file(&tb) else {
            return true;
        };
        if stage_shas.get(*b) != Some(&target_sha) {
            return true;
        }
    }
    false
}

fn is_dir_writable_probe(dir: &Path) -> bool {
    let probe_dir = if dir.join(catalog::REL_BIN_DIR).is_dir() {
        dir.join(catalog::REL_BIN_DIR)
    } else if dir.join(catalog::REL_CONFIG_DIR).is_dir() {
        dir.join(catalog::REL_CONFIG_DIR)
    } else if dir.is_dir() {
        dir.to_path_buf()
    } else {
        return true;
    };
    let probe = probe_dir.join(format!(".maint_write_probe_{}.tmp", std::process::id()));
    let ok = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe)
        .is_ok();
    let _ = fs::remove_file(&probe);
    ok
}

fn run_verify_prod_out_of_process(
    deployed_maint: &Path,
    target_home: &Path,
    out_dir_override: Option<&Path>,
    expect_daemons: bool,
    expect_network_proxy: bool,
    allow_legacy_shims: bool,
) -> anyhow::Result<VerifyProdReport> {
    if deployed_maint.is_file() {
        let mut cmd = hidden_command(deployed_maint);
        cmd.arg("--home").arg(target_home);
        if let Some(od) = out_dir_override {
            cmd.arg("--out-dir").arg(od);
        }
        cmd.arg("verify-prod");
        if expect_daemons {
            cmd.arg("--expect-daemons");
        }
        if expect_network_proxy {
            cmd.arg("--expect-network-proxy");
        }
        if allow_legacy_shims {
            cmd.arg("--allow-legacy-shims");
        }
        cmd.args(["--format", "json"]);
        if let Ok(out) = cmd.output() {
            if let Ok(rep) = serde_json::from_slice::<VerifyProdReport>(&out.stdout) {
                if !rep.home.trim().is_empty() {
                    return Ok(rep);
                }
            }
            let mut fallback = run_verify_prod(&VerifyProdOpts {
                main_dir: target_home.to_path_buf(),
                out_dir_override: out_dir_override.map(Path::to_path_buf),
                expect_daemons,
                expect_network_proxy,
                allow_legacy_shims,
            })?;
            if fallback.ok && !out.status.success() {
                fallback.ok = false;
                fallback.errors.push(format!(
                    "deployed verify-prod exited {:?} without valid JSON report",
                    out.status.code()
                ));
            }
            return Ok(fallback);
        }
    }
    run_verify_prod(&VerifyProdOpts {
        main_dir: target_home.to_path_buf(),
        out_dir_override: out_dir_override.map(Path::to_path_buf),
        expect_daemons,
        expect_network_proxy,
        allow_legacy_shims,
    })
}

fn collect_backup_sync_pairs(
    backup_root: &Path,
    cur_dir: &Path,
    target_home: &Path,
    out: &mut Vec<SyncPair>,
) -> anyhow::Result<()> {
    for ent in fs::read_dir(cur_dir)? {
        let ent = ent?;
        let p = ent.path();
        if ent.file_type()?.is_dir() {
            collect_backup_sync_pairs(backup_root, &p, target_home, out)?;
        } else if p.is_file() {
            if let Ok(rel) = p.strip_prefix(backup_root) {
                out.push(SyncPair {
                    src: p.display().to_string(),
                    dst: target_home.join(rel).display().to_string(),
                });
            }
        }
    }
    Ok(())
}

fn record_deploy_audit(target_home: &Path, out_dir_override: Option<&Path>, row: &Value) {
    let eff_out_dir = resolve_out_dir_from_home(target_home, out_dir_override);
    let audit_path = eff_out_dir.join(catalog::REL_DEPLOY_AUDIT_LOG);
    let _ = maint_core::RollingStore::<Value>::new(&audit_path, 500)
        .with_compaction_slack(64)
        .append_capped(row);
}

/// Restore the last-good deployment snapshot from `<target_home>\.deploy-backup\last-good`.
pub(crate) fn run_deploy_rollback(
    target_home: &Path,
    out_dir_override: Option<&Path>,
    dry_run: bool,
) -> anyhow::Result<DeployReport> {
    let last_good_dir = target_home.join(catalog::REL_LAST_GOOD_BACKUP);
    let backup_maint = last_good_dir.join(catalog::REL_BIN_DIR).join("maint.exe");
    if !backup_maint.is_file() {
        return Err(MaintError::InvalidConfig(format!(
            "no rollback snapshot found under {}",
            last_good_dir.display()
        ))
        .into());
    }
    let mut sync_pairs = Vec::new();
    collect_backup_sync_pairs(&last_good_dir, &last_good_dir, target_home, &mut sync_pairs)?;
    if sync_pairs.is_empty() {
        return Err(MaintError::InvalidConfig(format!(
            "rollback snapshot under {} is empty",
            last_good_dir.display()
        ))
        .into());
    }

    let stamp = Utc::now().format("%Y%m%d-%H%M%SZ").to_string();
    let op_id = format!("rollback-{stamp}");
    let pol_cfg = maint_core::global_policy_pool()
        .snapshot_for(target_home)
        .map(|s| s.policy)
        .unwrap_or_default();
    let has_resident_daemons = detect_resident_daemons(target_home, &pol_cfg);
    let plan = UacPlan {
        schema: 2,
        op_id: op_id.clone(),
        main_dir: target_home.display().to_string(),
        out_dir_override: out_dir_override.map(|p| p.display().to_string()),
        restart_daemons: has_resident_daemons,
        notify_hot_reload: false,
        backup_dir: None,
        sync_pairs,
        ..Default::default()
    };

    if dry_run {
        return Ok(DeployReport {
            ok: true,
            dry_run: true,
            target_home: target_home.display().to_string(),
            source_bin_dir: last_good_dir
                .join(catalog::REL_BIN_DIR)
                .display()
                .to_string(),
            hot_reloaded: false,
            rolled_back: true,
            plan,
            uac: None,
            verify: None,
            warnings: Vec::new(),
        });
    }

    let plan_path = std::env::temp_dir().join(format!("maint_uac_rollback_{stamp}.json"));
    write_atomic_utf8(
        &plan_path,
        &format!("{}\n", serde_json::to_string_pretty(&plan)?),
    )?;
    let needs_uac = plan.restart_daemons || !is_dir_writable_probe(target_home);
    let timeout_sec = pol_cfg.deploy_pipeline.resolved_uac_timeout_sec();
    let shadow_hint = pol_cfg
        .deploy_pipeline
        .use_shadow_uac_worker
        .then_some(backup_maint.as_path());
    let uac_res = if needs_uac {
        launch_uac_batch_with_worker(&plan_path, timeout_sec, shadow_hint)
    } else {
        execute_uac_plan_inner(&plan_path)
    };
    let _ = fs::remove_file(&plan_path);
    let _ = fs::remove_file(plan_path.with_extension("done"));
    let uac = uac_res?;
    if !uac.ok {
        return Err(MaintError::ExternalCommand {
            cmd: "uac-batch(rollback)".to_owned(),
            exit_code: 1,
            stderr: uac.errors.join("; "),
        }
        .into());
    }

    let deployed_maint = target_home.join(catalog::REL_BIN_DIR).join("maint.exe");
    let pol_after = maint_core::global_policy_pool()
        .force_reload(target_home)
        .map(|s| s.policy)
        .unwrap_or_default();
    let verify = run_verify_prod_out_of_process(
        &deployed_maint,
        target_home,
        out_dir_override,
        has_resident_daemons,
        has_resident_daemons && pol_after.network_profile.enabled,
        !pol_after.deploy_pipeline.cleanup_legacy_shims_default,
    )?;

    let restored_ver = read_json_no_bom::<Value>(&target_home.join(catalog::REL_BUILD_MANIFEST))
        .ok()
        .and_then(|v| {
            v.get("version")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        });
    record_deploy_audit(
        target_home,
        out_dir_override,
        &json!({
            "schema": 1,
            "ts": maint_core::now_iso_utc(),
            "opId": op_id,
            "action": "rollback",
            "restoredVersion": restored_ver,
            "targetHome": target_home.display().to_string(),
            "verifyOk": verify.ok,
            "verifyAsserts": verify.asserts,
            "verifyErrors": verify.errors,
        }),
    );

    Ok(DeployReport {
        ok: verify.ok,
        dry_run: false,
        target_home: target_home.display().to_string(),
        source_bin_dir: last_good_dir
            .join(catalog::REL_BIN_DIR)
            .display()
            .to_string(),
        hot_reloaded: false,
        rolled_back: true,
        plan,
        uac: Some(uac),
        verify: Some(verify),
        warnings: Vec::new(),
    })
}

/// Native single-bundle zero-test, zero-debug deployer replacing `deploy-prod.ps1`.
pub(crate) fn run_deploy(opts: &DeployOpts) -> anyhow::Result<DeployReport> {
    if opts.rollback {
        return run_deploy_rollback(
            &opts.target_home,
            opts.out_dir_override.as_deref(),
            opts.dry_run,
        );
    }
    let os_ready = maint_win32::query_os_readiness_telemetry();
    let (deploy_warnings, _) =
        evaluate_pending_reboot_guard(os_ready.pending_reboot, false, opts.ignore_pending_reboot);

    let cur_exe = std::env::current_exe()?;
    let source_bin_dir = opts
        .source_bin_dir
        .clone()
        .or_else(|| cur_exe.parent().map(Path::to_path_buf))
        .ok_or_else(|| anyhow::anyhow!("cannot resolve source binary directory"))?;
    if !source_bin_dir.is_dir() {
        return Err(MaintError::InvalidConfig(format!(
            "missing source binary directory: {}",
            source_bin_dir.display()
        ))
        .into());
    }

    let pol_cfg = maint_core::global_policy_pool()
        .snapshot_for(&opts.target_home)
        .map(|s| s.policy)
        .unwrap_or_default();
    let cleanup_legacy =
        opts.cleanup_legacy_shims || pol_cfg.deploy_pipeline.cleanup_legacy_shims_default;

    let bins = catalog::CORE_BINARIES;
    check_no_pdbs_in(&source_bin_dir, true)?;

    let src_maint = source_bin_dir.join(catalog::BIN_MAINT_EXE);
    let help_out = hidden_command(&src_maint).arg("--help").output()?;
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    if contains_self_test(&help_txt) {
        return Err(MaintError::InvalidConfig(
            "refusing release maint.exe exposing self-test route".to_owned(),
        )
        .into());
    }

    let stage_td = TempSandboxDir::create(catalog::TEMP_STAGE_PREFIX)?;
    let stage_dir = stage_td.path();
    let stage_bin = stage_dir.join(catalog::REL_BIN_DIR);
    let stage_cfg = stage_dir.join(catalog::REL_CONFIG_DIR);
    let stage_doc = stage_dir.join(catalog::REL_DOCS_DIR);
    let stage_lib = stage_dir.join(catalog::REL_LIB_DIR);
    let stage_releases = stage_dir.join(catalog::REL_RELEASES_DIR);
    fs::create_dir_all(&stage_bin)?;
    fs::create_dir_all(&stage_cfg)?;
    fs::create_dir_all(&stage_doc)?;
    fs::create_dir_all(&stage_releases)?;

    struct StagedBinaryArtifact<'a> {
        name: &'a str,
        ver: SemVer3,
        sha256: String,
        bytes: u64,
        stage_path: PathBuf,
    }

    // Parallel PE32+ verification, version probing, staging copy, and SHA-256 computation.
    let bin_results: Vec<anyhow::Result<StagedBinaryArtifact<'_>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = bins
            .iter()
            .map(|&b| {
                let sdir = &source_bin_dir;
                let sbin = &stage_bin;
                scope.spawn(move || -> anyhow::Result<StagedBinaryArtifact<'_>> {
                    let bp = sdir.join(b);
                    if !bp.is_file() {
                        return Err(MaintError::InvalidConfig(format!(
                            "missing release binary: {}",
                            bp.display()
                        ))
                        .into());
                    }
                    let _ = maint_win32::verify_stripped_pe32_plus(&bp)?;
                    let ver = probe_binary_version(&bp)?;
                    let dst_stage = sbin.join(b);
                    fs::copy(&bp, &dst_stage)?;
                    let (sha256, bytes) = sha256_hex_file(&dst_stage)?;
                    Ok(StagedBinaryArtifact {
                        name: b,
                        ver,
                        sha256,
                        bytes,
                        stage_path: dst_stage,
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .map_err(|_| anyhow::anyhow!("binary staging worker panicked"))?
            })
            .collect()
    });

    let mut staged_bins = Vec::with_capacity(bins.len());
    for res in bin_results {
        staged_bins.push(res?);
    }
    let maint_ver = staged_bins
        .first()
        .map(|x| x.ver)
        .ok_or_else(|| anyhow::anyhow!("no staged binaries resolved"))?;
    for art in &staged_bins {
        if art.ver != maint_ver {
            return Err(MaintError::InvalidConfig(format!(
                "version mismatch across staged release binaries: maint.exe is {maint_ver}, {} is {}",
                art.name, art.ver
            ))
            .into());
        }
    }

    if opts.run_bench {
        #[cfg(feature = "dev-ops")]
        {
            let rep = run_bench_gate(&BenchGateOpts {
                record: false,
                exe_path: Some(src_maint.clone()),
                live_home: opts.target_home.clone(),
                baseline_path: None,
                sandbox_only: true,
                include_live_host_readonly: false,
                skip_micro: true,
                strict_baseline: false,
                iterations: pol_cfg
                    .deploy_pipeline
                    .sandbox_verify_bench_iterations
                    .max(1),
                out_json: None,
                out_md: None,
            })?;
            if !rep.ok {
                return Err(MaintError::ExternalCommand {
                    cmd: "bench(pre-deploy-sandbox)".to_owned(),
                    exit_code: 1,
                    stderr: format!("failures={}", rep.fail_count),
                }
                .into());
            }
        }
        #[cfg(not(feature = "dev-ops"))]
        return Err(MaintError::InvalidConfig(
            "deploy --run-bench requires maint-dev (--features dev-ops)".to_owned(),
        )
        .into());
    }

    let stamp = Utc::now().format("%Y%m%d-%H%M%SZ").to_string();
    let op_id = format!("deploy-{stamp}");
    let prev_deployed_version =
        read_json_no_bom::<Value>(&opts.target_home.join(catalog::REL_BUILD_MANIFEST))
            .ok()
            .and_then(|v| {
                v.get("version")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            });

    let mut manifest_files: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut artifact_sha256s: BTreeMap<String, String> = BTreeMap::new();
    let mut sync_pairs: Vec<SyncPair> = Vec::new();
    for art in staged_bins {
        artifact_sha256s.insert(art.name.to_owned(), art.sha256.clone());
        manifest_files.insert(
            art.name.to_owned(),
            serde_json::json!({ "sha256": art.sha256, "bytes": art.bytes }),
        );
        sync_pairs.push(SyncPair {
            src: art.stage_path.display().to_string(),
            dst: opts
                .target_home
                .join(catalog::REL_BIN_DIR)
                .join(art.name)
                .display()
                .to_string(),
        });
    }

    let repo_root = find_repo_root_near(&source_bin_dir);
    let manifest_val = build_manifest_value(maint_ver, repo_root.as_deref(), manifest_files);
    let manifest_stage = stage_bin.join("maint-build-manifest.json");
    write_atomic_utf8(
        &manifest_stage,
        &format!("{}\n", serde_json::to_string_pretty(&manifest_val)?),
    )?;
    sync_pairs.push(SyncPair {
        src: manifest_stage.display().to_string(),
        dst: opts
            .target_home
            .join(catalog::REL_BUILD_MANIFEST)
            .display()
            .to_string(),
    });

    if let Some(ref root) = repo_root {
        let overlay_has_readme = opts
            .site_overlay_dir
            .as_ref()
            .is_some_and(|d| d.join("README.md").is_file());
        if !overlay_has_readme && !opts.target_home.join("README.md").is_file() {
            let readme_stage = stage_dir.join("README.md");
            let stub_readme = "# Maint Runtime Home\n\nManaged by `bin\\maint.exe`, `bin\\maintd-user.exe`, and `bin\\maintd-sys.exe`.\n\n- Telemetry & schema contract: [docs/agent-telemetry-contract.md](docs/agent-telemetry-contract.md)\n- Configuration: `config\\policy.json` (machine-agnostic) + `config\\policy.local.json` (site overrides)\n";
            write_atomic_utf8(&readme_stage, stub_readme)?;
            sync_pairs.push(SyncPair {
                src: readme_stage.display().to_string(),
                dst: opts.target_home.join("README.md").display().to_string(),
            });
        }
        let doc_src = root.join(r"docs\agent-telemetry-contract.md");
        if doc_src.is_file() {
            let doc_stage = stage_doc.join("agent-telemetry-contract.md");
            let raw_doc = read_utf8_no_bom(&doc_src)?;
            let target_doc_dir = opts.target_home.join(catalog::DIR_DOCS);
            let sanitized_doc = rewrite_unresolvable_doc_links_for_doc(
                &raw_doc,
                &[&stage_doc, stage_dir, &target_doc_dir, &opts.target_home],
                &[catalog::FILE_CONTRACT_DOC],
            );
            write_atomic_utf8(&doc_stage, &sanitized_doc)?;
            sync_pairs.push(SyncPair {
                src: doc_stage.display().to_string(),
                dst: opts
                    .target_home
                    .join(r"docs\agent-telemetry-contract.md")
                    .display()
                    .to_string(),
            });
        }
    }
    let changelog_src = repo_root
        .as_ref()
        .map(|r| r.join("CHANGELOG.md"))
        .filter(|p| p.is_file())
        .or_else(|| {
            source_bin_dir
                .parent()
                .map(|p| p.join("CHANGELOG.md"))
                .filter(|p| p.is_file())
        });
    if let Some(ref cl_src) = changelog_src {
        if let Ok(raw_cl) = read_utf8_no_bom(cl_src) {
            let sanitized = rewrite_unresolvable_doc_links_for_prod(&raw_cl, stage_dir);
            let cl_stage = stage_dir.join("CHANGELOG.md");
            write_atomic_utf8(&cl_stage, &sanitized)?;
            sync_pairs.push(SyncPair {
                src: cl_stage.display().to_string(),
                dst: opts.target_home.join("CHANGELOG.md").display().to_string(),
            });
        }
    }

    let dossier_rel_name = format!("v{maint_ver}.md");
    let dossier_manifest_name = format!("v{maint_ver}.manifest.json");
    let (src_dossier_md, src_dossier_json) =
        find_dossier_sources(repo_root.as_deref(), &source_bin_dir, maint_ver);
    let raw_dossier_md = if let Some(ref md_p) = src_dossier_md {
        read_utf8_no_bom(md_p).ok()
    } else {
        None
    }
    .unwrap_or_else(|| {
        let cl_fallback = changelog_src
            .as_ref()
            .and_then(|p| read_utf8_no_bom(p).ok())
            .and_then(|s| extract_version_section(&s, maint_ver))
            .unwrap_or_else(|| format!("## [{maint_ver}]\n\n- Deployed from binary stage.\n"));
        let mut s = format!(
            "# Release v{maint_ver}\n\n- Source Commit: `{}`\n- Toolchain: `{}`\n\n{}\n",
            manifest_val
                .get("gitCommit")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
            detect_target_toolchain(),
            cl_fallback
        );
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s
    });
    let sanitized_dossier = rewrite_unresolvable_doc_links_for_prod(&raw_dossier_md, stage_dir);
    let stage_dossier_md = stage_releases.join(&dossier_rel_name);
    write_atomic_utf8(&stage_dossier_md, &sanitized_dossier)?;
    sync_pairs.push(SyncPair {
        src: stage_dossier_md.display().to_string(),
        dst: opts
            .target_home
            .join("releases")
            .join(&dossier_rel_name)
            .display()
            .to_string(),
    });

    let stage_dossier_json = stage_releases.join(&dossier_manifest_name);
    if let Some(ref js_p) = src_dossier_json {
        fs::copy(js_p, &stage_dossier_json)?;
    } else {
        write_atomic_utf8(
            &stage_dossier_json,
            &format!("{}\n", serde_json::to_string_pretty(&manifest_val)?),
        )?;
    }
    sync_pairs.push(SyncPair {
        src: stage_dossier_json.display().to_string(),
        dst: opts
            .target_home
            .join("releases")
            .join(&dossier_manifest_name)
            .display()
            .to_string(),
    });
    if let Some(ref root) = repo_root {
        let target_has_bridge = opts.target_home.join(catalog::REL_DEVMEM_BRIDGE).is_file();
        if opts.include_devmem_bridge || target_has_bridge {
            let bridge_src = root.join(catalog::REL_OPTIONAL_DEVMEM_BRIDGE);
            if bridge_src.is_file() {
                fs::create_dir_all(&stage_lib)?;
                let bridge_stage = stage_lib.join(catalog::FILE_DEVMEM_BRIDGE_PY);
                fs::copy(&bridge_src, &bridge_stage)?;
                sync_pairs.push(SyncPair {
                    src: bridge_stage.display().to_string(),
                    dst: opts
                        .target_home
                        .join(catalog::REL_DEVMEM_BRIDGE)
                        .display()
                        .to_string(),
                });
            }
        }
    }

    if !opts.target_home.join(catalog::REL_POLICY_JSON).is_file() {
        let mut cap = probe_capabilities(Some(stage_dir), opts.out_dir_override.as_deref());
        cap.maint_home = opts.target_home.display().to_string();
        if cap.out_dir.trim().is_empty() {
            cap.out_dir = maint_core::config::DEFAULT_OUT_DIR.to_owned();
        }
        let _ = init_maint_home(stage_dir, &cap, true)?;
        for cfg_name in catalog::CORE_CONFIG_FILES {
            sync_pairs.push(SyncPair {
                src: stage_cfg.join(cfg_name).display().to_string(),
                dst: opts
                    .target_home
                    .join(catalog::REL_CONFIG_DIR)
                    .join(cfg_name)
                    .display()
                    .to_string(),
            });
        }
        let overlay_has_local = opts
            .site_overlay_dir
            .as_ref()
            .is_some_and(|d| d.join("policy.local.json").is_file());
        if !overlay_has_local && stage_cfg.join("policy.local.json").is_file() {
            sync_pairs.push(SyncPair {
                src: stage_cfg.join("policy.local.json").display().to_string(),
                dst: opts
                    .target_home
                    .join(catalog::REL_POLICY_LOCAL_JSON)
                    .display()
                    .to_string(),
            });
        }
    }

    if let Some(ref ov_dir) = opts.site_overlay_dir {
        if ov_dir.is_dir() {
            for ov_name in catalog::SITE_OVERLAY_FILES {
                let src_p = ov_dir.join(ov_name);
                if src_p.is_file() {
                    let dst_rel = if ov_name.ends_with(".json") {
                        format!("{}\\{ov_name}", catalog::REL_CONFIG_DIR)
                    } else {
                        (*ov_name).to_owned()
                    };
                    sync_pairs.push(SyncPair {
                        src: src_p.display().to_string(),
                        dst: opts.target_home.join(dst_rel).display().to_string(),
                    });
                }
            }
        }
    }

    if opts.with_statistics || opts.without_statistics {
        let enable_stats = opts.with_statistics && !opts.without_statistics;
        let target_local = opts.target_home.join(catalog::REL_POLICY_LOCAL_JSON);
        let stage_local = stage_cfg.join("policy.local.json");
        let mut base_ov = if stage_local.is_file() {
            read_json_no_bom(&stage_local).unwrap_or_else(|_| json!({}))
        } else if target_local.is_file() {
            read_json_no_bom(&target_local).unwrap_or_else(|_| json!({}))
        } else {
            json!({})
        };
        maint_core::config::merge_json_overlay(
            &mut base_ov,
            json!({
                "telemetry_digest": {
                    "enabled": enable_stats,
                    "scheduled_weekly_digest": enable_stats,
                }
            }),
        );
        fs::create_dir_all(&stage_cfg)?;
        write_atomic_utf8(
            &stage_local,
            &format!("{}\n", serde_json::to_string_pretty(&base_ov)?),
        )?;
        let dst_local = target_local.display().to_string();
        if !sync_pairs
            .iter()
            .any(|p| p.dst.eq_ignore_ascii_case(&dst_local))
        {
            sync_pairs.push(SyncPair {
                src: stage_local.display().to_string(),
                dst: dst_local,
            });
        }
    }

    let mut remove_dirs = Vec::new();
    if opts.target_home.join("tests").is_dir() {
        remove_dirs.push("tests".to_owned());
    }
    let mut remove_files = Vec::new();
    if let Ok(rd) = fs::read_dir(opts.target_home.join(catalog::REL_BIN_DIR)) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            let low = name.to_ascii_lowercase();
            if low.ends_with(".old-sync") || low.ends_with(".tmp-sync") {
                remove_files.push(format!("{}\\{name}", catalog::REL_BIN_DIR));
            }
        }
    }
    if cleanup_legacy {
        let shim = "Invoke-Audit.ps1";
        if opts.target_home.join(shim).is_file() {
            remove_files.push(shim.to_owned());
        }
        let dir = "actions";
        if opts.target_home.join(dir).is_dir() {
            remove_dirs.push(dir.to_owned());
        }
    }

    let has_resident_daemons = detect_resident_daemons(&opts.target_home, &pol_cfg);
    let binaries_changed = binaries_differ_from_target(&artifact_sha256s, &opts.target_home);
    let need_restart = has_resident_daemons
        && (binaries_changed
            || opts.force_restart_daemons
            || !pol_cfg.deploy_pipeline.skip_daemon_restart_on_config_only);
    let notify_hot_reload = has_resident_daemons && !need_restart;
    let mut git_commits = Vec::new();
    if opts.target_home.join(".git").exists() {
        if let Some(ref msg) = opts.git_commit_msg {
            if !msg.trim().is_empty() {
                git_commits.push(GitCommitSpec {
                    repo_dir: opts.target_home.display().to_string(),
                    message: msg.clone(),
                    add_all: true,
                });
            }
        }
    }

    let source_git_commit = manifest_val
        .get("gitCommit")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let ledger_entry = DeploymentLedgerEntry {
        schema: 1,
        deployed_at_utc: maint_core::now_iso_utc(),
        op_id: op_id.clone(),
        previous_deployed_version: prev_deployed_version.clone(),
        version: maint_ver.to_string(),
        source_git_commit,
        git_tag: format!("v{maint_ver}"),
        toolchain: detect_target_toolchain().to_owned(),
        target_home: opts.target_home.display().to_string(),
        restart_daemons: need_restart,
        artifact_sha256s,
        dossier_file: dossier_rel_name,
    };
    let existing_ledger = read_utf8_no_bom(&opts.target_home.join(catalog::REL_DEPLOYMENT_LEDGER))
        .unwrap_or_default();
    let next_ledger = append_deployment_ledger_jsonl(&existing_ledger, &ledger_entry)?;
    let parsed_entries = parse_deployment_ledger(&next_ledger)?;
    let index_md = render_deployments_index_markdown(&parsed_entries);

    let stage_ledger = stage_releases.join("deployments.jsonl");
    let stage_index = stage_releases.join("README.md");
    write_atomic_utf8(&stage_ledger, &next_ledger)?;
    write_atomic_utf8(&stage_index, &index_md)?;
    sync_pairs.push(SyncPair {
        src: stage_ledger.display().to_string(),
        dst: opts
            .target_home
            .join(catalog::REL_DEPLOYMENT_LEDGER)
            .display()
            .to_string(),
    });
    sync_pairs.push(SyncPair {
        src: stage_index.display().to_string(),
        dst: opts
            .target_home
            .join(r"releases\README.md")
            .display()
            .to_string(),
    });

    let backup_dir_opt = if opts.target_home.join(catalog::REL_BIN_DIR).is_dir()
        && pol_cfg.deploy_pipeline.resolved_rollback_keep_generations() > 0
    {
        Some(
            opts.target_home
                .join(catalog::REL_LAST_GOOD_BACKUP)
                .display()
                .to_string(),
        )
    } else {
        None
    };

    let plan = UacPlan {
        schema: 2,
        op_id: op_id.clone(),
        main_dir: opts.target_home.display().to_string(),
        out_dir_override: opts
            .out_dir_override
            .as_ref()
            .map(|p| p.display().to_string()),
        optimize_dev_drive_defender: opts.optimize_dev_drive_defender,
        restart_daemons: need_restart,
        notify_hot_reload,
        backup_dir: backup_dir_opt,
        install_tasks: opts.install_tasks,
        install_elevated_tasks: opts.include_elevated_tasks,
        install_digest_task: opts.with_statistics && !opts.without_statistics,
        sync_pairs,
        remove_files,
        remove_dirs,
        git_commits,
        ..Default::default()
    };

    if opts.dry_run {
        return Ok(DeployReport {
            ok: true,
            dry_run: true,
            target_home: opts.target_home.display().to_string(),
            source_bin_dir: source_bin_dir.display().to_string(),
            hot_reloaded: notify_hot_reload,
            rolled_back: false,
            plan,
            uac: None,
            verify: None,
            warnings: deploy_warnings,
        });
    }

    let plan_path = std::env::temp_dir().join(format!("maint_uac_deploy_{stamp}.json"));
    write_atomic_utf8(
        &plan_path,
        &format!("{}\n", serde_json::to_string_pretty(&plan)?),
    )?;

    let needs_uac = plan.restart_daemons
        || plan.optimize_dev_drive_defender
        || !plan.git_commits.is_empty()
        || (plan.install_tasks && plan.install_elevated_tasks)
        || !is_dir_writable_probe(&opts.target_home);
    let timeout_sec = pol_cfg.deploy_pipeline.resolved_uac_timeout_sec();
    let shadow_hint = pol_cfg
        .deploy_pipeline
        .use_shadow_uac_worker
        .then_some(src_maint.as_path());
    let uac_res = if needs_uac {
        launch_uac_batch_with_worker(&plan_path, timeout_sec, shadow_hint)
    } else {
        execute_uac_plan_inner(&plan_path)
    };
    let _ = fs::remove_file(&plan_path);
    let _ = fs::remove_file(plan_path.with_extension("done"));
    let uac = uac_res?;
    if !uac.ok {
        return Err(MaintError::ExternalCommand {
            cmd: "uac-batch(deploy)".to_owned(),
            exit_code: 1,
            stderr: uac.errors.join("; "),
        }
        .into());
    }

    if cleanup_legacy {
        let shim_dir = opts
            .out_dir_override
            .clone()
            .unwrap_or_else(|| PathBuf::from(expand_env_vars(maint_core::config::DEFAULT_OUT_DIR)));
        let local_shim = shim_dir.join("Invoke-AutoGc.ps1");
        if local_shim.is_file() {
            let _ = fs::remove_file(&local_shim);
        }
    }

    let deployed_maint = opts
        .target_home
        .join(catalog::REL_BIN_DIR)
        .join("maint.exe");
    match hidden_command(&deployed_maint)
        .args(["--home"])
        .arg(&opts.target_home)
        .args(["schema", "audit"])
        .output()
    {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            return Err(maint_core::error::MaintError::ExternalCommand {
                cmd: format!("{} schema audit", deployed_maint.display()),
                exit_code: o.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&o.stderr).trim().to_owned(),
            }
            .into());
        }
        Err(e) => {
            return Err(maint_core::error::MaintError::Io(e).into());
        }
    }

    let pol_after = maint_core::global_policy_pool()
        .force_reload(&opts.target_home)
        .map(|s| s.policy)
        .unwrap_or_default();
    let verify = run_verify_prod_out_of_process(
        &deployed_maint,
        &opts.target_home,
        opts.out_dir_override.as_deref(),
        has_resident_daemons,
        has_resident_daemons && pol_after.network_profile.enabled,
        !cleanup_legacy,
    )?;

    let mut rolled_back = false;
    if !verify.ok
        && !opts.no_auto_rollback
        && pol_after.deploy_pipeline.auto_rollback_on_verify_fail
        && opts
            .target_home
            .join(catalog::REL_LAST_GOOD_BACKUP)
            .join(catalog::REL_BIN_DIR)
            .join("maint.exe")
            .is_file()
        && run_deploy_rollback(&opts.target_home, opts.out_dir_override.as_deref(), false).is_ok()
    {
        rolled_back = true;
    }

    record_deploy_audit(
        &opts.target_home,
        opts.out_dir_override.as_deref(),
        &json!({
            "schema": 1,
            "ts": maint_core::now_iso_utc(),
            "opId": op_id,
            "action": if notify_hot_reload { "l1_hot_reload" } else { "l2_deploy" },
            "version": maint_ver.to_string(),
            "previousDeployedVersion": prev_deployed_version,
            "targetHome": opts.target_home.display().to_string(),
            "hotReloaded": notify_hot_reload,
            "rolledBack": rolled_back,
            "verifyOk": verify.ok,
            "verifyAsserts": verify.asserts,
            "verifyErrors": verify.errors,
        }),
    );

    Ok(DeployReport {
        ok: verify.ok,
        dry_run: false,
        target_home: opts.target_home.display().to_string(),
        source_bin_dir: source_bin_dir.display().to_string(),
        hot_reloaded: notify_hot_reload,
        rolled_back,
        plan,
        uac: Some(uac),
        verify: Some(verify),
        warnings: deploy_warnings,
    })
}

/// Read deployment ledger rows from `<main_dir>\releases\deployments.jsonl` or fallback workspace dossiers.
pub(crate) fn run_releases_list(main_dir: &Path, out_dir: &Path) -> anyhow::Result<Value> {
    let ledger_p = main_dir.join(catalog::REL_DEPLOYMENT_LEDGER);
    let entries = if ledger_p.is_file() {
        let raw = read_utf8_no_bom(&ledger_p)?;
        parse_deployment_ledger(&raw)?
    } else {
        Vec::new()
    };

    let audit_rows: Vec<Value> =
        maint_core::read_tail_lines(&out_dir.join(catalog::REL_DEPLOY_AUDIT_LOG), 16)
            .into_iter()
            .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
            .collect();

    let mut workspace_dossiers = Vec::new();
    if let Ok(root) = resolve_repo_root() {
        let dir = root.join("docs").join("releases");
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().is_some_and(|e| e == "md") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        if let Ok(v) = SemVer3::parse_cli(stem) {
                            workspace_dossiers.push((v, stem.to_owned()));
                        }
                    }
                }
            }
        }
    }
    workspace_dossiers.sort_by_key(|a| std::cmp::Reverse(a.0));

    let cur_manifest =
        read_json_no_bom::<Value>(&main_dir.join(r"bin\maint-build-manifest.json")).ok();
    Ok(json!({
        "ok": true,
        "maintHome": main_dir.display().to_string(),
        "ledgerPath": ledger_p.display().to_string(),
        "ledgerPresent": ledger_p.is_file(),
        "currentDeployed": cur_manifest,
        "deploymentsCount": entries.len(),
        "deployments": entries,
        "recentVerifyAudit": audit_rows.into_iter().rev().take(10).collect::<Vec<_>>(),
        "workspaceDossiers": workspace_dossiers.into_iter().map(|(_, s)| s).collect::<Vec<_>>(),
    }))
}

/// Inspect a specific deployed or workspace release dossier (`releases\vX.Y.Z.md` -> `docs/releases/vX.Y.Z.md`).
pub(crate) fn run_releases_show(
    main_dir: &Path,
    version_opt: Option<&str>,
) -> anyhow::Result<Value> {
    let ver = match version_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => SemVer3::parse_cli(v)?,
        None => {
            if let Ok(mv) =
                read_json_no_bom::<Value>(&main_dir.join(r"bin\maint-build-manifest.json"))
            {
                if let Some(vs) = mv.get("version").and_then(Value::as_str) {
                    SemVer3::parse_strict(vs)?
                } else {
                    SemVer3::parse_strict(env!("CARGO_PKG_VERSION"))?
                }
            } else {
                SemVer3::parse_strict(env!("CARGO_PKG_VERSION"))?
            }
        }
    };

    let prod_md = main_dir.join("releases").join(format!("v{ver}.md"));
    let prod_js = main_dir
        .join("releases")
        .join(format!("v{ver}.manifest.json"));
    if prod_md.is_file() {
        let md = read_utf8_no_bom(&prod_md)?;
        let mf = read_json_no_bom::<Value>(&prod_js).ok();
        return Ok(json!({
            "ok": true,
            "version": ver.to_string(),
            "source": "deployed_home",
            "path": prod_md.display().to_string(),
            "markdown": md,
            "manifest": mf,
        }));
    }

    if let Ok(root) = resolve_repo_root() {
        let ws_md = root
            .join("docs")
            .join("releases")
            .join(format!("v{ver}.md"));
        let ws_js = root
            .join("docs")
            .join("releases")
            .join(format!("release-manifest-v{ver}.json"));
        if ws_md.is_file() {
            let md = read_utf8_no_bom(&ws_md)?;
            let mf = read_json_no_bom::<Value>(&ws_js).ok();
            return Ok(json!({
                "ok": true,
                "version": ver.to_string(),
                "source": "workspace_docs",
                "path": ws_md.display().to_string(),
                "markdown": md,
                "manifest": mf,
            }));
        }
    }

    Err(maint_core::MaintError::InvalidConfig(format!(
        "release dossier for v{ver} not found under {}\\releases or workspace docs/releases",
        main_dir.display()
    ))
    .into())
}

pub(crate) fn find_dossier_sources(
    repo_root: Option<&Path>,
    source_bin_dir: &Path,
    ver: SemVer3,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let md_name = format!("v{ver}.md");
    let js_name = format!("release-manifest-v{ver}.json");
    let mut candidates = Vec::new();
    if let Some(root) = repo_root {
        candidates.push(root.join("docs").join("releases"));
    }
    if let Some(parent) = source_bin_dir.parent() {
        candidates.push(parent.join("docs").join("releases"));
        candidates.push(parent.join("releases"));
    }
    for dir in candidates {
        let md_p = dir.join(&md_name);
        if md_p.is_file() {
            let js_p = dir.join(&js_name);
            return (Some(md_p), js_p.is_file().then_some(js_p));
        }
    }
    (None, None)
}

pub(crate) fn resolve_repo_root() -> anyhow::Result<PathBuf> {
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(r) = find_repo_root_near(&cwd) {
            return Ok(r);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(r) = find_repo_root_near(&exe) {
            return Ok(r);
        }
    }
    Err(maint_core::MaintError::InvalidConfig(
        "cannot locate workspace Cargo.toml repository root".to_owned(),
    )
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binaries_differ_detects_matching_and_changed_files() -> anyhow::Result<()> {
        let td = TempSandboxDir::create("deploy_sha_diff")?;
        let bin_dir = td.path().join(catalog::REL_BIN_DIR);
        fs::create_dir_all(&bin_dir)?;
        let mut shas = BTreeMap::new();
        for b in catalog::CORE_BINARIES {
            let fp = bin_dir.join(b);
            write_atomic_utf8(&fp, &format!("payload-{b}"))?;
            let (sha, _) = sha256_hex_file(&fp)?;
            shas.insert((*b).to_owned(), sha);
        }
        anyhow::ensure!(!binaries_differ_from_target(&shas, td.path()));
        write_atomic_utf8(&bin_dir.join("maintd-user.exe"), "changed-payload")?;
        anyhow::ensure!(binaries_differ_from_target(&shas, td.path()));
        Ok(())
    }

    #[test]
    fn collect_backup_sync_pairs_maps_relative_files() -> anyhow::Result<()> {
        let td = TempSandboxDir::create("deploy_backup_pairs")?;
        let home = td.path().join("home");
        let last_good = home.join(catalog::REL_LAST_GOOD_BACKUP);
        fs::create_dir_all(last_good.join("bin"))?;
        fs::create_dir_all(last_good.join("config"))?;
        write_atomic_utf8(&last_good.join("bin").join("maint.exe"), "v1")?;
        write_atomic_utf8(&last_good.join("config").join("policy.json"), "{}")?;
        let mut pairs = Vec::new();
        collect_backup_sync_pairs(&last_good, &last_good, &home, &mut pairs)?;
        anyhow::ensure!(pairs.len() == 2);
        anyhow::ensure!(pairs
            .iter()
            .any(|p| p.dst == home.join("bin").join("maint.exe").display().to_string()));
        anyhow::ensure!(pairs.iter().any(|p| p.dst
            == home
                .join("config")
                .join("policy.json")
                .display()
                .to_string()));
        Ok(())
    }

    #[test]
    fn check_no_pdbs_ignores_cargo_build_scratch_and_blocks_stage_pdbs() -> anyhow::Result<()> {
        let td = TempSandboxDir::create("deploy_pdb_guard")?;
        let cargo_rel = td.path().join("target_release");
        fs::create_dir_all(cargo_rel.join("deps"))?;
        fs::create_dir_all(cargo_rel.join(r"build\anyhow\out"))?;
        write_atomic_utf8(
            &cargo_rel.join(r"build\anyhow\out\build_script_build.pdb"),
            "ok",
        )?;
        check_no_pdbs_in(&cargo_rel, true)?;

        write_atomic_utf8(&cargo_rel.join("maint.pdb"), "bad")?;
        anyhow::ensure!(check_no_pdbs_in(&cargo_rel, true).is_err());

        let dist_bin = td.path().join("dist_bin");
        fs::create_dir_all(dist_bin.join("build"))?;
        write_atomic_utf8(&dist_bin.join(r"build\leak.pdb"), "bad")?;
        anyhow::ensure!(check_no_pdbs_in(&dist_bin, true).is_err());
        Ok(())
    }

    #[test]
    fn canonical_daemon_bin_name_handles_hot_swap_old_sync_suffix() {
        assert_eq!(
            crate::agent_ops::canonical_daemon_bin_name("maintd-sys.exe"),
            Some("maintd-sys.exe")
        );
        assert_eq!(
            crate::agent_ops::canonical_daemon_bin_name("maintd-user.exe.38804.old-sync"),
            Some("maintd-user.exe")
        );
        assert_eq!(
            crate::agent_ops::canonical_daemon_bin_name("maintd-sys.exe.38804.old-sync"),
            Some("maintd-sys.exe")
        );
        assert_eq!(
            crate::agent_ops::canonical_daemon_bin_name("maint.exe"),
            None
        );
    }

    #[test]
    fn pending_reboot_guard_separates_advisory_warning_from_high_risk_block() {
        let (w_clear, b_clear) = evaluate_pending_reboot_guard(false, true, false);
        assert!(w_clear.is_empty() && b_clear.is_none());

        let (w_routine, b_routine) = evaluate_pending_reboot_guard(true, false, false);
        assert_eq!(w_routine.len(), 1);
        assert!(b_routine.is_none());

        let (w_high, b_high) = evaluate_pending_reboot_guard(true, true, false);
        assert!(w_high.is_empty());
        assert!(b_high.is_some());

        let (w_ovr, b_ovr) = evaluate_pending_reboot_guard(true, true, true);
        assert_eq!(w_ovr.len(), 1);
        assert!(b_ovr.is_none());
    }
}
