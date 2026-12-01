use crate::ops_bench::{run_bench_gate, BenchGateOpts};
use crate::ops_changelog::{find_dossier_sources, resolve_changelog_repo_root};
use crate::ops_verify::{run_verify_prod, VerifyProdOpts, VerifyProdReport};
use crate::uac_worker::{
    execute_uac_plan_inner, launch_uac_batch, GitCommitSpec, SyncPair, UacDoneReport, UacPlan,
};
use chrono::Utc;
use maint_analytics::discovery::probe_capabilities;
use maint_core::capabilities::init_maint_home;
use maint_core::config::{expand_env_vars, normalize_win_path, Policy};
use maint_core::discovery::resolve_out_dir_from_home;
use maint_core::sync::{read_json_no_bom, read_utf8_no_bom, write_atomic_utf8};
use maint_core::{
    append_deployment_ledger_jsonl, extract_version_section, find_repo_root_near,
    parse_deployment_ledger, render_deployments_index_markdown,
    rewrite_unresolvable_doc_links_for_prod, sha256_hex_file, DeploymentLedgerEntry, SemVer3,
    TempSandboxDir,
};
use maint_win32::hidden_command;
use maint_win32::memory_pdh::snapshot_processes;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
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
    pub run_bench: bool,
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
    pub plan: UacPlan,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uac: Option<UacDoneReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify: Option<VerifyProdReport>,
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
                anyhow::bail!(
                    "version drift inside {}: PE FileVersion={pe_ver}, CLI --version={cli_ver}",
                    exe.display()
                );
            }
        }
        return Ok(pe_ver);
    }
    probe_cli_version(exe)
}

fn probe_cli_version(exe: &Path) -> anyhow::Result<maint_core::SemVer3> {
    let out = hidden_command(exe).arg("--version").output()?;
    if !out.status.success() {
        anyhow::bail!(
            "{} --version failed with code {:?}",
            exe.display(),
            out.status.code()
        );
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

pub(crate) fn build_manifest_value(
    version: maint_core::SemVer3,
    repo_root: Option<&Path>,
    manifest_files: BTreeMap<String, serde_json::Value>,
) -> serde_json::Value {
    serde_json::json!({
        "schema": 3,
        "version": version.to_string(),
        "semver": {
            "major": version.major,
            "minor": version.minor,
            "patch": version.patch,
        },
        "builtAt": maint_core::now_iso_utc(),
        "gitCommit": resolve_git_short_rev(repo_root),
        "toolchain": detect_target_toolchain(),
        "zeroTest": true,
        "files": manifest_files,
    })
}

fn check_no_pdbs_in(dir: &Path) -> anyhow::Result<()> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(());
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if ent.file_type().is_ok_and(|t| t.is_dir()) {
            check_no_pdbs_in(&p)?;
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("pdb"))
        {
            anyhow::bail!(
                "refusing deployment containing .pdb symbol file: {}",
                p.display()
            );
        }
    }
    Ok(())
}

/// Native single-bundle zero-test, zero-debug deployer replacing `deploy-prod.ps1`.
pub(crate) fn run_deploy(opts: &DeployOpts) -> anyhow::Result<DeployReport> {
    let cur_exe = std::env::current_exe()?;
    let source_bin_dir = opts
        .source_bin_dir
        .clone()
        .or_else(|| cur_exe.parent().map(Path::to_path_buf))
        .ok_or_else(|| anyhow::anyhow!("cannot resolve source binary directory"))?;
    if !source_bin_dir.is_dir() {
        anyhow::bail!(
            "missing source binary directory: {}",
            source_bin_dir.display()
        );
    }

    let bins = ["maint.exe", "maintd-user.exe", "maintd-sys.exe"];
    check_no_pdbs_in(&source_bin_dir)?;
    for b in bins {
        let bp = source_bin_dir.join(b);
        if !bp.is_file() {
            anyhow::bail!("missing release binary: {}", bp.display());
        }
        let _ = maint_win32::verify_stripped_pe32_plus(&bp)?;
    }

    let src_maint = source_bin_dir.join("maint.exe");
    let maint_ver = probe_binary_version(&src_maint)?;
    for b in &bins[1..] {
        let bp = source_bin_dir.join(b);
        let ver = probe_binary_version(&bp)?;
        if ver != maint_ver {
            anyhow::bail!(
                "version mismatch across staged release binaries: maint.exe is {maint_ver}, {b} is {ver}"
            );
        }
    }
    let help_out = hidden_command(&src_maint).arg("--help").output()?;
    let help_txt = String::from_utf8_lossy(&help_out.stdout).to_ascii_lowercase();
    if help_txt.contains("self-test") || help_txt.contains("selftest") {
        anyhow::bail!("refusing release maint.exe exposing self-test route");
    }

    if opts.run_bench {
        let rep = run_bench_gate(&BenchGateOpts {
            record: false,
            exe_path: Some(src_maint.clone()),
            live_home: opts.target_home.clone(),
            baseline_path: None,
            sandbox_only: true,
            include_live_host_readonly: false,
            skip_micro: true,
            strict_baseline: false,
            iterations: 2,
            out_json: None,
            out_md: None,
        })?;
        if !rep.ok {
            anyhow::bail!(
                "pre-deploy sandbox benchmark gate failed (failures={})",
                rep.fail_count
            );
        }
    }

    let stage_td = TempSandboxDir::create("maint_prod_stage")?;
    let stage_dir = stage_td.path();
    let stage_bin = stage_dir.join("bin");
    let stage_cfg = stage_dir.join("config");
    let stage_doc = stage_dir.join("docs");
    let stage_lib = stage_dir.join("lib");
    let stage_releases = stage_dir.join("releases");
    fs::create_dir_all(&stage_bin)?;
    fs::create_dir_all(&stage_cfg)?;
    fs::create_dir_all(&stage_doc)?;
    fs::create_dir_all(&stage_releases)?;

    let stamp = Utc::now().format("%Y%m%d-%H%M%SZ").to_string();
    let op_id = format!("deploy-{stamp}");
    let prev_deployed_version =
        read_json_no_bom::<Value>(&opts.target_home.join(r"bin\maint-build-manifest.json"))
            .ok()
            .and_then(|v| {
                v.get("version")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            });

    let mut manifest_files: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut artifact_sha256s: BTreeMap<String, String> = BTreeMap::new();
    let mut sync_pairs: Vec<SyncPair> = Vec::new();
    for b in bins {
        let src_b = source_bin_dir.join(b);
        let dst_stage = stage_bin.join(b);
        fs::copy(&src_b, &dst_stage)?;
        let (sha, sz) = sha256_hex_file(&dst_stage)?;
        artifact_sha256s.insert(b.to_owned(), sha.clone());
        manifest_files.insert(
            b.to_owned(),
            serde_json::json!({ "sha256": sha, "bytes": sz }),
        );
        sync_pairs.push(SyncPair {
            src: dst_stage.display().to_string(),
            dst: opts.target_home.join("bin").join(b).display().to_string(),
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
            .join(r"bin\maint-build-manifest.json")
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
            let stub_readme = "# PC-Maintenance Runtime Home\n\nManaged by `bin\\maint.exe`, `bin\\maintd-user.exe`, and `bin\\maintd-sys.exe`.\n\n- Telemetry & schema contract: [docs/agent-telemetry-contract.md](docs/agent-telemetry-contract.md)\n- Configuration: `config\\policy.json` (machine-agnostic) + `config\\policy.local.json` (site overrides)\n";
            write_atomic_utf8(&readme_stage, stub_readme)?;
            sync_pairs.push(SyncPair {
                src: readme_stage.display().to_string(),
                dst: opts.target_home.join("README.md").display().to_string(),
            });
        }
        let doc_src = root.join(r"docs\agent-telemetry-contract.md");
        if doc_src.is_file() {
            let doc_stage = stage_doc.join("agent-telemetry-contract.md");
            fs::copy(&doc_src, &doc_stage)?;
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
        let target_has_bridge = opts.target_home.join(r"lib\devmem_bridge.py").is_file();
        if opts.include_devmem_bridge || target_has_bridge {
            let bridge_src = root.join(r"scripts\optional\devmem_bridge.py");
            if bridge_src.is_file() {
                fs::create_dir_all(&stage_lib)?;
                let bridge_stage = stage_lib.join("devmem_bridge.py");
                fs::copy(&bridge_src, &bridge_stage)?;
                sync_pairs.push(SyncPair {
                    src: bridge_stage.display().to_string(),
                    dst: opts
                        .target_home
                        .join(r"lib\devmem_bridge.py")
                        .display()
                        .to_string(),
                });
            }
        }
    }

    if !opts.target_home.join(r"config\policy.json").is_file() {
        let mut cap = probe_capabilities(Some(stage_dir), opts.out_dir_override.as_deref());
        cap.maint_home = opts.target_home.display().to_string();
        cap.out_dir = r"%LOCALAPPDATA%\PC-Maintenance".to_owned();
        let _ = init_maint_home(stage_dir, &cap, true)?;
        for cfg_name in [
            "policy.json",
            "logging-policy.json",
            "governance-matrix.json",
            "elevation-registry.json",
        ] {
            sync_pairs.push(SyncPair {
                src: stage_cfg.join(cfg_name).display().to_string(),
                dst: opts
                    .target_home
                    .join("config")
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
                    .join(r"config\policy.local.json")
                    .display()
                    .to_string(),
            });
        }
    }

    if let Some(ref ov_dir) = opts.site_overlay_dir {
        if ov_dir.is_dir() {
            for ov_name in [
                "policy.local.json",
                "logging-policy.local.json",
                "README.md",
                "AGENTS.md",
                "elevation-registry.json",
                "policy.json",
                "logging-policy.json",
            ] {
                let src_p = ov_dir.join(ov_name);
                if src_p.is_file() {
                    let dst_rel = if ov_name.ends_with(".json") {
                        format!("config\\{ov_name}")
                    } else {
                        ov_name.to_owned()
                    };
                    sync_pairs.push(SyncPair {
                        src: src_p.display().to_string(),
                        dst: opts.target_home.join(dst_rel).display().to_string(),
                    });
                }
            }
        }
    }

    let mut remove_dirs = Vec::new();
    if opts.target_home.join("tests").is_dir() {
        remove_dirs.push("tests".to_owned());
    }
    let mut remove_files = Vec::new();
    if let Ok(rd) = fs::read_dir(opts.target_home.join("bin")) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            let low = name.to_ascii_lowercase();
            if low.ends_with(".old-sync") || low.ends_with(".tmp-sync") {
                remove_files.push(format!("bin\\{name}"));
            }
        }
    }
    if opts.cleanup_legacy_shims {
        if opts.target_home.join("Invoke-Audit.ps1").is_file() {
            remove_files.push("Invoke-Audit.ps1".to_owned());
        }
        if opts.target_home.join("actions").is_dir() {
            remove_dirs.push("actions".to_owned());
        }
    }

    let target_bin_dir = opts.target_home.join("bin");
    let target_bin_norm = normalize_win_path(&target_bin_dir).to_ascii_lowercase();
    let target_bin_prefix = format!("{target_bin_norm}\\");
    let target_procs = snapshot_processes(true);
    let has_resident_daemons = target_procs.iter().any(|p| {
        if !matches!(
            p.name_lower.trim_end_matches(".exe"),
            "maintd-sys" | "maintd-user"
        ) {
            return false;
        }
        if p.exe_path.trim().is_empty() {
            return target_bin_dir.join(&p.name).is_file();
        }
        let exe_norm = normalize_win_path(Path::new(&p.exe_path)).to_ascii_lowercase();
        exe_norm.starts_with(&target_bin_prefix)
    });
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
        restart_daemons: has_resident_daemons,
        artifact_sha256s,
        dossier_file: dossier_rel_name,
    };
    let existing_ledger =
        read_utf8_no_bom(&opts.target_home.join(r"releases\deployments.jsonl")).unwrap_or_default();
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
            .join(r"releases\deployments.jsonl")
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

    let plan = UacPlan {
        schema: 2,
        op_id: op_id.clone(),
        main_dir: opts.target_home.display().to_string(),
        out_dir_override: opts
            .out_dir_override
            .as_ref()
            .map(|p| p.display().to_string()),
        optimize_dev_drive_defender: opts.optimize_dev_drive_defender,
        restart_daemons: has_resident_daemons,
        install_tasks: opts.install_tasks,
        install_elevated_tasks: opts.include_elevated_tasks,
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
            plan,
            uac: None,
            verify: None,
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
        || (plan.install_tasks && plan.install_elevated_tasks);
    let uac_res = if needs_uac {
        launch_uac_batch(&plan_path, 240)
    } else {
        execute_uac_plan_inner(&plan_path)
    };
    let _ = fs::remove_file(&plan_path);
    let _ = fs::remove_file(plan_path.with_extension("done"));
    let uac = uac_res?;
    if !uac.ok {
        anyhow::bail!("deploy uac-batch failed: {}", uac.errors.join("; "));
    }

    if opts.cleanup_legacy_shims {
        let shim_dir = opts
            .out_dir_override
            .clone()
            .unwrap_or_else(|| PathBuf::from(expand_env_vars(r"%LOCALAPPDATA%\PC-Maintenance")));
        let local_shim = shim_dir.join("Invoke-AutoGc.ps1");
        if local_shim.is_file() {
            let _ = fs::remove_file(&local_shim);
        }
    }

    let deployed_maint = opts.target_home.join(r"bin\maint.exe");
    let _ = hidden_command(&deployed_maint)
        .args(["--home"])
        .arg(&opts.target_home)
        .args(["schema", "audit"])
        .output();

    let pol_after = Policy::load_from_main_dir(&opts.target_home).unwrap_or_default();
    let verify = run_verify_prod(&VerifyProdOpts {
        main_dir: opts.target_home.clone(),
        out_dir_override: opts.out_dir_override.clone(),
        expect_daemons: has_resident_daemons,
        expect_network_proxy: has_resident_daemons && pol_after.network_profile.enabled,
        allow_legacy_shims: !opts.cleanup_legacy_shims,
    })?;

    let eff_out_dir =
        resolve_out_dir_from_home(&opts.target_home, opts.out_dir_override.as_deref());
    let audit_log_dir = eff_out_dir.join("logs");
    if fs::create_dir_all(&audit_log_dir).is_ok() {
        let audit_row = json!({
            "schema": 1,
            "ts": maint_core::now_iso_utc(),
            "opId": op_id,
            "version": maint_ver.to_string(),
            "previousDeployedVersion": prev_deployed_version,
            "targetHome": opts.target_home.display().to_string(),
            "verifyOk": verify.ok,
            "verifyAsserts": verify.asserts,
            "verifyErrors": verify.errors,
        });
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(audit_log_dir.join("deploy-audit.jsonl"))
        {
            let _ = writeln!(f, "{audit_row}");
        }
    }

    Ok(DeployReport {
        ok: verify.ok,
        dry_run: false,
        target_home: opts.target_home.display().to_string(),
        source_bin_dir: source_bin_dir.display().to_string(),
        plan,
        uac: Some(uac),
        verify: Some(verify),
    })
}

/// Read deployment ledger rows from `<main_dir>\releases\deployments.jsonl` or fallback workspace dossiers.
pub(crate) fn run_releases_list(main_dir: &Path, out_dir: &Path) -> anyhow::Result<Value> {
    let ledger_p = main_dir.join(r"releases\deployments.jsonl");
    let entries = if ledger_p.is_file() {
        let raw = read_utf8_no_bom(&ledger_p)?;
        parse_deployment_ledger(&raw)?
    } else {
        Vec::new()
    };

    let audit_rows: Vec<Value> = read_utf8_no_bom(&out_dir.join(r"logs\deploy-audit.jsonl"))
        .map(|s| {
            s.lines()
                .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
                .collect()
        })
        .unwrap_or_default();

    let mut workspace_dossiers = Vec::new();
    if let Ok(root) = resolve_changelog_repo_root() {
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

    if let Ok(root) = resolve_changelog_repo_root() {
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
