use super::releases::{
    find_dossier_sources, locate_extracted_bin_dir, prepare_release_source_dir,
    verify_archive_sha256_sidecar,
};
use super::{build_manifest_value, detect_target_toolchain, DeployOpts};
#[cfg(feature = "dev-ops")]
#[cfg(feature = "dev-ops")]
use crate::ops_bench::{run_bench_gate, BenchGateOpts};
use crate::ops_verify::contains_self_test;
use crate::uac_worker::SyncPair;
use maint_analytics::discovery::probe_capabilities;
use maint_core::capabilities::{build_upgrade_ssot_files, init_maint_home};
use maint_core::config::catalog;
use maint_core::sync::{
    extract_zip_archive_safe, read_json_no_bom, read_utf8_no_bom, write_atomic_utf8,
    ZipExtractLimits,
};
use maint_core::{
    append_deployment_ledger_jsonl, extract_version_section, parse_deployment_ledger,
    render_deployments_index_markdown, rewrite_unresolvable_doc_links_for_doc,
    rewrite_unresolvable_doc_links_for_prod, sha256_hex_file, DeploymentLedgerEntry, MaintError,
    Policy, SemVer3, TempSandboxDir,
};
use maint_win32::hidden_command;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(super) struct StagedBinaryArtifact<'a> {
    pub name: &'a str,
    pub ver: SemVer3,
    pub sha256: String,
    pub bytes: u64,
    pub stage_path: PathBuf,
}

pub(super) fn resolve_deploy_source_bin_dir(
    opts: &DeployOpts,
    pol_cfg: &Policy,
) -> anyhow::Result<(PathBuf, Option<TempSandboxDir>)> {
    let cur_exe = std::env::current_exe()?;
    let (source_bin_dir, archive_stage_td) = if let Some(ref tag_or_latest) = opts.from_release {
        let td = TempSandboxDir::create("maint_release_dl")?;
        let zip_p =
            prepare_release_source_dir(tag_or_latest, &opts.target_home, pol_cfg, td.path())?;
        let unpack_dir = td.path().join("unpacked");
        let _ = extract_zip_archive_safe(&zip_p, &unpack_dir, ZipExtractLimits::default())?;
        let bin_dir = locate_extracted_bin_dir(&unpack_dir)?;
        (bin_dir, Some(td))
    } else if let Some(ref archive_path) = opts.from_archive {
        verify_archive_sha256_sidecar(archive_path)?;
        let td = TempSandboxDir::create("maint_archive_unpack")?;
        let unpack_dir = td.path().join("unpacked");
        let _ = extract_zip_archive_safe(archive_path, &unpack_dir, ZipExtractLimits::default())?;
        let bin_dir = locate_extracted_bin_dir(&unpack_dir)?;
        (bin_dir, Some(td))
    } else {
        let dir = opts
            .source_bin_dir
            .clone()
            .or_else(|| cur_exe.parent().map(Path::to_path_buf))
            .ok_or_else(|| anyhow::anyhow!("cannot resolve source binary directory"))?;
        (dir, None)
    };
    if !source_bin_dir.is_dir() {
        return Err(MaintError::InvalidConfig(format!(
            "missing source binary directory: {}",
            source_bin_dir.display()
        ))
        .into());
    }
    maint_win32::check_no_pdbs_in(&source_bin_dir, true)?;
    verify_clean_prod_binary_surface(&source_bin_dir)?;
    Ok((source_bin_dir, archive_stage_td))
}

/// Enforce that `bin_dir` contains clean stripped PE32+ release binaries with zero `testing`/`dev-ops` routes and proper UAC execution levels.
pub(crate) fn verify_clean_prod_binary_surface(bin_dir: &Path) -> anyhow::Result<()> {
    maint_win32::check_no_pdbs_in(bin_dir, true)?;
    let src_maint = bin_dir.join(catalog::BIN_MAINT_EXE);
    let help_out = hidden_command(&src_maint).arg("--help").output()?;
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    if !help_out.status.success() || contains_self_test(&help_txt) {
        return Err(MaintError::InvalidConfig(
            "refusing release maint.exe exposing self-test route or failing --help".to_owned(),
        )
        .into());
    }
    let dep_help = hidden_command(&src_maint)
        .args(["deploy", "--help"])
        .output()?;
    if String::from_utf8_lossy(&dep_help.stdout).contains("--run-bench") {
        return Err(MaintError::InvalidConfig(
            "refusing release maint.exe exposing dev-ops `--run-bench` flag".to_owned(),
        )
        .into());
    }
    for args in [
        &["self-test"][..],
        &["doh", "selftest"][..],
        &["release", "--help"][..],
        &["bench", "--help"][..],
        &["changelog", "--help"][..],
        &["compat", "--help"][..],
        &["git", "--help"][..],
    ] {
        let out = hidden_command(&src_maint).args(args).output()?;
        if out.status.code() != Some(30) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing release maint.exe where {:?} exited {:?} instead of 30",
                args,
                out.status.code()
            ))
            .into());
        }
    }
    let user_exe = bin_dir.join(catalog::BIN_MAINTD_USER_EXE);
    if user_exe.is_file() {
        maint_win32::verify_pe_execution_level(&user_exe, "asInvoker")?;
        let st_out = hidden_command(&user_exe).arg("--self-test").output()?;
        if st_out.status.code() != Some(2) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing release maintd-user.exe where --self-test exited {:?}",
                st_out.status.code()
            ))
            .into());
        }
    }
    let sys_exe = bin_dir.join(catalog::BIN_MAINTD_SYS_EXE);
    if sys_exe.is_file() {
        maint_win32::verify_pe_execution_level(&sys_exe, "requireAdministrator")?;
        if maint_win32::is_current_process_admin() {
            let st_out = hidden_command(&sys_exe).arg("--self-test").output()?;
            if st_out.status.code() != Some(2) {
                return Err(MaintError::InvalidConfig(format!(
                    "refusing release maintd-sys.exe where --self-test exited {:?}",
                    st_out.status.code()
                ))
                .into());
            }
        }
    }
    maint_win32::verify_pe_execution_level(&src_maint, "asInvoker")?;
    Ok(())
}

pub(super) fn stage_and_verify_binaries<'a>(
    source_bin_dir: &Path,
    stage_bin: &Path,
    bins: &'a [&'a str],
) -> anyhow::Result<(SemVer3, Vec<StagedBinaryArtifact<'a>>)> {
    // Parallel PE32+ verification, version probing, staging copy, and SHA-256 computation.
    let bin_results: Vec<anyhow::Result<StagedBinaryArtifact<'_>>> = std::thread::scope(|scope| {
        let handles: Vec<_> = bins
            .iter()
            .map(|&b| {
                scope.spawn(move || -> anyhow::Result<StagedBinaryArtifact<'_>> {
                    let bp = source_bin_dir.join(b);
                    if !bp.is_file() {
                        return Err(MaintError::InvalidConfig(format!(
                            "missing release binary: {}",
                            bp.display()
                        ))
                        .into());
                    }
                    let _ = maint_win32::verify_stripped_pe32_plus(&bp)?;
                    let ver = maint_win32::probe_binary_version(&bp)?;
                    let dst_stage = stage_bin.join(b);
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
    Ok((maint_ver, staged_bins))
}

#[cfg(feature = "dev-ops")]
pub(super) fn maybe_run_predeploy_bench(
    opts: &DeployOpts,
    src_maint: &Path,
    pol_cfg: &Policy,
) -> anyhow::Result<()> {
    if !opts.run_bench {
        return Ok(());
    }
    let rep = run_bench_gate(&BenchGateOpts {
        record: false,
        ratchet: false,
        exe_path: Some(src_maint.to_path_buf()),
        live_home: opts.target_home.clone(),
        baseline_path: None,
        sandbox_only: true,
        binaries_only: false,
        include_live_host_readonly: false,
        skip_micro: true,
        strict_baseline: false,
        strict_drift: false,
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
    Ok(())
}

pub(super) struct StagedPayloads {
    pub sync_pairs: Vec<SyncPair>,
    pub artifact_sha256s: BTreeMap<String, String>,
    pub remove_dirs: Vec<String>,
    pub remove_files: Vec<String>,
}

pub(super) struct StageDocsConfigsInput<'a> {
    pub opts: &'a DeployOpts,
    pub source_bin_dir: &'a Path,
    pub stage_dir: &'a Path,
    pub repo_root: Option<&'a Path>,
    pub maint_ver: SemVer3,
    pub staged_bins: Vec<StagedBinaryArtifact<'a>>,
    pub op_id: &'a str,
    pub prev_deployed_version: Option<&'a str>,
    pub v14_mig: Option<&'a crate::ops_config_migrate::PreparedV14Migration>,
}

pub(super) fn stage_docs_configs_and_ledger(
    input: StageDocsConfigsInput<'_>,
    deploy_warnings: &mut Vec<String>,
) -> anyhow::Result<(StagedPayloads, String)> {
    let StageDocsConfigsInput {
        opts,
        source_bin_dir,
        stage_dir,
        repo_root,
        maint_ver,
        staged_bins,
        op_id,
        prev_deployed_version,
        v14_mig,
    } = input;
    let stage_bin = stage_dir.join(catalog::REL_BIN_DIR);
    let stage_cfg = stage_dir.join(catalog::REL_CONFIG_DIR);
    let stage_doc = stage_dir.join(catalog::REL_DOCS_DIR);
    let stage_lib = stage_dir.join(catalog::REL_LIB_DIR);
    let stage_releases = stage_dir.join(catalog::REL_RELEASES_DIR);

    let mut manifest_files: BTreeMap<String, Value> = BTreeMap::new();
    let mut artifact_sha256s: BTreeMap<String, String> = BTreeMap::new();
    let mut sync_pairs: Vec<SyncPair> = Vec::new();
    for art in staged_bins {
        artifact_sha256s.insert(art.name.to_owned(), art.sha256.clone());
        manifest_files.insert(
            art.name.to_owned(),
            json!({ "sha256": art.sha256, "bytes": art.bytes }),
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

    let manifest_val = build_manifest_value(maint_ver, repo_root, manifest_files);
    let manifest_stage = stage_bin.join("maint-build-manifest.json");
    write_atomic_utf8(
        &manifest_stage,
        &format!("{}\n", maint_core::to_pretty_json(&manifest_val)?),
    )?;
    sync_pairs.push(SyncPair {
        src: manifest_stage.display().to_string(),
        dst: opts
            .target_home
            .join(catalog::REL_BUILD_MANIFEST)
            .display()
            .to_string(),
    });

    if let Some(root) = repo_root {
        let doc_src = root.join(r"docs\agent-telemetry-contract.md");
        if doc_src.is_file() {
            let doc_stage = stage_doc.join("agent-telemetry-contract.md");
            let raw_doc = read_utf8_no_bom(&doc_src)?;
            let target_doc_dir = opts.target_home.join(catalog::DIR_DOCS);
            let sanitized_doc = rewrite_unresolvable_doc_links_for_doc(
                &raw_doc,
                &[&stage_doc, stage_dir, &target_doc_dir, &opts.target_home],
                &[catalog::FILE_CONTRACT_DOC, "README.md", "AGENTS.md"],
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
        let overlay_has_readme = opts
            .site_overlay_dir
            .as_ref()
            .is_some_and(|d| d.join("README.md").is_file());
        if !overlay_has_readme {
            let readme_stage = stage_dir.join("README.md");
            let src_readme = root.join("README.md");
            if src_readme.is_file() {
                let raw_readme = read_utf8_no_bom(&src_readme)?;
                let sanitized_readme = rewrite_unresolvable_doc_links_for_doc(
                    &raw_readme,
                    &[stage_dir, &opts.target_home],
                    &[
                        "docs/agent-telemetry-contract.md",
                        "CHANGELOG.md",
                        "AGENTS.md",
                    ],
                );
                write_atomic_utf8(&readme_stage, &sanitized_readme)?;
                sync_pairs.push(SyncPair {
                    src: readme_stage.display().to_string(),
                    dst: opts.target_home.join("README.md").display().to_string(),
                });
            } else if !opts.target_home.join("README.md").is_file() {
                let stub_readme = "# Maint Runtime Home\n\n> Last Verified: 2026-12-10\n\nManaged by `bin\\maint.exe`, `bin\\maintd-user.exe`, and `bin\\maintd-sys.exe`.\n\n- Telemetry & schema contract: [docs/agent-telemetry-contract.md](docs/agent-telemetry-contract.md)\n- Configuration: `config\\policy.json` (machine-agnostic) + `config\\policy.local.json` (site overrides)\n";
                write_atomic_utf8(&readme_stage, stub_readme)?;
                sync_pairs.push(SyncPair {
                    src: readme_stage.display().to_string(),
                    dst: opts.target_home.join("README.md").display().to_string(),
                });
            }
        }
        let overlay_has_agents = opts
            .site_overlay_dir
            .as_ref()
            .is_some_and(|d| d.join("AGENTS.md").is_file());
        let src_agents = root.join("AGENTS.md");
        if !overlay_has_agents && src_agents.is_file() {
            let agents_stage = stage_dir.join("AGENTS.md");
            let raw_agents = read_utf8_no_bom(&src_agents)?;
            let sanitized_agents = rewrite_unresolvable_doc_links_for_doc(
                &raw_agents,
                &[stage_dir, &opts.target_home],
                &[
                    "docs/agent-telemetry-contract.md",
                    "CHANGELOG.md",
                    "README.md",
                ],
            );
            write_atomic_utf8(&agents_stage, &sanitized_agents)?;
            sync_pairs.push(SyncPair {
                src: agents_stage.display().to_string(),
                dst: opts.target_home.join("AGENTS.md").display().to_string(),
            });
        }
    }
    let changelog_src = repo_root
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
        find_dossier_sources(repo_root, source_bin_dir, maint_ver);
    let source_git_commit = manifest_val
        .get("gitCommit")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let raw_dossier_md = src_dossier_md
        .as_ref()
        .and_then(|md_p| read_utf8_no_bom(md_p).ok())
        .unwrap_or_else(|| {
            let cl_fallback = changelog_src
                .as_ref()
                .and_then(|p| read_utf8_no_bom(p).ok())
                .and_then(|s| extract_version_section(&s, maint_ver))
                .unwrap_or_else(|| format!("## [{maint_ver}]\n\n- Deployed from binary stage.\n"));
            let mut s = format!(
                "# Release v{maint_ver}\n\n- Source Commit: `{source_git_commit}`\n- Toolchain: `{}`\n\n{}\n",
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
            &format!("{}\n", maint_core::to_pretty_json(&manifest_val)?),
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

    if let Some(root) = repo_root {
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

    let mut remove_files = Vec::new();
    stage_configs_and_overlays(
        opts,
        stage_dir,
        &stage_cfg,
        v14_mig,
        &mut sync_pairs,
        &mut remove_files,
        deploy_warnings,
    )?;

    let mut remove_dirs = Vec::new();
    if opts.target_home.join("tests").is_dir() {
        remove_dirs.push("tests".to_owned());
    }
    if let Ok(rd) = fs::read_dir(opts.target_home.join(catalog::REL_BIN_DIR)) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            let low = name.to_ascii_lowercase();
            if low.ends_with(".old-sync") || low.ends_with(".tmp-sync") {
                remove_files.push(format!("{}\\{name}", catalog::REL_BIN_DIR));
            }
        }
    }

    // Ledger update is staged before daemon diff/restart check below if restart_daemons flag is adjusted.
    let _ = (op_id, prev_deployed_version, stage_releases);
    Ok((
        StagedPayloads {
            sync_pairs,
            artifact_sha256s,
            remove_dirs,
            remove_files,
        },
        source_git_commit,
    ))
}

fn stage_configs_and_overlays(
    opts: &DeployOpts,
    stage_dir: &Path,
    stage_cfg: &Path,
    v14_mig: Option<&crate::ops_config_migrate::PreparedV14Migration>,
    sync_pairs: &mut Vec<SyncPair>,
    remove_files: &mut Vec<String>,
    deploy_warnings: &mut Vec<String>,
) -> anyhow::Result<()> {
    let mut cap = probe_capabilities(Some(stage_dir), opts.out_dir_override.as_deref());
    cap.maint_home = opts.target_home.display().to_string();
    if cap.out_dir.trim().is_empty() {
        cap.out_dir = maint_core::config::DEFAULT_OUT_DIR.to_owned();
    }
    if !opts.target_home.join(catalog::REL_POLICY_JSON).is_file() {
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
            .is_some_and(|d| d.join(catalog::FILE_POLICY_LOCAL_JSON).is_file());
        if !overlay_has_local && stage_cfg.join(catalog::FILE_POLICY_LOCAL_JSON).is_file() {
            sync_pairs.push(SyncPair {
                src: stage_cfg
                    .join(catalog::FILE_POLICY_LOCAL_JSON)
                    .display()
                    .to_string(),
                dst: opts
                    .target_home
                    .join(catalog::REL_POLICY_LOCAL_JSON)
                    .display()
                    .to_string(),
            });
        }
    } else if let Some(mig) = v14_mig.filter(|m| m.migration_needed) {
        fs::create_dir_all(stage_cfg)?;
        for (dst_abs, body) in &mig.writes {
            if let Some(name) = dst_abs.file_name() {
                let staged = stage_cfg.join(name);
                write_atomic_utf8(&staged, body)?;
                sync_pairs.push(SyncPair {
                    src: staged.display().to_string(),
                    dst: dst_abs.display().to_string(),
                });
            }
        }
        for rem in &mig.removals {
            if let Ok(rel) = rem.strip_prefix(&opts.target_home) {
                remove_files.push(rel.display().to_string());
            } else if let Some(name) = rem.file_name().and_then(|s| s.to_str()) {
                remove_files.push(format!("{}\\{name}", catalog::REL_CONFIG_DIR));
            }
        }
        deploy_warnings.push(format!(
            "Atomic v1.3 -> v1.4 config consolidation staged (writes={}, removals={})",
            mig.writes.len(),
            mig.removals.len()
        ));
        deploy_warnings.extend(mig.warnings.iter().cloned());
    } else {
        let ssot_plan = build_upgrade_ssot_files(stage_dir, &opts.target_home, &cap)?;
        for (rel_dst, staged_src) in ssot_plan.staged_files {
            sync_pairs.push(SyncPair {
                src: staged_src.display().to_string(),
                dst: opts.target_home.join(rel_dst).display().to_string(),
            });
        }
        deploy_warnings.extend(ssot_plan.warnings);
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
        let target_local = opts
            .target_home
            .join(catalog::REL_LOGGING_POLICY_LOCAL_JSON);
        let stage_local = stage_cfg.join(catalog::FILE_LOGGING_POLICY_LOCAL_JSON);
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
                "telemetryDigest": {
                    "enabled": enable_stats,
                    "scheduled_weekly_digest": enable_stats,
                }
            }),
        );
        fs::create_dir_all(stage_cfg)?;
        write_atomic_utf8(
            &stage_local,
            &format!("{}\n", maint_core::to_pretty_json(&base_ov)?),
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
    Ok(())
}

pub(super) struct DeployLedgerSyncInput<'a> {
    pub opts: &'a DeployOpts,
    pub stage_releases: &'a Path,
    pub op_id: &'a str,
    pub prev_deployed_version: Option<String>,
    pub maint_ver: SemVer3,
    pub source_git_commit: String,
    pub need_restart: bool,
    pub artifact_sha256s: BTreeMap<String, String>,
}

pub(super) fn append_deploy_ledger_to_sync(
    input: DeployLedgerSyncInput<'_>,
    sync_pairs: &mut Vec<SyncPair>,
) -> anyhow::Result<()> {
    let DeployLedgerSyncInput {
        opts,
        stage_releases,
        op_id,
        prev_deployed_version,
        maint_ver,
        source_git_commit,
        need_restart,
        artifact_sha256s,
    } = input;
    let ledger_entry = DeploymentLedgerEntry {
        schema: 1,
        deployed_at_utc: maint_core::now_iso_utc(),
        op_id: op_id.to_owned(),
        previous_deployed_version: prev_deployed_version,
        version: maint_ver.to_string(),
        source_git_commit,
        git_tag: format!("v{maint_ver}"),
        toolchain: detect_target_toolchain().to_owned(),
        target_home: opts.target_home.display().to_string(),
        restart_daemons: need_restart,
        artifact_sha256s,
        dossier_file: format!("v{maint_ver}.md"),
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
    Ok(())
}
