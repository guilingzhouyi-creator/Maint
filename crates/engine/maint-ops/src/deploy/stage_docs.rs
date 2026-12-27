use super::releases::find_dossier_sources;
use super::stage::StagedBinaryArtifact;
use super::stage_overlays::stage_configs_and_overlays;
use super::{DeployOpts, build_manifest_value, detect_target_toolchain};
use crate::uac_worker::SyncPair;
use maint_core::config::catalog;
use maint_core::sync::{read_utf8_no_bom, write_atomic_utf8};
use maint_core::{
    SemVer3, rewrite_unresolvable_doc_links_for_doc, rewrite_unresolvable_doc_links_for_prod,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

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
    let manifest_stage = stage_bin.join(catalog::FILE_BUILD_MANIFEST_JSON);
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
        let doc_src = root.join(catalog::REL_CONTRACT_DOC);
        if doc_src.is_file() {
            let doc_stage = stage_doc.join(catalog::FILE_CONTRACT_DOC);
            let raw_doc = read_utf8_no_bom(&doc_src)?;
            let target_doc_dir = opts.target_home.join(catalog::DIR_DOCS);
            let sanitized_doc = rewrite_unresolvable_doc_links_for_doc(
                &raw_doc,
                &[&stage_doc, stage_dir, &target_doc_dir, &opts.target_home],
                &[
                    catalog::FILE_CONTRACT_DOC,
                    catalog::FILE_README_MD,
                    catalog::FILE_AGENTS_MD,
                ],
            );
            write_atomic_utf8(&doc_stage, &sanitized_doc)?;
            sync_pairs.push(SyncPair {
                src: doc_stage.display().to_string(),
                dst: opts
                    .target_home
                    .join(catalog::REL_CONTRACT_DOC)
                    .display()
                    .to_string(),
            });
        }
        let overlay_has_readme = opts
            .site_overlay_dir
            .as_ref()
            .is_some_and(|d| d.join(catalog::FILE_README_MD).is_file());
        if !overlay_has_readme {
            let readme_stage = stage_dir.join(catalog::FILE_README_MD);
            let src_readme = root.join(catalog::FILE_README_MD);
            if src_readme.is_file() {
                let raw_readme = read_utf8_no_bom(&src_readme)?;
                let sanitized_readme = rewrite_unresolvable_doc_links_for_doc(
                    &raw_readme,
                    &[stage_dir],
                    &["docs/agent-telemetry-contract.md", catalog::FILE_AGENTS_MD],
                );
                write_atomic_utf8(&readme_stage, &sanitized_readme)?;
                sync_pairs.push(SyncPair {
                    src: readme_stage.display().to_string(),
                    dst: opts
                        .target_home
                        .join(catalog::FILE_README_MD)
                        .display()
                        .to_string(),
                });
            } else if !opts.target_home.join(catalog::FILE_README_MD).is_file() {
                let stub_readme = "# Maint Runtime Home\n\nManaged by `bin\\maint.exe`, `bin\\maintd-user.exe`, and `bin\\maintd-sys.exe`.\n\n- Telemetry & schema contract: [docs/agent-telemetry-contract.md](docs/agent-telemetry-contract.md)\n- Configuration: `config\\policy.json` (machine-agnostic) + `config\\policy.local.json` (site overrides)\n";
                write_atomic_utf8(&readme_stage, stub_readme)?;
                sync_pairs.push(SyncPair {
                    src: readme_stage.display().to_string(),
                    dst: opts
                        .target_home
                        .join(catalog::FILE_README_MD)
                        .display()
                        .to_string(),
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
                &[stage_dir],
                &["docs/agent-telemetry-contract.md", "README.md"],
            );
            write_atomic_utf8(&agents_stage, &sanitized_agents)?;
            sync_pairs.push(SyncPair {
                src: agents_stage.display().to_string(),
                dst: opts.target_home.join("AGENTS.md").display().to_string(),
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
        .unwrap_or(maint_core::config::catalog::LABEL_UNKNOWN_LOWER)
        .to_owned();
    let raw_dossier_md = src_dossier_md
        .as_ref()
        .and_then(|md_p| read_utf8_no_bom(md_p).ok())
        .unwrap_or_else(|| {
            format!(
                "# Release v{maint_ver}\n\n- Source Commit: `{source_git_commit}`\n- Toolchain: `{}`\n\n## [{maint_ver}]\n\n- Deployed from binary stage.\n",
                detect_target_toolchain(),
            )
        });
    let sanitized_dossier = rewrite_unresolvable_doc_links_for_prod(&raw_dossier_md, stage_dir);
    let stage_dossier_md = stage_releases.join(&dossier_rel_name);
    write_atomic_utf8(&stage_dossier_md, &sanitized_dossier)?;
    sync_pairs.push(SyncPair {
        src: stage_dossier_md.display().to_string(),
        dst: opts
            .target_home
            .join(catalog::REL_RELEASES_DIR)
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
            .join(catalog::REL_RELEASES_DIR)
            .join(&dossier_manifest_name)
            .display()
            .to_string(),
    });

    if let Some(root) = repo_root
        && opts.include_memory_bridge
    {
        let bridge_src = root.join(r"scripts\optional\memory_bridge_sync.py");
        if bridge_src.is_file() {
            fs::create_dir_all(&stage_lib)?;
            let bridge_stage = stage_lib.join("memory_bridge_sync.py");
            fs::copy(&bridge_src, &bridge_stage)?;
            sync_pairs.push(SyncPair {
                src: bridge_stage.display().to_string(),
                dst: opts
                    .target_home
                    .join(r"lib\memory_bridge_sync.py")
                    .display()
                    .to_string(),
            });
        }
    }

    let mut remove_files = Vec::new();
    stage_configs_and_overlays(
        opts,
        stage_dir,
        &stage_cfg,
        &mut sync_pairs,
        deploy_warnings,
    )?;

    let mut remove_dirs = Vec::new();
    if opts.target_home.join("tests").is_dir() {
        remove_dirs.push("tests".to_owned());
    }
    if opts.target_home.join(catalog::FILE_CHANGELOG_MD).is_file() {
        remove_files.push(catalog::FILE_CHANGELOG_MD.to_owned());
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
