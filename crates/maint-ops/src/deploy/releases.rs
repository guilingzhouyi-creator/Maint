use super::resolve_repo_root;
use maint_core::config::catalog;
use maint_core::sync::{read_json_no_bom, read_utf8_no_bom};
use maint_core::{parse_deployment_ledger, sha256_hex_file, MaintError, SemVer3};
use maint_win32::network_win::winhttp_request_with_policy;
use maint_win32::winhttp_download_to_file;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

fn parse_github_owner_repo(repo_url: &str) -> Option<(String, String)> {
    let clean = repo_url
        .trim()
        .trim_end_matches('/')
        .trim_end_matches(".git");
    let rest = clean.strip_prefix(catalog::DEFAULT_GITHUB_WEB_BASE)?;
    let mut parts = rest.split('/');
    let owner = parts.next()?.trim();
    let repo = parts.next()?.trim();
    (!owner.is_empty() && !repo.is_empty()).then(|| (owner.to_owned(), repo.to_owned()))
}

pub(super) fn verify_archive_sha256_sidecar(archive_path: &Path) -> anyhow::Result<()> {
    let sidecar = PathBuf::from(format!("{}.sha256", archive_path.display()));
    if !sidecar.is_file() {
        return Err(MaintError::InvalidConfig(format!(
            "missing required SHA-256 sidecar `{}` for archive {}",
            sidecar.display(),
            archive_path.display()
        ))
        .into());
    }
    let raw = read_utf8_no_bom(&sidecar)?;
    let expected = raw
        .split_whitespace()
        .next()
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| {
            MaintError::InvalidConfig(format!("invalid SHA-256 sidecar: {}", sidecar.display()))
        })?;
    let (actual, _) = sha256_hex_file(archive_path)?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(MaintError::InvalidConfig(format!(
            "archive SHA-256 mismatch for {}: expected {expected}, got {actual}",
            archive_path.display()
        ))
        .into());
    }
    Ok(())
}

pub(super) fn locate_extracted_bin_dir(root: &Path) -> anyhow::Result<PathBuf> {
    if root.join(catalog::BIN_MAINT_EXE).is_file() {
        return Ok(root.to_path_buf());
    }
    let direct_bin = root.join(catalog::REL_BIN_DIR);
    if direct_bin.join(catalog::BIN_MAINT_EXE).is_file() {
        return Ok(direct_bin);
    }
    if let Ok(rd) = fs::read_dir(root) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                if p.join(catalog::BIN_MAINT_EXE).is_file() {
                    return Ok(p);
                }
                let nested_bin = p.join(catalog::REL_BIN_DIR);
                if nested_bin.join(catalog::BIN_MAINT_EXE).is_file() {
                    return Ok(nested_bin);
                }
            }
        }
    }
    Err(MaintError::InvalidConfig(format!(
        "extracted archive {} missing bin\\{}",
        root.display(),
        catalog::BIN_MAINT_EXE
    ))
    .into())
}

pub(super) fn prepare_release_source_dir(
    tag_or_latest: &str,
    target_home: &Path,
    pol_cfg: &maint_core::Policy,
    stage_parent: &Path,
) -> anyhow::Result<PathBuf> {
    let repo_url = pol_cfg.deploy_pipeline.resolved_release_repo_url();
    let (owner, repo) = parse_github_owner_repo(repo_url).ok_or_else(|| {
        MaintError::InvalidConfig(format!("unsupported release repository URL: {repo_url}"))
    })?;
    let tag_clean = tag_or_latest.trim();
    let api_url = if tag_clean.eq_ignore_ascii_case("latest") {
        format!(
            "{}/{owner}/{repo}/releases/latest",
            catalog::DEFAULT_GITHUB_API_BASE
        )
    } else {
        let norm_tag = if tag_clean.starts_with('v') {
            tag_clean.to_owned()
        } else {
            format!("v{tag_clean}")
        };
        format!(
            "{}/{owner}/{repo}/releases/tags/{norm_tag}",
            catalog::DEFAULT_GITHUB_API_BASE
        )
    };
    let net_cfg = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(target_home)
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
    let proxy = net_cfg
        .profile
        .enabled
        .then(|| {
            let up = net_cfg.resolve_proxy_ports().0;
            (up > 0).then(|| format!("{}:{up}", catalog::LOOPBACK_IPV4))
        })
        .flatten();
    let ua = {
        let trimmed = net_cfg.profile.http_client.user_agent.trim();
        if trimmed.is_empty() {
            catalog::DEFAULT_RELEASE_UPDATER_UA
        } else {
            trimmed
        }
    };
    let api_timeout_ms = catalog::DEFAULT_RELEASE_HTTP_CONNECT_MS
        .max(net_cfg.profile.resolved_probe_timeout_ms() as i32);
    let hdrs = format!("Accept: application/vnd.github+json\r\nUser-Agent: {ua}");
    let resp = winhttp_request_with_policy(
        "GET",
        &api_url,
        proxy.as_deref(),
        Some(&hdrs),
        api_timeout_ms,
        &net_cfg.profile.http_client,
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(MaintError::ExternalCommand {
            cmd: format!("GET {api_url}"),
            exit_code: resp.status as i32,
            stderr: String::from_utf8_lossy(&resp.body).into_owned(),
        }
        .into());
    }
    let rel_json: Value = serde_json::from_slice(&resp.body)?;
    let assets = rel_json
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            MaintError::InvalidConfig("GitHub release missing assets list".to_owned())
        })?;
    let zip_asset = assets
        .iter()
        .find(|a| {
            a.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.ends_with("-win64.zip"))
        })
        .ok_or_else(|| {
            MaintError::InvalidConfig("GitHub release missing `-win64.zip` asset".to_owned())
        })?;
    let zip_name = zip_asset
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("maint-release.zip");
    let zip_url = zip_asset
        .get("browser_download_url")
        .and_then(Value::as_str)
        .ok_or_else(|| MaintError::InvalidConfig("ZIP asset missing download URL".to_owned()))?;

    let zip_path = stage_parent.join(zip_name);
    let dl_hdr = format!("User-Agent: {ua}\r\nAccept: application/octet-stream");
    let (_, actual_sha) = winhttp_download_to_file(
        zip_url,
        &zip_path,
        proxy.as_deref(),
        Some(&dl_hdr),
        catalog::DEFAULT_RELEASE_HTTP_DOWNLOAD_MS.max(api_timeout_ms),
        catalog::MAX_RELEASE_ZIP_BYTES,
        &net_cfg.profile.http_client,
    )?;

    let sha_asset = assets
        .iter()
        .find(|a| {
            a.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n == format!("{zip_name}.sha256"))
        })
        .ok_or_else(|| {
            MaintError::InvalidConfig(format!(
                "GitHub release asset `{zip_name}` missing required `{zip_name}.sha256` checksum"
            ))
        })?;
    let sha_url = sha_asset
        .get("browser_download_url")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            MaintError::InvalidConfig("checksum asset missing download URL".to_owned())
        })?;
    let sha_path = stage_parent.join(format!("{zip_name}.sha256"));
    let sha_hdr = format!("User-Agent: {ua}");
    let _ = winhttp_download_to_file(
        sha_url,
        &sha_path,
        proxy.as_deref(),
        Some(&sha_hdr),
        api_timeout_ms,
        catalog::MAX_RELEASE_SHA_BYTES,
        &net_cfg.profile.http_client,
    )?;
    verify_archive_sha256_sidecar(&zip_path)?;
    if actual_sha.is_empty() {
        return Err(MaintError::InvalidConfig("downloaded ZIP SHA-256 empty".to_owned()).into());
    }
    Ok(zip_path)
}

/// Read deployment ledger rows from `<main_dir>\releases\deployments.jsonl` or fallback workspace dossiers.
pub fn run_releases_list(main_dir: &Path, out_dir: &Path) -> anyhow::Result<Value> {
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
        let mut collect_dir = |scan_dir: &Path| {
            if let Ok(rd) = fs::read_dir(scan_dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        if let Ok(sub_rd) = fs::read_dir(&p) {
                            for sub in sub_rd.flatten() {
                                let sp = sub.path();
                                if sp.extension().is_some_and(|e| e == "md") {
                                    if let Some(stem) = sp.file_stem().and_then(|s| s.to_str()) {
                                        if let Ok(v) = SemVer3::parse_cli(stem) {
                                            workspace_dossiers.push((v, stem.to_owned()));
                                        }
                                    }
                                }
                            }
                        }
                    } else if p.extension().is_some_and(|e| e == "md") {
                        if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                            if let Ok(v) = SemVer3::parse_cli(stem) {
                                workspace_dossiers.push((v, stem.to_owned()));
                            }
                        }
                    }
                }
            }
        };
        collect_dir(&dir);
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
pub fn run_releases_show(main_dir: &Path, version_opt: Option<&str>) -> anyhow::Result<Value> {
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

    let hp_rel = maint_core::HomePaths::new(main_dir).releases_dir();
    let prod_md = hp_rel.join(format!("v{ver}.md"));
    let prod_js = hp_rel.join(format!("v{ver}.manifest.json"));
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
        let rp = maint_core::config::catalog::RepoPaths::new(&root);
        let bucket_md = rp.release_dossier_md(ver);
        let bucket_js = rp.release_dossier_manifest(ver);
        let flat_md = rp.releases_docs_dir().join(format!("v{ver}.md"));
        let flat_js = rp
            .releases_docs_dir()
            .join(format!("release-manifest-v{ver}.json"));
        let (ws_md, ws_js) = if bucket_md.is_file() {
            (bucket_md, bucket_js)
        } else {
            (flat_md, flat_js)
        };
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

    Err(MaintError::InvalidConfig(format!(
        "release dossier for v{ver} not found under {}\\releases or workspace docs/releases",
        main_dir.display()
    ))
    .into())
}

pub fn find_dossier_sources(
    repo_root: Option<&Path>,
    source_bin_dir: &Path,
    ver: SemVer3,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let bucket = format!("v{}.x", ver.major);
    let md_name = format!("v{ver}.md");
    let js_name = format!("release-manifest-v{ver}.json");
    let mut candidates = Vec::new();
    if let Some(root) = repo_root {
        let rel_dir = maint_core::config::catalog::RepoPaths::new(root).releases_docs_dir();
        candidates.push(rel_dir.join(&bucket));
        candidates.push(rel_dir);
    }
    if let Some(parent) = source_bin_dir.parent() {
        let rel_dir = maint_core::config::catalog::RepoPaths::new(parent).releases_docs_dir();
        candidates.push(rel_dir.join(&bucket));
        candidates.push(rel_dir);
        candidates.push(maint_core::HomePaths::new(parent).releases_dir());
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
