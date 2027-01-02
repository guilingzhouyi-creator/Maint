mod checks;

use maint_core::FastHashSet;
use maint_core::config::{DocsContractCfg, NetworkConfig};
use maint_core::error::Result;
#[cfg(windows)]
use maint_win32::filesystem_ntfs::{
    DirVisitSink, KernelDirScanOpts, KernelEntryRef, walk_kernel_tree_with,
};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct DocCheckItem {
    pub file: String,
    pub check: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DocsVerifyReport {
    pub schema: u32,
    pub status: String,
    #[serde(rename = "checkedFiles")]
    pub checked_files: usize,
    #[serde(rename = "passedCount")]
    pub passed_count: usize,
    #[serde(rename = "failedCount")]
    pub failed_count: usize,
    pub checks: Vec<DocCheckItem>,
}

/// Optional dev-only documentation jargon scanner callback (`maint-dev`, `dev-docs-hooks` feature).
#[cfg(feature = "dev-docs-hooks")]
pub type JargonChecker<'a> = &'a dyn Fn(&str) -> Vec<String>;

/// Verify repository/home documentation contract across UTF-8, budgets, dates, density, placeholders, links, and history anchors.
pub fn verify_docs_contract(setup_dir: &Path, main_dir: Option<&Path>) -> Result<DocsVerifyReport> {
    verify_docs_contract_inner(
        setup_dir,
        main_dir,
        #[cfg(feature = "dev-docs-hooks")]
        None,
    )
}

/// Verify documentation contract with optional dev-only jargon scanner callback (`maint-dev`).
#[cfg(feature = "dev-docs-hooks")]
pub fn verify_docs_contract_with_jargon(
    setup_dir: &Path,
    main_dir: Option<&Path>,
    jargon_checker: Option<JargonChecker<'_>>,
) -> Result<DocsVerifyReport> {
    verify_docs_contract_inner(setup_dir, main_dir, jargon_checker)
}

fn verify_docs_contract_inner(
    setup_dir: &Path,
    main_dir: Option<&Path>,
    #[cfg(feature = "dev-docs-hooks")] jargon_checker: Option<JargonChecker<'_>>,
) -> Result<DocsVerifyReport> {
    let retired_ports: Vec<u16> = main_dir
        .and_then(|md| {
            maint_core::global_config_plane_pool()
                .snapshot_for(md)
                .ok()
                .map(|s| s.network.ports.retired.iter().map(|r| r.port).collect())
        })
        .unwrap_or_else(|| {
            let net_path = setup_dir.join(maint_core::config::catalog::REL_NETWORK_JSON);
            if net_path.is_file() {
                NetworkConfig::load(&net_path)
                    .map(|nc| nc.ports.retired.iter().map(|r| r.port).collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        });

    let rxs = checks::docs_regexes();
    let contract = DocsContractCfg::load_optional(setup_dir);
    let hist_rel = contract
        .as_ref()
        .map(|c| c.history_file.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(maint_core::config::catalog::DEFAULT_HISTORY_DOC_REL);
    let mut hist_defined: FastHashSet<String> = FastHashSet::default();
    let hist_path = setup_dir.join(hist_rel);
    if let Ok(hraw) = fs::read_to_string(&hist_path) {
        for line in hraw.lines() {
            if let Some(cap) = rxs.hist_row.captures(line.trim()) {
                hist_defined.insert(cap[1].to_owned());
            }
        }
    }

    let targets = collect_doc_targets(setup_dir, main_dir)?;
    if targets.is_empty() && contract.is_none() {
        return Ok(DocsVerifyReport {
            schema: 2,
            status: "SKIPPED".to_owned(),
            checked_files: 0,
            passed_count: 0,
            failed_count: 0,
            checks: Vec::new(),
        });
    }

    let mut items = Vec::new();
    for (is_setup, root_dir, p, rel_unix) in &targets {
        checks::verify_single_doc(
            *is_setup,
            root_dir,
            p,
            rel_unix,
            &retired_ports,
            &hist_defined,
            hist_rel,
            contract.as_ref(),
            &rxs,
            #[cfg(feature = "dev-docs-hooks")]
            jargon_checker,
            &mut items,
        );
    }

    let passed = items.iter().filter(|c| c.ok).count();
    let failed = items.len().saturating_sub(passed);
    Ok(DocsVerifyReport {
        schema: 2,
        status: if failed == 0 {
            "PASS".to_owned()
        } else {
            "FAIL".to_owned()
        },
        checked_files: targets.len(),
        passed_count: passed,
        failed_count: failed,
        checks: items,
    })
}

const MAX_DOC_DEPTH: usize = 4;
type DocTarget = (bool, PathBuf, PathBuf, String);

fn collect_doc_targets(setup_dir: &Path, main_dir: Option<&Path>) -> Result<Vec<DocTarget>> {
    let mut targets: Vec<DocTarget> = Vec::new();
    for (idx, root) in [Some(setup_dir), main_dir].into_iter().enumerate() {
        let Some(root_dir) = root else { continue };
        let is_setup = idx == 0;
        let root_docs: &[&str] = if is_setup {
            &[
                maint_core::config::catalog::FILE_AGENTS_MD,
                maint_core::config::catalog::FILE_README_MD,
                "README.zh-CN.md",
            ]
        } else {
            &[
                maint_core::config::catalog::FILE_AGENTS_MD,
                maint_core::config::catalog::FILE_README_MD,
            ]
        };
        for name in root_docs {
            let p = root_dir.join(name);
            if p.is_file() {
                targets.push((is_setup, root_dir.to_path_buf(), p, (*name).to_owned()));
            }
        }
        let docs_dir = root_dir.join(maint_core::config::catalog::DIR_DOCS);
        if docs_dir.is_dir() {
            for p in markdown_files(&docs_dir)? {
                let rel = p
                    .strip_prefix(root_dir)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                targets.push((is_setup, root_dir.to_path_buf(), p, rel));
            }
        }
    }
    Ok(targets)
}

#[cfg(windows)]
fn markdown_files(docs_dir: &Path) -> Result<Vec<PathBuf>> {
    if docs_dir.symlink_metadata()?.file_type().is_symlink() {
        return Err(std::io::Error::other("documentation root is a symbolic link").into());
    }
    struct MdCollectSink {
        out: std::sync::Mutex<Vec<PathBuf>>,
    }
    impl DirVisitSink for MdCollectSink {
        type Local = Vec<PathBuf>;
        fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
            let p = entry.full_path();
            if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")) {
                local.push(p);
            }
        }
        fn merge(&self, locals: Vec<Self::Local>) {
            if let Ok(mut g) = self.out.lock() {
                for batch in locals {
                    g.extend(batch);
                }
            }
        }
    }
    let sink = MdCollectSink {
        out: std::sync::Mutex::new(Vec::new()),
    };
    walk_kernel_tree_with(
        docs_dir,
        KernelDirScanOpts {
            max_depth: Some(MAX_DOC_DEPTH),
            ..Default::default()
        },
        1,
        false,
        &sink,
    );
    Ok(sink
        .out
        .into_inner()
        .map_err(|_| std::io::Error::other("document scan lock poisoned"))?)
}

#[cfg(not(windows))]
fn markdown_files(docs_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    if docs_dir.symlink_metadata()?.is_symlink() {
        return Err(std::io::Error::other("documentation root is a symbolic link").into());
    }
    let mut pending = vec![(docs_dir.to_path_buf(), 0)];
    while let Some((dir, depth)) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() && depth < MAX_DOC_DEPTH {
                pending.push((entry.path(), depth + 1));
            } else if kind.is_file() {
                let file_name = entry.file_name();
                if Path::new(&file_name)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("md"))
                {
                    files.push(entry.path());
                }
            }
        }
    }
    files.sort_unstable();
    Ok(files)
}
