use maint_core::config::DocsContractCfg;
use maint_core::error::Result;
use maint_core::pool::cached_ports_config;
use maint_core::FastHashSet;
use maint_win32::filesystem_ntfs::{
    walk_kernel_tree_with, DirVisitSink, KernelDirScanOpts, KernelEntryRef,
};
use regex::Regex;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

struct DocsRegexes {
    date: &'static Regex,
    placeholder: &'static Regex,
    md_link: &'static Regex,
    hist_ref: &'static Regex,
    hist_row: &'static Regex,
}

fn docs_regexes() -> DocsRegexes {
    DocsRegexes {
        date: maint_core::static_regex!(
            r"(?:最后验证|Last [Vv]erified)[^\n\r]*20\d{2}-\d{2}-\d{2}"
        ),
        placeholder: maint_core::static_regex!(r"\b(?:TODO|TBD|FIXME|XXX)\b|待补|占位"),
        md_link: maint_core::static_regex!(r"!?\[[^\]]*\]\(([^)]+)\)"),
        hist_ref: maint_core::static_regex!(r"§(H\d+)\b"),
        hist_row: maint_core::static_regex!(r"^\|\s*(H\d+)\s*\|"),
    }
}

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

fn doc_line_budget(contract: Option<&DocsContractCfg>, rel_unix: &str) -> Option<usize> {
    if let Some(cfg) = contract {
        return cfg.line_budgets.get(rel_unix).copied();
    }
    None
}

fn check_prose_density(text: &str) -> (f64, f64, usize) {
    let mut in_fence = false;
    let (mut total_non_empty, mut code_lines, mut table_lines, mut prose_lines) = (0usize, 0, 0, 0);
    let mut max_prose = 0usize;
    for raw_line in text.lines() {
        let t = raw_line.trim();
        if t.is_empty() {
            continue;
        }
        total_non_empty += 1;
        if t.starts_with("```") {
            in_fence = !in_fence;
            code_lines += 1;
            continue;
        }
        if in_fence {
            code_lines += 1;
            continue;
        }
        if t.starts_with('|') {
            table_lines += 1;
            continue;
        }
        if t.starts_with('#')
            || t.starts_with('>')
            || t.starts_with("- ")
            || t.starts_with("* ")
            || t.starts_with("---")
        {
            continue;
        }
        let ordered_list = t
            .split_once(". ")
            .is_some_and(|(pre, _)| !pre.is_empty() && pre.chars().all(|c| c.is_ascii_digit()));
        if ordered_list {
            continue;
        }
        prose_lines += 1;
        max_prose = max_prose.max(t.chars().count());
    }
    if total_non_empty == 0 {
        return (0.0, 1.0, 0);
    }
    (
        prose_lines as f64 / total_non_empty as f64,
        (table_lines + code_lines) as f64 / total_non_empty as f64,
        max_prose,
    )
}

/// Complete doc checker matching `setup\tools\verify-docs.ps1` across encoding, budgets, dates, density, placeholders, links, and history anchors.
pub fn verify_docs_contract(setup_dir: &Path, main_dir: Option<&Path>) -> Result<DocsVerifyReport> {
    let retired_ports: Vec<u16> = main_dir
        .and_then(|md| {
            maint_core::global_config_plane_pool()
                .snapshot_for(md)
                .ok()
                .map(|s| s.network.ports.retired.iter().map(|r| r.port).collect())
        })
        .unwrap_or_else(|| {
            let ports_path = setup_dir.join(maint_core::config::catalog::FILE_PORTS_JSON);
            if ports_path.is_file() {
                cached_ports_config(&ports_path)
                    .map(|p| p.retired.iter().map(|r| r.port).collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        });

    let rxs = docs_regexes();
    let hist_row_rx = Some(&rxs.hist_row);

    let contract = DocsContractCfg::load_optional(setup_dir, main_dir);
    let hist_rel = contract
        .as_ref()
        .map(|c| c.history_file.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(maint_core::config::catalog::DEFAULT_HISTORY_DOC_REL);
    let mut hist_defined: FastHashSet<String> = FastHashSet::default();
    let hist_path = setup_dir.join(hist_rel);
    if let Ok(hraw) = fs::read_to_string(&hist_path) {
        if let Some(rx) = hist_row_rx {
            for line in hraw.lines() {
                if let Some(cap) = rx.captures(line.trim()) {
                    hist_defined.insert(cap[1].to_owned());
                }
            }
        }
    }

    let mut targets: Vec<(bool, PathBuf, PathBuf, String)> = Vec::new();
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
            struct DocsWalkSink {
                out: std::sync::Mutex<Vec<PathBuf>>,
            }
            impl DirVisitSink for DocsWalkSink {
                type Local = Vec<PathBuf>;
                fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                    use std::os::windows::ffi::OsStringExt;
                    let p = entry
                        .parent_dir
                        .join(std::ffi::OsString::from_wide(entry.name_u16));
                    if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("md")) {
                        local.push(p);
                    }
                }
                fn merge(&self, locals: Vec<Self::Local>) {
                    if let Ok(mut g) = self.out.lock() {
                        for l in locals {
                            g.extend(l);
                        }
                    }
                }
            }
            let sink = DocsWalkSink {
                out: std::sync::Mutex::new(Vec::new()),
            };
            walk_kernel_tree_with(
                &docs_dir,
                KernelDirScanOpts {
                    max_depth: Some(4),
                    ..Default::default()
                },
                1,
                false,
                &sink,
            );
            if let Ok(files) = sink.out.into_inner() {
                for p in files {
                    let rel = p
                        .strip_prefix(root_dir)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    targets.push((is_setup, root_dir.to_path_buf(), p, rel));
                }
            }
        }
    }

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

    let mut checks = Vec::new();
    for (is_setup, root_dir, p, rel_unix) in &targets {
        let rel = p.display().to_string();
        let Ok(bytes) = fs::read(p) else {
            checks.push(DocCheckItem {
                file: rel,
                check: "readable_utf8".to_owned(),
                ok: false,
                detail: "failed to read file".to_owned(),
            });
            continue;
        };
        let has_bom = bytes.starts_with(&[0xEF, 0xBB, 0xBF]);
        let utf8_res = std::str::from_utf8(&bytes);
        let has_stray_feff = utf8_res.as_ref().is_ok_and(|s| s.contains('\u{FEFF}'));
        checks.push(DocCheckItem {
            file: rel.clone(),
            check: "utf8_no_bom".to_owned(),
            ok: !has_bom && utf8_res.is_ok() && !has_stray_feff,
            detail: if has_bom {
                "has UTF-8 BOM".to_owned()
            } else if has_stray_feff {
                "contains stray U+FEFF".to_owned()
            } else if utf8_res.is_err() {
                "invalid UTF-8".to_owned()
            } else {
                "clean UTF-8".to_owned()
            },
        });
        let text = String::from_utf8_lossy(&bytes);
        let has_file_uri = maint_core::contains_local_file_uri(&text);
        checks.push(DocCheckItem {
            file: rel.clone(),
            check: "no_file_uri".to_owned(),
            ok: !has_file_uri,
            detail: if has_file_uri {
                "contains banned file:/// URI".to_owned()
            } else {
                "ok".to_owned()
            },
        });
        for rp in &retired_ports {
            if *is_setup && rel_unix == "docs/08-history.md" {
                continue;
            }
            let needle_colon = format!(":{rp}");
            let active_hit = text.lines().any(|line| {
                line.contains(&needle_colon)
                    && !line.contains("退役")
                    && !line.to_ascii_lowercase().contains("retired")
            });
            if active_hit {
                checks.push(DocCheckItem {
                    file: rel.clone(),
                    check: format!("retired_port_{rp}"),
                    ok: false,
                    detail: format!("active reference to retired port :{rp}"),
                });
            }
        }

        // Check placeholders outside code fences
        let mut placeholder_hits: Vec<String> = Vec::new();
        {
            let rx = &rxs.placeholder;
            let mut in_fence = false;
            for (li, raw_line) in text.lines().enumerate() {
                if raw_line.trim_start().starts_with("```") {
                    in_fence = !in_fence;
                    continue;
                }
                if !in_fence {
                    if let Some(m) = rx.find(raw_line) {
                        placeholder_hits.push(format!("L{}:{}", li + 1, m.as_str()));
                    }
                }
            }
        }
        checks.push(DocCheckItem {
            file: rel.clone(),
            check: "no_placeholders".to_owned(),
            ok: placeholder_hits.is_empty(),
            detail: if placeholder_hits.is_empty() {
                "ok".to_owned()
            } else {
                format!("found placeholders: {}", placeholder_hits.join(", "))
            },
        });

        // Validate relative markdown links outside code fences
        let mut missing_links: Vec<String> = Vec::new();
        {
            let rx = &rxs.md_link;
            let doc_parent = p.parent().unwrap_or(root_dir);
            let mut in_fence = false;
            for raw_line in text.lines() {
                if raw_line.trim_start().starts_with("```") {
                    in_fence = !in_fence;
                    continue;
                }
                if in_fence {
                    continue;
                }
                for cap in rx.captures_iter(raw_line) {
                    let target = cap[1].trim();
                    if target.is_empty()
                        || target.starts_with('#')
                        || target.starts_with("http://")
                        || target.starts_with("https://")
                        || target.starts_with("mailto:")
                        || target.contains('<')
                        || target.contains('*')
                    {
                        continue;
                    }
                    let path_part = target.split('#').next().unwrap_or("").trim();
                    if path_part.is_empty() {
                        continue;
                    }
                    let resolved_rel = doc_parent.join(path_part);
                    let resolved_root = root_dir.join(path_part);
                    if !resolved_rel.exists() && !resolved_root.exists() {
                        missing_links.push(target.to_owned());
                    }
                }
            }
        }
        checks.push(DocCheckItem {
            file: rel.clone(),
            check: "relative_links".to_owned(),
            ok: missing_links.is_empty(),
            detail: if missing_links.is_empty() {
                "ok".to_owned()
            } else {
                format!("missing target(s): {}", missing_links.join(", "))
            },
        });

        if *is_setup {
            let is_release_archive =
                rel_unix.starts_with(maint_core::config::catalog::DIR_RELEASES_DOCS_UNIX);
            let check_jargon = !is_release_archive
                && (root_dir.join("Cargo.toml").is_file() || main_dir.is_none());
            if check_jargon {
                let jargon_hits: Vec<String> =
                    maint_core::changelog::scan_internal_jargon_violations(&text)
                        .into_iter()
                        .map(|v| format!("L{}:{}", v.line, v.matched))
                        .collect();
                checks.push(DocCheckItem {
                    file: rel.clone(),
                    check: "no_internal_jargon".to_owned(),
                    ok: jargon_hits.is_empty(),
                    detail: if jargon_hits.is_empty() {
                        "ok".to_owned()
                    } else {
                        format!(
                            "disallowed internal phase/stage or jargon: {}",
                            jargon_hits.join(", ")
                        )
                    },
                });
            }
            if let Some(budget) = doc_line_budget(contract.as_ref(), rel_unix) {
                if budget > 0 {
                    let lc = text.lines().count();
                    checks.push(DocCheckItem {
                        file: rel.clone(),
                        check: "line_budget".to_owned(),
                        ok: lc <= budget,
                        detail: format!("{lc}/{budget} lines"),
                    });
                }
            }
            let check_date = contract
                .as_ref()
                .is_none_or(|c| c.require_verification_dates);
            if check_date && !is_release_archive {
                let has_date = rxs.date.is_match(&text);
                checks.push(DocCheckItem {
                    file: rel.clone(),
                    check: "last_verified_date".to_owned(),
                    ok: has_date,
                    detail: if has_date {
                        "has 最后验证/Last Verified YYYY-MM-DD".to_owned()
                    } else {
                        "missing 最后验证/Last Verified YYYY-MM-DD stamp".to_owned()
                    },
                });
            }
            if !is_release_archive && rel_unix.starts_with("docs/") && rel_unix != hist_rel {
                let (prose_r, struct_r, max_prose) = check_prose_density(&text);
                let dens_ok = prose_r <= 0.35 && max_prose <= 220 && struct_r >= 0.25;
                checks.push(DocCheckItem {
                    file: rel.clone(),
                    check: "prose_density".to_owned(),
                    ok: dens_ok,
                    detail: format!(
                        "prose={:.1}% (<=35%), table+code={:.1}% (>=25%), maxProse={} (<=220)",
                        prose_r * 100.0,
                        struct_r * 100.0,
                        max_prose
                    ),
                });
            }
            if !hist_defined.is_empty() {
                let mut missing_h: Vec<String> = Vec::new();
                for cap in rxs.hist_ref.captures_iter(&text) {
                    let hid = &cap[1];
                    if !hist_defined.contains(hid) && !missing_h.iter().any(|x| x == hid) {
                        missing_h.push(hid.to_owned());
                    }
                }
                if !missing_h.is_empty() {
                    checks.push(DocCheckItem {
                        file: rel.clone(),
                        check: "history_anchors".to_owned(),
                        ok: false,
                        detail: format!("unknown §H anchor(s): {}", missing_h.join(", ")),
                    });
                }
            }
        }
    }

    let passed = checks.iter().filter(|c| c.ok).count();
    let failed = checks.len().saturating_sub(passed);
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
        checks,
    })
}
