use super::DocCheckItem;
#[cfg(feature = "dev-docs-hooks")]
use super::JargonChecker;
use maint_core::FastHashSet;
use maint_core::config::DocsContractCfg;
use regex::Regex;
use std::fs;
use std::path::Path;

pub(super) struct DocsRegexes {
    pub date: &'static Regex,
    pub placeholder: &'static Regex,
    pub md_link: &'static Regex,
    pub hist_ref: &'static Regex,
    pub hist_row: &'static Regex,
    pub repo_hygiene: &'static Regex,
}

pub(super) fn docs_regexes() -> DocsRegexes {
    DocsRegexes {
        date: maint_core::static_regex!(
            r"(?:\u{6700}\u{540e}\u{9a8c}\u{8bc1}|Last [Vv]erified)[^\n\r]*20\d{2}-\d{2}-\d{2}"
        ),
        placeholder: maint_core::static_regex!(
            r"\b(?:TODO|TBD|FIXME|XXX)\b|\u{5f85}\u{8865}|\u{5360}\u{4f4d}"
        ),
        md_link: maint_core::static_regex!(r"!?\[[^\]]*\]\(([^)]+)\)"),
        hist_ref: maint_core::static_regex!(r"§(H\d+)\b"),
        hist_row: maint_core::static_regex!(r"^\|\s*(H\d+)\s*\|"),
        repo_hygiene: maint_core::static_regex!(
            r"(?i)pc[\-]maintenance(?:-rs)?|maint[\-]rustos-abi|mcp[\-]kernel-wire|maint[\-]ring0-|experimental[\-]ring0|Ring\s?0|Rust OS|Plan 9"
        ),
    }
}

fn doc_line_budget(contract: Option<&DocsContractCfg>, rel_unix: &str) -> Option<usize> {
    contract.and_then(|cfg| cfg.line_budgets.get(rel_unix).copied())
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

// ALLOW_REASON: cohesive single-document verification pipeline matching legacy verify_docs_contract arguments cleanly.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_single_doc(
    is_setup: bool,
    root_dir: &Path,
    p: &Path,
    rel_unix: &str,
    retired_ports: &[u16],
    hist_defined: &FastHashSet<String>,
    hist_rel: &str,
    contract: Option<&DocsContractCfg>,
    rxs: &DocsRegexes,
    #[cfg(feature = "dev-docs-hooks")] jargon_checker: Option<JargonChecker<'_>>,
    checks: &mut Vec<DocCheckItem>,
) {
    let rel = p.display().to_string();
    let Ok(bytes) = fs::read(p) else {
        checks.push(DocCheckItem {
            file: rel,
            check: "readable_utf8".to_owned(),
            ok: false,
            detail: "failed to read file".to_owned(),
        });
        return;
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
    for rp in retired_ports {
        if is_setup && rel_unix == maint_core::config::catalog::DEFAULT_HISTORY_DOC_REL {
            continue;
        }
        let needle_colon = format!(":{rp}");
        let active_hit = text.lines().any(|line| {
            line.contains(&needle_colon) && !line.to_ascii_lowercase().contains("retired")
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

    let mut placeholder_hits: Vec<String> = Vec::new();
    let mut in_fence = false;
    for (li, raw_line) in text.lines().enumerate() {
        if raw_line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence && let Some(m) = rxs.placeholder.find(raw_line) {
            placeholder_hits.push(format!("L{}:{}", li + 1, m.as_str()));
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

    let mut missing_links: Vec<String> = Vec::new();
    let doc_parent = p.parent().unwrap_or(root_dir);
    let mut in_link_fence = false;
    for raw_line in text.lines() {
        if raw_line.trim_start().starts_with("```") {
            in_link_fence = !in_link_fence;
            continue;
        }
        if in_link_fence {
            continue;
        }
        for cap in rxs.md_link.captures_iter(raw_line) {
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
            if !doc_parent.join(path_part).exists() && !root_dir.join(path_part).exists() {
                missing_links.push(target.to_owned());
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

    if is_setup {
        verify_setup_doc_rules(
            root_dir,
            &rel,
            rel_unix,
            &text,
            hist_defined,
            hist_rel,
            contract,
            rxs,
            #[cfg(feature = "dev-docs-hooks")]
            jargon_checker,
            checks,
        );
    }
}

// ALLOW_REASON: checks setup-only doc constraints without duplicating state across helper structs.
#[allow(clippy::too_many_arguments)]
fn verify_setup_doc_rules(
    root_dir: &Path,
    rel: &str,
    rel_unix: &str,
    text: &str,
    hist_defined: &FastHashSet<String>,
    hist_rel: &str,
    contract: Option<&DocsContractCfg>,
    rxs: &DocsRegexes,
    #[cfg(feature = "dev-docs-hooks")] jargon_checker: Option<JargonChecker<'_>>,
    checks: &mut Vec<DocCheckItem>,
) {
    let is_release_archive =
        rel_unix.starts_with(maint_core::config::catalog::DIR_RELEASES_DOCS_UNIX);
    #[cfg(feature = "dev-docs-hooks")]
    {
        let check_jargon = !is_release_archive
            && (root_dir.join("Cargo.toml").is_file() || rel_unix == "README.md");
        if check_jargon && let Some(scanner) = jargon_checker {
            let jargon_hits: Vec<String> = scanner(text);
            checks.push(DocCheckItem {
                file: rel.to_owned(),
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
    }
    if !is_release_archive && root_dir.join("Cargo.toml").is_file() {
        let mut hygiene_hits: Vec<String> = Vec::new();
        for (li, raw_line) in text.lines().enumerate() {
            if let Some(m) = rxs.repo_hygiene.find(raw_line) {
                hygiene_hits.push(format!("L{}:{}", li + 1, m.as_str()));
            }
        }
        checks.push(DocCheckItem {
            file: rel.to_owned(),
            check: "no_legacy_brand_or_ring0".to_owned(),
            ok: hygiene_hits.is_empty(),
            detail: if hygiene_hits.is_empty() {
                "ok".to_owned()
            } else {
                format!(
                    "retired brand or internal Ring0 exposure: {}",
                    hygiene_hits.join(", ")
                )
            },
        });
    }
    if let Some(budget) = doc_line_budget(contract, rel_unix)
        && budget > 0
    {
        let lc = text.lines().count();
        checks.push(DocCheckItem {
            file: rel.to_owned(),
            check: "line_budget".to_owned(),
            ok: lc <= budget,
            detail: format!("{lc}/{budget} lines"),
        });
    }
    if contract.is_none_or(|c| c.require_verification_dates) && !is_release_archive {
        let has_date = rxs.date.is_match(text);
        checks.push(DocCheckItem {
            file: rel.to_owned(),
            check: "last_verified_date".to_owned(),
            ok: has_date,
            detail: if has_date {
                "has Last Verified YYYY-MM-DD".to_owned()
            } else {
                "missing Last Verified YYYY-MM-DD stamp".to_owned()
            },
        });
    }
    if !is_release_archive && rel_unix.starts_with("docs/") && rel_unix != hist_rel {
        let (prose_r, struct_r, max_prose) = check_prose_density(text);
        let dens_ok = prose_r <= 0.35 && max_prose <= 220 && struct_r >= 0.25;
        checks.push(DocCheckItem {
            file: rel.to_owned(),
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
        for cap in rxs.hist_ref.captures_iter(text) {
            let hid = &cap[1];
            if !hist_defined.contains(hid) && !missing_h.iter().any(|x| x == hid) {
                missing_h.push(hid.to_owned());
            }
        }
        if !missing_h.is_empty() {
            checks.push(DocCheckItem {
                file: rel.to_owned(),
                check: "history_anchors".to_owned(),
                ok: false,
                detail: format!("unknown §H anchor(s): {}", missing_h.join(", ")),
            });
        }
    }
}
