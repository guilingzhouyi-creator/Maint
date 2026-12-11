use crate::version::SemVer3;
use serde::Serialize;
use std::fmt::Write as _;
use std::path::Path;

pub const RELEASE_PLACEHOLDER_MARKER: &str = "Automated release package";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JargonViolation {
    pub line: usize,
    pub matched: String,
    pub rule: &'static str,
}

/// Scan markdown/changelog text (outside fenced code blocks) for disallowed temporary
/// internal phase/stage labels or colloquial development jargon.
#[must_use]
pub fn scan_internal_jargon_violations(text: &str) -> Vec<JargonViolation> {
    use aho_corasick::AhoCorasick;
    use std::sync::OnceLock;

    fn is_wb(bs: &[u8], s: usize, e: usize) -> bool {
        let l = s == 0 || !(bs[s - 1].is_ascii_alphanumeric() || bs[s - 1] == b'_');
        let r = e >= bs.len() || !(bs[e].is_ascii_alphanumeric() || bs[e] == b'_');
        l && r
    }
    fn slang_ac() -> &'static AhoCorasick {
        static AC: OnceLock<AhoCorasick> = OnceLock::new();
        // ALLOW_REASON: static slang jargon AC table initialized once in `OnceLock`.
        #[allow(clippy::expect_used)]
        AC.get_or_init(|| {
            AhoCorasick::new([
                "零外挂",
                "黑窗",
                "闪窗",
                "黑话",
                "土办法",
                "野生脚本",
                "野路子",
                "开机尖峰",
                "devMemory",
                "McBootBaseline",
            ])
            .expect("static slang AC")
        })
    }
    fn en_kw_ac() -> &'static AhoCorasick {
        static AC: OnceLock<AhoCorasick> = OnceLock::new();
        // ALLOW_REASON: static phase keyword AC table initialized once in `OnceLock`.
        #[allow(clippy::expect_used)]
        AC.get_or_init(|| {
            AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .match_kind(aho_corasick::MatchKind::LeftmostLongest)
                .build([
                    "stages",
                    "stage",
                    "phase",
                    "milestone",
                    "sprint",
                    "wave",
                    "era",
                ])
                .expect("static en phase AC")
        })
    }
    fn zh_num_char(c: char) -> bool {
        matches!(
            c,
            '0'..='9' | '一' | '二' | '三' | '四' | '五' | '六' | '七' | '八' | '九' | '十' | '百'
        )
    }
    fn scan_en_tail(bs: &[u8], i: usize) -> Option<usize> {
        let mut p = i;
        while p < bs.len() && (bs[p].is_ascii_whitespace() || bs[p] == b'-') {
            p += 1;
        }
        if p == i {
            return None;
        }
        for w in ["zero", "one", "two", "three", "four", "five"] {
            if bs
                .get(p..p + w.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(w.as_bytes()))
                && (p + w.len() >= bs.len()
                    || !(bs[p + w.len()].is_ascii_alphanumeric() || bs[p + w.len()] == b'_'))
            {
                return Some(p + w.len());
            }
        }
        let scan_num_tok = |mut q: usize| -> Option<usize> {
            if bs.get(q) == Some(&b'#') {
                q += 1;
            }
            let d0 = q;
            while q < bs.len() && bs[q].is_ascii_digit() {
                q += 1;
            }
            if q == d0 {
                return None;
            }
            if bs.get(q).is_some_and(u8::is_ascii_alphabetic) {
                q += 1;
            }
            Some(q)
        };
        let end1 = scan_num_tok(p)?;
        let mut cur_end = end1;
        // Optional range: `\s*[–—-]\s*#?\d+[A-Za-z]?`
        if let Some(after_s) = bs[end1..]
            .iter()
            .position(|&b| !b.is_ascii_whitespace())
            .map(|r| end1 + r)
        {
            let rest_str = std::str::from_utf8(&bs[after_s..]).ok()?;
            let dash_bytes = if rest_str.starts_with('–') || rest_str.starts_with('—') {
                3
            } else if rest_str.starts_with('-') {
                1
            } else {
                0
            };
            if dash_bytes > 0 {
                let q2 = after_s
                    + dash_bytes
                    + bs[after_s + dash_bytes..]
                        .iter()
                        .position(|&b| !b.is_ascii_whitespace())
                        .unwrap_or(0);
                if let Some(end2) = scan_num_tok(q2) {
                    cur_end = end2;
                }
            }
        }
        if cur_end >= bs.len() || !(bs[cur_end].is_ascii_alphanumeric() || bs[cur_end] == b'_') {
            Some(cur_end)
        } else {
            None
        }
    }

    let mut out = Vec::new();
    let mut in_fence = false;
    for (idx, raw) in text.lines().enumerate() {
        let tr = raw.trim();
        if tr.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || tr.is_empty() {
            continue;
        }
        let bs = raw.as_bytes();
        for mat in en_kw_ac().find_iter(bs) {
            if is_wb(bs, mat.start(), mat.end()) {
                if let Some(end) = scan_en_tail(bs, mat.end()) {
                    out.push(JargonViolation {
                        line: idx + 1,
                        matched: raw[mat.start()..end].to_owned(),
                        rule: "internal_phase_label",
                    });
                }
            }
        }
        for (start_byte, pfx, ends) in [
            ("第", "第", &["阶段", "期", "步", "轮"][..]),
            ("阶段", "阶段", &["阶段"][..]),
        ] {
            let mut search_from = 0usize;
            while let Some(rel) = raw[search_from..].find(start_byte) {
                let s = search_from + rel;
                let after = s + pfx.len();
                let mut cur = after;
                for c in raw[after..].chars() {
                    if c.is_ascii_whitespace() {
                        cur += c.len_utf8();
                    } else {
                        break;
                    }
                }
                let n0 = cur;
                for c in raw[n0..].chars() {
                    if zh_num_char(c) {
                        cur += c.len_utf8();
                    } else {
                        break;
                    }
                }
                if cur > n0 {
                    if pfx == "阶段" {
                        out.push(JargonViolation {
                            line: idx + 1,
                            matched: raw[s..cur].to_owned(),
                            rule: "internal_phase_label_zh",
                        });
                    } else {
                        let mut c2 = cur;
                        for c in raw[cur..].chars() {
                            if c.is_ascii_whitespace() {
                                c2 += c.len_utf8();
                            } else {
                                break;
                            }
                        }
                        if let Some(unit) = ends.iter().find(|&&u| raw[c2..].starts_with(u)) {
                            out.push(JargonViolation {
                                line: idx + 1,
                                matched: raw[s..c2 + unit.len()].to_owned(),
                                rule: "internal_phase_label_zh",
                            });
                        }
                    }
                }
                search_from = after;
            }
        }
        for mat in slang_ac().find_iter(raw) {
            out.push(JargonViolation {
                line: idx + 1,
                matched: raw[mat.start()..mat.end()].to_owned(),
                rule: "internal_slang_jargon",
            });
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangelogLintReport {
    pub ok: bool,
    #[serde(rename = "hasHeader")]
    pub has_header: bool,
    #[serde(rename = "hasUnreleased")]
    pub has_unreleased: bool,
    #[serde(rename = "latestVersion")]
    pub latest_version: Option<String>,
    pub versions: Vec<String>,
    #[serde(rename = "zhOk", skip_serializing_if = "Option::is_none")]
    pub zh_ok: Option<bool>,
    #[serde(rename = "zhVersions", default, skip_serializing_if = "Vec::is_empty")]
    pub zh_versions: Vec<String>,
    #[serde(
        rename = "zhMissingVersions",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub zh_missing_versions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

pub fn extract_version_section(changelog_text: &str, version: SemVer3) -> Option<String> {
    let prefix = format!("## [{version}]");
    let lines: Vec<&str> = changelog_text.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.trim_start().starts_with(&prefix))?;
    let end = lines[start + 1..]
        .iter()
        .position(|l| {
            let t = l.trim_start();
            t.starts_with("## [") || (t.starts_with('[') && t.contains("]: "))
        })
        .map_or(lines.len(), |rel| start + 1 + rel);
    let block = lines[start..end].join("\n").trim().to_owned();
    Some(block)
}

fn is_yyyy_mm_dd(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

/// Normalize a `### ...` subsection heading to a canonical lowercase category key for deduplication & linting.
#[must_use]
pub fn normalize_subsection_key(heading: &str) -> String {
    let low = heading
        .trim()
        .trim_start_matches('#')
        .trim()
        .to_ascii_lowercase();
    if low.starts_with("breaking") || low.contains("破坏性变更") {
        "breaking".to_owned()
    } else if low.starts_with("added") || low.contains("新增") {
        "added".to_owned()
    } else if low.starts_with("security") || low.contains("安全") {
        "security".to_owned()
    } else if low.starts_with("fixed") || low.contains("问题修复") || low.contains("修复") {
        "fixed".to_owned()
    } else if low.starts_with("performance")
        || low.contains("性能优化")
        || low.contains("性能与算法")
    {
        "performance".to_owned()
    } else if low.starts_with("documentation") || low == "docs" || low.contains("文档") {
        if low.contains("ci") {
            "documentation_ci".to_owned()
        } else {
            "documentation".to_owned()
        }
    } else if low.starts_with("ci") || low.contains("工程与流水线") || low.contains("流水线")
    {
        "ci_build".to_owned()
    } else if low.starts_with("changed")
        || low.contains("架构")
        || low.contains("变更")
        || low.contains("改进")
    {
        "changed".to_owned()
    } else if low.starts_with("deprecated") || low.contains("弃用") {
        "deprecated".to_owned()
    } else if low.starts_with("removed") || low.contains("移除") {
        "removed".to_owned()
    } else {
        low
    }
}

fn validate_changelog_doc_inner(
    changelog_text: &str,
    is_zh: bool,
    expected_latest: Option<SemVer3>,
) -> ChangelogLintReport {
    let label = if is_zh {
        "CHANGELOG.zh-CN.md"
    } else {
        "CHANGELOG.md"
    };
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let lines: Vec<&str> = changelog_text.lines().collect();
    let has_header = if is_zh {
        lines
            .iter()
            .any(|l| l.trim_start().starts_with("# 更新日志"))
    } else {
        lines
            .iter()
            .any(|l| l.trim_start().starts_with("# Changelog"))
    };
    if !has_header {
        errors.push(if is_zh {
            "CHANGELOG.zh-CN.md: missing `# 更新日志` top heading".to_owned()
        } else {
            "missing `# Changelog` top heading".to_owned()
        });
    }
    let has_unreleased = lines
        .iter()
        .any(|l| l.trim().eq_ignore_ascii_case("## [Unreleased]"));
    if !has_unreleased {
        errors.push(if is_zh {
            "CHANGELOG.zh-CN.md: missing `## [Unreleased]` heading".to_owned()
        } else {
            "missing `## [Unreleased]` heading".to_owned()
        });
    }

    for v in scan_internal_jargon_violations(changelog_text) {
        errors.push(format!(
            "{label} L{}: disallowed internal phase/stage label or colloquial jargon `{}` ({}) — rewrite in clear user-facing engineering prose",
            v.line, v.matched, v.rule
        ));
    }

    let mut headings: Vec<(usize, SemVer3, String)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let tr = line.trim();
        if !tr.starts_with("## [") || tr.eq_ignore_ascii_case("## [Unreleased]") {
            continue;
        }
        let Some(close_br) = tr.find(']') else {
            errors.push(format!(
                "{label} L{}: malformed version heading `{tr}`",
                idx + 1
            ));
            continue;
        };
        let ver_str = &tr[4..close_br];
        match SemVer3::parse_strict(ver_str) {
            Ok(v) => {
                let rest = tr[close_br + 1..].trim();
                let Some(date_s) = rest.strip_prefix('-').map(str::trim) else {
                    errors.push(format!(
                        "{label} L{}: version heading `{tr}` missing ` - YYYY-MM-DD` date",
                        idx + 1
                    ));
                    continue;
                };
                if !is_yyyy_mm_dd(date_s) {
                    errors.push(format!(
                        "{label} L{}: invalid release date `{date_s}` (expected YYYY-MM-DD)",
                        idx + 1
                    ));
                }
                headings.push((idx, v, ver_str.to_owned()));
            }
            Err(e) => {
                errors.push(format!(
                    "{label} L{}: invalid version in `{tr}`: {e}",
                    idx + 1
                ));
            }
        }
    }

    for i in 0..headings.len() {
        let (start_line, ver, ref ver_str) = headings[i];
        let next_line = if i + 1 < headings.len() {
            headings[i + 1].0
        } else {
            lines[start_line + 1..]
                .iter()
                .position(|l| l.trim_start().starts_with('[') && l.contains("]: "))
                .map_or(lines.len(), |r| start_line + 1 + r)
        };
        let sec_lines = &lines[start_line + 1..next_line];
        let has_real_text = sec_lines.iter().any(|l| !l.trim().is_empty());
        if !has_real_text {
            errors.push(format!(
                "{label}: version section [{ver_str}] has empty body"
            ));
        }
        if sec_lines.iter().any(|l| {
            l.contains(RELEASE_PLACEHOLDER_MARKER) || l.contains("待补") || l.contains("占位")
        }) {
            errors.push(format!(
                "{label}: version section [{ver_str}] contains disallowed `{RELEASE_PLACEHOLDER_MARKER}` or placeholder marker"
            ));
        }

        let mut seen_sub_keys: Vec<String> = Vec::new();
        let mut bullet_count = 0usize;
        for raw_sec_line in sec_lines {
            let tr = raw_sec_line.trim();
            if tr.starts_with("### ") {
                let key = normalize_subsection_key(tr);
                if seen_sub_keys.iter().any(|k| k == &key) {
                    errors.push(format!(
                        "{label}: version section [{ver_str}] has duplicate category heading `{tr}`"
                    ));
                } else {
                    seen_sub_keys.push(key);
                }
            } else if tr.starts_with("- ") || tr.starts_with("* ") {
                bullet_count += 1;
            }
        }
        if has_real_text && seen_sub_keys.is_empty() {
            errors.push(format!(
                "{label}: version section [{ver_str}] must use structured `### ...` category headings (e.g. Added/Fixed/Changed)"
            ));
        }
        if has_real_text && bullet_count == 0 {
            warnings.push(format!(
                "{label}: version section [{ver_str}] has no `- ` item bullets"
            ));
        }

        if i > 0 {
            let prev_ver = headings[i - 1].1;
            if ver >= prev_ver {
                errors.push(format!(
                    "{label}: versions must be strictly descending: [{prev_ver}] followed by [{ver}]"
                ));
            }
        }
    }

    let versions: Vec<String> = headings.iter().map(|h| h.2.clone()).collect();
    let latest_version = versions.first().cloned();
    if let Some(exp) = expected_latest {
        let exp_str = exp.to_string();
        if latest_version.as_deref() != Some(exp_str.as_str()) {
            errors.push(format!(
                "latest {label} version `{}` does not match workspace Cargo.toml `{exp_str}`",
                latest_version.as_deref().unwrap_or("<none>")
            ));
        }
    }

    ChangelogLintReport {
        ok: errors.is_empty(),
        has_header,
        has_unreleased,
        latest_version,
        versions,
        zh_ok: None,
        zh_versions: Vec::new(),
        zh_missing_versions: Vec::new(),
        warnings,
        errors,
    }
}

/// Lint `CHANGELOG.md` structure, SemVer ordering, non-empty sections, unique category headings, placeholder ban, and optional latest-version parity.
#[must_use]
pub fn lint_changelog_text(
    changelog_text: &str,
    expected_latest: Option<SemVer3>,
) -> ChangelogLintReport {
    validate_changelog_doc_inner(changelog_text, false, expected_latest)
}

/// Lint both `CHANGELOG.md` and `CHANGELOG.zh-CN.md` (structure, descending SemVer, deduplicated categories, and 100% version parity).
#[must_use]
pub fn lint_bilingual_changelogs(
    en_text: &str,
    zh_text: &str,
    expected_latest: Option<SemVer3>,
) -> ChangelogLintReport {
    let mut en_rep = lint_changelog_text(en_text, expected_latest);
    let zh_rep = validate_changelog_doc_inner(zh_text, true, expected_latest);
    let mut missing = Vec::new();
    for v in &en_rep.versions {
        if !zh_rep.versions.iter().any(|zv| zv == v) {
            missing.push(v.clone());
        }
    }
    if !missing.is_empty() {
        en_rep.errors.push(format!(
            "CHANGELOG.zh-CN.md is missing released version(s) present in CHANGELOG.md: {}",
            missing.join(", ")
        ));
    }
    en_rep.errors.extend(zh_rep.errors);
    en_rep.warnings.extend(zh_rep.warnings);
    en_rep.zh_versions = zh_rep.versions;
    en_rep.zh_missing_versions = missing;
    en_rep.zh_ok = Some(en_rep.errors.is_empty() && en_rep.zh_missing_versions.is_empty());
    en_rep.ok = en_rep.errors.is_empty();
    en_rep
}

/// Strip/inline-format relative markdown links whose targets do not exist under `deployed_root`.
#[must_use]
pub fn rewrite_unresolvable_doc_links_for_prod(markdown: &str, deployed_root: &Path) -> String {
    rewrite_unresolvable_doc_links_for_doc(markdown, &[deployed_root], &[])
}

/// Strip/inline-format relative markdown links whose targets do not exist under any root in `search_roots`
/// (nor in `preserved_rel_targets`), so `docs-verify` passes cleanly in minimal production homes.
#[must_use]
pub fn rewrite_unresolvable_doc_links_for_doc(
    markdown: &str,
    search_roots: &[&Path],
    preserved_rel_targets: &[&str],
) -> String {
    let mut out_lines: Vec<String> = Vec::with_capacity(markdown.lines().count() + 1);
    let mut in_fence = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            out_lines.push(line.to_owned());
            continue;
        }
        if in_fence {
            out_lines.push(line.to_owned());
            continue;
        }
        out_lines.push(rewrite_line_links(
            line,
            search_roots,
            preserved_rel_targets,
        ));
    }
    let mut joined = out_lines.join("\n");
    if markdown.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn rewrite_line_links(
    line: &str,
    search_roots: &[&Path],
    preserved_rel_targets: &[&str],
) -> String {
    let mut res = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(open_b) = rest.find('[') {
        res.push_str(&rest[..open_b]);
        let after_b = &rest[open_b + 1..];
        let Some(close_b) = after_b.find("](") else {
            res.push('[');
            rest = after_b;
            continue;
        };
        let label = &after_b[..close_b];
        let after_paren = &after_b[close_b + 2..];
        let Some(close_p) = after_paren.find(')') else {
            res.push('[');
            rest = after_b;
            continue;
        };
        let target = after_paren[..close_p].trim();
        let is_external_or_anchor = target.is_empty()
            || target.starts_with('#')
            || target.starts_with("http://")
            || target.starts_with("https://")
            || target.starts_with("mailto:");
        let path_part = target.split('#').next().unwrap_or("").trim();
        let exists_anywhere = !path_part.is_empty()
            && (preserved_rel_targets
                .iter()
                .any(|p| p.eq_ignore_ascii_case(path_part))
                || search_roots
                    .iter()
                    .any(|root| root.join(path_part).exists()));
        let keep = is_external_or_anchor || exists_anywhere;
        if keep {
            let _ = write!(res, "[{label}]({target})");
        } else if label.trim_matches('`') == path_part {
            let _ = write!(res, "`{path_part}`");
        } else {
            let _ = write!(res, "{label} (`{path_part}`)");
        }
        rest = &after_paren[close_p + 1..];
    }
    res.push_str(rest);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lint_and_prod_link_rewrite_work_cleanly() {
        let good = "# Changelog\n\n## [Unreleased]\n\n## [0.2.2] - 2026-12-01\n\n### Added\n- Great feature\n\n## [0.2.1] - 2026-12-01\n\n### Changed\n- Kernel refactor\n";
        let rep = lint_changelog_text(good, Some(SemVer3::new(0, 2, 2)));
        assert!(rep.ok, "unexpected lint errors: {:?}", rep.errors);

        let dup_hdr = "# Changelog\n\n## [Unreleased]\n\n## [0.2.2] - 2026-12-01\n\n### Added\n- A\n\n### Added\n- B\n";
        let dup_rep = lint_changelog_text(dup_hdr, Some(SemVer3::new(0, 2, 2)));
        assert!(!dup_rep.ok);
        assert!(dup_rep
            .errors
            .iter()
            .any(|e| e.contains("duplicate category heading")));

        let zh_good = "# 更新日志（Changelog）\n\n## [Unreleased]\n\n## [0.2.2] - 2026-12-01\n\n### 新增能力（Added）\n- A\n\n## [0.2.1] - 2026-12-01\n\n### 架构与变更（Changed）\n- B\n";
        let bi_ok = lint_bilingual_changelogs(good, zh_good, Some(SemVer3::new(0, 2, 2)));
        assert!(bi_ok.ok, "unexpected bilingual errors: {:?}", bi_ok.errors);
        assert_eq!(bi_ok.zh_ok, Some(true));

        let zh_missing = "# 更新日志（Changelog）\n\n## [Unreleased]\n\n## [0.2.2] - 2026-12-01\n\n### 新增能力（Added）\n- A\n";
        let bi_miss = lint_bilingual_changelogs(good, zh_missing, Some(SemVer3::new(0, 2, 2)));
        assert!(!bi_miss.ok);
        assert_eq!(bi_miss.zh_missing_versions, vec!["0.2.1".to_owned()]);

        let bad_placeholder = "# Changelog\n\n## [Unreleased]\n\n## [0.2.1] - 2026-12-01\n\n- Automated release package `v0.2.1`.\n";
        let bad_rep = lint_changelog_text(bad_placeholder, None);
        assert!(!bad_rep.ok);
        assert!(bad_rep
            .errors
            .iter()
            .any(|e| e.contains(RELEASE_PLACEHOLDER_MARKER)));

        let bad_jargon = "# Changelog\n\n## [Unreleased]\n\n### Added\n- Phase 3 cleanup\n\n## [0.2.1] - 2026-12-01\n\n### Changed\n- Stage 12 work\n";
        let bad_jargon_rep = lint_changelog_text(bad_jargon, None);
        assert!(!bad_jargon_rep.ok);
        assert!(bad_jargon_rep.errors.iter().any(|e| e.contains("Phase 3")));
        assert!(bad_jargon_rep.errors.iter().any(|e| e.contains("Stage 12")));

        let zh_bad_jargon = "# 更新日志（Changelog）\n\n## [Unreleased]\n\n## [0.2.1] - 2026-12-01\n\n### 架构与变更（Changed）\n- 零外挂第一阶段收敛\n";
        let zh_jargon_rep = validate_changelog_doc_inner(zh_bad_jargon, true, None);
        assert!(!zh_jargon_rep.ok);
        assert!(zh_jargon_rep.errors.iter().any(|e| e.contains("零外挂")));
        assert!(zh_jargon_rep.errors.iter().any(|e| e.contains("第一阶段")));

        let sec = extract_version_section(good, SemVer3::new(0, 2, 2));
        assert!(sec.is_some_and(|s| s.contains("### Added") && !s.contains("[0.2.1]")));

        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let _ = std::fs::create_dir_all(td.path().join("docs"));
        let _ = std::fs::write(td.path().join("docs/agent-telemetry-contract.md"), "# ok\n");
        let rewritten = rewrite_unresolvable_doc_links_for_prod(
            "See [`README.zh-CN.md`](README.zh-CN.md) and [contract](docs/agent-telemetry-contract.md).\n",
            td.path(),
        );
        assert!(rewritten.contains("`README.zh-CN.md`"));
        assert!(!rewritten.contains("(README.zh-CN.md)"));
        assert!(rewritten.contains("[contract](docs/agent-telemetry-contract.md)"));
    }
}
