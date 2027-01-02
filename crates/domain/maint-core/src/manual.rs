use crate::error::{MaintError, Result};
use std::fmt::Write as _;
use std::path::Path;

/// Validate that a raw byte slice is valid UTF-8 without a leading BOM and detect its line ending.
pub fn validate_utf8_no_bom_nl(raw: &[u8]) -> Result<(&str, &'static str)> {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(MaintError::InvalidConfig(
            "manual markdown must be UTF-8 without BOM".to_owned(),
        ));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|e| MaintError::InvalidConfig(format!("invalid UTF-8 manual content: {e}")))?;
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    Ok((text, nl))
}

fn find_last_history_fence_close(doc: &str) -> Result<(usize, usize)> {
    let hist_hdr = doc
        .find("## 历史记录")
        .or_else(|| doc.find("## 4."))
        .unwrap_or(0);
    let tail = &doc[hist_hdr..];
    let fence_start_rel = tail.find("```").ok_or_else(|| {
        MaintError::InvalidConfig("manual history code fence opening ``` not found".to_owned())
    })?;
    let body_start = hist_hdr + fence_start_rel + 3;
    let body_start = if doc.as_bytes().get(body_start) == Some(&b'\r')
        && doc.as_bytes().get(body_start + 1) == Some(&b'\n')
    {
        body_start + 2
    } else if doc.as_bytes().get(body_start) == Some(&b'\n') {
        body_start + 1
    } else {
        body_start
    };
    let close_rel = doc[body_start..].rfind("```").ok_or_else(|| {
        MaintError::InvalidConfig("manual history code fence closing ``` not found".to_owned())
    })?;
    Ok((body_start, body_start + close_rel))
}

/// Append a single §D history line cleanly inside the `## 历史记录` code fence before the closing ```` ``` ````.
/// Preserves existing YAML frontmatter, existing history lines (R13), and the file's dominant line ending.
pub fn append_manual_history_line(doc: &str, entry: &str) -> Result<String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(MaintError::InvalidConfig(
            "manual history entry must be a single non-empty line".to_owned(),
        ));
    }
    let nl = if doc.contains("\r\n") { "\r\n" } else { "\n" };
    let (_, fence_close) = find_last_history_fence_close(doc)?;
    let prefix = &doc[..fence_close];
    let suffix = &doc[fence_close..];
    let needs_sep = !prefix.ends_with('\n');
    let mut out = String::with_capacity(doc.len() + trimmed.len() + 8);
    out.push_str(prefix);
    if needs_sep {
        out.push_str(nl);
    }
    out.push_str(trimmed);
    out.push_str(nl);
    out.push_str(suffix);
    Ok(out)
}

/// Replace the `> **Latest Snapshot...` baseline snapshot line inside the manual without touching other content.
pub fn update_manual_snapshot_line(doc: &str, snapshot_line: &str) -> Result<String> {
    let trimmed = snapshot_line.trim();
    if !trimmed.starts_with("> **Latest Snapshot")
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return Err(MaintError::InvalidConfig(
            "snapshot_line must be a single line starting with `> **Latest Snapshot`".to_owned(),
        ));
    }
    let nl = if doc.contains("\r\n") { "\r\n" } else { "\n" };
    let lines: Vec<&str> = doc.lines().collect();
    let mut hit = false;
    let mut out = Vec::with_capacity(lines.len());
    for ln in lines {
        if !hit && ln.starts_with("> **Latest Snapshot") {
            out.push(trimmed);
            hit = true;
        } else {
            out.push(ln);
        }
    }
    if !hit {
        return Err(MaintError::InvalidConfig(
            "manual snapshot anchor line (`> **Latest Snapshot`) not found".to_owned(),
        ));
    }
    let mut joined = out.join(nl);
    if doc.ends_with('\n') {
        joined.push_str(nl);
    }
    Ok(joined)
}

/// Move older history lines beyond `keep_latest` from the manual fence into `archive_doc` via pure append (§G / R13).
/// Returns `(updated_manual, updated_archive, moved_count)`.
pub fn archive_excess_history_entries(
    doc: &str,
    archive_doc: &str,
    keep_latest: usize,
) -> Result<(String, String, usize)> {
    let keep = keep_latest.max(1);
    let nl = if doc.contains("\r\n") { "\r\n" } else { "\n" };
    let (body_start, body_end) = find_last_history_fence_close(doc)?;
    let raw_lines: Vec<&str> = doc[body_start..body_end]
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if raw_lines.len() <= keep {
        return Ok((doc.to_owned(), archive_doc.to_owned(), 0));
    }
    let split_idx = raw_lines.len() - keep;
    let to_archive = &raw_lines[..split_idx];
    let kept = &raw_lines[split_idx..];

    let mut new_manual = String::with_capacity(doc.len());
    new_manual.push_str(&doc[..body_start]);
    for ln in kept {
        new_manual.push_str(ln);
        new_manual.push_str(nl);
    }
    new_manual.push_str(&doc[body_end..]);

    let arch_nl = if archive_doc.contains("\r\n") {
        "\r\n"
    } else {
        nl
    };
    let mut new_archive = archive_doc.to_owned();
    let existing: crate::FastHashSet<&str> = archive_doc.lines().map(str::trim).collect();
    let mut appended = 0usize;
    let arch_has_fence = archive_doc.contains("```");
    if arch_has_fence && let Some(close_idx) = new_archive.rfind("```") {
        let mut insertion = String::new();
        let before = &new_archive[..close_idx];
        if !before.ends_with('\n') && !before.is_empty() {
            insertion.push_str(arch_nl);
        }
        for ln in to_archive {
            let t = ln.trim();
            if !existing.contains(t) {
                insertion.push_str(t);
                insertion.push_str(arch_nl);
                appended += 1;
            }
        }
        new_archive.insert_str(close_idx, &insertion);
        return Ok((new_manual, new_archive, appended));
    }
    if !new_archive.is_empty() && !new_archive.ends_with('\n') {
        new_archive.push_str(arch_nl);
    }
    for ln in to_archive {
        let t = ln.trim();
        if !existing.contains(t) {
            new_archive.push_str(t);
            new_archive.push_str(arch_nl);
            appended += 1;
        }
    }
    Ok((new_manual, new_archive, appended))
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
