use crate::error::{MaintError, Result};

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

/// Replace the `> **最近快照...` baseline snapshot line inside the manual without touching other content.
pub fn update_manual_snapshot_line(doc: &str, snapshot_line: &str) -> Result<String> {
    let trimmed = snapshot_line.trim();
    if !trimmed.starts_with("> **最近快照") || trimmed.contains('\n') || trimmed.contains('\r')
    {
        return Err(MaintError::InvalidConfig(
            "snapshot_line must be a single line starting with `> **最近快照`".to_owned(),
        ));
    }
    let nl = if doc.contains("\r\n") { "\r\n" } else { "\n" };
    let lines: Vec<&str> = doc.lines().collect();
    let mut hit = false;
    let mut out = Vec::with_capacity(lines.len());
    for ln in lines {
        if !hit && ln.starts_with("> **最近快照") {
            out.push(trimmed);
            hit = true;
        } else {
            out.push(ln);
        }
    }
    if !hit {
        return Err(MaintError::InvalidConfig(
            "manual snapshot anchor line (`> **最近快照`) not found".to_owned(),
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
    let existing: std::collections::HashSet<&str> = archive_doc.lines().map(str::trim).collect();
    let mut appended = 0usize;
    let arch_has_fence = archive_doc.contains("```");
    if arch_has_fence {
        if let Some(close_idx) = new_archive.rfind("```") {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_history_preserves_frontmatter_and_inserts_inside_fence() {
        let doc = "---\nmanual_version: 6.0\n---\n\n> **最近快照（old）**：M1=100 GB\n\n## 历史记录\n\n```\n[v5.15|2026-11-24] old1\n[v5.16|2026-12-02] old2\n```\n";
        let res_app = append_manual_history_line(doc, "[v6.0|2026-12-02] new3");
        assert!(res_app.is_ok(), "append failed: {:?}", res_app.err());
        let Ok(updated) = res_app else { return };
        assert!(updated.starts_with("---\nmanual_version: 6.0\n---"));
        assert!(updated.contains("[v5.16|2026-12-02] old2\n[v6.0|2026-12-02] new3\n```"));

        let res_snap = update_manual_snapshot_line(&updated, "> **最近快照（new）**：M1=167 GB");
        assert!(res_snap.is_ok(), "snapshot failed: {:?}", res_snap.err());
        let Ok(snap) = res_snap else { return };
        assert!(snap.contains("> **最近快照（new）**：M1=167 GB\n"));
        assert!(!snap.contains("最近快照（old）"));
    }

    #[test]
    fn archive_excess_entries_appends_idempotently_into_archive_fence() {
        let doc =
            "## 历史记录\n\n```\n[v5.14|a] e1\n[v5.15|b] e2\n[v5.16|c] e3\n[v6.0|d] e4\n```\n";
        let arch = "# Archive\n\n```\n[v5.13|0] e0\n```\n";
        let res = archive_excess_history_entries(doc, arch, 3);
        assert!(res.is_ok(), "archive failed: {:?}", res.err());
        let Ok((m2, a2, moved)) = res else { return };
        assert_eq!(moved, 1);
        assert!(!m2.contains("[v5.14|a] e1"));
        assert!(m2.contains("[v5.15|b] e2\n[v5.16|c] e3\n[v6.0|d] e4\n```"));
        assert!(a2.contains("[v5.13|0] e0\n[v5.14|a] e1\n```"));
    }

    #[test]
    fn validate_utf8_no_bom_rejects_bom() {
        let bom = b"\xEF\xBB\xBFhello";
        assert!(validate_utf8_no_bom_nl(bom).is_err());
        assert_eq!(validate_utf8_no_bom_nl(b"a\nb").ok(), Some(("a\nb", "\n")));
    }
}
