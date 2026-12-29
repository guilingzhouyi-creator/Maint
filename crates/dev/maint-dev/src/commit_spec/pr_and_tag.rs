//! PR body and annotated release-tag message validators built on [`super`] rules.

use super::{
    CommitSpecMode, CommitSpecReport, check_encoding_and_uris, check_jargon,
    has_verification_status, inspect_trailer_line, validate_header,
};
use maint_core::SemVer3;

const REQUIRED_PR_SECTIONS: &[&str] = &[
    "## Summary",
    "## Scope",
    "## Safety & Contracts",
    "## Verification Gate",
];

const PR_PLACEHOLDERS: &[&str] = &[
    "Describe what changed and why",
    "Fixes #123",
    "Closes #123",
    "TODO",
    "TBD",
    "FIXME",
];

fn extract_section_lines<'a>(lines: &'a [&'a str], heading: &str) -> Option<&'a [&'a str]> {
    let start = lines.iter().position(|l| l.trim() == heading)?;
    let rest = &lines[start + 1..];
    let end = rest
        .iter()
        .position(|l| l.trim().starts_with("## "))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

fn is_checked_box(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("- [x] ")
        || t.starts_with("- [X] ")
        || t.starts_with("* [x] ")
        || t.starts_with("* [X] ")
}

/// Validate a Pull Request title and body against the repository PR template & commit specification.
#[must_use]
pub fn validate_pr_body(title: &str, body: &str) -> CommitSpecReport {
    let mut rep = CommitSpecReport::empty(CommitSpecMode::PrBody);
    check_encoding_and_uris(title, &mut rep);
    check_encoding_and_uris(body, &mut rep);

    let trimmed_title = title.trim();
    if trimmed_title.is_empty() {
        rep.push(
            "CS001",
            1,
            "empty PR title",
            "Provide `<type>(<scope>): <subject>` matching repository commit rules.",
        );
    } else if trimmed_title.starts_with("Merge ") || trimmed_title.starts_with("Revert ") {
        rep.header = Some(trimmed_title.to_owned());
    } else {
        validate_header(trimmed_title, 1, &mut rep);
    }

    let lines: Vec<&str> = body.lines().collect();
    if body.trim().is_empty() {
        rep.push(
            "CS007",
            1,
            "empty PR body",
            "Fill out `.github/PULL_REQUEST_TEMPLATE.md` sections (`Summary`, `Scope`, `Safety & Contracts`, `Verification Gate`).",
        );
        return rep;
    }

    for section in REQUIRED_PR_SECTIONS {
        if extract_section_lines(&lines, section).is_none() {
            rep.push(
                "CS007",
                1,
                format!("missing required PR section `{section}`"),
                format!("Add heading `{section}` from `.github/PULL_REQUEST_TEMPLATE.md`."),
            );
        }
    }

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        for ph in PR_PLACEHOLDERS {
            if (*ph == "TODO" || *ph == "TBD" || *ph == "FIXME") && trimmed.contains(ph) {
                let is_lint_quote = trimmed.contains("`TODO`")
                    || trimmed.contains("`TBD`")
                    || trimmed.contains("`FIXME`");
                if !is_lint_quote {
                    rep.push(
                        "CS007",
                        idx + 1,
                        format!("placeholder token `{ph}` left in PR body"),
                        "Replace all placeholders with factual details before merging.",
                    );
                }
            } else if *ph != "TODO" && *ph != "TBD" && *ph != "FIXME" && trimmed.contains(ph) {
                let is_example_code =
                    trimmed.contains("`Fixes #123`") || trimmed.contains("`Closes #123`");
                if !is_example_code {
                    rep.push(
                        "CS007",
                        idx + 1,
                        format!("unreplaced template placeholder `{ph}` in PR body"),
                        "Replace template guidance text with concrete change details.",
                    );
                }
            }
        }
    }

    if let Some(summary_lines) = extract_section_lines(&lines, "## Summary") {
        let substantive = summary_lines
            .iter()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with("<!--") && !t.ends_with("-->")
            })
            .count();
        rep.bullets_count = substantive;
        if substantive == 0 {
            rep.push(
                "CS007",
                1,
                "`## Summary` section is empty",
                "Explain what changed, why it changed, and key failure boundaries.",
            );
        }
    }

    if let Some(scope_lines) = extract_section_lines(&lines, "## Scope")
        && !scope_lines.iter().any(|l| is_checked_box(l))
    {
        rep.push(
            "CS004",
            1,
            "`## Scope` must have at least one checked item (`- [x]`)",
            "Check the affected area(s) under `## Scope`.",
        );
    }

    if let Some(verif_lines) = extract_section_lines(&lines, "## Verification Gate") {
        let has_checked = verif_lines.iter().any(|l| is_checked_box(l));
        let has_status_text = verif_lines
            .iter()
            .any(|l| has_verification_status(l) && !l.trim().is_empty());
        rep.has_verification = has_checked || has_status_text;
        if !rep.has_verification {
            rep.push(
                "CS008",
                1,
                "`## Verification Gate` requires at least one checked gate (`- [x]`) or explicit PASS/SKIPPED note",
                "Check executed verification items or record exact command outcomes.",
            );
        }
    }

    let mut has_breaking_trailer = false;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let (_, is_breaking) = inspect_trailer_line(trimmed, idx + 1, &mut rep);
        if is_breaking {
            has_breaking_trailer = true;
        }
    }
    if rep.breaking != has_breaking_trailer {
        if rep.breaking {
            rep.push(
                "CS009",
                1,
                "PR title contains `!` breaking marker without `BREAKING CHANGE:` in PR body",
                "Add `BREAKING CHANGE: <migration instructions>` in PR body or remove `!`.",
            );
        } else {
            rep.push(
                "CS009",
                1,
                "PR body contains `BREAKING CHANGE:` without `!` marker in PR title",
                "Add `!` before `:` in the PR title.",
            );
        }
    }

    let combined = format!("{trimmed_title}\n{body}");
    check_jargon(&combined, &mut rep);
    rep
}

/// Validate a Pull Request body with additional track-specific governance checks.
#[must_use]
pub fn validate_pr_body_for_track(
    title: &str,
    body: &str,
    track: &str,
    has_allow_cross_zone: bool,
) -> CommitSpecReport {
    let mut rep = validate_pr_body(title, body);
    if track == crate::git_merge_pr_policy::TRACK_MIXED {
        if !has_allow_cross_zone {
            rep.push(
                "CS013",
                1,
                "cross-zone PR mixes `os/` and host `crates/` without `allow-cross-zone` label",
                "Split into separate OS and Host PRs, or add `allow-cross-zone` with justification.",
            );
        } else if !crate::git_merge_pr_policy::has_cross_zone_justification(body) {
            rep.push(
                "CS013",
                1,
                "cross-zone PR lacks non-empty `Cross-Zone Justification: <reason>`",
                "Explain why splitting is impossible and include a dual-side rollback plan.",
            );
        }
    }
    rep
}

/// Validate an annotated release tag message (`vX.Y.Z`) against release provenance rules.
#[must_use]
pub fn validate_release_tag_message(version: &str, raw_msg: &str) -> CommitSpecReport {
    let mut rep = CommitSpecReport::empty(CommitSpecMode::ReleaseTag);
    let clean_ver = version.trim().trim_start_matches('v');
    if SemVer3::parse_cli(clean_ver).is_err() {
        rep.push(
            "CS002",
            1,
            format!("invalid release version `{version}` (expected `X.Y.Z`)"),
            "Pass a valid SemVer version such as `5.0.0`.",
        );
        return rep;
    }
    check_encoding_and_uris(raw_msg, &mut rep);

    let all_lines: Vec<&str> = raw_msg.lines().collect();
    let Some((hdr_idx, raw_hdr)) = all_lines
        .iter()
        .enumerate()
        .find(|(_, l)| !l.trim().is_empty())
    else {
        rep.push(
            "CS001",
            1,
            "empty release tag message",
            format!("Use `release(v{clean_ver}): <summary>`, blank line, change bullets, `Verification:`, `Checksums:`, and `SBOM:`."),
        );
        return rep;
    };

    let header = raw_hdr.trim();
    rep.header = Some(header.to_owned());
    let expected_prefix_a = format!("release(v{clean_ver}): ");
    let expected_prefix_b = format!("Maint v{clean_ver}");
    let header_ok = header
        .strip_prefix(&expected_prefix_a)
        .is_some_and(|s| s.trim().chars().count() >= 6)
        || header == expected_prefix_b
        || header
            .strip_prefix(&format!("{expected_prefix_b} - "))
            .is_some_and(|s| s.trim().chars().count() >= 6);
    if !header_ok {
        rep.push(
            "CS002",
            hdr_idx + 1,
            format!("invalid release tag header `{header}` for version `{clean_ver}`"),
            format!(
                "Start with `release(v{clean_ver}): <summary>` or `Maint v{clean_ver} - <summary>`."
            ),
        );
    }

    let after = &all_lines[hdr_idx + 1..];
    match after.first().map(|l| l.trim()) {
        None => {
            rep.push(
                "CS006",
                hdr_idx + 2,
                "release tag message must include a structured body after a blank line",
                "Add a blank line followed by summary bullets, `Verification:`, `Checksums:`, and `SBOM:`.",
            );
        }
        Some(second) if !second.is_empty() => {
            rep.push(
                "CS006",
                hdr_idx + 2,
                "missing blank line between release tag header and body",
                "Insert a blank line after the tag header.",
            );
        }
        _ => {}
    }

    let mut bullets = 0usize;
    let mut has_verif = false;
    let mut has_checksums = false;
    let mut has_sbom = false;

    for (offset, raw_line) in after.iter().enumerate() {
        let line_no = hdr_idx + 2 + offset;
        let t = raw_line.trim();
        if t.is_empty() {
            continue;
        }
        let low = t.to_ascii_lowercase();
        if low.starts_with("verification:") {
            if has_verification_status(t) {
                has_verif = true;
            } else {
                rep.push(
                    "CS008",
                    line_no,
                    "`Verification:` in release tag must state observed status (`PASS`/`FAIL`/`SKIPPED`)",
                    "Example: `Verification: main CI green; release.yml builds and verifies bundle (PASS)`.",
                );
            }
            continue;
        }
        if low.starts_with("checksums:") || low.contains("sha256sums") || low.contains("sha-256") {
            has_checksums = true;
        }
        if low.starts_with("sbom:") || low.contains("cyclonedx") || low.contains("cdx.json") {
            has_sbom = true;
        }
        if t.starts_with("- ") || t.starts_with("* ") {
            bullets += 1;
        }
    }

    rep.bullets_count = bullets;
    rep.has_verification = has_verif;

    if bullets == 0 {
        rep.push(
            "CS007",
            hdr_idx + 2,
            "release tag message requires at least one change summary bullet (`- ...`)",
            "Summarize the headline release changes as `- ...` bullets.",
        );
    }
    if !has_verif {
        rep.push(
            "CS008",
            hdr_idx + 2,
            "release tag message missing `Verification:` section with explicit status",
            "Add `Verification: main CI green + release.yml gates (PASS)`.",
        );
    }
    if !has_checksums {
        rep.push(
            "CS008",
            hdr_idx + 2,
            "release tag message missing `Checksums:` / `SHA256SUMS` reference",
            format!("Add `Checksums: SHA256SUMS-v{clean_ver}.txt`."),
        );
    }
    if !has_sbom {
        rep.push(
            "CS008",
            hdr_idx + 2,
            "release tag message missing `SBOM:` / CycloneDX reference",
            format!("Add `SBOM: maint-v{clean_ver}-sbom.cdx.json (CycloneDX 1.5)`."),
        );
    }

    check_jargon(raw_msg, &mut rep);
    rep
}
