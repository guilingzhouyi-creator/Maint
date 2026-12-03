#[cfg(feature = "dev-ops")]
use crate::error::{MaintError, Result};
#[cfg(feature = "dev-ops")]
use crate::sync::{read_utf8_no_bom, write_atomic_utf8};
use crate::version::SemVer3;
#[cfg(feature = "dev-ops")]
use serde::Deserialize;
use serde::Serialize;
#[cfg(feature = "dev-ops")]
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

pub const RELEASE_PLACEHOLDER_MARKER: &str = "Automated release package";

#[cfg(feature = "dev-ops")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecommendedBump {
    Patch,
    Minor,
    Major,
}

#[cfg(feature = "dev-ops")]
impl RecommendedBump {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
        }
    }
}

#[cfg(feature = "dev-ops")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChangelogSection {
    Breaking,
    Added,
    Fixed,
    Performance,
    Changed,
}

#[cfg(feature = "dev-ops")]
impl ChangelogSection {
    #[must_use]
    pub const fn heading(self) -> &'static str {
        match self {
            Self::Breaking => "### Breaking Changes",
            Self::Added => "### Added",
            Self::Fixed => "### Fixed",
            Self::Performance => "### Performance",
            Self::Changed => "### Changed",
        }
    }
}

#[cfg(feature = "dev-ops")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GitCommitInput {
    pub hash: String,
    #[serde(rename = "shortHash")]
    pub short_hash: String,
    pub subject: String,
    pub body: String,
    #[serde(rename = "dateIso")]
    pub date_iso: String,
}

#[cfg(feature = "dev-ops")]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ParsedCommit {
    #[serde(rename = "shortHash")]
    pub short_hash: String,
    pub kind: String,
    pub scope: Option<String>,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    pub breaking: bool,
    #[serde(rename = "section", default)]
    pub section_name: String,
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
    pub errors: Vec<String>,
}

#[cfg(feature = "dev-ops")]
const VALID_TYPES: &[&str] = &[
    "feat", "fix", "perf", "refactor", "docs", "style", "test", "build", "ci", "chore",
];

#[cfg(feature = "dev-ops")]
/// Parse custom git log stream formatted with `--format=%H%x1f%h%x1f%s%x1f%b%x1f%ad%x1e --date=short`.
#[must_use]
pub fn parse_git_log_records(raw: &str) -> Vec<GitCommitInput> {
    let mut out = Vec::new();
    for rec in raw.split('\x1e') {
        let trimmed_rec = rec.trim_matches(|c: char| c == '\r' || c == '\n');
        if trimmed_rec.trim().is_empty() {
            continue;
        }
        let mut fields = trimmed_rec.splitn(5, '\x1f');
        let Some(hash) = fields.next().map(str::trim) else {
            continue;
        };
        let Some(short_hash) = fields.next().map(str::trim) else {
            continue;
        };
        let Some(subject) = fields.next().map(str::trim) else {
            continue;
        };
        let body = fields.next().unwrap_or("").trim().to_owned();
        let date_iso = fields.next().unwrap_or("").trim().to_owned();
        if hash.is_empty() || subject.is_empty() {
            continue;
        }
        out.push(GitCommitInput {
            hash: hash.to_owned(),
            short_hash: short_hash.to_owned(),
            subject: subject.to_owned(),
            body,
            date_iso,
        });
    }
    out
}

#[cfg(feature = "dev-ops")]
fn split_conventional_header(subject: &str) -> Option<(&str, Option<&str>, bool, &str)> {
    let colon_idx = subject.find(':')?;
    let head = subject[..colon_idx].trim_end();
    let desc = subject[colon_idx + 1..].trim();
    if desc.is_empty() {
        return None;
    }
    let (head_no_bang, breaking) = match head.strip_suffix('!') {
        Some(h) => (h, true),
        None => (head, false),
    };
    let (kind, scope) = if let Some(open_p) = head_no_bang.find('(') {
        if !head_no_bang.ends_with(')') {
            return None;
        }
        let k = head_no_bang[..open_p].trim();
        let s = head_no_bang[open_p + 1..head_no_bang.len() - 1].trim();
        if s.is_empty() {
            return None;
        }
        (k, Some(s))
    } else {
        (head_no_bang.trim(), None)
    };
    if kind.is_empty() || !kind.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    Some((kind, scope, breaking, desc))
}

#[cfg(feature = "dev-ops")]
/// Validate commit message file/content against Conventional Commits (allowing `Merge` / `Revert`).
pub fn validate_commit_message(raw_msg: &str) -> Result<()> {
    let first_line = raw_msg
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| {
            MaintError::InvalidConfig(
                "empty commit message: missing Conventional Commit header".to_owned(),
            )
        })?;

    if first_line.starts_with("Merge ") || first_line.starts_with("Revert ") {
        return Ok(());
    }

    let Some((kind, scope_opt, _, desc)) = split_conventional_header(first_line) else {
        return Err(MaintError::InvalidConfig(format!(
            "invalid commit header `{first_line}`: expected `<type>(<scope>): <subject>` (e.g., `feat(cli): add changelog sync`)"
        )));
    };
    if !VALID_TYPES.contains(&kind) {
        return Err(MaintError::InvalidConfig(format!(
            "unknown commit type `{kind}` in `{first_line}`; allowed: {}",
            VALID_TYPES.join(", ")
        )));
    }
    if let Some(scope) = scope_opt {
        let valid_scope = scope.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b',' | b'/' | b' ')
        });
        if !valid_scope {
            return Err(MaintError::InvalidConfig(format!(
                "invalid characters in commit scope `({scope})`"
            )));
        }
    }
    if desc.chars().count() < 3 {
        return Err(MaintError::InvalidConfig(format!(
            "commit subject description `{desc}` is too short (min 3 characters)"
        )));
    }
    Ok(())
}

#[cfg(feature = "dev-ops")]
/// Extract structured non-trailer bullet details from a commit message body.
#[must_use]
pub fn extract_commit_details(body: &str) -> Vec<String> {
    let mut details = Vec::new();
    for raw_line in body.lines() {
        let tr = raw_line.trim();
        if tr.is_empty() || tr.starts_with('#') {
            continue;
        }
        let low = tr.to_ascii_lowercase();
        if low.starts_with("breaking change:")
            || low.starts_with("breaking-change:")
            || low.starts_with("signed-off-by:")
            || low.starts_with("co-authored-by:")
            || low.starts_with("reviewed-by:")
            || low.starts_with("acked-by:")
        {
            continue;
        }
        let cleaned = tr
            .strip_prefix("- ")
            .or_else(|| tr.strip_prefix("* "))
            .unwrap_or(tr)
            .trim();
        if !cleaned.is_empty() {
            details.push(cleaned.to_owned());
            if details.len() >= 12 {
                break;
            }
        }
    }
    details
}

#[cfg(feature = "dev-ops")]
/// Parse one git commit into structured changelog metadata, filtering release-chore commits.
#[must_use]
pub fn parse_conventional_commit(c: &GitCommitInput) -> Option<ParsedCommit> {
    let subj = c.subject.trim();
    if subj.is_empty() || subj.starts_with("Merge ") {
        return None;
    }
    let body_breaking = c
        .body
        .lines()
        .any(|l| l.starts_with("BREAKING CHANGE:") || l.starts_with("BREAKING-CHANGE:"));
    let details = extract_commit_details(&c.body);

    if let Some((kind, scope, head_bang, desc)) = split_conventional_header(subj) {
        if kind == "chore"
            && scope == Some("release")
            && (desc.starts_with('v') || desc.contains("release"))
        {
            return None;
        }
        let breaking = head_bang || body_breaking;
        let sec = if breaking {
            ChangelogSection::Breaking
        } else {
            match kind {
                "feat" => ChangelogSection::Added,
                "fix" => ChangelogSection::Fixed,
                "perf" => ChangelogSection::Performance,
                _ => ChangelogSection::Changed,
            }
        };
        return Some(ParsedCommit {
            short_hash: c.short_hash.clone(),
            kind: kind.to_owned(),
            scope: scope.map(str::to_owned),
            description: desc.to_owned(),
            details,
            breaking,
            section_name: sec.heading().to_owned(),
        });
    }

    let sec = if body_breaking {
        ChangelogSection::Breaking
    } else {
        ChangelogSection::Changed
    };
    Some(ParsedCommit {
        short_hash: c.short_hash.clone(),
        kind: "chore".to_owned(),
        scope: None,
        description: subj.to_owned(),
        details,
        breaking: body_breaking,
        section_name: sec.heading().to_owned(),
    })
}

#[cfg(feature = "dev-ops")]
/// Convert raw git commits into filtered `ParsedCommit` items.
#[must_use]
pub fn parse_commits_for_changelog(commits: &[GitCommitInput]) -> Vec<ParsedCommit> {
    commits
        .iter()
        .filter_map(parse_conventional_commit)
        .collect()
}

#[cfg(feature = "dev-ops")]
/// SemVer release scope tier derived objectively from changed files, breaking markers, and commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeImpactTier {
    /// Docs-only, tests, CI, localized bugfix/optimization, or single-crate patch (PATCH `0.x.Y -> 0.x.Y+1`).
    Small,
    /// Cross-crate feature/engine work, config/CLI/MCP schema evolution, or multi-crate `feat` (MINOR only with explicit opt-in; conservative PATCH by default when `0.x`).
    Medium,
    /// Incompatible config/protocol/CLI removal (`BREAKING CHANGE` / `!`) or explicit MAJOR governance release.
    Large,
}

#[cfg(feature = "dev-ops")]
impl ChangeImpactTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
        }
    }
}

#[cfg(feature = "dev-ops")]
/// Objective decision record separating small patch maintenance from architectural/breaking version bumps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BumpClassificationReport {
    pub recommended: RecommendedBump,
    #[serde(rename = "impactTier")]
    pub impact_tier: ChangeImpactTier,
    #[serde(rename = "touchedCrates")]
    pub touched_crates: Vec<String>,
    #[serde(rename = "publicContractFiles")]
    pub public_contract_files: Vec<String>,
    pub rationale: Vec<String>,
}

#[cfg(feature = "dev-ops")]
const CORE_RUNTIME_CRATES: &[&str] = &[
    "maint-core",
    "maint-win32",
    "maint-analytics",
    "maint-cli",
    "maintd-user",
    "maintd-sys",
];

#[cfg(feature = "dev-ops")]
/// Classify change scope from `git diff --numstat` areas + parsed conventional commits.
/// Keeps SemVer conservative on `0.x` releases so routine patches/tuning never jump minor versions unnecessarily.
#[must_use]
pub fn classify_bump_from_commits_and_diff(
    commits: &[ParsedCommit],
    changes: &crate::release_report::ReleaseChangeSummary,
) -> BumpClassificationReport {
    let mut touched_crates: Vec<String> = Vec::new();
    let mut public_contract_files: Vec<String> = Vec::new();
    let mut total_code_lines = 0usize;

    for area in &changes.areas {
        if CORE_RUNTIME_CRATES.contains(&area.area.as_str()) {
            touched_crates.push(area.area.clone());
            total_code_lines = total_code_lines.saturating_add(area.insertions + area.deletions);
        }
        for path in if area.all_paths.is_empty() {
            &area.sample_paths
        } else {
            &area.all_paths
        } {
            let norm = path.replace('\\', "/");
            if norm.ends_with("src/cli_args.rs")
                || norm.ends_with("src/mcp_server.rs")
                || norm.ends_with("src/config/policy.rs")
                || norm.ends_with("src/audit/rules.rs")
                || norm.ends_with("Cargo.toml")
            {
                public_contract_files.push(norm);
            }
        }
    }
    touched_crates.sort();
    touched_crates.dedup();
    public_contract_files.sort();
    public_contract_files.dedup();

    let has_breaking = commits.iter().any(|c| c.breaking);
    let has_feat = commits.iter().any(|c| c.kind == "feat");
    let mut rationale = Vec::new();

    if has_breaking {
        rationale
            .push("contains explicit breaking commit marker (`!` / `BREAKING CHANGE`)".to_owned());
        return BumpClassificationReport {
            recommended: RecommendedBump::Major,
            impact_tier: ChangeImpactTier::Large,
            touched_crates,
            public_contract_files,
            rationale,
        };
    }

    let doc_or_ops_only = touched_crates.is_empty() && changes.files_changed > 0;
    let is_cross_crate_feat = has_feat
        && (touched_crates.len() >= 3
            || (!public_contract_files.is_empty() && total_code_lines >= 250));
    let has_broad_contract_breaking = !public_contract_files.is_empty() && total_code_lines >= 600;

    if doc_or_ops_only {
        rationale.push(
            "only docs/CI/baseline/config files changed (zero runtime crate diffs) -> Small (PATCH)"
                .to_owned(),
        );
        return BumpClassificationReport {
            recommended: RecommendedBump::Patch,
            impact_tier: ChangeImpactTier::Small,
            touched_crates,
            public_contract_files,
            rationale,
        };
    }

    if is_cross_crate_feat {
        rationale.push(format!(
            "`feat` spans {} runtime crate(s) / {} public contract file(s) ({total_code_lines} lines) -> Medium (MINOR candidate with --follow-commits; PATCH conservative default)",
            touched_crates.len(),
            public_contract_files.len()
        ));
        return BumpClassificationReport {
            recommended: RecommendedBump::Minor,
            impact_tier: ChangeImpactTier::Medium,
            touched_crates,
            public_contract_files,
            rationale,
        };
    }

    if has_broad_contract_breaking {
        rationale.push(format!(
            "large multi-contract refactor ({} contract file(s), {total_code_lines} lines) without `feat` -> Small/Conservative PATCH (pass --bump-minor only if API surface intentionally expanded)",
            public_contract_files.len()
        ));
    } else if has_feat {
        rationale.push(format!(
            "localized `feat` ({} crate(s), {total_code_lines} lines) kept conservative -> PATCH",
            touched_crates.len()
        ));
    } else {
        rationale.push(format!(
            "bugfix/perf/refactor/chore scope across {} crate(s) ({total_code_lines} lines) -> PATCH",
            touched_crates.len()
        ));
    }

    BumpClassificationReport {
        recommended: RecommendedBump::Patch,
        impact_tier: ChangeImpactTier::Small,
        touched_crates,
        public_contract_files,
        rationale,
    }
}

#[cfg(feature = "dev-ops")]
/// Recommend next SemVer bump tier strictly from parsed commit semantics.
#[must_use]
pub fn recommend_bump_from_commits(commits: &[ParsedCommit]) -> RecommendedBump {
    if commits.iter().any(|c| c.breaking) {
        return RecommendedBump::Major;
    }
    if commits.iter().any(|c| c.kind == "feat") {
        return RecommendedBump::Minor;
    }
    RecommendedBump::Patch
}

#[cfg(feature = "dev-ops")]
/// Extract trimmed body directly beneath `## [Unreleased]` up to the next `## [` heading.
#[must_use]
pub fn extract_unreleased_body(changelog_text: &str) -> String {
    let lines: Vec<&str> = changelog_text.lines().collect();
    let Some(unrel_idx) = lines
        .iter()
        .position(|l| l.trim().eq_ignore_ascii_case("## [Unreleased]"))
    else {
        return String::new();
    };
    let next_idx = lines[unrel_idx + 1..]
        .iter()
        .position(|l| l.trim_start().starts_with("## [") || l.trim_start().starts_with('['))
        .map_or(lines.len(), |rel| unrel_idx + 1 + rel);
    lines[unrel_idx + 1..next_idx].join("\n").trim().to_owned()
}

#[cfg(feature = "dev-ops")]
/// Render parsed commits grouped into Keep-a-Changelog sections, deduplicating short hashes already present in `filter_existing`.
#[must_use]
pub fn render_commits_markdown(commits: &[ParsedCommit], filter_existing: &str) -> String {
    let mut by_sec: BTreeMap<usize, (&str, Vec<&ParsedCommit>)> = BTreeMap::new();
    for c in commits {
        if !c.short_hash.is_empty() && filter_existing.contains(&c.short_hash) {
            continue;
        }
        let (order, heading) = match c.section_name.as_str() {
            "### Breaking Changes" => (0, "### Breaking Changes"),
            "### Added" => (1, "### Added"),
            "### Fixed" => (2, "### Fixed"),
            "### Performance" => (3, "### Performance"),
            _ => (4, "### Changed"),
        };
        by_sec
            .entry(order)
            .or_insert_with(|| (heading, Vec::new()))
            .1
            .push(c);
    }

    let mut out = String::new();
    for (_, (heading, list)) in by_sec {
        if list.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(out, "{heading}");
        for c in list {
            let line = match c.scope.as_deref() {
                Some(sc) if !sc.is_empty() => {
                    format!("- **{sc}**: {} (`{}`)", c.description, c.short_hash)
                }
                _ => format!("- {} (`{}`)", c.description, c.short_hash),
            };
            out.push_str(&line);
            out.push('\n');
            for detail in &c.details {
                let _ = writeln!(out, "  - {detail}");
            }
        }
    }
    out.trim_end().to_owned()
}

#[cfg(feature = "dev-ops")]
/// Compose release notes by fusing curated `## [Unreleased]` content with deduplicated commit sections.
pub fn compose_release_body(
    changelog_text: &str,
    commits: &[ParsedCommit],
    allow_empty: bool,
) -> Result<String> {
    let curated = extract_unreleased_body(changelog_text);
    let generated = render_commits_markdown(commits, &curated);

    match (curated.is_empty(), generated.is_empty()) {
        (true, true) => {
            if allow_empty {
                Ok("- Maintenance release.".to_owned())
            } else {
                Err(MaintError::InvalidConfig(
                    "no changes found in CHANGELOG.md [Unreleased] or non-release commits since previous tag (pass --allow-empty-changelog to override)"
                        .to_owned(),
                ))
            }
        }
        (false, true) => Ok(curated),
        (true, false) => Ok(generated),
        (false, false) => Ok(format!("{curated}\n\n{generated}")),
    }
}

#[cfg(feature = "dev-ops")]
/// Sync new unreleased commits idempotently into `## [Unreleased]` of `CHANGELOG.md`.
pub fn sync_unreleased_section(changelog_path: &Path, commits: &[ParsedCommit]) -> Result<bool> {
    let text = read_utf8_no_bom(changelog_path)?;
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let curated = extract_unreleased_body(&text);
    let rendered = render_commits_markdown(commits, &curated);
    if rendered.is_empty() {
        return Ok(false);
    }

    let lines: Vec<&str> = text.lines().collect();
    let Some(unrel_idx) = lines
        .iter()
        .position(|l| l.trim().eq_ignore_ascii_case("## [Unreleased]"))
    else {
        return Err(MaintError::InvalidConfig(format!(
            "missing `## [Unreleased]` header in {}",
            changelog_path.display()
        )));
    };
    let next_idx = lines[unrel_idx + 1..]
        .iter()
        .position(|l| l.trim_start().starts_with("## ["))
        .map_or(lines.len(), |rel| unrel_idx + 1 + rel);

    let merged = if curated.is_empty() {
        rendered
    } else {
        format!("{curated}\n\n{rendered}")
    };

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 16);
    for l in &lines[..=unrel_idx] {
        out.push((*l).to_owned());
    }
    out.push(String::new());
    for l in merged.lines() {
        out.push(l.to_owned());
    }
    out.push(String::new());
    for l in &lines[next_idx..] {
        out.push((*l).to_owned());
    }

    let mut final_text = out.join(eol);
    if text.ends_with('\n') {
        final_text.push_str(eol);
    }
    write_atomic_utf8(changelog_path, &final_text)?;
    Ok(true)
}

/// Extract the full markdown block for `## [X.Y.Z]` from `CHANGELOG.md`.
#[must_use]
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

/// Lint `CHANGELOG.md` structure, SemVer ordering, non-empty sections, placeholder ban, and optional latest-version parity.
#[must_use]
pub fn lint_changelog_text(
    changelog_text: &str,
    expected_latest: Option<SemVer3>,
) -> ChangelogLintReport {
    let mut errors = Vec::new();
    let lines: Vec<&str> = changelog_text.lines().collect();
    let has_header = lines
        .iter()
        .any(|l| l.trim_start().starts_with("# Changelog"));
    if !has_header {
        errors.push("missing `# Changelog` top heading".to_owned());
    }
    let has_unreleased = lines
        .iter()
        .any(|l| l.trim().eq_ignore_ascii_case("## [Unreleased]"));
    if !has_unreleased {
        errors.push("missing `## [Unreleased]` heading".to_owned());
    }

    let mut headings: Vec<(usize, SemVer3, String)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let tr = line.trim();
        if !tr.starts_with("## [") || tr.eq_ignore_ascii_case("## [Unreleased]") {
            continue;
        }
        let Some(close_br) = tr.find(']') else {
            errors.push(format!("L{}: malformed version heading `{tr}`", idx + 1));
            continue;
        };
        let ver_str = &tr[4..close_br];
        match SemVer3::parse_strict(ver_str) {
            Ok(v) => {
                let rest = tr[close_br + 1..].trim();
                let Some(date_s) = rest.strip_prefix('-').map(str::trim) else {
                    errors.push(format!(
                        "L{}: version heading `{tr}` missing ` - YYYY-MM-DD` date",
                        idx + 1
                    ));
                    continue;
                };
                if !is_yyyy_mm_dd(date_s) {
                    errors.push(format!(
                        "L{}: invalid release date `{date_s}` (expected YYYY-MM-DD)",
                        idx + 1
                    ));
                }
                headings.push((idx, v, ver_str.to_owned()));
            }
            Err(e) => {
                errors.push(format!("L{}: invalid version in `{tr}`: {e}", idx + 1));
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
            errors.push(format!("version section [{ver_str}] has empty body"));
        }
        if sec_lines
            .iter()
            .any(|l| l.contains(RELEASE_PLACEHOLDER_MARKER))
        {
            errors.push(format!(
                "version section [{ver_str}] contains disallowed `{RELEASE_PLACEHOLDER_MARKER}` placeholder"
            ));
        }
        if i > 0 {
            let prev_ver = headings[i - 1].1;
            if ver >= prev_ver {
                errors.push(format!(
                    "versions must be strictly descending: [{prev_ver}] followed by [{ver}]"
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
                "latest CHANGELOG version `{}` does not match workspace Cargo.toml `{exp_str}`",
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
        errors,
    }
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

    #[cfg(feature = "dev-ops")]
    #[test]
    fn conventional_commit_parser_and_recommender_handle_all_tiers() {
        assert!(validate_commit_message("feat(cli): add changelog lint\n\n# comment").is_ok());
        assert!(validate_commit_message("Merge pull request #12 from main").is_ok());
        assert!(validate_commit_message("update random stuff").is_err());
        assert!(validate_commit_message("unknown(core): oops").is_err());

        let raw =
            "aaaa1111\x1faaaa111\x1ffeat(analytics): add ReFS CoW dedup\x1f- Wire DeviceIoControl extent cloning\n- Add dry-run safety guard\nCo-authored-by: bot <bot@example.com>\x1f2026-12-01\x1e\
                   bbbb2222\x1fbbbb222\x1ffix(win32): handle BOM\x1f\x1f2026-12-01\x1e\
                   cccc3333\x1fcccc333\x1fchore(release): v0.2.1\x1f\x1f2026-12-01\x1e";
        let inputs = parse_git_log_records(raw);
        assert_eq!(inputs.len(), 3);
        let parsed = parse_commits_for_changelog(&inputs);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].details.len(), 2);
        assert_eq!(recommend_bump_from_commits(&parsed), RecommendedBump::Minor);

        let md = render_commits_markdown(&parsed, "");
        assert!(md.contains("### Added"));
        assert!(md.contains("add ReFS CoW dedup (`aaaa111`)"));
        assert!(md.contains("  - Wire DeviceIoControl extent cloning"));
        assert!(!md.contains("Co-authored-by"));
        assert!(md.contains("### Fixed"));
        assert!(md.contains("handle BOM (`bbbb222`)"));
        assert!(!md.contains("v0.2.1"));

        let dedup_md = render_commits_markdown(&parsed, "- hand-picked (`aaaa111`)");
        assert!(!dedup_md.contains("aaaa111"));
        assert!(dedup_md.contains("bbbb222"));

        use crate::{AreaChangeStat, ReleaseChangeSummary};
        let docs_only = ReleaseChangeSummary {
            commit_count: 1,
            files_changed: 2,
            insertions: 40,
            deletions: 10,
            areas: vec![AreaChangeStat {
                area: "docs".to_owned(),
                files: 2,
                insertions: 40,
                deletions: 10,
                sample_paths: vec!["README.md".to_owned()],
                all_paths: vec!["README.md".to_owned()],
            }],
            ..Default::default()
        };
        let cls_docs = classify_bump_from_commits_and_diff(&parsed, &docs_only);
        assert_eq!(cls_docs.impact_tier, ChangeImpactTier::Small);
        assert_eq!(cls_docs.recommended, RecommendedBump::Patch);

        let cross_crate = ReleaseChangeSummary {
            commit_count: 2,
            files_changed: 4,
            insertions: 320,
            deletions: 40,
            areas: vec![
                AreaChangeStat {
                    area: "maint-core".to_owned(),
                    files: 2,
                    insertions: 200,
                    deletions: 20,
                    sample_paths: vec!["crates/maint-core/src/config/policy.rs".to_owned()],
                    all_paths: vec!["crates/maint-core/src/config/policy.rs".to_owned()],
                },
                AreaChangeStat {
                    area: "maint-analytics".to_owned(),
                    files: 1,
                    insertions: 60,
                    deletions: 10,
                    sample_paths: vec!["crates/maint-analytics/src/discovery.rs".to_owned()],
                    all_paths: vec!["crates/maint-analytics/src/discovery.rs".to_owned()],
                },
                AreaChangeStat {
                    area: "maint-cli".to_owned(),
                    files: 1,
                    insertions: 60,
                    deletions: 10,
                    sample_paths: vec!["crates/maint-cli/src/mcp_server.rs".to_owned()],
                    all_paths: vec!["crates/maint-cli/src/mcp_server.rs".to_owned()],
                },
            ],
            ..Default::default()
        };
        let cls_feat = classify_bump_from_commits_and_diff(&parsed, &cross_crate);
        assert_eq!(cls_feat.impact_tier, ChangeImpactTier::Medium);
        assert_eq!(cls_feat.recommended, RecommendedBump::Minor);

        let breaking = parse_git_log_records(
            "dddd4444\x1fdddd444\x1ffeat(core)!: drop v1 schema\x1f\x1f2026-12-01\x1e",
        );
        let br_parsed = parse_commits_for_changelog(&breaking);
        assert_eq!(
            recommend_bump_from_commits(&br_parsed),
            RecommendedBump::Major
        );
    }

    #[test]
    fn lint_and_prod_link_rewrite_work_cleanly() {
        let good = "# Changelog\n\n## [Unreleased]\n\n## [0.2.2] - 2026-12-01\n\n### Added\n- Great feature\n\n## [0.2.1] - 2026-12-01\n\n### Changed\n- Kernel refactor\n";
        let rep = lint_changelog_text(good, Some(SemVer3::new(0, 2, 2)));
        assert!(rep.ok, "unexpected lint errors: {:?}", rep.errors);

        let bad_placeholder = "# Changelog\n\n## [Unreleased]\n\n## [0.2.1] - 2026-12-01\n\n- Automated release package `v0.2.1`.\n";
        let bad_rep = lint_changelog_text(bad_placeholder, None);
        assert!(!bad_rep.ok);
        assert!(bad_rep
            .errors
            .iter()
            .any(|e| e.contains(RELEASE_PLACEHOLDER_MARKER)));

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
