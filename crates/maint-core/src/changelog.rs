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
    Security,
    Fixed,
    Performance,
    Changed,
    Documentation,
    CiBuild,
}

#[cfg(feature = "dev-ops")]
impl ChangelogSection {
    #[must_use]
    pub const fn heading(self) -> &'static str {
        match self {
            Self::Breaking => "### Breaking Changes",
            Self::Added => "### Added",
            Self::Security => "### Security",
            Self::Fixed => "### Fixed",
            Self::Performance => "### Performance",
            Self::Changed => "### Changed",
            Self::Documentation => "### Documentation",
            Self::CiBuild => "### CI & Build",
        }
    }

    #[must_use]
    pub const fn heading_zh(self) -> &'static str {
        match self {
            Self::Breaking => "### 破坏性变更（Breaking Changes）",
            Self::Added => "### 新增能力（Added）",
            Self::Security => "### 安全加固（Security）",
            Self::Fixed => "### 问题修复（Fixed）",
            Self::Performance => "### 性能优化（Performance）",
            Self::Changed => "### 架构与变更（Changed）",
            Self::Documentation => "### 文档完善（Documentation）",
            Self::CiBuild => "### 工程与流水线（CI & Build）",
        }
    }

    #[must_use]
    pub fn from_heading(heading: &str) -> Option<Self> {
        let low = heading
            .trim()
            .trim_start_matches('#')
            .trim()
            .to_ascii_lowercase();
        if low.starts_with("breaking") || low.contains("破坏性变更") {
            Some(Self::Breaking)
        } else if low.starts_with("added") || low.contains("新增") {
            Some(Self::Added)
        } else if low.starts_with("security") || low.contains("安全") {
            Some(Self::Security)
        } else if low.starts_with("fixed") || low.contains("问题修复") || low.contains("修复")
        {
            Some(Self::Fixed)
        } else if low.starts_with("performance") || low.contains("性能优化") || low.contains("优化")
        {
            Some(Self::Performance)
        } else if low.starts_with("documentation") || low == "docs" || low.contains("文档") {
            Some(Self::Documentation)
        } else if low.starts_with("ci") || low.contains("build") || low.contains("流水线") {
            Some(Self::CiBuild)
        } else if low.starts_with("changed")
            || low.contains("架构")
            || low.contains("变更")
            || low.contains("改进")
        {
            Some(Self::Changed)
        } else {
            None
        }
    }
}

#[cfg(feature = "dev-ops")]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChangelogCategoryBreakdown {
    pub breaking: usize,
    pub added: usize,
    pub security: usize,
    pub fixed: usize,
    pub performance: usize,
    pub changed: usize,
    pub documentation: usize,
    #[serde(rename = "ciBuild")]
    pub ci_build: usize,
}

#[cfg(feature = "dev-ops")]
#[must_use]
pub fn summarize_commit_categories(commits: &[ParsedCommit]) -> ChangelogCategoryBreakdown {
    let mut b = ChangelogCategoryBreakdown::default();
    for c in commits {
        if c.breaking {
            b.breaking += 1;
            continue;
        }
        match ChangelogSection::from_heading(&c.section_name).unwrap_or(ChangelogSection::Changed) {
            ChangelogSection::Breaking => b.breaking += 1,
            ChangelogSection::Added => b.added += 1,
            ChangelogSection::Security => b.security += 1,
            ChangelogSection::Fixed => b.fixed += 1,
            ChangelogSection::Performance => b.performance += 1,
            ChangelogSection::Changed => b.changed += 1,
            ChangelogSection::Documentation => b.documentation += 1,
            ChangelogSection::CiBuild => b.ci_build += 1,
        }
    }
    b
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

#[cfg(feature = "dev-ops")]
const VALID_TYPES: &[&str] = &[
    "feat", "fix", "perf", "security", "sec", "refactor", "docs", "style", "test", "build", "ci",
    "chore",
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
    let body_text: String = raw_msg
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .collect::<Vec<_>>()
        .join("\n");
    let jargon = scan_internal_jargon_violations(&body_text);
    if let Some(first) = jargon.first() {
        return Err(MaintError::InvalidConfig(format!(
            "commit message contains disallowed internal phase/stage or jargon term `{}` ({}) on line {}; rewrite with clear user-facing engineering terms",
            first.matched, first.rule, first.line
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
        let scope_is_sec = scope.is_some_and(|sc| {
            sc.eq_ignore_ascii_case("security") || sc.eq_ignore_ascii_case("sec")
        });
        let sec = if breaking {
            ChangelogSection::Breaking
        } else {
            match kind {
                "security" | "sec" => ChangelogSection::Security,
                "feat" if scope_is_sec => ChangelogSection::Security,
                "feat" => ChangelogSection::Added,
                "fix" => ChangelogSection::Fixed,
                "perf" => ChangelogSection::Performance,
                "docs" => ChangelogSection::Documentation,
                "ci" | "build" | "test" => ChangelogSection::CiBuild,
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
fn section_sort_order(heading: &str) -> (usize, String) {
    let key = normalize_subsection_key(heading);
    let ord = match key.as_str() {
        "breaking" => 0,
        "added" => 1,
        "security" => 2,
        "fixed" => 3,
        "performance" => 4,
        "changed" => 5,
        "documentation" => 6,
        "ci_build" => 7,
        "deprecated" => 8,
        "removed" => 9,
        _ => 10,
    };
    (ord, key)
}

#[cfg(feature = "dev-ops")]
#[derive(Debug, Default)]
struct ParsedReleaseMarkdown {
    preamble: Vec<String>,
    sections: Vec<(String, Vec<String>)>,
}

#[cfg(feature = "dev-ops")]
fn parse_markdown_sections(body: &str) -> ParsedReleaseMarkdown {
    let mut parsed = ParsedReleaseMarkdown::default();
    let mut cur_heading: Option<String> = None;
    for raw_line in body.lines() {
        let tr = raw_line.trim();
        if tr.starts_with("### ") {
            cur_heading = Some(tr.to_owned());
            let key = normalize_subsection_key(tr);
            if !parsed
                .sections
                .iter()
                .any(|(h, _)| normalize_subsection_key(h) == key)
            {
                parsed.sections.push((tr.to_owned(), Vec::new()));
            }
            continue;
        }
        if let Some(ref ch) = cur_heading {
            let key = normalize_subsection_key(ch);
            if let Some((_, lines)) = parsed
                .sections
                .iter_mut()
                .find(|(h, _)| normalize_subsection_key(h) == key)
            {
                lines.push(raw_line.to_owned());
            }
        } else {
            parsed.preamble.push(raw_line.to_owned());
        }
    }
    parsed
}

#[cfg(feature = "dev-ops")]
/// Merge two markdown release bodies without duplicating canonical `### ...` section headings.
#[must_use]
pub fn merge_markdown_sections(primary: &str, secondary: &str) -> String {
    let mut p = parse_markdown_sections(primary.trim());
    let s = parse_markdown_sections(secondary.trim());

    for line in s.preamble {
        let tr = line.trim();
        if !tr.is_empty() && !p.preamble.iter().any(|x| x.trim() == tr) {
            p.preamble.push(line);
        }
    }

    for (sec_h, sec_lines) in s.sections {
        let trimmed_lines: Vec<String> = sec_lines
            .into_iter()
            .filter(|l| !l.trim().is_empty())
            .collect();
        if trimmed_lines.is_empty() {
            continue;
        }
        let sec_key = normalize_subsection_key(&sec_h);
        if let Some((_, existing_lines)) = p
            .sections
            .iter_mut()
            .find(|(h, _)| normalize_subsection_key(h) == sec_key)
        {
            for l in trimmed_lines {
                if !existing_lines.iter().any(|x| x.trim() == l.trim()) {
                    existing_lines.push(l);
                }
            }
        } else {
            p.sections.push((sec_h, trimmed_lines));
        }
    }

    p.sections.sort_by_key(|(h, _)| section_sort_order(h).0);

    let mut out = String::new();
    let preamble_trimmed: Vec<String> = p
        .preamble
        .into_iter()
        .skip_while(|l| l.trim().is_empty())
        .collect();
    if !preamble_trimmed.is_empty() {
        for l in &preamble_trimmed {
            out.push_str(l);
            out.push('\n');
        }
    }
    for (heading, lines) in p.sections {
        let clean: Vec<&str> = lines
            .iter()
            .map(String::as_str)
            .skip_while(|l| l.trim().is_empty())
            .collect();
        if clean.is_empty() {
            continue;
        }
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        let _ = writeln!(out, "{heading}");
        for l in clean {
            out.push_str(l);
            out.push('\n');
        }
    }
    out.trim().to_owned()
}

#[cfg(feature = "dev-ops")]
/// Render parsed commits grouped into standardized Keep-a-Changelog sections, deduplicating hashes in `filter_existing`.
#[must_use]
pub fn render_commits_markdown(commits: &[ParsedCommit], filter_existing: &str) -> String {
    render_commits_markdown_localized(commits, filter_existing, false)
}

#[cfg(feature = "dev-ops")]
/// Render parsed commits into standardized English or Simplified Chinese sections.
#[must_use]
pub fn render_commits_markdown_localized(
    commits: &[ParsedCommit],
    filter_existing: &str,
    zh_cn: bool,
) -> String {
    let mut by_sec: BTreeMap<usize, (ChangelogSection, Vec<&ParsedCommit>)> = BTreeMap::new();
    for c in commits {
        if !c.short_hash.is_empty() && filter_existing.contains(&c.short_hash) {
            continue;
        }
        let sec = if c.breaking {
            ChangelogSection::Breaking
        } else {
            ChangelogSection::from_heading(&c.section_name).unwrap_or(ChangelogSection::Changed)
        };
        let order = match sec {
            ChangelogSection::Breaking => 0,
            ChangelogSection::Added => 1,
            ChangelogSection::Security => 2,
            ChangelogSection::Fixed => 3,
            ChangelogSection::Performance => 4,
            ChangelogSection::Changed => 5,
            ChangelogSection::Documentation => 6,
            ChangelogSection::CiBuild => 7,
        };
        by_sec
            .entry(order)
            .or_insert_with(|| (sec, Vec::new()))
            .1
            .push(c);
    }

    let mut out = String::new();
    for (_, (sec, list)) in by_sec {
        if list.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        let heading = if zh_cn {
            sec.heading_zh()
        } else {
            sec.heading()
        };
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
/// Synthesize a concise, objective diff-scope summary when commits span multiple files or lack body bullets.
#[must_use]
pub fn format_change_scope_note(
    changes: &crate::release_report::ReleaseChangeSummary,
    zh_cn: bool,
) -> String {
    if changes.files_changed == 0 || changes.areas.is_empty() {
        return String::new();
    }
    let area_bits: Vec<String> = changes
        .areas
        .iter()
        .take(6)
        .map(|a| {
            if a.sample_paths.is_empty() {
                format!("`{}` ({} files)", a.area, a.files)
            } else {
                let samples: Vec<&str> = a
                    .sample_paths
                    .iter()
                    .take(2)
                    .map(|p| p.rsplit(['/', '\\']).next().unwrap_or(p.as_str()))
                    .collect();
                format!("`{}` ({} files: {})", a.area, a.files, samples.join(", "))
            }
        })
        .collect();
    if zh_cn {
        format!(
            "### 架构与变更（Changed）\n- **改动范围与涉及模块（{} 个文件，`+{}` / `-{}` 行）**：{}",
            changes.files_changed,
            changes.insertions,
            changes.deletions,
            area_bits.join("、")
        )
    } else {
        format!(
            "### Changed\n- **Scope & Changed Modules ({} files, `+{}` / `-{}` lines)**: {}",
            changes.files_changed,
            changes.insertions,
            changes.deletions,
            area_bits.join(", ")
        )
    }
}

#[cfg(feature = "dev-ops")]
/// Compose release notes by cleanly merging `[Unreleased]` content, deduplicated commit sections, and optional diff scope summary (`zh_cn` controls localized section headings).
pub fn compose_release_body_with_diff_localized(
    changelog_text: &str,
    commits: &[ParsedCommit],
    changes: Option<&crate::release_report::ReleaseChangeSummary>,
    allow_empty: bool,
    zh_cn: bool,
) -> Result<String> {
    let curated = extract_unreleased_body(changelog_text);
    let generated = render_commits_markdown_localized(commits, &curated, zh_cn);

    let mut base = match (curated.is_empty(), generated.is_empty()) {
        (true, true) => {
            if allow_empty {
                if zh_cn {
                    "### 架构与变更（Changed）\n- 常规维护版本更新。".to_owned()
                } else {
                    "### Changed\n- Maintenance release.".to_owned()
                }
            } else {
                return Err(MaintError::InvalidConfig(
                    "no changes found in CHANGELOG.md [Unreleased] or non-release commits since previous tag (pass --allow-empty-changelog to override)"
                        .to_owned(),
                ));
            }
        }
        (false, true) => curated.clone(),
        (true, false) => generated,
        (false, false) => merge_markdown_sections(&curated, &generated),
    };

    let has_sparse_commits = !commits.is_empty() && commits.iter().any(|c| c.details.is_empty());
    if curated.is_empty() && has_sparse_commits {
        if let Some(ch) = changes {
            let scope_note = format_change_scope_note(ch, zh_cn);
            if !scope_note.is_empty() {
                base = merge_markdown_sections(&base, &scope_note);
            }
        }
    }

    if !allow_empty {
        let jargon = scan_internal_jargon_violations(&base);
        if let Some(first) = jargon.first() {
            return Err(MaintError::InvalidConfig(format!(
                "generated release body contains disallowed internal phase/stage or jargon term `{}` ({}) on line {}; sanitize CHANGELOG.md [Unreleased] and recent commits first",
                first.matched, first.rule, first.line
            )));
        }
    }

    Ok(base)
}

#[cfg(feature = "dev-ops")]
/// Compose release notes by cleanly merging `[Unreleased]` content, deduplicated commit sections, and optional diff scope summary.
pub fn compose_release_body_with_diff(
    changelog_text: &str,
    commits: &[ParsedCommit],
    changes: Option<&crate::release_report::ReleaseChangeSummary>,
    allow_empty: bool,
) -> Result<String> {
    compose_release_body_with_diff_localized(changelog_text, commits, changes, allow_empty, false)
}

#[cfg(feature = "dev-ops")]
/// Compose release notes by fusing curated `## [Unreleased]` content with deduplicated commit sections.
pub fn compose_release_body(
    changelog_text: &str,
    commits: &[ParsedCommit],
    allow_empty: bool,
) -> Result<String> {
    compose_release_body_with_diff_localized(changelog_text, commits, None, allow_empty, false)
}

#[cfg(feature = "dev-ops")]
/// Sync new unreleased commits idempotently into `## [Unreleased]` of `CHANGELOG.md` without duplicate headings.
pub fn sync_unreleased_section(changelog_path: &Path, commits: &[ParsedCommit]) -> Result<bool> {
    sync_unreleased_section_with_diff_localized(changelog_path, commits, None, false)
}

#[cfg(feature = "dev-ops")]
/// Sync new unreleased commits (plus diff scope when sparse) idempotently into `## [Unreleased]` without duplicate headings.
pub fn sync_unreleased_section_with_diff(
    changelog_path: &Path,
    commits: &[ParsedCommit],
    changes: Option<&crate::release_report::ReleaseChangeSummary>,
) -> Result<bool> {
    sync_unreleased_section_with_diff_localized(changelog_path, commits, changes, false)
}

#[cfg(feature = "dev-ops")]
/// Sync new unreleased commits (localized EN or ZH-CN) idempotently into `## [Unreleased]` without duplicate headings.
pub fn sync_unreleased_section_with_diff_localized(
    changelog_path: &Path,
    commits: &[ParsedCommit],
    changes: Option<&crate::release_report::ReleaseChangeSummary>,
    zh_cn: bool,
) -> Result<bool> {
    let text = read_utf8_no_bom(changelog_path)?;
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let curated = extract_unreleased_body(&text);
    let mut rendered = render_commits_markdown_localized(commits, &curated, zh_cn);
    if rendered.is_empty() {
        return Ok(false);
    }
    let has_sparse_commits = commits.iter().any(|c| c.details.is_empty());
    if curated.is_empty() && has_sparse_commits {
        if let Some(ch) = changes {
            let scope_note = format_change_scope_note(ch, zh_cn);
            if !scope_note.is_empty() {
                rendered = merge_markdown_sections(&rendered, &scope_note);
            }
        }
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
        merge_markdown_sections(&curated, &rendered)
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
#[cfg(any(test, feature = "dev-ops"))]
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

    #[cfg(feature = "dev-ops")]
    #[test]
    fn conventional_commit_parser_and_recommender_handle_all_tiers() {
        assert!(validate_commit_message("feat(cli): add changelog lint\n\n# comment").is_ok());
        assert!(validate_commit_message("Merge pull request #12 from main").is_ok());
        assert!(validate_commit_message("update random stuff").is_err());
        assert!(validate_commit_message("unknown(core): oops").is_err());
        assert!(validate_commit_message("feat(cli): ship Stage 30 runtime update").is_err());
        assert!(validate_commit_message("fix(core): harden Phase 3 retention").is_err());
        assert!(validate_commit_message("fix(core): use two-phase commit verification").is_ok());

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

    #[cfg(feature = "dev-ops")]
    #[test]
    fn semantic_categories_merge_dedup_and_diff_scope_synthesis_work() {
        let raw = "1111aaaa\x1f1111aaa\x1fsec(mcp): gate mutations\x1f\x1f2026-12-04\x1e\
                   2222bbbb\x1f2222bbb\x1fdocs(repo): update zh-CN guide\x1f\x1f2026-12-04\x1e\
                   3333cccc\x1f3333ccc\x1fci(release): fix sbom quoting\x1f\x1f2026-12-04\x1e";
        let inputs = parse_git_log_records(raw);
        let parsed = parse_commits_for_changelog(&inputs);
        assert_eq!(parsed.len(), 3);
        let counts = summarize_commit_categories(&parsed);
        assert_eq!(counts.security, 1);
        assert_eq!(counts.documentation, 1);
        assert_eq!(counts.ci_build, 1);

        let zh = render_commits_markdown_localized(&parsed, "", true);
        assert!(zh.contains("### 安全加固（Security）"));
        assert!(zh.contains("### 文档完善（Documentation）"));
        assert!(zh.contains("### 工程与流水线（CI & Build）"));

        let cl = "# Changelog\n\n## [Unreleased]\n\n### Security\n- Existing item (`9999zzz`)\n";
        let merged = compose_release_body_with_diff(cl, &parsed, None, false);
        assert!(merged.is_ok());
        if let Ok(body) = merged {
            assert_eq!(body.matches("### Security").count(), 1);
            assert!(body.contains("Existing item"));
            assert!(body.contains("gate mutations"));
        }

        use crate::{AreaChangeStat, ReleaseChangeSummary};
        let sparse_summary = ReleaseChangeSummary {
            commit_count: 3,
            files_changed: 5,
            insertions: 80,
            deletions: 20,
            areas: vec![AreaChangeStat {
                area: "maint-core".to_owned(),
                files: 5,
                insertions: 80,
                deletions: 20,
                sample_paths: vec!["crates/maint-core/src/changelog.rs".to_owned()],
                all_paths: Vec::new(),
            }],
            ..Default::default()
        };
        let empty_cl = "# Changelog\n\n## [Unreleased]\n";
        let synthesized =
            compose_release_body_with_diff(empty_cl, &parsed, Some(&sparse_summary), false);
        assert!(synthesized.is_ok());
        if let Ok(body) = synthesized {
            assert!(body.contains("Scope & Changed Modules (5 files"));
            assert!(body.contains("changelog.rs"));
        }
    }
}
