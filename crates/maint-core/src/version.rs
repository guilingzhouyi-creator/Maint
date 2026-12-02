use crate::error::{MaintError, Result};
#[cfg(feature = "dev-ops")]
use crate::sync::{read_utf8_no_bom, write_atomic_utf8};
use serde::{Deserialize, Serialize};
use std::fmt;
#[cfg(feature = "dev-ops")]
use std::path::Path;
use std::str::FromStr;

/// Unbounded three-part semantic version (`MAJOR.MINOR.PATCH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SemVer3 {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer3 {
    #[must_use]
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Strictly parse canonical `X.Y.Z` without leading zeros, pre-release tags, or `v` prefix.
    pub fn parse_strict(raw: &str) -> Result<Self> {
        let s = raw.trim();
        let mut parts = s.split('.');
        let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(MaintError::InvalidConfig(format!(
                "invalid version `{raw}`: expected canonical X.Y.Z"
            )));
        };
        Ok(Self {
            major: parse_decimal_part(a, raw)?,
            minor: parse_decimal_part(b, raw)?,
            patch: parse_decimal_part(c, raw)?,
        })
    }

    /// Parse CLI version strings accepting an optional leading `v`/`V`.
    pub fn parse_cli(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        Self::parse_strict(stripped)
    }

    /// ReturnWin32 `VS_FIXEDFILEINFO` 4-part tuple `[major, minor, patch, 0]` clamped to `u16::MAX`
    /// (full unbounded string remains in `StringFileInfo` and JSON manifests).
    #[must_use]
    pub const fn to_win32_fixed_u16(self) -> [u16; 4] {
        [
            sat_u16(self.major),
            sat_u16(self.minor),
            sat_u16(self.patch),
            0,
        ]
    }
}

const fn sat_u16(v: u64) -> u16 {
    if v > u16::MAX as u64 {
        u16::MAX
    } else {
        v as u16
    }
}

fn parse_decimal_part(part: &str, full_raw: &str) -> Result<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MaintError::InvalidConfig(format!(
            "invalid numeric version segment `{part}` in `{full_raw}`"
        )));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(MaintError::InvalidConfig(format!(
            "leading zero forbidden in version segment `{part}` (`{full_raw}`)"
        )));
    }
    part.parse::<u64>().map_err(|e| {
        MaintError::InvalidConfig(format!(
            "version segment `{part}` overflows u64 in `{full_raw}`: {e}"
        ))
    })
}

impl fmt::Display for SemVer3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for SemVer3 {
    type Err = MaintError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_strict(s)
    }
}

#[cfg(feature = "dev-ops")]
/// Explicit intent controlling `MAJOR.MINOR` vs automated unbounded `PATCH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BumpIntent {
    /// Automated default: increment `PATCH` by 1 without upper bound; leave `MAJOR.MINOR` untouched.
    AutoPatch,
    /// Idempotent re-package keeping the current workspace version unchanged.
    KeepCurrent,
    /// Explicit minor version update (`--bump-minor` or `--set-minor <N>`).
    ExplicitMinor {
        set_minor: Option<u64>,
        keep_patch: bool,
    },
    /// Explicit major version update (MUST carry `confirm_major: true`, i.e. `--confirm-major`).
    ExplicitMajor {
        set_major: Option<u64>,
        set_minor: Option<u64>,
        confirm_major: bool,
    },
    /// Explicit exact target (`--set-version X.Y.Z`); requires `--confirm-major` when `MAJOR` changes.
    Exact {
        target: SemVer3,
        confirm_major: bool,
    },
}

#[cfg(feature = "dev-ops")]
/// Compute next version enforcing explicit MAJOR/MINOR governance and unbounded PATCH increments.
pub fn compute_next_version(current: SemVer3, intent: BumpIntent) -> Result<SemVer3> {
    match intent {
        BumpIntent::KeepCurrent => Ok(current),
        BumpIntent::AutoPatch => {
            let next_patch = current.patch.checked_add(1).ok_or_else(|| {
                MaintError::InvalidConfig("patch version reached u64::MAX".to_owned())
            })?;
            Ok(SemVer3::new(current.major, current.minor, next_patch))
        }
        BumpIntent::ExplicitMinor {
            set_minor,
            keep_patch,
        } => {
            let next_minor = match set_minor {
                Some(m) => {
                    if m < current.minor {
                        return Err(MaintError::InvalidConfig(format!(
                            "minor version cannot regress from {} to {m}",
                            current.minor
                        )));
                    }
                    m
                }
                None => current.minor.checked_add(1).ok_or_else(|| {
                    MaintError::InvalidConfig("minor version reached u64::MAX".to_owned())
                })?,
            };
            let next_patch = if keep_patch { current.patch } else { 0 };
            let next = SemVer3::new(current.major, next_minor, next_patch);
            if next <= current && set_minor == Some(current.minor) && keep_patch {
                return Err(MaintError::InvalidConfig(format!(
                    "minor update leaves version unchanged at {current}"
                )));
            }
            Ok(next)
        }
        BumpIntent::ExplicitMajor {
            set_major,
            set_minor,
            confirm_major,
        } => {
            if !confirm_major {
                return Err(MaintError::InvalidConfig(
                    "MAJOR version update requires explicit --confirm-major guard".to_owned(),
                ));
            }
            let next_major = match set_major {
                Some(m) => {
                    if m < current.major {
                        return Err(MaintError::InvalidConfig(format!(
                            "major version cannot regress from {} to {m}",
                            current.major
                        )));
                    }
                    m
                }
                None => current.major.checked_add(1).ok_or_else(|| {
                    MaintError::InvalidConfig("major version reached u64::MAX".to_owned())
                })?,
            };
            let next_minor = set_minor.unwrap_or(0);
            let next = SemVer3::new(next_major, next_minor, 0);
            if next <= current {
                return Err(MaintError::InvalidConfig(format!(
                    "target major version {next} must be strictly greater than current {current}"
                )));
            }
            Ok(next)
        }
        BumpIntent::Exact {
            target,
            confirm_major,
        } => {
            if target.major != current.major && !confirm_major {
                return Err(MaintError::InvalidConfig(format!(
                    "changing MAJOR version ({} -> {}) requires explicit --confirm-major guard",
                    current.major, target.major
                )));
            }
            if target < current {
                return Err(MaintError::InvalidConfig(format!(
                    "target version {target} cannot regress below current {current}"
                )));
            }
            Ok(target)
        }
    }
}

#[cfg(feature = "dev-ops")]
/// Extract `[workspace.package].version` from root `Cargo.toml`.
pub fn read_workspace_version(cargo_toml: &Path) -> Result<SemVer3> {
    let text = read_utf8_no_bom(cargo_toml)?;
    let raw = find_workspace_version_str(&text).ok_or_else(|| {
        MaintError::InvalidConfig(format!(
            "missing [workspace.package] version in {}",
            cargo_toml.display()
        ))
    })?;
    SemVer3::parse_strict(raw)
}

#[cfg(feature = "dev-ops")]
fn find_workspace_version_str(text: &str) -> Option<&str> {
    let mut in_ws_pkg = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_ws_pkg = trimmed == "[workspace.package]";
            continue;
        }
        if !in_ws_pkg || trimmed.starts_with('#') {
            continue;
        }
        if let Some(after) = trimmed.strip_prefix("version") {
            let after_ws = after.trim_start();
            if let Some(rhs) = after_ws.strip_prefix('=') {
                let val_part = rhs.trim_start();
                if let Some(inner) = val_part.strip_prefix('"') {
                    if let Some((ver, _)) = inner.split_once('"') {
                        return Some(ver);
                    }
                }
            }
        }
    }
    None
}

#[cfg(feature = "dev-ops")]
/// Atomically rewrite `[workspace.package].version` inside root `Cargo.toml`, preserving formatting and comments.
pub fn write_workspace_version_atomic(cargo_toml: &Path, next: SemVer3) -> Result<()> {
    let text = read_utf8_no_bom(cargo_toml)?;
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let next_str = next.to_string();

    let mut in_ws_pkg = false;
    let mut replaced = false;
    let mut out_lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_ws_pkg = trimmed == "[workspace.package]";
            out_lines.push(line.to_owned());
            continue;
        }
        if in_ws_pkg && !replaced && !trimmed.starts_with('#') {
            if let Some(eq_idx) = line.find('=') {
                let lhs = line[..eq_idx].trim();
                if lhs == "version" {
                    let rhs = &line[eq_idx + 1..];
                    if let Some(q1) = rhs.find('"') {
                        let after_q1 = &rhs[q1 + 1..];
                        if let Some(q2) = after_q1.find('"') {
                            let new_line = format!(
                                "{}{}{}{}{}",
                                &line[..eq_idx + 1],
                                &rhs[..q1 + 1],
                                next_str,
                                "\"",
                                &after_q1[q2 + 1..]
                            );
                            out_lines.push(new_line);
                            replaced = true;
                            continue;
                        }
                    }
                }
            }
        }
        out_lines.push(line.to_owned());
    }

    if !replaced {
        return Err(MaintError::InvalidConfig(format!(
            "failed to locate [workspace.package].version in {}",
            cargo_toml.display()
        )));
    }
    let mut final_text = out_lines.join(eol);
    if text.ends_with('\n') {
        final_text.push_str(eol);
    }
    write_atomic_utf8(cargo_toml, &final_text)
}

#[cfg(feature = "dev-ops")]
/// Promote `## [Unreleased]` notes into `## [X.Y.Z] - YYYY-MM-DD` (retaining `## [Unreleased]`).
/// When `composed_body` is `Some(...)`, it replaces the promoted section body cleanly.
/// Returns `Ok(true)` if `CHANGELOG.md` was updated, `Ok(false)` if that version heading already exists.
pub fn stamp_changelog_with_notes(
    changelog: &Path,
    version: SemVer3,
    date_iso: &str,
    composed_body: Option<&str>,
) -> Result<bool> {
    let text = read_utf8_no_bom(changelog)?;
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let target_tag = format!("## [{version}]");
    if text
        .lines()
        .any(|l| l.trim_start().starts_with(&target_tag))
    {
        return Ok(false);
    }

    let lines: Vec<&str> = text.lines().collect();
    let Some(unrel_idx) = lines
        .iter()
        .position(|l| l.trim().eq_ignore_ascii_case("## [Unreleased]"))
    else {
        let body_text = composed_body
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("- Automated release package `v{version}`."));
        let inserted = format!(
            "## [Unreleased]{eol}{eol}## [{version}] - {date_iso}{eol}{eol}{body_text}{eol}"
        );
        return write_atomic_utf8(changelog, &inserted).map(|()| true);
    };

    let next_section_idx = lines[unrel_idx + 1..]
        .iter()
        .position(|l| l.trim_start().starts_with("## ["))
        .map_or(lines.len(), |rel| unrel_idx + 1 + rel);

    let unreleased_body: Vec<&str> = lines[unrel_idx + 1..next_section_idx].to_vec();
    let has_content = unreleased_body.iter().any(|l| !l.trim().is_empty());

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 12);
    for l in &lines[..=unrel_idx] {
        out.push((*l).to_owned());
    }
    out.push(String::new());
    out.push(format!("## [{version}] - {date_iso}"));
    out.push(String::new());
    if let Some(custom) = composed_body.map(str::trim).filter(|s| !s.is_empty()) {
        for l in custom.lines() {
            out.push(l.to_owned());
        }
    } else if has_content {
        for l in trim_blank_edge_lines(&unreleased_body) {
            out.push((*l).to_owned());
        }
    } else {
        out.push(format!("- Automated release package `v{version}`."));
    }
    out.push(String::new());
    for l in &lines[next_section_idx..] {
        out.push((*l).to_owned());
    }

    let mut final_text = out.join(eol);
    if text.ends_with('\n') {
        final_text.push_str(eol);
    }
    write_atomic_utf8(changelog, &final_text)?;
    Ok(true)
}

#[cfg(feature = "dev-ops")]
/// Backward-compatible wrapper promoting `## [Unreleased]` notes into `## [X.Y.Z] - YYYY-MM-DD`.
pub fn stamp_changelog_release(changelog: &Path, version: SemVer3, date_iso: &str) -> Result<bool> {
    stamp_changelog_with_notes(changelog, version, date_iso, None)
}

#[cfg(feature = "dev-ops")]
fn trim_blank_edge_lines<'a>(lines: &'a [&'a str]) -> &'a [&'a str] {
    let start = lines
        .iter()
        .position(|l| !l.trim().is_empty())
        .unwrap_or(lines.len());
    let end = lines
        .iter()
        .rposition(|l| !l.trim().is_empty())
        .map_or(start, |i| i + 1);
    if start >= end {
        &[]
    } else {
        &lines[start..end]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver3_parses_strict_and_allows_unbounded_patch_increments() {
        assert_eq!(
            SemVer3::parse_strict("0.2.0").ok(),
            Some(SemVer3::new(0, 2, 0))
        );
        assert_eq!(
            SemVer3::parse_strict("0.1.5245").ok(),
            Some(SemVer3::new(0, 1, 5245))
        );
        assert_eq!(
            SemVer3::parse_cli("v1.2.100000").ok(),
            Some(SemVer3::new(1, 2, 100_000))
        );
        assert!(SemVer3::parse_strict("01.2.3").is_err());
        assert!(SemVer3::parse_strict("0.2.0-beta.1").is_err());
        assert!(SemVer3::parse_strict("0.2").is_err());

        #[cfg(feature = "dev-ops")]
        {
            let v999 = SemVer3::new(0, 2, 999);
            assert_eq!(
                compute_next_version(v999, BumpIntent::AutoPatch).ok(),
                Some(SemVer3::new(0, 2, 1000))
            );
        }
        assert_eq!(
            SemVer3::new(0, 2, 70_000).to_win32_fixed_u16(),
            [0, 2, 65535, 0]
        );
    }

    #[cfg(feature = "dev-ops")]
    #[test]
    fn bump_intent_enforces_explicit_major_and_minor_guards() {
        let cur = SemVer3::new(0, 2, 17);
        assert!(compute_next_version(
            cur,
            BumpIntent::ExplicitMajor {
                set_major: None,
                set_minor: None,
                confirm_major: false
            }
        )
        .is_err());
        assert!(compute_next_version(
            cur,
            BumpIntent::Exact {
                target: SemVer3::new(1, 0, 0),
                confirm_major: false
            }
        )
        .is_err());
        assert_eq!(
            compute_next_version(
                cur,
                BumpIntent::ExplicitMajor {
                    set_major: None,
                    set_minor: None,
                    confirm_major: true
                }
            )
            .ok(),
            Some(SemVer3::new(1, 0, 0))
        );
        assert_eq!(
            compute_next_version(
                cur,
                BumpIntent::ExplicitMinor {
                    set_minor: None,
                    keep_patch: false
                }
            )
            .ok(),
            Some(SemVer3::new(0, 3, 0))
        );
        assert!(compute_next_version(
            cur,
            BumpIntent::ExplicitMinor {
                set_minor: Some(1),
                keep_patch: false
            }
        )
        .is_err());
    }

    #[cfg(feature = "dev-ops")]
    #[test]
    fn workspace_toml_and_changelog_round_trip_cleanly() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let toml_p = td.path().join("Cargo.toml");
        let raw_toml = "[workspace]\nmembers = [\"crates/maint-core\"]\n\n[workspace.package]\nversion = \"0.1.9\" # comment\nedition = \"2021\"\n";
        assert!(std::fs::write(&toml_p, raw_toml).is_ok());
        assert_eq!(
            read_workspace_version(&toml_p).ok(),
            Some(SemVer3::new(0, 1, 9))
        );
        assert!(write_workspace_version_atomic(&toml_p, SemVer3::new(0, 2, 0)).is_ok());
        assert_eq!(
            read_workspace_version(&toml_p).ok(),
            Some(SemVer3::new(0, 2, 0))
        );
        let updated = std::fs::read_to_string(&toml_p).unwrap_or_default();
        assert!(updated.contains("# comment"));
        assert!(updated.contains("version = \"0.2.0\""));

        let cl_p = td.path().join("CHANGELOG.md");
        assert!(std::fs::write(
            &cl_p,
            "# Changelog\n\n## [Unreleased]\n\n- Added feature X\n\n## [0.1.0] - 2026-11-30\n\n- Init\n"
        )
        .is_ok());
        assert_eq!(
            stamp_changelog_release(&cl_p, SemVer3::new(0, 2, 0), "2026-12-01").ok(),
            Some(true)
        );
        assert_eq!(
            stamp_changelog_release(&cl_p, SemVer3::new(0, 2, 0), "2026-12-01").ok(),
            Some(false)
        );
        let cl_out = std::fs::read_to_string(&cl_p).unwrap_or_default();
        assert!(cl_out.contains("## [Unreleased]"));
        assert!(cl_out.contains("## [0.2.0] - 2026-12-01"));
        assert!(cl_out.contains("- Added feature X"));
    }
}
