use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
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

        assert_eq!(
            SemVer3::new(0, 2, 70_000).to_win32_fixed_u16(),
            [0, 2, 65535, 0]
        );
    }
}
