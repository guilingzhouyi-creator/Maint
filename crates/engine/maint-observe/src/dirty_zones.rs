//! Pure classification of journal path hints. Does not open an OS journal.
use maint_core::rules::{ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE, ZONE_OS_TEMP};
use std::borrow::Cow;
const ZONE_BIT_OS_TEMP: u32 = 1 << 0;
const ZONE_BIT_DEV_DRIVE: u32 = 1 << 1;
const ZONE_BIT_AI_AGENTS: u32 = 1 << 2;
#[doc(hidden)]
pub const ZONE_BIT_CACHES_BLINDSPOT: u32 = 1 << 3;

#[inline]
pub(crate) fn zone_id_dirty_bit(zone_id: &str) -> u32 {
    let t = zone_id.trim();
    if t.eq_ignore_ascii_case(ZONE_OS_TEMP) {
        ZONE_BIT_OS_TEMP
    } else if t.eq_ignore_ascii_case(ZONE_DEV_DRIVE) {
        ZONE_BIT_DEV_DRIVE
    } else if t.eq_ignore_ascii_case(ZONE_AI_AGENTS) {
        ZONE_BIT_AI_AGENTS
    } else if t.eq_ignore_ascii_case(ZONE_CACHES_BLINDSPOT) {
        ZONE_BIT_CACHES_BLINDSPOT
    } else {
        0
    }
}

/// Neutral OS and build-toolchain path patterns mapped onto recognition zone bitflags.
/// Vendor/application/agent prefixes are supplied declaratively via `policy.registered_zones[*].usnWatchPrefixes`.
const USN_DIRTY_NEEDLE_RULES: &[(&str, u32)] = &[
    // OS / Temp zone
    (r"\windows\temp", ZONE_BIT_OS_TEMP),
    (r"\appdata\local\temp", ZONE_BIT_OS_TEMP),
    (r"\crashdumps", ZONE_BIT_OS_TEMP),
    (r"\wer\", ZONE_BIT_OS_TEMP),
    (r"\logs\cbs", ZONE_BIT_OS_TEMP),
    (r"\softwaredistribution", ZONE_BIT_OS_TEMP),
    ("$recycle.bin", ZONE_BIT_OS_TEMP),
    // Dev Drive / Toolchain zone
    (r"\.cargo", ZONE_BIT_DEV_DRIVE),
    (r"\sccache", ZONE_BIT_DEV_DRIVE),
    (r"\cargo_target", ZONE_BIT_DEV_DRIVE),
    (r"\target", ZONE_BIT_DEV_DRIVE),
    (r"\node_modules", ZONE_BIT_DEV_DRIVE),
    (r"\.turbo", ZONE_BIT_DEV_DRIVE),
    (r"\.vite", ZONE_BIT_DEV_DRIVE),
    (r"\.gradle", ZONE_BIT_DEV_DRIVE),
    (r"\vcpkg", ZONE_BIT_DEV_DRIVE),
    (r"\.nuget", ZONE_BIT_DEV_DRIVE),
    (r"\.bun", ZONE_BIT_DEV_DRIVE),
    (r"\go-build", ZONE_BIT_DEV_DRIVE),
    // Caches & Blindspots zone (generic system/container/package caches)
    (r"\d3dscache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\crashpad", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\npm-cache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\pip\", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\uv\cache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\pnpm", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\yarn", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\.m2", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\.conda", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\docker", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\wsl", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\_bazel_", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\deriveddatacache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\winget", ZONE_BIT_CACHES_BLINDSPOT),
];

fn usn_dirty_zone_matcher() -> Option<&'static maint_core::AcPatternMatcher<u32>> {
    static MATCHER: std::sync::OnceLock<Option<maint_core::AcPatternMatcher<u32>>> =
        std::sync::OnceLock::new();
    MATCHER
        .get_or_init(|| {
            maint_core::AcPatternMatcher::build_ascii_ci(USN_DIRTY_NEEDLE_RULES.iter().copied())
        })
        .as_ref()
}

/// Map `maintd-sys` USN dirty directory prefixes onto recognition zone bitflags using a cached Aho-Corasick automaton
/// combined with configured `policy.scan_zones` and `policy.registered_zones` `usn_watch_prefixes`.
#[must_use]
pub fn build_usn_dirty_zone_mask(
    dirty_prefixes: &[String],
    policy: &maint_core::config::Policy,
) -> u32 {
    if dirty_prefixes.is_empty() {
        return 0;
    }
    let dev_prefix: Option<String> = policy.resolved_dev_drive_prefix().map(|s| {
        if s.contains('/') {
            s.replace('/', "\\")
        } else {
            s
        }
    });
    let matcher = usn_dirty_zone_matcher();
    let mut watch_rules: Option<Vec<(u32, String)>> = None;
    let mut env_prefixes: Option<Vec<String>> = None;
    let mut mask = 0u32;
    for raw in dirty_prefixes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p_norm: Cow<'_, str> = if trimmed.contains('/') {
            Cow::Owned(trimmed.replace('/', "\\"))
        } else {
            Cow::Borrowed(trimmed)
        };
        if (mask & ZONE_BIT_DEV_DRIVE) == 0
            && let Some(dp) = dev_prefix.as_deref()
            && !dp.is_empty()
            && p_norm
                .get(..dp.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(dp))
        {
            mask |= ZONE_BIT_DEV_DRIVE;
        }
        if let Some(ac) = matcher {
            mask = ac.fold_overlapping(p_norm.as_bytes(), mask, |acc, bit| acc | bit);
        }
        let rules = watch_rules.get_or_insert_with(|| {
            let mut out = Vec::new();
            for z in &policy.registered_zones {
                let bit = zone_id_dirty_bit(&z.id);
                if bit == 0 {
                    continue;
                }
                for wp in &z.usn_watch_prefixes {
                    let wp_clean = wp.trim().replace('/', "\\").to_ascii_lowercase();
                    if !wp_clean.is_empty() {
                        out.push((bit, wp_clean));
                    }
                }
            }
            out
        });
        if rules.iter().any(|(bit, _)| (mask & *bit) == 0) {
            let p_low = p_norm.to_ascii_lowercase();
            for (bit, wp_clean) in rules.iter() {
                if (mask & *bit) == 0 && p_low.contains(wp_clean.as_str()) {
                    mask |= *bit;
                }
            }
        }
        if (mask & ZONE_BIT_DEV_DRIVE) == 0 {
            let prefixes = env_prefixes.get_or_insert_with(|| {
                maint_core::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS
                    .iter()
                    .filter_map(|spec| {
                        let val = std::env::var(spec.env_var).ok()?;
                        let t = val.trim();
                        if t.is_empty() {
                            return None;
                        }
                        Some(if t.contains('/') {
                            t.replace('/', "\\")
                        } else {
                            t.to_owned()
                        })
                    })
                    .collect()
            });
            for norm_env in prefixes.iter() {
                if p_norm.len() >= norm_env.len()
                    && p_norm
                        .get(..norm_env.len())
                        .is_some_and(|h| h.eq_ignore_ascii_case(norm_env))
                {
                    mask |= ZONE_BIT_DEV_DRIVE;
                    break;
                }
            }
        }
    }
    mask
}
