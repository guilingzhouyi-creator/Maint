use super::catalog_merge::{is_valid_registry_id, validate_matcher_spec};
use super::env_planner::{HostPathEnv, RegisteredRuleSpec};
use super::types::{AutoGcPathRuleSpec, RecognitionZoneSpec, is_shallow_system_root};
use super::walk_planner::{
    origin_has_parent_dir, resolve_origin_for_validation, resolve_origin_path,
};
use crate::error::{MaintError, Result};
use crate::pal::{ClockPort, DirEntryMeta, FileSystemPort};
use crate::pool::CompiledRegex;
use crate::utc_time::TimeDelta;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Case-insensitive wildcard matcher supporting `*` and `?`.
#[must_use]
pub fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_ascii() && text.is_ascii() {
        let pat = trimmed.as_bytes();
        let txt = text.as_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let (mut star_idx, mut match_idx) = (None, 0usize);
        while ti < txt.len() {
            if pi < pat.len() && (pat[pi] == b'?' || pat[pi].eq_ignore_ascii_case(&txt[ti])) {
                pi += 1;
                ti += 1;
            } else if pi < pat.len() && pat[pi] == b'*' {
                star_idx = Some(pi);
                match_idx = ti;
                pi += 1;
            } else if let Some(si) = star_idx {
                pi = si + 1;
                match_idx += 1;
                ti = match_idx;
            } else {
                return false;
            }
        }
        while pi < pat.len() && pat[pi] == b'*' {
            pi += 1;
        }
        return pi == pat.len();
    }
    let pat: Vec<char> = trimmed.chars().map(|c| c.to_ascii_lowercase()).collect();
    let txt: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Case-insensitive relative-path wildcard matcher supporting `*`, `?`, and `**/` zero-or-more segments.
#[must_use]
pub fn glob_match_relpath_ci(pattern: &str, text: &str) -> bool {
    let p_norm = pattern.trim().replace('\\', "/").to_ascii_lowercase();
    if p_norm.is_empty() {
        return false;
    }
    let t_norm = text.trim().replace('\\', "/").to_ascii_lowercase();
    if p_norm.is_ascii() && t_norm.is_ascii() {
        let pb = p_norm.as_bytes();
        let tb = t_norm.as_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let (mut star_p, mut star_t) = (None, 0usize);
        while ti < tb.len() {
            if pi < pb.len() && (pb[pi] == b'?' || pb[pi] == tb[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < pb.len() && pb[pi] == b'*' {
                while pi < pb.len() && pb[pi] == b'*' {
                    pi += 1;
                }
                if pi < pb.len() && pb[pi] == b'/' {
                    star_p = Some(pi);
                    star_t = ti;
                    pi += 1;
                } else {
                    star_p = Some(pi);
                    star_t = ti;
                }
            } else if let Some(sp) = star_p {
                pi = sp;
                star_t += 1;
                ti = star_t;
            } else {
                return false;
            }
        }
        while pi < pb.len() && (pb[pi] == b'*' || pb[pi] == b'/') {
            pi += 1;
        }
        return pi == pb.len();
    }
    let pb: Vec<char> = p_norm.chars().collect();
    let tb: Vec<char> = t_norm.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < tb.len() {
        if pi < pb.len() && (pb[pi] == '?' || pb[pi] == tb[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pb.len() && pb[pi] == '*' {
            while pi < pb.len() && pb[pi] == '*' {
                pi += 1;
            }
            if pi < pb.len() && pb[pi] == '/' {
                star_p = Some(pi);
                star_t = ti;
                pi += 1;
            } else {
                star_p = Some(pi);
                star_t = ti;
            }
        } else if let Some(sp) = star_p {
            pi = sp;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pb.len() && (pb[pi] == '*' || pb[pi] == '/') {
        pi += 1;
    }
    pi == pb.len()
}

/// Evaluate `detectPaths` prerequisites: empty means always active; otherwise at least one resolved anchor must exist.
#[must_use]
pub fn should_activate_rule_detect<F: Fn(&Path) -> bool>(
    rule: &RegisteredRuleSpec,
    env: &HostPathEnv,
    exists_fn: F,
) -> bool {
    if rule.detect_paths.is_empty() {
        return true;
    }
    rule.detect_paths
        .iter()
        .filter_map(|ori| resolve_origin_path(ori, env))
        .any(|p| exists_fn(&p))
}

/// Validate zones, audit rules, and custom AutoGC path rules against safety and schema invariants.
pub fn validate_zones_rules_and_autogc<F>(
    zones: &[RecognitionZoneSpec],
    rules: &[RegisteredRuleSpec],
    autogc_rules: &[AutoGcPathRuleSpec],
    env: Option<&HostPathEnv>,
    is_protected: F,
) -> Result<()>
where
    F: Fn(&Path) -> bool,
{
    let mut seen_zones = HashSet::new();
    for z in zones {
        if !is_valid_registry_id(&z.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid registered zone id `{}` (allowed: [A-Za-z0-9_-])",
                z.id
            )));
        }
        if !z.ttl_hours.is_finite() || z.ttl_hours < 0.0 {
            return Err(MaintError::InvalidConfig(format!(
                "zone `{}` ttlHours must be finite and >= 0",
                z.id
            )));
        }
        if !seen_zones.insert(z.id.to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate registered zone id `{}`",
                z.id
            )));
        }
    }
    for r in rules {
        if !is_valid_registry_id(&r.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid registered rule id `{}`",
                r.id
            )));
        }
        if !is_valid_registry_id(&r.zone_id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid zoneId `{}` on rule `{}`",
                r.zone_id, r.id
            )));
        }
        if !matches!(
            r.action_tier.as_str(),
            crate::config::catalog::ACCESS_TIER_READ_ONLY
                | crate::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL
                | crate::config::catalog::ACCESS_TIER_ELEVATED_SYSTEM
                | crate::config::catalog::ACCESS_TIER_ELEVATED_BATCH
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid actionTier `{}` on rule `{}`",
                r.action_tier, r.id
            )));
        }
        validate_matcher_spec(&r.matcher, &format!("rule `{}`", r.id))?;
        if let Some(origin) = r.origin.as_ref() {
            if origin_has_parent_dir(origin) {
                return Err(MaintError::InvalidConfig(format!(
                    "registered rule `{}` origin cannot contain '..'",
                    r.id
                )));
            }
            if r.cleanable
                && let Some(resolved) = resolve_origin_for_validation(origin, env)
                && (is_shallow_system_root(&resolved) || is_protected(&resolved))
            {
                return Err(MaintError::ProtectedPath {
                    path: resolved.display().to_string(),
                });
            }
        }
    }
    let mut seen_autogc = HashSet::new();
    for ar in autogc_rules {
        if !is_valid_registry_id(&ar.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid registered autogc rule id `{}`",
                ar.id
            )));
        }
        if !seen_autogc.insert(ar.id.to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate registered autogc rule id `{}`",
                ar.id
            )));
        }
        if !is_valid_registry_id(&ar.zone_id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid zoneId `{}` on autogc rule `{}`",
                ar.zone_id, ar.id
            )));
        }
        if !matches!(
            ar.action_tier.as_str(),
            crate::config::catalog::ACCESS_TIER_READ_ONLY
                | crate::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL
                | crate::config::catalog::ACCESS_TIER_ELEVATED_SYSTEM
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid actionTier `{}` on autogc rule `{}`",
                ar.action_tier, ar.id
            )));
        }
        if !matches!(
            ar.action_kind.as_str(),
            "RemoveDir" | "RemovePathsSidecar" | "CompactNtfsPaths" | "None"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid actionKind `{}` on autogc rule `{}`",
                ar.action_kind, ar.id
            )));
        }
        if !matches!(
            ar.trigger_watermark.to_ascii_uppercase().as_str(),
            "ANY" | "GREEN" | "YELLOW" | "RED"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid triggerWatermark `{}` on autogc rule `{}`",
                ar.trigger_watermark, ar.id
            )));
        }
        validate_matcher_spec(&ar.matcher, &format!("autogc rule `{}`", ar.id))?;
        crate::config::policy::validate_autogc_rule_deferred_fields(ar)?;
        if origin_has_parent_dir(&ar.origin) {
            return Err(MaintError::InvalidConfig(format!(
                "registered autogc rule `{}` origin cannot contain '..'",
                ar.id
            )));
        }
        if let Some(resolved) = resolve_origin_for_validation(&ar.origin, env)
            && (ar.safe_auto || ar.action_kind != "None")
            && (is_shallow_system_root(&resolved) || is_protected(&resolved))
        {
            return Err(MaintError::ProtectedPath {
                path: resolved.display().to_string(),
            });
        }
    }
    Ok(())
}

pub fn validate_zones_and_rules<F>(
    zones: &[RecognitionZoneSpec],
    rules: &[RegisteredRuleSpec],
    env: Option<&HostPathEnv>,
    is_protected: F,
) -> Result<()>
where
    F: Fn(&Path) -> bool,
{
    validate_zones_rules_and_autogc(zones, rules, &[], env, is_protected)
}

/// Pure offline matcher over [`FileSystemPort`] + [`ClockPort`] returning directories/files older than `min_age_days`.
#[must_use]
pub fn eval_aged_entries(
    fs: &dyn FileSystemPort,
    clock: &dyn ClockPort,
    dir: &Path,
    min_age_days: u32,
    exclude_rx: Option<&CompiledRegex>,
) -> Vec<DirEntryMeta> {
    let Ok(entries) = fs.read_dir_entries(dir) else {
        return Vec::new();
    };
    let cutoff = clock.now_utc() - TimeDelta::days(i64::from(min_age_days.max(1)));
    entries
        .into_iter()
        .filter(|e| exclude_rx.is_none_or(|rx| !rx.is_match(&e.name)))
        .filter(|e| e.modified_utc < cutoff)
        .collect()
}

/// Pure matcher returning old subdirectories beyond the newest `keep` sorted by `modified_utc` descending.
#[must_use]
pub fn eval_keep_newest_subdirs(
    fs: &dyn FileSystemPort,
    dir: &Path,
    keep: usize,
) -> Vec<DirEntryMeta> {
    let Ok(entries) = fs.read_dir_entries(dir) else {
        return Vec::new();
    };
    let mut subdirs: Vec<DirEntryMeta> = entries.into_iter().filter(|e| e.is_dir).collect();
    subdirs.sort_by_key(|a| std::cmp::Reverse(a.modified_utc));
    subdirs.into_iter().skip(keep).collect()
}

/// Pure matcher grouping versioned subdirectories by `(prefix, version)` and returning older entries when group size `>= min_count`.
#[must_use]
pub fn eval_versioned_subdirs(
    fs: &dyn FileSystemPort,
    dir: &Path,
    name_rx: &CompiledRegex,
    min_count: usize,
    numeric_tail: bool,
) -> Vec<DirEntryMeta> {
    let Ok(entries) = fs.read_dir_entries(dir) else {
        return Vec::new();
    };
    let mut groups: HashMap<String, Vec<(Vec<u64>, DirEntryMeta)>> = HashMap::new();
    for ent in entries.into_iter().filter(|e| e.is_dir) {
        #[cfg(feature = "regex-rules")]
        let cap_opt: Option<(String, &str)> = name_rx.captures(&ent.name).map(|caps| {
            let key = caps
                .get(1)
                .map_or_else(|| ent.name.clone(), |m| m.as_str().to_ascii_lowercase());
            let ver_s = caps.get(2).map_or("", |m| m.as_str());
            (key, ver_s)
        });
        #[cfg(not(feature = "regex-rules"))]
        let cap_opt: Option<(String, &str)> = name_rx
            .versioned_captures(&ent.name)
            .map(|(pre, ver_s)| (pre.to_ascii_lowercase(), ver_s));
        if let Some((key, ver_s)) = cap_opt {
            let ver_vec: Vec<u64> = if numeric_tail {
                ver_s.parse::<u64>().map(|n| vec![n]).unwrap_or_default()
            } else {
                ver_s
                    .split('.')
                    .filter_map(|p| p.parse::<u64>().ok())
                    .collect()
            };
            if !ver_vec.is_empty() {
                groups.entry(key).or_default().push((ver_vec, ent));
            }
        }
    }
    let min_req = min_count.max(2);
    let mut stale = Vec::new();
    for (_, mut items) in groups {
        if items.len() < min_req {
            continue;
        }
        items.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.modified_utc.cmp(&a.1.modified_utc))
        });
        stale.extend(items.into_iter().skip(1).map(|(_, ent)| ent));
    }
    stale
}

/// Pure matcher identifying empty zombie subdirectories older than `min_age_hours`.
#[must_use]
pub fn eval_zombie_empty_dirs(
    fs: &dyn FileSystemPort,
    clock: &dyn ClockPort,
    dir: &Path,
    min_age_hours: u32,
    exclude_rx: Option<&CompiledRegex>,
) -> Vec<DirEntryMeta> {
    let Ok(entries) = fs.read_dir_entries(dir) else {
        return Vec::new();
    };
    let cutoff = clock.now_utc() - TimeDelta::hours(i64::from(min_age_hours.max(1)));
    entries
        .into_iter()
        .filter(|e| e.is_dir && e.modified_utc < cutoff)
        .filter(|e| exclude_rx.is_none_or(|rx| !rx.is_match(&e.name)))
        .filter(|e| {
            let sub = dir.join(&e.name);
            fs.read_dir_entries(&sub).is_ok_and(|kids| kids.is_empty())
        })
        .collect()
}
