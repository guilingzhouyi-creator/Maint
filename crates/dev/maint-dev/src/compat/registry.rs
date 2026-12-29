//! Validate migration permissions before scanning. Keep hit accounting independent
//! so expired entries still report outstanding references without authorizing them.
use super::{
    CompatCategory, CompatDimensionMetrics, CompatEntry, CompatViolation, MAX_COMPAT_TTL_MINORS,
};
use maint_core::SemVer3;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Default)]
pub(super) struct Registry {
    permissions: BTreeMap<CompatCategory, BTreeMap<&'static str, BTreeSet<&'static str>>>,
}

impl Registry {
    pub(super) fn validate(
        root: &Path,
        entries: &[CompatEntry],
        current: SemVer3,
        violations: &mut Vec<CompatViolation>,
    ) -> Self {
        let mut registry = Self::default();
        let mut ids = BTreeSet::new();
        let mut duplicates = BTreeSet::new();
        for entry in entries {
            if !ids.insert(entry.id) {
                duplicates.insert(entry.id);
            }
        }
        for entry in entries {
            let previous = violations.len();
            validate_entry(
                root,
                entry,
                current,
                duplicates.contains(entry.id),
                violations,
            );
            if violations.len() == previous && current < entry.sunset_ver {
                let files = registry.permissions.entry(entry.category).or_default();
                for path in entry.allowed_files {
                    files.entry(path).or_default().extend(entry.patterns);
                }
            }
        }
        registry
    }

    pub(super) fn permits(&self, category: CompatCategory, path: &str, pattern: &str) -> bool {
        self.permissions
            .get(&category)
            .and_then(|files| files.get(path))
            .is_some_and(|patterns| patterns.contains(pattern))
    }

    pub(super) fn permits_deprecation(&self, path: &str, code: &str) -> bool {
        code.match_indices("#[deprecated").all(|(start, _)| {
            let Some((body, _)) = code[start..].split_once(']') else {
                return false;
            };
            let attribute = &code[start..=start + body.len()];
            [CompatCategory::SchemaContract, CompatCategory::DataStorage]
                .into_iter()
                .any(|category| self.permits(category, path, attribute))
        })
    }
}

fn validate_entry(
    repo_root: &Path,
    entry: &CompatEntry,
    current: SemVer3,
    duplicate: bool,
    violations: &mut Vec<CompatViolation>,
) {
    let mut reject = |code, message: &str| {
        violations.push(CompatViolation {
            code,
            dimension: "RegistryIntegrity",
            file: entry.owner_module.to_owned(),
            line: 1,
            pattern: entry.id.to_owned(),
            message: format!("Compatibility entry `{}` is invalid.", entry.id),
            remediation: message.to_owned(),
        });
    };
    if duplicate {
        reject("DUPLICATE_COMPAT_ID", "Give each migration a unique ID.");
    }
    if !entry.id.strip_prefix("COMPAT-").is_some_and(|name| {
        name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
    }) {
        reject(
            "INVALID_COMPAT_ID",
            "Use COMPAT- followed by hyphen-separated uppercase ASCII words or digits.",
        );
    }
    if entry.patterns.is_empty()
        || entry
            .patterns
            .iter()
            .any(|p| p.trim().is_empty() || p.contains(['\n', '\r']))
        || entry.allowed_files.is_empty()
        || entry.cleanup_procedure.trim().is_empty()
        || entry.target_replacement.trim().is_empty()
        || entry.max_hits == 0
    {
        reject(
            "INVALID_COMPAT_SCOPE",
            "Specify files, single-line patterns, a positive hit limit, replacement and cleanup procedure.",
        );
    }
    if entry.introduced_ver > current || entry.introduced_ver >= entry.sunset_ver {
        reject(
            "INVALID_COMPAT_WINDOW",
            "Use an introduction at or before the current version and strictly before sunset.",
        );
    }
    let max_ttl_minors = MAX_COMPAT_TTL_MINORS;
    if entry.max_ttl_minors > max_ttl_minors {
        violations.push(CompatViolation {
            code: "TTL_CAP_EXCEEDED",
            dimension: "TTL",
            file: entry.owner_module.to_owned(),
            line: 1,
            pattern: entry.id.to_owned(),
            message: format!(
                "CompatEntry `{}` declares max_ttl_minors={} > cap {}.",
                entry.id, entry.max_ttl_minors, max_ttl_minors
            ),
            remediation: format!("Reduce max_ttl_minors to <= {max_ttl_minors} minor releases."),
        });
    }
    let max_sunset = maint_core::SemVer3::new(
        entry.introduced_ver.major,
        entry
            .introduced_ver
            .minor
            .saturating_add(entry.max_ttl_minors),
        u64::MAX,
    );
    if entry.sunset_ver > max_sunset {
        violations.push(CompatViolation {
            code: "SUNSET_EXCEEDS_TTL_WINDOW",
            dimension: "TTL",
            file: entry.owner_module.to_owned(),
            line: 1,
            pattern: entry.id.to_owned(),
            message: format!(
                "CompatEntry `{}` sunset v{} exceeds introduced v{} + {} minors.",
                entry.id, entry.sunset_ver, entry.introduced_ver, entry.max_ttl_minors
            ),
            remediation: "Align sunset_ver within introduced_ver + max_ttl_minors.".to_owned(),
        });
    }

    for path in std::iter::once(entry.owner_module).chain(entry.allowed_files.iter().copied()) {
        if path.contains([':', '\\']) || path.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            violations.push(CompatViolation {
                code: "INVALID_COMPAT_PATH",
                dimension: "RegistryIntegrity",
                file: entry.owner_module.to_owned(),
                line: 1,
                pattern: entry.id.to_owned(),
                message: format!("Invalid migration path `{path}`."),
                remediation: "Use a repository-relative file path with forward slashes.".to_owned(),
            });
        } else if !repo_root.join(path).is_file() {
            violations.push(CompatViolation {
                code: "DANGLING_COMPAT_PATH",
                dimension: "RegistryIntegrity",
                file: path.to_owned(),
                line: 1,
                pattern: entry.id.to_owned(),
                message: format!("Migration path `{path}` does not exist."),
                remediation: "Update the file path or retire the entry.".to_owned(),
            });
        }
    }
}

pub(super) fn check_sunset(
    entry: &CompatEntry,
    current_ver: SemVer3,
    violations: &mut Vec<CompatViolation>,
    metrics: &mut CompatDimensionMetrics,
    hits: usize,
) -> bool {
    let expired = current_ver >= entry.sunset_ver;
    if expired {
        metrics.expired_entries += 1;
        let code = if hits > 0 {
            "EXPIRED_COMPAT_SUNSET"
        } else {
            "STALE_COMPAT_REGISTRY_ENTRY"
        };
        violations.push(CompatViolation {
            code,
            dimension: "TTL",
            file: entry.owner_module.to_owned(),
            line: 1,
            pattern: entry.id.to_owned(),
            message: format!(
                "Compatibility entry `{}` reached sunset version v{} (hits={hits}).",
                entry.id, entry.sunset_ver
            ),
            remediation: entry.cleanup_procedure.to_owned(),
        });
    }
    expired
}
