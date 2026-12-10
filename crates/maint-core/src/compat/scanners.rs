use super::{
    AllowSuppressionEntry, CompatBudgetCeiling, CompatCategory, CompatDimensionMetrics,
    CompatEntry, CompatViolation, InteropBoundaryEntry, UNREGISTERED_BRAND_PATTERNS,
    UNREGISTERED_DRIVE_PROXY_PATTERNS, UNREGISTERED_STORAGE_SHIM_PATTERNS,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const ALLOWED_PROXYPAIR_PRESET_FILES: &[&str] = &[
    "crates/maint-core/src/config/catalog/constants.rs",
    "crates/maint-core/src/config/policy/network_profile_cfg.rs",
];

const EXTRA_SCAN_EXTENSIONS: &[&str] = &["rs", "yml", "yaml", "toml", "py", "ps1", "sh"];

const ROOT_CONFIG_FILES: &[&str] = &[
    "Cargo.toml",
    "deny.toml",
    "cliff.toml",
    "clippy.toml",
    "rustfmt.toml",
    "typos.toml",
    "justfile",
    ".editorconfig",
    "README.md",
    "README.zh-CN.md",
    "AGENTS.md",
    ".mcp.json",
    ".mcp.json.example",
];

const LEGACY_ENV_PATTERNS: &[&str] = &["PCMAINT_", "PC_MAINTENANCE_"];

const MONITORED_SUPPRESSION_KEYS: &[&str] = &[
    "unsafe_op_in_unsafe_fn",
    "clippy::unwrap_used",
    "clippy::expect_used",
    "clippy::panic",
    "clippy::panic_in_result_fn",
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::undocumented_unsafe_blocks",
    "clippy::missing_safety_doc",
    "clippy::disallowed_methods",
    "clippy::dbg_macro",
    "clippy::await_holding_lock",
    "clippy::mem_forget",
    "clippy::rc_mutex",
    "clippy::redundant_clone",
    "clippy::all",
    "clippy::pedantic",
    "warnings",
    "dead_code",
    "deprecated",
];

const EVASIVE_JUSTIFICATION_WORDS: &[&str] =
    &["todo", "fixme", "temporary", "workaround", "hack", "tbd"];

pub(super) struct ScanAccum<'a> {
    pub metrics: &'a mut CompatDimensionMetrics,
    pub violations: &'a mut Vec<CompatViolation>,
    pub entry_hits: &'a mut BTreeMap<&'static str, usize>,
    pub interop_boundaries: &'a mut Vec<InteropBoundaryEntry>,
    pub documented_suppressions: &'a mut Vec<AllowSuppressionEntry>,
}

pub(super) fn collect_repo_scan_files(
    repo_root: &Path,
    filter_paths: Option<&BTreeSet<String>>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = Vec::new();
    for dir in ["crates", "scripts", "fuzz"] {
        let p = repo_root.join(dir);
        if p.is_dir() {
            stack.push(p);
        }
    }
    let wf_dir = repo_root.join(".github").join("workflows");
    if wf_dir.is_dir() {
        stack.push(wf_dir);
    }
    let hooks_dir = repo_root.join(".githooks");
    if hooks_dir.is_dir() {
        if let Ok(rd) = fs::read_dir(&hooks_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() {
                    out.push(p);
                }
            }
        }
    }
    let catalog_json = repo_root
        .join("crates")
        .join("maint-core")
        .join("src")
        .join("config")
        .join("agent_catalog.default.json");
    if catalog_json.is_file() {
        out.push(catalog_json);
    }
    for root_cfg in ROOT_CONFIG_FILES {
        let p = repo_root.join(root_cfg);
        if p.is_file() {
            out.push(p);
        }
    }
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(name, "target" | ".git" | "corpus" | "artifacts") {
                    stack.push(p);
                }
            } else if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                if EXTRA_SCAN_EXTENSIONS
                    .iter()
                    .any(|e| ext.eq_ignore_ascii_case(e))
                {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    if let Some(filter) = filter_paths {
        out.retain(|p| {
            let rel = normalize_rel_path(repo_root, p);
            filter.contains(&rel)
        });
    }
    out
}

pub(super) fn normalize_rel_path(repo_root: &Path, file: &Path) -> String {
    file.strip_prefix(repo_root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

pub(super) fn contains_legacy_brand_without_repo_slug(line: &str, pat: &str) -> bool {
    let mut rest = line;
    while let Some(idx) = rest.find(pat) {
        let after = &rest[idx + pat.len()..];
        // Permit repository folder/URL slug `pc-maintenance-rs` (official Git repo identifier).
        if pat.eq_ignore_ascii_case("pc-maintenance") && after.starts_with("-rs") {
            rest = &after[3..];
            continue;
        }
        return true;
    }
    false
}

fn paren_delta(s: &str) -> isize {
    let mut d = 0isize;
    let mut in_str = false;
    let mut esc = false;
    for b in s.bytes() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => d += 1,
            b')' => d -= 1,
            _ => {}
        }
    }
    d
}

fn brace_delta_outside_strings(s: &str) -> isize {
    let mut d = 0isize;
    let mut in_str = false;
    let mut esc = false;
    for b in s.bytes() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => d += 1,
            b'}' => d -= 1,
            _ => {}
        }
    }
    d
}

fn line_has_alias_key(trimmed: &str) -> bool {
    let compact: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    compact.contains("alias=")
        || compact.contains("visible_alias=")
        || compact.contains("short_alias=")
}

fn line_has_json_dual_read_fallback(trimmed: &str) -> bool {
    if !trimmed.contains(".or_else(||") {
        return false;
    }
    let compact: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    compact.contains(".or_else(||val_str(")
        || compact.contains(".or_else(||val_f64(")
        || compact.contains(".or_else(||val_i64(")
        || compact.contains(".or_else(||val_bool(")
        || compact.contains(".or_else(||val_str_arr(")
        || (compact.contains(".or_else(||") && compact.contains(".get(\""))
}

fn is_reason_evasive(reason: &str) -> bool {
    let low = reason.to_ascii_lowercase();
    EVASIVE_JUSTIFICATION_WORDS.iter().any(|w| {
        low.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|tok| tok == *w)
    })
}

fn extract_tag_reason(line: &str, tag: &str) -> Option<String> {
    let idx = line.find(tag)?;
    let raw = line[idx + tag.len()..].trim();
    Some(raw.to_owned())
}

fn has_valid_interop_context(lines: &[&str], idx: usize) -> bool {
    let lo = idx.saturating_sub(4);
    lines[lo..=idx].iter().any(|l| {
        extract_tag_reason(l, "INTEROP_EXTERNAL:")
            .is_some_and(|r| r.len() >= 12 && !is_reason_evasive(&r))
    })
}

fn line_has_literal_regex_new(code: &str) -> bool {
    for pat in [
        "Regex::new(",
        "RegexBuilder::new(",
        "RegexSet::new(",
        "AhoCorasick::new(",
    ] {
        if let Some(idx) = code.find(pat) {
            let rest = code[idx + pat.len()..].trim_start();
            if pat == "AhoCorasick::new("
                || pat == "RegexSet::new("
                || rest.starts_with('"')
                || rest.starts_with("r\"")
                || rest.starts_with("r#\"")
                || rest.is_empty()
            {
                return true;
            }
        }
    }
    false
}

fn line_has_monitored_allow(trimmed: &str) -> Option<&'static str> {
    MONITORED_SUPPRESSION_KEYS
        .iter()
        .copied()
        .find(|key| trimmed.contains(key))
}

fn is_bench_file(rel: &str) -> bool {
    rel.contains("/benches/")
}

fn strip_line_comment_outside_strings(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut esc = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

pub(super) fn scan_file_contents(
    rel: &str,
    raw: &str,
    registry_spec: &[CompatEntry],
    allowed_brand: &BTreeSet<&str>,
    allowed_storage: &BTreeSet<&str>,
    allowed_schema: &BTreeSet<&str>,
    acc: &mut ScanAccum<'_>,
) {
    let is_rs = rel.ends_with(".rs");
    let is_toml = rel.ends_with("Cargo.toml");
    let lines: Vec<&str> = raw.lines().collect();

    if is_toml {
        audit_crate_manifest_isolation(rel, &lines, acc);
    }

    let mut serde_attr_depth = 0isize;
    let mut cli_attr_depth = 0isize;
    let mut allow_attr_depth = 0isize;
    let mut allow_attr_start = 0usize;
    let mut in_block_comment = false;
    let mut pending_cfg_test = false;
    let mut test_brace_depth = 0isize;
    let mut pending_once_init = false;
    let mut once_brace_depth = 0isize;

    for (idx, line) in lines.iter().copied().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();

        // Update Rust test-module and block-comment tracking.
        if is_rs {
            if in_block_comment {
                if trimmed.contains("*/") {
                    in_block_comment = false;
                }
                continue;
            }
            if trimmed.starts_with("/*") && !trimmed.contains("*/") {
                in_block_comment = true;
                continue;
            }
            if trimmed.contains("#[cfg(test)]")
                || trimmed.contains("#[cfg(all(test,")
                || trimmed.contains("#[cfg(any(test,")
            {
                pending_cfg_test = true;
            }
            if pending_cfg_test || test_brace_depth > 0 {
                let code_part = strip_line_comment_outside_strings(line);
                let delta = brace_delta_outside_strings(code_part);
                if pending_cfg_test && delta > 0 {
                    test_brace_depth += delta;
                    pending_cfg_test = false;
                } else if test_brace_depth > 0 {
                    test_brace_depth += delta;
                    if test_brace_depth <= 0 {
                        test_brace_depth = 0;
                    }
                } else if trimmed.ends_with(';') {
                    pending_cfg_test = false;
                }
            }
        }

        let in_test_scope = test_brace_depth > 0 || rel.contains("/tests/");
        let is_comment = trimmed.starts_with("//");

        // Validate every explicit INTEROP_EXTERNAL: marker anywhere in scanned files.
        if let Some(reason) = extract_tag_reason(line, "INTEROP_EXTERNAL:") {
            if reason.len() < 12 || is_reason_evasive(&reason) {
                acc.metrics.invalid_interop_annotations += 1;
                acc.violations.push(CompatViolation {
                    code: "INVALID_INTEROP_JUSTIFICATION",
                    dimension: "InteropBoundary",
                    file: rel.to_owned(),
                    line: line_no,
                    pattern: "INTEROP_EXTERNAL:".to_owned(),
                    message:
                        "INTEROP_EXTERNAL annotation lacks an explicit non-evasive vendor rationale (>=12 chars, no todo/temp/hack)."
                            .to_owned(),
                    remediation:
                        "Document exact external vendor/schema contract variance (e.g. `// INTEROP_EXTERNAL: external GeoIP provider uses ...`)."
                            .to_owned(),
                });
            } else {
                acc.interop_boundaries.push(InteropBoundaryEntry {
                    file: rel.to_owned(),
                    line: line_no,
                    reason,
                });
            }
        }

        if is_rs && !is_comment {
            let code_only = strip_line_comment_outside_strings(trimmed);
            if code_only.contains("get_or_init(")
                || code_only.contains("LazyLock::new(")
                || code_only.contains("static_regex!")
            {
                pending_once_init = true;
            }
            if pending_once_init || once_brace_depth > 0 {
                let delta = brace_delta_outside_strings(code_only);
                if pending_once_init && delta > 0 {
                    once_brace_depth += delta;
                    pending_once_init = false;
                } else if once_brace_depth > 0 {
                    once_brace_depth += delta;
                    if once_brace_depth <= 0 {
                        once_brace_depth = 0;
                    }
                } else if trimmed.ends_with(';') {
                    pending_once_init = false;
                }
            }

            // T1: multi-line #[serde(..., alias = ...)] and #[cfg_attr(..., serde(...))]
            if serde_attr_depth > 0
                || code_only.contains("#[serde(")
                || (code_only.contains("#[cfg_attr(") && code_only.contains("serde("))
            {
                serde_attr_depth += paren_delta(code_only);
                if line_has_alias_key(code_only) {
                    acc.metrics.serde_aliases += 1;
                    acc.violations.push(CompatViolation {
                        code: "SERDE_ALIAS_BUDGET_EXCEEDED",
                        dimension: "ConfigAlias",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: "serde(alias = ...)".to_owned(),
                        message: "Unregistered #[serde(alias = ...)] violates clean-baseline zero-alias threshold.".to_owned(),
                        remediation: "Normalize field names directly in canonical schema without serde aliases.".to_owned(),
                    });
                }
                if serde_attr_depth < 0 {
                    serde_attr_depth = 0;
                }
            }

            // T6a: Clap #[arg(... alias = ...)] / #[command(...)] aliases.
            if cli_attr_depth > 0
                || code_only.contains("#[arg(")
                || code_only.contains("#[command(")
                || (code_only.contains("#[cfg_attr(")
                    && (code_only.contains("arg(") || code_only.contains("command(")))
            {
                cli_attr_depth += paren_delta(code_only);
                if line_has_alias_key(code_only) {
                    acc.metrics.cli_aliases += 1;
                    acc.violations.push(CompatViolation {
                        code: "CLI_ALIAS_BUDGET_EXCEEDED",
                        dimension: "CliAlias",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: "arg/command alias".to_owned(),
                        message: "CLI flag/command alias violates zero-compat baseline.".to_owned(),
                        remediation:
                            "Use the canonical CLI flag name directly without alias/visible_alias."
                                .to_owned(),
                    });
                }
                if cli_attr_depth < 0 {
                    cli_attr_depth = 0;
                }
            }

            // T6b: JSON `.or_else(|| ...)` dual-read fallbacks without valid INTEROP_EXTERNAL boundary.
            if line_has_json_dual_read_fallback(code_only)
                && !has_valid_interop_context(&lines, idx)
            {
                acc.metrics.dual_read_fallbacks += 1;
                acc.violations.push(CompatViolation {
                    code: "UNREGISTERED_DUAL_READ_FALLBACK",
                    dimension: "DataStorage",
                    file: rel.to_owned(),
                    line: line_no,
                    pattern: ".or_else(|| json_key)".to_owned(),
                    message:
                        "Unannotated JSON dual-read fallback key found outside verified INTEROP_EXTERNAL boundary."
                            .to_owned(),
                    remediation:
                        "Use canonical single schema key, or document `// INTEROP_EXTERNAL: <vendor schema reason>`."
                            .to_owned(),
                });
            }

            // T7: Unregistered environment variable fallback chains outside INTEROP_EXTERNAL.
            if (code_only.contains("env::var(") || code_only.contains("env::var_os("))
                && code_only.contains(".or_else(")
                && !has_valid_interop_context(&lines, idx)
            {
                acc.metrics.unregistered_env_fallbacks += 1;
                acc.violations.push(CompatViolation {
                    code: "UNREGISTERED_ENV_FALLBACK",
                    dimension: "ConfigAlias",
                    file: rel.to_owned(),
                    line: line_no,
                    pattern: "env::var(...).or_else(...)".to_owned(),
                    message: "Unregistered environment variable fallback alias detected."
                        .to_owned(),
                    remediation: "Read a single canonical env var from catalog::ENV_*.".to_owned(),
                });
            }

            // T8: Unregistered `#[deprecated]` attributes in production Rust code.
            if !in_test_scope
                && code_only.contains("#[deprecated")
                && !allowed_schema.contains(rel)
                && !allowed_storage.contains(rel)
            {
                acc.metrics.unregistered_deprecated_attrs += 1;
                acc.violations.push(CompatViolation {
                    code: "UNREGISTERED_DEPRECATED_ATTR",
                    dimension: "SchemaContract",
                    file: rel.to_owned(),
                    line: line_no,
                    pattern: "#[deprecated]".to_owned(),
                    message: "Long-lived #[deprecated] item outside time-boxed COMPAT_REGISTRY."
                        .to_owned(),
                    remediation:
                        "Remove deprecated API or register a time-boxed CompatEntry (TTL <= 3 minors)."
                            .to_owned(),
                });
            }

            // T9: Monitored `#[allow(...)]` / `#[expect(...)]` / multi-line / `#[cfg_attr(..., allow|expect(...))]` suppressions require explicit `// ALLOW_REASON:` outside benches/tests.
            let is_allow_attr_start = code_only.starts_with("#[allow(")
                || code_only.starts_with("#![allow(")
                || code_only.starts_with("#[expect(")
                || code_only.starts_with("#![expect(")
                || (code_only.starts_with("#[cfg_attr(")
                    && (code_only.contains("allow(") || code_only.contains("expect(")));
            if allow_attr_depth > 0 || is_allow_attr_start {
                if allow_attr_depth == 0 {
                    allow_attr_start = idx;
                }
                allow_attr_depth += paren_delta(code_only);
                if !in_test_scope && !is_bench_file(rel) {
                    if let Some(key) = line_has_monitored_allow(code_only) {
                        let lo = allow_attr_start.saturating_sub(2);
                        let reason_opt = lines[lo..=idx]
                            .iter()
                            .find_map(|l| extract_tag_reason(l, "ALLOW_REASON:"))
                            .filter(|r| r.len() >= 10 && !is_reason_evasive(r));
                        if let Some(reason) = reason_opt {
                            acc.documented_suppressions.push(AllowSuppressionEntry {
                                file: rel.to_owned(),
                                line: line_no,
                                lint: key.to_owned(),
                                reason,
                            });
                        } else {
                            acc.metrics.undocumented_lint_suppressions += 1;
                            acc.violations.push(CompatViolation {
                                code: "UNDOCUMENTED_LINT_SUPPRESSION",
                                dimension: "SafetySuppression",
                                file: rel.to_owned(),
                                line: line_no,
                                pattern: key.to_owned(),
                                message: format!(
                                    "Monitored suppression `#[allow|expect({key})]` requires explicit `// ALLOW_REASON: <reason>`."
                                ),
                                remediation: "Eliminate suppression or add `// ALLOW_REASON: <concrete invariant>` above attribute."
                                    .to_owned(),
                            });
                        }
                    }
                }
                if allow_attr_depth < 0 {
                    allow_attr_depth = 0;
                }
            }

            // T10: Literal `Regex::new("...")` / `RegexBuilder` / `RegexSet` / `AhoCorasick::new` in production code must reside in `OnceLock`/`LazyLock`/`static_regex!`.
            let inside_once_init = once_brace_depth > 0
                || code_only.contains("get_or_init(")
                || code_only.contains("LazyLock::new(")
                || code_only.contains("static_regex!");
            if !in_test_scope
                && !is_bench_file(rel)
                && line_has_literal_regex_new(code_only)
                && !inside_once_init
            {
                acc.metrics.eager_regex_compilations += 1;
                acc.violations.push(CompatViolation {
                    code: "UNBOUNDED_LITERAL_REGEX_NEW",
                    dimension: "HotPathHygiene",
                    file: rel.to_owned(),
                    line: line_no,
                    pattern: "Regex::new(literal)".to_owned(),
                    message: "Literal `Regex::new(...)` compiled outside `OnceLock` / `static_regex!` in production code.".to_owned(),
                    remediation: "Hoist literal pattern into `maint_core::static_regex!` or `OnceLock<Regex>`.".to_owned(),
                });
            }

            // T11b: Forbid raw `std::process::Command::new` / shell spawns in core, sessions, analytics, and daemon crates.
            if !in_test_scope
                && !is_bench_file(rel)
                && (rel.starts_with("crates/maint-core/src/")
                    || rel.starts_with("crates/maint-sessions/src/")
                    || rel.starts_with("crates/maint-analytics/src/")
                    || rel.starts_with("crates/maintd-user/src/")
                    || rel.starts_with("crates/maintd-sys/src/"))
                && (code_only.contains("Command::new(")
                    || code_only.contains("std::process::Command"))
            {
                acc.metrics.architecture_isolation_violations += 1;
                acc.violations.push(CompatViolation {
                    code: "RAW_PROCESS_SPAWN_BOUNDARY",
                    dimension: "ArchitectureIsolation",
                    file: rel.to_owned(),
                    line: line_no,
                    pattern: "Command::new".to_owned(),
                    message: "Direct `Command::new` spawn prohibited outside `maint-win32` / `maint-cli`."
                        .to_owned(),
                    remediation: "Route subprocess invocation through `maint_win32::hidden_command` or PAL port."
                        .to_owned(),
                });
            }
        }

        // Legacy env prefixes across all scanned files.
        for pat in LEGACY_ENV_PATTERNS {
            if line.contains(pat) {
                acc.metrics.unregistered_env_fallbacks += 1;
                acc.violations.push(CompatViolation {
                    code: "LEGACY_ENV_VAR_PREFIX",
                    dimension: "LegacyBrand",
                    file: rel.to_owned(),
                    line: line_no,
                    pattern: (*pat).to_owned(),
                    message: format!("Retired env var prefix `{pat}` detected in workspace."),
                    remediation: "Replace with canonical `MAINT_*` env variable.".to_owned(),
                });
                break;
            }
        }

        // Track hits for registered registry entries on their allowed files.
        for entry in registry_spec {
            if entry.allowed_files.contains(&rel) {
                for pat in entry.patterns {
                    if (*pat == "pc-maintenance" || *pat == "PC-Maintenance")
                        && !contains_legacy_brand_without_repo_slug(line, pat)
                    {
                        continue;
                    }
                    if line.contains(pat) {
                        *acc.entry_hits.entry(entry.id).or_insert(0) += 1;
                        acc.metrics.registered_migrator_hits += 1;
                        break;
                    }
                }
            }
        }

        // T2: Unregistered legacy brand strings outside authorized migrator.
        if !allowed_brand.contains(rel) {
            for pat in UNREGISTERED_BRAND_PATTERNS {
                if contains_legacy_brand_without_repo_slug(line, pat) {
                    acc.metrics.unregistered_brand_refs += 1;
                    acc.violations.push(CompatViolation {
                        code: "UNREGISTERED_LEGACY_BRAND",
                        dimension: "LegacyBrand",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: (*pat).to_owned(),
                        message: format!(
                            "Legacy brand pattern `{pat}` found outside registered migration boundary."
                        ),
                        remediation:
                            "Replace with unified `Maint` identifier/path or register a time-boxed migration rule."
                                .to_owned(),
                    });
                    break;
                }
            }
        }

        // T3: Unregistered drive/proxy legacy schema keys outside authorized migrator.
        if !allowed_schema.contains(rel) {
            for pat in UNREGISTERED_DRIVE_PROXY_PATTERNS {
                if line.contains(pat) {
                    acc.metrics.unregistered_drive_proxy_keys += 1;
                    acc.violations.push(CompatViolation {
                        code: "UNREGISTERED_DRIVE_PROXY_KEY",
                        dimension: "SchemaContract",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: (*pat).to_owned(),
                        message: format!(
                            "Deprecated host-specific drive/proxy key `{pat}` detected outside migrator."
                        ),
                        remediation:
                            "Use generic `systemDrive` / `devDrive` / `volumes` / `perVolumeUsn` / `proxyOnline` schema."
                                .to_owned(),
                    });
                    break;
                }
            }
        }

        // T4: Unregistered runtime dual-read storage shims outside authorized migrator.
        if !allowed_storage.contains(rel) {
            for pat in UNREGISTERED_STORAGE_SHIM_PATTERNS {
                if line.contains(pat) {
                    acc.metrics.unregistered_storage_shims += 1;
                    acc.violations.push(CompatViolation {
                        code: "UNREGISTERED_STORAGE_SHIM",
                        dimension: "DataStorage",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: (*pat).to_owned(),
                        message: format!(
                            "Retired runtime dual-read storage helper `{pat}` found in workspace."
                        ),
                        remediation:
                            "Remove retired storage helper and use canonical v2 schema directly."
                                .to_owned(),
                    });
                    break;
                }
            }
        }

        // T5: Unregistered vendor ProxyPair literals outside explicit preset/catalog/migrator.
        if !ALLOWED_PROXYPAIR_PRESET_FILES.contains(&rel) && line.contains("AntigravityProxyPair") {
            acc.metrics.unregistered_drive_proxy_keys += 1;
            acc.violations.push(CompatViolation {
                code: "UNREGISTERED_VENDOR_PROXYPAIR",
                dimension: "SchemaContract",
                file: rel.to_owned(),
                line: line_no,
                pattern: "AntigravityProxyPair".to_owned(),
                message:
                    "Vendor-specific `AntigravityProxyPair` path/mutex literal found outside authorized preset or catalog."
                        .to_owned(),
                remediation:
                    "Use `ProxySetupPaths` / `Policy::resolved_proxy_setup_dir()` / `DEFAULT_NETWORK_ROOT` instead."
                        .to_owned(),
            });
        }
    }
}

/// Enforce Cargo.toml architectural isolation, workspace inheritance, and default-feature hygiene across workspace crates.
fn audit_crate_manifest_isolation(rel: &str, lines: &[&str], acc: &mut ScanAccum<'_>) {
    let is_member_manifest = rel.starts_with("crates/") && rel.ends_with("/Cargo.toml");
    let has_package_section = lines.iter().any(|l| l.trim() == "[package]");

    if is_member_manifest && has_package_section {
        let mut cur_section = "";
        let mut has_version_ws = false;
        let mut has_edition_ws = false;
        let mut has_msrv_ws = false;
        let mut has_lints_ws = false;

        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if t.starts_with('[') {
                cur_section = t;
                continue;
            }
            match cur_section {
                "[package]" => {
                    if t.starts_with("version.workspace") && t.contains("true") {
                        has_version_ws = true;
                    } else if t.starts_with("edition.workspace") && t.contains("true") {
                        has_edition_ws = true;
                    } else if t.starts_with("rust-version.workspace") && t.contains("true") {
                        has_msrv_ws = true;
                    }
                }
                "[lints]" if t.starts_with("workspace") && t.contains("true") => {
                    has_lints_ws = true;
                }
                "[features]"
                    if t.starts_with("default")
                        && (t.contains("\"testing\"") || t.contains("\"dev-ops\"")) =>
                {
                    acc.metrics.architecture_isolation_violations += 1;
                    acc.violations.push(CompatViolation {
                        code: "DEFAULT_FEATURE_LEAK",
                        dimension: "ArchitectureIsolation",
                        file: rel.to_owned(),
                        line: idx + 1,
                        pattern: "default = [...]".to_owned(),
                        message: "Member crate `default` features must never auto-enable `testing` or `dev-ops`.".to_owned(),
                        remediation: "Keep `testing` and `dev-ops` strictly opt-in.".to_owned(),
                    });
                }
                _ => {}
            }
        }

        if !has_lints_ws {
            acc.metrics.architecture_isolation_violations += 1;
            acc.violations.push(CompatViolation {
                code: "MISSING_WORKSPACE_LINTS_INHERITANCE",
                dimension: "ArchitectureIsolation",
                file: rel.to_owned(),
                line: 1,
                pattern: "[lints] workspace = true".to_owned(),
                message: "Workspace member Cargo.toml lacks `[lints] workspace = true` (zero-panic/safety lints bypassed).".to_owned(),
                remediation: "Add `[lints]\\nworkspace = true` to enforce shared workspace deny rules.".to_owned(),
            });
        }
        if !(has_version_ws && has_edition_ws && has_msrv_ws) {
            acc.metrics.architecture_isolation_violations += 1;
            acc.violations.push(CompatViolation {
                code: "MISSING_WORKSPACE_PKG_INHERITANCE",
                dimension: "ArchitectureIsolation",
                file: rel.to_owned(),
                line: 1,
                pattern: "version/edition/rust-version.workspace = true".to_owned(),
                message: "Workspace member Cargo.toml must inherit `version`, `edition`, and `rust-version` from `[workspace.package]`.".to_owned(),
                remediation: "Use `version.workspace = true`, `edition.workspace = true`, `rust-version.workspace = true`.".to_owned(),
            });
        }
    }

    let forbidden: &[(&str, &str, &str)] = match rel {
        "crates/maint-core/Cargo.toml" => &[
            ("windows =", "CORE_OS_BOUNDARY_BREACH", "maint-core must remain OS-agnostic (no windows crate)."),
            ("windows-sys", "CORE_OS_BOUNDARY_BREACH", "maint-core must remain OS-agnostic (no windows-sys crate)."),
            ("winreg", "CORE_OS_BOUNDARY_BREACH", "maint-core must remain OS-agnostic (no winreg crate)."),
        ],
        "crates/maintd-user/Cargo.toml" => &[
            ("maint-sessions", "USER_DAEMON_FEATURE_LEAK", "maintd-user must remain isolated from maint-sessions/SQLite."),
            ("rusqlite", "USER_DAEMON_FEATURE_LEAK", "maintd-user must remain isolated from rusqlite."),
            ("sqlite-sessions", "USER_DAEMON_FEATURE_LEAK", "maintd-user must keep default-features = false on maint-analytics (no sqlite-sessions)."),
            ("zstd", "USER_DAEMON_FEATURE_LEAK", "maintd-user must remain compact without zstd dependency."),
            ("blake3", "USER_DAEMON_FEATURE_LEAK", "maintd-user must remain compact without blake3 dedup dependency."),
            ("fastcdc", "USER_DAEMON_FEATURE_LEAK", "maintd-user must remain compact without fastcdc dedup dependency."),
            ("\"dedup\"", "USER_DAEMON_FEATURE_LEAK", "maintd-user must not enable maint-analytics dedup feature."),
        ],
        "crates/maintd-sys/Cargo.toml" => &[
            ("maint-analytics", "SYS_DAEMON_FEATURE_LEAK", "maintd-sys must remain minimal without maint-analytics."),
            ("maint-sessions", "SYS_DAEMON_FEATURE_LEAK", "maintd-sys must remain minimal without maint-sessions."),
            ("rusqlite", "SYS_DAEMON_FEATURE_LEAK", "maintd-sys must not link rusqlite."),
            ("rayon", "SYS_DAEMON_FEATURE_LEAK", "maintd-sys must not link rayon thread pool."),
            ("zstd", "SYS_DAEMON_FEATURE_LEAK", "maintd-sys must not link zstd."),
            ("blake3", "SYS_DAEMON_FEATURE_LEAK", "maintd-sys must not link blake3."),
        ],
        _ => return,
    };

    // Prevent transitive optional dependency promotion into lightweight daemon binaries.
    if matches!(
        rel,
        "crates/maint-analytics/Cargo.toml" | "crates/maint-sessions/Cargo.toml"
    ) {
        let mut in_deps = false;
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') {
                in_deps = trimmed == "[dependencies]";
                continue;
            }
            if !in_deps {
                continue;
            }
            for dep in ["rusqlite", "blake3", "zstd", "fastcdc"] {
                let is_decl = trimmed.starts_with(&format!("{dep} "))
                    || trimmed.starts_with(&format!("{dep}."))
                    || trimmed.starts_with(&format!("{dep}="));
                if is_decl && !trimmed.contains("optional = true") {
                    acc.metrics.architecture_isolation_violations += 1;
                    acc.violations.push(CompatViolation {
                        code: "TRANSITIVE_OPTIONAL_DEP_PROMOTED",
                        dimension: "ArchitectureIsolation",
                        file: rel.to_owned(),
                        line: idx + 1,
                        pattern: dep.to_owned(),
                        message: format!(
                            "Heavy dependency `{dep}` in `{rel}` must stay `optional = true` to preserve minimal daemon binary isolation."
                        ),
                        remediation: format!("Keep `{dep} = {{ workspace = true, optional = true }}` gated by opt-in feature."),
                    });
                }
            }
        }
    }

    let mut in_dev_deps = false;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_dev_deps = trimmed.starts_with("[dev-dependencies");
            continue;
        }
        if in_dev_deps {
            continue;
        }
        for &(needle, code, msg) in forbidden {
            if trimmed.contains(needle) {
                acc.metrics.architecture_isolation_violations += 1;
                acc.violations.push(CompatViolation {
                    code,
                    dimension: "ArchitectureIsolation",
                    file: rel.to_owned(),
                    line: idx + 1,
                    pattern: needle.to_owned(),
                    message: msg.to_owned(),
                    remediation: "Restore binary crate dependency/feature isolation boundary."
                        .to_owned(),
                });
            }
        }
    }
}

pub(super) fn validate_registry_metadata_and_paths(
    repo_root: &Path,
    entry: &CompatEntry,
    current_ver: crate::version::SemVer3,
    max_ttl_minors: u64,
    violations: &mut Vec<CompatViolation>,
    metrics: &mut CompatDimensionMetrics,
    hits: usize,
) -> bool {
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
    let max_sunset = crate::version::SemVer3::new(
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

    let owner_path = repo_root.join(entry.owner_module);
    if !owner_path.is_file() {
        violations.push(CompatViolation {
            code: "DANGLING_COMPAT_PATH",
            dimension: "RegistryIntegrity",
            file: entry.owner_module.to_owned(),
            line: 1,
            pattern: entry.id.to_owned(),
            message: format!(
                "CompatEntry `{}` owner_module `{}` does not exist.",
                entry.id, entry.owner_module
            ),
            remediation: "Update owner_module or retire obsolete registry entry.".to_owned(),
        });
    }
    for allowed in entry.allowed_files {
        if !repo_root.join(allowed).is_file() {
            violations.push(CompatViolation {
                code: "DANGLING_COMPAT_PATH",
                dimension: "RegistryIntegrity",
                file: (*allowed).to_owned(),
                line: 1,
                pattern: entry.id.to_owned(),
                message: format!(
                    "CompatEntry `{}` allowed_file `{allowed}` does not exist.",
                    entry.id
                ),
                remediation: "Prune deleted file path from CompatEntry::allowed_files.".to_owned(),
            });
        }
    }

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

pub(super) fn check_global_budget_ceilings(
    metrics: &CompatDimensionMetrics,
    budget: &CompatBudgetCeiling,
    violations: &mut Vec<CompatViolation>,
) {
    if metrics.registered_migrator_hits > budget.max_registered_migrator_hits {
        violations.push(CompatViolation {
            code: "GLOBAL_MIGRATOR_BUDGET_EXCEEDED",
            dimension: "GlobalBudget",
            file: "crates/maint-core/src/compat/mod.rs".to_owned(),
            line: 1,
            pattern: "max_registered_migrator_hits".to_owned(),
            message: format!(
                "Registered migrator hits {} exceeded ceiling {}",
                metrics.registered_migrator_hits, budget.max_registered_migrator_hits
            ),
            remediation:
                "Consolidate or retire legacy migration constants rather than expanding budget."
                    .to_owned(),
        });
    }
    if metrics.unregistered_env_fallbacks > budget.max_unregistered_env_fallbacks {
        violations.push(CompatViolation {
            code: "ENV_COMPAT_BUDGET_EXCEEDED",
            dimension: "GlobalBudget",
            file: "crates/maint-core/src/compat/mod.rs".to_owned(),
            line: 1,
            pattern: "max_unregistered_env_fallbacks".to_owned(),
            message: format!(
                "Unregistered env fallback hits {} exceeded ceiling {}",
                metrics.unregistered_env_fallbacks, budget.max_unregistered_env_fallbacks
            ),
            remediation: "Remove unregistered env fallback aliases.".to_owned(),
        });
    }
    if metrics.unregistered_deprecated_attrs > budget.max_unregistered_deprecated_attrs {
        violations.push(CompatViolation {
            code: "DEPRECATED_ATTR_BUDGET_EXCEEDED",
            dimension: "GlobalBudget",
            file: "crates/maint-core/src/compat/mod.rs".to_owned(),
            line: 1,
            pattern: "max_unregistered_deprecated_attrs".to_owned(),
            message: format!(
                "Unregistered #[deprecated] attrs {} exceeded ceiling {}",
                metrics.unregistered_deprecated_attrs, budget.max_unregistered_deprecated_attrs
            ),
            remediation: "Delete deprecated items or register bounded sunset entry.".to_owned(),
        });
    }
    let _ = matches!(
        (CompatCategory::DataStorage, budget.milestone),
        (CompatCategory::DataStorage, _)
    );
}
