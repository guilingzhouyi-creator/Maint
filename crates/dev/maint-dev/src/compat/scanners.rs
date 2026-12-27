use super::{
    AllowSuppressionEntry, CompatBudgetCeiling, CompatDimensionMetrics, CompatEntry,
    CompatViolation, InteropBoundaryEntry, UNREGISTERED_BRAND_PATTERNS,
    UNREGISTERED_DRIVE_PROXY_PATTERNS, UNREGISTERED_STORAGE_SHIM_PATTERNS,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const HOST_PERSONAL_LEAK_NEEDLES: &[&str] = &[
    "guiling",
    "agy-fast",
    "agy_fast",
    "magpie.com",
    "pf-serve",
    "superpowers",
    "terraria",
    ".minecraft",
    "\"cbmc\"",
    "\"cadical\"",
    "\"z3\"",
    "\"kani\"",
    "hipsmain",
    "sysdiag",
    "/root/wsl-relay.mjs",
    "/root/docker-shim.mjs",
    "bili-saved.json",
    "devmem",
    "dev_memory",
    "proxypair",
    "rtk_",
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
    ".gitattributes",
    ".gitignore",
    ".antigravityignore",
    "README.md",
    "README.zh-CN.md",
    "AGENTS.md",
    ".config/mutants.toml",
    ".github/CODEOWNERS",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/labels.yml",
    ".github/labeler.yml",
    ".mcp.json",
    ".mcp.json.example",
];

const LEGACY_ENV_PATTERNS: &[&str] = &["PCMAINT_", "PC_MAINTENANCE_"];

const MONITORED_SUPPRESSION_KEYS: &[&str] = &[
    "unsafe_op_in_unsafe_fn",
    "unused_import_braces",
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
    "clippy::fn_params_excessive_bools",
    "clippy::implicit_clone",
    "clippy::lossy_float_literal",
    "clippy::mem_forget",
    "clippy::mutex_atomic",
    "clippy::needless_pass_by_ref_mut",
    "clippy::rc_mutex",
    "clippy::redundant_clone",
    "clippy::inefficient_to_string",
    "clippy::large_types_passed_by_value",
    "clippy::large_enum_variant",
    "clippy::large_stack_arrays",
    "clippy::large_futures",
    "clippy::manual_let_else",
    "clippy::match_same_arms",
    "clippy::needless_pass_by_value",
    "clippy::str_to_string",
    "clippy::too_many_arguments",
    "clippy::type_complexity",
    "clippy::unnecessary_self_imports",
    "clippy::unnecessary_wraps",
    "clippy::zero_sized_map_values",
    "clippy::correctness",
    "clippy::suspicious",
    "clippy::perf",
    "clippy::style",
    "clippy::complexity",
    "clippy::restriction",
    "clippy::all",
    "clippy::pedantic",
    "unused_mut",
    "warnings",
    "dead_code",
    "deprecated",
];

const EVASIVE_JUSTIFICATION_WORDS: &[&str] = &[
    "todo",
    "fixme",
    "temp",
    "temporary",
    "workaround",
    "hack",
    "tbd",
];

pub(super) struct ScanAccum<'a> {
    pub current_ver: maint_core::SemVer3,
    pub metrics: &'a mut CompatDimensionMetrics,
    pub violations: &'a mut Vec<CompatViolation>,
    pub entry_hits: &'a mut BTreeMap<&'static str, usize>,
    pub interop_boundaries: &'a mut Vec<InteropBoundaryEntry>,
    pub documented_suppressions: &'a mut Vec<AllowSuppressionEntry>,
}

#[doc(hidden)]
pub fn collect_repo_scan_files(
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
    if hooks_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&hooks_dir)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() {
                out.push(p);
            }
        }
    }
    let catalog_json = repo_root
        .join("crates")
        .join("domain")
        .join("maint-core")
        .join("assets")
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
                if !crate::should_skip_repo_scan_dir(name) {
                    stack.push(p);
                }
            } else if let Some(ext) = p.extension().and_then(|s| s.to_str())
                && EXTRA_SCAN_EXTENSIONS
                    .iter()
                    .any(|e| ext.eq_ignore_ascii_case(e))
            {
                out.push(p);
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

#[doc(hidden)]
pub fn normalize_rel_path(repo_root: &Path, file: &Path) -> String {
    file.strip_prefix(repo_root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

fn scan_rust_code_tokens<F>(s: &str, mut on_char: F)
where
    F: FnMut(usize, u8) -> bool,
{
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        // Raw string literal: r"...", r#"..."#, r##"..."##
        if b[i] == b'r' {
            let mut hashes = 0usize;
            while i + 1 + hashes < b.len() && b[i + 1 + hashes] == b'#' {
                hashes += 1;
            }
            if i + 1 + hashes < b.len() && b[i + 1 + hashes] == b'"' {
                i += 2 + hashes;
                while i < b.len() {
                    if b[i] == b'"'
                        && i + hashes < b.len()
                        && b[i + 1..=i + hashes].iter().all(|&c| c == b'#')
                    {
                        i += 1 + hashes;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        // Normal or byte string literal
        if b[i] == b'"' {
            i += 1;
            while i < b.len() {
                if b[i] == b'\\' {
                    i += 2;
                } else if b[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Char or byte char literal (do not treat Rust lifetimes `'a` or `'static` as char literals)
        if b[i] == b'\'' {
            if i + 2 < b.len() && b[i + 1] == b'\\' {
                if let Some(rel_end) = b[i + 2..].iter().position(|&c| c == b'\'')
                    && rel_end <= 6
                {
                    i = i + 2 + rel_end + 1;
                    continue;
                }
            } else if i + 2 < b.len() && b[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        }
        if !on_char(i, b[i]) {
            break;
        }
        i += 1;
    }
}

fn paren_delta(s: &str) -> isize {
    let mut d = 0isize;
    scan_rust_code_tokens(s, |_, c| {
        if c == b'(' {
            d += 1;
        } else if c == b')' {
            d -= 1;
        }
        true
    });
    d
}

fn brace_delta_outside_strings(s: &str) -> isize {
    let mut d = 0isize;
    scan_rust_code_tokens(s, |_, c| {
        if c == b'{' {
            d += 1;
        } else if c == b'}' {
            d -= 1;
        }
        true
    });
    d
}

fn line_has_alias_key(trimmed: &str) -> bool {
    let compact: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    compact.contains("alias=")
        || compact.contains("aliases=")
        || compact.contains("visible_alias=")
        || compact.contains("visible_aliases=")
        || compact.contains("short_alias=")
        || compact.contains("visible_short_alias=")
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
    let lo = idx.saturating_sub(10);
    lines[lo..=idx].iter().any(|l| {
        extract_tag_reason(l, "INTEROP_EXTERNAL:")
            .is_some_and(|r| r.len() >= 12 && !is_reason_evasive(&r))
    })
}

fn line_has_literal_regex_new(code: &str) -> bool {
    for pat in [
        "Regex::new(",
        "regex::bytes::Regex::new(",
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
                || rest.starts_with("r#")
                || rest.is_empty()
            {
                return true;
            }
        }
    }
    false
}

fn line_monitored_allows(trimmed: &str) -> Vec<&'static str> {
    MONITORED_SUPPRESSION_KEYS
        .iter()
        .copied()
        .filter(|key| trimmed.contains(key))
        .collect()
}

fn is_bench_file(rel: &str) -> bool {
    rel.contains("/benches/")
}

fn strip_line_comment_outside_strings(line: &str) -> &str {
    let b = line.as_bytes();
    let mut cut = line.len();
    scan_rust_code_tokens(line, |i, c| {
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            cut = i;
            return false;
        }
        true
    });
    &line[..cut]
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
    let mut block_comment_depth = 0usize;
    let mut pending_cfg_test = false;
    let mut test_brace_depth = 0isize;
    let mut pending_once_init = false;
    let mut once_brace_depth = 0isize;

    for (idx, line) in lines.iter().copied().enumerate() {
        let line_no = idx + 1;

        // Update Rust test-module and nested/inline block-comment tracking.
        let mut effective_line = line;
        if is_rs {
            if block_comment_depth > 0 {
                let mut i = 0usize;
                let lb = line.as_bytes();
                let mut closed_at = None;
                while i + 1 < lb.len() {
                    if lb[i] == b'/' && lb[i + 1] == b'*' {
                        block_comment_depth += 1;
                        i += 2;
                        continue;
                    }
                    if lb[i] == b'*' && lb[i + 1] == b'/' {
                        block_comment_depth -= 1;
                        i += 2;
                        if block_comment_depth == 0 {
                            closed_at = Some(i);
                            break;
                        }
                        continue;
                    }
                    i += 1;
                }
                let Some(end_idx) = closed_at else {
                    continue;
                };
                effective_line = &line[end_idx..];
            } else if let Some(open_idx) = strip_line_comment_outside_strings(line).find("/*") {
                let mut i = open_idx;
                let lb = line.as_bytes();
                while i + 1 < lb.len() {
                    if lb[i] == b'/' && lb[i + 1] == b'*' {
                        block_comment_depth += 1;
                        i += 2;
                        continue;
                    }
                    if lb[i] == b'*' && lb[i + 1] == b'/' && block_comment_depth > 0 {
                        block_comment_depth -= 1;
                        i += 2;
                        if block_comment_depth == 0 {
                            break;
                        }
                        continue;
                    }
                    i += 1;
                }
                if block_comment_depth > 0 {
                    effective_line = &line[..open_idx];
                }
            }
            let eff_trim = effective_line.trim();
            let is_non_prod_crate = rel.starts_with("crates/dev/");
            if rel.starts_with("crates/") && rel.contains("/src/") && !is_non_prod_crate {
                let code_clean = strip_line_comment_outside_strings(effective_line);
                if code_clean.contains("cfg(test)")
                    || code_clean.contains("cfg(all(test,")
                    || code_clean.contains("cfg(any(test,")
                {
                    acc.metrics.architecture_isolation_violations += 1;
                    acc.violations.push(CompatViolation {
                        code: "PROD_SRC_CFG_TEST",
                        dimension: "ProdSourcePurity",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: "cfg(test)".to_owned(),
                        message: "Production crate `src/` must contain zero `#[cfg(test)]` code."
                            .to_owned(),
                        remediation:
                            "Move tests to `crates/<layer>/<crate>/tests/` or `crates/dev/maint-testkit/`."
                                .to_owned(),
                    });
                }
                if code_clean.contains("cfg(kani)") || code_clean.contains("kani::proof") {
                    acc.metrics.architecture_isolation_violations += 1;
                    acc.violations.push(CompatViolation {
                        code: "PROD_SRC_CFG_KANI",
                        dimension: "ProdSourcePurity",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: "cfg(kani)".to_owned(),
                        message: "Production crate `src/` must contain zero `#[cfg(kani)]` or `#[kani::proof]` code."
                            .to_owned(),
                        remediation: "Move Kani proofs to `crates/dev/maint-formal-proofs/`.".to_owned(),
                    });
                }
                for feat_gate in [
                    "feature = \"testing\"",
                    "feature = \"alloc-prof\"",
                    "feature = \"dhat-heap\"",
                    "feature = \"trace-chrome\"",
                ] {
                    if code_clean.contains(feat_gate) {
                        acc.metrics.architecture_isolation_violations += 1;
                        acc.violations.push(CompatViolation {
                            code: "PROD_SRC_NONPROD_FEATURE_GATE",
                            dimension: "ProdSourcePurity",
                            file: rel.to_owned(),
                            line: line_no,
                            pattern: feat_gate.to_owned(),
                            message: format!(
                                "Production crate `src/` must never gate code on non-production feature `{feat_gate}`."
                            ),
                            remediation: "Isolate test/profiling instrumentation inside `maint-testkit` or `maint-prof`."
                                .to_owned(),
                        });
                    }
                }
            }
            let is_os_agnostic_core = (rel.starts_with("crates/core/")
                || rel.starts_with("crates/domain/")
                || rel.starts_with("crates/experimental/")
                || rel.starts_with("crates/engine/maint-bus/"))
                && rel.contains("/src/");
            if is_os_agnostic_core {
                let code_clean = strip_line_comment_outside_strings(effective_line);
                if code_clean.contains("cfg(windows)")
                    || code_clean.contains("cfg(not(windows))")
                    || code_clean.contains("cfg(unix)")
                    || code_clean.contains("cfg!(windows)")
                    || code_clean.contains("cfg!(unix)")
                    || code_clean.contains("std::os::")
                    || code_clean.contains("maint_win32")
                    || code_clean.contains("maint_posix")
                {
                    acc.metrics.architecture_isolation_violations += 1;
                    acc.violations.push(CompatViolation {
                        code: "OS_CFG_IN_PORTABLE_CRATE",
                        dimension: "OsBoundaryPurity",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: "cfg(windows|unix) / std::os::".to_owned(),
                        message: "OS-agnostic core/kernel/data/governance/protocol/sessions/bus crate must contain zero OS `cfg`, `std::os::`, or OS adapter references."
                            .to_owned(),
                        remediation: "Route platform differences through `maint_core::PlatformPorts` and OS adapter crates."
                            .to_owned(),
                    });
                }
            }
            // Never exempt #[cfg(any(test, ...))] since it can compile into production artifacts.
            if eff_trim.contains("#[cfg(test)]") || eff_trim.contains("#[cfg(all(test,") {
                pending_cfg_test = true;
            }
            if pending_cfg_test || test_brace_depth > 0 {
                let code_part = strip_line_comment_outside_strings(effective_line);
                let delta = brace_delta_outside_strings(code_part);
                if pending_cfg_test && delta > 0 {
                    test_brace_depth += delta;
                    pending_cfg_test = false;
                } else if test_brace_depth > 0 {
                    test_brace_depth += delta;
                    if test_brace_depth <= 0 {
                        test_brace_depth = 0;
                    }
                } else if eff_trim.ends_with(';') {
                    pending_cfg_test = false;
                }
            }
        }
        let trimmed = effective_line.trim();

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

        if is_rs && !is_comment && !trimmed.is_empty() {
            let code_only = strip_line_comment_outside_strings(trimmed);
            let prev_code_window = if idx > 0 {
                let lo = idx.saturating_sub(2);
                lines[lo..idx]
                    .iter()
                    .map(|l| strip_line_comment_outside_strings(l.trim()))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                String::new()
            };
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

            // T6b: JSON `.or_else(|| ...)` dual-read fallbacks (single-line or multi-line) without INTEROP_EXTERNAL boundary.
            let multi_json_fallback = line_has_json_dual_read_fallback(code_only)
                || (code_only.contains(".or_else(||")
                    && (prev_code_window.contains(".get(\"") || prev_code_window.contains("val_"))
                    && (code_only.contains(".get(\"") || code_only.contains("val_")));
            if multi_json_fallback && !has_valid_interop_context(&lines, idx) {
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
            let multi_env_fallback = ((code_only.contains("env::var(")
                || code_only.contains("env::var_os("))
                && code_only.contains(".or_else("))
                || (code_only.contains(".or_else(")
                    && (prev_code_window.contains("env::var(")
                        || prev_code_window.contains("env::var_os(")));
            if multi_env_fallback && !has_valid_interop_context(&lines, idx) {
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

            // T9: Monitored `#[allow(...)]` / `#[expect(...)]` / stacked / multi-line / `#[cfg_attr(..., allow|expect(...))]` suppressions require explicit `// ALLOW_REASON:` outside benches/tests.
            let is_allow_attr_start = code_only.contains("#[allow(")
                || code_only.contains("#![allow(")
                || code_only.contains("#[expect(")
                || code_only.contains("#![expect(")
                || code_only.contains("#[cfg_attr(")
                || code_only.contains("#![cfg_attr(");
            if allow_attr_depth > 0 || is_allow_attr_start {
                if allow_attr_depth == 0 {
                    allow_attr_start = idx;
                }
                allow_attr_depth += paren_delta(code_only);
                if !in_test_scope && !is_bench_file(rel) {
                    let is_active_allow_line = code_only.contains("allow(")
                        || code_only.contains("expect(")
                        || lines[allow_attr_start..=idx].iter().any(|l| {
                            let c = strip_line_comment_outside_strings(l.trim());
                            c.contains("#[allow(")
                                || c.contains("#![allow(")
                                || c.contains("#[expect(")
                                || c.contains("#![expect(")
                                || c.contains("allow(")
                                || c.contains("expect(")
                        });
                    if is_active_allow_line {
                        let matched_keys = line_monitored_allows(code_only);
                        if !matched_keys.is_empty() {
                            let lo = allow_attr_start.saturating_sub(2);
                            let reason_opt = lines[lo..=idx]
                                .iter()
                                .find_map(|l| extract_tag_reason(l, "ALLOW_REASON:"))
                                .filter(|r| r.len() >= 10 && !is_reason_evasive(r));
                            for key in matched_keys {
                                if let Some(ref reason) = reason_opt {
                                    acc.documented_suppressions.push(AllowSuppressionEntry {
                                        file: rel.to_owned(),
                                        line: line_no,
                                        lint: key.to_owned(),
                                        reason: reason.clone(),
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

            // T11b: Forbid raw `std::process::Command::new` / shell spawns outside PAL default (`pal/`), OS adapters (`maint-win32`, `maint-posix`), `maint-cli`, and `maint-dev`.
            if !in_test_scope
                && !is_bench_file(rel)
                && rel != "crates/domain/maint-core/src/pal.rs"
                && !rel.starts_with("crates/domain/maint-core/src/pal/")
                && (rel.starts_with("crates/domain/maint-core/src/")
                    || rel.starts_with("crates/domain/maint-protocol/src/")
                    || rel.starts_with("crates/domain/maint-sessions/src/")
                    || rel.starts_with("crates/engine/maint-observe/src/")
                    || rel.starts_with("crates/engine/maint-remediate/src/")
                    || rel.starts_with("crates/engine/maint-ops/src/")
                    || rel.starts_with("crates/apps/maintd-user/src/")
                    || rel.starts_with("crates/apps/maintd-sys/src/"))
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
                    message: "Direct `Command::new` spawn prohibited outside `maint-win32` / `maint-cli` / `maint-dev`."
                        .to_owned(),
                    remediation: "Route subprocess invocation through `maint_win32::hidden_command` or PAL port."
                        .to_owned(),
                });
            }

            // T12: Forbid debug-only attributes, `dbg!(`, and library `eprintln!(` from leaking into production artifacts.
            if !in_test_scope && !is_bench_file(rel) {
                if code_only.contains("debug_assertions") {
                    acc.metrics.architecture_isolation_violations += 1;
                    acc.violations.push(CompatViolation {
                        code: "FORBIDDEN_DEBUG_ONLY_CODE",
                        dimension: "ArchitectureIsolation",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: "debug_assertions".to_owned(),
                        message: "Debug-only conditional compilation (`debug_assertions`) must not be embedded in production source.".to_owned(),
                        remediation: "Remove debug-only branch or gate explicitly under `#[cfg(test)]`.".to_owned(),
                    });
                }
                if code_only.contains("dbg!(") {
                    acc.metrics.architecture_isolation_violations += 1;
                    acc.violations.push(CompatViolation {
                        code: "FORBIDDEN_DBG_MACRO",
                        dimension: "ArchitectureIsolation",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: "dbg!(".to_owned(),
                        message: "Debug macro `dbg!(` is strictly forbidden in production code.".to_owned(),
                        remediation: "Remove `dbg!(` or route diagnostics through structured redacted logging.".to_owned(),
                    });
                }
                if (rel.starts_with("crates/domain/maint-core/src/")
                    || rel.starts_with("crates/domain/maint-protocol/src/")
                    || rel.starts_with("crates/platform/maint-win32/src/")
                    || rel.starts_with("crates/domain/maint-sessions/src/")
                    || rel.starts_with("crates/engine/maint-observe/src/")
                    || rel.starts_with("crates/engine/maint-remediate/src/")
                    || rel.starts_with("crates/engine/maint-ops/src/")
                    || (rel.starts_with("crates/apps/maintd-user/src/")
                        && rel != "crates/apps/maintd-user/src/cli.rs")
                    || (rel.starts_with("crates/apps/maintd-sys/src/")
                        && rel != "crates/apps/maintd-sys/src/cli.rs")
                    || (rel.starts_with("crates/dev/maint-dev/src/")
                        && !rel.starts_with("crates/dev/maint-dev/src/bin/")
                        && rel != "crates/dev/maint-dev/src/cli.rs"))
                    && code_only.contains("eprintln!(")
                {
                    acc.metrics.architecture_isolation_violations += 1;
                    acc.violations.push(CompatViolation {
                        code: "LIBRARY_STDERR_LEAK",
                        dimension: "ArchitectureIsolation",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: "eprintln!(".to_owned(),
                        message: "Library/daemon crates must not emit raw `eprintln!` to stderr (breaks MCP/JSON and windowless daemons).".to_owned(),
                        remediation: "Route warning through `maint_core::logging` or return typed `MaintError`.".to_owned(),
                    });
                }
                let direct_pretty_str = ["to_string", "_pretty("].concat();
                let direct_pretty_wtr = ["to_writer", "_pretty("].concat();
                if rel != "crates/domain/maint-core/src/json_val.rs"
                    && (code_only.contains(&direct_pretty_str)
                        || code_only.contains(&direct_pretty_wtr))
                {
                    acc.metrics.architecture_isolation_violations += 1;
                    acc.violations.push(CompatViolation {
                        code: "DIRECT_PRETTY_JSON_MONOMORPH",
                        dimension: "ArchitectureIsolation",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: direct_pretty_str,
                        message: "Direct `serde_json::to_string_pretty`/`to_writer_pretty` instantiates per-type `PrettyFormatter` bloat across binaries.".to_owned(),
                        remediation: "Use `maint_core::to_pretty_json(&val)` instead.".to_owned(),
                    });
                }

                // T13: SSOT hygiene against raw OpenBus port bind, `MAINT_*` env keys, and raw TCP listen magic numbers.
                let is_ssot_constants_file = matches!(
                    rel,
                    "crates/domain/maint-core/src/config/catalog/constants.rs"
                        | "crates/platform/maint-win32/src/constants.rs"
                        | "crates/dev/maint-dev/src/compat/scanners.rs"
                );
                if !in_test_scope && !is_ssot_constants_file && !rel.starts_with("crates/dev/") {
                    let raw_open_bus_bind = ["127.0.0.1", ":34020"].concat();
                    let raw_maint_env = ["std::env::var(\"", "MAINT_"].concat();
                    let raw_maint_env_os = ["std::env::var_os(\"", "MAINT_"].concat();
                    let raw_tcp_eq = ["r.state", " == 2"].concat();
                    let raw_tcp_ne = ["r.state", " != 2"].concat();
                    let raw_rolling_val = ["RollingStore::<", "Value>"].concat();
                    let raw_rolling_serde_val = ["RollingStore::<serde_json::", "Value>"].concat();
                    let raw_win_drive = ["r\"c:\\", "windows"].concat();
                    let raw_pf_drive = ["r\"c:\\", "program files"].concat();
                    if code_only.contains(&raw_open_bus_bind)
                        || code_only.contains(&raw_maint_env)
                        || code_only.contains(&raw_maint_env_os)
                        || code_only.contains(&raw_tcp_eq)
                        || code_only.contains(&raw_tcp_ne)
                        || code_only.contains(&raw_rolling_val)
                        || code_only.contains(&raw_rolling_serde_val)
                        || code_only.contains(&raw_win_drive)
                        || code_only.contains(&raw_pf_drive)
                    {
                        acc.metrics.architecture_isolation_violations += 1;
                        acc.violations.push(CompatViolation {
                            code: "SSOT_CONSTANT_BYPASS",
                            dimension: "ArchitectureIsolation",
                            file: rel.to_owned(),
                            line: line_no,
                            pattern: trimmed.chars().take(64).collect(),
                            message: "Production code bypassed `catalog` / `maint_win32::constants` / typed `RollingStore<T>` SSOT contract.".to_owned(),
                            remediation: "Use `maint_core::config::catalog::*`, `maint_win32::constants::*`, or typed `RollingStore<T>` structs.".to_owned(),
                        });
                    }
                }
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
                if line.contains(pat) {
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

        // T3b: Guard against host-personal, game, solver, or third-party vendor literals in production code/scripts.
        let is_script_sh_ps1 = rel.ends_with(".sh") || rel.ends_with(".ps1");
        let is_shell_comment = is_script_sh_ps1 && trimmed.starts_with('#');
        if !in_test_scope
            && !is_comment
            && !is_shell_comment
            && (is_rs || is_script_sh_ps1)
            && rel != "crates/dev/maint-dev/src/compat/scanners.rs"
            && !(is_rs && has_valid_interop_context(&lines, idx))
        {
            let target_str = if is_rs {
                strip_line_comment_outside_strings(trimmed)
            } else {
                trimmed
            };
            let low = target_str.to_ascii_lowercase();
            for needle in HOST_PERSONAL_LEAK_NEEDLES {
                if low.contains(needle) {
                    acc.metrics.unregistered_brand_refs += 1;
                    acc.violations.push(CompatViolation {
                        code: "HOST_PERSONAL_LEAK",
                        dimension: "HostNeutrality",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: (*needle).to_owned(),
                        message: format!(
                            "Host-specific or vendor literal `{needle}` detected in production source `{rel}`."
                        ),
                        remediation:
                            "Externalize host/tool defaults into `config/*.local.json`, `catalog-overrides.local.json`, or `NetworkPreset`."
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

        // T5: Unregistered vendor ProxyPair literals outside explicit catalog/preset boundaries.
        if line.contains("AntigravityProxyPair") {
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

        // T14: Protocol & Schema Sunset Schedule (respects comments, tests, Cargo feature cfgs, typos dictionary, and v4->v5 offline migrator).
        let is_sunset_exempt_file = rel == "typos.toml"
            || rel == "crates/engine/maint-ops/src/config/migrate.rs"
            || rel == "CHANGELOG.md"
            || rel == "CHANGELOG.zh-CN.md";
        let is_cfg_or_comment_only = if is_rs {
            let code_only = strip_line_comment_outside_strings(trimmed);
            code_only.is_empty()
                || code_only.starts_with("#[cfg(")
                || code_only.starts_with("#[cfg_attr(")
        } else {
            is_comment
                || ((rel.ends_with(".yml")
                    || rel.ends_with(".yaml")
                    || rel.ends_with(".toml")
                    || is_script_sh_ps1)
                    && trimmed.starts_with('#'))
                || (is_toml && trimmed.contains("memcache-report"))
                || (rel.starts_with(".github/workflows/") && trimmed.contains("memcache-report"))
        };
        if !in_test_scope && !is_sunset_exempt_file && !is_cfg_or_comment_only {
            let scan_slice = if is_rs {
                strip_line_comment_outside_strings(trimmed)
            } else {
                trimmed
            };
            for item in super::PROTOCOL_SUNSET_SCHEDULE {
                if acc.current_ver >= item.sunset_ver && scan_slice.contains(item.pattern) {
                    acc.metrics.expired_entries += 1;
                    acc.violations.push(CompatViolation {
                        code: "PROTOCOL_SUNSET_EXPIRED",
                        dimension: "ProtocolSunset",
                        file: rel.to_owned(),
                        line: line_no,
                        pattern: item.pattern.to_owned(),
                        message: format!(
                            "{} expired at v{} (replace with: {})",
                            item.id, item.sunset_ver, item.target_replacement
                        ),
                        remediation: item.target_replacement.to_owned(),
                    });
                }
            }
        }
    }
}

/// Enforce Cargo.toml architectural isolation, workspace inheritance, and default-feature hygiene across workspace crates.
fn audit_crate_manifest_isolation(rel: &str, lines: &[&str], acc: &mut ScanAccum<'_>) {
    let is_member_manifest = rel.starts_with("crates/") && rel.ends_with("/Cargo.toml");
    let has_package_section = lines.iter().any(|l| l.trim() == "[package]");

    if rel == "Cargo.toml" {
        let mut cur_sec = "";
        let mut has_rel_strip = false;
        let mut has_rel_dbg0 = false;
        let mut has_rel_dbg_assert_false = false;
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') {
                cur_sec = trimmed;
                continue;
            }
            match cur_sec {
                "[workspace.dependencies]" => {
                    for dep in [
                        "maint-sessions",
                        "maint-observe",
                        "maint-bus",
                        "maint-remediate",
                        "maint-win32",
                    ] {
                        if trimmed
                            .strip_prefix(dep)
                            .is_some_and(|rest| rest.starts_with([' ', '=']))
                            && !trimmed.contains("default-features = false")
                        {
                            acc.metrics.architecture_isolation_violations += 1;
                            acc.violations.push(CompatViolation {
                                code: "WORKSPACE_DEFAULT_FEATURES_LEAK",
                                dimension: "ArchitectureIsolation",
                                file: rel.to_owned(),
                                line: idx + 1,
                                pattern: dep.to_owned(),
                                message: format!("Workspace dependency `{dep}` must keep `default-features = false`."),
                                remediation: "Preserve `default-features = false` on optional heavy workspace crates.".to_owned(),
                            });
                        }
                    }
                }
                "[profile.release]" => {
                    if trimmed == "strip = \"symbols\"" {
                        has_rel_strip = true;
                    } else if trimmed == "debug = 0" {
                        has_rel_dbg0 = true;
                    } else if trimmed == "debug-assertions = false" {
                        has_rel_dbg_assert_false = true;
                    }
                }
                _ => {}
            }
        }
        if !has_rel_strip || !has_rel_dbg0 || !has_rel_dbg_assert_false {
            acc.metrics.architecture_isolation_violations += 1;
            acc.violations.push(CompatViolation {
                code: "RELEASE_PROFILE_DEBUG_LEAK",
                dimension: "ArchitectureIsolation",
                file: rel.to_owned(),
                line: 1,
                pattern: "[profile.release]".to_owned(),
                message: "Root `[profile.release]` must enforce `strip = \"symbols\"`, `debug = 0`, and `debug-assertions = false`.".to_owned(),
                remediation: "Restore stripped zero-debug `[profile.release]` configuration.".to_owned(),
            });
        }
    }

    if is_member_manifest && has_package_section {
        let mut cur_section = "";
        let mut in_default_array = false;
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
                in_default_array = false;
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
                "[features]" => {
                    let is_non_prod_manifest = rel.starts_with("crates/dev/");
                    if !is_non_prod_manifest {
                        let lhs = t.split('=').next().map(str::trim).unwrap_or("");
                        if matches!(lhs, "testing" | "alloc-prof" | "dhat-heap" | "trace-chrome") {
                            acc.metrics.architecture_isolation_violations += 1;
                            acc.violations.push(CompatViolation {
                                code: "PROD_MANIFEST_NONPROD_FEATURE",
                                dimension: "ProdSourcePurity",
                                file: rel.to_owned(),
                                line: idx + 1,
                                pattern: lhs.to_owned(),
                                message: format!(
                                    "Production crate manifest must never declare non-production feature `{lhs}`."
                                ),
                                remediation: "Keep test/profiling features exclusively inside `maint-testkit`/`maint-prof`."
                                    .to_owned(),
                            });
                        }
                    }
                    let check_default_line = if t.starts_with("default") && t.contains('=') {
                        in_default_array = t.contains('[') && !t.contains(']');
                        true
                    } else if in_default_array {
                        if t.contains(']') {
                            in_default_array = false;
                        }
                        true
                    } else {
                        false
                    };
                    if check_default_line
                        && (t.contains("\"testing\"")
                            || t.contains("\"dev-ops\"")
                            || t.contains("/testing\"")
                            || t.contains("/dev-ops\""))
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
                }
                "[dependencies]" if t.contains("\"testing\"") || t.contains("\"dev-ops\"") => {
                    acc.metrics.architecture_isolation_violations += 1;
                    acc.violations.push(CompatViolation {
                        code: "PROD_TEST_DEV_FEATURE_LEAK",
                        dimension: "ArchitectureIsolation",
                        file: rel.to_owned(),
                        line: idx + 1,
                        pattern: t.to_owned(),
                        message: "Production `[dependencies]` must never unconditionally enable `testing` or `dev-ops` features.".to_owned(),
                        remediation: "Move `testing`/`dev-ops` dependencies strictly into `[dev-dependencies]` or opt-in `[features]`.".to_owned(),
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

    // Prevent transitive optional dependency promotion into lightweight daemon binaries.
    if matches!(
        rel,
        "crates/engine/maint-observe/Cargo.toml"
            | "crates/engine/maint-remediate/Cargo.toml"
            | "crates/domain/maint-sessions/Cargo.toml"
            | "crates/platform/maint-win32/Cargo.toml"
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
            for dep in [
                "rusqlite", "blake3", "zstd", "ruzstd", "fastcdc", "windows", "rayon",
            ] {
                let is_decl = trimmed
                    .strip_prefix(dep)
                    .is_some_and(|rest| rest.starts_with([' ', '.', '=']));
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

    let forbidden: &[(&str, &str, &str)] = match rel {
        "crates/domain/maint-core/Cargo.toml" => &[
            (
                "windows =",
                "CORE_OS_BOUNDARY_BREACH",
                "maint-core must remain OS-agnostic (no windows crate).",
            ),
            (
                "windows.",
                "CORE_OS_BOUNDARY_BREACH",
                "maint-core must remain OS-agnostic (no windows crate).",
            ),
            (
                "windows-sys",
                "CORE_OS_BOUNDARY_BREACH",
                "maint-core must remain OS-agnostic (no windows-sys crate).",
            ),
            (
                "winreg",
                "CORE_OS_BOUNDARY_BREACH",
                "maint-core must remain OS-agnostic (no winreg crate).",
            ),
            (
                "rayon",
                "CORE_BOUNDARY_LEAK",
                "maint-core must stay lightweight without rayon.",
            ),
            (
                "clap",
                "CORE_BOUNDARY_LEAK",
                "maint-core must remain CLI-parser-agnostic (no clap).",
            ),
            (
                "blake3",
                "CORE_BOUNDARY_LEAK",
                "maint-core must not depend on blake3.",
            ),
            (
                "zstd",
                "CORE_BOUNDARY_LEAK",
                "maint-core must not depend on zstd.",
            ),
            (
                "fastcdc",
                "CORE_BOUNDARY_LEAK",
                "maint-core must not depend on fastcdc.",
            ),
            (
                "maint-dev",
                "CORE_BOUNDARY_LEAK",
                "maint-core must never depend on maint-dev.",
            ),
            (
                "maint-protocol",
                "CORE_BOUNDARY_LEAK",
                "maint-core must never depend upward on maint-protocol.",
            ),
            (
                "dev-ops",
                "CORE_BOUNDARY_LEAK",
                "maint-core must keep dev-ops strictly removed (isolated in maint-dev).",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-core production [dependencies] must never include tempfile.",
            ),
            (
                "parking_lot",
                "CORE_BOUNDARY_LEAK",
                "maint-core must not depend on parking_lot (use std::sync).",
            ),
            (
                "proptest",
                "PROD_TEST_DEP_LEAK",
                "maint-core production [dependencies] must never include proptest.",
            ),
            (
                "criterion",
                "PROD_TEST_DEP_LEAK",
                "maint-core production [dependencies] must never include criterion.",
            ),
        ],
        "crates/core/maint-primitives/Cargo.toml" => &[
            (
                "windows =",
                "PRIMITIVES_OS_BOUNDARY_BREACH",
                "maint-primitives must remain OS-agnostic (no windows crate).",
            ),
            (
                "windows-sys",
                "PRIMITIVES_OS_BOUNDARY_BREACH",
                "maint-primitives must remain OS-agnostic (no windows-sys crate).",
            ),
            (
                "winreg",
                "PRIMITIVES_OS_BOUNDARY_BREACH",
                "maint-primitives must remain OS-agnostic (no winreg crate).",
            ),
            (
                "maint-core",
                "PRIMITIVES_BOUNDARY_LEAK",
                "maint-primitives is Layer 0 and must never depend upward on maint-core.",
            ),
            (
                "maint-win32",
                "PRIMITIVES_OS_BOUNDARY_BREACH",
                "maint-primitives must never depend on maint-win32.",
            ),
            (
                "rusqlite",
                "PRIMITIVES_BOUNDARY_LEAK",
                "maint-primitives must stay lightweight without rusqlite.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-primitives production [dependencies] must never include tempfile.",
            ),
        ],
        "crates/platform/maint-posix/Cargo.toml" => &[
            (
                "windows =",
                "POSIX_OS_BOUNDARY_BREACH",
                "maint-posix must never depend on Windows crates.",
            ),
            (
                "windows-sys",
                "POSIX_OS_BOUNDARY_BREACH",
                "maint-posix must never depend on windows-sys.",
            ),
            (
                "maint-win32",
                "POSIX_OS_BOUNDARY_BREACH",
                "maint-posix must never depend on maint-win32.",
            ),
        ],
        "crates/domain/maint-data/Cargo.toml" => &[
            (
                "windows =",
                "DATA_OS_BOUNDARY_BREACH",
                "maint-data must remain OS-agnostic (no windows crate).",
            ),
            (
                "windows-sys",
                "DATA_OS_BOUNDARY_BREACH",
                "maint-data must remain OS-agnostic (no windows-sys crate).",
            ),
            (
                "winreg",
                "DATA_OS_BOUNDARY_BREACH",
                "maint-data must remain OS-agnostic (no winreg crate).",
            ),
            (
                "maint-win32",
                "DATA_OS_BOUNDARY_BREACH",
                "maint-data must remain OS-agnostic (no maint-win32).",
            ),
            (
                "maint-observe",
                "DATA_BOUNDARY_LEAK",
                "maint-data must not depend upward on maint-observe.",
            ),
            (
                "maint-remediate",
                "DATA_BOUNDARY_LEAK",
                "maint-data must not depend upward on maint-remediate.",
            ),
            (
                "maint-ops",
                "DATA_BOUNDARY_LEAK",
                "maint-data must not depend upward on maint-ops.",
            ),
            (
                "rusqlite",
                "DATA_BOUNDARY_LEAK",
                "maint-data must not import rusqlite directly.",
            ),
            (
                "rayon",
                "DATA_BOUNDARY_LEAK",
                "maint-data must stay lightweight without rayon.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-data production [dependencies] must never include tempfile.",
            ),
        ],
        "crates/domain/maint-governance/Cargo.toml" => &[
            (
                "windows =",
                "GOV_OS_BOUNDARY_BREACH",
                "maint-governance must remain OS-agnostic (no windows crate).",
            ),
            (
                "windows-sys",
                "GOV_OS_BOUNDARY_BREACH",
                "maint-governance must remain OS-agnostic (no windows-sys crate).",
            ),
            (
                "winreg",
                "GOV_OS_BOUNDARY_BREACH",
                "maint-governance must remain OS-agnostic (no winreg crate).",
            ),
            (
                "maint-win32",
                "GOV_OS_BOUNDARY_BREACH",
                "maint-governance must remain OS-agnostic (no maint-win32).",
            ),
            (
                "maint-observe",
                "GOV_BOUNDARY_LEAK",
                "maint-governance must not depend upward on maint-observe.",
            ),
            (
                "maint-remediate",
                "GOV_BOUNDARY_LEAK",
                "maint-governance must not depend upward on maint-remediate.",
            ),
            (
                "maint-ops",
                "GOV_BOUNDARY_LEAK",
                "maint-governance must not depend upward on maint-ops.",
            ),
            (
                "rusqlite",
                "GOV_BOUNDARY_LEAK",
                "maint-governance must not import rusqlite directly.",
            ),
            (
                "rayon",
                "GOV_BOUNDARY_LEAK",
                "maint-governance must stay lightweight without rayon.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-governance production [dependencies] must never include tempfile.",
            ),
        ],
        "crates/domain/maint-protocol/Cargo.toml" => &[
            (
                "windows =",
                "PROTOCOL_OS_BOUNDARY_BREACH",
                "maint-protocol must remain OS-agnostic (no windows crate).",
            ),
            (
                "windows-sys",
                "PROTOCOL_OS_BOUNDARY_BREACH",
                "maint-protocol must remain OS-agnostic (no windows-sys crate).",
            ),
            (
                "winreg",
                "PROTOCOL_OS_BOUNDARY_BREACH",
                "maint-protocol must remain OS-agnostic (no winreg crate).",
            ),
            (
                "maint-win32",
                "PROTOCOL_OS_BOUNDARY_BREACH",
                "maint-protocol must remain OS-agnostic (no maint-win32).",
            ),
            (
                "maint-sessions",
                "PROTOCOL_BOUNDARY_LEAK",
                "maint-protocol must not depend on maint-sessions.",
            ),
            (
                "maint-observe",
                "PROTOCOL_BOUNDARY_LEAK",
                "maint-protocol must not depend on maint-observe.",
            ),
            (
                "maint-remediate",
                "PROTOCOL_BOUNDARY_LEAK",
                "maint-protocol must not depend on maint-remediate.",
            ),
            (
                "maint-ops",
                "PROTOCOL_BOUNDARY_LEAK",
                "maint-protocol must not depend on maint-ops.",
            ),
            (
                "maint-cli",
                "PROTOCOL_BOUNDARY_LEAK",
                "maint-protocol must not depend on maint-cli.",
            ),
            (
                "maint-dev",
                "PROTOCOL_BOUNDARY_LEAK",
                "maint-protocol must not depend on maint-dev.",
            ),
            (
                "rusqlite",
                "PROTOCOL_BOUNDARY_LEAK",
                "maint-protocol must not depend on rusqlite.",
            ),
            (
                "rayon",
                "PROTOCOL_BOUNDARY_LEAK",
                "maint-protocol must stay lightweight without rayon.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-protocol production [dependencies] must never include tempfile.",
            ),
            (
                "parking_lot",
                "PROTOCOL_BOUNDARY_LEAK",
                "maint-protocol must not depend on parking_lot.",
            ),
        ],
        "crates/domain/maint-sessions/Cargo.toml" => &[
            (
                "windows =",
                "SESSIONS_OS_BOUNDARY_BREACH",
                "maint-sessions must remain OS-agnostic (no windows crate).",
            ),
            (
                "windows-sys",
                "SESSIONS_OS_BOUNDARY_BREACH",
                "maint-sessions must remain OS-agnostic (no windows-sys crate).",
            ),
            (
                "winreg",
                "SESSIONS_OS_BOUNDARY_BREACH",
                "maint-sessions must remain OS-agnostic (no winreg crate).",
            ),
            (
                "maint-win32",
                "SESSIONS_OS_BOUNDARY_BREACH",
                "maint-sessions must remain OS-agnostic (no maint-win32).",
            ),
            (
                "maint-observe",
                "SESSIONS_BOUNDARY_LEAK",
                "maint-sessions must not depend upward on maint-observe.",
            ),
            (
                "maint-remediate",
                "SESSIONS_BOUNDARY_LEAK",
                "maint-sessions must not depend upward on maint-remediate.",
            ),
            (
                "maint-ops",
                "SESSIONS_BOUNDARY_LEAK",
                "maint-sessions must not depend upward on maint-ops.",
            ),
            (
                "maint-cli",
                "SESSIONS_BOUNDARY_LEAK",
                "maint-sessions must not depend upward on maint-cli.",
            ),
            (
                "maint-dev",
                "SESSIONS_BOUNDARY_LEAK",
                "maint-sessions must not depend on maint-dev.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-sessions production [dependencies] must never include tempfile.",
            ),
            (
                "parking_lot",
                "SESSIONS_BOUNDARY_LEAK",
                "maint-sessions must not link parking_lot.",
            ),
            (
                "proptest",
                "PROD_TEST_DEP_LEAK",
                "maint-sessions production [dependencies] must never include proptest.",
            ),
            (
                "criterion",
                "PROD_TEST_DEP_LEAK",
                "maint-sessions production [dependencies] must never include criterion.",
            ),
        ],
        "crates/engine/maint-observe/Cargo.toml" => &[
            (
                "maint-bus",
                "OBSERVE_BOUNDARY_LEAK",
                "maint-observe (read-only) must not depend upward on maint-bus transport server.",
            ),
            (
                "maint-remediate",
                "OBSERVE_BOUNDARY_LEAK",
                "maint-observe (read-only) must not depend upward on maint-remediate (mutating).",
            ),
            (
                "maint-ops",
                "OBSERVE_BOUNDARY_LEAK",
                "maint-observe must not depend upward on maint-ops.",
            ),
            (
                "maint-cli",
                "OBSERVE_BOUNDARY_LEAK",
                "maint-observe must not depend upward on maint-cli.",
            ),
            (
                "maint-dev",
                "OBSERVE_BOUNDARY_LEAK",
                "maint-observe must not depend on maint-dev.",
            ),
            (
                "rusqlite",
                "OBSERVE_SQLITE_BYPASS",
                "maint-observe must not import rusqlite directly (route through maint-sessions).",
            ),
            (
                "blake3",
                "OBSERVE_BOUNDARY_LEAK",
                "maint-observe must not depend on blake3 (dedup belongs in maint-remediate).",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-observe production [dependencies] must never include tempfile.",
            ),
            (
                "parking_lot",
                "OBSERVE_BOUNDARY_LEAK",
                "maint-observe must not link parking_lot.",
            ),
            (
                "proptest",
                "PROD_TEST_DEP_LEAK",
                "maint-observe production [dependencies] must never include proptest.",
            ),
            (
                "criterion",
                "PROD_TEST_DEP_LEAK",
                "maint-observe production [dependencies] must never include criterion.",
            ),
        ],
        "crates/engine/maint-bus/Cargo.toml" => &[
            (
                "maint-win32",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must remain zero-Win32 and route IPC/process/daemon ops via maint-core PlatformPorts.",
            ),
            (
                "windows",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must remain zero-Win32 (no direct windows crate).",
            ),
            (
                "windows-sys",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must remain zero-Win32 (no direct windows-sys crate).",
            ),
            (
                "winreg",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must remain zero-Win32 (no direct winreg crate).",
            ),
            (
                "maint-remediate",
                "BUS_BOUNDARY_LEAK",
                "maint-bus (read-only transport) must not depend on maint-remediate.",
            ),
            (
                "maint-ops",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must not depend upward on maint-ops.",
            ),
            (
                "maint-cli",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must not depend upward on maint-cli.",
            ),
            (
                "maint-dev",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must not depend on maint-dev.",
            ),
            (
                "maint-sessions",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must stay daemon-lightweight without maint-sessions.",
            ),
            (
                "rusqlite",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must stay daemon-lightweight without rusqlite.",
            ),
            (
                "rayon",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must stay daemon-lightweight without rayon.",
            ),
            (
                "blake3",
                "BUS_BOUNDARY_LEAK",
                "maint-bus must not depend on blake3.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-bus production [dependencies] must never include tempfile.",
            ),
        ],
        "crates/engine/maint-remediate/Cargo.toml" => &[
            (
                "maint-ops",
                "REMEDIATE_BOUNDARY_LEAK",
                "maint-remediate must not depend upward on maint-ops.",
            ),
            (
                "maint-cli",
                "REMEDIATE_BOUNDARY_LEAK",
                "maint-remediate must not depend upward on maint-cli.",
            ),
            (
                "maint-dev",
                "REMEDIATE_BOUNDARY_LEAK",
                "maint-remediate must not depend on maint-dev.",
            ),
            (
                "rusqlite",
                "REMEDIATE_SQLITE_BYPASS",
                "maint-remediate must not import rusqlite directly (route through maint-sessions).",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-remediate production [dependencies] must never include tempfile.",
            ),
            (
                "parking_lot",
                "REMEDIATE_BOUNDARY_LEAK",
                "maint-remediate must not link parking_lot.",
            ),
            (
                "proptest",
                "PROD_TEST_DEP_LEAK",
                "maint-remediate production [dependencies] must never include proptest.",
            ),
            (
                "criterion",
                "PROD_TEST_DEP_LEAK",
                "maint-remediate production [dependencies] must never include criterion.",
            ),
        ],
        "crates/engine/maint-ops/Cargo.toml" => &[
            (
                "maint-cli",
                "OPS_BOUNDARY_LEAK",
                "maint-ops must not depend upward on maint-cli.",
            ),
            (
                "maint-dev",
                "OPS_BOUNDARY_LEAK",
                "maint-ops must not depend on non-prod maint-dev.",
            ),
            (
                "clap",
                "OPS_BOUNDARY_LEAK",
                "maint-ops must remain CLI-parser-agnostic.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-ops production [dependencies] must never include tempfile.",
            ),
            (
                "parking_lot",
                "OPS_BOUNDARY_LEAK",
                "maint-ops must not link parking_lot.",
            ),
            (
                "proptest",
                "PROD_TEST_DEP_LEAK",
                "maint-ops production [dependencies] must never include proptest.",
            ),
            (
                "criterion",
                "PROD_TEST_DEP_LEAK",
                "maint-ops production [dependencies] must never include criterion.",
            ),
        ],
        "crates/apps/maint-cli/Cargo.toml" => &[
            (
                "maint-win32",
                "CLI_LAYER_BYPASS",
                "maint-cli thin frontend must route platform ops through maint-ops::services (no direct maint-win32).",
            ),
            (
                "maint-sessions",
                "CLI_LAYER_BYPASS",
                "maint-cli thin frontend must route session ops through maint-ops::services (no direct maint-sessions).",
            ),
            (
                "maint-observe",
                "CLI_LAYER_BYPASS",
                "maint-cli thin frontend must route observe ops through maint-ops::services (no direct maint-observe).",
            ),
            (
                "maint-remediate",
                "CLI_LAYER_BYPASS",
                "maint-cli thin frontend must route remediation ops through maint-ops::services (no direct maint-remediate).",
            ),
            (
                "maint-dev",
                "CLI_DEV_BOUNDARY_LEAK",
                "maint-cli production binary must never link maint-dev.",
            ),
            (
                "dev-ops",
                "CLI_DEV_BOUNDARY_LEAK",
                "maint-cli must stay strictly separated from dev-ops tooling.",
            ),
            (
                "parking_lot",
                "CLI_BOUNDARY_LEAK",
                "maint-cli must stay compact without parking_lot.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-cli production [dependencies] must never include tempfile.",
            ),
            (
                "proptest",
                "PROD_TEST_DEP_LEAK",
                "maint-cli production [dependencies] must never include proptest.",
            ),
            (
                "criterion",
                "PROD_TEST_DEP_LEAK",
                "maint-cli production [dependencies] must never include criterion.",
            ),
        ],
        "crates/dev/maint-dev/Cargo.toml" => &[
            (
                "maint-cli",
                "DEV_BOUNDARY_LEAK",
                "maint-dev must depend on libraries (maint-core/win32/sessions/analytics/ops), not maint-cli binary crate.",
            ),
            (
                "clap",
                "DEV_BOUNDARY_LEAK",
                "maint-dev keeps its zero-dependency CLI parser (no clap).",
            ),
        ],
        "crates/platform/maint-win32/Cargo.toml" => &[
            (
                "maint-sessions",
                "WIN32_BOUNDARY_LEAK",
                "maint-win32 must not depend on maint-sessions.",
            ),
            (
                "maint-observe",
                "WIN32_BOUNDARY_LEAK",
                "maint-win32 must not depend on maint-observe.",
            ),
            (
                "maint-remediate",
                "WIN32_BOUNDARY_LEAK",
                "maint-win32 must not depend on maint-remediate.",
            ),
            (
                "rusqlite",
                "WIN32_BOUNDARY_LEAK",
                "maint-win32 must remain isolated from rusqlite.",
            ),
            (
                "rayon",
                "WIN32_BOUNDARY_LEAK",
                "maint-win32 must remain lightweight without rayon.",
            ),
            (
                "blake3",
                "WIN32_BOUNDARY_LEAK",
                "maint-win32 must not link blake3.",
            ),
            (
                "zstd",
                "WIN32_BOUNDARY_LEAK",
                "maint-win32 must not link zstd.",
            ),
            (
                "ruzstd",
                "WIN32_BOUNDARY_LEAK",
                "maint-win32 must not link ruzstd.",
            ),
            (
                "clap",
                "WIN32_BOUNDARY_LEAK",
                "maint-win32 must remain CLI-parser-agnostic.",
            ),
            (
                "parking_lot",
                "WIN32_BOUNDARY_LEAK",
                "maint-win32 must not link parking_lot.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maint-win32 production [dependencies] must never include tempfile.",
            ),
            (
                "proptest",
                "PROD_TEST_DEP_LEAK",
                "maint-win32 production [dependencies] must never include proptest.",
            ),
            (
                "criterion",
                "PROD_TEST_DEP_LEAK",
                "maint-win32 production [dependencies] must never include criterion.",
            ),
        ],
        "crates/apps/maintd-user/Cargo.toml" => &[
            (
                "maint-sessions",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must remain isolated from maint-sessions/SQLite.",
            ),
            (
                "rusqlite",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must remain isolated from rusqlite.",
            ),
            (
                "sqlite-sessions",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must keep default-features = false on maint-observe (no sqlite-sessions).",
            ),
            (
                "full-scanners",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must keep minimal maint-observe without full-scanners.",
            ),
            (
                "win32-admin-com",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must remain isolated from heavy WMI/DXGI COM (win32-admin-com).",
            ),
            (
                "win32-firewall",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must remain isolated from elevated firewall COM (win32-firewall).",
            ),
            (
                "zstd",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must remain compact without zstd dependency.",
            ),
            (
                "blake3",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must remain compact without blake3 dedup dependency.",
            ),
            (
                "fastcdc",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must remain compact without fastcdc dedup dependency.",
            ),
            (
                "\"dedup\"",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must not enable maint-remediate dedup feature.",
            ),
            (
                "clap",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must remain compact without clap.",
            ),
            (
                "parking_lot",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must not link parking_lot.",
            ),
            (
                "rayon",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must not depend on rayon thread pool.",
            ),
            (
                "flate2",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must remain compact without flate2/zlib_rs.",
            ),
            (
                "windows",
                "USER_DAEMON_FEATURE_LEAK",
                "maintd-user must remain isolated from heavy windows COM crates.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maintd-user production [dependencies] must never include tempfile.",
            ),
            (
                "proptest",
                "PROD_TEST_DEP_LEAK",
                "maintd-user production [dependencies] must never include proptest.",
            ),
            (
                "criterion",
                "PROD_TEST_DEP_LEAK",
                "maintd-user production [dependencies] must never include criterion.",
            ),
        ],
        "crates/apps/maintd-sys/Cargo.toml" => &[
            (
                "maint-protocol",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must remain minimal without maint-protocol.",
            ),
            (
                "maint-observe",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must remain minimal without maint-observe.",
            ),
            (
                "maint-remediate",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must remain minimal without maint-remediate.",
            ),
            (
                "maint-sessions",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must remain minimal without maint-sessions.",
            ),
            (
                "win32-admin-com",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must remain isolated from WMI/DXGI COM (win32-admin-com).",
            ),
            (
                "win32-tasks",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must remain isolated from TaskScheduler COM (win32-tasks).",
            ),
            (
                "rusqlite",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must not link rusqlite.",
            ),
            (
                "rayon",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must not link rayon thread pool.",
            ),
            (
                "zstd",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must not link zstd.",
            ),
            (
                "blake3",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must not link blake3.",
            ),
            (
                "clap",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must remain compact without clap.",
            ),
            (
                "parking_lot",
                "SYS_DAEMON_FEATURE_LEAK",
                "maintd-sys must not link parking_lot.",
            ),
            (
                "tempfile",
                "PROD_TEST_DEP_LEAK",
                "maintd-sys production [dependencies] must never include tempfile.",
            ),
            (
                "proptest",
                "PROD_TEST_DEP_LEAK",
                "maintd-sys production [dependencies] must never include proptest.",
            ),
            (
                "criterion",
                "PROD_TEST_DEP_LEAK",
                "maintd-sys production [dependencies] must never include criterion.",
            ),
        ],
        _ => return,
    };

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
    current_ver: maint_core::SemVer3,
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
            file: "crates/dev/maint-dev/src/compat/mod.rs".to_owned(),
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
            file: "crates/dev/maint-dev/src/compat/mod.rs".to_owned(),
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
            file: "crates/dev/maint-dev/src/compat/mod.rs".to_owned(),
            line: 1,
            pattern: "max_unregistered_deprecated_attrs".to_owned(),
            message: format!(
                "Unregistered #[deprecated] attrs {} exceeded ceiling {}",
                metrics.unregistered_deprecated_attrs, budget.max_unregistered_deprecated_attrs
            ),
            remediation: "Delete deprecated items or register bounded sunset entry.".to_owned(),
        });
    }
}
