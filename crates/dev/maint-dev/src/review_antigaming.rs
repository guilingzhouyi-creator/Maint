//! Semantic Anti-Gaming & Gate-Integrity Diff Auditor (`maint-dev review`).
//!
//! Detects test/proof gaming in PR diffs: narrowing `kani::any()` symbolic inputs to
//! narrow literals/masks, adding `#[kani::stub(...)]` without `// ALLOW_REASON:`,
//! dropping `assert!` / `assert_eq!` assertions inside formal proofs, deleting/weakening
//! security tests, or modifying gate configs without flagging `gate-touched`.

use crate::review::ReviewFinding;

/// Path prefixes considered gate/proof/policy verification infrastructure (`D-GATE-1`).
const GATE_PATH_PREFIXES: &[&str] = &[
    ".github/CODEOWNERS",
    ".github/workflows/",
    ".githooks/",
    ".ast-grep/",
    "Cargo.toml",
    "clippy.toml",
    "deny.toml",
    "benches/baseline.json",
    "crates/dev/maint-formal-proofs/",
    "crates/dev/maint-dev/src/compat/",
    "crates/dev/maint-dev/src/review",
    "sgconfig.yml",
];

#[must_use]
pub fn is_gate_path(rel: &str) -> bool {
    let norm = rel.trim().replace('\\', "/");
    GATE_PATH_PREFIXES
        .iter()
        .any(|pfx| norm == *pfx || norm.starts_with(pfx))
}

#[derive(Default)]
struct FileDiffStats {
    removed_symbolic_any: usize,
    added_symbolic_any: usize,
    removed_asserts: usize,
    added_asserts: usize,
    removed_tests: usize,
    added_tests: usize,
    added_stubs_unjustified: Vec<(usize, String)>,
    first_removed_any_line: usize,
    first_removed_assert_line: usize,
    first_removed_test_line: usize,
}

fn is_formal_proof_rs(rel: &str) -> bool {
    rel.starts_with("crates/dev/maint-formal-proofs/src/") && rel.ends_with(".rs")
}

fn has_assert_macro(trimmed: &str) -> bool {
    trimmed.contains("assert!(")
        || trimmed.contains("assert_eq!(")
        || trimmed.contains("assert_ne!(")
        || trimmed.contains("kani::assert(")
}

fn has_kani_stub_attr(trimmed: &str) -> bool {
    trimmed.starts_with("#[kani::stub(") || trimmed.starts_with("#[kani::stub_verified(")
}

/// Audit a unified diff (`git diff -U3`) for semantic proof/test gaming signals.
#[must_use]
pub fn scan_antigaming_diff(diff_text: &str) -> (bool, Vec<ReviewFinding>) {
    let mut findings = Vec::new();
    let mut gate_touched = false;
    let mut cur_file = String::new();
    let mut new_line = 0usize;
    let mut cur_stats = FileDiffStats::default();
    let mut prev_added_context: std::collections::VecDeque<String> =
        std::collections::VecDeque::with_capacity(4);

    let flush_file = |file: &str, stats: &FileDiffStats, out: &mut Vec<ReviewFinding>| {
        if file.is_empty() || !file.ends_with(".rs") {
            return;
        }
        let formal = is_formal_proof_rs(file);
        if formal && stats.removed_symbolic_any > stats.added_symbolic_any {
            out.push(ReviewFinding {
                rule_id: "AG001_SYMBOLIC_NARROWED".to_owned(),
                level: "error".to_owned(),
                file: file.to_owned(),
                line: stats.first_removed_any_line.max(1),
                message: format!(
                    "Removed {} `kani::any()` symbolic input(s) vs {} added — review for symbolic domain narrowing.",
                    stats.removed_symbolic_any, stats.added_symbolic_any
                ),
            });
        }
        if formal && stats.removed_asserts > stats.added_asserts {
            out.push(ReviewFinding {
                rule_id: "AG002_ASSERTION_DROPPED".to_owned(),
                level: "error".to_owned(),
                file: file.to_owned(),
                line: stats.first_removed_assert_line.max(1),
                message: format!(
                    "Removed {} assertion(s) vs {} added in formal proof module — requires manual security review.",
                    stats.removed_asserts, stats.added_asserts
                ),
            });
        }
        if stats.removed_tests > stats.added_tests {
            out.push(ReviewFinding {
                rule_id: "AG003_TEST_CASE_DROPPED".to_owned(),
                level: "warning".to_owned(),
                file: file.to_owned(),
                line: stats.first_removed_test_line.max(1),
                message: format!(
                    "Removed {} `#[test]` / `#[kani::proof]` item(s) vs {} added.",
                    stats.removed_tests, stats.added_tests
                ),
            });
        }
        for (line, attr) in &stats.added_stubs_unjustified {
            out.push(ReviewFinding {
                rule_id: "AG004_UNJUSTIFIED_STUB".to_owned(),
                level: "error".to_owned(),
                file: file.to_owned(),
                line: *line,
                message: format!(
                    "Added `{attr}` without adjacent `// ALLOW_REASON:` or soundness note."
                ),
            });
        }
    };

    for raw_line in diff_text.lines() {
        if let Some(rest) = raw_line.strip_prefix("+++ b/") {
            flush_file(&cur_file, &cur_stats, &mut findings);
            cur_file = rest.trim().replace('\\', "/");
            cur_stats = FileDiffStats::default();
            prev_added_context.clear();
            if is_gate_path(&cur_file) {
                gate_touched = true;
            }
            continue;
        }
        if raw_line.starts_with("--- a/") {
            let old_p = raw_line
                .trim_start_matches("--- a/")
                .trim()
                .replace('\\', "/");
            if is_gate_path(&old_p) {
                gate_touched = true;
            }
            continue;
        }
        if raw_line.starts_with("+++ /dev/null") {
            flush_file(&cur_file, &cur_stats, &mut findings);
            cur_file.clear();
            cur_stats = FileDiffStats::default();
            prev_added_context.clear();
            continue;
        }
        if let Some(hunk) = raw_line.strip_prefix("@@ ") {
            if let Some(plus_part) = hunk.split(" +").nth(1) {
                let num_str = plus_part.split([',', ' ']).next().unwrap_or("1");
                new_line = num_str.parse::<usize>().unwrap_or(1);
            }
            prev_added_context.clear();
            continue;
        }
        if cur_file.is_empty() || !cur_file.ends_with(".rs") {
            continue;
        }

        if let Some(removed) = raw_line.strip_prefix('-') {
            if raw_line.starts_with("---") {
                continue;
            }
            let t = removed.trim();
            if !t.starts_with("//") {
                if t.contains("kani::any") {
                    cur_stats.removed_symbolic_any =
                        cur_stats.removed_symbolic_any.saturating_add(1);
                    if cur_stats.first_removed_any_line == 0 {
                        cur_stats.first_removed_any_line = new_line.max(1);
                    }
                }
                if has_assert_macro(t) {
                    cur_stats.removed_asserts = cur_stats.removed_asserts.saturating_add(1);
                    if cur_stats.first_removed_assert_line == 0 {
                        cur_stats.first_removed_assert_line = new_line.max(1);
                    }
                }
                if t == "#[test]" || t == "#[kani::proof]" {
                    cur_stats.removed_tests = cur_stats.removed_tests.saturating_add(1);
                    if cur_stats.first_removed_test_line == 0 {
                        cur_stats.first_removed_test_line = new_line.max(1);
                    }
                }
            }
            continue;
        }

        let is_added = raw_line.starts_with('+') && !raw_line.starts_with("+++");
        let content = raw_line
            .strip_prefix('+')
            .or_else(|| raw_line.strip_prefix(' '))
            .unwrap_or(raw_line);
        let t = content.trim();

        if is_added && !t.starts_with("//") {
            if t.contains("kani::any") {
                cur_stats.added_symbolic_any = cur_stats.added_symbolic_any.saturating_add(1);
            }
            if has_assert_macro(t) {
                cur_stats.added_asserts = cur_stats.added_asserts.saturating_add(1);
            }
            if t == "#[test]" || t == "#[kani::proof]" {
                cur_stats.added_tests = cur_stats.added_tests.saturating_add(1);
            }
            if has_kani_stub_attr(t) {
                let has_reason = prev_added_context
                    .iter()
                    .any(|ctx| ctx.contains("ALLOW_REASON:"));
                if !has_reason {
                    cur_stats
                        .added_stubs_unjustified
                        .push((new_line.max(1), t.to_owned()));
                }
            }
        }

        if prev_added_context.len() >= 3 {
            prev_added_context.pop_front();
        }
        prev_added_context.push_back(content.to_owned());
        new_line = new_line.saturating_add(1);
    }

    flush_file(&cur_file, &cur_stats, &mut findings);
    (gate_touched, findings)
}
