//! Pure static Harm-First diff scanner (`HARM001`–`HARM006`) aligned with `docs/contributors.md`.
//!
//! Runs zero external commands and performs zero network or filesystem writes.

use serde::{Deserialize, Serialize};

/// Severity emitted by [`scan_harm_signals`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarmSeverity {
    Warn,
    Stop,
}

/// One static Harm-First finding tied to a repository-relative path and optional added line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarmSignal {
    pub rule_id: String,
    pub severity: HarmSeverity,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub detail: String,
}

fn is_gate_or_ci_path(path: &str) -> bool {
    path.starts_with(".github/")
        || path.starts_with(".githooks/")
        || path.starts_with(".ast-grep/")
        || path == "sgconfig.yml"
        || path == "deny.toml"
        || path == "osv-scanner.toml"
        || path == "justfile"
        || path == "clippy.toml"
        || path == "rustfmt.toml"
        || path.starts_with("crates/dev/maint-dev/src/compat/")
        || path.starts_with("crates/dev/maint-dev/src/review")
        || path.starts_with("crates/dev/maint-dev/src/commit_spec/")
        || path == "crates/dev/maint-dev/src/git_integrate.rs"
        || path == "crates/dev/maint-dev/src/git_merge_pr.rs"
        || path == "crates/dev/maint-dev/src/release_tag.rs"
}

fn is_headless_core_or_daemon_crate(path: &str) -> bool {
    path.starts_with("crates/core/")
        || path.starts_with("crates/domain/")
        || path.starts_with("crates/engine/maint-observe/")
        || path.starts_with("crates/engine/maint-bus/")
        || path.starts_with("crates/engine/maint-remediate/")
        || path.starts_with("crates/apps/maintd-user/")
        || path.starts_with("crates/apps/maintd-sys/")
}

fn is_code_file(path: &str) -> bool {
    path.ends_with(".rs") || path.ends_with(".toml")
}

fn is_test_or_doc_path(path: &str) -> bool {
    path.starts_with("docs/")
        || path.ends_with(".md")
        || path.contains("/tests/")
        || path.starts_with("examples/")
}

fn has_non_loopback_url(added_line: &str) -> bool {
    let lower = added_line.to_ascii_lowercase();
    let trimmed = lower.trim_start();
    if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
        return false;
    }
    for scheme in ["https://", "http://"] {
        let mut rest = lower.as_str();
        while let Some(pos) = rest.find(scheme) {
            let after = &rest[pos + scheme.len()..];
            let host_end = after
                .find(['/', ':', '?', '#', '"', '\'', ')', ' ', '`'])
                .unwrap_or(after.len());
            let host = &after[..host_end];
            if !host.is_empty()
                && host != "127.0.0.1"
                && host != "localhost"
                && host != "[::1]"
                && host != "example.com"
                && host != "example.org"
                && !host.ends_with(".example")
                && !host.ends_with(".local")
                && host != "json-schema.org"
                && host != "json.schemastore.org"
                && host != "github.com"
                && host != "img.shields.io"
                && host != "api.scorecard.dev"
                && host != "scorecard.dev"
            {
                return true;
            }
            rest = after;
        }
    }
    false
}

fn has_credential_or_persistence_token(added_line: &str) -> bool {
    let lower = added_line.to_ascii_lowercase();
    let trimmed = lower.trim_start();
    if trimmed.starts_with("//") || trimmed.starts_with('#') {
        return false;
    }
    const NEEDLES: &[&str] = &[
        "currentversion\\run",
        "currentversion\\\\run",
        "\\credentials\\",
        ".ssh/id_",
        "cookies.sqlite",
        "login data",
    ];
    NEEDLES.iter().any(|n| lower.contains(n))
}

fn has_gui_or_svg_dep_in_headless(path: &str, added_line: &str) -> bool {
    if !path.ends_with("Cargo.toml") {
        return false;
    }
    let lower = added_line.to_ascii_lowercase();
    let trimmed = lower.trim_start();
    if trimmed.starts_with('#') {
        return false;
    }
    const GUI_CRATES: &[&str] = &[
        "tauri", "egui", "eframe", "iced", "winit", "wry", "tao", "plotters", "resvg", "webview",
    ];
    GUI_CRATES
        .iter()
        .any(|k| trimmed.starts_with(&format!("{k} ")) || trimmed.starts_with(&format!("{k}=")))
}

fn is_dependency_change_line(path: &str, added_line: &str) -> bool {
    if !path.ends_with("Cargo.toml") && path != "Cargo.lock" {
        return false;
    }
    let t = added_line.trim();
    if t.is_empty() || t.starts_with('#') {
        return false;
    }
    if path.ends_with("Cargo.toml") {
        if t.starts_with("[patch")
            || t.starts_with("[replace")
            || t.contains("git =")
            || t.contains("registry =")
            || (t.contains("version") && t.contains('=') && !t.starts_with("version"))
        {
            return true;
        }
        if let Some((lhs, rhs)) = t.split_once('=') {
            let key = lhs.trim();
            let val = rhs.trim();
            let is_crate_key = !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && !matches!(
                    key,
                    "name"
                        | "version"
                        | "edition"
                        | "rust-version"
                        | "license"
                        | "license-file"
                        | "description"
                        | "repository"
                        | "homepage"
                        | "documentation"
                        | "readme"
                        | "default-run"
                        | "resolver"
                        | "path"
                );
            if is_crate_key
                && (val.starts_with('{')
                    || (val.starts_with('"')
                        && val.as_bytes().get(1).is_some_and(u8::is_ascii_digit)))
            {
                return true;
            }
        }
        return false;
    }
    t.starts_with("name = \"")
}

fn looks_like_encoded_blob(added_line: &str) -> bool {
    let t = added_line.trim();
    if t.len() < 160 {
        return false;
    }
    let b64_chars = t
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(*b, b'+' | b'/' | b'='))
        .count();
    b64_chars * 100 >= t.len() * 96 && !t.contains(' ')
}

fn parse_hunk_new_start(line: &str) -> Option<usize> {
    let plus = line.split('+').nth(1)?;
    let num = plus.split([',', ' ']).next()?;
    num.parse::<usize>().ok()
}

/// Scan touched paths and unified diff text for static Harm-First signals.
#[must_use]
pub fn scan_harm_signals(touched_files: &[String], unified_diff: &str) -> Vec<HarmSignal> {
    let mut signals = Vec::new();

    for path in touched_files {
        let norm = path.replace('\\', "/");
        if is_gate_or_ci_path(&norm) {
            signals.push(HarmSignal {
                rule_id: "HARM001".to_owned(),
                severity: HarmSeverity::Stop,
                path: norm.clone(),
                line: None,
                detail: "Modifies CI, hook, rule, or gate definition requiring trusted maintainer review".to_owned(),
            });
        }
        let lower = norm.to_ascii_lowercase();
        if [".exe", ".dll", ".so", ".dylib", ".bin", ".zip", ".wasm"]
            .iter()
            .any(|ext| lower.ends_with(ext))
        {
            signals.push(HarmSignal {
                rule_id: "HARM005".to_owned(),
                severity: HarmSeverity::Stop,
                path: norm,
                line: None,
                detail: "Adds or modifies a binary archive or executable artifact".to_owned(),
            });
        }
    }

    let mut cur_file = String::new();
    let mut cur_line: usize = 0;
    let mut dep_flagged = std::collections::BTreeSet::new();

    for raw in unified_diff.lines() {
        if let Some(rest) = raw.strip_prefix("+++ b/") {
            cur_file = rest.trim().replace('\\', "/");
            cur_line = 0;
            continue;
        }
        if raw.starts_with("@@ ") {
            cur_line = parse_hunk_new_start(raw).unwrap_or(1);
            continue;
        }
        if raw.starts_with('+') && !raw.starts_with("+++") {
            let added = &raw[1..];
            let line_no = if cur_line > 0 { Some(cur_line) } else { None };
            if cur_line > 0 {
                cur_line += 1;
            }
            if cur_file.is_empty() {
                continue;
            }

            if is_code_file(&cur_file)
                && !is_test_or_doc_path(&cur_file)
                && has_non_loopback_url(added)
            {
                signals.push(HarmSignal {
                    rule_id: "HARM002".to_owned(),
                    severity: HarmSeverity::Stop,
                    path: cur_file.clone(),
                    line: line_no,
                    detail: "Adds non-loopback external URL in production code/manifest".to_owned(),
                });
            }
            if is_code_file(&cur_file)
                && !is_test_or_doc_path(&cur_file)
                && has_credential_or_persistence_token(added)
            {
                signals.push(HarmSignal {
                    rule_id: "HARM003".to_owned(),
                    severity: HarmSeverity::Stop,
                    path: cur_file.clone(),
                    line: line_no,
                    detail: "Adds credential-store or autorun persistence path reference"
                        .to_owned(),
                });
            }
            if is_dependency_change_line(&cur_file, added) && dep_flagged.insert(cur_file.clone()) {
                signals.push(HarmSignal {
                    rule_id: "HARM004".to_owned(),
                    severity: HarmSeverity::Stop,
                    path: cur_file.clone(),
                    line: line_no,
                    detail: "Modifies Cargo dependency declaration, lockfile, or patch/replace"
                        .to_owned(),
                });
            }
            if !is_test_or_doc_path(&cur_file) && looks_like_encoded_blob(added) {
                signals.push(HarmSignal {
                    rule_id: "HARM005".to_owned(),
                    severity: HarmSeverity::Stop,
                    path: cur_file.clone(),
                    line: line_no,
                    detail: "Adds long opaque encoded/minified payload line (>= 160 chars)"
                        .to_owned(),
                });
            }
            if is_headless_core_or_daemon_crate(&cur_file)
                && has_gui_or_svg_dep_in_headless(&cur_file, added)
            {
                signals.push(HarmSignal {
                    rule_id: "HARM006".to_owned(),
                    severity: HarmSeverity::Stop,
                    path: cur_file.clone(),
                    line: line_no,
                    detail: "Adds GUI/WebView/SVG dependency inside headless core/daemon crate"
                        .to_owned(),
                });
            }
        } else if !raw.starts_with('-') && cur_line > 0 {
            cur_line += 1;
        }
    }

    signals
}

/// Returns `true` if any signal requires stopping automated execution for maintainer review.
#[must_use]
pub fn has_harm_stop(signals: &[HarmSignal]) -> bool {
    signals.iter().any(|s| s.severity == HarmSeverity::Stop)
}
