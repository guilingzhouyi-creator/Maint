//! AI-agent-auditable module size ceiling (`<= 450` lines/file on governed modular trees) and
//! zero unconditional `#[allow(dead_code)]` enforcement across all production `src/` trees.

use super::repo_hygiene::HygieneSink;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Maximum permitted line count per `.rs` file inside governed modular trees.
pub const MAX_GOVERNED_MODULE_LINES: usize = 450;

/// Modularized production source trees governed by `MAX_GOVERNED_MODULE_LINES`.
const GOVERNED_MODULAR_PREFIXES: &[&str] = &[
    "crates/core/maint-primitives/src/uri_radix/",
    "crates/core/maint-data-core/src/",
    "crates/core/maint-governance-core/src/",
    "crates/domain/maint-core/src/logging/",
    "crates/domain/maint-core/src/config/network_cfg/",
    "crates/domain/maint-core/src/config/policy/companion_cfg/",
    "crates/domain/maint-core/src/config/policy/runtime_cfg/",
    "crates/domain/maint-core/src/network_stacks/",
    "crates/domain/maint-core/src/redaction/",
    "crates/domain/maint-core/src/rules/",
    "crates/domain/maint-data/src/",
    "crates/domain/maint-governance/src/",
    "crates/domain/maint-protocol/src/",
    "crates/domain/maint-sessions/src/",
    "crates/platform/maint-posix/src/",
    "crates/platform/maint-win32/src/companion/",
    "crates/platform/maint-win32/src/memory_pdh/os_cpu.rs",
    "crates/platform/maint-win32/src/memory_pdh/os_cpu_lists.rs",
    "crates/platform/maint-win32/src/memory_pdh/os_cpu_power.rs",
    "crates/platform/maint-win32/src/network_win/cascade/",
    "crates/platform/maint-win32/src/sys_info/",
    "crates/platform/maint-win32/src/tasks/",
    "crates/platform/maint-win32/src/tz_lookup/",
    "crates/platform/maint-win32/src/usn_journal/",
    "crates/platform/maint-win32/src/wmi_storage/",
    "crates/engine/maint-observe/src/",
    "crates/engine/maint-bus/src/",
    "crates/engine/maint-remediate/src/",
    "crates/engine/maint-ops/src/",
    "crates/apps/maint-cli/src/",
    "crates/apps/maintd-user/src/",
    "crates/apps/maintd-sys/src/",
];

fn has_unconditional_dead_code_attr(trimmed: &str) -> bool {
    let inner = trimmed
        .strip_prefix("#[allow(")
        .or_else(|| trimmed.strip_prefix("#![allow("))
        .or_else(|| trimmed.strip_prefix("#[expect("))
        .or_else(|| trimmed.strip_prefix("#![expect("));
    let Some(rest) = inner else {
        return false;
    };
    let body = rest.split(')').next().unwrap_or(rest);
    body.split(',').any(|tok| tok.trim() == "dead_code")
}

pub(super) fn check_module_size_and_dead_code_gates(
    repo_root: &Path,
    filter_paths: Option<&BTreeSet<String>>,
    sink: &mut HygieneSink<'_>,
) {
    let crates_root = repo_root.join("crates");
    if !crates_root.is_dir() {
        return;
    }
    let mut stack = vec![crates_root];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if p.is_dir() {
                if !crate::should_skip_repo_scan_dir(name) {
                    stack.push(p);
                }
                continue;
            }
            if p.extension().and_then(|s| s.to_str()) != Some("rs") {
                continue;
            }
            let rel = p
                .strip_prefix(repo_root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            if !rel.contains("/src/") {
                continue;
            }
            if let Some(allowed) = filter_paths
                && !allowed.contains(&rel)
            {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&p) else {
                continue;
            };
            if GOVERNED_MODULAR_PREFIXES
                .iter()
                .any(|prefix| rel.starts_with(prefix))
            {
                let line_count = raw.lines().count();
                if line_count > MAX_GOVERNED_MODULE_LINES {
                    sink.push(
                        "MODULE_LINE_BUDGET_EXCEEDED",
                        "ModuleSizeGate",
                        rel.clone(),
                        line_count,
                        format!("{line_count} > {MAX_GOVERNED_MODULE_LINES}"),
                        format!(
                            "Governed modular file `{rel}` has {line_count} lines (ceiling {MAX_GOVERNED_MODULE_LINES})."
                        ),
                        "Split cohesive responsibilities into submodules <= 450 lines for AI-agent auditability.",
                    );
                }
            }
            if !rel.starts_with("crates/dev/") {
                for (idx, line) in raw.lines().enumerate() {
                    let t = line.trim();
                    if has_unconditional_dead_code_attr(t) {
                        sink.push(
                            "PROD_UNCONDITIONAL_DEAD_CODE_ALLOW",
                            "ModuleSizeGate",
                            rel.clone(),
                            idx + 1,
                            t.to_owned(),
                            format!(
                                "Production file `{rel}` contains unconditional `allow|expect(dead_code)`."
                            ),
                            "Delete truly dead code, wire it cleanly, or scope to an explicit Cargo feature.",
                        );
                    }
                }
            }
        }
    }
}
