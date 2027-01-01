//! Ultra-strict zero-compat ratchet & protocol sunset gate for the `os/` workspace (Gate #32).
//!
//! Architecturally parallel to host `crates/dev/maint-dev/src/compat/mod.rs`:
//! - `OS_COMPAT_REGISTRY`: empty (`&[]`), zero active compatibility shims allowed.
//! - `CURRENT_OS_COMPAT_BUDGET`: all-zero ceiling across unregistered shims, retired protocols,
//!   `#[deprecated]`, `#[serde(alias)]`, undocumented `#[allow(...)]`, active entries, and expired
//!   entries.
//! - `OS_PROTOCOL_SUNSET_SCHEDULE`: hard ban list of retired legacy contracts (`OS-SUNSET-001..013`)
//!   that must never re-enter `os/` production sources.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::checks::{GateViolation, collect_rs_files, rel_path};

pub const MAX_OS_COMPAT_TTL_MINORS: u16 = 3;
pub const CURRENT_OS_VERSION: OsSemVer3 = OsSemVer3::new(0, 1, 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OsSemVer3 {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl OsSemVer3 {
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    pub const fn minor_span_from(self, earlier: Self) -> u32 {
        let a = (self.major as u32) * 1_000 + (self.minor as u32);
        let b = (earlier.major as u32) * 1_000 + (earlier.minor as u32);
        a.saturating_sub(b)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsCompatCategory {
    WireProtocol,
    BootHandoff,
    StoragePagination,
    SessionLifecycle,
    TelemetryTrace,
    LintSuppression,
}

impl OsCompatCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WireProtocol => "wire_protocol",
            Self::BootHandoff => "boot_handoff",
            Self::StoragePagination => "storage_pagination",
            Self::SessionLifecycle => "session_lifecycle",
            Self::TelemetryTrace => "telemetry_trace",
            Self::LintSuppression => "lint_suppression",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OsCompatEntry {
    pub id: &'static str,
    pub category: OsCompatCategory,
    pub introduced_ver: OsSemVer3,
    pub max_ttl_minors: u16,
    pub sunset_ver: OsSemVer3,
    pub owner_crate: &'static str,
    pub target_replacement: &'static str,
    pub cleanup_procedure: &'static str,
    pub allowed_files: &'static [&'static str],
    pub patterns: &'static [&'static str],
    pub max_hits: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsCompatBudgetCeiling {
    pub max_unregistered_compat_shims: usize,
    pub max_retired_protocol_hits: usize,
    pub max_deprecated_attrs: usize,
    pub max_serde_alias_attrs: usize,
    pub max_undocumented_allows: usize,
    pub max_registered_active_entries: usize,
    pub max_expired_entries: usize,
}

/// Zero-compat ratchet: every category is locked to `0` in `os/`.
pub const CURRENT_OS_COMPAT_BUDGET: OsCompatBudgetCeiling = OsCompatBudgetCeiling {
    max_unregistered_compat_shims: 0,
    max_retired_protocol_hits: 0,
    max_deprecated_attrs: 0,
    max_serde_alias_attrs: 0,
    max_undocumented_allows: 0,
    max_registered_active_entries: 0,
    max_expired_entries: 0,
};

/// Active registered compatibility shims in `os/` (ratcheted to empty).
pub const OS_COMPAT_REGISTRY: &[OsCompatEntry] = &[];

#[derive(Debug, Clone, Copy)]
pub enum SunsetPatternKind {
    SingleToken(&'static str),
    WindowPair {
        first: &'static str,
        second: &'static str,
        max_line_gap: usize,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct OsProtocolSunsetRule {
    pub id: &'static str,
    pub category: OsCompatCategory,
    pub sunset_ver: OsSemVer3,
    pub path_filter: Option<&'static str>,
    pub pattern: SunsetPatternKind,
    pub replacement: &'static str,
}

/// Hard-banned legacy contracts and silent error-swallowing patterns retired in `v0.1.0`.
pub const OS_PROTOCOL_SUNSET_SCHEDULE: &[OsProtocolSunsetRule] = &[
    OsProtocolSunsetRule {
        id: "OS-SUNSET-001",
        category: OsCompatCategory::StoragePagination,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: None,
        pattern: SunsetPatternKind::SingleToken("list_children_page"),
        replacement: "CatalogTreeIndex::list_projection_page with StoragePageCursor.snapshot_epoch",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-002",
        category: OsCompatCategory::StoragePagination,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: None,
        pattern: SunsetPatternKind::SingleToken("find_slot_matching_dyn"),
        replacement: "Zero-vtable CatalogSlotQuery static dispatch",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-003",
        category: OsCompatCategory::SessionLifecycle,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: None,
        pattern: SunsetPatternKind::SingleToken("PendingSessionAction::CloseClient("),
        replacement: "PendingSessionAction::CloseClient { slot_idx, pid, generation }",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-004",
        category: OsCompatCategory::WireProtocol,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: None,
        pattern: SunsetPatternKind::SingleToken("let _ = blk.flush()"),
        replacement: "Propagate blk.flush() Result to sys_log and StorageError notification",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-004B",
        category: OsCompatCategory::WireProtocol,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: Some("os-sysd-bin/src/"),
        pattern: SunsetPatternKind::SingleToken(" flushed)"),
        replacement: "Honest ' flush queued)' for RW unmount and ' ro detached)' for RO unmount",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-005",
        category: OsCompatCategory::BootHandoff,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: Some("os-boot-uefi/src/"),
        pattern: SunsetPatternKind::WindowPair {
            first: "normalize_memory_map(",
            second: ".unwrap_or(",
            max_line_gap: 3,
        },
        replacement: "Fail-closed normalize_memory_map(...)? without fabricated single entry",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-006",
        category: OsCompatCategory::BootHandoff,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: Some("os-boot-uefi/src/"),
        pattern: SunsetPatternKind::SingleToken("let _ = catalog.push("),
        replacement: "Propagate catalog.push(e)? error in stage_template",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-007",
        category: OsCompatCategory::TelemetryTrace,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: Some("os-console/src/"),
        pattern: SunsetPatternKind::WindowPair {
            first: "let _ = self",
            second: "proc_sel_guard",
            max_line_gap: 2,
        },
        replacement: "Check ProcSelectionGuard::apply_snapshot bool return and drop stale replies",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-008",
        category: OsCompatCategory::SessionLifecycle,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: Some("os-kernel/src/"),
        pattern: SunsetPatternKind::SingleToken("let _ = console_bridge::register_client_portal"),
        replacement: "Check register_client_portal result and roll back spawn_from_image on error",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-009",
        category: OsCompatCategory::BootHandoff,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: Some("os-boot-uefi/src/"),
        pattern: SunsetPatternKind::WindowPair {
            first: ".windows(4)",
            second: "b\"PROD\"",
            max_line_gap: 1,
        },
        replacement: "Strict whitespace-delimited token matching via parse_bootmode_cfg_strict",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-010",
        category: OsCompatCategory::WireProtocol,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: None,
        pattern: SunsetPatternKind::SingleToken("parse_typed_command"),
        replacement: "parse_idl_command bounded-enum strongly typed parser",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-010B",
        category: OsCompatCategory::WireProtocol,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: None,
        pattern: SunsetPatternKind::SingleToken("ParsedConsoleCommand"),
        replacement: "ParsedIdlInvocation bounded-enum invocation",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-011",
        category: OsCompatCategory::SessionLifecycle,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: None,
        pattern: SunsetPatternKind::SingleToken("release_and_reap_by_owner("),
        replacement: "release_and_reap_by_owner_gen with explicit instance generation",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-012",
        category: OsCompatCategory::WireProtocol,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: Some("os-console/src/"),
        pattern: SunsetPatternKind::WindowPair {
            first: "PipeStageSpec::FilterWhere",
            second: "continue;",
            max_line_gap: 2,
        },
        replacement: "Explicit Result fail-closed for unsupported local pipe stages",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-013",
        category: OsCompatCategory::WireProtocol,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: Some("os-console/src/"),
        pattern: SunsetPatternKind::SingleToken("approval-id|token|secret|password|data"),
        replacement: "Schema-driven IDL_PARAM_SECRET_REDACT across all core_services*.rs",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-014",
        category: OsCompatCategory::TelemetryTrace,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: None,
        pattern: SunsetPatternKind::SingleToken("LIFECYCLE_EVT"),
        replacement: "Native GOS1 binary telemetry stream strictly on COM2",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-015",
        category: OsCompatCategory::TelemetryTrace,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: None,
        pattern: SunsetPatternKind::SingleToken("TELEM_EVT"),
        replacement: "Native GOS1 binary telemetry stream strictly on COM2",
    },
    OsProtocolSunsetRule {
        id: "OS-SUNSET-016",
        category: OsCompatCategory::TelemetryTrace,
        sunset_ver: OsSemVer3::new(0, 1, 0),
        path_filter: None,
        pattern: SunsetPatternKind::SingleToken("TRACE_V2_MARKER_BIT"),
        replacement: "Native Gos1ExecEvent (full 32-bit seq/parent_seq/corr_id) via LOGD_OP_RECORD_GOS1",
    },
];

/// Retired legacy shell/Python QEMU & telemetry scripts permanently replaced by `crates/dev/os-obs`.
const FORBIDDEN_RETIRED_SCRIPT_PATHS: &[&str] = &[
    "scripts/run-qemu-console.sh",
    "scripts/trace_replay.py",
    "scripts/test_trace_replay.py",
];

/// Forbidden compatibility shim tokens (excludes legitimate hardware PCI/ACPI `compat_hash*`).
const FORBIDDEN_SHIM_TOKENS: &[&str] = &[
    "compat_shim",
    "compat_fallback",
    "compat_layer",
    "legacy_",
    "dual_read",
    "dual_write",
    "fallback_legacy",
    "old_cursor",
    "v1_compat",
    "v2_compat",
];

#[derive(Debug, Default)]
pub struct OsCompatSunsetCounters {
    pub files_scanned: usize,
    pub unregistered_compat_shims: usize,
    pub retired_protocol_hits: usize,
    pub deprecated_attrs: usize,
    pub serde_alias_attrs: usize,
    pub undocumented_allows: usize,
    pub registered_active_entries: usize,
    pub expired_entries: usize,
}

#[derive(Debug)]
pub struct OsCompatSunsetReport {
    pub counters: OsCompatSunsetCounters,
    pub violations: Vec<GateViolation>,
}

impl OsCompatSunsetReport {
    pub fn passed(&self) -> bool {
        self.violations.is_empty()
    }
}

pub fn check_os_compat_sunset_gate(os_root: &Path, out: &mut Vec<GateViolation>) {
    let report = evaluate_os_compat_sunset(os_root);
    out.extend(report.violations);
}

pub fn evaluate_os_compat_sunset(os_root: &Path) -> OsCompatSunsetReport {
    evaluate_os_compat_sunset_with_registry(
        os_root,
        OS_COMPAT_REGISTRY,
        CURRENT_OS_VERSION,
        CURRENT_OS_COMPAT_BUDGET,
    )
}

pub fn evaluate_os_compat_sunset_with_registry(
    os_root: &Path,
    registry: &[OsCompatEntry],
    current_ver: OsSemVer3,
    budget: OsCompatBudgetCeiling,
) -> OsCompatSunsetReport {
    let mut report = OsCompatSunsetReport {
        counters: OsCompatSunsetCounters {
            registered_active_entries: registry.len(),
            ..OsCompatSunsetCounters::default()
        },
        violations: Vec::new(),
    };

    if registry.len() > budget.max_registered_active_entries {
        report.violations.push(GateViolation {
            code: "OS_COMPAT_SUNSET_STRICT",
            file: "crates/dev/os-gates/src/compat_sunset.rs".to_owned(),
            line: 1,
            message: format!(
                "Registered active compat entries ({}) exceed zero-compat ceiling ({}).",
                registry.len(),
                budget.max_registered_active_entries
            ),
        });
    }

    let mut registry_hits = vec![0usize; registry.len()];
    for entry in registry {
        validate_registry_entry(os_root, entry, current_ver, &mut report);
    }

    for retired in FORBIDDEN_RETIRED_SCRIPT_PATHS {
        if os_root.join(retired).exists() {
            report.counters.retired_protocol_hits += 1;
            report.violations.push(GateViolation {
                code: "OS_COMPAT_SUNSET_STRICT",
                file: (*retired).to_owned(),
                line: 1,
                message: format!(
                    "Retired legacy observability/QEMU script `{retired}` is permanently banned; use `crates/dev/os-obs` (`just os-ci` / `just os-gui-mon`)."
                ),
            });
        }
    }

    let crates_root = os_root.join("crates");
    let prod_files = collect_non_dev_prod_rs_files(&crates_root);
    report.counters.files_scanned = prod_files.len();

    for file in prod_files {
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        let rel = rel_path(os_root, &file);
        scan_prod_file(&rel, &raw, registry, &mut registry_hits, &mut report);
    }

    for (idx, entry) in registry.iter().enumerate() {
        let hits = registry_hits[idx];
        if hits > entry.max_hits {
            report.violations.push(GateViolation {
                code: "OS_COMPAT_SUNSET_STRICT",
                file: entry
                    .allowed_files
                    .first()
                    .copied()
                    .unwrap_or("os/")
                    .to_owned(),
                line: 1,
                message: format!(
                    "Compat entry `{}` ({}) exceeded max_hits ({} > {}).",
                    entry.id,
                    entry.category.as_str(),
                    hits,
                    entry.max_hits
                ),
            });
        }
    }

    if report.counters.expired_entries > budget.max_expired_entries {
        report.violations.push(GateViolation {
            code: "OS_COMPAT_SUNSET_STRICT",
            file: "crates/dev/os-gates/src/compat_sunset.rs".to_owned(),
            line: 1,
            message: format!(
                "Expired compat entries ({}) exceed ceiling ({}).",
                report.counters.expired_entries, budget.max_expired_entries
            ),
        });
    }

    report
}

fn validate_registry_entry(
    os_root: &Path,
    entry: &OsCompatEntry,
    current_ver: OsSemVer3,
    report: &mut OsCompatSunsetReport,
) {
    if entry.max_ttl_minors == 0 || entry.max_ttl_minors > MAX_OS_COMPAT_TTL_MINORS {
        report.violations.push(GateViolation {
            code: "OS_COMPAT_SUNSET_STRICT",
            file: "crates/dev/os-gates/src/compat_sunset.rs".to_owned(),
            line: 1,
            message: format!(
                "Compat entry `{}` has illegal TTL {} (allowed 1..={}).",
                entry.id, entry.max_ttl_minors, MAX_OS_COMPAT_TTL_MINORS
            ),
        });
    }
    if entry.sunset_ver <= entry.introduced_ver
        || entry.sunset_ver.minor_span_from(entry.introduced_ver) > u32::from(entry.max_ttl_minors)
    {
        report.violations.push(GateViolation {
            code: "OS_COMPAT_SUNSET_STRICT",
            file: "crates/dev/os-gates/src/compat_sunset.rs".to_owned(),
            line: 1,
            message: format!(
                "Compat entry `{}` sunset_ver exceeds introduced_ver + max_ttl_minors.",
                entry.id
            ),
        });
    }
    if current_ver >= entry.sunset_ver {
        report.counters.expired_entries += 1;
        report.violations.push(GateViolation {
            code: "OS_COMPAT_SUNSET_STRICT",
            file: "crates/dev/os-gates/src/compat_sunset.rs".to_owned(),
            line: 1,
            message: format!(
                "Compat entry `{}` (owner `{}`) reached sunset; replace with `{}` ({}).",
                entry.id, entry.owner_crate, entry.target_replacement, entry.cleanup_procedure
            ),
        });
    }
    if entry.allowed_files.is_empty() || entry.patterns.is_empty() {
        report.violations.push(GateViolation {
            code: "OS_COMPAT_SUNSET_STRICT",
            file: "crates/dev/os-gates/src/compat_sunset.rs".to_owned(),
            line: 1,
            message: format!(
                "Compat entry `{}` must declare non-empty allowed_files and patterns.",
                entry.id
            ),
        });
    }
    for allowed in entry.allowed_files {
        if !os_root.join(allowed).is_file() {
            report.violations.push(GateViolation {
                code: "OS_COMPAT_SUNSET_STRICT",
                file: (*allowed).to_owned(),
                line: 1,
                message: format!(
                    "Compat entry `{}` references missing/dangling allowed_file `{allowed}`.",
                    entry.id
                ),
            });
        }
    }
}

fn collect_non_dev_prod_rs_files(crates_root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Ok(tiers) = fs::read_dir(crates_root) else {
        return out;
    };
    for t_ent in tiers.flatten() {
        let t_path = t_ent.path();
        if !t_path.is_dir() {
            continue;
        }
        if t_ent.file_name().to_string_lossy() == "dev" {
            continue;
        }
        let Ok(pkgs) = fs::read_dir(&t_path) else {
            continue;
        };
        for p_ent in pkgs.flatten() {
            let src_dir = p_ent.path().join("src");
            if src_dir.is_dir() {
                out.extend(collect_rs_files(&src_dir));
            }
        }
    }
    out.sort();
    out
}

fn strip_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn is_covered_by_registry(
    rel: &str,
    code: &str,
    registry: &[OsCompatEntry],
    registry_hits: &mut [usize],
) -> bool {
    for (idx, entry) in registry.iter().enumerate() {
        let file_ok = entry.allowed_files.contains(&rel);
        if file_ok && entry.patterns.iter().any(|p| code.contains(p)) {
            registry_hits[idx] += 1;
            return true;
        }
    }
    false
}

fn scan_prod_file(
    rel: &str,
    raw: &str,
    registry: &[OsCompatEntry],
    registry_hits: &mut [usize],
    report: &mut OsCompatSunsetReport,
) {
    let lines: Vec<&str> = raw.lines().collect();
    let code_lines: Vec<&str> = lines.iter().map(|l| strip_line_comment(l).trim()).collect();

    for (idx, &code) in code_lines.iter().enumerate() {
        if code.is_empty() {
            continue;
        }
        let line_no = idx + 1;

        if code.starts_with("#[deprecated") || code.starts_with("#![deprecated") {
            report.counters.deprecated_attrs += 1;
            report.violations.push(GateViolation {
                code: "OS_COMPAT_SUNSET_STRICT",
                file: rel.to_owned(),
                line: line_no,
                message: "`#[deprecated]` compatibility attribute is forbidden in `os/` prod src."
                    .to_owned(),
            });
        }

        if code.contains("#[serde(alias") {
            report.counters.serde_alias_attrs += 1;
            report.violations.push(GateViolation {
                code: "OS_COMPAT_SUNSET_STRICT",
                file: rel.to_owned(),
                line: line_no,
                message: "`#[serde(alias = ...)]` legacy compatibility alias is forbidden."
                    .to_owned(),
            });
        }

        if code.starts_with("#[allow(dead_code)]") || code.starts_with("#![allow(dead_code)]") {
            report.counters.undocumented_allows += 1;
            report.violations.push(GateViolation {
                code: "OS_COMPAT_SUNSET_STRICT",
                file: rel.to_owned(),
                line: line_no,
                message: "Unconditional `#[allow(dead_code)]` violates zero-compat sunset gate."
                    .to_owned(),
            });
        } else if code.starts_with("#[allow(") {
            let start = idx.saturating_sub(2);
            let has_reason = lines[start..idx]
                .iter()
                .any(|prev| prev.contains("ALLOW_REASON:"));
            if !has_reason {
                report.counters.undocumented_allows += 1;
                report.violations.push(GateViolation {
                    code: "OS_COMPAT_SUNSET_STRICT",
                    file: rel.to_owned(),
                    line: line_no,
                    message: "Undocumented `#[allow(...)]` missing preceding `// ALLOW_REASON:`."
                        .to_owned(),
                });
            }
        }

        for rule in OS_PROTOCOL_SUNSET_SCHEDULE {
            if let Some(filter) = rule.path_filter
                && !rel.contains(filter)
            {
                continue;
            }
            let matched = match rule.pattern {
                SunsetPatternKind::SingleToken(tok) => code.contains(tok),
                SunsetPatternKind::WindowPair {
                    first,
                    second,
                    max_line_gap,
                } => {
                    code.contains(first)
                        && (idx..=(idx + max_line_gap).min(code_lines.len().saturating_sub(1)))
                            .any(|j| code_lines[j].contains(second))
                }
            };
            if matched {
                report.counters.retired_protocol_hits += 1;
                report.violations.push(GateViolation {
                    code: "OS_COMPAT_SUNSET_STRICT",
                    file: rel.to_owned(),
                    line: line_no,
                    message: format!(
                        "Retired protocol/pattern `{}` ({}) hit; replace with: {}.",
                        rule.id,
                        rule.category.as_str(),
                        rule.replacement
                    ),
                });
            }
        }

        let low = code.to_ascii_lowercase();
        for tok in FORBIDDEN_SHIM_TOKENS {
            if low.contains(tok) && !is_covered_by_registry(rel, code, registry, registry_hits) {
                report.counters.unregistered_compat_shims += 1;
                report.violations.push(GateViolation {
                    code: "OS_COMPAT_SUNSET_STRICT",
                    file: rel.to_owned(),
                    line: line_no,
                    message: format!(
                        "Unregistered compatibility/legacy shim token `{tok}` forbidden in `os/` prod src."
                    ),
                });
            }
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub fn render_compat_sunset_json(report: &OsCompatSunsetReport) -> String {
    let c = &report.counters;
    let mut out = String::with_capacity(512 + report.violations.len() * 128);
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"gate\": \"OS_COMPAT_SUNSET_STRICT\",");
    let _ = writeln!(out, "  \"passed\": {},", report.passed());
    let _ = writeln!(
        out,
        "  \"currentVersion\": \"{}.{}.{}\",",
        CURRENT_OS_VERSION.major, CURRENT_OS_VERSION.minor, CURRENT_OS_VERSION.patch
    );
    let _ = writeln!(out, "  \"maxTtlMinors\": {MAX_OS_COMPAT_TTL_MINORS},");
    let _ = writeln!(
        out,
        "  \"sunsetRules\": {},",
        OS_PROTOCOL_SUNSET_SCHEDULE.len()
    );
    let _ = writeln!(out, "  \"counters\": {{");
    let _ = writeln!(out, "    \"filesScanned\": {},", c.files_scanned);
    let _ = writeln!(
        out,
        "    \"unregisteredCompatShims\": {},",
        c.unregistered_compat_shims
    );
    let _ = writeln!(
        out,
        "    \"retiredProtocolHits\": {},",
        c.retired_protocol_hits
    );
    let _ = writeln!(out, "    \"deprecatedAttrs\": {},", c.deprecated_attrs);
    let _ = writeln!(out, "    \"serdeAliasAttrs\": {},", c.serde_alias_attrs);
    let _ = writeln!(
        out,
        "    \"undocumentedAllows\": {},",
        c.undocumented_allows
    );
    let _ = writeln!(
        out,
        "    \"registeredActiveEntries\": {},",
        c.registered_active_entries
    );
    let _ = writeln!(out, "    \"expiredEntries\": {}", c.expired_entries);
    let _ = writeln!(out, "  }},");
    let _ = writeln!(out, "  \"violations\": [");
    for (i, v) in report.violations.iter().enumerate() {
        let comma = if i + 1 < report.violations.len() {
            ","
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "    {{\"code\":\"{}\",\"file\":\"{}\",\"line\":{},\"message\":\"{}\"}}{comma}",
            json_escape(v.code),
            json_escape(&v.file),
            v.line,
            json_escape(&v.message)
        );
    }
    let _ = writeln!(out, "  ]");
    out.push('}');
    out
}
