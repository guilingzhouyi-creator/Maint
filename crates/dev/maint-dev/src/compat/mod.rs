//! Compatibility Lifecycle & Strict Governance Sunset Gate (`Maint` Engineering Governance).
//!
//! Prevents unbounded accumulation of legacy aliases, dual-read storage fallbacks,
//! machine/vendor-coupled schema keys, undocumented lint suppressions, eager hot-path regexes,
//! architectural crate boundary leaks, and retired brand identifiers by enforcing:
//! 1. Explicit SSOT registration (`COMPAT_REGISTRY`) with bounded hit counts and hard `sunset_ver` TTLs (`<= 3` minors).
//! 2. Monotonic zero-compat budget ceilings (`CURRENT_COMPAT_BUDGET`) that fail closed when exceeded.
//! 3. Verified non-evasive `INTEROP_EXTERNAL:` and `ALLOW_REASON:` audit manifests plus SARIF 2.1.0 / Markdown reporting.

mod module_size_gate;
mod repo_hygiene;
mod scanners;

use maint_core::SemVer3;
use maint_core::error::{MaintError, Result};
use scanners::{
    ScanAccum, check_global_budget_ceilings, collect_repo_scan_files, normalize_rel_path,
    scan_file_contents, validate_registry_metadata_and_paths,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Maximum permitted lifetime (in minor releases) for any temporary entry in `COMPAT_REGISTRY`.
pub const MAX_COMPAT_TTL_MINORS: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatCategory {
    DataStorage,
    ConfigAlias,
    SystemObject,
    SchemaContract,
    LegacyBrand,
    ReleaseArtifact,
}

#[derive(Debug, Clone, Copy)]
pub struct CompatEntry {
    pub id: &'static str,
    pub category: CompatCategory,
    pub introduced_ver: SemVer3,
    pub max_ttl_minors: u64,
    pub sunset_ver: SemVer3,
    pub owner_module: &'static str,
    pub target_replacement: &'static str,
    pub cleanup_procedure: &'static str,
    pub allowed_files: &'static [&'static str],
    pub patterns: &'static [&'static str],
    pub max_hits: usize,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatBudgetCeiling {
    pub milestone: &'static str,
    pub max_serde_aliases: usize,
    pub max_cli_aliases: usize,
    pub max_unregistered_brand_refs: usize,
    pub max_unregistered_drive_proxy_keys: usize,
    pub max_unregistered_storage_shims: usize,
    pub max_dual_read_fallbacks: usize,
    pub max_unregistered_env_fallbacks: usize,
    pub max_unregistered_deprecated_attrs: usize,
    pub max_undocumented_lint_suppressions: usize,
    pub max_eager_regex_compilations: usize,
    pub max_invalid_interop_annotations: usize,
    pub max_architecture_isolation_violations: usize,
    pub max_registered_migrator_hits: usize,
    pub max_expired_entries: usize,
}

impl CompatBudgetCeiling {
    /// Verify all dimension counters strictly satisfy configured budget ceilings.
    #[must_use]
    pub const fn satisfied_by(&self, metrics: &CompatDimensionMetrics) -> bool {
        metrics.serde_aliases <= self.max_serde_aliases
            && metrics.cli_aliases <= self.max_cli_aliases
            && metrics.unregistered_brand_refs <= self.max_unregistered_brand_refs
            && metrics.unregistered_drive_proxy_keys <= self.max_unregistered_drive_proxy_keys
            && metrics.unregistered_storage_shims <= self.max_unregistered_storage_shims
            && metrics.dual_read_fallbacks <= self.max_dual_read_fallbacks
            && metrics.unregistered_env_fallbacks <= self.max_unregistered_env_fallbacks
            && metrics.unregistered_deprecated_attrs <= self.max_unregistered_deprecated_attrs
            && metrics.undocumented_lint_suppressions <= self.max_undocumented_lint_suppressions
            && metrics.eager_regex_compilations <= self.max_eager_regex_compilations
            && metrics.invalid_interop_annotations <= self.max_invalid_interop_annotations
            && metrics.architecture_isolation_violations
                <= self.max_architecture_isolation_violations
            && metrics.registered_migrator_hits <= self.max_registered_migrator_hits
            && metrics.expired_entries <= self.max_expired_entries
    }
}

/// Ratchet ceiling after architecture purification and Magpie+ strict governance:
/// zero runtime/CLI/env aliases, zero deprecated/storage shims, zero undocumented suppressions,
/// zero eager hot-path regexes, and zero crate/feature isolation breaches.
pub const CURRENT_COMPAT_BUDGET: CompatBudgetCeiling = CompatBudgetCeiling {
    milestone: "v5.0.0-strict-governance",
    max_serde_aliases: 0,
    max_cli_aliases: 0,
    max_unregistered_brand_refs: 0,
    max_unregistered_drive_proxy_keys: 0,
    max_unregistered_storage_shims: 0,
    max_dual_read_fallbacks: 0,
    max_unregistered_env_fallbacks: 0,
    max_unregistered_deprecated_attrs: 0,
    max_undocumented_lint_suppressions: 0,
    max_eager_regex_compilations: 0,
    max_invalid_interop_annotations: 0,
    max_architecture_isolation_violations: 0,
    max_registered_migrator_hits: 0,
    max_expired_entries: 0,
};

/// Single Source of Truth registry for all active temporary compatibility/migration allowances (ratcheted empty at `v0.22.0`).
pub const COMPAT_REGISTRY: &[CompatEntry] = &[];

/// Scheduled hard-removal sunset items enforced fail-closed once `current_ver >= sunset_ver`
/// (3-minor-release horizon: `v2.11.0 -> v2.12.0 -> v2.13.0`, hard purge at `v3.0.0`).
#[derive(Debug, Clone, Copy)]
pub struct ProtocolSunsetSpec {
    pub id: &'static str,
    pub sunset_ver: SemVer3,
    pub pattern: &'static str,
    pub target_replacement: &'static str,
}

pub const PROTOCOL_SUNSET_SCHEDULE: &[ProtocolSunsetSpec] = &[
    ProtocolSunsetSpec {
        id: "SUNSET-MCP-2024-11-05",
        sunset_ver: SemVer3 {
            major: 3,
            minor: 0,
            patch: 0,
        },
        pattern: "\"2024-11-05\"",
        target_replacement: "MCP 2026-07-28 only",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-MCP-2025-03-26",
        sunset_ver: SemVer3 {
            major: 3,
            minor: 0,
            patch: 0,
        },
        pattern: "\"2025-03-26\"",
        target_replacement: "MCP 2026-07-28 only",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-MAGPIE-CSV-COMPAT",
        sunset_ver: SemVer3 {
            major: 3,
            minor: 0,
            patch: 0,
        },
        pattern: "ingest_magpie_csv",
        target_replacement: "UsageCsvAdapterSpec generic CSV ledger engine",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-MCP-2025-06-18",
        sunset_ver: SemVer3 {
            major: 4,
            minor: 0,
            patch: 0,
        },
        pattern: "\"2025-06-18\"",
        target_replacement: "MCP 2026-07-28 only",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-MCP-2025-11-25",
        sunset_ver: SemVer3 {
            major: 4,
            minor: 0,
            patch: 0,
        },
        pattern: "\"2025-11-25\"",
        target_replacement: "MCP 2026-07-28 only",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-LEGACY-V1-ZSTD",
        sunset_ver: SemVer3 {
            major: 4,
            minor: 0,
            patch: 0,
        },
        pattern: "legacy-v1-zstd",
        target_replacement: "MAINTPK3 native flate2 zlib-rs streams",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-GOV-ZEROPTY",
        sunset_ver: SemVer3 {
            major: 4,
            minor: 0,
            patch: 0,
        },
        pattern: "ZeroPty",
        target_replacement: "StrictNonInteractive / AgentSubprocessDenied",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-GOV-PROFILE-V1",
        sunset_ver: SemVer3 {
            major: 4,
            minor: 0,
            patch: 0,
        },
        pattern: "GovernanceKernelProfileV1",
        target_replacement: "SecurityGovernanceProfile",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-MCP-INITIALIZE",
        sunset_ver: SemVer3 {
            major: 5,
            minor: 0,
            patch: 0,
        },
        pattern: "\"initialize\"",
        target_replacement: "MCP 2026-07-28 server/discover",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-MCP-LOGGING-SET-LEVEL",
        sunset_ver: SemVer3 {
            major: 5,
            minor: 0,
            patch: 0,
        },
        pattern: "\"logging/setLevel\"",
        target_replacement: "MCP 2026-07-28 per-request params._meta.logLevel",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-THRESHOLD-M1-HEALTHY-GB",
        sunset_ver: SemVer3 {
            major: 5,
            minor: 0,
            patch: 0,
        },
        pattern: "m1_healthy_gb",
        target_replacement: "system_volume_free_healthy_gib",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-DRIVE-KEY-C-GB",
        sunset_ver: SemVer3 {
            major: 5,
            minor: 0,
            patch: 0,
        },
        pattern: "C_Gb",
        target_replacement: "by_volume_gib",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-DRIVE-KEY-R-GB",
        sunset_ver: SemVer3 {
            major: 5,
            minor: 0,
            patch: 0,
        },
        pattern: "R_Gb",
        target_replacement: "by_volume_gib",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-ARCHIVE-MAINTPK2",
        sunset_ver: SemVer3 {
            major: 5,
            minor: 0,
            patch: 0,
        },
        pattern: "MAINTPK2",
        target_replacement: "MAINTPK3 streaming Zlib archive",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-JARGON-AUTOGC",
        sunset_ver: SemVer3 {
            major: 5,
            minor: 0,
            patch: 0,
        },
        pattern: "AutoGC",
        target_replacement: "storage_reclaim / StorageReclaim",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-JARGON-DISKGC",
        sunset_ver: SemVer3 {
            major: 5,
            minor: 0,
            patch: 0,
        },
        pattern: "DiskGC",
        target_replacement: "storage_reclaim / StorageReclaim",
    },
    ProtocolSunsetSpec {
        id: "SUNSET-JARGON-MEMCACHE",
        sunset_ver: SemVer3 {
            major: 5,
            minor: 0,
            patch: 0,
        },
        pattern: "memcache",
        target_replacement: "memory_file_cache",
    },
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatEntryStatus {
    pub id: &'static str,
    pub category: CompatCategory,
    pub introduced_ver: String,
    pub sunset_ver: String,
    pub max_ttl_minors: u64,
    pub expired: bool,
    pub current_hits: usize,
    pub max_hits: usize,
    pub within_budget: bool,
    pub owner_module: &'static str,
    pub target_replacement: &'static str,
    pub cleanup_procedure: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatViolation {
    pub code: &'static str,
    pub dimension: &'static str,
    pub file: String,
    pub line: usize,
    pub pattern: String,
    pub message: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InteropBoundaryEntry {
    pub file: String,
    pub line: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AllowSuppressionEntry {
    pub file: String,
    pub line: usize,
    pub lint: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatDimensionMetrics {
    pub serde_aliases: usize,
    pub cli_aliases: usize,
    pub unregistered_brand_refs: usize,
    pub unregistered_drive_proxy_keys: usize,
    pub unregistered_storage_shims: usize,
    pub dual_read_fallbacks: usize,
    pub unregistered_env_fallbacks: usize,
    pub unregistered_deprecated_attrs: usize,
    pub undocumented_lint_suppressions: usize,
    pub eager_regex_compilations: usize,
    pub invalid_interop_annotations: usize,
    pub architecture_isolation_violations: usize,
    pub registered_migrator_hits: usize,
    pub expired_entries: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatAuditReport {
    pub ok: bool,
    pub current_version: String,
    pub scanned_files: usize,
    pub scoped_paths_only: bool,
    pub budget: CompatBudgetCeiling,
    pub metrics: CompatDimensionMetrics,
    pub registry: Vec<CompatEntryStatus>,
    pub interop_boundaries: Vec<InteropBoundaryEntry>,
    pub documented_suppressions: Vec<AllowSuppressionEntry>,
    pub violations: Vec<CompatViolation>,
}

pub(super) const UNREGISTERED_DRIVE_PROXY_PATTERNS: &[&str] = &[
    "cFreeGb",
    "rFreeGb",
    "cFreeBeforeGb",
    "cFreeAfterGb",
    "rFreeBeforeGb",
    "rFreeAfterGb",
    "rDriveBreakdownGb",
    "cUsnJournalId",
    "cUsnNext",
    "clashOnline",
    "clash_online",
    "clash_detected",
    "clash=",
    "DEFAULT_USER_CLASH_WARMUP_SEC",
    "c_free_gb",
    "r_free_gb",
    "r_drive_breakdown_gb",
    "c_usn_journal_id",
    "evaluate_r_watermark",
    "resolve_c_usn",
    "auto_prune_r_drive_below_gb",
    "governor_r_yellow_cooldown_hours",
    "governor_c_low_cooldown_hours",
    "DEFAULT_GOV_R_YELLOW_COOLDOWN_H",
    "DEFAULT_GOV_C_LOW_COOLDOWN_H",
    "\"R盘\"",
    "\"[r:]\"",
];

pub(super) const UNREGISTERED_STORAGE_SHIM_PATTERNS: &[&str] = &[
    "legacy_usage_ledger_sqlite",
    "superseded_legacy_ledger",
    "cleanup_superseded_legacy_ledger",
    "LegacyLedgerDuplicate",
    "FILE_EXTRACTION_CACHE_JSON",
    "LEGACY_OUT_SHIMS",
    "LEGACY_HOME_SHIMS",
    "LEGACY_HOME_DIRS",
    "dev_memory_sync",
    "devMemorySync",
    "DevMemorySyncCfg",
    "REL_MEMORY_BRIDGE",
    "REL_OPTIONAL_MEMORY_BRIDGE",
    "audit-only",
    "IDLE_OR_LEGACY_WARM",
    "--json-only",
    "--main-dir",
    "compact_legacy",
];

pub(super) const UNREGISTERED_BRAND_PATTERNS: &[&str] = &[
    "PC-Maintenance",
    "pc-maintenance",
    "PCMaint",
    "pcmaint",
    "PCMAINT",
];

/// Inspect all compatibility layers and enforce `COMPAT_REGISTRY` + `CURRENT_COMPAT_BUDGET` fail-closed.
pub fn evaluate_compat_workspace(
    repo_root: &Path,
    current_ver: SemVer3,
) -> Result<CompatAuditReport> {
    evaluate_compat_workspace_with_spec(
        repo_root,
        current_ver,
        COMPAT_REGISTRY,
        CURRENT_COMPAT_BUDGET,
        None,
    )
}

/// Inspect compatibility layers restricted to a caller-supplied relative path set (e.g. git PR diff).
pub fn evaluate_compat_workspace_for_paths(
    repo_root: &Path,
    current_ver: SemVer3,
    filter_paths: Option<&BTreeSet<String>>,
) -> Result<CompatAuditReport> {
    evaluate_compat_workspace_with_spec(
        repo_root,
        current_ver,
        COMPAT_REGISTRY,
        CURRENT_COMPAT_BUDGET,
        filter_paths,
    )
}

fn evaluate_compat_workspace_with_spec(
    repo_root: &Path,
    current_ver: SemVer3,
    registry_spec: &[CompatEntry],
    budget: CompatBudgetCeiling,
    filter_paths: Option<&BTreeSet<String>>,
) -> Result<CompatAuditReport> {
    if !repo_root.is_dir() {
        return Err(MaintError::InvalidConfig(format!(
            "repository root does not exist: {}",
            repo_root.display()
        )));
    }
    let files = collect_repo_scan_files(repo_root, filter_paths);
    let allowed_brand: BTreeSet<&str> = registry_spec
        .iter()
        .filter(|e| e.category == CompatCategory::LegacyBrand)
        .flat_map(|e| e.allowed_files.iter().copied())
        .collect();
    let allowed_storage: BTreeSet<&str> = registry_spec
        .iter()
        .filter(|e| e.category == CompatCategory::DataStorage)
        .flat_map(|e| e.allowed_files.iter().copied())
        .collect();
    let allowed_schema: BTreeSet<&str> = registry_spec
        .iter()
        .filter(|e| e.category == CompatCategory::SchemaContract)
        .flat_map(|e| e.allowed_files.iter().copied())
        .collect();

    let mut entry_hits: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut metrics = CompatDimensionMetrics::default();
    let mut violations = Vec::new();
    let mut interop_boundaries = Vec::new();
    let mut documented_suppressions = Vec::new();

    let mut accum = ScanAccum {
        current_ver,
        metrics: &mut metrics,
        violations: &mut violations,
        entry_hits: &mut entry_hits,
        interop_boundaries: &mut interop_boundaries,
        documented_suppressions: &mut documented_suppressions,
    };

    for file in &files {
        let rel = normalize_rel_path(repo_root, file);
        // Never self-flag the compat registry / detector source tree itself.
        if rel.starts_with("crates/dev/maint-dev/src/compat") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(file) else {
            continue;
        };
        scan_file_contents(
            &rel,
            &raw,
            registry_spec,
            &allowed_brand,
            &allowed_storage,
            &allowed_schema,
            &mut accum,
        );
    }

    let mut registry = Vec::with_capacity(registry_spec.len());
    for entry in registry_spec {
        let hits = entry_hits.get(entry.id).copied().unwrap_or(0);
        let expired = validate_registry_metadata_and_paths(
            repo_root,
            entry,
            current_ver,
            MAX_COMPAT_TTL_MINORS,
            &mut violations,
            &mut metrics,
            hits,
        );
        let within_budget = hits <= entry.max_hits;
        if !within_budget {
            violations.push(CompatViolation {
                code: "ENTRY_MAX_HITS_EXCEEDED",
                dimension: "EntryBudget",
                file: entry.owner_module.to_owned(),
                line: 1,
                pattern: entry.id.to_owned(),
                message: format!(
                    "Compatibility entry `{}` exceeded max_hits budget ({hits} > {}).",
                    entry.id, entry.max_hits
                ),
                remediation: entry.cleanup_procedure.to_owned(),
            });
        }
        registry.push(CompatEntryStatus {
            id: entry.id,
            category: entry.category,
            introduced_ver: entry.introduced_ver.to_string(),
            sunset_ver: entry.sunset_ver.to_string(),
            max_ttl_minors: entry.max_ttl_minors,
            expired,
            current_hits: hits,
            max_hits: entry.max_hits,
            within_budget,
            owner_module: entry.owner_module,
            target_replacement: entry.target_replacement,
            cleanup_procedure: entry.cleanup_procedure,
        });
    }

    check_global_budget_ceilings(&metrics, &budget, &mut violations);
    if filter_paths.is_none() {
        repo_hygiene::run_whole_repo_hygiene_gates(repo_root, &mut metrics, &mut violations);
    }

    let ok = violations.is_empty() && budget.satisfied_by(&metrics);

    Ok(CompatAuditReport {
        ok,
        current_version: current_ver.to_string(),
        scanned_files: files.len(),
        scoped_paths_only: filter_paths.is_some(),
        budget,
        metrics,
        registry,
        interop_boundaries,
        documented_suppressions,
        violations,
    })
}

/// Render human-readable Markdown governance report suitable for PR comments and CI job summaries.
#[must_use]
pub fn render_compat_markdown(report: &CompatAuditReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let status = if report.ok { "PASS" } else { "FAIL" };
    let _ = writeln!(
        &mut out,
        "### Compat & Architecture Governance ({status}) — `v{}`",
        report.current_version
    );
    let _ = writeln!(
        &mut out,
        "- Scanned files: **{}** (`scoped={}`, milestone `{}`)",
        report.scanned_files, report.scoped_paths_only, report.budget.milestone
    );
    let _ = writeln!(
        &mut out,
        "- Interop boundaries (`INTEROP_EXTERNAL:`): **{}** | Documented suppressions (`ALLOW_REASON:`): **{}** | Violations: **{}**\n",
        report.interop_boundaries.len(),
        report.documented_suppressions.len(),
        report.violations.len()
    );
    let _ = writeln!(
        &mut out,
        "| Dimension | Hits | Ceiling |\n| :--- | ---: | ---: |"
    );
    let m = &report.metrics;
    let b = &report.budget;
    for (name, val, ceil) in [
        ("serde_aliases", m.serde_aliases, b.max_serde_aliases),
        ("cli_aliases", m.cli_aliases, b.max_cli_aliases),
        (
            "unregistered_brand_refs",
            m.unregistered_brand_refs,
            b.max_unregistered_brand_refs,
        ),
        (
            "unregistered_drive_proxy_keys",
            m.unregistered_drive_proxy_keys,
            b.max_unregistered_drive_proxy_keys,
        ),
        (
            "unregistered_storage_shims",
            m.unregistered_storage_shims,
            b.max_unregistered_storage_shims,
        ),
        (
            "dual_read_fallbacks",
            m.dual_read_fallbacks,
            b.max_dual_read_fallbacks,
        ),
        (
            "unregistered_env_fallbacks",
            m.unregistered_env_fallbacks,
            b.max_unregistered_env_fallbacks,
        ),
        (
            "unregistered_deprecated_attrs",
            m.unregistered_deprecated_attrs,
            b.max_unregistered_deprecated_attrs,
        ),
        (
            "undocumented_lint_suppressions",
            m.undocumented_lint_suppressions,
            b.max_undocumented_lint_suppressions,
        ),
        (
            "eager_regex_compilations",
            m.eager_regex_compilations,
            b.max_eager_regex_compilations,
        ),
        (
            "invalid_interop_annotations",
            m.invalid_interop_annotations,
            b.max_invalid_interop_annotations,
        ),
        (
            "architecture_isolation_violations",
            m.architecture_isolation_violations,
            b.max_architecture_isolation_violations,
        ),
        (
            "registered_migrator_hits",
            m.registered_migrator_hits,
            b.max_registered_migrator_hits,
        ),
        ("expired_entries", m.expired_entries, b.max_expired_entries),
    ] {
        let _ = writeln!(&mut out, "| `{name}` | {val} | {ceil} |");
    }
    if !report.violations.is_empty() {
        let _ = writeln!(&mut out, "\n#### Violations");
        for v in report.violations.iter().take(40) {
            let _ = writeln!(
                &mut out,
                "- `{}` (`{}` `{}:{}`): {} — *Fix*: {}",
                v.code, v.dimension, v.file, v.line, v.message, v.remediation
            );
        }
    }
    if !report.interop_boundaries.is_empty() {
        let _ = writeln!(&mut out, "\n#### Verified `INTEROP_EXTERNAL` Inventory");
        for e in &report.interop_boundaries {
            let _ = writeln!(&mut out, "- `{}:{}` — {}", e.file, e.line, e.reason);
        }
    }
    if !report.documented_suppressions.is_empty() {
        let _ = writeln!(&mut out, "\n#### Documented `ALLOW_REASON` Suppressions");
        for s in &report.documented_suppressions {
            let _ = writeln!(
                &mut out,
                "- `{}:{}` (`#[allow({})]`) — {}",
                s.file, s.line, s.lint, s.reason
            );
        }
    }
    out
}

/// Emit SARIF 2.1.0 diagnostics so reviewdog and GitHub Code Scanning annotate exact PR lines.
#[must_use]
pub fn render_compat_sarif(report: &CompatAuditReport) -> serde_json::Value {
    let mut msg_bufs: Vec<String> = Vec::with_capacity(report.violations.len());
    let mut descs: Vec<String> = Vec::with_capacity(report.violations.len());
    for v in &report.violations {
        msg_bufs.push(format!("{} Remediation: {}", v.message, v.remediation));
        descs.push(format!("Compat / Governance violation: {}", v.code));
    }
    let items: Vec<crate::sarif::SarifResultItem<'_>> = report
        .violations
        .iter()
        .enumerate()
        .map(|(idx, v)| crate::sarif::SarifResultItem {
            rule_id: v.code,
            level: "error",
            message: &msg_bufs[idx],
            file: &v.file,
            line: v.line,
            rule_meta: Some(crate::sarif::SarifRuleMeta {
                id: v.code,
                name: v.dimension,
                short_description: &descs[idx],
                help_text: &v.remediation,
            }),
        })
        .collect();
    crate::sarif::build_sarif_2_1_0("maint-compat-gate", &report.current_version, &items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compat_gate_rejects_unregistered_aliases_suppressions_regexes_and_isolation_breaches() {
        let sb = tempfile::tempdir().ok();
        assert!(sb.is_some());
        let Some(sb) = sb else {
            return;
        };
        let src_dir = sb
            .path()
            .join("crates")
            .join("domain")
            .join("maint-dummy")
            .join("src");
        let core_dir = sb
            .path()
            .join("crates")
            .join("domain")
            .join("maint-core")
            .join("src");
        let user_dir = sb
            .path()
            .join("crates")
            .join("apps")
            .join("maintd-user")
            .join("src");
        assert!(fs::create_dir_all(&src_dir).is_ok());
        assert!(fs::create_dir_all(&core_dir).is_ok());
        assert!(fs::create_dir_all(&user_dir).is_ok());

        let bad_rs = src_dir.join("lib.rs");
        assert!(
            fs::write(
                &bad_rs,
                r#"
#[derive(serde::Deserialize)]
struct Bad {
    #[cfg_attr(feature = "serde", serde(
        alias = "oldName"
    ))]
    old_name: String,
    #[serde(rename = "cFreeGb")]
    sys_free: f64,
}
#[derive(clap::Parser)]
struct BadCli {
    #[arg(long = "home", alias = "main-dir")]
    home: Option<String>,
}
#[deprecated(note = "never ends")]
pub fn old_api() {}
#[inline] #[allow(clippy::expect_used, clippy::manual_let_else)]
fn bad_allow(x: Option<i32>) -> i32 {
    x.unwrap()
}
#[allow(clippy::too_many_arguments)]
fn bad_many_args(_a: i32, _b: i32, _c: i32, _d: i32, _e: i32, _f: i32, _g: i32, _h: i32) {}
#[expect(
    clippy::redundant_clone
)]
fn bad_expect(s: &String) -> String {
    s.clone()
}
#[cfg(debug_assertions)]
fn bad_debug_only() {}
#[cfg(any(test, feature = "dev-ops"))]
fn bad_any_test() {
    dbg!(42);
}
fn bad_eager_regex(s: &str) -> bool {
    let rx = regex::Regex::new("^foo").ok();
    rx.is_some_and(|r| r.is_match(s))
}
fn bad_env() -> Option<String> {
    std::env::var("MAINT_NEW").or_else(|_| std::env::var("PCMAINT_OLD")).ok()
}
fn bad_json(v: &serde_json::Value) -> Option<&str> {
    v.get("newKey").or_else(|| v.get("oldKey")).and_then(|x| x.as_str())
}
fn bad_interop(v: &serde_json::Value) -> Option<&str> {
    // INTEROP_EXTERNAL: temp bypass for long reason check
    v.get("a").or_else(|| v.get("b")).and_then(|x| x.as_str())
}
fn ok_external_json(v: &serde_json::Value) -> Option<&str> {
    // INTEROP_EXTERNAL: external GeoIP format variance across upstream APIs
    v.get("query").or_else(|| v.get("ip")).and_then(|x| x.as_str())
}
const OLD_DIR: &str = r"%LOCALAPPDATA%\PC-Maintenance";
"#,
            )
            .is_ok()
        );

        assert!(fs::write(
            sb.path()
                .join("crates")
                .join("domain")
                .join("maint-core")
                .join("Cargo.toml"),
            "[package]\nname = \"maint-core\"\n[features]\ndefault = [\n  \"testing\"\n]\n[dependencies]\nwindows-sys = \"0.61\"\n",
        )
        .is_ok());
        let observe_dir = sb
            .path()
            .join("crates")
            .join("engine")
            .join("maint-observe");
        assert!(fs::create_dir_all(&observe_dir).is_ok());
        assert!(fs::write(
            observe_dir.join("Cargo.toml"),
            "[package]\nname = \"maint-observe\"\nversion.workspace = true\nedition.workspace = true\nrust-version.workspace = true\n[lints]\nworkspace = true\n[dependencies]\nrusqlite = { workspace = true }\n",
        )
        .is_ok());
        assert!(
            fs::write(
                sb.path()
                    .join("crates")
                    .join("apps")
                    .join("maintd-user")
                    .join("Cargo.toml"),
                "[dependencies]\nrusqlite = \"0.43\"\n",
            )
            .is_ok()
        );
        assert!(
            fs::write(
                user_dir.join("main.rs"),
                "fn spawn() { let _ = std::process::Command::new(\"cmd\"); }\n",
            )
            .is_ok()
        );

        let rep = evaluate_compat_workspace(sb.path(), SemVer3::new(1, 2, 0));
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            assert_eq!(r.metrics.serde_aliases, 1);
            assert_eq!(r.metrics.cli_aliases, 1);
            assert_eq!(r.metrics.dual_read_fallbacks, 2);
            assert!(r.metrics.unregistered_brand_refs >= 1);
            assert_eq!(r.metrics.unregistered_drive_proxy_keys, 1);
            assert_eq!(r.metrics.unregistered_deprecated_attrs, 1);
            assert_eq!(r.metrics.undocumented_lint_suppressions, 4);
            assert_eq!(r.metrics.eager_regex_compilations, 1);
            assert_eq!(r.metrics.invalid_interop_annotations, 1);
            assert!(r.metrics.unregistered_env_fallbacks >= 2);
            assert!(r.metrics.architecture_isolation_violations >= 9);
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "TRANSITIVE_OPTIONAL_DEP_PROMOTED")
            );
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "FORBIDDEN_DEBUG_ONLY_CODE")
            );
            assert!(r.violations.iter().any(|v| v.code == "FORBIDDEN_DBG_MACRO"));
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "MISSING_WORKSPACE_LINTS_INHERITANCE")
            );
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "DEFAULT_FEATURE_LEAK")
            );
            assert_eq!(r.interop_boundaries.len(), 1);
            let sarif = render_compat_sarif(&r);
            assert_eq!(sarif["version"], "2.1.0");
            assert!(
                !sarif["runs"][0]["results"]
                    .as_array()
                    .is_none_or(Vec::is_empty)
            );
            let md = render_compat_markdown(&r);
            assert!(md.contains("FAIL"));
            assert!(md.contains("UNBOUNDED_LITERAL_REGEX_NEW"));
        }
    }

    #[test]
    fn compat_gate_enforces_ttl_cap_stale_and_dangling_registry_entries() {
        let sb = tempfile::tempdir().ok();
        assert!(sb.is_some());
        let Some(sb) = sb else {
            return;
        };
        let mig_dir = sb.path().join("crates").join("maint-ops").join("src");
        assert!(fs::create_dir_all(&mig_dir).is_ok());
        assert!(fs::write(
            mig_dir.join("legacy_sample.rs"),
            "// ALLOW_REASON: compile-time constant regex validated by unit test.\n#[allow(clippy::expect_used)]\nfn helper() {}\n",
        )
        .is_ok());

        let synthetic_registry = [
            CompatEntry {
                id: "COMPAT-TEST-EXPIRED-ZERO-HITS",
                category: CompatCategory::LegacyBrand,
                introduced_ver: SemVer3::new(1, 0, 0),
                max_ttl_minors: 2,
                sunset_ver: SemVer3::new(1, 2, 0),
                owner_module: "crates/maint-ops/src/legacy_sample.rs",
                target_replacement: "%LOCALAPPDATA%\\Maint",
                cleanup_procedure: "Delete empty retired entry.",
                allowed_files: &["crates/maint-ops/src/legacy_sample.rs"],
                patterns: &["PC-Maintenance"],
                max_hits: 8,
            },
            CompatEntry {
                id: "COMPAT-TEST-TTL-AND-DANGLING",
                category: CompatCategory::ConfigAlias,
                introduced_ver: SemVer3::new(1, 1, 0),
                max_ttl_minors: 5,
                sunset_ver: SemVer3::new(1, 6, 0),
                owner_module: "crates/maint-cli/src/missing.rs",
                target_replacement: "none",
                cleanup_procedure: "Fix metadata.",
                allowed_files: &["crates/maint-cli/src/missing.rs"],
                patterns: &["unused"],
                max_hits: 1,
            },
        ];
        assert_ne!(
            CompatCategory::SystemObject,
            CompatCategory::ReleaseArtifact
        );

        let rep = evaluate_compat_workspace_with_spec(
            sb.path(),
            SemVer3::new(1, 2, 0),
            &synthetic_registry,
            CURRENT_COMPAT_BUDGET,
            None,
        );
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            assert_eq!(r.documented_suppressions.len(), 1);
            assert_eq!(r.metrics.undocumented_lint_suppressions, 0);
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "STALE_COMPAT_REGISTRY_ENTRY")
            );
            assert!(r.violations.iter().any(|v| v.code == "TTL_CAP_EXCEEDED"));
            assert!(
                r.violations
                    .iter()
                    .any(|v| v.code == "DANGLING_COMPAT_PATH")
            );
        }
    }

    #[test]
    fn live_workspace_satisfies_strict_compat_and_isolation_gates() {
        let Some(repo_root) =
            maint_core::find_repo_root_near(Path::new(env!("CARGO_MANIFEST_DIR")))
        else {
            return;
        };
        let Ok(ver) = SemVer3::parse_strict(env!("CARGO_PKG_VERSION")) else {
            return;
        };
        let rep = evaluate_compat_workspace(&repo_root, ver);
        assert!(rep.is_ok(), "compat evaluation error: {:?}", rep.err());
        if let Ok(r) = rep {
            assert!(
                r.ok,
                "live workspace compat/isolation gate failed:\n{}",
                render_compat_markdown(&r)
            );
            assert!(r.scanned_files >= 250);
            assert_eq!(r.metrics.architecture_isolation_violations, 0);
            assert_eq!(r.metrics.eager_regex_compilations, 0);
            assert_eq!(r.metrics.undocumented_lint_suppressions, 0);
            assert_eq!(r.metrics.invalid_interop_annotations, 0);
        }
    }

    #[test]
    fn collect_repo_scan_files_skips_ignored_artifact_dirs() {
        let sb = tempfile::tempdir().ok();
        let Some(sb) = sb else {
            return;
        };
        let keep = sb.path().join("crates").join("maint-x").join("src");
        let skip_cov = sb.path().join("crates").join("maint-x").join("coverage");
        let skip_mut = sb.path().join("scripts").join("mutants.out.tmp");
        assert!(fs::create_dir_all(&keep).is_ok());
        assert!(fs::create_dir_all(&skip_cov).is_ok());
        assert!(fs::create_dir_all(&skip_mut).is_ok());
        assert!(fs::write(keep.join("lib.rs"), "pub fn ok() {}\n").is_ok());
        assert!(fs::write(skip_cov.join("bad.rs"), "pub fn bad() {}\n").is_ok());
        assert!(fs::write(skip_mut.join("bad.ps1"), "Write-Output 1\n").is_ok());
        assert!(fs::write(sb.path().join(".gitignore"), "target/\n").is_ok());

        let files = collect_repo_scan_files(sb.path(), None);
        let rels: Vec<String> = files
            .iter()
            .map(|p| normalize_rel_path(sb.path(), p))
            .collect();
        assert!(rels.iter().any(|r| r == "crates/maint-x/src/lib.rs"));
        assert!(rels.iter().any(|r| r == ".gitignore"));
        assert!(!rels.iter().any(|r| r.contains("coverage")));
        assert!(!rels.iter().any(|r| r.contains("mutants.out")));
    }

    #[test]
    fn compat_gate_enforces_6_tier_dag_isolation_and_structure_hygiene() {
        let sb = tempfile::tempdir().ok();
        let Some(sb) = sb else {
            return;
        };
        let core_src = sb
            .path()
            .join("crates")
            .join("core")
            .join("maint-primitives")
            .join("src");
        let bad_tier = sb.path().join("crates").join("legacy-crate").join("src");
        assert!(fs::create_dir_all(&core_src).is_ok());
        assert!(fs::create_dir_all(&bad_tier).is_ok());
        assert!(
            fs::write(
                sb.path().join("Cargo.toml"),
                "[workspace]\nmembers = [\n    \"crates/core/maint-primitives\",\n]\n",
            )
            .is_ok()
        );
        assert!(
            fs::write(
                sb.path().join("crates").join("core").join("maint-primitives").join("Cargo.toml"),
                "[package]\nname = \"maint-primitives\"\nversion.workspace = true\nedition.workspace = true\nrust-version.workspace = true\n[lints]\nworkspace = true\n[dependencies]\nmaint-ring0-abi = { workspace = true }\n",
            )
            .is_ok()
        );
        assert!(
            fs::write(
                core_src.join("common.rs"),
                "pub fn bad() -> &'static str { \"AutoGC\" }\n"
            )
            .is_ok()
        );
        assert!(fs::write(core_src.join("helper.sh"), "#!/bin/sh\n").is_ok());
        assert!(
            fs::write(
                sb.path().join("README.md"),
                "# Maint\nNever expose Ring0 or pc-maintenance-rs.\n"
            )
            .is_ok()
        );

        let rep = evaluate_compat_workspace(sb.path(), SemVer3::new(5, 0, 0));
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            for expected in [
                "INVALID_CRATE_TIER_DIR",
                "EXPERIMENTAL_RING0_EXPOSED",
                "EXPERIMENTAL_RING0_DOC_EXPOSURE",
                "VAGUE_MODULE_OR_FILE",
                "NON_RUST_ASSET_IN_SRC",
                "UNREGISTERED_LEGACY_BRAND",
                "PROTOCOL_SUNSET_EXPIRED",
            ] {
                assert!(
                    r.violations.iter().any(|v| v.code == expected),
                    "expected violation {expected}, got: {:?}",
                    r.violations
                );
            }
        }
    }
}
