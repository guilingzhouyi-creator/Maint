//! Compatibility Lifecycle & Maximum-Threshold Sunset Gate (`Maint` Engineering Governance).
//!
//! Prevents unbounded accumulation of legacy aliases, dual-read storage fallbacks,
//! machine/vendor-coupled schema keys, and retired brand identifiers by enforcing:
//! 1. Explicit SSOT registration (`COMPAT_REGISTRY`) with bounded hit counts and hard `sunset_ver` TTLs.
//! 2. Monotonic budget ceilings (`CURRENT_COMPAT_BUDGET`) that fail-closed when exceeded.
//! 3. Zero tolerance for unregistered drift across all workspace crates (migrator retired).

use crate::error::{MaintError, Result};
use crate::version::SemVer3;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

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
    pub max_registered_migrator_hits: usize,
    pub max_expired_entries: usize,
}

impl CompatBudgetCeiling {
    #[must_use]
    pub const fn satisfied_by(&self, metrics: &CompatDimensionMetrics) -> bool {
        metrics.serde_aliases <= self.max_serde_aliases
            && metrics.cli_aliases <= self.max_cli_aliases
            && metrics.unregistered_brand_refs <= self.max_unregistered_brand_refs
            && metrics.unregistered_drive_proxy_keys <= self.max_unregistered_drive_proxy_keys
            && metrics.unregistered_storage_shims <= self.max_unregistered_storage_shims
            && metrics.dual_read_fallbacks <= self.max_dual_read_fallbacks
            && metrics.registered_migrator_hits <= self.max_registered_migrator_hits
            && metrics.expired_entries <= self.max_expired_entries
    }
}

/// Ratchet ceiling after architecture purification:
/// zero runtime aliases, zero CLI aliases, zero dual-read fallbacks, zero unregistered brand/drive/storage shims, and zero migration bridges.
pub const CURRENT_COMPAT_BUDGET: CompatBudgetCeiling = CompatBudgetCeiling {
    milestone: "v1.0.0-clean-contract",
    max_serde_aliases: 0,
    max_cli_aliases: 0,
    max_unregistered_brand_refs: 0,
    max_unregistered_drive_proxy_keys: 0,
    max_unregistered_storage_shims: 0,
    max_dual_read_fallbacks: 0,
    max_registered_migrator_hits: 0,
    max_expired_entries: 0,
};

/// Single Source of Truth registry for all active temporary compatibility/migration allowances (ratcheted empty at `v0.22.0`).
pub const COMPAT_REGISTRY: &[CompatEntry] = &[];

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
pub struct CompatDimensionMetrics {
    pub serde_aliases: usize,
    pub cli_aliases: usize,
    pub unregistered_brand_refs: usize,
    pub unregistered_drive_proxy_keys: usize,
    pub unregistered_storage_shims: usize,
    pub dual_read_fallbacks: usize,
    pub registered_migrator_hits: usize,
    pub expired_entries: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatAuditReport {
    pub ok: bool,
    pub current_version: String,
    pub scanned_files: usize,
    pub budget: CompatBudgetCeiling,
    pub metrics: CompatDimensionMetrics,
    pub registry: Vec<CompatEntryStatus>,
    pub violations: Vec<CompatViolation>,
}

const UNREGISTERED_DRIVE_PROXY_PATTERNS: &[&str] = &[
    "cFreeGb",
    "rFreeGb",
    "cFreeBeforeGb",
    "cFreeAfterGb",
    "rFreeBeforeGb",
    "rFreeAfterGb",
    "rDriveBreakdownGb",
    "cUsnJournalId",
    "cUsnNext",
    "rUsnJournalId",
    "rUsnNext",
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

const UNREGISTERED_STORAGE_SHIM_PATTERNS: &[&str] = &[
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

const UNREGISTERED_BRAND_PATTERNS: &[&str] = &[
    "PC-Maintenance",
    "pc-maintenance",
    "PCMaint",
    "pcmaint",
    "PCMAINT",
];

const ALLOWED_PROXYPAIR_PRESET_FILES: &[&str] = &[
    "crates/maint-core/src/config/catalog/constants.rs",
    "crates/maint-core/src/config/policy/network_profile_cfg.rs",
];

const EXTRA_SCAN_EXTENSIONS: &[&str] = &["rs", "yml", "yaml"];

fn collect_repo_scan_files(repo_root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = Vec::new();
    let crates_dir = repo_root.join("crates");
    if crates_dir.is_dir() {
        stack.push(crates_dir);
    }
    let wf_dir = repo_root.join(".github").join("workflows");
    if wf_dir.is_dir() {
        stack.push(wf_dir);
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
    for root_cfg in [".mcp.json", ".mcp.json.example"] {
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
                if !matches!(name, "target" | ".git") {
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
    out
}

fn normalize_rel_path(repo_root: &Path, file: &Path) -> String {
    file.strip_prefix(repo_root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

fn contains_legacy_brand_without_repo_slug(line: &str, pat: &str) -> bool {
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
    )
}

fn evaluate_compat_workspace_with_spec(
    repo_root: &Path,
    current_ver: SemVer3,
    registry_spec: &[CompatEntry],
    budget: CompatBudgetCeiling,
) -> Result<CompatAuditReport> {
    if !repo_root.is_dir() {
        return Err(MaintError::InvalidConfig(format!(
            "repository root does not exist: {}",
            repo_root.display()
        )));
    }
    let files = collect_repo_scan_files(repo_root);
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
    let mut metrics = CompatDimensionMetrics {
        serde_aliases: 0,
        cli_aliases: 0,
        unregistered_brand_refs: 0,
        unregistered_drive_proxy_keys: 0,
        unregistered_storage_shims: 0,
        dual_read_fallbacks: 0,
        registered_migrator_hits: 0,
        expired_entries: 0,
    };
    let mut violations = Vec::new();

    for file in &files {
        let rel = normalize_rel_path(repo_root, file);
        // Never self-flag the registry / detector source file itself.
        if rel == "crates/maint-core/src/compat.rs" {
            continue;
        }
        let Ok(raw) = fs::read_to_string(file) else {
            continue;
        };
        let is_rs = rel.ends_with(".rs");
        let lines: Vec<&str> = raw.lines().collect();
        let mut serde_attr_depth = 0isize;
        let mut cli_attr_depth = 0isize;

        for (idx, line) in lines.iter().copied().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            let is_comment = trimmed.starts_with("//");

            if is_rs && !is_comment {
                // T1: multi-line #[serde(..., alias = ...)] attributes.
                if serde_attr_depth > 0 || trimmed.contains("#[serde(") {
                    serde_attr_depth += paren_delta(trimmed);
                    if line_has_alias_key(trimmed) {
                        metrics.serde_aliases += 1;
                        violations.push(CompatViolation {
                            code: "SERDE_ALIAS_BUDGET_EXCEEDED",
                            dimension: "ConfigAlias",
                            file: rel.clone(),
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
                    || trimmed.contains("#[arg(")
                    || trimmed.contains("#[command(")
                {
                    cli_attr_depth += paren_delta(trimmed);
                    if line_has_alias_key(trimmed) {
                        metrics.cli_aliases += 1;
                        violations.push(CompatViolation {
                            code: "CLI_ALIAS_BUDGET_EXCEEDED",
                            dimension: "CliAlias",
                            file: rel.clone(),
                            line: line_no,
                            pattern: "arg/command alias".to_owned(),
                            message: "CLI flag/command alias violates zero-compat baseline.".to_owned(),
                            remediation: "Use the canonical CLI flag name directly without alias/visible_alias.".to_owned(),
                        });
                    }
                    if cli_attr_depth < 0 {
                        cli_attr_depth = 0;
                    }
                }

                // T6b: JSON `.or_else(|| v.get("...") / val_*(...))` dual-read fallbacks without explicit external-interop tag.
                if line_has_json_dual_read_fallback(trimmed) {
                    let lo = idx.saturating_sub(4);
                    let tagged_external = lines[lo..=idx]
                        .iter()
                        .any(|l| l.contains("INTEROP_EXTERNAL:"));
                    if !tagged_external {
                        metrics.dual_read_fallbacks += 1;
                        violations.push(CompatViolation {
                            code: "UNREGISTERED_DUAL_READ_FALLBACK",
                            dimension: "DataStorage",
                            file: rel.clone(),
                            line: line_no,
                            pattern: ".or_else(|| json_key)".to_owned(),
                            message: "Unannotated JSON dual-read fallback key found outside INTEROP_EXTERNAL boundary.".to_owned(),
                            remediation: "Use canonical single schema key, or document `// INTEROP_EXTERNAL: <reason>` if parsing an external vendor schema.".to_owned(),
                        });
                    }
                }
            }

            // Track hits for registered registry entries on their allowed files.
            for entry in registry_spec {
                if entry.allowed_files.contains(&rel.as_str()) {
                    for pat in entry.patterns {
                        if (*pat == "pc-maintenance" || *pat == "PC-Maintenance")
                            && !contains_legacy_brand_without_repo_slug(line, pat)
                        {
                            continue;
                        }
                        if line.contains(pat) {
                            *entry_hits.entry(entry.id).or_insert(0) += 1;
                            metrics.registered_migrator_hits += 1;
                            break;
                        }
                    }
                }
            }

            // T2: Unregistered legacy brand strings outside authorized migrator.
            if !allowed_brand.contains(rel.as_str()) {
                for pat in UNREGISTERED_BRAND_PATTERNS {
                    if contains_legacy_brand_without_repo_slug(line, pat) {
                        metrics.unregistered_brand_refs += 1;
                        violations.push(CompatViolation {
                            code: "UNREGISTERED_LEGACY_BRAND",
                            dimension: "LegacyBrand",
                            file: rel.clone(),
                            line: line_no,
                            pattern: (*pat).to_owned(),
                            message: format!("Legacy brand pattern `{pat}` found outside registered migration boundary."),
                            remediation: "Replace with unified `Maint` identifier/path or register a time-boxed migration rule.".to_owned(),
                        });
                        break;
                    }
                }
            }

            // T3: Unregistered drive/proxy legacy schema keys outside authorized migrator.
            if !allowed_schema.contains(rel.as_str()) {
                for pat in UNREGISTERED_DRIVE_PROXY_PATTERNS {
                    if line.contains(pat) {
                        metrics.unregistered_drive_proxy_keys += 1;
                        violations.push(CompatViolation {
                            code: "UNREGISTERED_DRIVE_PROXY_KEY",
                            dimension: "SchemaContract",
                            file: rel.clone(),
                            line: line_no,
                            pattern: (*pat).to_owned(),
                            message: format!("Deprecated host-specific drive/proxy key `{pat}` detected outside migrator."),
                            remediation: "Use generic `systemDrive` / `devDrive` / `volumes` / `perVolumeUsn` / `proxyOnline` schema.".to_owned(),
                        });
                        break;
                    }
                }
            }

            // T4: Unregistered runtime dual-read storage shims outside authorized migrator.
            if !allowed_storage.contains(rel.as_str()) {
                for pat in UNREGISTERED_STORAGE_SHIM_PATTERNS {
                    if line.contains(pat) {
                        metrics.unregistered_storage_shims += 1;
                        violations.push(CompatViolation {
                            code: "UNREGISTERED_STORAGE_SHIM",
                            dimension: "DataStorage",
                            file: rel.clone(),
                            line: line_no,
                            pattern: (*pat).to_owned(),
                            message: format!("Retired runtime dual-read storage helper `{pat}` found in workspace."),
                            remediation: "Remove retired storage helper and use canonical v2 schema directly.".to_owned(),
                        });
                        break;
                    }
                }
            }
            // T5: Unregistered vendor ProxyPair literals outside explicit preset/catalog/migrator.
            if !ALLOWED_PROXYPAIR_PRESET_FILES.contains(&rel.as_str())
                && line.contains("AntigravityProxyPair")
            {
                metrics.unregistered_drive_proxy_keys += 1;
                violations.push(CompatViolation {
                    code: "UNREGISTERED_VENDOR_PROXYPAIR",
                    dimension: "SchemaContract",
                    file: rel.clone(),
                    line: line_no,
                    pattern: "AntigravityProxyPair".to_owned(),
                    message: "Vendor-specific `AntigravityProxyPair` path/mutex literal found outside authorized preset or catalog.".to_owned(),
                    remediation: "Use `ProxySetupPaths` / `Policy::resolved_proxy_setup_dir()` / `DEFAULT_NETWORK_ROOT` instead.".to_owned(),
                });
            }
        }
    }

    let mut registry = Vec::with_capacity(registry_spec.len());
    for entry in registry_spec {
        let hits = entry_hits.get(entry.id).copied().unwrap_or(0);
        let expired = current_ver >= entry.sunset_ver && hits > 0;
        if expired {
            metrics.expired_entries += 1;
            violations.push(CompatViolation {
                code: "EXPIRED_COMPAT_SUNSET",
                dimension: "TTL",
                file: entry.owner_module.to_owned(),
                line: 1,
                pattern: entry.id.to_owned(),
                message: format!(
                    "Compatibility entry `{}` reached sunset version v{} while still present ({hits} hits).",
                    entry.id, entry.sunset_ver
                ),
                remediation: entry.cleanup_procedure.to_owned(),
            });
        }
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

    if metrics.registered_migrator_hits > budget.max_registered_migrator_hits {
        violations.push(CompatViolation {
            code: "GLOBAL_MIGRATOR_BUDGET_EXCEEDED",
            dimension: "GlobalBudget",
            file: "crates/maint-core/src/compat.rs".to_owned(),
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

    let ok = violations.is_empty() && budget.satisfied_by(&metrics);

    Ok(CompatAuditReport {
        ok,
        current_version: current_ver.to_string(),
        scanned_files: files.len(),
        budget,
        metrics,
        registry,
        violations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::TempSandboxDir;

    #[test]
    fn compat_gate_rejects_unregistered_alias_and_legacy_brand_fail_closed() {
        let sb = TempSandboxDir::create("maint_compat_neg").ok();
        assert!(sb.is_some());
        let Some(sb) = sb else {
            return;
        };
        let src_dir = sb.path().join("crates").join("maint-dummy").join("src");
        assert!(fs::create_dir_all(&src_dir).is_ok());
        let bad_rs = src_dir.join("lib.rs");
        assert!(fs::write(
            &bad_rs,
            r#"
#[derive(serde::Deserialize)]
struct Bad {
    #[serde(
        alias = "oldName"
    )]
    old_name: String,
    #[serde(rename = "cFreeGb")]
    sys_free: f64,
}
#[derive(clap::Parser)]
struct BadCli {
    #[arg(long = "home", alias = "main-dir")]
    home: Option<String>,
}
fn bad_json(v: &serde_json::Value) -> Option<&str> {
    v.get("newKey").or_else(|| v.get("oldKey")).and_then(|x| x.as_str())
}
fn ok_external_json(v: &serde_json::Value) -> Option<&str> {
    // INTEROP_EXTERNAL: external GeoIP format variance
    v.get("query").or_else(|| v.get("ip")).and_then(|x| x.as_str())
}
const OLD_DIR: &str = r"%LOCALAPPDATA%\PC-Maintenance";
"#,
        )
        .is_ok());

        let rep = evaluate_compat_workspace(sb.path(), SemVer3::new(0, 20, 0));
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(!r.ok);
            assert_eq!(r.metrics.serde_aliases, 1);
            assert_eq!(r.metrics.cli_aliases, 1);
            assert_eq!(r.metrics.dual_read_fallbacks, 1);
            assert_eq!(r.metrics.unregistered_brand_refs, 1);
            assert_eq!(r.metrics.unregistered_drive_proxy_keys, 1);
            assert!(r
                .violations
                .iter()
                .any(|v| v.code == "SERDE_ALIAS_BUDGET_EXCEEDED"));
            assert!(r
                .violations
                .iter()
                .any(|v| v.code == "CLI_ALIAS_BUDGET_EXCEEDED"));
            assert!(r
                .violations
                .iter()
                .any(|v| v.code == "UNREGISTERED_DUAL_READ_FALLBACK"));
            assert!(r
                .violations
                .iter()
                .any(|v| v.code == "UNREGISTERED_LEGACY_BRAND"));
            assert!(r
                .violations
                .iter()
                .any(|v| v.code == "UNREGISTERED_DRIVE_PROXY_KEY"));
        }
    }

    #[test]
    fn compat_gate_rejects_expired_registry_entry_and_permits_repo_slug() {
        let sb = TempSandboxDir::create("maint_compat_exp").ok();
        assert!(sb.is_some());
        let Some(sb) = sb else {
            return;
        };
        let mig_dir = sb.path().join("crates").join("maint-cli").join("src");
        assert!(fs::create_dir_all(&mig_dir).is_ok());
        assert!(fs::write(
            mig_dir.join("ops_migrate.rs"),
            "const SRC: &str = r\"%LOCALAPPDATA%\\PC-Maintenance\";\n"
        )
        .is_ok());
        // Repository slug `pc-maintenance-rs` in other crates is allowed.
        let core_dir = sb.path().join("crates").join("maint-core").join("src");
        assert!(fs::create_dir_all(&core_dir).is_ok());
        assert!(fs::write(
            core_dir.join("slug.rs"),
            "const REPO: &str = \"R:\\\\CODE\\\\pc-maintenance-rs\";\n"
        )
        .is_ok());

        let synthetic_registry = [CompatEntry {
            id: "COMPAT-TEST-SUNSET",
            category: CompatCategory::LegacyBrand,
            introduced_ver: SemVer3::new(0, 19, 0),
            max_ttl_minors: 3,
            sunset_ver: SemVer3::new(0, 22, 0),
            owner_module: "crates/maint-cli/src/ops_migrate.rs",
            target_replacement: "%LOCALAPPDATA%\\Maint",
            cleanup_procedure: "Remove test fixture constant.",
            allowed_files: &["crates/maint-cli/src/ops_migrate.rs"],
            patterns: &["PC-Maintenance"],
            max_hits: 8,
        }];

        let synthetic_budget = CompatBudgetCeiling {
            max_registered_migrator_hits: 8,
            ..CURRENT_COMPAT_BUDGET
        };

        // Before sunset (v0.20.0): PASS
        let rep_ok = evaluate_compat_workspace_with_spec(
            sb.path(),
            SemVer3::new(0, 20, 0),
            &synthetic_registry,
            synthetic_budget,
        );
        assert!(rep_ok.as_ref().is_ok_and(|r| r.ok));

        // At sunset (v0.22.0) while legacy constants remain: FAIL (expired)
        let rep_exp = evaluate_compat_workspace_with_spec(
            sb.path(),
            SemVer3::new(0, 22, 0),
            &synthetic_registry,
            synthetic_budget,
        );
        assert!(rep_exp
            .as_ref()
            .is_ok_and(|r| !r.ok && r.metrics.expired_entries >= 1));
    }
}
