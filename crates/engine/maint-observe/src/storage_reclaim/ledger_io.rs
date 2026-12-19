//! Pure read-only storage reclaim ledger reader, volume key extraction, and config-driven category classifier.

use super::types::ReclaimLedgerEvent;
use std::path::{Path, PathBuf};

#[must_use]
pub fn reclaim_ledger_path(out_dir: &Path) -> PathBuf {
    maint_core::OutPaths::new(out_dir).gc_ledger()
}

/// Derive normalized volume identifier from a path or explicit `X:\` / `[X:]` / POSIX mount hint.
#[must_use]
pub fn volume_key(path: &str, hint: &str) -> String {
    for raw in [path, hint] {
        let trimmed = raw.trim();
        let p = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
        let bytes = p.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return (bytes[0] as char).to_ascii_uppercase().to_string();
        }
        for w in bytes.windows(3) {
            if w[0] == b'[' && w[1].is_ascii_alphabetic() && w[2] == b':' {
                return (w[1] as char).to_ascii_uppercase().to_string();
            }
            if w[0].is_ascii_alphabetic() && w[1] == b':' && (w[2] == b'\\' || w[2] == b'/') {
                return (w[0] as char).to_ascii_uppercase().to_string();
            }
        }
        if trimmed.starts_with('/') && !trimmed.is_empty() {
            return "/".to_owned();
        }
    }
    "OTHER".to_owned()
}

/// Resolve reclaim category label from a rule/candidate title, honoring configured `extra_rules` first.
#[must_use]
pub fn reclaim_category_from_title_with_rules(
    title: &str,
    fallback: &str,
    extra_rules: &[maint_core::config::LedgerCategoryRuleSpec],
) -> String {
    let title_low = title.to_ascii_lowercase();
    for rule in extra_rules {
        if !rule.enabled {
            continue;
        }
        let pat = rule.pattern.trim();
        let cat = rule.category.trim();
        if !pat.is_empty() && !cat.is_empty() && title_low.contains(&pat.to_ascii_lowercase()) {
            return cat.to_owned();
        }
    }
    if title_low.contains("cargo") && title_low.contains("sweep") {
        return "CargoSweep".to_owned();
    }
    if title_low.contains("incremental") && title_low.contains("prune") {
        return "IncrementalPrune".to_owned();
    }
    if title_low.contains("orphan") {
        return "OrphanBucket".to_owned();
    }
    if title_low.contains("nightly") {
        return "NightlyCache".to_owned();
    }
    if title_low.contains("proc-macro-srv") {
        return "ProcMacroSrv".to_owned();
    }
    if title_low.contains("lzx") || title_low.contains("compact") {
        return "AgentNtfsCompact".to_owned();
    }
    if title_low.contains("sccache") {
        return "SccacheTrim".to_owned();
    }
    if title_low.contains("gradle") {
        return "GradleCache".to_owned();
    }
    if title_low.contains("toolchain") || title_low.contains("registry") {
        return "ToolchainCache".to_owned();
    }
    if title_low.contains("temp") || title_low.contains("crash") || title_low.contains("dump") {
        return "Temp".to_owned();
    }
    fallback.to_owned()
}

/// Category mapping for reclaim events using declarative `extra_rules` and canonical rule IDs.
#[must_use]
pub fn reclaim_clean_category_name_with_rules(
    rule_id: &str,
    path: &str,
    extra_rules: &[maint_core::config::LedgerCategoryRuleSpec],
) -> String {
    let low = path.to_ascii_lowercase();
    for rule in extra_rules {
        if !rule.enabled {
            continue;
        }
        let pat = rule.pattern.trim();
        let cat = rule.category.trim();
        if !pat.is_empty() && !cat.is_empty() && low.contains(&pat.to_ascii_lowercase()) {
            return cat.to_owned();
        }
    }
    if low.contains("proc-macro-srv") {
        return "ProcMacroSrv".to_owned();
    }
    if low.contains(r"\target\")
        || low.ends_with(r"\target")
        || low.contains("/target/")
        || low.ends_with("/target")
    {
        return "CargoBuildTarget".to_owned();
    }
    match rule_id.to_ascii_lowercase().as_str() {
        "os.temp_and_dumps"
        | "os.user_temp"
        | "os.user_crash_dumps"
        | "os.wer_user_archive"
        | "os.wer_user_queue" => "Temp".to_owned(),
        "os.directx_shader_cache" | "os.shader_cache" => "ShaderCache".to_owned(),
        "os.recycle_bin" => "RecycleBin".to_owned(),
        "os.update_and_package_cache" | "os.package_manager_temp" => "OsPackageCache".to_owned(),
        "os.explorer_thumbnail_cache" => "ShellCache".to_owned(),
        "storage.workspace_caches" => "WorkspaceCache".to_owned(),
        "toolchain.package_caches" => "ToolchainCache".to_owned(),
        "toolchain.build_artifacts" => "BuildArtifacts".to_owned(),
        "apps.versioned_caches" => "IdeServerCache".to_owned(),
        "apps.browser_and_client_caches" => "ClientAppCache".to_owned(),
        "agents.cold_session_logs" => "AgentColdLogs".to_owned(),
        _ if low.contains(r"\temp\") || low.contains("/tmp/") => "Temp".to_owned(),
        _ => "ExplicitPathClean".to_owned(),
    }
}

/// Category mapping for structured storage reclaim events.
#[must_use]
pub fn reclaim_clean_category_name(rule_id: &str, path: &str) -> String {
    reclaim_clean_category_name_with_rules(rule_id, path, &[])
}

/// Read and time-sort all recorded storage reclaim ledger entries without side effects.
#[must_use]
pub fn read_storage_reclaim_ledger(out_dir: &Path) -> Vec<ReclaimLedgerEvent> {
    let lp = reclaim_ledger_path(out_dir);
    let mut rows: Vec<ReclaimLedgerEvent> = Vec::new();
    let _ = maint_core::logging::for_each_any_log_line(&lp, |l| {
        if l.trim_ascii().is_empty() {
            return;
        }
        if let Ok(ev) = maint_core::from_json_bytes::<ReclaimLedgerEvent>(l.as_bytes())
            && !ev.ts.is_empty()
        {
            rows.push(ev);
        }
    });
    rows.sort_by(|a, b| a.ts.cmp(&b.ts));
    rows
}
