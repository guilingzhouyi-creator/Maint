//! Config-driven schemas for AI session discovery, parsing, tiered compression,
//! cold archival, and external statistical gateway interoperability (SSOT).

use super::governance_cfg::ActionTier;
use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

const DEFAULT_AGENT_CATALOG_JSON: &str = include_str!("agent_catalog.default.json");

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProtobufWireMapSpec {
    pub step_outer_field: u32,
    pub step_kind_subfields: Vec<u32>,
    pub meta_outer_field: u32,
    pub meta_type_subfield: u32,
    pub meta_cmd_subfield: u32,
    pub meta_path_subfield: u32,
    pub pinned_field_tags: Vec<u32>,
}

impl ProtobufWireMapSpec {
    #[must_use]
    pub fn antigravity_default() -> Self {
        Self {
            step_outer_field: 4,
            step_kind_subfields: vec![2, 3],
            meta_outer_field: 9,
            meta_type_subfield: 2,
            meta_cmd_subfield: 3,
            meta_path_subfield: 5,
            pinned_field_tags: vec![21, 30],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SqliteSessionQuerySpec {
    pub db_rel_candidates: Vec<String>,
    pub session_table: String,
    pub message_table: String,
    pub part_table: String,
    pub sql_sessions: String,
    pub sql_messages: String,
}

impl SqliteSessionQuerySpec {
    /// Rejects non-SELECT statements and write/DDL/pragma keywords in custom declarative SQL specs.
    pub fn validate(&self) -> Result<()> {
        for (field, sql) in [
            ("sql_sessions", &self.sql_sessions),
            ("sql_messages", &self.sql_messages),
        ] {
            let trimmed = sql.trim();
            if trimmed.is_empty() {
                continue;
            }
            validate_readonly_select_sql(field, trimmed)?;
        }
        Ok(())
    }
}

/// Verify that a declarative query string is strictly a read-only `SELECT` without write statements or semicolons.
pub fn validate_readonly_select_sql(field: &str, sql: &str) -> Result<()> {
    let lower = sql.trim().to_ascii_lowercase();
    if !lower.starts_with("select ") && !lower.starts_with("with ") {
        return Err(MaintError::InvalidConfig(format!(
            "{field} must start with SELECT or WITH (got read-only violation)"
        )));
    }
    if lower.contains(';') {
        return Err(MaintError::InvalidConfig(format!(
            "{field} cannot contain multiple SQL statements (`;`)"
        )));
    }
    for banned in [
        "insert ", "update ", "delete ", "drop ", "alter ", "create ", "attach ", "detach ",
        "pragma ", "vacuum", "reindex", "replace ",
    ] {
        if lower.contains(banned) {
            return Err(MaintError::InvalidConfig(format!(
                "{field} contains forbidden SQL keyword `{}`",
                banned.trim()
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AgentParserSpec {
    /// `"protobuf_plus_jsonl" | "codex" | "sqlite_query" | "jsonl_turns" | "jsonl_zst" | "inventory_only"`
    pub driver: String,
    pub session_globs: Vec<String>,
    pub transcript_rel: String,
    pub transcript_full_rel: String,
    pub field_map: BTreeMap<String, Vec<String>>,
    pub sqlite_spec: Option<SqliteSessionQuerySpec>,
    pub pb_spec: Option<ProtobufWireMapSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentTierPolicySpec {
    pub hot_days: i64,
    pub warm_sqlite_wof_algo: String,
    pub cold_seq_wof_algo: String,
    pub compact_min_days: i64,
    pub archive_seal_days: i64,
    pub require_no_wal: bool,
    pub skip_if_locked: bool,
    pub allow_ntfs_hardlink_dedup: bool,
}

impl Default for AgentTierPolicySpec {
    fn default() -> Self {
        Self {
            hot_days: 1,
            warm_sqlite_wof_algo: "Xpress4k".to_owned(),
            cold_seq_wof_algo: "Lzx".to_owned(),
            compact_min_days: 3,
            archive_seal_days: 90,
            require_no_wal: true,
            skip_if_locked: true,
            allow_ntfs_hardlink_dedup: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SessionReclaimRuleSpec {
    pub id: String,
    pub title: String,
    /// `"store_root" | "bin_dir" | "archive_dir" | "brain_session" | "session_subagent" | "extra_cache"`
    pub scope: String,
    pub rel_globs: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub min_age_days: u32,
    pub min_bytes: u64,
    pub require_distilled_backup: bool,
    /// `"QuarantineClean" | "LzxCompress" | "Xpress4kCompress" | "SealColdArchive"`
    pub action_kind: String,
    pub tier: ActionTier,
    pub safe_auto: bool,
    pub lock_procs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchiveVaultCfg {
    pub enabled: bool,
    pub min_cold_days: u32,
    pub zstd_level: i32,
    pub zstd_dict_kb: usize,
    pub fastcdc_min_kb: u32,
    pub fastcdc_avg_kb: u32,
    pub fastcdc_max_kb: u32,
    pub verify_sha256_on_restore: bool,
}

impl Default for ArchiveVaultCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            min_cold_days: 90,
            zstd_level: 9,
            zstd_dict_kb: 64,
            fastcdc_min_kb: 4,
            fastcdc_avg_kb: 16,
            fastcdc_max_kb: 64,
            verify_sha256_on_restore: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GatewayInteropProfileCfg {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub executable: String,
    pub fallback_executables: Vec<String>,
    pub usage_csv_args: Vec<String>,
    pub tracking_distill_json: String,
    pub calls_cache_dir: String,
    pub calls_cache_ext: String,
    pub memory_index_json: String,
    pub bili_stats_rel: String,
    pub request_archive_dir: String,
    pub bundled_mcp_servers: Vec<String>,
    pub export_ir_enabled: bool,
    pub export_ir_format: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionGovernanceCfg {
    /// `"auto_present_readonly" | "explicit_only"`
    pub adapter_discovery_mode: String,
    /// `"distill" | "clean" | "audit-only"`
    pub autogc_distill_mode: String,
    pub capsule_max_turns: usize,
    pub capsule_max_chars: usize,
    pub parse_cache_max_entries: usize,
    pub reclaim_quarantine_ttl_days: u32,
    pub noise_keywords: Vec<String>,
    pub boilerplate_patterns: Vec<String>,
    pub artifact_prefixes: Vec<String>,
    pub archive_vault: ArchiveVaultCfg,
    pub gateway_interop: Vec<GatewayInteropProfileCfg>,
}

impl Default for SessionGovernanceCfg {
    fn default() -> Self {
        let cat = default_agent_catalog_doc();
        Self {
            adapter_discovery_mode: "auto_present_readonly".to_owned(),
            autogc_distill_mode: "distill".to_owned(),
            capsule_max_turns: 48,
            capsule_max_chars: 24_000,
            parse_cache_max_entries: 16_384,
            reclaim_quarantine_ttl_days: 14,
            noise_keywords: cat.default_noise_keywords.clone(),
            boilerplate_patterns: cat.default_boilerplate_markers.clone(),
            artifact_prefixes: cat.default_artifact_prefixes.clone(),
            archive_vault: ArchiveVaultCfg::default(),
            gateway_interop: cat.gateways.clone(),
        }
    }
}

impl SessionGovernanceCfg {
    #[must_use]
    pub fn is_auto_present_readonly(&self) -> bool {
        !self
            .adapter_discovery_mode
            .trim()
            .eq_ignore_ascii_case("explicit_only")
    }

    #[must_use]
    pub fn resolved_autogc_distill_mode(&self) -> &str {
        match self.autogc_distill_mode.trim() {
            "clean" => "clean",
            "audit-only" => "audit-only",
            "audit" => "audit",
            _ => "distill",
        }
    }

    #[must_use]
    pub fn active_gateway(&self) -> Option<&GatewayInteropProfileCfg> {
        self.gateway_interop.iter().find(|g| g.enabled)
    }

    pub fn validate(&self) -> Result<()> {
        let mode = self.adapter_discovery_mode.trim();
        if !mode.is_empty()
            && !matches!(
                mode.to_ascii_lowercase().as_str(),
                "auto_present_readonly" | "explicit_only"
            )
        {
            return Err(MaintError::InvalidConfig(format!(
                "invalid session_governance.adapter_discovery_mode `{mode}`"
            )));
        }
        if self.archive_vault.fastcdc_min_kb > self.archive_vault.fastcdc_avg_kb
            || self.archive_vault.fastcdc_avg_kb > self.archive_vault.fastcdc_max_kb
        {
            return Err(MaintError::InvalidConfig(
                "archive_vault fastcdc_min_kb <= fastcdc_avg_kb <= fastcdc_max_kb violated"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AgentCatalogDoc {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub adapters: Vec<super::policy::AgentAdapterSpec>,
    pub gateways: Vec<GatewayInteropProfileCfg>,
    pub default_noise_keywords: Vec<String>,
    pub default_boilerplate_markers: Vec<String>,
    pub default_artifact_prefixes: Vec<String>,
}

/// Cached built-in declarative catalog loaded from `agent_catalog.default.json`.
#[must_use]
pub fn default_agent_catalog_doc() -> &'static AgentCatalogDoc {
    static CATALOG: OnceLock<AgentCatalogDoc> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str::<AgentCatalogDoc>(DEFAULT_AGENT_CATALOG_JSON).unwrap_or_default()
    })
}

/// Load default agent catalog overlaid with optional `<main_dir>\config\agent-catalog.local.json`.
pub fn load_agent_catalog_doc(main_dir: Option<&Path>) -> Result<AgentCatalogDoc> {
    let mut doc = default_agent_catalog_doc().clone();
    if let Some(dir) = main_dir {
        let overlay = dir
            .join(super::catalog::DIR_CONFIG)
            .join(super::catalog::FILE_AGENT_CATALOG_LOCAL_JSON);
        if overlay.is_file() {
            let parsed: AgentCatalogDoc = crate::sync::read_json_no_bom(&overlay)?;
            for ad in parsed.adapters {
                if let Some(slot) = doc
                    .adapters
                    .iter_mut()
                    .find(|x| x.id.eq_ignore_ascii_case(&ad.id))
                {
                    *slot = ad;
                } else {
                    doc.adapters.push(ad);
                }
            }
            for gw in parsed.gateways {
                if let Some(slot) = doc
                    .gateways
                    .iter_mut()
                    .find(|x| x.id.eq_ignore_ascii_case(&gw.id))
                {
                    *slot = gw;
                } else {
                    doc.gateways.push(gw);
                }
            }
            if !parsed.default_noise_keywords.is_empty() {
                doc.default_noise_keywords = parsed.default_noise_keywords;
            }
            if !parsed.default_boilerplate_markers.is_empty() {
                doc.default_boilerplate_markers = parsed.default_boilerplate_markers;
            }
            if !parsed.default_artifact_prefixes.is_empty() {
                doc.default_artifact_prefixes = parsed.default_artifact_prefixes;
            }
        }
    }
    Ok(doc)
}
