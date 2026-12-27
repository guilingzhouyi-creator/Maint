use crate::error::{MaintError, Result};
use maint_primitives::AccessTier;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
    pub fn default_step_wire_v1() -> Self {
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
    pub tier: AccessTier,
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

#[derive(Debug, Clone, Serialize, Default)]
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
    pub saved_stats_rel: String,
    pub request_archive_dir: String,
    pub bundled_mcp_servers: Vec<String>,
    pub export_ir_enabled: bool,
    pub export_ir_format: String,
}

/// Host-neutral generic CSV adapter descriptor (command unset until configured by host overlay).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct UsageCsvAdapterSpec {
    pub id: String,
    pub command: String,
    pub base_args: Vec<String>,
    pub delimiter: char,
    pub timestamp_col: String,
    pub model_col: String,
    pub agent_col: String,
    pub input_tokens_col: String,
    pub output_tokens_col: String,
    pub cache_read_col: String,
    pub cache_write_col: String,
    pub cost_col: String,
}

impl Default for UsageCsvAdapterSpec {
    fn default() -> Self {
        Self::default_generic()
    }
}

impl UsageCsvAdapterSpec {
    #[must_use]
    pub fn default_generic() -> Self {
        Self {
            id: "generic-csv".to_owned(),
            command: String::new(),
            base_args: vec!["usage".to_owned(), "--csv".to_owned()],
            delimiter: ',',
            timestamp_col: "timestamp".to_owned(),
            model_col: "model".to_owned(),
            agent_col: "agent".to_owned(),
            input_tokens_col: "input_tokens".to_owned(),
            output_tokens_col: "output_tokens".to_owned(),
            cache_read_col: "cache_read_tokens".to_owned(),
            cache_write_col: "cache_write_tokens".to_owned(),
            cost_col: "cost_usd".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ReclaimRuleOverrideSpec {
    pub enabled: Option<bool>,
    pub min_age_days: Option<u32>,
    pub min_bytes: Option<u64>,
    pub safe_auto: Option<bool>,
    pub require_distilled_backup: Option<bool>,
    pub action_kind: Option<String>,
    pub exclude_globs: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AdapterOverrideSpec {
    pub enabled: Option<bool>,
    pub lzx_compress_enabled: Option<bool>,
    pub archive_compact_days: Option<u32>,
    pub archive_prune_days: Option<u32>,
    pub log_prune_days: Option<u32>,
    pub compression: Option<AgentTierPolicySpec>,
    pub reclaim_rule_overrides: BTreeMap<String, ReclaimRuleOverrideSpec>,
    pub extra_reclaim_rules: Vec<SessionReclaimRuleSpec>,
}
