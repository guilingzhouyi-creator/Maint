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
pub struct SessionAutoLifecycleCfg {
    /// Opt-in master toggle for autonomous periodic session distillation & reclaim.
    pub enabled: bool,
    /// Lifecycle execution mode: `"audit" | "distill" | "clean" | "clean_and_seal"`.
    pub mode: String,
    /// Minimum hours between background daemon lifecycle ticks (clamped 1.0..=168.0, default 12.0).
    pub interval_hours: f64,
    /// Skip/defer background ticks while on battery, active fullscreen, or active build workloads.
    pub defer_when_busy: bool,
    /// Run L1 lossless NTFS WOF compaction (`Xpress4k` for SQLite / `Lzx` for text logs) on eligible cold paths.
    pub auto_l1_wof_compact: bool,
    /// Run L2 reversible quarantine (`QuarantineClean`) for `safe_auto` session junk.
    pub auto_l2_quarantine_clean: bool,
    /// Opt-in L4 FastCDC + Zstd `.maintpack` cold archival sealing on cold subagent/archived stores.
    pub auto_l4_cold_seal: bool,
    /// Minimum age in days (`>= 7`) required before automatic L4 cold sealing removes originals.
    pub seal_min_age_days: u32,
    /// Fail-closed guard: require verified Dialogue-V3 distilled backup before automatic L4 seal removes originals.
    pub seal_require_distilled: bool,
    /// Per-run upper bound on sealed items to avoid background I/O spikes (`0` = default 24).
    pub seal_max_items_per_run: usize,
    /// Per-run upper bound on raw MB sealed (`0` = default 512 MB).
    pub seal_max_mb_per_run: f64,
    /// Per-run upper bound on L1 WOF compressed files (`0` = default 512).
    pub l1_compact_max_files_per_run: usize,
    /// Optionally trigger `devmem_bridge.py --apply` after newly distilled sessions when memory bridge is active.
    pub auto_sync_devmem: bool,
    /// Minimum hours between automatic `sync-devmem` runs (`0` = default 24.0h).
    pub devmem_sync_interval_hours: f64,
    /// Optional allowlist of adapter IDs (`empty` = all enabled adapters).
    pub target_agents: Vec<String>,
    /// Optional allowlist of reclaim rule IDs (`empty` = all eligible safe rules).
    pub include_reclaim_rules: Vec<String>,
    /// Reclaim rule IDs explicitly excluded from automatic execution.
    pub exclude_reclaim_rules: Vec<String>,
    /// Also execute this lifecycle policy when `autogc` actively visits `ai_agents` zone.
    pub sync_with_autogc_ai_zone: bool,
}

impl Default for SessionAutoLifecycleCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "distill".to_owned(),
            interval_hours: 12.0,
            defer_when_busy: true,
            auto_l1_wof_compact: false,
            auto_l2_quarantine_clean: false,
            auto_l4_cold_seal: false,
            seal_min_age_days: 30,
            seal_require_distilled: true,
            seal_max_items_per_run: 24,
            seal_max_mb_per_run: 512.0,
            l1_compact_max_files_per_run: 512,
            auto_sync_devmem: false,
            devmem_sync_interval_hours: 24.0,
            target_agents: Vec::new(),
            include_reclaim_rules: Vec::new(),
            exclude_reclaim_rules: Vec::new(),
            sync_with_autogc_ai_zone: false,
        }
    }
}

impl SessionAutoLifecycleCfg {
    #[must_use]
    pub fn resolved_mode(&self) -> &str {
        match self.mode.trim().to_ascii_lowercase().as_str() {
            "clean_and_seal" => "clean_and_seal",
            "clean" => "clean",
            "audit" | "audit-only" => "audit",
            _ => "distill",
        }
    }

    #[must_use]
    pub fn resolved_interval_hours(&self) -> f64 {
        let v = if self.interval_hours.is_finite() && self.interval_hours > 0.0 {
            self.interval_hours
        } else {
            12.0
        };
        v.clamp(1.0, 168.0)
    }

    #[must_use]
    pub fn resolved_seal_min_age_days(&self) -> u32 {
        self.seal_min_age_days.max(7)
    }

    #[must_use]
    pub fn resolved_seal_max_items_per_run(&self) -> usize {
        if self.seal_max_items_per_run > 0 {
            self.seal_max_items_per_run.clamp(1, 256)
        } else {
            24
        }
    }

    #[must_use]
    pub fn resolved_seal_max_mb_per_run(&self) -> f64 {
        if self.seal_max_mb_per_run.is_finite() && self.seal_max_mb_per_run > 0.0 {
            self.seal_max_mb_per_run.clamp(16.0, 8192.0)
        } else {
            512.0
        }
    }

    #[must_use]
    pub fn resolved_l1_compact_max_files_per_run(&self) -> usize {
        if self.l1_compact_max_files_per_run > 0 {
            self.l1_compact_max_files_per_run.clamp(8, 8192)
        } else {
            512
        }
    }

    #[must_use]
    pub fn resolved_devmem_sync_interval_hours(&self) -> f64 {
        let v = if self.devmem_sync_interval_hours.is_finite()
            && self.devmem_sync_interval_hours > 0.0
        {
            self.devmem_sync_interval_hours
        } else {
            24.0
        };
        v.clamp(1.0, 168.0)
    }

    pub fn validate(&self, archive_vault_enabled: bool) -> Result<()> {
        if !self.interval_hours.is_finite() || self.interval_hours < 0.0 {
            return Err(MaintError::InvalidConfig(format!(
                "session_governance.auto_lifecycle.interval_hours must be finite and >= 0 (got {})",
                self.interval_hours
            )));
        }
        if self.enabled && self.interval_hours > 0.0 && self.interval_hours < 1.0 {
            return Err(MaintError::InvalidConfig(format!(
                "session_governance.auto_lifecycle.interval_hours must be >= 1.0h when enabled (got {})",
                self.interval_hours
            )));
        }
        if !self.seal_max_mb_per_run.is_finite() || self.seal_max_mb_per_run < 0.0 {
            return Err(MaintError::InvalidConfig(format!(
                "session_governance.auto_lifecycle.seal_max_mb_per_run must be finite and >= 0 (got {})",
                self.seal_max_mb_per_run
            )));
        }
        if !self.devmem_sync_interval_hours.is_finite() || self.devmem_sync_interval_hours < 0.0 {
            return Err(MaintError::InvalidConfig(format!(
                "session_governance.auto_lifecycle.devmem_sync_interval_hours must be finite and >= 0 (got {})",
                self.devmem_sync_interval_hours
            )));
        }
        let m = self.mode.trim().to_ascii_lowercase();
        if !m.is_empty()
            && !matches!(
                m.as_str(),
                "audit" | "audit-only" | "distill" | "clean" | "clean_and_seal"
            )
        {
            return Err(MaintError::InvalidConfig(format!(
                "invalid session_governance.auto_lifecycle.mode `{}`",
                self.mode
            )));
        }
        if self.auto_l4_cold_seal {
            if !archive_vault_enabled {
                return Err(MaintError::InvalidConfig(
                    "session_governance.auto_lifecycle.auto_l4_cold_seal requires session_governance.archive_vault.enabled = true"
                        .to_owned(),
                ));
            }
            if self.seal_min_age_days > 0 && self.seal_min_age_days < 7 {
                return Err(MaintError::InvalidConfig(format!(
                    "session_governance.auto_lifecycle.seal_min_age_days must be >= 7 when auto_l4_cold_seal is enabled (got {})",
                    self.seal_min_age_days
                )));
            }
        }
        Ok(())
    }
}

/// Fine-grained override for an individual built-in or catalog reclaim rule (`adapter_overrides[].reclaim_rule_overrides`).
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

/// Fine-grained per-adapter override merged atop discovered catalog adapters without dropping sibling adapters.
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

/// Optional declarative session lifecycle preset profiles (`disabled_readonly` by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLifecyclePreset {
    DisabledReadOnly,
    DistillAndLzx,
    BalancedHygiene,
    FullLifecycleVault,
}

impl SessionLifecyclePreset {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisabledReadOnly => "disabled_readonly",
            Self::DistillAndLzx => "distill_and_lzx",
            Self::BalancedHygiene => "balanced_hygiene",
            Self::FullLifecycleVault => "full_lifecycle_vault",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disabled_readonly" | "readonly" | "disabled" => Ok(Self::DisabledReadOnly),
            "distill_and_lzx" | "distill_lzx" | "lossless" => Ok(Self::DistillAndLzx),
            "balanced_hygiene" | "balanced" | "hygiene" => Ok(Self::BalancedHygiene),
            "full_lifecycle_vault" | "full_vault" | "vault" => Ok(Self::FullLifecycleVault),
            other => Err(MaintError::InvalidConfig(format!(
                "unknown session lifecycle preset `{other}` (expected disabled_readonly|distill_and_lzx|balanced_hygiene|full_lifecycle_vault)"
            ))),
        }
    }
}

/// Opt-in policy governing automated garbage collection & compaction of cold SubAgent sessions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SubAgentGcCfg {
    /// Opt-in master toggle (default false).
    pub enabled: bool,
    /// `"off" | "trim_artifacts" | "quarantine_after_distill" | "seal_cold_vault"`
    pub mode: String,
    /// Minimum inactivity age in days before a cold SubAgent is eligible (default 7).
    pub min_age_days: u32,
    /// Fail-closed guard: require verified L3 distilled `.json.gz` before quarantining/sealing main files.
    pub require_distilled_backup: bool,
    /// Skip SubAgents whose parent session is still active (`running`, `hot`, or locked).
    pub require_parent_inactive: bool,
    /// Protect pinned SubAgents and SubAgents under pinned parent sessions.
    pub preserve_pinned: bool,
    /// Protect SubAgents scoring at/above this threshold (`0` disables threshold; recommended `75`).
    pub preserve_high_signal_above: u32,
    /// Cap reclaimed SubAgent items per run (`0` = default 32).
    pub max_items_per_run: usize,
    /// Cap reclaimed MB per run (`0` = default 1024.0 MB).
    pub max_mb_per_run: f64,
    /// Optional allowlist of adapter IDs (`empty` = all file-isolated adapters supporting SubAgent GC).
    pub target_agents: Vec<String>,
    /// Case-insensitive role/type substrings excluded from SubAgent GC.
    pub exclude_roles: Vec<String>,
    /// Also execute bounded SubAgent GC inside `AutoGC` when `ai_agents` zone runs (default false).
    pub sync_with_autogc: bool,
    /// Checkpoint & lossless-WOF compress idle Maint analytics SQLite DBs (`usage-ledger.sqlite`, `sessions-catalog.sqlite`).
    pub compact_maint_analytics_dbs: bool,
}

impl Default for SubAgentGcCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "off".to_owned(),
            min_age_days: 7,
            require_distilled_backup: true,
            require_parent_inactive: true,
            preserve_pinned: true,
            preserve_high_signal_above: 75,
            max_items_per_run: 32,
            max_mb_per_run: 1024.0,
            target_agents: Vec::new(),
            exclude_roles: Vec::new(),
            sync_with_autogc: false,
            compact_maint_analytics_dbs: false,
        }
    }
}

impl SubAgentGcCfg {
    #[must_use]
    pub fn resolved_mode(&self) -> &str {
        match self.mode.trim().to_ascii_lowercase().as_str() {
            "trim_artifacts" | "trim" => "trim_artifacts",
            "quarantine_after_distill" | "quarantine" => "quarantine_after_distill",
            "seal_cold_vault" | "seal" => "seal_cold_vault",
            _ => {
                if self.enabled {
                    "quarantine_after_distill"
                } else {
                    "off"
                }
            }
        }
    }

    #[must_use]
    pub fn resolved_min_age_days(&self) -> u32 {
        match self.resolved_mode() {
            "quarantine_after_distill" | "seal_cold_vault" => self.min_age_days.max(3),
            "trim_artifacts" => self.min_age_days.max(1),
            _ => self.min_age_days.max(7),
        }
    }

    #[must_use]
    pub fn resolved_max_items_per_run(&self) -> usize {
        if self.max_items_per_run > 0 {
            self.max_items_per_run.clamp(1, 512)
        } else {
            32
        }
    }

    #[must_use]
    pub fn resolved_max_mb_per_run(&self) -> f64 {
        if self.max_mb_per_run.is_finite() && self.max_mb_per_run > 0.0 {
            self.max_mb_per_run.clamp(16.0, 16_384.0)
        } else {
            1024.0
        }
    }

    pub fn validate(&self, archive_vault_enabled: bool) -> Result<()> {
        if !self.max_mb_per_run.is_finite() || self.max_mb_per_run < 0.0 {
            return Err(MaintError::InvalidConfig(format!(
                "session_governance.subagent_gc.max_mb_per_run must be finite and >= 0 (got {})",
                self.max_mb_per_run
            )));
        }
        if self.preserve_high_signal_above > 100 {
            return Err(MaintError::InvalidConfig(format!(
                "session_governance.subagent_gc.preserve_high_signal_above must be <= 100 (got {})",
                self.preserve_high_signal_above
            )));
        }
        let raw_mode = self.mode.trim().to_ascii_lowercase();
        if !raw_mode.is_empty()
            && !matches!(
                raw_mode.as_str(),
                "off"
                    | "trim_artifacts"
                    | "trim"
                    | "quarantine_after_distill"
                    | "quarantine"
                    | "seal_cold_vault"
                    | "seal"
            )
        {
            return Err(MaintError::InvalidConfig(format!(
                "invalid session_governance.subagent_gc.mode `{}`",
                self.mode
            )));
        }
        if self.enabled {
            let rm = self.resolved_mode();
            if rm == "seal_cold_vault" && !archive_vault_enabled {
                return Err(MaintError::InvalidConfig(
                    "session_governance.subagent_gc.mode = seal_cold_vault requires session_governance.archive_vault.enabled = true"
                        .to_owned(),
                ));
            }
            if matches!(rm, "quarantine_after_distill" | "seal_cold_vault")
                && self.min_age_days > 0
                && self.min_age_days < 3
            {
                return Err(MaintError::InvalidConfig(format!(
                    "session_governance.subagent_gc.min_age_days must be >= 3 for `{rm}` (got {})",
                    self.min_age_days
                )));
            }
        }
        Ok(())
    }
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
    /// Optional raw `api_calls` detail retention window in days (`0` => retain all rows indefinitely).
    pub ledger_retain_days: u32,
    pub noise_keywords: Vec<String>,
    pub boilerplate_patterns: Vec<String>,
    pub artifact_prefixes: Vec<String>,
    pub archive_vault: ArchiveVaultCfg,
    pub gateway_interop: Vec<GatewayInteropProfileCfg>,
    pub auto_lifecycle: SessionAutoLifecycleCfg,
    pub subagent_gc: SubAgentGcCfg,
    pub adapter_overrides: BTreeMap<String, AdapterOverrideSpec>,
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
            ledger_retain_days: 0,
            noise_keywords: cat.default_noise_keywords.clone(),
            boilerplate_patterns: cat.default_boilerplate_markers.clone(),
            artifact_prefixes: cat.default_artifact_prefixes.clone(),
            archive_vault: ArchiveVaultCfg::default(),
            gateway_interop: cat.gateways.clone(),
            auto_lifecycle: SessionAutoLifecycleCfg::default(),
            subagent_gc: SubAgentGcCfg::default(),
            adapter_overrides: BTreeMap::new(),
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

    #[must_use]
    pub fn preset(existing: &Self, preset: SessionLifecyclePreset) -> Self {
        let mut next = existing.clone();
        match preset {
            SessionLifecyclePreset::DisabledReadOnly => {
                next.autogc_distill_mode = "distill".to_owned();
                next.auto_lifecycle.enabled = false;
                next.auto_lifecycle.mode = "distill".to_owned();
                next.auto_lifecycle.auto_l1_wof_compact = false;
                next.auto_lifecycle.auto_l2_quarantine_clean = false;
                next.auto_lifecycle.auto_l4_cold_seal = false;
                next.auto_lifecycle.auto_sync_devmem = false;
                next.auto_lifecycle.sync_with_autogc_ai_zone = false;
            }
            SessionLifecyclePreset::DistillAndLzx => {
                next.autogc_distill_mode = "distill".to_owned();
                next.auto_lifecycle.enabled = true;
                next.auto_lifecycle.mode = "distill".to_owned();
                next.auto_lifecycle.defer_when_busy = true;
                next.auto_lifecycle.auto_l1_wof_compact = true;
                next.auto_lifecycle.auto_l2_quarantine_clean = false;
                next.auto_lifecycle.auto_l4_cold_seal = false;
                next.auto_lifecycle.auto_sync_devmem = true;
                next.auto_lifecycle.sync_with_autogc_ai_zone = true;
            }
            SessionLifecyclePreset::BalancedHygiene => {
                next.autogc_distill_mode = "clean".to_owned();
                next.auto_lifecycle.enabled = true;
                next.auto_lifecycle.mode = "clean".to_owned();
                next.auto_lifecycle.defer_when_busy = true;
                next.auto_lifecycle.auto_l1_wof_compact = true;
                next.auto_lifecycle.auto_l2_quarantine_clean = true;
                next.auto_lifecycle.auto_l4_cold_seal = false;
                next.auto_lifecycle.auto_sync_devmem = true;
                next.auto_lifecycle.sync_with_autogc_ai_zone = true;
            }
            SessionLifecyclePreset::FullLifecycleVault => {
                next.archive_vault.enabled = true;
                next.autogc_distill_mode = "clean".to_owned();
                next.auto_lifecycle.enabled = true;
                next.auto_lifecycle.mode = "clean_and_seal".to_owned();
                next.auto_lifecycle.defer_when_busy = true;
                next.auto_lifecycle.auto_l1_wof_compact = true;
                next.auto_lifecycle.auto_l2_quarantine_clean = true;
                next.auto_lifecycle.auto_l4_cold_seal = true;
                next.auto_lifecycle.seal_min_age_days =
                    next.auto_lifecycle.seal_min_age_days.max(30);
                next.auto_lifecycle.seal_require_distilled = true;
                next.auto_lifecycle.auto_sync_devmem = true;
                next.auto_lifecycle.sync_with_autogc_ai_zone = true;
            }
        }
        next
    }

    #[must_use]
    pub fn detected_lifecycle_preset(&self) -> &'static str {
        let lc = &self.auto_lifecycle;
        if !lc.enabled {
            "disabled_readonly"
        } else if lc.auto_l4_cold_seal {
            "full_lifecycle_vault"
        } else if lc.auto_l2_quarantine_clean {
            "balanced_hygiene"
        } else if lc.auto_l1_wof_compact {
            "distill_and_lzx"
        } else {
            "custom"
        }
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
        self.auto_lifecycle.validate(self.archive_vault.enabled)?;
        self.subagent_gc.validate(self.archive_vault.enabled)?;
        for (ad_id, ov) in &self.adapter_overrides {
            if ad_id.trim().is_empty() {
                return Err(MaintError::InvalidConfig(
                    "session_governance.adapter_overrides key cannot be empty".to_owned(),
                ));
            }
            for (rule_id, r_ov) in &ov.reclaim_rule_overrides {
                if rule_id.trim().is_empty() {
                    return Err(MaintError::InvalidConfig(format!(
                        "session_governance.adapter_overrides.{ad_id}.reclaim_rule_overrides key cannot be empty"
                    )));
                }
                if let Some(ref ak) = r_ov.action_kind {
                    if !matches!(
                        ak.as_str(),
                        "QuarantineClean" | "LzxCompress" | "Xpress4kCompress" | "SealColdArchive"
                    ) {
                        return Err(MaintError::InvalidConfig(format!(
                            "invalid action_kind `{ak}` in adapter_overrides.{ad_id}.{rule_id}"
                        )));
                    }
                }
            }
            for extra in &ov.extra_reclaim_rules {
                if extra.id.trim().is_empty() || extra.rel_globs.is_empty() {
                    return Err(MaintError::InvalidConfig(format!(
                        "extra_reclaim_rules in adapter_overrides.{ad_id} requires non-empty id and rel_globs"
                    )));
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_lifecycle_defaults_opt_in_and_presets_validate() {
        let cfg = SessionGovernanceCfg::default();
        assert!(!cfg.auto_lifecycle.enabled);
        assert!(!cfg.auto_lifecycle.auto_l1_wof_compact);
        assert!(!cfg.auto_lifecycle.auto_l2_quarantine_clean);
        assert!(!cfg.auto_lifecycle.auto_l4_cold_seal);
        assert!(!cfg.auto_lifecycle.auto_sync_devmem);
        assert_eq!(cfg.detected_lifecycle_preset(), "disabled_readonly");
        assert!(cfg.validate().is_ok());

        let lzx = SessionGovernanceCfg::preset(&cfg, SessionLifecyclePreset::DistillAndLzx);
        assert!(lzx.auto_lifecycle.enabled);
        assert!(lzx.auto_lifecycle.auto_l1_wof_compact);
        assert!(!lzx.auto_lifecycle.auto_l2_quarantine_clean);
        assert_eq!(lzx.detected_lifecycle_preset(), "distill_and_lzx");
        assert!(lzx.validate().is_ok());

        let bal = SessionGovernanceCfg::preset(&cfg, SessionLifecyclePreset::BalancedHygiene);
        assert!(bal.auto_lifecycle.enabled);
        assert!(bal.auto_lifecycle.auto_l2_quarantine_clean);
        assert!(!bal.auto_lifecycle.auto_l4_cold_seal);
        assert_eq!(bal.detected_lifecycle_preset(), "balanced_hygiene");
        assert!(bal.validate().is_ok());

        let full = SessionGovernanceCfg::preset(&cfg, SessionLifecyclePreset::FullLifecycleVault);
        assert!(full.auto_lifecycle.auto_l4_cold_seal);
        assert!(full.auto_lifecycle.seal_require_distilled);
        assert!(full.auto_lifecycle.seal_min_age_days >= 30);
        assert_eq!(full.detected_lifecycle_preset(), "full_lifecycle_vault");
        assert!(full.validate().is_ok());

        let mut bad = full.clone();
        bad.auto_lifecycle.seal_min_age_days = 3;
        assert!(bad.validate().is_err());

        let mut bad_iv = bal;
        bad_iv.auto_lifecycle.interval_hours = 0.25;
        assert!(bad_iv.validate().is_err());
    }

    #[test]
    fn subagent_gc_defaults_opt_in_and_validates_bounds() {
        let cfg = SessionGovernanceCfg::default();
        assert!(!cfg.subagent_gc.enabled);
        assert_eq!(cfg.subagent_gc.resolved_mode(), "off");
        assert!(!cfg.subagent_gc.sync_with_autogc);
        assert!(!cfg.subagent_gc.compact_maint_analytics_dbs);
        assert_eq!(cfg.subagent_gc.preserve_high_signal_above, 75);
        assert!(cfg.validate().is_ok());

        let mut invalid_age = cfg.clone();
        invalid_age.subagent_gc.enabled = true;
        invalid_age.subagent_gc.mode = "quarantine_after_distill".to_owned();
        invalid_age.subagent_gc.min_age_days = 1;
        assert!(invalid_age.validate().is_err());

        let mut invalid_vault = cfg;
        invalid_vault.archive_vault.enabled = false;
        invalid_vault.subagent_gc.enabled = true;
        invalid_vault.subagent_gc.mode = "seal_cold_vault".to_owned();
        assert!(invalid_vault.validate().is_err());
    }
}
