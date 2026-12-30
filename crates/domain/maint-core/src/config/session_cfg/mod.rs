//! Config-driven schemas for AI session discovery, parsing, tiered compression,
//! cold archival, and external statistical gateway interoperability (SSOT).

mod adapters;
mod lifecycle;

pub use adapters::{
    AdapterOverrideSpec, AgentParserSpec, AgentTierPolicySpec, ArchiveVaultCfg,
    GatewayInteropProfileCfg, ProtobufWireMapSpec, ReclaimRuleOverrideSpec, SessionReclaimRuleSpec,
    SqliteSessionQuerySpec, UsageCsvAdapterSpec, validate_readonly_select_sql,
};
pub use lifecycle::{SessionAutoLifecycleCfg, SessionLifecyclePreset, SubAgentGcCfg};

use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

const DEFAULT_AGENT_CATALOG_JSON: &str = include_str!("../../../assets/agent_catalog.default.json");

#[derive(Debug, Clone, Serialize)]
#[serde(default)]
pub struct SessionGovernanceCfg {
    pub adapter_discovery_mode: String,
    pub autogc_distill_mode: String,
    pub capsule_max_turns: usize,
    pub capsule_max_chars: usize,
    pub parse_cache_max_entries: usize,
    pub reclaim_quarantine_ttl_days: u32,
    /// Opt-in allowlist of orphan sidecar rule IDs permitted for reversible quarantine inside
    /// `protected_prefixes` (empty by default). Only `session.orphan_wal` is accepted.
    pub protected_prefix_orphan_rules: Vec<String>,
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
            protected_prefix_orphan_rules: Vec::new(),
            ledger_retain_days: 30,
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
                next.auto_lifecycle.auto_sync_memory_bridge = false;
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
                next.auto_lifecycle.auto_sync_memory_bridge = true;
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
                next.auto_lifecycle.auto_sync_memory_bridge = true;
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
                next.auto_lifecycle.auto_sync_memory_bridge = true;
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
                if let Some(ref ak) = r_ov.action_kind
                    && !matches!(
                        ak.as_str(),
                        "QuarantineClean" | "LzxCompress" | "Xpress4kCompress" | "SealColdArchive"
                    )
                {
                    return Err(MaintError::InvalidConfig(format!(
                        "invalid action_kind `{ak}` in adapter_overrides.{ad_id}.{rule_id}"
                    )));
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
        for raw_rule in &self.protected_prefix_orphan_rules {
            let trimmed = raw_rule.trim();
            if trimmed != crate::config::catalog::RULE_SESSION_ORPHAN_WAL {
                return Err(MaintError::InvalidConfig(format!(
                    "invalid session_governance.protected_prefix_orphan_rules entry `{trimmed}` (only `{}` is permitted)",
                    crate::config::catalog::RULE_SESSION_ORPHAN_WAL
                )));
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
        crate::from_json_bytes::<AgentCatalogDoc>(DEFAULT_AGENT_CATALOG_JSON.as_bytes())
            .unwrap_or_default()
    })
}

/// Load default agent catalog overlaid with sparse `<main_dir>\config\catalog-overrides.local.json`.
pub fn load_agent_catalog_doc(main_dir: Option<&Path>) -> Result<AgentCatalogDoc> {
    if let Some(dir) = main_dir {
        let doc = super::CatalogOverridesDoc::load_from_main_dir(dir)?;
        Ok(doc.apply_to_agent_catalog())
    } else {
        Ok(default_agent_catalog_doc().clone())
    }
}
