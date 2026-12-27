use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize)]
#[serde(default)]
pub struct SessionAutoLifecycleCfg {
    pub enabled: bool,
    pub mode: String,
    pub interval_hours: f64,
    pub defer_when_busy: bool,
    pub auto_l1_wof_compact: bool,
    pub auto_l2_quarantine_clean: bool,
    pub auto_l4_cold_seal: bool,
    pub seal_min_age_days: u32,
    pub seal_require_distilled: bool,
    pub seal_max_items_per_run: usize,
    pub seal_max_mb_per_run: f64,
    pub l1_compact_max_files_per_run: usize,
    pub auto_sync_memory_bridge: bool,
    pub memory_bridge_sync_interval_hours: f64,
    pub target_agents: Vec<String>,
    pub include_reclaim_rules: Vec<String>,
    pub exclude_reclaim_rules: Vec<String>,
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
            auto_sync_memory_bridge: false,
            memory_bridge_sync_interval_hours: 24.0,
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
            "audit" => "audit",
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
    pub fn resolved_memory_bridge_sync_interval_hours(&self) -> f64 {
        let v = if self.memory_bridge_sync_interval_hours.is_finite()
            && self.memory_bridge_sync_interval_hours > 0.0
        {
            self.memory_bridge_sync_interval_hours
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
        if !self.memory_bridge_sync_interval_hours.is_finite()
            || self.memory_bridge_sync_interval_hours < 0.0
        {
            return Err(MaintError::InvalidConfig(format!(
                "session_governance.auto_lifecycle.memory_bridge_sync_interval_hours must be finite and >= 0 (got {})",
                self.memory_bridge_sync_interval_hours
            )));
        }
        let m = self.mode.trim().to_ascii_lowercase();
        if !m.is_empty() && !matches!(m.as_str(), "audit" | "distill" | "clean" | "clean_and_seal")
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
            "disabled_readonly" => Ok(Self::DisabledReadOnly),
            "distill_and_lzx" => Ok(Self::DistillAndLzx),
            "balanced_hygiene" => Ok(Self::BalancedHygiene),
            "full_lifecycle_vault" => Ok(Self::FullLifecycleVault),
            other => Err(MaintError::InvalidConfig(format!(
                "unknown session lifecycle preset `{other}` (expected disabled_readonly|distill_and_lzx|balanced_hygiene|full_lifecycle_vault)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SubAgentGcCfg {
    pub enabled: bool,
    pub mode: String,
    pub min_age_days: u32,
    pub require_distilled_backup: bool,
    pub require_parent_inactive: bool,
    pub preserve_pinned: bool,
    pub preserve_high_signal_above: u32,
    pub max_items_per_run: usize,
    pub max_mb_per_run: f64,
    pub target_agents: Vec<String>,
    pub exclude_roles: Vec<String>,
    pub sync_with_autogc: bool,
    pub compact_analytics_dbs: bool,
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
            compact_analytics_dbs: false,
        }
    }
}

impl SubAgentGcCfg {
    #[must_use]
    pub fn resolved_mode(&self) -> &str {
        match self.mode.trim().to_ascii_lowercase().as_str() {
            "trim_artifacts" => "trim_artifacts",
            "quarantine_after_distill" => "quarantine_after_distill",
            "seal_cold_vault" => "seal_cold_vault",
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
                "off" | "trim_artifacts" | "quarantine_after_distill" | "seal_cold_vault"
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
