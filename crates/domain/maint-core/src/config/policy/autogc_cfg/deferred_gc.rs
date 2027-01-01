//! Opt-in deferred AutoGC trigger policy for locked/offline cleanup rules.

use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};

pub const MAX_DEFERRED_TTL_HOURS: u64 = 720;
pub const MAX_DEFERRED_COOLDOWN_HOURS: u64 = 720;
pub const MAX_DEFERRED_DEBOUNCE_SEC: u64 = 86_400;

/// Declarative deferred cleanup trigger mode evaluated by `maintd-user`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeferredTriggerMode {
    #[default]
    None,
    OnProcessExit,
    OnIdleWindow,
    OnBootQuiet,
}

impl DeferredTriggerMode {
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Some(Self::None),
            "on_process_exit" => Some(Self::OnProcessExit),
            "on_idle_window" => Some(Self::OnIdleWindow),
            "on_boot_quiet" => Some(Self::OnBootQuiet),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::OnProcessExit => "on_process_exit",
            Self::OnIdleWindow => "on_idle_window",
            Self::OnBootQuiet => "on_boot_quiet",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DeferredGcCfg {
    pub enabled: bool,
    pub max_queue_items: usize,
    pub poll_interval_sec: u64,
    pub default_exit_debounce_sec: u64,
    pub default_ttl_hours: u64,
    pub default_cooldown_hours: u64,
    pub idle_min_sec: u64,
    pub boot_quiet_min_sec: u64,
    pub boot_quiet_max_uptime_sec: u64,
}

impl Default for DeferredGcCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            max_queue_items: 64,
            poll_interval_sec: 60,
            default_exit_debounce_sec: 30,
            default_ttl_hours: 72,
            default_cooldown_hours: 6,
            idle_min_sec: 300,
            boot_quiet_min_sec: 120,
            boot_quiet_max_uptime_sec: 1800,
        }
    }
}

impl DeferredGcCfg {
    #[must_use]
    pub fn resolved_max_queue_items(&self) -> usize {
        self.max_queue_items.clamp(1, 256)
    }

    #[must_use]
    pub fn resolved_poll_interval_sec(&self) -> u64 {
        self.poll_interval_sec.clamp(10, 3600)
    }

    #[must_use]
    pub fn resolved_default_debounce_sec(&self) -> u64 {
        self.default_exit_debounce_sec
            .min(MAX_DEFERRED_DEBOUNCE_SEC)
    }

    #[must_use]
    pub fn resolved_default_ttl_hours(&self) -> u64 {
        self.default_ttl_hours.clamp(1, MAX_DEFERRED_TTL_HOURS)
    }

    #[must_use]
    pub fn resolved_default_cooldown_hours(&self) -> u64 {
        self.default_cooldown_hours.min(MAX_DEFERRED_COOLDOWN_HOURS)
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_queue_items > 256 {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.deferred_gc.max_queue_items must be <= 256 (got {})",
                self.max_queue_items
            )));
        }
        if self.default_exit_debounce_sec > MAX_DEFERRED_DEBOUNCE_SEC {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.deferred_gc.default_exit_debounce_sec must be <= {MAX_DEFERRED_DEBOUNCE_SEC}"
            )));
        }
        if self.default_ttl_hours > MAX_DEFERRED_TTL_HOURS {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.deferred_gc.default_ttl_hours must be <= {MAX_DEFERRED_TTL_HOURS}"
            )));
        }
        if self.default_cooldown_hours > MAX_DEFERRED_COOLDOWN_HOURS {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.deferred_gc.default_cooldown_hours must be <= {MAX_DEFERRED_COOLDOWN_HOURS}"
            )));
        }
        if self.boot_quiet_max_uptime_sec < self.boot_quiet_min_sec {
            return Err(MaintError::InvalidConfig(
                "autogc.deferred_gc.boot_quiet_max_uptime_sec must be >= boot_quiet_min_sec"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Validate deferred-trigger override fields on a single [`crate::rules::AutoGcPathRuleSpec`].
pub fn validate_autogc_rule_deferred_fields(ar: &crate::rules::AutoGcPathRuleSpec) -> Result<()> {
    let trig_mode = DeferredTriggerMode::parse_str(&ar.deferred_trigger).ok_or_else(|| {
        MaintError::InvalidConfig(format!(
            "invalid deferredTrigger `{}` on autogc rule `{}`",
            ar.deferred_trigger, ar.id
        ))
    })?;
    if trig_mode == DeferredTriggerMode::OnProcessExit
        && ar.lock_procs.iter().all(|p| p.trim().is_empty())
    {
        return Err(MaintError::InvalidConfig(format!(
            "autogc rule `{}` with deferredTrigger `on_process_exit` requires non-empty lockProcs",
            ar.id
        )));
    }
    if let Some(sec) = ar.exit_debounce_sec
        && sec > MAX_DEFERRED_DEBOUNCE_SEC
    {
        return Err(MaintError::InvalidConfig(format!(
            "exitDebounceSec on autogc rule `{}` exceeds {MAX_DEFERRED_DEBOUNCE_SEC}",
            ar.id
        )));
    }
    if let Some(h) = ar.deferred_ttl_hours
        && h > MAX_DEFERRED_TTL_HOURS
    {
        return Err(MaintError::InvalidConfig(format!(
            "deferredTtlHours on autogc rule `{}` exceeds {MAX_DEFERRED_TTL_HOURS}",
            ar.id
        )));
    }
    if let Some(h) = ar.deferred_cooldown_hours
        && h > MAX_DEFERRED_COOLDOWN_HOURS
    {
        return Err(MaintError::InvalidConfig(format!(
            "deferredCooldownHours on autogc rule `{}` exceeds {MAX_DEFERRED_COOLDOWN_HOURS}",
            ar.id
        )));
    }
    Ok(())
}
