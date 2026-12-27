use crate::config::catalog;
use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ExternalReadOnlySourceSpec {
    Path(String),
    Tagged {
        #[serde(default)]
        origin: String,
        path: String,
    },
}

impl ExternalReadOnlySourceSpec {
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Path(p) => p.as_str(),
            Self::Tagged { path, .. } => path.as_str(),
        }
    }

    #[must_use]
    pub fn origin(&self) -> Option<&str> {
        match self {
            Self::Path(_) => None,
            Self::Tagged { origin, .. } => {
                let t = origin.trim();
                (!t.is_empty()).then_some(t)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct DomainClassifierRuleSpec {
    pub pattern: String,
    pub domain: String,
    /// `"component"` | `"message"` | `"any"`
    pub scope: String,
    /// Optional declarative CLI remediation suffix for custom domains (e.g., `"report logs --domain MYAPP --agent-summary"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint_cmd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DistillCfg {
    pub enabled: bool,
    #[serde(rename = "adjacentDays")]
    pub adjacent_days: i64,
    #[serde(rename = "maxBundleBytes")]
    pub max_bundle_bytes: usize,
    #[serde(rename = "maxBundleCount")]
    pub max_bundle_count: usize,
    #[serde(rename = "dedupSignatures")]
    pub dedup_signatures: bool,
    #[serde(rename = "anomalyRegex")]
    pub anomaly_regex: String,
    #[serde(rename = "ignoreLineRegex")]
    pub ignore_line_regex: String,
    #[serde(rename = "externalReadOnlySources")]
    pub external_read_only_sources: Vec<ExternalReadOnlySourceSpec>,
    #[serde(rename = "maxContextFiles")]
    pub max_context_files: usize,
    #[serde(rename = "contextTailLines")]
    pub context_tail_lines: usize,
    #[serde(rename = "externalTailLines")]
    pub external_tail_lines: usize,
    #[serde(rename = "externalNoiseRegex")]
    pub external_noise_regex: String,
}

impl Default for DistillCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            adjacent_days: 3,
            max_bundle_bytes: 49_152,
            max_bundle_count: 20,
            dedup_signatures: true,
            anomaly_regex: String::from(
                r#"(?i)\[(ERROR|FATAL)\]|\b(ERROR|FATAL|REFUSED|ABORT|UAC_CANCELLED)\b|"level"\s*:\s*"(ERROR|WARN)"|exit=[1-9]|errs=[1-9]|checks FAILED"#,
            ),
            ignore_line_regex: String::from(
                r"(?i)errors=0|err=0|skipped=0|exit=0|FAILED=0|\b0 parse error\(s\)|0 error\(s\)",
            ),
            external_read_only_sources: Vec::new(),
            max_context_files: 8,
            context_tail_lines: 35,
            external_tail_lines: 600,
            external_noise_regex: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LifecycleCfg {
    #[serde(rename = "hotWindowDays")]
    pub hot_window_days: i64,
    #[serde(rename = "compressAfterDays")]
    pub compress_after_days: i64,
    #[serde(rename = "compressLargeClosedLogsBytes")]
    pub compress_large_closed_logs_bytes: u64,
    #[serde(rename = "compressLargeClosedLogsAfterHours")]
    pub compress_large_closed_logs_after_hours: i64,
    #[serde(rename = "reclaimCompressedAfterDays")]
    pub reclaim_compressed_after_days: i64,
    #[serde(rename = "reclaimStalePlainLogsAfterDays")]
    pub reclaim_stale_plain_logs_after_days: i64,
    #[serde(rename = "uncompressedLogWarnDays")]
    pub uncompressed_log_warn_days: i64,
    #[serde(rename = "maxTotalStorageMb")]
    pub max_total_storage_mb: f64,
    #[serde(rename = "neverDelete")]
    pub never_delete: Vec<String>,
    #[serde(rename = "protectedPatterns")]
    pub protected_patterns: Vec<String>,
}

impl Default for LifecycleCfg {
    fn default() -> Self {
        Self {
            hot_window_days: 3,
            compress_after_days: 3,
            compress_large_closed_logs_bytes: 65_536,
            compress_large_closed_logs_after_hours: 12,
            reclaim_compressed_after_days: 7,
            reclaim_stale_plain_logs_after_days: 7,
            uncompressed_log_warn_days: super::catalog::DEFAULT_UNCOMPRESSED_LOG_WARN_DAYS,
            max_total_storage_mb: 50.0,
            never_delete: catalog::DEFAULT_LOG_NEVER_DELETE
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            protected_patterns: catalog::DEFAULT_LOG_PROTECTED_PATTERNS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ComponentRotationCfg {
    #[serde(rename = "maxFileBytes")]
    pub max_file_bytes: u64,
    #[serde(rename = "keepArchives")]
    pub keep_archives: usize,
    #[serde(rename = "mirrorWarnErrorToCentral")]
    pub mirror_warn_error_to_central: bool,
    #[serde(rename = "redactLines")]
    pub redact_lines: bool,
}

impl Default for ComponentRotationCfg {
    fn default() -> Self {
        Self {
            max_file_bytes: 1_048_576,
            keep_archives: 5,
            mirror_warn_error_to_central: true,
            redact_lines: true,
        }
    }
}

/// Separate logging configuration for hosted third-party apps, companions, and optional user tasks.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ThirdPartyLogCfg {
    pub enabled: bool,
    #[serde(rename = "separateDir")]
    pub separate_dir: String,
    #[serde(rename = "defaultMinLevel")]
    pub default_min_level: String,
    #[serde(rename = "maxFileBytes")]
    pub max_file_bytes: u64,
    #[serde(rename = "keepArchives")]
    pub keep_archives: usize,
    #[serde(rename = "mirrorWarnErrorToCentral")]
    pub mirror_warn_error_to_central: bool,
    #[serde(rename = "redactLines")]
    pub redact_lines: bool,
}

impl Default for ThirdPartyLogCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            separate_dir: catalog::DIR_COMPANIONS.to_owned(),
            default_min_level: "INFO".to_owned(),
            max_file_bytes: 2_097_152,
            keep_archives: 4,
            mirror_warn_error_to_central: true,
            redact_lines: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WinEventLogCfg {
    pub enabled: bool,
    #[serde(rename = "sourceName")]
    pub source_name: String,
    #[serde(rename = "minLevel")]
    pub min_level: String,
}

impl Default for WinEventLogCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            source_name: "Maint".to_owned(),
            min_level: "ERROR".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(default)]
pub struct LoggingPolicy {
    pub schema: u32,
    pub updated: String,
    #[serde(rename = "centralJsonl")]
    pub central_jsonl: String,
    #[serde(rename = "centralText")]
    pub central_text: String,
    #[serde(rename = "maxFileBytes")]
    pub max_file_bytes: u64,
    #[serde(rename = "keepArchives")]
    pub keep_archives: usize,
    #[serde(rename = "minLevel")]
    pub min_level: String,
    #[serde(rename = "componentLevels")]
    pub component_levels: std::collections::BTreeMap<String, String>,
    #[serde(rename = "stormDedupSecs")]
    pub storm_dedup_secs: u64,
    #[serde(rename = "stormBurstCacheSize")]
    pub storm_burst_cache_size: usize,
    #[serde(rename = "redactUserPaths")]
    pub redact_user_paths: bool,
    #[serde(rename = "componentRotation")]
    pub component_rotation: ComponentRotationCfg,
    #[serde(rename = "thirdParty")]
    pub third_party: ThirdPartyLogCfg,
    #[serde(rename = "winEventLog")]
    pub win_event_log: WinEventLogCfg,
    #[serde(rename = "historyMetricsMaxRows")]
    pub history_metrics_max_rows: usize,
    #[serde(rename = "bootSnapshotsMaxRows")]
    pub boot_snapshots_max_rows: usize,
    #[serde(rename = "resourceSpikesMaxRows")]
    pub resource_spikes_max_rows: usize,
    #[serde(rename = "gcLedgerMaxRows")]
    pub gc_ledger_max_rows: usize,
    #[serde(rename = "bootSnapshotKeepDays")]
    pub boot_snapshot_keep_days: i64,
    #[serde(rename = "rollbackBackupKeepDays")]
    pub rollback_backup_keep_days: i64,
    #[serde(rename = "daemonLogRotateBytes")]
    pub daemon_log_rotate_bytes: u64,
    #[serde(rename = "daemonLogKeepFiles")]
    pub daemon_log_keep_files: usize,
    #[serde(rename = "asyncRingCapacity")]
    pub async_ring_capacity: usize,
    #[serde(rename = "asyncBatchLimit")]
    pub async_batch_limit: usize,
    #[serde(rename = "asyncLingerMs")]
    pub async_linger_ms: u64,
    #[serde(rename = "lockWaitMs")]
    pub lock_wait_ms: u64,
    #[serde(rename = "domainClassifierOverrides")]
    pub domain_classifier_overrides: Vec<DomainClassifierRuleSpec>,
    #[serde(rename = "customSecretPrefixes")]
    pub custom_secret_prefixes: Vec<String>,
    #[serde(rename = "trendMaxRows")]
    pub trend_max_rows: usize,
    #[serde(rename = "trendMinIntervalSec")]
    pub trend_min_interval_sec: f64,
    #[serde(rename = "appLogRetention")]
    pub app_log_retention: super::policy::AppLogRetentionCfg,
    #[serde(rename = "telemetryDigest")]
    pub telemetry_digest: super::telemetry_cfg::TelemetryDigestCfg,
    pub distill: DistillCfg,
    pub lifecycle: LifecycleCfg,
}

/// Semantic alias highlighting that `LoggingPolicy` is the unified logging + retention + telemetry config domain.
pub type ObservabilityConfig = LoggingPolicy;

impl Default for LoggingPolicy {
    fn default() -> Self {
        Self {
            schema: 5,
            updated: String::new(),
            central_jsonl: catalog::FILE_MAINT_EVENTS_JSONL.to_owned(),
            central_text: catalog::FILE_MAINTENANCE_LOG.to_owned(),
            max_file_bytes: 2_097_152,
            keep_archives: 6,
            min_level: "INFO".to_owned(),
            component_levels: std::collections::BTreeMap::new(),
            storm_dedup_secs: 10,
            storm_burst_cache_size: 64,
            redact_user_paths: false,
            component_rotation: ComponentRotationCfg::default(),
            third_party: ThirdPartyLogCfg::default(),
            win_event_log: WinEventLogCfg::default(),
            history_metrics_max_rows: 90,
            boot_snapshots_max_rows: 30,
            resource_spikes_max_rows: 40,
            gc_ledger_max_rows: 5000,
            boot_snapshot_keep_days: 60,
            rollback_backup_keep_days: 30,
            daemon_log_rotate_bytes: 512 * 1024,
            daemon_log_keep_files: 5,
            async_ring_capacity: catalog::DEFAULT_ASYNC_LOG_RING_CAPACITY,
            async_batch_limit: catalog::DEFAULT_ASYNC_LOG_BATCH_LIMIT,
            async_linger_ms: catalog::DEFAULT_ASYNC_LOG_LINGER_MS,
            lock_wait_ms: catalog::DEFAULT_ASYNC_LOG_LOCK_WAIT_MS,
            domain_classifier_overrides: Vec::new(),
            custom_secret_prefixes: Vec::new(),
            trend_max_rows: super::policy::DEFAULT_TREND_MAX_ROWS,
            trend_min_interval_sec: super::policy::DEFAULT_TREND_MIN_INTERVAL_SEC,
            app_log_retention: super::policy::AppLogRetentionCfg::default(),
            telemetry_digest: super::telemetry_cfg::TelemetryDigestCfg::default(),
            distill: DistillCfg::default(),
            lifecycle: LifecycleCfg::default(),
        }
    }
}

impl LoggingPolicy {
    /// Resolve daemon text log rotation ceiling (`daemonLogRotateBytes`, default 512 KiB).
    #[must_use]
    pub fn resolved_daemon_log_rotate_bytes(&self) -> u64 {
        super::or_pos_u64(
            self.daemon_log_rotate_bytes,
            catalog::DEFAULT_USER_DAEMON_LOG_MAX_BYTES,
        )
    }

    /// Resolve daemon rotated archive count (`daemonLogKeepFiles`, default 5).
    #[must_use]
    pub fn resolved_daemon_log_keep_files(&self) -> usize {
        super::or_pos_usize(
            self.daemon_log_keep_files,
            catalog::DEFAULT_USER_DAEMON_LOG_KEEP_FILES,
        )
    }

    #[must_use]
    pub fn resolved_async_ring_capacity(&self) -> usize {
        super::or_pos_usize(
            self.async_ring_capacity,
            catalog::DEFAULT_ASYNC_LOG_RING_CAPACITY,
        )
    }

    #[must_use]
    pub fn resolved_async_batch_limit(&self) -> usize {
        super::or_pos_usize(
            self.async_batch_limit,
            catalog::DEFAULT_ASYNC_LOG_BATCH_LIMIT,
        )
    }

    #[must_use]
    pub fn resolved_async_linger_ms(&self) -> u64 {
        super::or_pos_u64(self.async_linger_ms, catalog::DEFAULT_ASYNC_LOG_LINGER_MS)
    }

    #[must_use]
    pub fn resolved_lock_wait_ms(&self) -> u64 {
        super::or_pos_u64(self.lock_wait_ms, catalog::DEFAULT_ASYNC_LOG_LOCK_WAIT_MS)
    }

    /// Resolve runtime trend retention row limit (`trendMaxRows`, default `DEFAULT_TREND_MAX_ROWS`).
    #[must_use]
    pub fn resolved_trend_max_rows(&self) -> usize {
        super::or_pos_usize(self.trend_max_rows, super::policy::DEFAULT_TREND_MAX_ROWS)
    }

    /// Resolve minimum runtime trend append interval in seconds (`trendMinIntervalSec`).
    #[must_use]
    pub fn resolved_trend_min_interval_sec(&self) -> f64 {
        super::or_pos_f64(
            self.trend_min_interval_sec,
            super::policy::DEFAULT_TREND_MIN_INTERVAL_SEC,
        )
    }
    /// Resolve age threshold (days) beyond which uncompressed loose log artifacts trigger `CON-LOG-01`.
    #[must_use]
    pub fn resolved_uncompressed_log_warn_days(&self) -> i64 {
        if self.lifecycle.uncompressed_log_warn_days > 0 {
            self.lifecycle.uncompressed_log_warn_days
        } else if self.lifecycle.compress_after_days > 0 {
            self.lifecycle.compress_after_days
        } else {
            super::catalog::DEFAULT_UNCOMPRESSED_LOG_WARN_DAYS
        }
    }

    /// Load and validate logging policy from `path` (merging optional `*.local.json` sibling overlay).
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let merged = super::load_json_with_local_overlay(path)?;
        let parsed: Self = super::parse_json_value(&merged)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Canonical path to `<main_dir>\config\logging-policy.json` (no cross-file jump pointer).
    #[must_use]
    pub fn resolve_policy_candidate_path(main_dir: &Path) -> PathBuf {
        super::HomePaths::new(main_dir).logging_policy()
    }

    /// Missing layers are optional. Invalid layers must reach callers that retain a last good value.
    pub fn load_from_main_dir(main_dir: &Path) -> Result<Self> {
        let hp = super::HomePaths::new(main_dir);
        Self::load_layers(&hp.logging_policy(), &hp.logging_policy_local())
    }

    pub(crate) fn load_layers(base: &Path, local: &Path) -> Result<Self> {
        let overlay = super::read_optional_overlay(local)?;
        let mut value = if base.try_exists()? {
            crate::sync::read_json_no_bom(base)?
        } else if overlay.is_some() {
            crate::to_json_value(Self::default())?
        } else {
            return Ok(Self::default());
        };
        if let Some(overlay) = overlay {
            super::merge_json_overlay(&mut value, overlay);
        }
        let parsed: Self = super::parse_json_value(&value)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Best effort for callers without a previous snapshot.
    #[must_use]
    pub fn load_or_default(main_dir: &Path) -> Self {
        Self::load_from_main_dir(main_dir).unwrap_or_default()
    }

    pub fn validate(&self) -> Result<()> {
        for (label, rx) in [
            ("distill.anomalyRegex", &self.distill.anomaly_regex),
            ("distill.ignoreLineRegex", &self.distill.ignore_line_regex),
            (
                "distill.externalNoiseRegex",
                &self.distill.external_noise_regex,
            ),
        ] {
            if !rx.trim().is_empty() && crate::pool::global_regex_pool().get_or_compile(rx).is_err()
            {
                return Err(MaintError::InvalidConfig(format!(
                    "invalid regex in {label}: {rx}"
                )));
            }
        }
        for pat in &self.lifecycle.protected_patterns {
            if !pat.trim().is_empty()
                && crate::pool::global_regex_pool()
                    .get_or_compile(pat)
                    .is_err()
            {
                return Err(MaintError::InvalidConfig(format!(
                    "invalid regex in lifecycle.protectedPatterns: {pat}"
                )));
            }
        }
        if self.lifecycle.max_total_storage_mb < 0.0 {
            return Err(MaintError::InvalidConfig(
                "lifecycle.maxTotalStorageMb must be non-negative".to_owned(),
            ));
        }
        if crate::logging::LogLevel::parse_strict(&self.min_level).is_none() {
            return Err(MaintError::InvalidConfig(format!(
                "invalid LoggingPolicy.minLevel `{}` (expected TRACE|DEBUG|INFO|WARN|ERROR|FATAL)",
                self.min_level
            )));
        }
        for (comp, lv) in &self.component_levels {
            if crate::logging::LogLevel::parse_strict(lv).is_none() {
                return Err(MaintError::InvalidConfig(format!(
                    "invalid LoggingPolicy.componentLevels.{comp} `{lv}`"
                )));
            }
        }
        if crate::logging::LogLevel::parse_strict(&self.win_event_log.min_level).is_none() {
            return Err(MaintError::InvalidConfig(format!(
                "invalid LoggingPolicy.winEventLog.minLevel `{}`",
                self.win_event_log.min_level
            )));
        }
        if self.component_rotation.max_file_bytes < 4096 {
            return Err(MaintError::InvalidConfig(
                "componentRotation.maxFileBytes must be >= 4096".to_owned(),
            ));
        }
        if self.component_rotation.keep_archives < 1 {
            return Err(MaintError::InvalidConfig(
                "componentRotation.keepArchives must be >= 1".to_owned(),
            ));
        }
        if crate::logging::LogLevel::parse_strict(&self.third_party.default_min_level).is_none() {
            return Err(MaintError::InvalidConfig(format!(
                "invalid LoggingPolicy.thirdParty.defaultMinLevel `{}`",
                self.third_party.default_min_level
            )));
        }
        let sd = self.third_party.separate_dir.trim();
        if sd.is_empty() || sd.contains("..") || sd.contains(['/', '\\', ':', '\0']) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid LoggingPolicy.thirdParty.separateDir `{}`",
                self.third_party.separate_dir
            )));
        }
        if self.third_party.max_file_bytes < 4096 {
            return Err(MaintError::InvalidConfig(
                "thirdParty.maxFileBytes must be >= 4096".to_owned(),
            ));
        }
        if self.third_party.keep_archives < 1 {
            return Err(MaintError::InvalidConfig(
                "thirdParty.keepArchives must be >= 1".to_owned(),
            ));
        }
        self.telemetry_digest.validate()?;
        Ok(())
    }

    /// Resolve effective minimum [`crate::logging::LogLevel`] for `component`.
    #[must_use]
    pub fn resolved_min_level(&self, component: &str) -> crate::logging::LogLevel {
        if !component.is_empty() {
            if let Some((_, lv)) = self
                .component_levels
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(component))
                && let Some(parsed) = crate::logging::LogLevel::parse_strict(lv)
            {
                return parsed;
            }
            if crate::logging::is_third_party_component(component)
                && let Some(parsed) =
                    crate::logging::LogLevel::parse_strict(&self.third_party.default_min_level)
            {
                return parsed;
            }
        }
        crate::logging::LogLevel::parse_strict(&self.min_level)
            .unwrap_or(crate::logging::LogLevel::Info)
    }
}
