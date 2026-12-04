use crate::config::{catalog, expand_env_vars};
use crate::error::{MaintError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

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
    pub external_read_only_sources: Vec<String>,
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
    #[serde(rename = "reclaimLegacyUncompressedAfterDays")]
    pub reclaim_legacy_uncompressed_after_days: i64,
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
            reclaim_compressed_after_days: 14,
            reclaim_legacy_uncompressed_after_days: 7,
            uncompressed_log_warn_days: super::catalog::DEFAULT_UNCOMPRESSED_LOG_WARN_DAYS,
            max_total_storage_mb: 50.0,
            never_delete: vec![
                catalog::FILE_MAINT_EVENTS_JSONL.to_owned(),
                catalog::FILE_MAINTENANCE_LOG.to_owned(),
                catalog::FILE_AUDIT_LOG.to_owned(),
                catalog::FILE_AUDIT_LATEST_MD.to_owned(),
                catalog::FILE_AUDIT_LATEST_JSON.to_owned(),
                catalog::FILE_AUTOGC_LATEST_MD.to_owned(),
                catalog::FILE_AUTOGC_LATEST_JSON.to_owned(),
                catalog::FILE_AUTOGC_PATHS_JSON.to_owned(),
                catalog::FILE_CONTEXT_AUDIT_LATEST_MD.to_owned(),
                catalog::FILE_CONTEXT_AUDIT_LATEST_JSON.to_owned(),
                catalog::FILE_CONTEXT_HISTORY_JSONL.to_owned(),
                catalog::FILE_GC_TREND_LATEST_MD.to_owned(),
                catalog::FILE_GC_TREND_LATEST_JSON.to_owned(),
                catalog::FILE_MEMCACHE_TREND_LATEST_MD.to_owned(),
                catalog::FILE_MEMCACHE_TREND_LATEST_JSON.to_owned(),
                catalog::FILE_GC_LEDGER_JSONL.to_owned(),
                catalog::FILE_HISTORY_METRICS_JSONL.to_owned(),
                catalog::FILE_BOOT_SNAPSHOTS_JSONL.to_owned(),
                catalog::FILE_RESOURCE_SPIKES_JSONL.to_owned(),
                catalog::FILE_RUNTIME_TREND_JSONL.to_owned(),
                catalog::FILE_RUNTIME_GOVERNOR_STATE_JSON.to_owned(),
                catalog::FILE_ELEVATED_SNAPSHOT_JSON.to_owned(),
                catalog::FILE_DISTILL_INDEX_JSON.to_owned(),
                catalog::FILE_INCIDENTS_INDEX_JSON.to_owned(),
            ],
            protected_patterns: vec![
                r"^devdrive-setup\.log$".to_owned(),
                r"^boot-opt-backup-.*\.json(?:\.gz)?$".to_owned(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingPolicy {
    pub schema: u32,
    pub updated: String,
    #[serde(rename = "logDir")]
    pub log_dir: String,
    #[serde(rename = "reportDir")]
    pub report_dir: String,
    #[serde(rename = "incidentDir")]
    pub incident_dir: String,
    #[serde(rename = "centralJsonl")]
    pub central_jsonl: String,
    #[serde(rename = "centralText")]
    pub central_text: String,
    #[serde(rename = "maxFileBytes")]
    pub max_file_bytes: u64,
    #[serde(rename = "keepArchives")]
    pub keep_archives: usize,
    #[serde(rename = "historyMetricsMaxRows")]
    pub history_metrics_max_rows: usize,
    #[serde(rename = "bootSnapshotsMaxRows")]
    pub boot_snapshots_max_rows: usize,
    #[serde(rename = "resourceSpikesMaxRows")]
    pub resource_spikes_max_rows: usize,
    #[serde(rename = "runtimeTrendMaxRows")]
    pub runtime_trend_max_rows: usize,
    #[serde(rename = "gcLedgerMaxRows")]
    pub gc_ledger_max_rows: usize,
    #[serde(rename = "bootSnapshotKeepDays")]
    pub boot_snapshot_keep_days: i64,
    #[serde(rename = "rollbackBackupKeepDays")]
    pub rollback_backup_keep_days: i64,
    pub distill: DistillCfg,
    pub lifecycle: LifecycleCfg,
}

impl Default for LoggingPolicy {
    fn default() -> Self {
        Self {
            schema: 3,
            updated: String::new(),
            log_dir: r"%LOCALAPPDATA%\PC-Maintenance\logs".to_owned(),
            report_dir: r"%LOCALAPPDATA%\PC-Maintenance\reports".to_owned(),
            incident_dir: r"%LOCALAPPDATA%\PC-Maintenance\logs\incidents".to_owned(),
            central_jsonl: "maintenance.jsonl".to_owned(),
            central_text: "maintenance.log".to_owned(),
            max_file_bytes: 2_097_152,
            keep_archives: 6,
            history_metrics_max_rows: 90,
            boot_snapshots_max_rows: 30,
            resource_spikes_max_rows: 40,
            runtime_trend_max_rows: super::policy::DEFAULT_TREND_MAX_ROWS,
            gc_ledger_max_rows: 5000,
            boot_snapshot_keep_days: 60,
            rollback_backup_keep_days: 30,
            distill: DistillCfg::default(),
            lifecycle: LifecycleCfg::default(),
        }
    }
}

impl LoggingPolicy {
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
        let parsed: Self = serde_json::from_value(merged)?;
        parsed.validate()?;
        Ok(parsed)
    }

    #[must_use]
    pub fn resolve_policy_candidate_path(main_dir: &Path) -> PathBuf {
        let pol_p = main_dir
            .join(super::catalog::DIR_CONFIG)
            .join(super::catalog::FILE_POLICY_JSON);
        let cfg_rel = super::load_json_with_local_overlay(&pol_p)
            .ok()
            .and_then(|v| {
                v.get("logging_policy_path")
                    .and_then(|x| x.as_str())
                    .map(ToOwned::to_owned)
            })
            .filter(|s| !s.trim().is_empty());

        cfg_rel
            .map(|r| {
                let exp = expand_env_vars(&r);
                let p = PathBuf::from(&exp);
                if p.is_absolute() {
                    p
                } else {
                    main_dir.join(p)
                }
            })
            .filter(|p| p.is_file())
            .unwrap_or_else(|| {
                main_dir
                    .join(super::catalog::DIR_CONFIG)
                    .join(super::catalog::FILE_LOGGING_POLICY_JSON)
            })
    }

    #[must_use]
    pub fn load_or_default(main_dir: &Path) -> Self {
        let candidate = Self::resolve_policy_candidate_path(main_dir);
        Self::load_from_path(&candidate).unwrap_or_default()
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
        Ok(())
    }
}
