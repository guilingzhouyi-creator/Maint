mod git_gc;

pub use git_gc::{CleanBehaviorCfg, GitGcCfg};

use super::*;

#[derive(Debug, Clone, Serialize)]
#[serde(default)]
pub struct AutoGcCfg {
    pub auto_safe_tier1: bool,
    pub tier1_max_item_gb: f64,
    pub tier1_max_item_unbounded: bool,
    pub auto_prune_dev_drive_below_gb: f64,
    pub governor_auto_trigger: bool,
    pub governor_dev_yellow_cooldown_hours: f64,
    pub governor_system_low_cooldown_hours: f64,
    pub governor_busy_backoff_minutes: f64,
    pub watermark_mode: String,
    pub watermark_yellow_gb: f64,
    pub watermark_red_gb: f64,
    pub watermark_yellow_pct: f64,
    pub watermark_red_pct: f64,
    pub sccache_cap_green_gb: f64,
    pub sccache_cap_yellow_gb: f64,
    pub sccache_cap_red_gb: f64,
    pub sccache_min_file_age_hours: f64,
    pub gradle_keep_versions: usize,
    pub openviking_min_files: usize,
    pub boot_quiet_minutes: Option<f64>,
    pub cargo_cap_green_mb: u64,
    pub cargo_cap_yellow_mb: u64,
    pub cargo_cap_red_mb: u64,
    pub cargo_sweep_days_green: u64,
    pub cargo_sweep_days_pressure: u64,
    pub cargo_bucket_min_report_mb: u64,
    pub cargo_incremental_window_hours: f64,
    pub cargo_incremental_keep_sessions: usize,
    pub dormant_min_age_days: f64,
    pub dormant_tool_min_mb: u64,
    pub dormant_artifact_min_mb: u64,
    pub dormant_skip_extra: Vec<String>,
    pub sqlite_vacuum_min_freelist_pct: f64,
    pub sqlite_vacuum_min_wal_mb: u64,
    pub lzx_blocked_substrings_extra: Vec<String>,
    pub watched_data_drives: Vec<String>,
    pub data_drive_yellow_gb: f64,
    pub data_drive_red_gb: f64,
    pub wof_algorithm: String,
    pub wof_entropy_skip_threshold: f64,
    pub wof_skip_extensions_extra: Vec<String>,
    pub compact_vhdx_native: bool,
    pub auto_clean_dormant_artifacts: bool,
    pub auto_dedup_refs_clone: bool,
    pub auto_dedup_ntfs_hardlink: bool,
    pub immutable_dedup_roots: Vec<String>,
    pub auto_sparse_punch_cold: bool,
    pub sparse_punch_min_mb: u64,
    pub sparse_punch_extensions: Vec<String>,
    pub wof_cold_compress_roots: Vec<String>,
    pub wof_cold_min_age_days: f64,
    pub wof_min_savings_pct: f64,
    pub blindspot_vendor_safelist_replace: bool,
    pub blindspot_container_dirs: Vec<String>,
    pub atomic_cache_leaf_dirs: Vec<String>,
    pub cargo_pruner_mode: String,
    pub prune_in_repo_targets: bool,
    pub preserve_cargo_binaries: bool,
    pub gc_protected_roots: Vec<String>,
    pub dormant_subcache_independent_age: bool,
    pub dormant_include_nested_artifacts: bool,
    /// Opt-in read-only reporting of dormant/Git bloat inside paths protected by `protected_prefixes` or `gc_protected_roots`.
    pub report_protected_dev_artifacts: bool,
    pub git_gc: GitGcCfg,
    pub extra_cargo_target_parents: Vec<String>,
    pub isolated_target_prefixes: Vec<String>,
    pub isolated_target_min_idle_hours: f64,
    pub isolated_target_empty_idle_hours: f64,
    pub isolated_target_min_report_mb: u64,
    pub isolated_target_total_warn_mb: u64,
    pub safe_auto_clean_isolated_targets: bool,
    pub project_discovery_max_depth: usize,
    pub cold_asset_max_depth: usize,
    pub hotspot_drilldown_depth: usize,
}

impl AutoGcCfg {
    pub(crate) fn from_json_map(
        map: serde_json::Map<String, serde_json::Value>,
    ) -> std::result::Result<Self, String> {
        use crate::config::compact_de::assign_field;
        let mut out = Self::default();
        for (k, v) in map {
            match k.as_str() {
                "auto_safe_tier1" => assign_field("auto_safe_tier1", &mut out.auto_safe_tier1, v)?,
                "tier1_max_item_gb" => {
                    assign_field("tier1_max_item_gb", &mut out.tier1_max_item_gb, v)?
                }
                "tier1_max_item_unbounded" => assign_field(
                    "tier1_max_item_unbounded",
                    &mut out.tier1_max_item_unbounded,
                    v,
                )?,
                "auto_prune_dev_drive_below_gb" => assign_field(
                    "auto_prune_dev_drive_below_gb",
                    &mut out.auto_prune_dev_drive_below_gb,
                    v,
                )?,
                "governor_auto_trigger" => {
                    assign_field("governor_auto_trigger", &mut out.governor_auto_trigger, v)?
                }
                "governor_dev_yellow_cooldown_hours" => assign_field(
                    "governor_dev_yellow_cooldown_hours",
                    &mut out.governor_dev_yellow_cooldown_hours,
                    v,
                )?,
                "governor_system_low_cooldown_hours" => assign_field(
                    "governor_system_low_cooldown_hours",
                    &mut out.governor_system_low_cooldown_hours,
                    v,
                )?,
                "governor_busy_backoff_minutes" => assign_field(
                    "governor_busy_backoff_minutes",
                    &mut out.governor_busy_backoff_minutes,
                    v,
                )?,
                "watermark_mode" => assign_field("watermark_mode", &mut out.watermark_mode, v)?,
                "watermark_yellow_gb" => {
                    assign_field("watermark_yellow_gb", &mut out.watermark_yellow_gb, v)?
                }
                "watermark_red_gb" => {
                    assign_field("watermark_red_gb", &mut out.watermark_red_gb, v)?
                }
                "watermark_yellow_pct" => {
                    assign_field("watermark_yellow_pct", &mut out.watermark_yellow_pct, v)?
                }
                "watermark_red_pct" => {
                    assign_field("watermark_red_pct", &mut out.watermark_red_pct, v)?
                }
                "sccache_cap_green_gb" => {
                    assign_field("sccache_cap_green_gb", &mut out.sccache_cap_green_gb, v)?
                }
                "sccache_cap_yellow_gb" => {
                    assign_field("sccache_cap_yellow_gb", &mut out.sccache_cap_yellow_gb, v)?
                }
                "sccache_cap_red_gb" => {
                    assign_field("sccache_cap_red_gb", &mut out.sccache_cap_red_gb, v)?
                }
                "sccache_min_file_age_hours" => assign_field(
                    "sccache_min_file_age_hours",
                    &mut out.sccache_min_file_age_hours,
                    v,
                )?,
                "gradle_keep_versions" => {
                    assign_field("gradle_keep_versions", &mut out.gradle_keep_versions, v)?
                }
                "openviking_min_files" => {
                    assign_field("openviking_min_files", &mut out.openviking_min_files, v)?
                }
                "boot_quiet_minutes" => {
                    assign_field("boot_quiet_minutes", &mut out.boot_quiet_minutes, v)?
                }
                "cargo_cap_green_mb" => {
                    assign_field("cargo_cap_green_mb", &mut out.cargo_cap_green_mb, v)?
                }
                "cargo_cap_yellow_mb" => {
                    assign_field("cargo_cap_yellow_mb", &mut out.cargo_cap_yellow_mb, v)?
                }
                "cargo_cap_red_mb" => {
                    assign_field("cargo_cap_red_mb", &mut out.cargo_cap_red_mb, v)?
                }
                "cargo_sweep_days_green" => {
                    assign_field("cargo_sweep_days_green", &mut out.cargo_sweep_days_green, v)?
                }
                "cargo_sweep_days_pressure" => assign_field(
                    "cargo_sweep_days_pressure",
                    &mut out.cargo_sweep_days_pressure,
                    v,
                )?,
                "cargo_bucket_min_report_mb" => assign_field(
                    "cargo_bucket_min_report_mb",
                    &mut out.cargo_bucket_min_report_mb,
                    v,
                )?,
                "cargo_incremental_window_hours" => assign_field(
                    "cargo_incremental_window_hours",
                    &mut out.cargo_incremental_window_hours,
                    v,
                )?,
                "cargo_incremental_keep_sessions" => assign_field(
                    "cargo_incremental_keep_sessions",
                    &mut out.cargo_incremental_keep_sessions,
                    v,
                )?,
                "dormant_min_age_days" => {
                    assign_field("dormant_min_age_days", &mut out.dormant_min_age_days, v)?
                }
                "dormant_tool_min_mb" => {
                    assign_field("dormant_tool_min_mb", &mut out.dormant_tool_min_mb, v)?
                }
                "dormant_artifact_min_mb" => assign_field(
                    "dormant_artifact_min_mb",
                    &mut out.dormant_artifact_min_mb,
                    v,
                )?,
                "dormant_skip_extra" => {
                    assign_field("dormant_skip_extra", &mut out.dormant_skip_extra, v)?
                }
                "sqlite_vacuum_min_freelist_pct" => assign_field(
                    "sqlite_vacuum_min_freelist_pct",
                    &mut out.sqlite_vacuum_min_freelist_pct,
                    v,
                )?,
                "sqlite_vacuum_min_wal_mb" => assign_field(
                    "sqlite_vacuum_min_wal_mb",
                    &mut out.sqlite_vacuum_min_wal_mb,
                    v,
                )?,
                "lzx_blocked_substrings_extra" => assign_field(
                    "lzx_blocked_substrings_extra",
                    &mut out.lzx_blocked_substrings_extra,
                    v,
                )?,
                "watched_data_drives" => {
                    assign_field("watched_data_drives", &mut out.watched_data_drives, v)?
                }
                "data_drive_yellow_gb" => {
                    assign_field("data_drive_yellow_gb", &mut out.data_drive_yellow_gb, v)?
                }
                "data_drive_red_gb" => {
                    assign_field("data_drive_red_gb", &mut out.data_drive_red_gb, v)?
                }
                "wof_algorithm" => assign_field("wof_algorithm", &mut out.wof_algorithm, v)?,
                "wof_entropy_skip_threshold" => assign_field(
                    "wof_entropy_skip_threshold",
                    &mut out.wof_entropy_skip_threshold,
                    v,
                )?,
                "wof_skip_extensions_extra" => assign_field(
                    "wof_skip_extensions_extra",
                    &mut out.wof_skip_extensions_extra,
                    v,
                )?,
                "compact_vhdx_native" => {
                    assign_field("compact_vhdx_native", &mut out.compact_vhdx_native, v)?
                }
                "auto_clean_dormant_artifacts" => assign_field(
                    "auto_clean_dormant_artifacts",
                    &mut out.auto_clean_dormant_artifacts,
                    v,
                )?,
                "auto_dedup_refs_clone" => {
                    assign_field("auto_dedup_refs_clone", &mut out.auto_dedup_refs_clone, v)?
                }
                "auto_dedup_ntfs_hardlink" => assign_field(
                    "auto_dedup_ntfs_hardlink",
                    &mut out.auto_dedup_ntfs_hardlink,
                    v,
                )?,
                "immutable_dedup_roots" => {
                    assign_field("immutable_dedup_roots", &mut out.immutable_dedup_roots, v)?
                }
                "auto_sparse_punch_cold" => {
                    assign_field("auto_sparse_punch_cold", &mut out.auto_sparse_punch_cold, v)?
                }
                "sparse_punch_min_mb" => {
                    assign_field("sparse_punch_min_mb", &mut out.sparse_punch_min_mb, v)?
                }
                "sparse_punch_extensions" => assign_field(
                    "sparse_punch_extensions",
                    &mut out.sparse_punch_extensions,
                    v,
                )?,
                "wof_cold_compress_roots" => assign_field(
                    "wof_cold_compress_roots",
                    &mut out.wof_cold_compress_roots,
                    v,
                )?,
                "wof_cold_min_age_days" => {
                    assign_field("wof_cold_min_age_days", &mut out.wof_cold_min_age_days, v)?
                }
                "wof_min_savings_pct" => {
                    assign_field("wof_min_savings_pct", &mut out.wof_min_savings_pct, v)?
                }
                "blindspot_vendor_safelist_replace" => assign_field(
                    "blindspot_vendor_safelist_replace",
                    &mut out.blindspot_vendor_safelist_replace,
                    v,
                )?,
                "blindspot_container_dirs" => assign_field(
                    "blindspot_container_dirs",
                    &mut out.blindspot_container_dirs,
                    v,
                )?,
                "atomic_cache_leaf_dirs" => {
                    assign_field("atomic_cache_leaf_dirs", &mut out.atomic_cache_leaf_dirs, v)?
                }
                "cargo_pruner_mode" => {
                    assign_field("cargo_pruner_mode", &mut out.cargo_pruner_mode, v)?
                }
                "prune_in_repo_targets" => {
                    assign_field("prune_in_repo_targets", &mut out.prune_in_repo_targets, v)?
                }
                "preserve_cargo_binaries" => assign_field(
                    "preserve_cargo_binaries",
                    &mut out.preserve_cargo_binaries,
                    v,
                )?,
                "gc_protected_roots" => {
                    assign_field("gc_protected_roots", &mut out.gc_protected_roots, v)?
                }
                "dormant_subcache_independent_age" => assign_field(
                    "dormant_subcache_independent_age",
                    &mut out.dormant_subcache_independent_age,
                    v,
                )?,
                "dormant_include_nested_artifacts" => assign_field(
                    "dormant_include_nested_artifacts",
                    &mut out.dormant_include_nested_artifacts,
                    v,
                )?,
                "report_protected_dev_artifacts" => assign_field(
                    "report_protected_dev_artifacts",
                    &mut out.report_protected_dev_artifacts,
                    v,
                )?,
                "git_gc" => assign_field("git_gc", &mut out.git_gc, v)?,
                "extra_cargo_target_parents" => assign_field(
                    "extra_cargo_target_parents",
                    &mut out.extra_cargo_target_parents,
                    v,
                )?,
                "isolated_target_prefixes" => assign_field(
                    "isolated_target_prefixes",
                    &mut out.isolated_target_prefixes,
                    v,
                )?,
                "isolated_target_min_idle_hours" => assign_field(
                    "isolated_target_min_idle_hours",
                    &mut out.isolated_target_min_idle_hours,
                    v,
                )?,
                "isolated_target_empty_idle_hours" => assign_field(
                    "isolated_target_empty_idle_hours",
                    &mut out.isolated_target_empty_idle_hours,
                    v,
                )?,
                "isolated_target_min_report_mb" => assign_field(
                    "isolated_target_min_report_mb",
                    &mut out.isolated_target_min_report_mb,
                    v,
                )?,
                "isolated_target_total_warn_mb" => assign_field(
                    "isolated_target_total_warn_mb",
                    &mut out.isolated_target_total_warn_mb,
                    v,
                )?,
                "safe_auto_clean_isolated_targets" => assign_field(
                    "safe_auto_clean_isolated_targets",
                    &mut out.safe_auto_clean_isolated_targets,
                    v,
                )?,
                "project_discovery_max_depth" => assign_field(
                    "project_discovery_max_depth",
                    &mut out.project_discovery_max_depth,
                    v,
                )?,
                "cold_asset_max_depth" => {
                    assign_field("cold_asset_max_depth", &mut out.cold_asset_max_depth, v)?
                }
                "hotspot_drilldown_depth" => assign_field(
                    "hotspot_drilldown_depth",
                    &mut out.hotspot_drilldown_depth,
                    v,
                )?,
                _ => {}
            }
        }
        Ok(out)
    }
}

impl crate::config::compact_de::FromJsonVal for AutoGcCfg {
    fn from_json_val(val: serde_json::Value) -> std::result::Result<Self, String> {
        Self::from_json_map(crate::config::compact_de::expect_obj_map(val)?)
    }
}

impl<'de> Deserialize<'de> for AutoGcCfg {
    fn deserialize<D: serde::de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        crate::config::compact_de::deserialize_obj_with(deserializer, Self::from_json_map)
    }
}

impl Default for AutoGcCfg {
    fn default() -> Self {
        Self {
            auto_safe_tier1: false,
            tier1_max_item_gb: DEFAULT_TIER1_MAX_ITEM_GB,
            tier1_max_item_unbounded: false,
            auto_prune_dev_drive_below_gb: DEFAULT_WATERMARK_YELLOW_GB,
            governor_auto_trigger: false,
            governor_dev_yellow_cooldown_hours: DEFAULT_GOV_DEV_YELLOW_COOLDOWN_H,
            governor_system_low_cooldown_hours: DEFAULT_GOV_SYSTEM_LOW_COOLDOWN_H,
            governor_busy_backoff_minutes: 5.0,
            watermark_mode: "gb".to_owned(),
            watermark_yellow_gb: DEFAULT_WATERMARK_YELLOW_GB,
            watermark_red_gb: DEFAULT_WATERMARK_RED_GB,
            watermark_yellow_pct: DEFAULT_WATERMARK_YELLOW_PCT,
            watermark_red_pct: DEFAULT_WATERMARK_RED_PCT,
            sccache_cap_green_gb: DEFAULT_SCCACHE_CAP_GREEN_GB,
            sccache_cap_yellow_gb: DEFAULT_SCCACHE_CAP_YELLOW_GB,
            sccache_cap_red_gb: DEFAULT_SCCACHE_CAP_RED_GB,
            sccache_min_file_age_hours: DEFAULT_SCCACHE_MIN_AGE_H,
            gradle_keep_versions: 2,
            openviking_min_files: 64,
            boot_quiet_minutes: None,
            cargo_cap_green_mb: DEFAULT_CARGO_CAP_GREEN_MB,
            cargo_cap_yellow_mb: DEFAULT_CARGO_CAP_YELLOW_MB,
            cargo_cap_red_mb: DEFAULT_CARGO_CAP_RED_MB,
            cargo_sweep_days_green: DEFAULT_CARGO_SWEEP_DAYS_GREEN,
            cargo_sweep_days_pressure: DEFAULT_CARGO_SWEEP_DAYS_PRESSURE,
            cargo_bucket_min_report_mb: DEFAULT_CARGO_BUCKET_MIN_REPORT_MB,
            cargo_incremental_window_hours: DEFAULT_CARGO_INCREMENTAL_WINDOW_H,
            cargo_incremental_keep_sessions: DEFAULT_CARGO_INCREMENTAL_KEEP_SESSIONS,
            dormant_min_age_days: DEFAULT_DORMANT_MIN_AGE_DAYS,
            dormant_tool_min_mb: DEFAULT_DORMANT_TOOL_MIN_MB,
            dormant_artifact_min_mb: DEFAULT_DORMANT_ARTIFACT_MIN_MB,
            dormant_skip_extra: Vec::new(),
            sqlite_vacuum_min_freelist_pct: DEFAULT_SQLITE_VACUUM_MIN_FREELIST_PCT,
            sqlite_vacuum_min_wal_mb: DEFAULT_SQLITE_VACUUM_MIN_WAL_MB,
            lzx_blocked_substrings_extra: Vec::new(),
            watched_data_drives: Vec::new(),
            data_drive_yellow_gb: 50.0,
            data_drive_red_gb: 25.0,
            wof_algorithm: "adaptive".to_owned(),
            wof_entropy_skip_threshold: crate::config::catalog::DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD,
            wof_skip_extensions_extra: Vec::new(),
            compact_vhdx_native: true,
            auto_clean_dormant_artifacts: false,
            auto_dedup_refs_clone: false,
            auto_dedup_ntfs_hardlink: false,
            immutable_dedup_roots: Vec::new(),
            auto_sparse_punch_cold: false,
            sparse_punch_min_mb: crate::config::catalog::DEFAULT_SPARSE_PUNCH_MIN_MB,
            sparse_punch_extensions: crate::config::catalog::DEFAULT_SPARSE_PUNCH_EXTENSIONS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            wof_cold_compress_roots: Vec::new(),
            wof_cold_min_age_days: 3.0,
            wof_min_savings_pct: 10.0,
            blindspot_vendor_safelist_replace: false,
            blindspot_container_dirs: Vec::new(),
            atomic_cache_leaf_dirs: Vec::new(),
            cargo_pruner_mode: "native".to_owned(),
            prune_in_repo_targets: true,
            preserve_cargo_binaries: true,
            gc_protected_roots: Vec::new(),
            dormant_subcache_independent_age: false,
            dormant_include_nested_artifacts: false,
            report_protected_dev_artifacts: false,
            git_gc: GitGcCfg::default(),
            extra_cargo_target_parents: Vec::new(),
            isolated_target_prefixes: vec![DEFAULT_ISOLATED_TARGET_PREFIX.to_owned()],
            isolated_target_min_idle_hours: DEFAULT_ISOLATED_TARGET_MIN_IDLE_HOURS,
            isolated_target_empty_idle_hours: DEFAULT_ISOLATED_TARGET_EMPTY_IDLE_HOURS,
            isolated_target_min_report_mb: DEFAULT_ISOLATED_TARGET_MIN_REPORT_MB,
            isolated_target_total_warn_mb: DEFAULT_ISOLATED_TARGET_TOTAL_WARN_MB,
            safe_auto_clean_isolated_targets: false,
            project_discovery_max_depth: DEFAULT_PROJECT_DISCOVERY_MAX_DEPTH,
            cold_asset_max_depth: DEFAULT_COLD_ASSET_MAX_DEPTH,
            hotspot_drilldown_depth: DEFAULT_HOTSPOT_DRILLDOWN_DEPTH,
        }
    }
}

impl AutoGcCfg {
    #[must_use]
    pub fn normalized_watermark_mode(&self) -> &'static str {
        if self.watermark_mode.trim().eq_ignore_ascii_case("pct") {
            "pct"
        } else {
            "gb"
        }
    }

    #[must_use]
    pub fn resolved_watermark_yellow_gb(&self) -> f64 {
        or_pos_f64(self.watermark_yellow_gb, DEFAULT_WATERMARK_YELLOW_GB)
    }

    #[must_use]
    pub fn resolved_watermark_red_gb(&self) -> f64 {
        or_pos_f64(self.watermark_red_gb, DEFAULT_WATERMARK_RED_GB)
    }

    #[must_use]
    pub fn resolved_watermark_yellow_pct(&self) -> f64 {
        or_pos_f64(self.watermark_yellow_pct, DEFAULT_WATERMARK_YELLOW_PCT).min(100.0)
    }

    #[must_use]
    pub fn resolved_watermark_red_pct(&self) -> f64 {
        or_pos_f64(self.watermark_red_pct, DEFAULT_WATERMARK_RED_PCT).min(100.0)
    }

    #[must_use]
    pub fn resolved_tier1_max_item_gb(&self) -> Option<f64> {
        if self.tier1_max_item_unbounded {
            None
        } else {
            Some(or_pos_f64(
                self.tier1_max_item_gb,
                DEFAULT_TIER1_MAX_ITEM_GB,
            ))
        }
    }

    #[must_use]
    pub fn resolved_gov_dev_yellow_cooldown_hours(&self) -> f64 {
        or_pos_f64(
            self.governor_dev_yellow_cooldown_hours,
            DEFAULT_GOV_DEV_YELLOW_COOLDOWN_H,
        )
    }

    #[must_use]
    pub fn resolved_gov_system_low_cooldown_hours(&self) -> f64 {
        or_pos_f64(
            self.governor_system_low_cooldown_hours,
            DEFAULT_GOV_SYSTEM_LOW_COOLDOWN_H,
        )
    }

    #[must_use]
    pub fn resolved_sccache_cap_gb(&self, watermark: &str) -> f64 {
        match watermark {
            "RED" => or_pos_f64(self.sccache_cap_red_gb, DEFAULT_SCCACHE_CAP_RED_GB),
            "YELLOW" => or_pos_f64(self.sccache_cap_yellow_gb, DEFAULT_SCCACHE_CAP_YELLOW_GB),
            _ => or_pos_f64(self.sccache_cap_green_gb, DEFAULT_SCCACHE_CAP_GREEN_GB),
        }
    }

    #[must_use]
    pub fn resolved_sccache_min_age_hours(&self) -> f64 {
        or_pos_f64(self.sccache_min_file_age_hours, DEFAULT_SCCACHE_MIN_AGE_H)
    }

    #[must_use]
    pub fn resolved_cargo_cap_mb(&self, watermark: &str) -> u64 {
        match watermark {
            "RED" => or_pos_u64(self.cargo_cap_red_mb, DEFAULT_CARGO_CAP_RED_MB),
            "YELLOW" => or_pos_u64(self.cargo_cap_yellow_mb, DEFAULT_CARGO_CAP_YELLOW_MB),
            _ => or_pos_u64(self.cargo_cap_green_mb, DEFAULT_CARGO_CAP_GREEN_MB),
        }
    }

    #[must_use]
    pub fn resolved_cargo_sweep_days(&self, watermark: &str, force_sweep: bool) -> u64 {
        if watermark == "GREEN" && !force_sweep {
            or_pos_u64(self.cargo_sweep_days_green, DEFAULT_CARGO_SWEEP_DAYS_GREEN)
        } else {
            or_pos_u64(
                self.cargo_sweep_days_pressure,
                DEFAULT_CARGO_SWEEP_DAYS_PRESSURE,
            )
        }
    }

    #[must_use]
    pub fn resolved_cargo_bucket_min_report_mb(&self) -> u64 {
        or_pos_u64(
            self.cargo_bucket_min_report_mb,
            DEFAULT_CARGO_BUCKET_MIN_REPORT_MB,
        )
    }

    #[must_use]
    pub fn resolved_cargo_incremental_window_hours(&self) -> f64 {
        or_pos_f64(
            self.cargo_incremental_window_hours,
            DEFAULT_CARGO_INCREMENTAL_WINDOW_H,
        )
    }

    #[must_use]
    pub fn resolved_cargo_incremental_keep_sessions(&self) -> usize {
        or_pos_usize(
            self.cargo_incremental_keep_sessions,
            DEFAULT_CARGO_INCREMENTAL_KEEP_SESSIONS,
        )
    }

    #[must_use]
    pub fn resolved_dormant_min_age_days(&self) -> f64 {
        or_pos_f64(self.dormant_min_age_days, DEFAULT_DORMANT_MIN_AGE_DAYS)
    }

    #[must_use]
    pub fn resolved_dormant_tool_min_mb(&self) -> u64 {
        or_pos_u64(self.dormant_tool_min_mb, DEFAULT_DORMANT_TOOL_MIN_MB)
    }

    #[must_use]
    pub fn resolved_dormant_artifact_min_mb(&self) -> u64 {
        or_pos_u64(
            self.dormant_artifact_min_mb,
            DEFAULT_DORMANT_ARTIFACT_MIN_MB,
        )
    }

    #[must_use]
    pub fn resolved_sqlite_vacuum_min_freelist_pct(&self) -> f64 {
        or_pos_f64(
            self.sqlite_vacuum_min_freelist_pct,
            DEFAULT_SQLITE_VACUUM_MIN_FREELIST_PCT,
        )
    }

    #[must_use]
    pub fn resolved_watched_data_drives(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for raw in &self.watched_data_drives {
            let trimmed = raw.trim().trim_end_matches(['\\', '/']);
            if trimmed.len() >= 2
                && trimmed.as_bytes()[0].is_ascii_alphabetic()
                && trimmed.as_bytes()[1] == b':'
            {
                let norm = format!("{}:", (trimmed.as_bytes()[0] as char).to_ascii_uppercase());
                if !out.iter().any(|existing| existing == &norm) {
                    out.push(norm);
                }
            }
        }
        out
    }

    #[must_use]
    pub fn resolved_data_drive_yellow_gb(&self) -> f64 {
        or_pos_f64(self.data_drive_yellow_gb, 50.0)
    }

    #[must_use]
    pub fn resolved_data_drive_red_gb(&self) -> f64 {
        or_pos_f64(self.data_drive_red_gb, 25.0).min(self.resolved_data_drive_yellow_gb())
    }

    #[must_use]
    pub fn resolved_wof_algorithm(&self) -> &'static str {
        match self.wof_algorithm.trim().to_ascii_lowercase().as_str() {
            "xpress4k" => "xpress4k",
            "xpress8k" => "xpress8k",
            "xpress16k" => "xpress16k",
            "lzx" => "lzx",
            _ => "adaptive",
        }
    }

    #[must_use]
    pub fn resolved_wof_entropy_threshold(&self) -> f64 {
        or_pos_f64(
            self.wof_entropy_skip_threshold,
            crate::config::catalog::DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD,
        )
        .clamp(5.0, 7.99)
    }

    #[must_use]
    pub fn resolved_sparse_punch_min_bytes(&self) -> u64 {
        or_pos_u64(
            self.sparse_punch_min_mb,
            crate::config::catalog::DEFAULT_SPARSE_PUNCH_MIN_MB,
        )
        .saturating_mul(1_048_576)
    }

    #[must_use]
    pub fn resolved_wof_cold_min_age_days(&self) -> f64 {
        or_pos_f64(self.wof_cold_min_age_days, 3.0)
    }

    #[must_use]
    pub fn resolved_wof_min_savings_pct(&self) -> f64 {
        if self.wof_min_savings_pct.is_finite() && self.wof_min_savings_pct >= 0.0 {
            self.wof_min_savings_pct.min(90.0)
        } else {
            10.0
        }
    }

    #[must_use]
    pub fn preset_read_only(existing: &Self) -> Self {
        let mut next = existing.clone();
        next.auto_safe_tier1 = false;
        next.governor_auto_trigger = false;
        next.auto_clean_dormant_artifacts = false;
        next.auto_dedup_refs_clone = false;
        next.auto_dedup_ntfs_hardlink = false;
        next.auto_sparse_punch_cold = false;
        next.git_gc.safe_auto_clean_tmp_objects = false;
        next.git_gc.safe_auto_prune_dead_worktrees = false;
        next.git_gc.safe_auto_repack_loose = false;
        next
    }

    #[must_use]
    pub fn preset_silent_hygiene(existing: &Self) -> Self {
        let mut next = existing.clone();
        next.auto_safe_tier1 = true;
        next.governor_auto_trigger = true;
        next.auto_clean_dormant_artifacts = false;
        next.auto_dedup_refs_clone = true;
        next.auto_dedup_ntfs_hardlink = !next.immutable_dedup_roots.is_empty();
        next.auto_sparse_punch_cold = true;
        next.compact_vhdx_native = true;
        next.wof_algorithm = "adaptive".to_owned();
        next
    }

    #[must_use]
    pub fn preset_dev_aggressive(existing: &Self) -> Self {
        let mut next = Self::preset_silent_hygiene(existing);
        next.auto_clean_dormant_artifacts = true;
        next.governor_dev_yellow_cooldown_hours = 1.0;
        next.governor_system_low_cooldown_hours = 1.0;
        next.wof_cold_min_age_days = 1.0;
        next
    }

    #[must_use]
    pub fn detected_preset(&self) -> &'static str {
        if !self.auto_safe_tier1 && !self.governor_auto_trigger {
            "read_only"
        } else if self.auto_clean_dormant_artifacts {
            "dev_aggressive"
        } else {
            "silent_hygiene"
        }
    }

    pub fn validate(&self) -> Result<()> {
        for (name, v) in [
            ("autogc.watermark_yellow_gb", self.watermark_yellow_gb),
            ("autogc.watermark_red_gb", self.watermark_red_gb),
            ("autogc.watermark_yellow_pct", self.watermark_yellow_pct),
            ("autogc.watermark_red_pct", self.watermark_red_pct),
            ("autogc.sccache_cap_green_gb", self.sccache_cap_green_gb),
            ("autogc.sccache_cap_yellow_gb", self.sccache_cap_yellow_gb),
            ("autogc.sccache_cap_red_gb", self.sccache_cap_red_gb),
            (
                "autogc.sccache_min_file_age_hours",
                self.sccache_min_file_age_hours,
            ),
            ("autogc.tier1_max_item_gb", self.tier1_max_item_gb),
            (
                "autogc.cargo_incremental_window_hours",
                self.cargo_incremental_window_hours,
            ),
            ("autogc.dormant_min_age_days", self.dormant_min_age_days),
            (
                "autogc.sqlite_vacuum_min_freelist_pct",
                self.sqlite_vacuum_min_freelist_pct,
            ),
            ("autogc.data_drive_yellow_gb", self.data_drive_yellow_gb),
            ("autogc.data_drive_red_gb", self.data_drive_red_gb),
            ("autogc.wof_cold_min_age_days", self.wof_cold_min_age_days),
            ("autogc.wof_min_savings_pct", self.wof_min_savings_pct),
            (
                "autogc.isolated_target_min_idle_hours",
                self.isolated_target_min_idle_hours,
            ),
            (
                "autogc.isolated_target_empty_idle_hours",
                self.isolated_target_empty_idle_hours,
            ),
        ] {
            validate_non_neg(name, v)?;
        }
        git_gc::validate_safe_root_list(
            "autogc.extra_cargo_target_parents",
            &self.extra_cargo_target_parents,
        )?;
        for raw_pfx in &self.isolated_target_prefixes {
            let t = raw_pfx.trim();
            if !t.is_empty() && (t.contains('\\') || t.contains('/') || t.contains("..")) {
                return Err(MaintError::InvalidConfig(format!(
                    "autogc.isolated_target_prefixes must contain single directory name prefixes (got `{t}`)"
                )));
            }
        }
        if self.wof_min_savings_pct > 90.0 {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.wof_min_savings_pct cannot exceed 90.0 (got {})",
                self.wof_min_savings_pct
            )));
        }
        if self.data_drive_yellow_gb > 0.0
            && self.data_drive_red_gb > 0.0
            && self.data_drive_red_gb > self.data_drive_yellow_gb
        {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.data_drive_red_gb ({}) cannot exceed autogc.data_drive_yellow_gb ({})",
                self.data_drive_red_gb, self.data_drive_yellow_gb
            )));
        }
        let wm_mode = self.watermark_mode.trim();
        if !wm_mode.is_empty()
            && !wm_mode.eq_ignore_ascii_case("gb")
            && !wm_mode.eq_ignore_ascii_case("pct")
        {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.watermark_mode must be `gb` or `pct` (got `{wm_mode}`)"
            )));
        }
        if self.watermark_yellow_pct > 100.0 || self.watermark_red_pct > 100.0 {
            return Err(MaintError::InvalidConfig(format!(
                "autogc watermark pct cannot exceed 100.0 (yellow={}, red={})",
                self.watermark_yellow_pct, self.watermark_red_pct
            )));
        }
        if self.watermark_yellow_pct > 0.0 && self.watermark_red_pct > self.watermark_yellow_pct {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.watermark_red_pct ({}) cannot exceed autogc.watermark_yellow_pct ({})",
                self.watermark_red_pct, self.watermark_yellow_pct
            )));
        }
        if self.watermark_yellow_gb > 0.0 && self.watermark_red_gb > self.watermark_yellow_gb {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.watermark_red_gb ({}) cannot exceed autogc.watermark_yellow_gb ({})",
                self.watermark_red_gb, self.watermark_yellow_gb
            )));
        }
        if (self.sccache_cap_yellow_gb > 0.0
            && self.sccache_cap_red_gb > self.sccache_cap_yellow_gb)
            || (self.sccache_cap_green_gb > 0.0
                && self.sccache_cap_yellow_gb > self.sccache_cap_green_gb)
            || (self.sccache_cap_green_gb > 0.0
                && self.sccache_cap_red_gb > self.sccache_cap_green_gb)
        {
            return Err(MaintError::InvalidConfig(format!(
                "autogc sccache caps must satisfy red <= yellow <= green (red={}, yellow={}, green={})",
                self.sccache_cap_red_gb, self.sccache_cap_yellow_gb, self.sccache_cap_green_gb
            )));
        }
        if (self.cargo_cap_yellow_mb > 0 && self.cargo_cap_red_mb > self.cargo_cap_yellow_mb)
            || (self.cargo_cap_green_mb > 0 && self.cargo_cap_yellow_mb > self.cargo_cap_green_mb)
            || (self.cargo_cap_green_mb > 0 && self.cargo_cap_red_mb > self.cargo_cap_green_mb)
        {
            return Err(MaintError::InvalidConfig(format!(
                "autogc cargo bucket caps must satisfy red <= yellow <= green (red={}, yellow={}, green={})",
                self.cargo_cap_red_mb, self.cargo_cap_yellow_mb, self.cargo_cap_green_mb
            )));
        }
        self.git_gc.validate()?;
        Ok(())
    }

    #[must_use]
    pub fn resolved_cargo_pruner_mode(&self) -> &'static str {
        if self
            .cargo_pruner_mode
            .trim()
            .eq_ignore_ascii_case("external_sweep")
        {
            "external_sweep"
        } else {
            "native"
        }
    }

    #[must_use]
    pub fn resolved_sqlite_vacuum_min_wal_bytes(&self) -> u64 {
        or_pos_u64(
            self.sqlite_vacuum_min_wal_mb,
            DEFAULT_SQLITE_VACUUM_MIN_WAL_MB,
        ) * 1_048_576
    }

    #[must_use]
    pub fn resolved_project_discovery_max_depth(&self) -> usize {
        or_pos_usize(
            self.project_discovery_max_depth,
            DEFAULT_PROJECT_DISCOVERY_MAX_DEPTH,
        )
        .min(64)
    }

    #[must_use]
    pub fn resolved_cold_asset_max_depth(&self) -> usize {
        or_pos_usize(self.cold_asset_max_depth, DEFAULT_COLD_ASSET_MAX_DEPTH).min(64)
    }

    #[must_use]
    pub fn resolved_hotspot_drilldown_depth(&self) -> usize {
        or_pos_usize(
            self.hotspot_drilldown_depth,
            DEFAULT_HOTSPOT_DRILLDOWN_DEPTH,
        )
        .min(32)
    }

    #[must_use]
    pub fn resolved_isolated_target_prefixes(&self) -> Vec<String> {
        let mut out = Vec::new();
        for raw in &self.isolated_target_prefixes {
            let t = raw.trim();
            if !t.is_empty()
                && !t.contains('\\')
                && !t.contains('/')
                && !t.contains("..")
                && !out.iter().any(|e: &String| e.eq_ignore_ascii_case(t))
            {
                out.push(t.to_owned());
            }
        }
        if out.is_empty() {
            out.push(DEFAULT_ISOLATED_TARGET_PREFIX.to_owned());
        }
        out
    }

    #[must_use]
    pub fn resolved_isolated_target_min_idle_hours(&self) -> f64 {
        or_pos_f64(
            self.isolated_target_min_idle_hours,
            DEFAULT_ISOLATED_TARGET_MIN_IDLE_HOURS,
        )
    }

    #[must_use]
    pub fn resolved_isolated_target_empty_idle_hours(&self) -> f64 {
        or_pos_f64(
            self.isolated_target_empty_idle_hours,
            DEFAULT_ISOLATED_TARGET_EMPTY_IDLE_HOURS,
        )
    }

    #[must_use]
    pub fn resolved_isolated_target_min_report_bytes(&self) -> u64 {
        or_pos_u64(
            self.isolated_target_min_report_mb,
            DEFAULT_ISOLATED_TARGET_MIN_REPORT_MB,
        )
        .saturating_mul(1_048_576)
    }

    #[must_use]
    pub fn resolved_isolated_target_total_warn_bytes(&self) -> u64 {
        or_pos_u64(
            self.isolated_target_total_warn_mb,
            DEFAULT_ISOLATED_TARGET_TOTAL_WARN_MB,
        )
        .saturating_mul(1_048_576)
    }

    #[must_use]
    pub fn resolved_sparse_punch_extensions(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .sparse_punch_extensions
            .iter()
            .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if out.is_empty() {
            out = vec![
                "vhdx".to_owned(),
                "img".to_owned(),
                "log".to_owned(),
                "raw".to_owned(),
                "bak".to_owned(),
            ];
        }
        out
    }
}
