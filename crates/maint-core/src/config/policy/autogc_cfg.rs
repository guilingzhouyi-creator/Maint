use super::*;

/// Safe cleanup behavior toggles (`policy.json -> clean_behavior`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CleanBehaviorCfg {
    pub query_lock_owners: bool,
    pub delay_delete_on_reboot: bool,
    pub empty_recycle_bin_min_mb: u64,
    pub coordinate_update_services: bool,
}

impl Default for CleanBehaviorCfg {
    fn default() -> Self {
        Self {
            query_lock_owners: true,
            delay_delete_on_reboot: false,
            empty_recycle_bin_min_mb: 1024,
            coordinate_update_services: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub compact_vhdx_native: bool,
    pub auto_clean_dormant_artifacts: bool,
    pub auto_dedup_refs_clone: bool,
    pub auto_dedup_ntfs_hardlink: bool,
    pub immutable_dedup_roots: Vec<String>,
    pub auto_sparse_punch_cold: bool,
    pub sparse_punch_min_mb: u64,
    pub wof_cold_compress_roots: Vec<String>,
    pub wof_cold_min_age_days: f64,
    pub wof_min_savings_pct: f64,
    /// `"native"` (in-process `.fingerprint` graph pruner, default) or `"external_sweep"`.
    pub cargo_pruner_mode: String,
    /// When `true` (default), include in-repo `<code_root>\target` directories in surgical incremental/cap pruning.
    pub prune_in_repo_targets: bool,
    /// When `true` (default), keep top-level `<profile>\*.exe` and `*.dll` artifacts untouched during Cargo pruning.
    pub preserve_cargo_binaries: bool,
    pub gc_protected_roots: Vec<String>,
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
            wof_entropy_skip_threshold: 7.6,
            compact_vhdx_native: true,
            auto_clean_dormant_artifacts: false,
            auto_dedup_refs_clone: false,
            auto_dedup_ntfs_hardlink: false,
            immutable_dedup_roots: Vec::new(),
            auto_sparse_punch_cold: false,
            sparse_punch_min_mb: 64,
            wof_cold_compress_roots: Vec::new(),
            wof_cold_min_age_days: 3.0,
            wof_min_savings_pct: 10.0,
            cargo_pruner_mode: "native".to_owned(),
            prune_in_repo_targets: true,
            preserve_cargo_binaries: true,
            gc_protected_roots: Vec::new(),
        }
    }
}

impl AutoGcCfg {
    /// Canonical watermark calculation mode: `"pct"` (volume %) or `"gb"` (absolute GB, default).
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

    /// Resolve per-item Tier-1 cap in GB; returns `None` when explicitly unbounded (`tier1_max_item_unbounded`).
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

    /// Canonical uppercase `X:` drive roots for non-system data drives monitored alongside `C:`/`R:`.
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
        or_pos_f64(self.wof_entropy_skip_threshold, 7.6).clamp(5.0, 7.99)
    }

    #[must_use]
    pub fn resolved_sparse_punch_min_bytes(&self) -> u64 {
        or_pos_u64(self.sparse_punch_min_mb, 64).saturating_mul(1_048_576)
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

    /// Standard read-only observation preset (zero background deletions, dedup, or compression).
    #[must_use]
    pub fn preset_read_only(existing: &Self) -> Self {
        let mut next = existing.clone();
        next.auto_safe_tier1 = false;
        next.governor_auto_trigger = false;
        next.auto_clean_dormant_artifacts = false;
        next.auto_dedup_refs_clone = false;
        next.auto_dedup_ntfs_hardlink = false;
        next.auto_sparse_punch_cold = false;
        next
    }

    /// Recommended silent Windows hygiene preset: prunes dead toolchains/incremental builds, compresses cold logs/sessions, and clones ReFS CoW duplicates cleanly when idle.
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

    /// High-pressure developer preset: lowers pressure cooldowns and enables dormant artifact pruning + sparse zero punching.
    #[must_use]
    pub fn preset_dev_aggressive(existing: &Self) -> Self {
        let mut next = Self::preset_silent_hygiene(existing);
        next.auto_clean_dormant_artifacts = true;
        next.governor_dev_yellow_cooldown_hours = 1.0;
        next.governor_system_low_cooldown_hours = 1.0;
        next.wof_cold_min_age_days = 1.0;
        next
    }

    /// Detect which canonical disk preset best matches the current `AutoGcCfg` flags.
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

    /// Validate watermark mode, percentage bounds, monotonic caps, and finite non-negatives.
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
        ] {
            validate_non_neg(name, v)?;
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
}
