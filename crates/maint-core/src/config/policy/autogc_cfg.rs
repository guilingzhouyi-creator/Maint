use super::*;

/// Opt-in configuration for Win32 single-pass `.git` repository bloat probes and safe maintenance.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GitGcCfg {
    /// Opt-in master toggle for read-only `.git` repository health probing (defaults `false`).
    pub enabled: bool,
    /// Optional safe auto cleanup of orphaned `tmp_pack_*` / `.git/lfs/tmp/*` older than `tmp_min_age_hours`.
    pub safe_auto_clean_tmp_objects: bool,
    /// Optional safe auto pruning of dead `.git/worktrees/<name>` entries whose target `.git` file is missing and unlocked.
    pub safe_auto_prune_dead_worktrees: bool,
    /// Optional safe auto maintenance (`loose-objects` + `incremental-repack`, never `--prune=now`) when idle & unlocked.
    pub safe_auto_repack_loose: bool,
    /// Opt-in correlation of alive linked worktree artifact folders (`target`, `node_modules`, `.venv`) via `.git/worktrees/*/gitdir`.
    pub scan_linked_worktree_artifacts: bool,
    /// Optional extra parent directories to scan for `.git` repositories alongside `code_roots`.
    pub extra_repo_roots: Vec<String>,
    /// Minimum loose objects (`objects/??/*`) before reporting/recommending incremental repack (default `2000`).
    pub loose_object_threshold: u64,
    /// Minimum `.pack` files in `objects/pack` before recommending incremental repack (default `3`).
    pub pack_fragment_threshold: u64,
    /// Minimum hours since `.git` last write before `safe_auto_repack_loose` may run (default `4.0`).
    pub min_idle_hours: f64,
    /// Minimum age in hours before `tmp_pack_*` / `lfs/tmp` entries are considered abandoned (default `6.0`).
    pub tmp_min_age_hours: f64,
    /// Minimum bloat size in MiB for advisory Git findings such as LFS object stores (default `16`).
    pub min_report_mb: u64,
    /// Directory names recognized as Git metadata roots (default `[".git"]`; never auto-touches `.taxis` unless explicitly opted in).
    pub include_vcs_dirs: Vec<String>,
    /// Maximum directory traversal depth from each `code_root`/`extra_repo_root` when discovering Git repositories (default `12`).
    pub max_discovery_depth: usize,
    /// When `true` (default), continue scanning non-artifact subdirectories inside a discovered `.git` repo for nested sub-repositories/submodules.
    pub scan_nested_repos: bool,
}

impl Default for GitGcCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            safe_auto_clean_tmp_objects: false,
            safe_auto_prune_dead_worktrees: false,
            safe_auto_repack_loose: false,
            scan_linked_worktree_artifacts: false,
            extra_repo_roots: Vec::new(),
            loose_object_threshold: DEFAULT_GIT_LOOSE_OBJECT_THRESHOLD,
            pack_fragment_threshold: DEFAULT_GIT_PACK_FRAGMENT_THRESHOLD,
            min_idle_hours: DEFAULT_GIT_MIN_IDLE_HOURS,
            tmp_min_age_hours: DEFAULT_GIT_TMP_MIN_AGE_HOURS,
            min_report_mb: DEFAULT_GIT_MIN_REPORT_MB,
            include_vcs_dirs: vec![".git".to_owned()],
            max_discovery_depth: DEFAULT_GIT_DISCOVERY_MAX_DEPTH,
            scan_nested_repos: true,
        }
    }
}

impl GitGcCfg {
    #[must_use]
    pub fn resolved_max_discovery_depth(&self) -> usize {
        or_pos_usize(self.max_discovery_depth, DEFAULT_GIT_DISCOVERY_MAX_DEPTH).min(64)
    }
    #[must_use]
    pub fn resolved_loose_object_threshold(&self) -> u64 {
        or_pos_u64(
            self.loose_object_threshold,
            DEFAULT_GIT_LOOSE_OBJECT_THRESHOLD,
        )
    }

    #[must_use]
    pub fn resolved_pack_fragment_threshold(&self) -> u64 {
        or_pos_u64(
            self.pack_fragment_threshold,
            DEFAULT_GIT_PACK_FRAGMENT_THRESHOLD,
        )
    }

    #[must_use]
    pub fn resolved_min_idle_hours(&self) -> f64 {
        or_pos_f64(self.min_idle_hours, DEFAULT_GIT_MIN_IDLE_HOURS)
    }

    #[must_use]
    pub fn resolved_tmp_min_age_hours(&self) -> f64 {
        or_pos_f64(self.tmp_min_age_hours, DEFAULT_GIT_TMP_MIN_AGE_HOURS)
    }

    #[must_use]
    pub fn resolved_min_report_bytes(&self) -> u64 {
        or_pos_u64(self.min_report_mb, DEFAULT_GIT_MIN_REPORT_MB).saturating_mul(1_048_576)
    }

    /// Return sanitized single-segment VCS directory names (defaults to `[".git"]`).
    #[must_use]
    pub fn resolved_vcs_dirs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for raw in &self.include_vcs_dirs {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
                && !trimmed.contains('\\')
                && !trimmed.contains('/')
                && !trimmed.contains("..")
                && !out
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
            {
                out.push(trimmed.to_owned());
            }
        }
        if out.is_empty() {
            out.push(".git".to_owned());
        }
        out
    }

    pub fn validate(&self) -> Result<()> {
        validate_non_neg("autogc.git_gc.min_idle_hours", self.min_idle_hours)?;
        validate_non_neg("autogc.git_gc.tmp_min_age_hours", self.tmp_min_age_hours)?;
        for raw in &self.extra_repo_roots {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            if t.contains("..") {
                return Err(MaintError::InvalidConfig(format!(
                    "autogc.git_gc.extra_repo_roots cannot contain '..': {t}"
                )));
            }
            let p = PathBuf::from(expand_env_vars(t));
            if p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(MaintError::InvalidConfig(format!(
                    "autogc.git_gc.extra_repo_roots expanded path cannot contain '..': {}",
                    p.display()
                )));
            }
            if crate::rules::is_shallow_system_root(&p) {
                return Err(MaintError::InvalidConfig(format!(
                    "autogc.git_gc.extra_repo_roots refuses shallow OS/drive root `{}`",
                    p.display()
                )));
            }
        }
        for vcs in &self.include_vcs_dirs {
            let t = vcs.trim();
            if !t.is_empty() && (t.contains('\\') || t.contains('/') || t.contains("..")) {
                return Err(MaintError::InvalidConfig(format!(
                    "autogc.git_gc.include_vcs_dirs must contain single directory names (got `{t}`)"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CleanBehaviorCfg {
    pub query_lock_owners: bool,
    pub delay_delete_on_reboot: bool,
    pub empty_recycle_bin_min_mb: u64,
    pub coordinate_update_services: bool,
    pub skip_dirs: Vec<String>,
}

impl Default for CleanBehaviorCfg {
    fn default() -> Self {
        Self {
            query_lock_owners: true,
            delay_delete_on_reboot: false,
            empty_recycle_bin_min_mb: 1024,
            coordinate_update_services: true,
            skip_dirs: Vec::new(),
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
    /// `"native"` (in-process `.fingerprint` graph pruner, default) or `"external_sweep"`.
    pub cargo_pruner_mode: String,
    /// When `true` (default), include in-repo `<code_root>\target` directories in surgical incremental/cap pruning.
    pub prune_in_repo_targets: bool,
    /// When `true` (default), keep top-level `<profile>\*.exe` and `*.dll` artifacts untouched during Cargo pruning.
    pub preserve_cargo_binaries: bool,
    pub gc_protected_roots: Vec<String>,
    /// Opt-in independent age evaluation for derived sub-caches (`.mypy_cache`, `.pytest_cache`, `__pycache__`, `.turbo`, `.vite`).
    pub dormant_subcache_independent_age: bool,
    /// Opt-in recursive scan for nested subproject & derived sub-caches inside active repositories.
    pub dormant_include_nested_artifacts: bool,
    /// Opt-in `T0_READONLY` reporting of dormant/Git bloat inside paths protected by `protected_prefixes` or `gc_protected_roots`.
    pub report_protected_dev_artifacts: bool,
    /// Opt-in Win32 kernel Git repository bloat probe and safe incremental maintenance settings.
    pub git_gc: GitGcCfg,
    /// Maximum directory traversal depth from each `code_root` for project/artifact discovery (default `12`).
    pub project_discovery_max_depth: usize,
    /// Maximum directory traversal depth for `wof_cold_compress_roots` & sparse probing (default `16`).
    pub cold_asset_max_depth: usize,
    /// Maximum multi-level hotspot drill-down depth for blindspot & Dev Drive breakdowns (default `8`).
    pub hotspot_drilldown_depth: usize,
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
            wof_skip_extensions_extra: Vec::new(),
            compact_vhdx_native: true,
            auto_clean_dormant_artifacts: false,
            auto_dedup_refs_clone: false,
            auto_dedup_ntfs_hardlink: false,
            immutable_dedup_roots: Vec::new(),
            auto_sparse_punch_cold: false,
            sparse_punch_min_mb: 64,
            sparse_punch_extensions: vec![
                "vhdx".to_owned(),
                "img".to_owned(),
                "log".to_owned(),
                "raw".to_owned(),
                "bak".to_owned(),
            ],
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
            project_discovery_max_depth: DEFAULT_PROJECT_DISCOVERY_MAX_DEPTH,
            cold_asset_max_depth: DEFAULT_COLD_ASSET_MAX_DEPTH,
            hotspot_drilldown_depth: DEFAULT_HOTSPOT_DRILLDOWN_DEPTH,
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
        next.git_gc.safe_auto_clean_tmp_objects = false;
        next.git_gc.safe_auto_prune_dead_worktrees = false;
        next.git_gc.safe_auto_repack_loose = false;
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
