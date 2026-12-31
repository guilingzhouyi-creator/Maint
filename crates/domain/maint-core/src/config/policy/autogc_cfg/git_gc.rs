use super::super::*;

pub(super) fn validate_safe_root_list(field: &str, roots: &[String]) -> Result<()> {
    for raw in roots {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if t.contains("..") {
            return Err(MaintError::InvalidConfig(format!(
                "{field} cannot contain '..': {t}"
            )));
        }
        let p = PathBuf::from(expand_env_vars(t));
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(MaintError::InvalidConfig(format!(
                "{field} expanded path cannot contain '..': {}",
                p.display()
            )));
        }
        if crate::rules::is_shallow_system_root(&p) {
            return Err(MaintError::InvalidConfig(format!(
                "{field} refuses shallow OS/drive root `{}`",
                p.display()
            )));
        }
    }
    Ok(())
}

/// Opt-in configuration for single-pass `.git` repository bloat probes and safe maintenance.
#[derive(Debug, Clone, Serialize)]
#[serde(default)]
pub struct GitGcCfg {
    pub enabled: bool,
    pub safe_auto_clean_tmp_objects: bool,
    pub safe_auto_prune_dead_worktrees: bool,
    pub safe_auto_repack_loose: bool,
    pub scan_linked_worktree_artifacts: bool,
    pub extra_repo_roots: Vec<String>,
    pub worktree_parent_roots: Vec<String>,
    pub detect_merged_stale_worktrees: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    pub stale_worktree_idle_hours: f64,
    pub stale_worktree_min_report_mb: u64,
    pub safe_auto_clean_orphan_empty_dirs: bool,
    pub orphan_dir_idle_hours: f64,
    pub loose_object_threshold: u64,
    pub pack_fragment_threshold: u64,
    pub min_idle_hours: f64,
    pub tmp_min_age_hours: f64,
    pub min_report_mb: u64,
    pub include_vcs_dirs: Vec<String>,
    pub max_discovery_depth: usize,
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
            worktree_parent_roots: Vec::new(),
            detect_merged_stale_worktrees: false,
            base_ref: None,
            stale_worktree_idle_hours: DEFAULT_GIT_STALE_WORKTREE_IDLE_HOURS,
            stale_worktree_min_report_mb: DEFAULT_GIT_STALE_WORKTREE_MIN_REPORT_MB,
            safe_auto_clean_orphan_empty_dirs: false,
            orphan_dir_idle_hours: DEFAULT_GIT_ORPHAN_DIR_IDLE_HOURS,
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

    #[must_use]
    pub fn resolved_stale_worktree_idle_hours(&self) -> f64 {
        or_pos_f64(
            self.stale_worktree_idle_hours,
            DEFAULT_GIT_STALE_WORKTREE_IDLE_HOURS,
        )
    }

    #[must_use]
    pub fn resolved_stale_worktree_min_report_bytes(&self) -> u64 {
        or_pos_u64(
            self.stale_worktree_min_report_mb,
            DEFAULT_GIT_STALE_WORKTREE_MIN_REPORT_MB,
        )
        .saturating_mul(1_048_576)
    }

    #[must_use]
    pub fn resolved_orphan_dir_idle_hours(&self) -> f64 {
        or_pos_f64(
            self.orphan_dir_idle_hours,
            DEFAULT_GIT_ORPHAN_DIR_IDLE_HOURS,
        )
    }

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
        validate_non_neg(
            "autogc.git_gc.stale_worktree_idle_hours",
            self.stale_worktree_idle_hours,
        )?;
        validate_non_neg(
            "autogc.git_gc.orphan_dir_idle_hours",
            self.orphan_dir_idle_hours,
        )?;
        validate_safe_root_list("autogc.git_gc.extra_repo_roots", &self.extra_repo_roots)?;
        validate_safe_root_list(
            "autogc.git_gc.worktree_parent_roots",
            &self.worktree_parent_roots,
        )?;
        if let Some(r) = self.base_ref.as_deref()
            && !super::super::git_probe::valid_base_ref(r)
        {
            return Err(MaintError::InvalidConfig(format!(
                "autogc.git_gc.base_ref must be a valid refs/heads/* or refs/remotes/* ref (got `{r}`)"
            )));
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

/// Quarantine placement strategy for `maint plan apply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuarantinePlacementMode {
    #[default]
    Adaptive,
    LegacyOutDir,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CleanBehaviorCfg {
    pub query_lock_owners: bool,
    pub delay_delete_on_reboot: bool,
    pub empty_recycle_bin_min_mb: u64,
    pub coordinate_update_services: bool,
    pub skip_dirs: Vec<String>,
    pub quarantine_plan_ttl_days: u32,
    pub quarantine_max_total_mb: u64,
    pub quarantine_placement: QuarantinePlacementMode,
    pub quarantine_fallback_roots: Vec<String>,
    pub quarantine_same_vol_meta_headroom_mb: u64,
    pub quarantine_copy_safety_factor: f64,
    pub quarantine_cross_vol_headroom_gb: f64,
}

impl CleanBehaviorCfg {
    #[must_use]
    pub fn resolved_quarantine_plan_ttl_days(&self) -> u32 {
        self.quarantine_plan_ttl_days.max(1)
    }

    #[must_use]
    pub fn resolved_quarantine_max_total_mb(&self) -> u64 {
        self.quarantine_max_total_mb.max(128)
    }

    #[must_use]
    pub fn resolved_same_vol_meta_headroom_bytes(&self) -> u64 {
        self.quarantine_same_vol_meta_headroom_mb
            .max(16)
            .saturating_mul(1_048_576)
    }

    #[must_use]
    pub fn resolved_copy_safety_factor(&self) -> f64 {
        if self.quarantine_copy_safety_factor.is_finite() {
            self.quarantine_copy_safety_factor.clamp(1.0, 4.0)
        } else {
            1.25
        }
    }

    #[must_use]
    pub fn resolved_cross_vol_headroom_bytes(&self) -> u64 {
        let gb = if self.quarantine_cross_vol_headroom_gb.is_finite() {
            self.quarantine_cross_vol_headroom_gb.max(0.25)
        } else {
            2.0
        };
        (gb * 1_073_741_824.0).round() as u64
    }

    pub fn validate(&self, policy: &super::Policy) -> Result<()> {
        if !self.quarantine_copy_safety_factor.is_finite()
            || !(1.0..=4.0).contains(&self.quarantine_copy_safety_factor)
        {
            return Err(MaintError::InvalidConfig(format!(
                "clean_behavior.quarantine_copy_safety_factor must be finite in [1.0, 4.0] (got {})",
                self.quarantine_copy_safety_factor
            )));
        }
        if !self.quarantine_cross_vol_headroom_gb.is_finite()
            || self.quarantine_cross_vol_headroom_gb < 0.0
        {
            return Err(MaintError::InvalidConfig(format!(
                "clean_behavior.quarantine_cross_vol_headroom_gb must be finite and >= 0 (got {})",
                self.quarantine_cross_vol_headroom_gb
            )));
        }
        for raw in &self.quarantine_fallback_roots {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            if t.contains("..") {
                return Err(MaintError::InvalidConfig(format!(
                    "clean_behavior.quarantine_fallback_roots cannot contain '..': {t}"
                )));
            }
            let p = std::path::PathBuf::from(crate::config::expand_env_vars(t));
            if p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(MaintError::InvalidConfig(format!(
                    "clean_behavior.quarantine_fallback_roots expanded path cannot contain '..': {}",
                    p.display()
                )));
            }
            if crate::rules::is_shallow_system_root(&p) {
                return Err(MaintError::InvalidConfig(format!(
                    "clean_behavior.quarantine_fallback_roots refuses shallow OS/drive root `{}`",
                    p.display()
                )));
            }
            if policy.is_protected_path(&p) {
                return Err(MaintError::ProtectedPath {
                    path: p.display().to_string(),
                });
            }
        }
        Ok(())
    }
}

impl Default for CleanBehaviorCfg {
    fn default() -> Self {
        Self {
            query_lock_owners: true,
            delay_delete_on_reboot: false,
            empty_recycle_bin_min_mb: 1024,
            coordinate_update_services: true,
            skip_dirs: Vec::new(),
            quarantine_plan_ttl_days: 7,
            quarantine_max_total_mb: 2048,
            quarantine_placement: QuarantinePlacementMode::Adaptive,
            quarantine_fallback_roots: Vec::new(),
            quarantine_same_vol_meta_headroom_mb: 64,
            quarantine_copy_safety_factor: 1.25,
            quarantine_cross_vol_headroom_gb: 2.0,
        }
    }
}
