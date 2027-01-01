//! Scope and execution switches shared by in-process and CLI AutoGC.
use maint_observe::scan_zones::ScanZone;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct AutoGcOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub approve: bool,
    pub auto_safe_tier1: bool,
    pub dry_run: bool,
    pub include_dormant_scan: bool,
    pub include_git: bool,
    pub force_cargo_sweep: bool,
    pub auto_compact_cold: bool,
    pub skip_context_audit: bool,
    pub ids: Vec<String>,
    pub rule_ids: Vec<String>,
    pub categories: Vec<String>,
    pub compact_only: bool,
    pub include_soft_locked: bool,
    pub interleaved: bool,
    pub all_zones: bool,
    pub ignore_boot_quiet: bool,
    pub ignore_hw_guard: bool,
    pub include_wsl: bool,
    pub only_zones: Vec<ScanZone>,
    pub only_zone_ids: Vec<String>,
    pub watermark_mode_override: Option<&'a str>,
    pub yellow_gb_override: Option<f64>,
    pub red_gb_override: Option<f64>,
    pub yellow_pct_override: Option<f64>,
    pub red_pct_override: Option<f64>,
}

impl<'a> AutoGcOpts<'a> {
    // A cache-only invocation cannot run unrelated repository or post-scan actions.
    pub(super) fn cache_zone_only(&self) -> bool {
        let zone = maint_core::rules::ZONE_CACHES_BLINDSPOT;
        (!self.only_zones.is_empty() || !self.only_zone_ids.is_empty())
            && self.only_zones.iter().all(|z| z.as_str() == zone)
            && self
                .only_zone_ids
                .iter()
                .all(|z| z.trim().eq_ignore_ascii_case(zone))
    }

    /// Default safe options anchored to `main_dir` (DRY_RUN must still be opted in explicitly).
    #[must_use]
    pub fn new(main_dir: &'a Path) -> Self {
        Self {
            main_dir,
            out_dir_override: None,
            approve: false,
            auto_safe_tier1: false,
            dry_run: false,
            include_dormant_scan: false,
            include_git: false,
            force_cargo_sweep: false,
            auto_compact_cold: false,
            skip_context_audit: true,
            ids: Vec::new(),
            rule_ids: Vec::new(),
            categories: Vec::new(),
            compact_only: false,
            include_soft_locked: false,
            interleaved: false,
            all_zones: false,
            ignore_boot_quiet: false,
            ignore_hw_guard: false,
            include_wsl: false,
            only_zones: Vec::new(),
            only_zone_ids: Vec::new(),
            watermark_mode_override: None,
            yellow_gb_override: None,
            red_gb_override: None,
            yellow_pct_override: None,
            red_pct_override: None,
        }
    }
}
