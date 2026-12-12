use crate::capabilities::CapabilityRegistry;
use crate::config::ScanZoneCfg;
use crate::error::{MaintError, Result};
use crate::pal::{ClockPort, DirEntryMeta, FileSystemPort};
use crate::pool::{global_regex_pool, CompiledRegex};
use crate::utc_time::TimeDelta;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const ZONE_OS_TEMP: &str = "os_temp";
pub const ZONE_DEV_DRIVE: &str = "dev_drive";
pub const ZONE_AI_AGENTS: &str = "ai_agents";
pub const ZONE_CACHES_BLINDSPOT: &str = "caches_blindspot";

/// Task Scheduler status codes representing normal/non-failure states (`Ready`, `Running`, `HasNotRun`).
pub const SCHED_NON_FAILURE_CODES: &[i32] = &[0, 0x0004_1300, 0x0004_1301, 0x0004_1303];

/// Pure OS-agnostic recognition zone specification supporting built-in and user-registered zones.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RecognitionZoneSpec {
    pub id: String,
    pub label: String,
    #[serde(rename = "ttlHours")]
    pub ttl_hours: f64,
    pub heavy: bool,
    #[serde(rename = "usesDevDrive")]
    pub uses_dev_drive: bool,
    #[serde(rename = "requiresCapabilities")]
    pub requires_capabilities: Vec<String>,
    #[serde(rename = "blindspotSkipNames")]
    pub blindspot_skip_names: Vec<String>,
    #[serde(rename = "replaceBlindspotSkipNames", default)]
    pub replace_blindspot_skip_names: bool,
    #[serde(rename = "usnWatchPrefixes")]
    pub usn_watch_prefixes: Vec<String>,
    pub enabled: bool,
}

impl Default for RecognitionZoneSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            label: String::new(),
            ttl_hours: 12.0,
            heavy: false,
            uses_dev_drive: false,
            requires_capabilities: Vec::new(),
            blindspot_skip_names: Vec::new(),
            replace_blindspot_skip_names: false,
            usn_watch_prefixes: Vec::new(),
            enabled: true,
        }
    }
}

/// Declarative path anchor resolved against a pure [`HostPathEnv`] snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PathOriginSpec {
    WindowsDir {
        rel: String,
    },
    LocalAppData {
        rel: String,
    },
    LocalAppDataLow {
        rel: String,
    },
    AppData {
        rel: String,
    },
    ProgramData {
        rel: String,
    },
    UserHome {
        rel: String,
    },
    DevRoot {
        rel: String,
    },
    SystemDrive {
        rel: String,
    },
    ToolCache {
        key: String,
        #[serde(default)]
        fallback: Option<Box<PathOriginSpec>>,
        #[serde(default)]
        sub: String,
    },
    EnvVar {
        key: String,
        #[serde(default)]
        sub: String,
        #[serde(default)]
        fallback: Option<Box<PathOriginSpec>>,
    },
    Absolute {
        path: String,
    },
}

/// Declarative rule evaluation / cleanup matcher primitive.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleMatcherSpec {
    #[default]
    DirSize,
    AgedEntries {
        #[serde(rename = "minAgeDays")]
        min_age_days: u32,
        #[serde(rename = "excludeRegex", default)]
        exclude_regex: String,
        #[serde(rename = "staleSwapVhdxHours", default)]
        stale_swap_vhdx_hours: Option<u32>,
    },
    KeepNewestSubdirs {
        keep: usize,
    },
    VersionedSubdirs {
        regex: String,
        #[serde(rename = "minCount")]
        min_count: usize,
        #[serde(rename = "cleanObsolete", default)]
        clean_obsolete: bool,
        #[serde(rename = "numericTail", default)]
        numeric_tail: bool,
        #[serde(rename = "readonlyPatterns", default)]
        readonly_patterns: Vec<String>,
    },
    StaleVscodeWorkspaces,
    SqliteTablePrune {
        table: String,
        #[serde(rename = "checkIntegrity", default)]
        check_integrity: bool,
    },
    /// Generalized SQLite health & bloat matcher (read-only audit + optional prune/VACUUM on an allowed table).
    SqliteHealth {
        #[serde(default)]
        table: Option<String>,
        #[serde(rename = "countSql", default)]
        count_sql: Option<String>,
        #[serde(rename = "checkIntegrity", default)]
        check_integrity: bool,
        #[serde(rename = "minSizeMb", default)]
        min_size_mb: f64,
    },
    /// Zero-byte zombie empty directories older than `min_age_hours`.
    ZombieEmptyDirs {
        #[serde(rename = "minAgeHours", default)]
        min_age_hours: u32,
    },
    /// Generalized aged oversized logs / stale `.bak`/`.old` files respecting path exclusions.
    AgedLogsAndBackups {
        extensions: Vec<String>,
        #[serde(rename = "minSizeBytes", default)]
        min_size_bytes: u64,
        #[serde(rename = "minAgeDays", default)]
        min_age_days: u32,
        #[serde(rename = "excludePathRegex", default)]
        exclude_path_regex: String,
    },
    RecycleBinQuery,
    OrphanRegistryAndPathAudit,
    ReadOnlyNotice,
    /// Multi-pattern case-insensitive wildcard file matcher inside a target directory (`winapp2`-style `FileKey`).
    GlobFiles {
        patterns: Vec<String>,
        #[serde(rename = "excludePatterns", default)]
        exclude_patterns: Vec<String>,
        #[serde(rename = "minAgeDays", default)]
        min_age_days: u32,
        #[serde(default)]
        recursive: bool,
    },
}

/// Declarative user/agent-registered AutoGC path rule evaluated alongside built-in DevDrive/toolchain scanners.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AutoGcPathRuleSpec {
    pub id: String,
    #[serde(rename = "zoneId")]
    pub zone_id: String,
    pub category: String,
    pub title: String,
    pub origin: PathOriginSpec,
    pub matcher: RuleMatcherSpec,
    #[serde(rename = "actionTier")]
    pub action_tier: String,
    #[serde(rename = "actionKind")]
    pub action_kind: String,
    #[serde(rename = "safeAuto")]
    pub safe_auto: bool,
    #[serde(rename = "minReclaimMb")]
    pub min_reclaim_mb: u64,
    #[serde(rename = "triggerWatermark")]
    pub trigger_watermark: String,
    #[serde(rename = "lockProcs")]
    pub lock_procs: Vec<String>,
    #[serde(rename = "wofCompressOnly", default)]
    pub wof_compress_only: bool,
    #[serde(rename = "minAgeDays", default)]
    pub min_age_days: Option<u32>,
    pub note: String,
    pub enabled: bool,
}

impl Default for AutoGcPathRuleSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            category: "CustomAutoGc".to_owned(),
            title: String::new(),
            origin: PathOriginSpec::LocalAppData { rel: String::new() },
            matcher: RuleMatcherSpec::DirSize,
            action_tier: "T2_CONFIRM".to_owned(),
            action_kind: "None".to_owned(),
            safe_auto: false,
            min_reclaim_mb: 32,
            trigger_watermark: "ANY".to_owned(),
            lock_procs: Vec::new(),
            wof_compress_only: false,
            min_age_days: None,
            note: String::new(),
            enabled: true,
        }
    }
}

pub fn is_shallow_system_root(path: &Path) -> bool {
    let s = path.to_string_lossy().replace('/', "\\");
    let stripped = s
        .strip_prefix(r"\\?\")
        .unwrap_or(&s)
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if stripped.is_empty() || (stripped.len() == 2 && stripped.as_bytes()[1] == b':') {
        return true;
    }
    if stripped.len() >= 2 && stripped.as_bytes()[1] == b':' {
        let rest = &stripped[2..];
        return matches!(
            rest,
            r"\windows" | r"\program files" | r"\program files (x86)" | r"\programdata" | r"\users"
        );
    }
    false
}

/// Unified declarative probe + safe remediation rule specification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RegisteredRuleSpec {
    pub id: String,
    #[serde(rename = "zoneId")]
    pub zone_id: String,
    pub name: String,
    pub origin: Option<PathOriginSpec>,
    pub matcher: RuleMatcherSpec,
    pub approval: String,
    #[serde(rename = "actionTier")]
    pub action_tier: String,
    pub elevate: bool,
    pub cleanable: bool,
    #[serde(rename = "usePhys")]
    pub use_phys: bool,
    #[serde(rename = "minReportBytes")]
    pub min_report_bytes: u64,
    #[serde(rename = "triggerGb")]
    pub trigger_gb: Option<f64>,
    #[serde(rename = "lockProcs")]
    pub lock_procs: Vec<String>,
    #[serde(rename = "requiresCapabilities")]
    pub requires_capabilities: Vec<String>,
    /// Optional existence prerequisites (`winapp2`-style `DetectFile`): rule stays dormant unless any anchor exists.
    #[serde(rename = "detectPaths", default)]
    pub detect_paths: Vec<PathOriginSpec>,
    /// Optional Windows services checked/coordinated safely around elevated cleanup (e.g., `wuauserv`, `DoSvc`).
    #[serde(rename = "serviceDeps", default)]
    pub service_deps: Vec<String>,
    pub note: String,
    pub enabled: bool,
}

impl Default for RegisteredRuleSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            zone_id: ZONE_CACHES_BLINDSPOT.to_owned(),
            name: String::new(),
            origin: None,
            matcher: RuleMatcherSpec::DirSize,
            approval: "按R1".to_owned(),
            action_tier: "T2_CONFIRM".to_owned(),
            elevate: false,
            cleanable: false,
            use_phys: false,
            min_report_bytes: 1_048_576,
            trigger_gb: None,
            lock_procs: Vec::new(),
            requires_capabilities: Vec::new(),
            detect_paths: Vec::new(),
            service_deps: Vec::new(),
            note: String::new(),
            enabled: true,
        }
    }
}

/// Injected host directory roots and discovered toolchain cache paths for pure origin resolution.
#[derive(Debug, Clone, Default)]
pub struct HostPathEnv {
    pub home: PathBuf,
    pub local_app: PathBuf,
    pub local_app_low: PathBuf,
    pub app_data: PathBuf,
    pub program_data: PathBuf,
    pub sys_root: PathBuf,
    pub sys_drive: String,
    pub dev_root: Option<PathBuf>,
    pub env_vars: BTreeMap<String, String>,
    pub tool_cache_paths: BTreeMap<String, String>,
}

impl HostPathEnv {
    /// Populate `env_vars` and `tool_cache_paths` from canonical [`crate::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS`].
    pub fn populate_tool_cache_from_env(&mut self) {
        for spec in crate::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS {
            if let Ok(val) = std::env::var(spec.env_var) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    self.env_vars
                        .insert(spec.env_var.to_owned(), trimmed.to_owned());
                    self.tool_cache_paths
                        .insert(spec.cache_key.to_owned(), trimmed.to_owned());
                }
            }
        }
    }
}

/// Reusable single-pass SIMD/DFA case-insensitive ASCII multi-pattern matcher backed by `aho-corasick`.
pub struct AcPatternMatcher<T: Copy> {
    ac: aho_corasick::AhoCorasick,
    tags: Vec<T>,
}

impl<T: Copy> AcPatternMatcher<T> {
    fn build_with<'a>(
        items: impl IntoIterator<Item = (&'a str, T)>,
        ascii_ci: bool,
    ) -> Option<Self> {
        let mut patterns = Vec::new();
        let mut tags = Vec::new();
        for (pat, tag) in items {
            if !pat.is_empty() {
                patterns.push(pat);
                tags.push(tag);
            }
        }
        let ac = aho_corasick::AhoCorasickBuilder::new()
            .ascii_case_insensitive(ascii_ci)
            .build(patterns)
            .ok()?;
        Some(Self { ac, tags })
    }

    /// Build a case-sensitive exact automaton pairing each needle with its metadata tag.
    pub fn build_exact<'a>(items: impl IntoIterator<Item = (&'a str, T)>) -> Option<Self> {
        Self::build_with(items, false)
    }

    /// Build an ASCII case-insensitive automaton pairing each needle with its metadata tag.
    pub fn build_ascii_ci<'a>(items: impl IntoIterator<Item = (&'a str, T)>) -> Option<Self> {
        Self::build_with(items, true)
    }

    /// Return `true` when any compiled pattern matches inside `haystack`.
    #[inline]
    #[must_use]
    pub fn is_match(&self, haystack: &[u8]) -> bool {
        self.ac.is_match(haystack)
    }

    /// Find the first matching pattern starting from `offset` in `haystack`, returning `(abs_start, abs_end, tag)`.
    #[inline]
    #[must_use]
    pub fn find_first_from(&self, haystack: &[u8], offset: usize) -> Option<(usize, usize, T)> {
        let sub = haystack.get(offset..)?;
        let mat = self.ac.find(sub)?;
        let tag = *self.tags.get(mat.pattern().as_usize())?;
        Some((offset + mat.start(), offset + mat.end(), tag))
    }

    /// Iterate all non-overlapping matches `(start, end, tag)` across `haystack` in a single SIMD/DFA scan.
    #[inline]
    pub fn find_iter_tags<'a>(
        &'a self,
        haystack: &'a [u8],
    ) -> impl Iterator<Item = (usize, usize, T)> + 'a {
        self.ac.find_iter(haystack).filter_map(|mat| {
            self.tags
                .get(mat.pattern().as_usize())
                .map(|&tag| (mat.start(), mat.end(), tag))
        })
    }
    /// Fold all overlapping pattern tags matched in a single zero-allocation scan over `haystack`.
    #[inline]
    pub fn fold_overlapping<A>(
        &self,
        haystack: &[u8],
        mut init: A,
        mut f: impl FnMut(A, T) -> A,
    ) -> A {
        for mat in self.ac.find_overlapping_iter(haystack) {
            if let Some(&tag) = self.tags.get(mat.pattern().as_usize()) {
                init = f(init, tag);
            }
        }
        init
    }
}

fn join_rel_segments(base: &Path, rel: &str) -> PathBuf {
    rel.split(['/', '\\'])
        .filter(|seg| !seg.trim().is_empty())
        .fold(base.to_path_buf(), |acc, seg| acc.join(seg.trim()))
}

/// Resolve a [`PathOriginSpec`] purely against an injected [`HostPathEnv`].
#[must_use]
pub fn resolve_origin_path(spec: &PathOriginSpec, env: &HostPathEnv) -> Option<PathBuf> {
    match spec {
        PathOriginSpec::WindowsDir { rel } => {
            (!env.sys_root.as_os_str().is_empty()).then(|| join_rel_segments(&env.sys_root, rel))
        }
        PathOriginSpec::LocalAppData { rel } => {
            (!env.local_app.as_os_str().is_empty()).then(|| join_rel_segments(&env.local_app, rel))
        }
        PathOriginSpec::LocalAppDataLow { rel } => {
            if !env.local_app_low.as_os_str().is_empty() {
                Some(join_rel_segments(&env.local_app_low, rel))
            } else if !env.home.as_os_str().is_empty() {
                Some(join_rel_segments(&env.home.join(r"AppData\LocalLow"), rel))
            } else {
                None
            }
        }
        PathOriginSpec::AppData { rel } => {
            (!env.app_data.as_os_str().is_empty()).then(|| join_rel_segments(&env.app_data, rel))
        }
        PathOriginSpec::ProgramData { rel } => (!env.program_data.as_os_str().is_empty())
            .then(|| join_rel_segments(&env.program_data, rel)),
        PathOriginSpec::UserHome { rel } => {
            (!env.home.as_os_str().is_empty()).then(|| join_rel_segments(&env.home, rel))
        }
        PathOriginSpec::DevRoot { rel } => env
            .dev_root
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|dr| join_rel_segments(dr, rel)),
        PathOriginSpec::SystemDrive { rel } => {
            let trimmed = env.sys_drive.trim();
            if trimmed.is_empty() {
                None
            } else {
                let root = format!(
                    "{}{}",
                    trimmed.trim_end_matches(['\\', '/']),
                    std::path::MAIN_SEPARATOR
                );
                Some(join_rel_segments(Path::new(&root), rel))
            }
        }
        PathOriginSpec::ToolCache { key, fallback, sub } => {
            if let Some(hit) = env
                .tool_cache_paths
                .get(key)
                .filter(|s| !s.trim().is_empty())
            {
                let base = PathBuf::from(hit.trim());
                return Some(if sub.trim().is_empty() {
                    base
                } else {
                    join_rel_segments(&base, sub)
                });
            }
            fallback
                .as_deref()
                .and_then(|fb| resolve_origin_path(fb, env))
                .map(|b| {
                    if sub.trim().is_empty() {
                        b
                    } else {
                        join_rel_segments(&b, sub)
                    }
                })
        }
        PathOriginSpec::EnvVar { key, sub, fallback } => {
            let found = env.env_vars.iter().find_map(|(k, v)| {
                (k.eq_ignore_ascii_case(key) && !v.trim().is_empty())
                    .then(|| PathBuf::from(v.trim()))
            });
            if let Some(base) = found {
                return Some(if sub.trim().is_empty() {
                    base
                } else {
                    join_rel_segments(&base, sub)
                });
            }
            fallback
                .as_deref()
                .and_then(|fb| resolve_origin_path(fb, env))
                .map(|b| {
                    if sub.trim().is_empty() {
                        b
                    } else {
                        join_rel_segments(&b, sub)
                    }
                })
        }
        PathOriginSpec::Absolute { path } => {
            let t = path.trim();
            (!t.is_empty()).then(|| PathBuf::from(t))
        }
    }
}

fn resolve_origin_for_validation(
    spec: &PathOriginSpec,
    env: Option<&HostPathEnv>,
) -> Option<PathBuf> {
    if let Some(env_ref) = env {
        return resolve_origin_path(spec, env_ref);
    }
    match spec {
        PathOriginSpec::Absolute { path } => {
            let t = path.trim();
            (!t.is_empty()).then(|| PathBuf::from(crate::config::expand_env_vars(t)))
        }
        PathOriginSpec::WindowsDir { rel } => {
            let root = PathBuf::from(crate::config::expand_env_vars("%SystemRoot%"));
            Some(join_rel_segments(&root, rel))
        }
        PathOriginSpec::SystemDrive { rel } => {
            let sd = crate::config::expand_env_vars("%SystemDrive%");
            let base = if sd.contains('%') || sd.trim().is_empty() {
                PathBuf::from(r"C:\")
            } else {
                PathBuf::from(format!("{}\\", sd.trim().trim_end_matches(['\\', '/'])))
            };
            Some(join_rel_segments(&base, rel))
        }
        PathOriginSpec::LocalAppData { rel } => std::env::var_os("LOCALAPPDATA")
            .filter(|s| !s.is_empty())
            .map(|v| join_rel_segments(&PathBuf::from(v), rel)),
        PathOriginSpec::LocalAppDataLow { rel } => std::env::var_os("USERPROFILE")
            .filter(|s| !s.is_empty())
            .map(|v| join_rel_segments(&PathBuf::from(v).join(r"AppData\LocalLow"), rel)),
        PathOriginSpec::AppData { rel } => std::env::var_os("APPDATA")
            .filter(|s| !s.is_empty())
            .map(|v| join_rel_segments(&PathBuf::from(v), rel)),
        PathOriginSpec::ProgramData { rel } => std::env::var_os("ProgramData")
            .filter(|s| !s.is_empty())
            .map(|v| join_rel_segments(&PathBuf::from(v), rel)),
        PathOriginSpec::UserHome { rel } => std::env::var_os("USERPROFILE")
            .filter(|s| !s.is_empty())
            .map(|v| join_rel_segments(&PathBuf::from(v), rel)),
        PathOriginSpec::DevRoot { .. } => None,
        PathOriginSpec::ToolCache { key, fallback, sub } => {
            let from_env = crate::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS
                .iter()
                .find(|s| s.cache_key == key)
                .and_then(|s| std::env::var_os(s.env_var))
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            let base = from_env.or_else(|| {
                fallback
                    .as_deref()
                    .and_then(|fb| resolve_origin_for_validation(fb, None))
            })?;
            Some(if sub.trim().is_empty() {
                base
            } else {
                join_rel_segments(&base, sub)
            })
        }
        PathOriginSpec::EnvVar { key, sub, fallback } => {
            let from_env = std::env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            let base = from_env.or_else(|| {
                fallback
                    .as_deref()
                    .and_then(|fb| resolve_origin_for_validation(fb, None))
            })?;
            Some(if sub.trim().is_empty() {
                base
            } else {
                join_rel_segments(&base, sub)
            })
        }
    }
}

fn origin_has_parent_dir(spec: &PathOriginSpec) -> bool {
    let check_str = |s: &str| {
        Path::new(s)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    };
    match spec {
        PathOriginSpec::WindowsDir { rel }
        | PathOriginSpec::LocalAppData { rel }
        | PathOriginSpec::LocalAppDataLow { rel }
        | PathOriginSpec::AppData { rel }
        | PathOriginSpec::ProgramData { rel }
        | PathOriginSpec::UserHome { rel }
        | PathOriginSpec::DevRoot { rel }
        | PathOriginSpec::SystemDrive { rel } => check_str(rel),
        PathOriginSpec::ToolCache { fallback, sub, .. }
        | PathOriginSpec::EnvVar { fallback, sub, .. } => {
            check_str(sub) || fallback.as_deref().is_some_and(origin_has_parent_dir)
        }
        PathOriginSpec::Absolute { path } => {
            check_str(path) || check_str(&crate::config::expand_env_vars(path))
        }
    }
}

/// Evaluate whether a host [`CapabilityRegistry`] satisfies a declarative capability gate token.
#[must_use]
pub fn capability_satisfied(req: &str, caps: &CapabilityRegistry) -> bool {
    let trimmed = req.trim();
    if trimmed.is_empty() {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    match low.as_str() {
        "gpu" => caps.gpu.present,
        "nvml" => caps.gpu.nvml_available,
        "nvidia" => {
            caps.gpu.nvml_available
                || caps
                    .gpu
                    .adapter_names
                    .iter()
                    .any(|n| n.to_ascii_lowercase().contains("nvidia"))
        }
        "dev_drive" => caps.dev_drive_root.is_some(),
        "wsl" => !caps.wsl_distros.is_empty(),
        "proxy" => caps.proxy_stack.configured,
        _ if low.starts_with("toolchain:") => {
            let tc = low.trim_start_matches("toolchain:");
            caps.toolchains.iter().any(|t| t.eq_ignore_ascii_case(tc))
        }
        _ if low.starts_with("agent:") => {
            let ag = low.trim_start_matches("agent:");
            caps.agent_stores
                .iter()
                .any(|s| s.present && s.id.eq_ignore_ascii_case(ag))
        }
        _ => true,
    }
}

/// Default built-in recognition zones compatible with legacy `ScanZone` IDs.
#[must_use]
pub fn builtin_recognition_zones(cfg: &ScanZoneCfg) -> Vec<RecognitionZoneSpec> {
    builtin_recognition_zones_with_catalog(
        cfg,
        crate::config::session_cfg::default_agent_catalog_doc(),
    )
}

/// Built-in recognition zones deriving `ZONE_AI_AGENTS` skip names from the active [`crate::config::AgentCatalogDoc`].
#[must_use]
pub fn builtin_recognition_zones_with_catalog(
    cfg: &ScanZoneCfg,
    catalog: &crate::config::session_cfg::AgentCatalogDoc,
) -> Vec<RecognitionZoneSpec> {
    let ttl_or = |v: f64, def: f64| if v > 0.0 { v } else { def };
    let mut ai_skip_names: Vec<String> = Vec::new();
    for dot_dir in crate::config::catalog::collect_agent_dot_dirs(catalog) {
        let clean = dot_dir.trim_matches('\\').to_owned();
        if !clean.is_empty() && !ai_skip_names.contains(&clean) {
            ai_skip_names.push(clean);
        }
    }
    for ad in &catalog.adapters {
        if !ad.enabled {
            continue;
        }
        for name in &ad.vendor_safelist_names {
            let clean = name.trim().to_ascii_lowercase();
            if !clean.is_empty() && !ai_skip_names.contains(&clean) {
                ai_skip_names.push(clean);
            }
        }
    }
    vec![
        RecognitionZoneSpec {
            id: ZONE_OS_TEMP.to_owned(),
            label: "OS Temp & Staging".to_owned(),
            ttl_hours: ttl_or(cfg.os_temp_ttl_hours, 6.0),
            heavy: false,
            uses_dev_drive: false,
            requires_capabilities: Vec::new(),
            blindspot_skip_names: vec!["temp".to_owned(), "crashdumps".to_owned()],
            replace_blindspot_skip_names: false,
            usn_watch_prefixes: Vec::new(),
            enabled: true,
        },
        RecognitionZoneSpec {
            id: ZONE_DEV_DRIVE.to_owned(),
            label: "Dev Drive Workloads".to_owned(),
            ttl_hours: ttl_or(cfg.dev_drive_ttl_hours, 12.0),
            heavy: true,
            uses_dev_drive: true,
            requires_capabilities: vec!["dev_drive".to_owned()],
            blindspot_skip_names: Vec::new(),
            replace_blindspot_skip_names: false,
            usn_watch_prefixes: Vec::new(),
            enabled: true,
        },
        RecognitionZoneSpec {
            id: ZONE_AI_AGENTS.to_owned(),
            label: "AI Assistant Stores".to_owned(),
            ttl_hours: ttl_or(cfg.ai_agents_ttl_hours, 12.0),
            heavy: false,
            uses_dev_drive: false,
            requires_capabilities: Vec::new(),
            blindspot_skip_names: ai_skip_names,
            replace_blindspot_skip_names: false,
            usn_watch_prefixes: Vec::new(),
            enabled: true,
        },
        RecognitionZoneSpec {
            id: ZONE_CACHES_BLINDSPOT.to_owned(),
            label: "Host Caches & Blindspots".to_owned(),
            ttl_hours: ttl_or(cfg.caches_blindspot_ttl_hours, 24.0),
            heavy: true,
            uses_dev_drive: false,
            requires_capabilities: Vec::new(),
            blindspot_skip_names: vec![
                "windows".to_owned(),
                "microsoft".to_owned(),
                "packages".to_owned(),
                "programs".to_owned(),
                "nvidia".to_owned(),
                "nvidia corporation".to_owned(),
                "d3dscache".to_owned(),
                "maint".to_owned(),
                "wsl".to_owned(),
                "code".to_owned(),
                ".cargo".to_owned(),
                ".rustup".to_owned(),
            ],
            replace_blindspot_skip_names: false,
            usn_watch_prefixes: Vec::new(),
            enabled: true,
        },
    ]
}

/// Merge built-in recognition zones with user-registered zones (custom zones override matching IDs or append cleanly).
#[must_use]
pub fn merge_zone_specs(
    cfg: &ScanZoneCfg,
    custom: &[RecognitionZoneSpec],
) -> Vec<RecognitionZoneSpec> {
    merge_zone_specs_with_catalog(
        cfg,
        custom,
        crate::config::session_cfg::default_agent_catalog_doc(),
    )
}

/// Merge built-in recognition zones (derived from `catalog`) with user-registered zones.
#[must_use]
pub fn merge_zone_specs_with_catalog(
    cfg: &ScanZoneCfg,
    custom: &[RecognitionZoneSpec],
    catalog: &crate::config::session_cfg::AgentCatalogDoc,
) -> Vec<RecognitionZoneSpec> {
    let mut out = builtin_recognition_zones_with_catalog(cfg, catalog);
    for cz in custom {
        let id_clean = cz.id.trim();
        if id_clean.is_empty() {
            continue;
        }
        if let Some(pos) = out.iter().position(|z| z.id.eq_ignore_ascii_case(id_clean)) {
            if cz.enabled {
                if cz.replace_blindspot_skip_names {
                    out[pos] = cz.clone();
                } else {
                    let mut merged = cz.clone();
                    let mut combined = out[pos].blindspot_skip_names.clone();
                    for name in &cz.blindspot_skip_names {
                        if !combined.iter().any(|x| x.eq_ignore_ascii_case(name)) {
                            combined.push(name.clone());
                        }
                    }
                    merged.blindspot_skip_names = combined;
                    out[pos] = merged;
                }
            } else {
                out.remove(pos);
            }
        } else if cz.enabled {
            out.push(cz.clone());
        }
    }
    out.into_iter().filter(|z| z.enabled).collect()
}

/// Merge built-in rules with custom policy-registered rules (unique `(id, name, zone_id)`).
#[must_use]
pub fn merge_rule_specs(
    builtin: Vec<RegisteredRuleSpec>,
    custom: &[RegisteredRuleSpec],
) -> Vec<RegisteredRuleSpec> {
    let mut out = builtin;
    for cr in custom {
        if cr.id.trim().is_empty() || cr.name.trim().is_empty() {
            continue;
        }
        if let Some(pos) = out.iter().position(|r| {
            r.id.eq_ignore_ascii_case(&cr.id) && r.name.eq_ignore_ascii_case(&cr.name)
        }) {
            if cr.enabled {
                out[pos] = cr.clone();
            } else {
                out.remove(pos);
            }
        } else if cr.enabled {
            out.push(cr.clone());
        }
    }
    out.into_iter().filter(|r| r.enabled).collect()
}

/// Check safe identifier syntax (`[A-Za-z0-9_-]{1,64}`).
#[must_use]
pub fn is_valid_registry_id(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty()
        && t.len() <= 64
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Validate registered recognition zones and rules for schema, regex safety, and protected-path invariants.
pub fn validate_matcher_spec(matcher: &RuleMatcherSpec, label: &str) -> Result<()> {
    match matcher {
        RuleMatcherSpec::AgedEntries { exclude_regex, .. }
            if !exclude_regex.trim().is_empty()
                && global_regex_pool().get_or_compile(exclude_regex).is_err() =>
        {
            return Err(MaintError::InvalidConfig(format!(
                "invalid excludeRegex in {label}: {exclude_regex}"
            )));
        }
        RuleMatcherSpec::VersionedSubdirs { regex, .. }
            if !regex.trim().is_empty() && global_regex_pool().get_or_compile(regex).is_err() =>
        {
            return Err(MaintError::InvalidConfig(format!(
                "invalid version regex in {label}: {regex}"
            )));
        }
        RuleMatcherSpec::AgedLogsAndBackups {
            extensions,
            exclude_path_regex,
            ..
        } => {
            if extensions.is_empty() || extensions.iter().any(|e| e.trim().is_empty()) {
                return Err(MaintError::InvalidConfig(format!(
                    "AgedLogsAndBackups in {label} requires non-empty extensions"
                )));
            }
            if !exclude_path_regex.trim().is_empty()
                && global_regex_pool()
                    .get_or_compile(exclude_path_regex)
                    .is_err()
            {
                return Err(MaintError::InvalidConfig(format!(
                    "invalid excludePathRegex in {label}: {exclude_path_regex}"
                )));
            }
        }
        RuleMatcherSpec::GlobFiles { patterns, .. }
            if patterns.is_empty() || patterns.iter().any(|p| p.trim().is_empty()) =>
        {
            return Err(MaintError::InvalidConfig(format!(
                "GlobFiles in {label} requires non-empty wildcard patterns"
            )));
        }
        _ => {}
    }
    Ok(())
}

/// Case-insensitive wildcard matcher supporting `*` and `?`.
#[must_use]
pub fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_ascii() && text.is_ascii() {
        let pat = trimmed.as_bytes();
        let txt = text.as_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let (mut star_idx, mut match_idx) = (None, 0usize);
        while ti < txt.len() {
            if pi < pat.len() && (pat[pi] == b'?' || pat[pi].eq_ignore_ascii_case(&txt[ti])) {
                pi += 1;
                ti += 1;
            } else if pi < pat.len() && pat[pi] == b'*' {
                star_idx = Some(pi);
                match_idx = ti;
                pi += 1;
            } else if let Some(si) = star_idx {
                pi = si + 1;
                match_idx += 1;
                ti = match_idx;
            } else {
                return false;
            }
        }
        while pi < pat.len() && pat[pi] == b'*' {
            pi += 1;
        }
        return pi == pat.len();
    }
    let pat: Vec<char> = trimmed.chars().map(|c| c.to_ascii_lowercase()).collect();
    let txt: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Case-insensitive relative-path wildcard matcher supporting `*`, `?`, and `**/` zero-or-more segments.
#[must_use]
pub fn glob_match_relpath_ci(pattern: &str, text: &str) -> bool {
    let p_norm = pattern.trim().replace('\\', "/").to_ascii_lowercase();
    if p_norm.is_empty() {
        return false;
    }
    let t_norm = text.trim().replace('\\', "/").to_ascii_lowercase();
    if p_norm.is_ascii() && t_norm.is_ascii() {
        let pb = p_norm.as_bytes();
        let tb = t_norm.as_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let (mut star_p, mut star_t) = (None, 0usize);
        while ti < tb.len() {
            if pi < pb.len() && (pb[pi] == b'?' || pb[pi] == tb[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < pb.len() && pb[pi] == b'*' {
                while pi < pb.len() && pb[pi] == b'*' {
                    pi += 1;
                }
                if pi < pb.len() && pb[pi] == b'/' {
                    star_p = Some(pi);
                    star_t = ti;
                    pi += 1;
                } else {
                    star_p = Some(pi);
                    star_t = ti;
                }
            } else if let Some(sp) = star_p {
                pi = sp;
                star_t += 1;
                ti = star_t;
            } else {
                return false;
            }
        }
        while pi < pb.len() && (pb[pi] == b'*' || pb[pi] == b'/') {
            pi += 1;
        }
        return pi == pb.len();
    }
    let pb: Vec<char> = p_norm.chars().collect();
    let tb: Vec<char> = t_norm.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < tb.len() {
        if pi < pb.len() && (pb[pi] == '?' || pb[pi] == tb[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pb.len() && pb[pi] == '*' {
            while pi < pb.len() && pb[pi] == '*' {
                pi += 1;
            }
            if pi < pb.len() && pb[pi] == '/' {
                star_p = Some(pi);
                star_t = ti;
                pi += 1;
            } else {
                star_p = Some(pi);
                star_t = ti;
            }
        } else if let Some(sp) = star_p {
            pi = sp;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pb.len() && (pb[pi] == '*' || pb[pi] == '/') {
        pi += 1;
    }
    pi == pb.len()
}

/// Evaluate `detectPaths` prerequisites: empty means always active; otherwise at least one resolved anchor must exist.
#[must_use]
pub fn should_activate_rule_detect(
    rule: &RegisteredRuleSpec,
    env: &HostPathEnv,
    exists_fn: &dyn Fn(&Path) -> bool,
) -> bool {
    if rule.detect_paths.is_empty() {
        return true;
    }
    rule.detect_paths
        .iter()
        .filter_map(|ori| resolve_origin_path(ori, env))
        .any(|p| exists_fn(&p))
}

/// Validate zones, audit rules, and custom AutoGC path rules against safety and schema invariants.
pub fn validate_zones_rules_and_autogc<F>(
    zones: &[RecognitionZoneSpec],
    rules: &[RegisteredRuleSpec],
    autogc_rules: &[AutoGcPathRuleSpec],
    env: Option<&HostPathEnv>,
    is_protected: F,
) -> Result<()>
where
    F: Fn(&Path) -> bool,
{
    let mut seen_zones = HashSet::new();
    for z in zones {
        if !is_valid_registry_id(&z.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid registered zone id `{}` (allowed: [A-Za-z0-9_-])",
                z.id
            )));
        }
        if !z.ttl_hours.is_finite() || z.ttl_hours < 0.0 {
            return Err(MaintError::InvalidConfig(format!(
                "zone `{}` ttlHours must be finite and >= 0",
                z.id
            )));
        }
        if !seen_zones.insert(z.id.to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate registered zone id `{}`",
                z.id
            )));
        }
    }
    for r in rules {
        if !is_valid_registry_id(&r.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid registered rule id `{}`",
                r.id
            )));
        }
        if !is_valid_registry_id(&r.zone_id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid zoneId `{}` on rule `{}`",
                r.zone_id, r.id
            )));
        }
        if !matches!(
            r.action_tier.as_str(),
            "T0_REPORT" | "T1_USER_AUTO_SAFE" | "T2_CONFIRM" | "T3_ELEVATED"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid actionTier `{}` on rule `{}`",
                r.action_tier, r.id
            )));
        }
        validate_matcher_spec(&r.matcher, &format!("rule `{}`", r.id))?;
        if let Some(origin) = r.origin.as_ref() {
            if origin_has_parent_dir(origin) {
                return Err(MaintError::InvalidConfig(format!(
                    "registered rule `{}` origin cannot contain '..'",
                    r.id
                )));
            }
            if r.cleanable {
                if let Some(resolved) = resolve_origin_for_validation(origin, env) {
                    if is_shallow_system_root(&resolved) || is_protected(&resolved) {
                        return Err(MaintError::ProtectedPath {
                            path: resolved.display().to_string(),
                        });
                    }
                }
            }
        }
    }
    let mut seen_autogc = HashSet::new();
    for ar in autogc_rules {
        if !is_valid_registry_id(&ar.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid registered autogc rule id `{}`",
                ar.id
            )));
        }
        if !seen_autogc.insert(ar.id.to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate registered autogc rule id `{}`",
                ar.id
            )));
        }
        if !is_valid_registry_id(&ar.zone_id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid zoneId `{}` on autogc rule `{}`",
                ar.zone_id, ar.id
            )));
        }
        if !matches!(
            ar.action_tier.as_str(),
            "T0_REPORT" | "T1_USER_AUTO_SAFE" | "T2_CONFIRM"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid actionTier `{}` on autogc rule `{}`",
                ar.action_tier, ar.id
            )));
        }
        if !matches!(
            ar.action_kind.as_str(),
            "RemoveDir" | "RemovePathsSidecar" | "CompactNtfsPaths" | "None"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid actionKind `{}` on autogc rule `{}`",
                ar.action_kind, ar.id
            )));
        }
        if !matches!(
            ar.trigger_watermark.to_ascii_uppercase().as_str(),
            "ANY" | "GREEN" | "YELLOW" | "RED"
        ) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid triggerWatermark `{}` on autogc rule `{}`",
                ar.trigger_watermark, ar.id
            )));
        }
        validate_matcher_spec(&ar.matcher, &format!("autogc rule `{}`", ar.id))?;
        if origin_has_parent_dir(&ar.origin) {
            return Err(MaintError::InvalidConfig(format!(
                "registered autogc rule `{}` origin cannot contain '..'",
                ar.id
            )));
        }
        if let Some(resolved) = resolve_origin_for_validation(&ar.origin, env) {
            if (ar.safe_auto || ar.action_kind != "None")
                && (is_shallow_system_root(&resolved) || is_protected(&resolved))
            {
                return Err(MaintError::ProtectedPath {
                    path: resolved.display().to_string(),
                });
            }
        }
    }
    Ok(())
}

pub fn validate_zones_and_rules<F>(
    zones: &[RecognitionZoneSpec],
    rules: &[RegisteredRuleSpec],
    env: Option<&HostPathEnv>,
    is_protected: F,
) -> Result<()>
where
    F: Fn(&Path) -> bool,
{
    validate_zones_rules_and_autogc(zones, rules, &[], env, is_protected)
}

/// Pure offline matcher over [`FileSystemPort`] + [`ClockPort`] returning directories/files older than `min_age_days`.
#[must_use]
pub fn eval_aged_entries(
    fs: &dyn FileSystemPort,
    clock: &dyn ClockPort,
    dir: &Path,
    min_age_days: u32,
    exclude_rx: Option<&CompiledRegex>,
) -> Vec<DirEntryMeta> {
    let Ok(entries) = fs.read_dir_entries(dir) else {
        return Vec::new();
    };
    let cutoff = clock.now_utc() - TimeDelta::days(i64::from(min_age_days.max(1)));
    entries
        .into_iter()
        .filter(|e| exclude_rx.is_none_or(|rx| !rx.is_match(&e.name)))
        .filter(|e| e.modified_utc < cutoff)
        .collect()
}

/// Pure matcher returning old subdirectories beyond the newest `keep` sorted by `modified_utc` descending.
#[must_use]
pub fn eval_keep_newest_subdirs(
    fs: &dyn FileSystemPort,
    dir: &Path,
    keep: usize,
) -> Vec<DirEntryMeta> {
    let Ok(entries) = fs.read_dir_entries(dir) else {
        return Vec::new();
    };
    let mut subdirs: Vec<DirEntryMeta> = entries.into_iter().filter(|e| e.is_dir).collect();
    subdirs.sort_by_key(|a| std::cmp::Reverse(a.modified_utc));
    subdirs.into_iter().skip(keep).collect()
}

/// Pure matcher grouping versioned subdirectories by `(prefix, version)` and returning older entries when group size `>= min_count`.
#[must_use]
pub fn eval_versioned_subdirs(
    fs: &dyn FileSystemPort,
    dir: &Path,
    name_rx: &CompiledRegex,
    min_count: usize,
    numeric_tail: bool,
) -> Vec<DirEntryMeta> {
    let Ok(entries) = fs.read_dir_entries(dir) else {
        return Vec::new();
    };
    let mut groups: HashMap<String, Vec<(Vec<u64>, DirEntryMeta)>> = HashMap::new();
    for ent in entries.into_iter().filter(|e| e.is_dir) {
        #[cfg(feature = "regex-rules")]
        let cap_opt: Option<(String, &str)> = name_rx.captures(&ent.name).map(|caps| {
            let key = caps
                .get(1)
                .map_or_else(|| ent.name.clone(), |m| m.as_str().to_ascii_lowercase());
            let ver_s = caps.get(2).map_or("", |m| m.as_str());
            (key, ver_s)
        });
        #[cfg(not(feature = "regex-rules"))]
        let cap_opt: Option<(String, &str)> = name_rx
            .versioned_captures(&ent.name)
            .map(|(pre, ver_s)| (pre.to_ascii_lowercase(), ver_s));
        if let Some((key, ver_s)) = cap_opt {
            let ver_vec: Vec<u64> = if numeric_tail {
                ver_s.parse::<u64>().map(|n| vec![n]).unwrap_or_default()
            } else {
                ver_s
                    .split('.')
                    .filter_map(|p| p.parse::<u64>().ok())
                    .collect()
            };
            if !ver_vec.is_empty() {
                groups.entry(key).or_default().push((ver_vec, ent));
            }
        }
    }
    let min_req = min_count.max(2);
    let mut stale = Vec::new();
    for (_, mut items) in groups {
        if items.len() < min_req {
            continue;
        }
        items.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.modified_utc.cmp(&a.1.modified_utc))
        });
        stale.extend(items.into_iter().skip(1).map(|(_, ent)| ent));
    }
    stale
}

/// Pure matcher identifying empty zombie subdirectories older than `min_age_hours`.
#[must_use]
pub fn eval_zombie_empty_dirs(
    fs: &dyn FileSystemPort,
    clock: &dyn ClockPort,
    dir: &Path,
    min_age_hours: u32,
    exclude_rx: Option<&CompiledRegex>,
) -> Vec<DirEntryMeta> {
    let Ok(entries) = fs.read_dir_entries(dir) else {
        return Vec::new();
    };
    let cutoff = clock.now_utc() - TimeDelta::hours(i64::from(min_age_hours.max(1)));
    entries
        .into_iter()
        .filter(|e| e.is_dir && e.modified_utc < cutoff)
        .filter(|e| exclude_rx.is_none_or(|rx| !rx.is_match(&e.name)))
        .filter(|e| {
            let sub = dir.join(&e.name);
            fs.read_dir_entries(&sub).is_ok_and(|kids| kids.is_empty())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pal::testing::{FakeFileSystem, FixedClockPort};
    use crate::utc_time::{CivilDate, UtcTimestamp};

    #[test]
    fn zone_and_rule_merge_and_origin_resolution_are_pure() {
        let cfg = ScanZoneCfg::default();
        let custom_zones = vec![RecognitionZoneSpec {
            id: "unity_assets".to_owned(),
            label: "Unity Asset Caches".to_owned(),
            ttl_hours: 24.0,
            heavy: true,
            uses_dev_drive: false,
            requires_capabilities: vec![],
            blindspot_skip_names: vec!["unity".to_owned()],
            replace_blindspot_skip_names: false,
            usn_watch_prefixes: Vec::new(),
            enabled: true,
        }];
        let merged = merge_zone_specs(&cfg, &custom_zones);
        assert_eq!(merged.len(), 5);
        assert!(merged.iter().any(|z| z.id == "unity_assets"));

        let mut env = HostPathEnv {
            local_app: PathBuf::from(r"Z:\LocalApp"),
            ..Default::default()
        };
        env.tool_cache_paths
            .insert("playwright_browsers".to_owned(), r"D:\pw-cache".to_owned());
        let origin = PathOriginSpec::ToolCache {
            key: "playwright_browsers".to_owned(),
            fallback: Some(Box::new(PathOriginSpec::LocalAppData {
                rel: "ms-playwright".to_owned(),
            })),
            sub: String::new(),
        };
        assert_eq!(
            resolve_origin_path(&origin, &env),
            Some(PathBuf::from(r"D:\pw-cache"))
        );

        env.tool_cache_paths.clear();
        assert_eq!(
            resolve_origin_path(&origin, &env),
            Some(PathBuf::from(r"Z:\LocalApp").join("ms-playwright"))
        );
    }

    #[test]
    fn validate_zones_and_rules_refuses_cleanable_protected_target() {
        let env = HostPathEnv {
            home: PathBuf::from(r"Z:\Users\dev"),
            ..Default::default()
        };
        let rule = RegisteredRuleSpec {
            id: "BAD_CUSTOM".to_owned(),
            zone_id: "ai_agents".to_owned(),
            name: "touch protected".to_owned(),
            origin: Some(PathOriginSpec::UserHome {
                rel: r".codex\sessions".to_owned(),
            }),
            action_tier: "T1_USER_AUTO_SAFE".to_owned(),
            cleanable: true,
            ..Default::default()
        };
        let res = validate_zones_and_rules(&[], &[rule], Some(&env), |p| {
            p.to_string_lossy()
                .to_ascii_lowercase()
                .contains("sessions")
        });
        assert!(matches!(res, Err(MaintError::ProtectedPath { .. })));
    }

    #[test]
    fn offline_pal_matchers_evaluate_aged_newest_and_versioned_dirs() {
        let now = CivilDate::from_ymd_opt(2026, 12, 2)
            .and_then(|d| d.and_hms_utc(12, 0, 0, 0))
            .unwrap_or_else(UtcTimestamp::now);
        let clock = FixedClockPort::new(now);
        let fs = FakeFileSystem::new();
        fs.insert_dir_entry(r"Z:\Temp", "old_dir", true, 0, now - TimeDelta::days(10));
        fs.insert_dir_entry(r"Z:\Temp", "fresh_dir", true, 0, now - TimeDelta::days(2));
        fs.insert_dir_entry(r"Z:\Temp", "dsh-agent", true, 0, now - TimeDelta::days(30));

        let rx = global_regex_pool()
            .get_or_compile(r"^(dsh-|commandcode)")
            .ok();
        let aged = eval_aged_entries(&fs, &clock, Path::new(r"Z:\Temp"), 7, rx.as_ref());
        assert_eq!(aged.len(), 1);
        assert_eq!(aged[0].name, "old_dir");

        fs.insert_dir_entry(
            r"Z:\pw",
            "chromium-1140",
            true,
            10,
            now - TimeDelta::days(5),
        );
        fs.insert_dir_entry(
            r"Z:\pw",
            "chromium-1155",
            true,
            10,
            now - TimeDelta::days(1),
        );
        fs.insert_dir_entry(r"Z:\pw", "ffmpeg-1010", true, 10, now - TimeDelta::days(3));
        let Ok(pw_rx) = global_regex_pool().get_or_compile(r"^(.*)-(\d+)$") else {
            return;
        };
        let stale_pw = eval_versioned_subdirs(&fs, Path::new(r"Z:\pw"), &pw_rx, 2, true);
        assert_eq!(stale_pw.len(), 1);
        assert_eq!(stale_pw[0].name, "chromium-1140");

        fs.insert_dir_entry(
            r"Z:\Zombies",
            "empty_old",
            true,
            0,
            now - TimeDelta::days(3),
        );
        fs.insert_dir_entry(
            r"Z:\Zombies",
            "fresh_empty",
            true,
            0,
            now - TimeDelta::hours(2),
        );
        fs.insert_dir_entry(r"Z:\Zombies", "dsh-skip", true, 0, now - TimeDelta::days(5));
        fs.insert_dir_entry(
            r"Z:\Zombies",
            "non_empty",
            true,
            0,
            now - TimeDelta::days(5),
        );
        fs.insert_dir_entry(
            r"Z:\Zombies\non_empty",
            "keep.txt",
            false,
            12,
            now - TimeDelta::days(5),
        );
        let zombies =
            eval_zombie_empty_dirs(&fs, &clock, Path::new(r"Z:\Zombies"), 24, rx.as_ref());
        assert_eq!(zombies.len(), 1);
        assert_eq!(zombies[0].name, "empty_old");

        assert!(glob_match_ci("*.LOG", "crash_01.log"));
        assert!(glob_match_ci("shader_??.bin", "Shader_0A.bin"));
        assert!(!glob_match_ci("*.dmp", "keep.log"));

        let gated_rule = RegisteredRuleSpec {
            id: "DETECT_TEST".to_owned(),
            detect_paths: vec![PathOriginSpec::UserHome {
                rel: r".tool_missing\cfg.json".to_owned(),
            }],
            ..Default::default()
        };
        let env = HostPathEnv {
            home: PathBuf::from(r"Z:\Users\dev"),
            ..Default::default()
        };
        assert!(!should_activate_rule_detect(&gated_rule, &env, &|_| false));
        assert!(should_activate_rule_detect(&gated_rule, &env, &|p| {
            p.ends_with("cfg.json")
        }));
    }
}
