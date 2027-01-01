use serde::{Deserialize, Serialize};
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
            ttl_hours: crate::config::catalog::DEFAULT_ZONE_TTL_HOURS,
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

/// Fixed-cardinality OS-neutral semantic directory anchor (`#[repr(u8)]`, 8 slots).
///
/// Mapped in O(1) via [`HostAnchorTable`] by the active platform's [`crate::pal::HostPathsPort`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticAnchor {
    SystemRoot = 0,
    SystemData = 1,
    SystemTemp = 2,
    UserHome = 3,
    UserConfig = 4,
    UserData = 5,
    UserCache = 6,
    DevWorkspace = 7,
}

impl SemanticAnchor {
    pub const COUNT: usize = 8;

    pub const ALL: [Self; Self::COUNT] = [
        Self::SystemRoot,
        Self::SystemData,
        Self::SystemTemp,
        Self::UserHome,
        Self::UserConfig,
        Self::UserData,
        Self::UserCache,
        Self::DevWorkspace,
    ];

    #[inline]
    #[must_use]
    pub const fn as_index(self) -> usize {
        self as usize
    }

    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemRoot => "system_root",
            Self::SystemData => "system_data",
            Self::SystemTemp => "system_temp",
            Self::UserHome => "user_home",
            Self::UserConfig => "user_config",
            Self::UserData => "user_data",
            Self::UserCache => "user_cache",
            Self::DevWorkspace => "dev_workspace",
        }
    }

    #[must_use]
    pub fn from_uri_segment(seg: &str) -> Option<Self> {
        match seg.trim().to_ascii_lowercase().as_str() {
            "system_root" => Some(Self::SystemRoot),
            "system_data" => Some(Self::SystemData),
            "system_temp" => Some(Self::SystemTemp),
            "user_home" => Some(Self::UserHome),
            "user_config" => Some(Self::UserConfig),
            "user_data" => Some(Self::UserData),
            "user_cache" => Some(Self::UserCache),
            "dev_workspace" => Some(Self::DevWorkspace),
            _ => None,
        }
    }
}

/// O(1) flat-array semantic anchor table resolved once per run by [`crate::pal::HostPathsPort`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostAnchorTable {
    slots: [Option<PathBuf>; SemanticAnchor::COUNT],
}

impl HostAnchorTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; SemanticAnchor::COUNT],
        }
    }

    #[inline]
    #[must_use]
    pub fn get(&self, anchor: SemanticAnchor) -> Option<&Path> {
        self.slots[anchor.as_index()]
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
    }

    #[inline]
    pub fn set(&mut self, anchor: SemanticAnchor, path: impl Into<PathBuf>) {
        let p = path.into();
        self.slots[anchor.as_index()] = (!p.as_os_str().is_empty()).then_some(p);
    }

    #[must_use]
    pub fn from_pairs(pairs: impl IntoIterator<Item = (SemanticAnchor, PathBuf)>) -> Self {
        let mut table = Self::new();
        for (anchor, path) in pairs {
            table.set(anchor, path);
        }
        table
    }

    pub fn iter(&self) -> impl Iterator<Item = (SemanticAnchor, &Path)> {
        SemanticAnchor::ALL
            .into_iter()
            .filter_map(|anchor| self.get(anchor).map(|p| (anchor, p)))
    }
}

/// Declarative OS-neutral path anchor resolved against a pure [`super::HostPathEnv`] snapshot.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PathOriginSpec {
    Anchor {
        anchor: SemanticAnchor,
        #[serde(default)]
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
    LogicalUri {
        uri: String,
    },
    Absolute {
        path: String,
    },
}

/// Declarative rule evaluation / cleanup matcher primitive.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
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
#[derive(Debug, Clone, Serialize, PartialEq)]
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
    #[serde(rename = "deferredTrigger", default)]
    pub deferred_trigger: String,
    #[serde(rename = "exitDebounceSec", default)]
    pub exit_debounce_sec: Option<u64>,
    #[serde(rename = "deferredTtlHours", default)]
    pub deferred_ttl_hours: Option<u64>,
    #[serde(rename = "deferredCooldownHours", default)]
    pub deferred_cooldown_hours: Option<u64>,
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
            origin: PathOriginSpec::Anchor {
                anchor: SemanticAnchor::UserCache,
                rel: String::new(),
            },
            matcher: RuleMatcherSpec::DirSize,
            action_tier: crate::config::catalog::ACCESS_TIER_ELEVATED_SYSTEM.to_owned(),
            action_kind: crate::config::catalog::ACTION_KIND_NONE.to_owned(),
            safe_auto: false,
            min_reclaim_mb: 32,
            trigger_watermark: "ANY".to_owned(),
            lock_procs: Vec::new(),
            wof_compress_only: false,
            min_age_days: None,
            deferred_trigger: String::new(),
            exit_debounce_sec: None,
            deferred_ttl_hours: None,
            deferred_cooldown_hours: None,
            note: String::new(),
            enabled: true,
        }
    }
}

const SHALLOW_POSIX_SYSTEM_ROOTS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/sbin",
    "/sys",
    "/usr",
    "/var",
    "/system",
    "/library",
    "/applications",
];

pub fn is_shallow_system_root(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed_raw = raw.trim();
    if trimmed_raw.is_empty() {
        return true;
    }
    // Check dynamic protected system roots declared by the active platform adapter (including custom Rust OS schemes).
    let dynamic_roots = crate::pal::platform_ports()
        .host_paths
        .protected_system_roots();
    if !dynamic_roots.is_empty() {
        let low_raw = trimmed_raw
            .trim_end_matches(['/', '\\'])
            .to_ascii_lowercase();
        for root in dynamic_roots {
            let norm_root = root
                .trim()
                .trim_end_matches(['/', '\\'])
                .to_ascii_lowercase();
            if !norm_root.is_empty() && low_raw == norm_root {
                return true;
            }
        }
    }
    // POSIX / macOS shallow roots (e.g. "/", "/etc", "/usr", "/System").
    if trimmed_raw.starts_with('/') {
        let posix_norm = trimmed_raw.trim_end_matches('/').to_ascii_lowercase();
        if posix_norm.is_empty() || SHALLOW_POSIX_SYSTEM_ROOTS.contains(&posix_norm.as_str()) {
            return true;
        }
        return false;
    }
    // Custom OS scheme root with no subpath (e.g. "sys://" or "cap://").
    if let Some((scheme, rest)) = trimmed_raw.split_once("://")
        && !scheme.is_empty()
        && rest.trim_matches('/').is_empty()
    {
        return true;
    }
    // Drive-letter & platform-declared shallow root safety guard (fail-closed even in offline validation).
    let s = trimmed_raw.replace('/', "\\");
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
        let seg = rest.trim_start_matches('\\');
        if matches!(
            seg,
            "windows" | "program files" | "program files (x86)" | "programdata" | "users"
        ) {
            return true;
        }
        let profile_roots = crate::pal::platform_ports().profile.shallow_system_roots();
        return profile_roots.iter().any(|r| {
            r.eq_ignore_ascii_case(rest)
                || r.trim_start_matches(['\\', '/']).eq_ignore_ascii_case(seg)
        });
    }
    false
}
