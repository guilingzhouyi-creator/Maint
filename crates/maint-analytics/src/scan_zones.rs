use crate::autogc::AutoGcCandidate;
use crate::shared::AuditFinding;
use maint_core::capabilities::CapabilityRegistry;
use maint_core::config::ScanZoneCfg;
use maint_core::error::Result;
use maint_core::rules::{
    builtin_recognition_zones, capability_satisfied, RecognitionZoneSpec, ZONE_AI_AGENTS,
    ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE, ZONE_OS_TEMP,
};
use maint_core::sync::write_atomic_utf8;
use maint_core::UtcTimestamp;
use maint_win32::usn_journal::{query_ntfs_usn_head, UsnJournalHead};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ScanZone {
    OsTemp,
    DevDrive,
    AiAgents,
    CachesBlindspot,
}

impl ScanZone {
    #[must_use]
    pub const fn all() -> [Self; 4] {
        [
            Self::OsTemp,
            Self::DevDrive,
            Self::AiAgents,
            Self::CachesBlindspot,
        ]
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsTemp => ZONE_OS_TEMP,
            Self::DevDrive => ZONE_DEV_DRIVE,
            Self::AiAgents => ZONE_AI_AGENTS,
            Self::CachesBlindspot => ZONE_CACHES_BLINDSPOT,
        }
    }

    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            ZONE_OS_TEMP => Some(Self::OsTemp),
            ZONE_DEV_DRIVE => Some(Self::DevDrive),
            ZONE_AI_AGENTS => Some(Self::AiAgents),
            ZONE_CACHES_BLINDSPOT => Some(Self::CachesBlindspot),
            _ => None,
        }
    }

    #[must_use]
    pub fn ttl_hours(self, cfg: &ScanZoneCfg) -> f64 {
        let raw = match self {
            Self::OsTemp => cfg.os_temp_ttl_hours,
            Self::DevDrive => cfg.dev_drive_ttl_hours,
            Self::AiAgents => cfg.ai_agents_ttl_hours,
            Self::CachesBlindspot => cfg.caches_blindspot_ttl_hours,
        };
        if raw > 0.0 {
            raw
        } else {
            match self {
                Self::OsTemp => 6.0,
                Self::DevDrive | Self::AiAgents => 12.0,
                Self::CachesBlindspot => 24.0,
            }
        }
    }

    #[must_use]
    pub const fn is_heavy(self) -> bool {
        matches!(self, Self::DevDrive | Self::CachesBlindspot)
    }

    #[must_use]
    pub const fn uses_dev_drive(self) -> bool {
        matches!(self, Self::DevDrive)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ZoneAuditCacheEntry {
    pub scanned_utc: String,
    pub duration_ms: u64,
    pub system_free_gb: Option<f64>,
    pub dev_free_gb: Option<f64>,
    pub drive_free_gb: BTreeMap<String, f64>,
    pub usn_journal_id: Option<u64>,
    pub usn_next: Option<i64>,
    pub usn_lowest_valid: Option<i64>,
    pub volume_usn_heads: BTreeMap<String, UsnJournalHead>,
    pub findings: Vec<AuditFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ZoneAutoGcCacheEntry {
    pub scanned_utc: String,
    pub duration_ms: u64,
    pub system_free_gb: Option<f64>,
    pub dev_free_gb: Option<f64>,
    pub drive_free_gb: BTreeMap<String, f64>,
    pub usn_journal_id: Option<u64>,
    pub usn_next: Option<i64>,
    pub usn_lowest_valid: Option<i64>,
    pub volume_usn_heads: BTreeMap<String, UsnJournalHead>,
    pub dev_breakdown: BTreeMap<String, f64>,
    pub cargo_bucket_bytes: BTreeMap<String, u64>,
    pub candidates: Vec<AutoGcCandidate>,
    pub sidecar: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanZoneCacheStore {
    pub schema: u32,
    pub next_audit_cursor: usize,
    pub next_autogc_cursor: usize,
    pub audit: BTreeMap<String, ZoneAuditCacheEntry>,
    pub autogc: BTreeMap<String, ZoneAutoGcCacheEntry>,
}

impl Default for ScanZoneCacheStore {
    fn default() -> Self {
        Self {
            schema: 1,
            next_audit_cursor: 0,
            next_autogc_cursor: 0,
            audit: BTreeMap::new(),
            autogc: BTreeMap::new(),
        }
    }
}

impl ScanZoneCacheStore {
    #[must_use]
    pub fn cache_path(out_dir: &Path) -> PathBuf {
        maint_core::OutPaths::new(out_dir).scan_zones_cache()
    }

    #[must_use]
    pub fn load(out_dir: &Path) -> Self {
        let p = Self::cache_path(out_dir);
        fs::read_to_string(&p)
            .ok()
            .and_then(|s| serde_json::from_str(maint_core::strip_utf8_bom(&s)).ok())
            .unwrap_or_default()
    }

    pub fn save_atomic(&self, out_dir: &Path) -> Result<()> {
        let p = Self::cache_path(out_dir);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut raw = serde_json::to_string(self)?;
        raw.push('\n');
        write_atomic_utf8(&p, &raw)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ZoneSelection {
    pub scan_zones: Vec<ScanZone>,
    pub cached_zones: Vec<ScanZone>,
    pub deferred_zones: Vec<ScanZone>,
}

impl ZoneSelection {
    #[must_use]
    pub fn scan_set(&self) -> HashSet<ScanZone> {
        self.scan_zones.iter().copied().collect()
    }
}

/// Capability-aware selection across arbitrary built-in + custom-registered [`RecognitionZoneSpec`]s.
#[derive(Debug, Clone, Default)]
pub struct DynamicZoneSelection {
    pub scan_zone_ids: Vec<String>,
    pub cached_zone_ids: Vec<String>,
    pub deferred_zone_ids: Vec<String>,
    pub skipped_by_cap: Vec<String>,
}

impl DynamicZoneSelection {
    #[must_use]
    pub fn scan_id_set(&self) -> HashSet<String> {
        self.scan_zone_ids.iter().cloned().collect()
    }

    #[must_use]
    pub fn to_builtin_selection(&self) -> ZoneSelection {
        ZoneSelection {
            scan_zones: self
                .scan_zone_ids
                .iter()
                .filter_map(|id| ScanZone::from_id(id))
                .collect(),
            cached_zones: self
                .cached_zone_ids
                .iter()
                .filter_map(|id| ScanZone::from_id(id))
                .collect(),
            deferred_zones: self
                .deferred_zone_ids
                .iter()
                .filter_map(|id| ScanZone::from_id(id))
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ZoneProbeInput<'a> {
    pub cfg: &'a ScanZoneCfg,
    pub now_utc: UtcTimestamp,
    pub system_free_gb: f64,
    pub dev_free_gb: Option<f64>,
    pub force_all: bool,
    pub emergency: bool,
    pub defer_heavy: bool,
    pub has_dev_drive: bool,
    pub system_usn_head: Option<UsnJournalHead>,
}

fn read_sys_daemon_state_val(out_dir: &Path) -> Option<serde_json::Value> {
    let state_path = out_dir.join(maint_core::config::catalog::REL_DAEMON_SYS_STATE);
    let raw = fs::read_to_string(state_path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Read live NTFS USN journal cursor if elevated, falling back to High-IL `daemon-sys-state.json`.
#[must_use]
pub fn resolve_system_usn_head(sys_drive: &str, out_dir: &Path) -> Option<UsnJournalHead> {
    if let Some(live) = query_ntfs_usn_head(sys_drive) {
        return Some(live);
    }
    let val = read_sys_daemon_state_val(out_dir)?;
    let journal_id = val.get("systemUsnJournalId")?.as_u64()?;
    let next_usn = val.get("systemUsnNext")?.as_i64()?;
    let lowest_valid_usn = val
        .get("systemUsnLowestValid")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    Some(UsnJournalHead {
        journal_id,
        next_usn,
        lowest_valid_usn,
    })
}

/// Read recent USN dirty parent directory prefixes published by High-IL `maintd-sys` (`systemUsnDirtyPrefixes`).
#[must_use]
pub fn resolve_system_usn_dirty_prefixes(out_dir: &Path) -> Vec<String> {
    let Some(val) = read_sys_daemon_state_val(out_dir) else {
        return Vec::new();
    };
    val.get("systemUsnDirtyPrefixes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Normalize drive prefix (`R:\` / `R:` -> `R:`) for per-volume USN map keys.
#[must_use]
pub fn normalize_volume_usn_key(drive: &str) -> String {
    drive
        .trim()
        .trim_end_matches(['\\', '/'])
        .to_ascii_uppercase()
}

/// Resolve NTFS USN journal heads across all active fixed drives (`C:`, `D:`, `R:`, ...).
///
/// ReFS volumes naturally return `None` from `FSCTL_QUERY_USN_JOURNAL` and are omitted from the map;
/// the system drive falls back to High-IL `maintd-sys` telemetry when queried from Medium-IL.
#[must_use]
pub fn resolve_volume_usn_heads(
    drives: &[String],
    sys_drive: &str,
    out_dir: &Path,
) -> BTreeMap<String, UsnJournalHead> {
    let mut out = BTreeMap::new();
    let sys_key = normalize_volume_usn_key(sys_drive);
    for raw in drives {
        let key = normalize_volume_usn_key(raw);
        if key.is_empty() || out.contains_key(&key) {
            continue;
        }
        if let Some(head) = query_ntfs_usn_head(&key) {
            out.insert(key, head);
        } else if key == sys_key {
            if let Some(head) = resolve_system_usn_head(sys_drive, out_dir) {
                out.insert(key, head);
            }
        }
    }
    if !sys_key.is_empty() && !out.contains_key(&sys_key) {
        if let Some(head) = resolve_system_usn_head(sys_drive, out_dir) {
            out.insert(sys_key, head);
        }
    }
    out
}

/// Return whether a Cargo bucket or project artifact path overlaps any USN dirty directory prefix.
#[must_use]
pub fn is_bucket_dirty_by_usn(bucket_path: &Path, dirty_prefixes: &[String]) -> bool {
    if dirty_prefixes.is_empty() {
        return false;
    }
    let bkt_norm = maint_core::config::normalize_win_path(bucket_path).to_ascii_lowercase();
    if bkt_norm.is_empty() {
        return false;
    }
    let bkt_trimmed = bkt_norm.trim_end_matches('\\');
    dirty_prefixes.iter().any(|raw| {
        let p = raw.trim().replace('/', "\\").to_ascii_lowercase();
        let p_trimmed = p.trim_end_matches('\\');
        if p_trimmed.is_empty() {
            return false;
        }
        p_trimmed == bkt_trimmed
            || p_trimmed
                .strip_prefix(bkt_trimmed)
                .is_some_and(|rest| rest.starts_with('\\'))
            || bkt_trimmed
                .strip_prefix(p_trimmed)
                .is_some_and(|rest| rest.starts_with('\\'))
    })
}

pub trait ZoneMetaView {
    fn scanned_utc(&self) -> &str;
    fn prev_system_free(&self) -> Option<f64>;
    fn prev_dev_free(&self) -> Option<f64>;
    fn prev_usn_journal_id(&self) -> Option<u64>;
    fn prev_usn_next(&self) -> Option<i64>;
    fn prev_volume_usn_heads(&self) -> Option<&BTreeMap<String, UsnJournalHead>> {
        None
    }
}

impl ZoneMetaView for ZoneAuditCacheEntry {
    fn scanned_utc(&self) -> &str {
        &self.scanned_utc
    }
    fn prev_system_free(&self) -> Option<f64> {
        self.system_free_gb
    }
    fn prev_dev_free(&self) -> Option<f64> {
        self.dev_free_gb
    }
    fn prev_usn_journal_id(&self) -> Option<u64> {
        self.usn_journal_id
    }
    fn prev_usn_next(&self) -> Option<i64> {
        self.usn_next
    }
    fn prev_volume_usn_heads(&self) -> Option<&BTreeMap<String, UsnJournalHead>> {
        Some(&self.volume_usn_heads)
    }
}

impl ZoneMetaView for ZoneAutoGcCacheEntry {
    fn scanned_utc(&self) -> &str {
        &self.scanned_utc
    }
    fn prev_system_free(&self) -> Option<f64> {
        self.system_free_gb
    }
    fn prev_dev_free(&self) -> Option<f64> {
        self.dev_free_gb
    }
    fn prev_usn_journal_id(&self) -> Option<u64> {
        self.usn_journal_id
    }
    fn prev_usn_next(&self) -> Option<i64> {
        self.usn_next
    }
    fn prev_volume_usn_heads(&self) -> Option<&BTreeMap<String, UsnJournalHead>> {
        Some(&self.volume_usn_heads)
    }
}

const ZONE_BIT_OS_TEMP: u32 = 1 << 0;
const ZONE_BIT_DEV_DRIVE: u32 = 1 << 1;
const ZONE_BIT_AI_AGENTS: u32 = 1 << 2;
const ZONE_BIT_CACHES_BLINDSPOT: u32 = 1 << 3;

#[inline]
fn zone_id_dirty_bit(zone_id: &str) -> u32 {
    match zone_id.trim().to_ascii_lowercase().as_str() {
        ZONE_OS_TEMP => ZONE_BIT_OS_TEMP,
        ZONE_DEV_DRIVE => ZONE_BIT_DEV_DRIVE,
        ZONE_AI_AGENTS => ZONE_BIT_AI_AGENTS,
        ZONE_CACHES_BLINDSPOT => ZONE_BIT_CACHES_BLINDSPOT,
        _ => 0,
    }
}

const USN_DIRTY_NEEDLE_RULES: &[(&str, u32)] = &[
    // OS / Temp zone
    (r"\windows\temp", ZONE_BIT_OS_TEMP),
    (r"\appdata\local\temp", ZONE_BIT_OS_TEMP),
    (r"\crashdumps", ZONE_BIT_OS_TEMP),
    (r"\wer\", ZONE_BIT_OS_TEMP),
    (r"\logs\cbs", ZONE_BIT_OS_TEMP),
    (r"\softwaredistribution", ZONE_BIT_OS_TEMP),
    ("$recycle.bin", ZONE_BIT_OS_TEMP),
    // Dev Drive / Toolchain zone
    (r"\.cargo", ZONE_BIT_DEV_DRIVE),
    (r"\sccache", ZONE_BIT_DEV_DRIVE),
    (r"\cargo_target", ZONE_BIT_DEV_DRIVE),
    (r"\target", ZONE_BIT_DEV_DRIVE),
    (r"\node_modules", ZONE_BIT_DEV_DRIVE),
    (r"\.turbo", ZONE_BIT_DEV_DRIVE),
    (r"\.vite", ZONE_BIT_DEV_DRIVE),
    (r"\.gradle", ZONE_BIT_DEV_DRIVE),
    (r"\vcpkg", ZONE_BIT_DEV_DRIVE),
    (r"\.nuget", ZONE_BIT_DEV_DRIVE),
    (r"\.bun", ZONE_BIT_DEV_DRIVE),
    (r"\go-build", ZONE_BIT_DEV_DRIVE),
    // AI Agents zone
    (r"\.gemini", ZONE_BIT_AI_AGENTS),
    (r"\.antigravity", ZONE_BIT_AI_AGENTS),
    (r"\.claude", ZONE_BIT_AI_AGENTS),
    (r"\.codex", ZONE_BIT_AI_AGENTS),
    (r"\.cursor", ZONE_BIT_AI_AGENTS),
    (r"\.windsurf", ZONE_BIT_AI_AGENTS),
    (r"\opencode", ZONE_BIT_AI_AGENTS),
    (r"\huggingface", ZONE_BIT_AI_AGENTS),
    (r"\ollama", ZONE_BIT_AI_AGENTS),
    // Caches & Blindspots zone
    (r"\nvidia", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\amd\dxcache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\intel\shadercache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\d3dscache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\.vscode", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\vscode-server", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\unity\cache", ZONE_BIT_CACHES_BLINDSPOT),
    ("playwright", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\edge\user data", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\chrome\user data", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\brave", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\code\cacheddata", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\crashpad", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\discord\", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\npm-cache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\pip\", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\uv\cache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\pnpm", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\yarn", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\.m2", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\.conda", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\docker", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\wsl", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\_bazel_", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\jetbrains", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\deriveddatacache", ZONE_BIT_CACHES_BLINDSPOT),
    (r"\winget", ZONE_BIT_CACHES_BLINDSPOT),
];

fn usn_dirty_zone_matcher() -> Option<&'static maint_core::AcPatternMatcher<u32>> {
    static MATCHER: std::sync::OnceLock<Option<maint_core::AcPatternMatcher<u32>>> =
        std::sync::OnceLock::new();
    MATCHER
        .get_or_init(|| {
            maint_core::AcPatternMatcher::build_ascii_ci(USN_DIRTY_NEEDLE_RULES.iter().copied())
        })
        .as_ref()
}

/// Map `maintd-sys` USN dirty directory prefixes (`cUsnDirtyPrefixes`) onto recognition zone bitflags using a cached Aho-Corasick automaton.
#[must_use]
pub fn build_usn_dirty_zone_mask(
    dirty_prefixes: &[String],
    policy: &maint_core::config::Policy,
) -> u32 {
    if dirty_prefixes.is_empty() {
        return 0;
    }
    let dev_prefix: Option<String> = policy.resolved_dev_drive_prefix().map(|s| {
        if s.contains('/') {
            s.replace('/', "\\")
        } else {
            s
        }
    });
    let matcher = usn_dirty_zone_matcher();
    let mut env_prefixes: Option<Vec<String>> = None;
    let mut mask = 0u32;
    for raw in dirty_prefixes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p_norm: std::borrow::Cow<'_, str> = if trimmed.contains('/') {
            std::borrow::Cow::Owned(trimmed.replace('/', "\\"))
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        if (mask & ZONE_BIT_DEV_DRIVE) == 0 {
            if let Some(dp) = dev_prefix.as_deref() {
                if !dp.is_empty()
                    && p_norm
                        .get(..dp.len())
                        .is_some_and(|head| head.eq_ignore_ascii_case(dp))
                {
                    mask |= ZONE_BIT_DEV_DRIVE;
                }
            }
        }
        if let Some(ac) = matcher {
            mask = ac.fold_overlapping(p_norm.as_bytes(), mask, |acc, bit| acc | bit);
        }
        if (mask & ZONE_BIT_DEV_DRIVE) == 0 {
            let prefixes = env_prefixes.get_or_insert_with(|| {
                maint_core::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS
                    .iter()
                    .filter_map(|spec| {
                        let val = std::env::var(spec.env_var).ok()?;
                        let t = val.trim();
                        if t.is_empty() {
                            return None;
                        }
                        Some(if t.contains('/') {
                            t.replace('/', "\\")
                        } else {
                            t.to_owned()
                        })
                    })
                    .collect()
            });
            for norm_env in prefixes.iter() {
                if p_norm.len() >= norm_env.len()
                    && p_norm
                        .get(..norm_env.len())
                        .is_some_and(|h| h.eq_ignore_ascii_case(norm_env))
                {
                    mask |= ZONE_BIT_DEV_DRIVE;
                    break;
                }
            }
        }
    }
    mask
}

/// USN dirty-zone and per-volume journal hints for [`select_dynamic_zones_with_dirty_prefixes_and_volumes`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DynamicZoneSignals<'a> {
    pub dirty_zone_mask: u32,
    pub dirty_prefixes: &'a [String],
    pub volume_usn_heads: Option<&'a BTreeMap<String, UsnJournalHead>>,
}

/// Select dynamic recognition zones using bitmask hits, custom [`RecognitionZoneSpec::usn_watch_prefixes`],
/// and per-volume NTFS USN heads across all mounted fixed volumes.
#[must_use]
pub fn select_dynamic_zones_with_dirty_prefixes_and_volumes<T: ZoneMetaView>(
    cache: &BTreeMap<String, T>,
    cursor: &mut usize,
    zones: &[RecognitionZoneSpec],
    caps: Option<&CapabilityRegistry>,
    input: &ZoneProbeInput<'_>,
    signals: &DynamicZoneSignals<'_>,
) -> DynamicZoneSelection {
    let dirty_zone_mask = signals.dirty_zone_mask;
    let dirty_prefixes = signals.dirty_prefixes;
    let volume_usn_heads = signals.volume_usn_heads;
    let mut eligible: Vec<&RecognitionZoneSpec> = Vec::with_capacity(zones.len());
    let mut skipped_by_cap: Vec<String> = Vec::new();
    for z in zones.iter().filter(|z| z.enabled) {
        if z.uses_dev_drive && !input.has_dev_drive {
            skipped_by_cap.push(format!("{}:missing_dev_drive", z.id));
            continue;
        }
        if let Some(c) = caps {
            if let Some(missing) = z
                .requires_capabilities
                .iter()
                .find(|req| !capability_satisfied(req, c))
            {
                skipped_by_cap.push(format!("{}:{missing}", z.id));
                continue;
            }
        }
        eligible.push(z);
    }
    if eligible.is_empty() {
        return DynamicZoneSelection {
            skipped_by_cap,
            ..Default::default()
        };
    }

    if input.force_all || !input.cfg.interleaved_enabled {
        return DynamicZoneSelection {
            scan_zone_ids: eligible.into_iter().map(|z| z.id.clone()).collect(),
            cached_zone_ids: Vec::new(),
            deferred_zone_ids: Vec::new(),
            skipped_by_cap,
        };
    }

    let delta_thresh = if input.cfg.volume_delta_reprobe_gb > 0.0 {
        input.cfg.volume_delta_reprobe_gb
    } else {
        0.5
    };
    let len = eligible.len();
    let max_pick = if input.emergency {
        len
    } else {
        input.cfg.interleaved_max_zones_per_run.max(1)
    };
    // Prevent rapid back-to-back Quick audits or daemons from re-walking all zones within 120s unless volume changed or USN churned.
    const EMERGENCY_CACHE_FLOOR_H: f64 =
        maint_core::config::catalog::DEFAULT_EMERGENCY_CACHE_FLOOR_H;
    let start = *cursor % len;

    let mut scan_zone_ids = Vec::new();
    let mut cached_zone_ids = Vec::new();
    let mut deferred_zone_ids = Vec::new();
    let mut last_picked_offset: Option<usize> = None;

    for offset in 0..len {
        let idx = (start + offset) % len;
        let zone = eligible[idx];
        let ttl = if zone.ttl_hours > 0.0 {
            zone.ttl_hours
        } else {
            maint_core::config::catalog::DEFAULT_ZONE_TTL_HOURS
        };
        let entry = cache.get(&zone.id);

        let (age_h, vol_changed, usn_quiet, usn_churned) = match entry {
            Some(ent) => {
                let elapsed = maint_core::parse_rfc3339(ent.scanned_utc())
                    .map(|dt| (input.now_utc - dt).num_seconds() as f64 / 3600.0)
                    .unwrap_or(ttl + 1.0);
                let prev_vol = if zone.uses_dev_drive {
                    ent.prev_dev_free()
                } else {
                    ent.prev_system_free()
                };
                let cur_vol = if zone.uses_dev_drive {
                    input.dev_free_gb
                } else {
                    Some(input.system_free_gb)
                };
                let d_vol = match (prev_vol, cur_vol) {
                    (Some(a), Some(b)) => (a - b).abs() >= delta_thresh,
                    _ => false,
                };
                let custom_prefix_hit = !zone.usn_watch_prefixes.is_empty()
                    && dirty_prefixes.iter().any(|dp| {
                        let dp_low = dp.replace('/', "\\").to_ascii_lowercase();
                        zone.usn_watch_prefixes.iter().any(|wp| {
                            let wp_clean = wp.trim().replace('/', "\\").to_ascii_lowercase();
                            !wp_clean.is_empty() && dp_low.contains(&wp_clean)
                        })
                    });
                let zone_dirty_hit =
                    ((dirty_zone_mask & zone_id_dirty_bit(&zone.id)) != 0) || custom_prefix_hit;
                let (mut usn_advanced, mut quiet, mut usn_byte_churn) = if !zone.uses_dev_drive {
                    match (
                        input.system_usn_head,
                        ent.prev_usn_journal_id(),
                        ent.prev_usn_next(),
                    ) {
                        (Some(cur), Some(pid), Some(pnext))
                            if cur.journal_id == pid
                                && cur.next_usn >= pnext
                                && cur.lowest_valid_usn <= pnext =>
                        {
                            let delta = cur.next_usn.saturating_sub(pnext);
                            (
                                delta > 0,
                                !zone_dirty_hit
                                    && delta < maint_core::config::catalog::DEFAULT_USN_QUIET_DELTA,
                                zone.id == ZONE_OS_TEMP
                                    && delta
                                        >= maint_core::config::catalog::DEFAULT_USN_SYSTEM_CHURN_BYTES,
                            )
                        }
                        // Journal ID rotated or USN history wrapped below previous cursor -> invalidate & reprobe.
                        (Some(_), Some(_), Some(_)) => (true, false, true),
                        _ => (true, false, false),
                    }
                } else if let (Some(cur_vols), Some(prev_vols)) =
                    (volume_usn_heads, ent.prev_volume_usn_heads())
                {
                    let mut adv = custom_prefix_hit || zone_dirty_hit;
                    let mut all_quiet = !zone_dirty_hit && !d_vol;
                    let mut churn = false;
                    let mut matched_non_sys = false;
                    let sys_jid = ent.prev_usn_journal_id();
                    for (drv, prev_head) in prev_vols {
                        // Exclude the OS system volume journal when evaluating Dev Drive USN coverage
                        // so a quiet C: NTFS journal never masks an active ReFS Dev Drive (e.g. R:).
                        if sys_jid.is_some_and(|id| id == prev_head.journal_id) {
                            continue;
                        }
                        if let Some(cur_head) = cur_vols.get(drv) {
                            matched_non_sys = true;
                            if cur_head.journal_id != prev_head.journal_id
                                || cur_head.next_usn < prev_head.next_usn
                                || cur_head.lowest_valid_usn > prev_head.next_usn
                            {
                                adv = true;
                                all_quiet = false;
                                churn = true;
                            } else {
                                let delta = cur_head.next_usn.saturating_sub(prev_head.next_usn);
                                if delta >= maint_core::config::catalog::DEFAULT_USN_QUIET_DELTA {
                                    adv = true;
                                    all_quiet = false;
                                }
                                if delta >= maint_core::config::catalog::DEFAULT_USN_DEV_CHURN_BYTES
                                {
                                    churn = true;
                                }
                            }
                        }
                    }
                    if matched_non_sys {
                        (adv, all_quiet, churn)
                    } else {
                        // ReFS Dev Drive lacks a USN journal: never mark `quiet=true` to double TTL.
                        (custom_prefix_hit || zone_dirty_hit, false, false)
                    }
                } else {
                    // Dev Drives are commonly ReFS (no NTFS USN journal): never mark `quiet=true` to double TTL.
                    (custom_prefix_hit || zone_dirty_hit, false, false)
                };
                if !zone.uses_dev_drive {
                    if let (Some(cur_vols), Some(prev_vols)) =
                        (volume_usn_heads, ent.prev_volume_usn_heads())
                    {
                        for (drv, prev_head) in prev_vols {
                            if let Some(cur_head) = cur_vols.get(drv) {
                                if cur_head.journal_id != prev_head.journal_id
                                    || cur_head.next_usn < prev_head.next_usn
                                    || cur_head.lowest_valid_usn > prev_head.next_usn
                                {
                                    usn_advanced = true;
                                    quiet = false;
                                    usn_byte_churn = true;
                                }
                            }
                        }
                    }
                }
                let dirty_wake =
                    zone_dirty_hit && elapsed >= EMERGENCY_CACHE_FLOOR_H && usn_advanced;
                (elapsed, d_vol, quiet, usn_byte_churn || dirty_wake)
            }
            None => (ttl + 1.0, false, false, false),
        };

        let effective_ttl = if input.emergency {
            EMERGENCY_CACHE_FLOOR_H
        } else if usn_quiet && !vol_changed {
            ttl * 2.0
        } else {
            ttl
        };
        let is_due = entry.is_none() || age_h >= effective_ttl || vol_changed || usn_churned;
        if is_due && scan_zone_ids.len() < max_pick {
            if !input.emergency
                && input.defer_heavy
                && zone.heavy
                && entry.is_some()
                && age_h < ttl * 2.0
            {
                deferred_zone_ids.push(zone.id.clone());
                cached_zone_ids.push(zone.id.clone());
            } else {
                scan_zone_ids.push(zone.id.clone());
                last_picked_offset = Some(offset);
            }
        } else if entry.is_some() {
            cached_zone_ids.push(zone.id.clone());
        } else {
            deferred_zone_ids.push(zone.id.clone());
        }
    }

    if let Some(off) = last_picked_offset {
        *cursor = (start + off + 1) % len;
    }

    DynamicZoneSelection {
        scan_zone_ids,
        cached_zone_ids,
        deferred_zone_ids,
        skipped_by_cap,
    }
}

#[must_use]
pub fn select_interleaved_zones<T: ZoneMetaView>(
    cache: &BTreeMap<String, T>,
    cursor: &mut usize,
    input: &ZoneProbeInput<'_>,
) -> ZoneSelection {
    select_interleaved_zones_with_dirty(cache, cursor, input, 0)
}

#[must_use]
pub fn select_interleaved_zones_with_dirty<T: ZoneMetaView>(
    cache: &BTreeMap<String, T>,
    cursor: &mut usize,
    input: &ZoneProbeInput<'_>,
    dirty_zone_mask: u32,
) -> ZoneSelection {
    let zones = builtin_recognition_zones(input.cfg);
    select_dynamic_zones_with_dirty_prefixes_and_volumes(
        cache,
        cursor,
        &zones,
        None,
        input,
        &DynamicZoneSignals {
            dirty_zone_mask,
            ..Default::default()
        },
    )
    .to_builtin_selection()
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::TimeDelta;

    #[test]
    fn interleaved_zones_rotate_fairly_and_reuse_fresh_cache() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut cache: BTreeMap<String, ZoneAuditCacheEntry> = BTreeMap::new();
        for z in ScanZone::all() {
            cache.insert(
                z.as_str().to_owned(),
                ZoneAuditCacheEntry {
                    scanned_utc: (now - TimeDelta::hours(25)).to_rfc3339(),
                    duration_ms: 50,
                    system_free_gb: Some(160.0),
                    dev_free_gb: Some(40.0),
                    ..Default::default()
                },
            );
        }

        let mut cursor = 0usize;
        let p1 = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert_eq!(p1.scan_zones, vec![ScanZone::OsTemp]);
        assert_eq!(p1.cached_zones.len(), 3);
        assert_eq!(cursor, 1);

        // Next call skips fresh OsTemp and advances cleanly to DevDrive.
        if let Some(e) = cache.get_mut(ScanZone::OsTemp.as_str()) {
            e.scanned_utc = now.to_rfc3339();
        }
        let p2 = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert_eq!(p2.scan_zones, vec![ScanZone::DevDrive]);
        assert_eq!(cursor, 2);

        // Battery/fullscreen deferral skips heavy CachesBlindspot unless >=2x overdue.
        for z in [ScanZone::OsTemp, ScanZone::DevDrive, ScanZone::AiAgents] {
            if let Some(e) = cache.get_mut(z.as_str()) {
                e.scanned_utc = now.to_rfc3339();
            }
        }
        if let Some(e) = cache.get_mut(ScanZone::CachesBlindspot.as_str()) {
            e.scanned_utc = (now - TimeDelta::hours(26)).to_rfc3339();
        }
        cursor = 3;
        let deferred = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: true,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert!(deferred.scan_zones.is_empty());
        assert!(deferred.deferred_zones.contains(&ScanZone::CachesBlindspot));
    }

    #[test]
    fn emergency_or_volume_delta_overrides_cache_appropriately() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut cache: BTreeMap<String, ZoneAuditCacheEntry> = BTreeMap::new();
        for z in ScanZone::all() {
            cache.insert(
                z.as_str().to_owned(),
                ZoneAuditCacheEntry {
                    scanned_utc: (now - TimeDelta::minutes(10)).to_rfc3339(),
                    duration_ms: 50,
                    system_free_gb: Some(160.0),
                    dev_free_gb: Some(40.0),
                    ..Default::default()
                },
            );
        }
        let mut cursor = 0usize;
        // Drop R: by 2.0 GB (> 0.5 GB delta_thresh) -> DevDrive immediately selected despite 10m age.
        let picked = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(38.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert_eq!(picked.scan_zones, vec![ScanZone::DevDrive]);

        // Emergency scans all zones immediately.
        let emerg = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(18.0),
                force_all: false,
                emergency: true,
                defer_heavy: true,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert_eq!(emerg.scan_zones.len(), 4);

        // Emergency with sub-120s fresh cache and unchanged volumes reuses cache instead of thrashing.
        for ent in cache.values_mut() {
            ent.scanned_utc = (now - TimeDelta::seconds(20)).to_rfc3339();
            ent.dev_free_gb = Some(18.0);
        }
        let emerg_fresh = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(18.0),
                force_all: false,
                emergency: true,
                defer_heavy: true,
                has_dev_drive: true,
                system_usn_head: None,
            },
        );
        assert!(emerg_fresh.scan_zones.is_empty());
        assert_eq!(emerg_fresh.cached_zones.len(), 4);
    }

    #[test]
    fn usn_journal_cursor_suppresses_idle_reprobe_and_triggers_on_churn() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut cache: BTreeMap<String, ZoneAuditCacheEntry> = BTreeMap::new();
        for z in ScanZone::all() {
            let age_h = if z == ScanZone::OsTemp { 8 } else { 13 };
            cache.insert(
                z.as_str().to_owned(),
                ZoneAuditCacheEntry {
                    scanned_utc: (now - TimeDelta::hours(age_h)).to_rfc3339(),
                    duration_ms: 40,
                    system_free_gb: Some(160.0),
                    dev_free_gb: Some(40.0),
                    usn_journal_id: Some(777),
                    usn_next: Some(100_000),
                    findings: Vec::new(),
                    ..Default::default()
                },
            );
        }
        // DevDrive uses R:; C: zones (OsTemp 8h vs 6h TTL, AiAgents 13h vs 12h TTL) stay cached via usn_quiet (< 2x TTL).
        if let Some(e) = cache.get_mut(ScanZone::DevDrive.as_str()) {
            e.scanned_utc = now.to_rfc3339();
        }
        let mut cursor = 0usize;
        let quiet = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: Some(UsnJournalHead {
                    journal_id: 777,
                    next_usn: 100_512,
                    lowest_valid_usn: 0,
                }),
            },
        );
        assert!(quiet.scan_zones.is_empty());

        // Large USN churn (>= 32 MiB) forces immediate OsTemp re-probe despite fresh timestamp.
        if let Some(e) = cache.get_mut(ScanZone::OsTemp.as_str()) {
            e.scanned_utc = (now - TimeDelta::minutes(5)).to_rfc3339();
        }
        let churned = select_interleaved_zones(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: Some(UsnJournalHead {
                    journal_id: 777,
                    next_usn: 100_000 + 40 * 1024 * 1024,
                    lowest_valid_usn: 0,
                }),
            },
        );
        assert_eq!(churned.scan_zones, vec![ScanZone::OsTemp]);
    }

    #[test]
    fn usn_dirty_prefixes_target_touched_zones_and_keep_others_quiet() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let policy = maint_core::config::Policy::default();
        let mut cache: BTreeMap<String, ZoneAuditCacheEntry> = BTreeMap::new();
        for z in ScanZone::all() {
            cache.insert(
                z.as_str().to_owned(),
                ZoneAuditCacheEntry {
                    scanned_utc: (now - TimeDelta::minutes(10)).to_rfc3339(),
                    duration_ms: 25,
                    system_free_gb: Some(160.0),
                    dev_free_gb: Some(40.0),
                    usn_journal_id: Some(888),
                    usn_next: Some(50_000),
                    findings: Vec::new(),
                    ..Default::default()
                },
            );
        }
        let dirty = vec![r"C:\Users\tester\.gemini\antigravity\scratch".to_owned()];
        let mask = build_usn_dirty_zone_mask(&dirty, &policy);
        let mut cursor = 0usize;
        let sel = select_interleaved_zones_with_dirty(
            &cache,
            &mut cursor,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 160.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: Some(UsnJournalHead {
                    journal_id: 888,
                    next_usn: 51_024,
                    lowest_valid_usn: 0,
                }),
            },
            mask,
        );
        assert_eq!(sel.scan_zones, vec![ScanZone::AiAgents]);
        assert!(sel.cached_zones.contains(&ScanZone::OsTemp));
        assert!(sel.cached_zones.contains(&ScanZone::CachesBlindspot));
    }

    #[test]
    fn per_volume_usn_detects_non_system_volume_rotation_and_bucket_dirtiness() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut cache: BTreeMap<String, ZoneAutoGcCacheEntry> = BTreeMap::new();
        let mut prev_vols = BTreeMap::new();
        prev_vols.insert(
            "D:".to_owned(),
            UsnJournalHead {
                journal_id: 901,
                next_usn: 100_000,
                lowest_valid_usn: 0,
            },
        );
        for z in ScanZone::all() {
            cache.insert(
                z.as_str().to_owned(),
                ZoneAutoGcCacheEntry {
                    scanned_utc: (now - TimeDelta::minutes(10)).to_rfc3339(),
                    system_free_gb: Some(150.0),
                    dev_free_gb: Some(80.0),
                    volume_usn_heads: prev_vols.clone(),
                    ..Default::default()
                },
            );
        }
        let mut cur_vols = BTreeMap::new();
        cur_vols.insert(
            "D:".to_owned(),
            UsnJournalHead {
                journal_id: 901,
                next_usn: 100_000 + 80 * 1024 * 1024,
                lowest_valid_usn: 0,
            },
        );
        let zones = builtin_recognition_zones(&cfg);
        let mut cursor = 0usize;
        let sel = select_dynamic_zones_with_dirty_prefixes_and_volumes(
            &cache,
            &mut cursor,
            &zones,
            None,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 150.0,
                dev_free_gb: Some(80.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: None,
            },
            &DynamicZoneSignals {
                volume_usn_heads: Some(&cur_vols),
                ..Default::default()
            },
        );
        assert!(sel.scan_zone_ids.contains(&ZONE_DEV_DRIVE.to_owned()));

        let dirty = vec![r"R:\cargo-build\proj-a\debug".to_owned()];
        assert!(is_bucket_dirty_by_usn(
            Path::new(r"R:\cargo-build\proj-a"),
            &dirty
        ));
        assert!(!is_bucket_dirty_by_usn(
            Path::new(r"R:\cargo-build\proj-b"),
            &dirty
        ));
        let policy = maint_core::config::Policy::default();
        let mask = build_usn_dirty_zone_mask(&[r"C:\Users\u\.m2\repository".to_owned()], &policy);
        assert_ne!(mask & ZONE_BIT_CACHES_BLINDSPOT, 0);
    }

    #[test]
    fn refs_dev_drive_without_non_sys_usn_does_not_double_ttl_at_13h() {
        let now = UtcTimestamp::now();
        let cfg = ScanZoneCfg::default();
        let mut prev_vols = BTreeMap::new();
        prev_vols.insert(
            "C:".to_owned(),
            UsnJournalHead {
                journal_id: 777,
                next_usn: 10_000,
                lowest_valid_usn: 0,
            },
        );
        let mut cache: BTreeMap<String, ZoneAutoGcCacheEntry> = BTreeMap::new();
        for z in ScanZone::all() {
            let age = if z == ScanZone::DevDrive {
                // 13h exceeds default 12h TTL; only doubled 24h TTL would wrongly skip DevDrive.
                TimeDelta::hours(13)
            } else {
                TimeDelta::minutes(5)
            };
            cache.insert(
                z.as_str().to_owned(),
                ZoneAutoGcCacheEntry {
                    scanned_utc: (now - age).to_rfc3339(),
                    system_free_gb: Some(150.0),
                    dev_free_gb: Some(40.0),
                    usn_journal_id: Some(777),
                    usn_next: Some(10_000),
                    volume_usn_heads: prev_vols.clone(),
                    ..Default::default()
                },
            );
        }
        let zones = builtin_recognition_zones(&cfg);
        let mut cursor = 0usize;
        let sel = select_dynamic_zones_with_dirty_prefixes_and_volumes(
            &cache,
            &mut cursor,
            &zones,
            None,
            &ZoneProbeInput {
                cfg: &cfg,
                now_utc: now,
                system_free_gb: 150.0,
                dev_free_gb: Some(40.0),
                force_all: false,
                emergency: false,
                defer_heavy: false,
                has_dev_drive: true,
                system_usn_head: Some(UsnJournalHead {
                    journal_id: 777,
                    next_usn: 10_100,
                    lowest_valid_usn: 0,
                }),
            },
            &DynamicZoneSignals {
                volume_usn_heads: Some(&prev_vols),
                ..Default::default()
            },
        );
        assert!(sel.scan_zone_ids.contains(&ZONE_DEV_DRIVE.to_owned()));
    }
}
