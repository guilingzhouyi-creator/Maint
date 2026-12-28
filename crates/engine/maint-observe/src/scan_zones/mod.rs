mod interleaved;
mod selector;

use crate::autogc_scan::AutoGcCandidate;
use crate::json_extract::AuditFinding;
use maint_core::UtcTimestamp;
use maint_core::config::ScanZoneCfg;
use maint_core::rules::{ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE, ZONE_OS_TEMP};
use maint_win32::usn_journal::{UsnJournalHead, query_ntfs_usn_head};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub use crate::dirty_zones::{ZONE_BIT_CACHES_BLINDSPOT, build_usn_dirty_zone_mask};
pub use interleaved::{select_interleaved_zones, select_interleaved_zones_with_dirty};
pub use selector::{DynamicZoneSignals, select_dynamic_zones_with_dirty_prefixes_and_volumes};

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
        let t = id.trim();
        if t.eq_ignore_ascii_case(ZONE_OS_TEMP) {
            Some(Self::OsTemp)
        } else if t.eq_ignore_ascii_case(ZONE_DEV_DRIVE) {
            Some(Self::DevDrive)
        } else if t.eq_ignore_ascii_case(ZONE_AI_AGENTS) {
            Some(Self::AiAgents)
        } else if t.eq_ignore_ascii_case(ZONE_CACHES_BLINDSPOT) {
            Some(Self::CachesBlindspot)
        } else {
            None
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
            .and_then(|s| {
                maint_core::from_json_bytes(maint_core::strip_utf8_bom(&s).as_bytes()).ok()
            })
            .unwrap_or_default()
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

/// Capability-aware selection across arbitrary built-in + custom-registered [`maint_core::rules::RecognitionZoneSpec`]s.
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
    maint_core::from_json_bytes(raw.as_bytes()).ok()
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

/// Resolve NTFS USN journal heads across all active fixed drives.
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
        } else if key == sys_key
            && let Some(head) = resolve_system_usn_head(sys_drive, out_dir)
        {
            out.insert(key, head);
        }
    }
    if !sys_key.is_empty()
        && !out.contains_key(&sys_key)
        && let Some(head) = resolve_system_usn_head(sys_drive, out_dir)
    {
        out.insert(sys_key, head);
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
