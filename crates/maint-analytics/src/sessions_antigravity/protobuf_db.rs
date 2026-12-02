use crate::charts::{filetime_to_utc, round_n, val_f64, val_str};
use maint_core::sha256_hex_bytes;
use maint_win32::filesystem_ntfs::{get_dir_stats_fast, stat_file_physical};
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const STATIC_ASSET_DIRS: &[&str] = &[
    "binaries",
    "plugins",
    "connectors-marketplace",
    "mcp",
    "profiles",
    "dsh-ops",
    "dsh-runtimes",
    "node_modules",
    ".git",
    "target",
    "worktrees",
    "app",
    "workspace",
];

#[inline]
#[must_use]
pub fn mb_f(bytes: u64) -> f64 {
    round_n(bytes as f64 / 1_048_576.0, 2)
}

#[inline]
#[must_use]
pub fn gb_f(bytes: u64) -> f64 {
    round_n(bytes as f64 / 1_073_741_824.0, 2)
}

#[must_use]
pub fn is_uuid_name(s: &str) -> bool {
    static RX: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    let rx = RX.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
            .expect("static regex")
    });
    rx.is_match(s)
}

#[must_use]
pub fn sha256_hex_str(s: &str) -> String {
    sha256_hex_bytes(s.as_bytes())
}

/// Return true when Magpie `calls-v15` contains a `.gob` cache matching any non-empty key.
#[must_use]
pub fn magpie_gob_matches_any<'a>(
    gob_stems: &HashSet<String>,
    keys: impl IntoIterator<Item = &'a str>,
) -> bool {
    if gob_stems.is_empty() {
        return false;
    }
    keys.into_iter()
        .filter(|k| !k.is_empty())
        .any(|k| gob_stems.contains(&sha256_hex_str(k)))
}

/// Return true when Magpie `calls-v15` indexes `<db_path>#<session_id>` for a multi-session SQLite store.
#[must_use]
pub fn magpie_gob_matches_sqlite_session(
    gob_stems: &HashSet<String>,
    db_path: &Path,
    session_id: &str,
) -> bool {
    if gob_stems.is_empty() || session_id.is_empty() {
        return false;
    }
    let key = format!("{}#{session_id}", db_path.display());
    gob_stems.contains(&sha256_hex_str(&key))
}

/// Join a slash/backslash-separated relative subpath using native OS path separators.
#[must_use]
pub fn join_native_rel(base: &Path, rel: &str) -> PathBuf {
    rel.split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .fold(base.to_path_buf(), |acc, seg| acc.join(seg))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CachedDirStats {
    #[serde(default)]
    pub logical: u64,
    #[serde(default)]
    pub physical: u64,
    #[serde(default)]
    pub files: u64,
    #[serde(rename = "compressedFiles", default)]
    pub compressed_files: u64,
    #[serde(rename = "latestMtime", default)]
    pub latest_mtime: f64,
}

#[must_use]
pub fn dir_stats_full(root: &Path, fast_logical_only: bool) -> CachedDirStats {
    if !root.exists() {
        return CachedDirStats::default();
    }
    let st = get_dir_stats_fast(root, !fast_logical_only);
    let latest_mtime = if st.max_write_ft > 0 {
        let dt = filetime_to_utc(st.max_write_ft);
        dt.timestamp() as f64 + (dt.timestamp_subsec_nanos() as f64 / 1e9)
    } else {
        0.0
    };
    CachedDirStats {
        logical: st.logical_bytes,
        physical: st.physical_bytes,
        files: st.file_count,
        compressed_files: 0,
        latest_mtime,
    }
}

#[must_use]
pub fn stat_file_ntfs(path: &Path) -> (u64, u64, bool, f64) {
    let st = stat_file_physical(path);
    (st.logical, st.physical, st.is_compressed, st.mtime_secs)
}

#[must_use]
pub fn cached_dir_stats(
    path_obj: &Path,
    cache_map: &mut HashMap<String, Value>,
    cache_key: &str,
    now_ts: f64,
    fast_logical_only: bool,
) -> CachedDirStats {
    let Ok(meta) = std::fs::metadata(path_obj) else {
        return CachedDirStats::default();
    };
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    if let Some(c) = cache_map.get(cache_key) {
        let same_m = c
            .get("mtimeNs")
            .and_then(Value::as_u64)
            .is_some_and(|m| u128::from(m) == mtime_ns);
        let ts_c = val_f64(c, "ts").unwrap_or(0.0);
        if same_m && (now_ts - ts_c) < 3600.0 {
            if let Some(st_val) = c.get("stats") {
                if let Ok(st) = serde_json::from_value::<CachedDirStats>(st_val.clone()) {
                    return st;
                }
            }
        }
    }
    let st = dir_stats_full(path_obj, fast_logical_only);
    if let Ok(st_val) = serde_json::to_value(&st) {
        cache_map.insert(
            cache_key.to_owned(),
            serde_json::json!({
                "mtimeNs": mtime_ns as u64,
                "ts": round_n(now_ts, 1),
                "stats": st_val,
            }),
        );
    }
    st
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionIndexRow {
    pub agent: String,
    pub id: String,
    pub role: String,
    #[serde(rename = "parentId")]
    pub parent_id: String,
    pub archived: bool,
    pub pinned: bool,
    pub hot: bool,
    #[serde(rename = "ageDays")]
    pub age_days: f64,
    #[serde(rename = "lastModifiedTs")]
    pub last_modified_ts: f64,
    pub workspace: String,
    pub title: String,
    pub steps: usize,
    pub requests: i64,
    #[serde(rename = "logicalMb")]
    pub logical_mb: f64,
    #[serde(rename = "physicalMb")]
    pub physical_mb: f64,
    #[serde(rename = "execMetaMb")]
    pub exec_meta_mb: f64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheTokens")]
    pub cache_tokens: i64,
    #[serde(rename = "signalScore")]
    pub signal_score: u32,
    #[serde(rename = "kindHint")]
    pub kind_hint: String,
    #[serde(rename = "magpieGob")]
    pub magpie_gob: bool,
    #[serde(rename = "magpieDistilled")]
    pub magpie_distilled: bool,
    #[serde(rename = "distilledPath")]
    pub distilled_path: String,
}

#[derive(Debug, Clone, Default)]
pub struct AgentCandidates {
    pub old_bin_files: Vec<String>,
    pub old_bin_bytes: u64,
    pub scratch_dirs: Vec<String>,
    pub scratch_bytes: u64,
    pub tf_files: Vec<String>,
    pub tf_bytes: u64,
    pub logs_chunks_dirs: Vec<String>,
    pub logs_chunks_bytes: u64,
    pub brain_media_files: Vec<String>,
    pub brain_media_bytes: u64,
    pub shard_dirs: Vec<String>,
    pub shard_bytes: u64,
    pub compact_paths: Vec<String>,
    pub compact_logical: u64,
    pub sub_arch_paths: Vec<String>,
    pub sub_arch_bytes: u64,
    pub zcode_cache_dirs: Vec<String>,
    pub zcode_cache_bytes: u64,
    pub zcode_rollout_files: Vec<String>,
    pub zcode_rollout_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct AgentStats {
    pub agent: String,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub files: u64,
    pub compressed_files: u64,
    pub sessions: usize,
    pub roots: usize,
    pub subagents: usize,
    pub distilled: usize,
    pub newly_distilled: usize,
    pub magpie_gob_matched: usize,
    pub exec_meta_bytes: u64,
    pub candidates: AgentCandidates,
}

pub(super) fn read_varint(buf: &[u8], mut idx: usize) -> (u64, usize) {
    let mut val = 0u64;
    let mut shift = 0u32;
    while idx < buf.len() && shift < 64 {
        let b = buf[idx];
        idx += 1;
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return (val, idx);
        }
        shift += 7;
    }
    (val, idx)
}

pub(super) fn parse_agy_step_pb(meta: &[u8], need_cmd: bool) -> (i64, i64, i64, String, String) {
    let (mut in_tok, mut out_tok, mut cache_tok) = (0i64, 0i64, 0i64);
    let (mut tool, mut cmd) = (String::new(), String::new());
    let mut idx = 0usize;
    let n = meta.len();
    while idx < n {
        let (tag, nxt) = read_varint(meta, idx);
        idx = nxt;
        if tag == 0 {
            break;
        }
        let fnum = tag >> 3;
        let wtype = tag & 7;
        match wtype {
            0 => {
                let (_, nxt2) = read_varint(meta, idx);
                idx = nxt2;
            }
            1 => {
                if idx + 8 > n {
                    break;
                }
                idx += 8;
            }
            5 => {
                if idx + 4 > n {
                    break;
                }
                idx += 4;
            }
            2 => {
                let (ln_u64, nxt2) = read_varint(meta, idx);
                idx = nxt2;
                let ln = ln_u64 as usize;
                if idx.saturating_add(ln) > n {
                    break;
                }
                let end = idx + ln;
                if fnum == 4 {
                    let mut si = idx;
                    while si < end {
                        let (stag, sn1) = read_varint(meta, si);
                        si = sn1;
                        if stag == 0 {
                            break;
                        }
                        let sf = stag >> 3;
                        let sw = stag & 7;
                        match sw {
                            0 => {
                                let (_, sn2) = read_varint(meta, si);
                                si = sn2;
                            }
                            1 => {
                                if si + 8 > end {
                                    break;
                                }
                                si += 8;
                            }
                            5 => {
                                if si + 4 > end {
                                    break;
                                }
                                si += 4;
                            }
                            2 => {
                                let (sln_u, sn2) = read_varint(meta, si);
                                si = sn2;
                                let sln = sln_u as usize;
                                if si.saturating_add(sln) > end {
                                    break;
                                }
                                if sf == 2 {
                                    tool =
                                        String::from_utf8_lossy(&meta[si..si + sln]).into_owned();
                                } else if sf == 3 && need_cmd && cmd.is_empty() {
                                    if let Ok(args_v) =
                                        serde_json::from_slice::<Value>(&meta[si..si + sln])
                                    {
                                        for k in [
                                            "CommandLine",
                                            "Path",
                                            "AbsolutePath",
                                            "Cwd",
                                            "TargetFile",
                                            "SearchPath",
                                        ] {
                                            if let Some(s) = val_str(&args_v, k) {
                                                if !s.is_empty() {
                                                    cmd = s;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                si += sln;
                            }
                            _ => break,
                        }
                    }
                } else if fnum == 9 {
                    let mut si = idx;
                    while si < end {
                        let (stag, sn1) = read_varint(meta, si);
                        si = sn1;
                        if stag == 0 {
                            break;
                        }
                        let sf = stag >> 3;
                        let sw = stag & 7;
                        match sw {
                            0 => {
                                let (sv, sn2) = read_varint(meta, si);
                                si = sn2;
                                match sf {
                                    2 => in_tok = sv as i64,
                                    3 => out_tok = sv as i64,
                                    5 => cache_tok = sv as i64,
                                    _ => {}
                                }
                            }
                            1 => {
                                if si + 8 > end {
                                    break;
                                }
                                si += 8;
                            }
                            5 => {
                                if si + 4 > end {
                                    break;
                                }
                                si += 4;
                            }
                            2 => {
                                let (sln_u, sn2) = read_varint(meta, si);
                                si = sn2;
                                let sln = sln_u as usize;
                                if si.saturating_add(sln) > end {
                                    break;
                                }
                                si += sln;
                            }
                            _ => break,
                        }
                    }
                }
                idx = end;
            }
            _ => break,
        }
    }
    (in_tok, out_tok, cache_tok, tool, cmd)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct AgyDbMetrics {
    #[serde(rename = "mtimeNs")]
    pub mtime_ns: u64,
    pub size: u64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheTokens")]
    pub cache_tokens: i64,
    pub steps: usize,
    #[serde(rename = "topTools")]
    pub top_tools: BTreeMap<String, usize>,
    #[serde(rename = "execMetaBytes")]
    pub exec_meta_bytes: u64,
    pub cmds: Vec<String>,
}

pub(super) fn inspect_agy_db(db_path: &Path, mtime_ns: u64, logical_sz: u64) -> AgyDbMetrics {
    let mut info = AgyDbMetrics {
        mtime_ns,
        size: logical_sz,
        ..Default::default()
    };
    let Ok(con) = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return info;
    };
    let _ = con.busy_timeout(std::time::Duration::from_millis(400));
    let mut tools: HashMap<String, usize> = HashMap::new();
    let mut cmds: Vec<String> = Vec::new();
    if let Ok(mut st) = con.prepare("SELECT metadata FROM steps") {
        if let Ok(rows) = st.query_map([], |r| r.get::<_, Vec<u8>>(0)) {
            for meta_res in rows {
                info.steps += 1;
                if let Ok(meta) = meta_res {
                    let (i_t, o_t, c_t, tool, cmd) = parse_agy_step_pb(&meta, cmds.len() < 24);
                    info.in_tokens += i_t;
                    info.out_tokens += o_t;
                    info.cache_tokens += c_t;
                    if !tool.is_empty() {
                        *tools.entry(tool).or_insert(0) += 1;
                    }
                    if !cmd.is_empty() && cmds.len() < 24 {
                        cmds.push(cmd.chars().take(240).collect());
                    }
                }
            }
        }
    }
    let mut tv: Vec<(String, usize)> = tools.into_iter().collect();
    tv.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (k, v) in tv.into_iter().take(12) {
        info.top_tools.insert(k, v);
    }
    info.cmds = cmds;
    if let Ok(em) = con.query_row(
        "SELECT COALESCE(SUM(length(data)), 0) FROM executor_metadata",
        [],
        |r| r.get::<_, i64>(0),
    ) {
        info.exec_meta_bytes = em.max(0) as u64;
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magpie_gob_helpers_match_fallback_paths_and_sqlite_session_keys() {
        let tf_path = r"C:\Users\demo\.gemini\antigravity-cli\brain\u1\.system_generated\logs\transcript_full.jsonl";
        let db_path = Path::new(r"C:\Users\demo\.local\share\opencode\opencode.db");
        let mut stems = HashSet::new();
        stems.insert(sha256_hex_str(tf_path));
        stems.insert(sha256_hex_str(&format!("{}#ses_42", db_path.display())));

        assert!(magpie_gob_matches_any(
            &stems,
            [
                r"C:\Users\demo\.gemini\antigravity-cli\conversations\u1.db",
                tf_path
            ]
        ));
        assert!(!magpie_gob_matches_any(&stems, ["", "missing.db"]));
        assert!(magpie_gob_matches_sqlite_session(&stems, db_path, "ses_42"));
        assert!(!magpie_gob_matches_sqlite_session(
            &stems,
            db_path,
            "ses_other"
        ));
    }
}
