use crate::charts::{filetime_to_utc, parse_utc_flex, round_n, val_f64, val_str};
use crate::sessions_core::{
    compact_dialogue_turns, decode_uri_or_path, extract_engineering_artifacts,
    infer_workspace_from_texts, parse_ts_flex, redact_secret_text, strip_boilerplate,
    strip_media_bloat, summarize_tool_call, write_distilled_gz, DistilledDigest, DistilledTokens,
    RawTurn, DISTILL_SCHEMA_VERSION,
};
use crate::usage_ledger::{now_unix_secs, LedgerSessionTokens};
use chrono::{DateTime, Utc};
use maint_core::config::GeminiGovCfg;
use maint_win32::filesystem_ntfs::{
    get_dir_stats_fast, get_physical_file_size, is_ntfs_or_wof_compressed,
};
use rayon::prelude::*;
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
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
    hex::encode(Sha256::digest(s.as_bytes()))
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
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return (0, 0, false, 0.0);
    };
    let logical = meta.len();
    use std::os::windows::fs::MetadataExt;
    let attrs = meta.file_attributes();
    const FILE_ATTR_SPARSE: u32 = 0x0200;
    const FILE_ATTR_COMPRESSED: u32 = 0x0800;
    let physical = if (attrs & (FILE_ATTR_COMPRESSED | FILE_ATTR_SPARSE)) != 0 || logical >= 8192 {
        get_physical_file_size(path).unwrap_or(logical)
    } else {
        logical
    };
    let is_comp = ((attrs & FILE_ATTR_COMPRESSED) != 0)
        || (logical >= 8192 && physical.saturating_add(4096) < logical);
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    (logical, physical, is_comp, mtime)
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

fn read_varint(buf: &[u8], mut idx: usize) -> (u64, usize) {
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

fn parse_agy_step_pb(meta: &[u8], need_cmd: bool) -> (i64, i64, i64, String, String) {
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
struct AgyDbMetrics {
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

fn inspect_agy_db(db_path: &Path, mtime_ns: u64, logical_sz: u64) -> AgyDbMetrics {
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BrainWalkResult {
    pub logical: u64,
    pub physical: u64,
    pub files: u64,
    #[serde(rename = "compressedFiles")]
    pub compressed_files: u64,
    #[serde(rename = "latestMtime")]
    pub latest_mtime: f64,
    #[serde(rename = "scratchTargets")]
    pub scratch_targets: Vec<(String, u64, u64)>,
    #[serde(rename = "shardDirs")]
    pub shard_dirs: Vec<(String, u64, u64)>,
    #[serde(rename = "chunksDirs")]
    pub chunks_dirs: Vec<(String, u64, u64, f64)>,
    #[serde(rename = "mediaFiles")]
    pub media_files: Vec<(String, u64, f64)>,
    #[serde(rename = "trJson")]
    pub tr_json: Option<(String, u64, u64, bool)>,
    #[serde(rename = "trFull")]
    pub tr_full: Option<(String, u64, u64, bool)>,
}

fn is_media_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "mp4" | "mov"
    )
}

fn agy_brain_walk(b_path: &Path, collect_subtrees: bool) -> BrainWalkResult {
    let mut out = BrainWalkResult::default();
    let mut scratch_targets: HashMap<String, (u64, u64)> = HashMap::new();
    let mut shard_dirs: HashMap<String, (u64, u64)> = HashMap::new();
    let mut chunks_dirs: HashMap<String, (u64, u64, f64)> = HashMap::new();

    #[derive(Clone)]
    enum SubTarget {
        None,
        Scratch(String),
        Shard(String),
    }

    let mut stack: Vec<(PathBuf, String, usize, SubTarget, Option<String>)> = vec![(
        b_path.to_path_buf(),
        String::new(),
        0,
        SubTarget::None,
        None,
    )];

    while let Some((cur, rel, depth, active_acc, chunk_acc)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = ent.file_name().to_string_lossy().into_owned();
            if meta.is_dir() {
                let sub_rel = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{rel}/{name}")
                };
                let mut child_acc = active_acc.clone();
                let mut child_chunk = chunk_acc.clone();
                if collect_subtrees {
                    if matches!(child_acc, SubTarget::None) {
                        if depth == 2 && name == "target" && rel.starts_with("scratch/") {
                            let key = p.display().to_string();
                            scratch_targets.entry(key.clone()).or_insert((0, 0));
                            child_acc = SubTarget::Scratch(key);
                        } else if depth == 1
                            && rel == ".system_generated"
                            && matches!(name.as_str(), "steps" | "tasks" | "messages")
                        {
                            let key = p.display().to_string();
                            shard_dirs.entry(key.clone()).or_insert((0, 0));
                            child_acc = SubTarget::Shard(key);
                        }
                    }
                    if child_chunk.is_none()
                        && depth == 2
                        && rel == ".system_generated/logs"
                        && name == "chunks"
                    {
                        let key = p.display().to_string();
                        chunks_dirs.entry(key.clone()).or_insert((0, 0, 0.0));
                        child_chunk = Some(key);
                    }
                }
                stack.push((p, sub_rel, depth + 1, child_acc, child_chunk));
            } else if meta.is_file() {
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                let (l, phys, c, mt) = if chunk_acc.is_some() || is_media_ext(ext) {
                    let l_s = meta.len();
                    let m_s = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs_f64())
                        .unwrap_or(0.0);
                    (l_s, l_s, false, m_s)
                } else {
                    stat_file_ntfs(&p)
                };
                out.logical = out.logical.saturating_add(l);
                out.physical = out.physical.saturating_add(phys);
                out.files += 1;
                if c {
                    out.compressed_files += 1;
                }
                if mt > out.latest_mtime {
                    out.latest_mtime = mt;
                }
                match &active_acc {
                    SubTarget::Scratch(k) => {
                        if let Some(e) = scratch_targets.get_mut(k) {
                            e.0 += l;
                            e.1 += phys;
                        }
                    }
                    SubTarget::Shard(k) => {
                        if let Some(e) = shard_dirs.get_mut(k) {
                            e.0 += l;
                            e.1 += phys;
                        }
                    }
                    SubTarget::None => {}
                }
                if let Some(ref ck) = chunk_acc {
                    if let Some(e) = chunks_dirs.get_mut(ck) {
                        e.0 += l;
                        e.1 += phys;
                        if mt > e.2 {
                            e.2 = mt;
                        }
                    }
                }
                if collect_subtrees {
                    if depth == 2 && rel == ".system_generated/logs" {
                        if name == "transcript.jsonl" {
                            out.tr_json = Some((p.display().to_string(), l, phys, c));
                        } else if name == "transcript_full.jsonl" {
                            out.tr_full = Some((p.display().to_string(), l, phys, c));
                        }
                    }
                    let rel_l = rel.to_ascii_lowercase();
                    if is_media_ext(ext)
                        && chunk_acc.is_none()
                        && !rel_l.contains(".user_uploaded")
                        && !rel_l.contains("/target")
                        && (rel_l.starts_with("scratch") || rel_l.starts_with(".system_generated"))
                    {
                        out.media_files.push((p.display().to_string(), phys, mt));
                    }
                }
            }
        }
    }

    if !collect_subtrees {
        let logs_dir = b_path.join(".system_generated").join("logs");
        let tj_p = logs_dir.join("transcript.jsonl");
        let tf_p = logs_dir.join("transcript_full.jsonl");
        if tj_p.is_file() {
            let (jl, jp, jc, _) = stat_file_ntfs(&tj_p);
            out.tr_json = Some((tj_p.display().to_string(), jl, jp, jc));
        }
        if tf_p.is_file() {
            let (fl, fp, fc, _) = stat_file_ntfs(&tf_p);
            out.tr_full = Some((tf_p.display().to_string(), fl, fp, fc));
        }
    }

    out.scratch_targets = scratch_targets
        .into_iter()
        .filter(|(_, (l, _))| *l > 5 * 1_048_576)
        .map(|(k, (l, p))| (k, l, p))
        .collect();
    out.shard_dirs = shard_dirs
        .into_iter()
        .filter(|(_, (l, _))| *l > 0)
        .map(|(k, (l, p))| (k, l, p))
        .collect();
    out.chunks_dirs = chunks_dirs
        .into_iter()
        .filter(|(_, (l, _, _))| *l > 0)
        .map(|(k, (l, p, m))| (k, l, p, m))
        .collect();
    out
}

#[derive(Debug, Clone, Default)]
struct AgySummaryMeta {
    title: String,
    step_count: usize,
    last_modified_ts: f64,
    workspaces: Vec<String>,
    running: bool,
    parent_id: String,
    archived: bool,
    pinned: bool,
}

fn check_pb_pinned(raw_blob: &[u8]) -> bool {
    let mut idx = 0usize;
    let n = raw_blob.len();
    while idx < n {
        let (tag, nxt) = read_varint(raw_blob, idx);
        idx = nxt;
        if tag == 0 {
            break;
        }
        let fnum = tag >> 3;
        let wtype = tag & 7;
        match wtype {
            0 => {
                let (val, nxt2) = read_varint(raw_blob, idx);
                idx = nxt2;
                if matches!(fnum, 21 | 30) && val == 1 {
                    return true;
                }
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
                let (ln_u, nxt2) = read_varint(raw_blob, idx);
                idx = nxt2;
                let ln = ln_u as usize;
                if idx.saturating_add(ln) > n {
                    break;
                }
                idx += ln;
            }
            _ => break,
        }
    }
    false
}

fn parse_agy_summaries(summaries_db: &Path) -> HashMap<String, AgySummaryMeta> {
    let mut res = HashMap::new();
    if !summaries_db.is_file() {
        return res;
    }
    let Ok(con) = Connection::open_with_flags(
        summaries_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return res;
    };
    let _ = con.busy_timeout(std::time::Duration::from_millis(1500));

    let mut cols: HashSet<String> = HashSet::new();
    if let Ok(mut st) = con.prepare("PRAGMA table_info('conversation_summaries')") {
        if let Ok(rows) = st.query_map([], |r| r.get::<_, String>(1)) {
            for c in rows.flatten() {
                cols.insert(c);
            }
        }
    }
    let mut parent_map: HashMap<String, String> = HashMap::new();
    if let Ok(mut st) =
        con.prepare("SELECT conversation_id, parent_conversation_id FROM conversation_parents")
    {
        if let Ok(rows) = st.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        }) {
            for (cid, pid_opt) in rows.flatten() {
                if let Some(pid) = pid_opt {
                    if !pid.is_empty() {
                        parent_map.insert(cid.to_ascii_lowercase(), pid.to_ascii_lowercase());
                    }
                }
            }
        }
    }

    let sel = format!(
        "SELECT conversation_id, title, {}, {}, {}, {}, {}, {}, {} FROM conversation_summaries",
        if cols.contains("step_count") {
            "step_count"
        } else {
            "0"
        },
        if cols.contains("last_modified_time") {
            "last_modified_time"
        } else {
            "0"
        },
        if cols.contains("workspace_uris") {
            "workspace_uris"
        } else {
            "''"
        },
        if cols.contains("status") {
            "status"
        } else {
            "''"
        },
        if cols.contains("parent_conversation_id") {
            "parent_conversation_id"
        } else {
            "''"
        },
        if cols.contains("killed") {
            "killed"
        } else {
            "0"
        },
        if cols.contains("raw_summary") {
            "raw_summary"
        } else {
            "NULL"
        },
    );

    if let Ok(mut st) = con.prepare(&sel) {
        if let Ok(rows) = st.query_map([], |r| {
            let cid: String = r.get(0)?;
            let title: Option<String> = r.get(1)?;
            let scount: Option<i64> = r.get(2)?;
            let lmt: rusqlite::types::Value = r.get(3)?;
            let w_raw: Option<String> = r.get(4)?;
            let status: Option<String> = r.get(5)?;
            let pid: Option<String> = r.get(6)?;
            let raw_blob: Option<Vec<u8>> = r.get(8)?;
            Ok((cid, title, scount, lmt, w_raw, status, pid, raw_blob))
        }) {
            for (cid, title, scount, lmt_v, w_raw, status, pid, raw_blob) in rows.flatten() {
                let cid_s = cid.to_ascii_lowercase();
                let mut uris = Vec::new();
                if let Some(wr) = w_raw.filter(|s| !s.trim().is_empty()) {
                    if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&wr) {
                        for x in arr {
                            if let Some(xs) = x.as_str() {
                                let dec = decode_uri_or_path(xs);
                                if !dec.is_empty() {
                                    uris.push(dec);
                                }
                            }
                        }
                    } else {
                        for tok in wr.split([' ', ',', ';', '\t', '\n', '\r']) {
                            if !tok.is_empty() {
                                let dec = decode_uri_or_path(tok);
                                if !dec.is_empty() {
                                    uris.push(dec);
                                }
                            }
                        }
                    }
                }
                let st_str = status.unwrap_or_default();
                let is_arch = st_str.to_ascii_lowercase().contains("archiv");
                let is_pinned = raw_blob.as_deref().is_some_and(check_pb_pinned);
                let lmt_f = match lmt_v {
                    rusqlite::types::Value::Integer(i) => {
                        parse_ts_flex(Some(&Value::Number(i.into())))
                    }
                    rusqlite::types::Value::Real(f) => {
                        if f > 1e12 {
                            f / 1000.0
                        } else {
                            f
                        }
                    }
                    rusqlite::types::Value::Text(s) => parse_ts_flex(Some(&Value::String(s))),
                    _ => 0.0,
                };
                let pid_clean = pid.unwrap_or_default().to_ascii_lowercase();
                let eff_pid = if pid_clean.is_empty() {
                    parent_map.get(&cid_s).cloned().unwrap_or_default()
                } else {
                    pid_clean
                };
                res.insert(
                    cid_s,
                    AgySummaryMeta {
                        title: title.unwrap_or_default().trim().to_owned(),
                        step_count: scount.unwrap_or(0).max(0) as usize,
                        last_modified_ts: lmt_f,
                        workspaces: uris,
                        running: st_str == "CASCADE_RUN_STATUS_RUNNING",
                        parent_id: eff_pid,
                        archived: is_arch,
                        pinned: is_pinned,
                    },
                );
            }
        }
    }
    res
}

pub struct AntigravityCollectCtx<'a> {
    pub agent_name: &'a str,
    pub base_dir: &'a Path,
    pub bin_dir: Option<&'a Path>,
    pub mode: &'a str,
    pub hot_days: i64,
    pub policy_cfg: &'a GeminiGovCfg,
    pub gob_stems: &'a HashSet<String>,
    pub mp_distill_ids: &'a HashSet<String>,
    pub distilled_root: &'a Path,
    pub db_cache: &'a mut HashMap<String, Value>,
    pub active_conv: &'a str,
    pub ledger_sess_map: &'a HashMap<String, LedgerSessionTokens>,
}

/// Parallel NTFS + SQLite collector & Dialogue-V3 distiller for Antigravity / IDE / CLI stores.
pub fn collect_antigravity_family(
    ctx: &mut AntigravityCollectCtx<'_>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let cfg = ctx.policy_cfg;
    let tf_days = if cfg.transcript_full_prune_days > 0 {
        cfg.transcript_full_prune_days as f64
    } else {
        7.0
    };
    let chunks_days = if cfg.logs_chunks_prune_days > 0 {
        cfg.logs_chunks_prune_days as f64
    } else {
        ctx.hot_days as f64
    };
    let media_days = if cfg.brain_media_prune_days > 0 {
        cfg.brain_media_prune_days as f64
    } else {
        7.0
    };
    let shard_days = if cfg.sysgen_shard_prune_days > 0 {
        cfg.sysgen_shard_prune_days as f64
    } else {
        14.0
    };
    let sub_days = if cfg.subagent_archived_days > 0 {
        cfg.subagent_archived_days as f64
    } else {
        7.0
    };
    let comp_days = if cfg.ntfs_compress_after_days > 0 {
        cfg.ntfs_compress_after_days as f64
    } else {
        3.0
    };

    let brain_dir = ctx.base_dir.join("brain");
    let conv_dir = ctx.base_dir.join("conversations");
    let summaries = parse_agy_summaries(&ctx.base_dir.join("conversation_summaries.db"));

    let (mut other_l, mut other_p, mut other_f, mut other_c) = (0u64, 0u64, 0u64, 0u64);
    if let Ok(rd) = std::fs::read_dir(ctx.base_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if nm == "brain" || nm == "conversations" {
                continue;
            }
            if meta.is_dir() {
                let st = if STATIC_ASSET_DIRS.contains(&nm.as_str()) {
                    cached_dir_stats(
                        &p,
                        ctx.db_cache,
                        &format!("static:{}:{nm}", ctx.agent_name),
                        now_ts,
                        true,
                    )
                } else {
                    dir_stats_full(&p, false)
                };
                other_l += st.logical;
                other_p += st.physical;
                other_f += st.files;
                other_c += st.compressed_files;
            } else if meta.is_file() {
                let (l, p_s, c, _) = stat_file_ntfs(&p);
                other_l += l;
                other_p += p_s;
                other_f += 1;
                other_c += u64::from(c);
            }
        }
    }

    let mut brain_dirs: HashMap<String, PathBuf> = HashMap::new();
    if let Ok(rd) = std::fs::read_dir(&brain_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if is_uuid_name(&nm) {
                brain_dirs.insert(nm.to_ascii_lowercase(), p);
            } else {
                let st = dir_stats_full(&p, false);
                other_l += st.logical;
                other_p += st.physical;
                other_f += st.files;
                other_c += st.compressed_files;
            }
        }
    }

    let mut conv_dbs: HashMap<String, (PathBuf, u64, u64)> = HashMap::new();
    if let Ok(rd) = std::fs::read_dir(&conv_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.is_file() || meta.file_type().is_symlink() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if let Some(stem) = nm.strip_suffix(".db") {
                if is_uuid_name(stem) {
                    let mtime_ns = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(0);
                    conv_dbs.insert(stem.to_ascii_lowercase(), (p, meta.len(), mtime_ns));
                    continue;
                }
            }
            let (l, p_s, c, _) = stat_file_ntfs(&p);
            other_l += l;
            other_p += p_s;
            other_f += 1;
            other_c += u64::from(c);
        }
    }

    let mut all_uuids: Vec<String> = brain_dirs
        .keys()
        .chain(conv_dbs.keys())
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    all_uuids.sort();

    let is_main_agy = ctx.agent_name == "antigravity";

    struct ScannedUuid {
        uid: String,
        b_path: Option<PathBuf>,
        db_path: Option<PathBuf>,
        b_stat: BrainWalkResult,
        db_l: u64,
        db_p: u64,
        db_comp: bool,
        db_mt: f64,
        wal_l: u64,
        db_m: AgyDbMetrics,
        new_bw_cache: Option<(String, Value)>,
        new_db_cache: Option<(String, Value)>,
    }

    let cache_snapshot = &*ctx.db_cache;
    let agent_name_s = ctx.agent_name;
    let conv_dir_ref = &conv_dir;

    let scan_one = |uid: &String| -> ScannedUuid {
        let b_path = brain_dirs.get(uid).cloned();
        let db_entry = conv_dbs.get(uid);
        let db_path = db_entry.map(|x| x.0.clone());
        let wal_l = db_path
            .as_ref()
            .and_then(|_| std::fs::metadata(conv_dir_ref.join(format!("{uid}.db-wal"))).ok())
            .map(|m| m.len())
            .unwrap_or(0);

        let mut b_sig = String::new();
        if let Some(ref bp) = b_path {
            let mns = |p: &Path| -> u64 {
                std::fs::metadata(p)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0)
            };
            b_sig = format!(
                "{}:{}:{}",
                mns(bp),
                mns(&bp.join(".system_generated").join("logs")),
                mns(&bp.join("scratch"))
            );
        }
        let bw_ck = format!("bw:{agent_name_s}:{uid}");
        let mut new_bw_cache = None;
        let b_stat = if let Some(ref bp) = b_path {
            let hit = cache_snapshot.get(&bw_ck).and_then(|cb| {
                if !b_sig.is_empty()
                    && val_str(cb, "sig").as_deref() == Some(b_sig.as_str())
                    && (now_ts - val_f64(cb, "ts").unwrap_or(0.0)) < 21_600.0
                {
                    cb.get("st")
                        .and_then(|s| serde_json::from_value::<BrainWalkResult>(s.clone()).ok())
                } else {
                    None
                }
            });
            match hit {
                Some(h) => h,
                None => {
                    let bw = agy_brain_walk(bp, is_main_agy);
                    if !b_sig.is_empty() {
                        if let Ok(v) = serde_json::to_value(&bw) {
                            new_bw_cache = Some((
                                bw_ck,
                                serde_json::json!({ "sig": b_sig, "ts": round_n(now_ts, 1), "st": v }),
                            ));
                        }
                    }
                    bw
                }
            }
        } else {
            BrainWalkResult::default()
        };

        let (db_l, db_p, db_comp, db_mt) = if let Some(ref dp) = db_path {
            stat_file_ntfs(dp)
        } else {
            (0, 0, false, 0.0)
        };
        let mut new_db_cache = None;
        let db_m = if let (Some(dp), Some((_, _, mns))) = (&db_path, db_entry) {
            let stem_low = dp
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let ck = format!("{agent_name_s}:{stem_low}");
            let cached = cache_snapshot
                .get(&ck)
                .and_then(|v| serde_json::from_value::<AgyDbMetrics>(v.clone()).ok())
                .filter(|m| m.mtime_ns == *mns && m.size == db_l);
            match cached {
                Some(m) => m,
                None => {
                    let m = inspect_agy_db(dp, *mns, db_l);
                    if let Ok(v) = serde_json::to_value(&m) {
                        new_db_cache = Some((ck, v));
                    }
                    m
                }
            }
        } else {
            AgyDbMetrics::default()
        };

        ScannedUuid {
            uid: uid.clone(),
            b_path,
            db_path,
            b_stat,
            db_l,
            db_p,
            db_comp,
            db_mt,
            wal_l,
            db_m,
            new_bw_cache,
            new_db_cache,
        }
    };

    let scanned: Vec<ScannedUuid> = if all_uuids.len() >= 24 {
        all_uuids.par_iter().map(scan_one).collect()
    } else {
        all_uuids.iter().map(scan_one).collect()
    };

    let mut cands = AgentCandidates::default();
    if let Some(bd) = ctx.bin_dir {
        if let Ok(rd) = std::fs::read_dir(bd) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("old") && p.is_file() {
                    let (l, _, _, mt) = stat_file_ntfs(&p);
                    if now_ts - mt > 86_400.0 {
                        cands.old_bin_files.push(p.display().to_string());
                        cands.old_bin_bytes += l;
                    }
                }
            }
        }
    }

    let (mut tot_l, mut tot_p, mut tot_f, mut tot_c) = (other_l, other_p, other_f, other_c);
    let (mut distilled_cnt, mut newly_distilled, mut gob_matched, mut exec_meta_tot) =
        (0usize, 0usize, 0usize, 0u64);
    let mut tf_seen: HashSet<String> = HashSet::new();
    let mut rows: Vec<SessionIndexRow> = Vec::with_capacity(scanned.len());

    for sc in scanned {
        if let Some((k, v)) = sc.new_db_cache {
            ctx.db_cache.insert(k, v);
        }
        if let Some((k, v)) = sc.new_bw_cache {
            ctx.db_cache.insert(k, v);
        }
        tot_l += sc.b_stat.logical + sc.db_l;
        tot_p += sc.b_stat.physical + sc.db_p;
        tot_f += sc.b_stat.files + u64::from(sc.db_path.is_some());
        tot_c += sc.b_stat.compressed_files + u64::from(sc.db_comp);

        let sm = summaries.get(&sc.uid).cloned().unwrap_or_default();
        let eff_ts = [sm.last_modified_ts, sc.b_stat.latest_mtime, sc.db_mt]
            .into_iter()
            .fold(0.0_f64, f64::max);
        let eff_ts = if eff_ts > 0.0 { eff_ts } else { now_ts };
        let age_days = ((now_ts - eff_ts) / 86_400.0).max(0.0);
        let is_sub = !sm.parent_id.is_empty();
        let is_hot = age_days <= ctx.hot_days as f64
            || sc.uid == ctx.active_conv
            || sc.wal_l > 0
            || sm.running;

        let has_gob = sc.db_path.as_ref().is_some_and(|dp| {
            ctx.gob_stems
                .contains(&sha256_hex_str(&dp.display().to_string()))
        });
        if has_gob {
            gob_matched += 1;
        }
        exec_meta_tot += sc.db_m.exec_meta_bytes;

        let month_tag = DateTime::<Utc>::from_timestamp(eff_ts as i64, 0)
            .unwrap_or_else(Utc::now)
            .format("%Y-%m")
            .to_string();
        let distill_gz = ctx
            .distilled_root
            .join(ctx.agent_name)
            .join(&month_tag)
            .join(format!("{}.json.gz", sc.uid));
        let mut has_distill = distill_gz.is_file();
        let sig_key = format!("dist2:{}:{}", ctx.agent_name, sc.uid);
        let cached_d = ctx.db_cache.get(&sig_key).cloned();
        let eff_ts_round = round_n(eff_ts, 1);

        let need_extract = ctx.mode == "distill"
            && !is_hot
            && (!has_distill
                || cached_d.as_ref().is_none_or(|cd| {
                    cd.get("ver").and_then(Value::as_u64) != Some(u64::from(DISTILL_SCHEMA_VERSION))
                        || val_f64(cd, "effTs") != Some(eff_ts_round)
                }));

        let mut signal_score = cached_d
            .as_ref()
            .and_then(|c| c.get("signalScore").and_then(Value::as_u64))
            .unwrap_or(0) as u32;
        let mut kind_hint = cached_d
            .as_ref()
            .and_then(|c| val_str(c, "kindHint"))
            .unwrap_or_else(|| "note".to_owned());
        let mut ws_canonical = cached_d
            .as_ref()
            .and_then(|c| val_str(c, "workspace"))
            .unwrap_or_default();

        let led_tok = ctx.ledger_sess_map.get(&sc.uid);
        let eff_in_tok = if sc.db_m.in_tokens > 0 {
            sc.db_m.in_tokens
        } else {
            led_tok.map_or(0, |t| t.in_tokens)
        };
        let eff_out_tok = if sc.db_m.out_tokens > 0 {
            sc.db_m.out_tokens
        } else {
            led_tok.map_or(0, |t| t.out_tokens)
        };
        let eff_cache_tok = if sc.db_m.cache_tokens > 0 {
            sc.db_m.cache_tokens
        } else {
            led_tok.map_or(0, |t| t.cache_read_tokens)
        };
        let eff_reqs = led_tok.map_or(0, |t| t.requests);

        let src_tr = sc
            .b_stat
            .tr_json
            .as_ref()
            .map(|t| PathBuf::from(&t.0))
            .or_else(|| sc.b_stat.tr_full.as_ref().map(|t| PathBuf::from(&t.0)));
        if let (true, Some(tr_path)) = (need_extract, src_tr) {
            let mut user_msgs = Vec::new();
            let mut assistant_msgs = Vec::new();
            let mut errors = Vec::new();
            let mut raw_turns: Vec<RawTurn> = Vec::new();
            let mut models_cnt: HashMap<String, usize> = HashMap::new();
            let mut req_cnt = 0i64;
            let (mut tr_in, mut tr_out, mut tr_cache) = (0i64, 0i64, 0i64);
            let mut lines_cnt = 0usize;

            if let Ok(f) = File::open(&tr_path) {
                for line_res in BufReader::new(f).lines() {
                    let Ok(ln) = line_res else { continue };
                    let t_ln = ln.trim();
                    if t_ln.is_empty() {
                        continue;
                    }
                    lines_cnt += 1;
                    let Ok(rec) = serde_json::from_str::<Value>(t_ln) else {
                        continue;
                    };
                    let rt = val_str(&rec, "type").unwrap_or_default();
                    let c = val_str(&rec, "content").unwrap_or_default();
                    let ts_r = val_str(&rec, "created_at").unwrap_or_default();
                    let is_err = val_str(&rec, "status")
                        .is_some_and(|s| s.eq_ignore_ascii_case("ERROR"))
                        || rec.get("error_details").is_some_and(|v| match v {
                            Value::Null => false,
                            Value::String(s) => !s.is_empty(),
                            Value::Array(a) => !a.is_empty(),
                            Value::Object(o) => !o.is_empty(),
                            _ => true,
                        });
                    if rt == "USER_INPUT" {
                        let cl = strip_boilerplate(&c);
                        if !cl.is_empty() {
                            user_msgs.push(redact_secret_text(&cl, 450, true));
                            raw_turns.push(RawTurn {
                                role: "user".to_owned(),
                                ts: ts_r,
                                text: cl,
                                ..Default::default()
                            });
                        }
                    } else if rt == "PLANNER_RESPONSE" {
                        req_cnt += 1;
                        let mod_r = val_str(&rec, "model").unwrap_or_default();
                        if !mod_r.is_empty() {
                            *models_cnt.entry(mod_r.clone()).or_insert(0) += 1;
                        }
                        tr_in += rec.get("input_tokens").and_then(Value::as_i64).unwrap_or(0);
                        tr_out += rec
                            .get("output_tokens")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        tr_cache += rec
                            .get("cache_read_tokens")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        let cl = strip_boilerplate(&c);
                        let mut t_sums = Vec::new();
                        if let Some(tcs) = rec.get("tool_calls").and_then(Value::as_array) {
                            for tc in tcs {
                                if tc.is_object() {
                                    t_sums.push(summarize_tool_call(
                                        &val_str(tc, "name").unwrap_or_default(),
                                        tc.get("args"),
                                        "",
                                        "",
                                    ));
                                }
                            }
                        }
                        if !cl.is_empty() {
                            assistant_msgs.push(cl.clone());
                        }
                        if !cl.is_empty() || !t_sums.is_empty() {
                            raw_turns.push(RawTurn {
                                role: "agent".to_owned(),
                                ts: ts_r,
                                model: mod_r,
                                text: cl,
                                tools: t_sums,
                                has_error: is_err,
                            });
                        }
                    } else if is_err {
                        errors.push(strip_media_bloat(&c));
                        if let Some(last) = raw_turns.last_mut() {
                            last.has_error = true;
                        }
                    }
                }
            }

            let mut texts_for_ws = user_msgs.clone();
            let a_tail = assistant_msgs.len().saturating_sub(6);
            texts_for_ws.extend(assistant_msgs[a_tail..].iter().cloned());
            texts_for_ws.extend(sc.db_m.cmds.iter().cloned());
            let (ws_can, raw_p) = infer_workspace_from_texts(&texts_for_ws, &sm.workspaces);
            let art = extract_engineering_artifacts(
                &user_msgs,
                &assistant_msgs,
                &sc.db_m.cmds,
                &raw_p,
                &ws_can,
                &sm.title,
                &errors,
            );
            let title_eff = {
                let t = redact_secret_text(&sm.title, 160, true);
                if !t.is_empty() {
                    t
                } else if let Some(u0) = user_msgs.first() {
                    redact_secret_text(u0, 110, true)
                } else {
                    sc.uid.chars().take(12).collect()
                }
            };
            let mut m_list: Vec<(String, usize)> = models_cnt.into_iter().collect();
            m_list.sort_by_key(|a| std::cmp::Reverse(a.1));
            let models: Vec<String> = m_list.into_iter().take(4).map(|(k, _)| k).collect();

            let digest = DistilledDigest {
                schema: DISTILL_SCHEMA_VERSION,
                agent: ctx.agent_name.to_owned(),
                id: sc.uid.clone(),
                title: title_eff,
                role: if is_sub { "subagent" } else { "root" }.to_owned(),
                parent_id: sm.parent_id.clone(),
                workspace: ws_can.clone(),
                last_modified_ts: eff_ts,
                step_count: if sc.db_m.steps > 0 {
                    sc.db_m.steps
                } else {
                    sm.step_count
                },
                transcript_lines: lines_cnt,
                requests: if eff_reqs > 0 { eff_reqs } else { req_cnt },
                models,
                tokens: DistilledTokens {
                    in_tok: if eff_in_tok > 0 { eff_in_tok } else { tr_in },
                    out_tok: if eff_out_tok > 0 { eff_out_tok } else { tr_out },
                    cache: if eff_cache_tok > 0 {
                        eff_cache_tok
                    } else {
                        tr_cache
                    },
                },
                top_tools: sc.db_m.top_tools.clone(),
                headings: art.headings,
                file_paths: art.file_paths,
                symbols: art.symbols,
                commands: art.commands,
                kind_hint: art.kind_hint.clone(),
                signal_score: art.signal_score,
                user_head: user_msgs.into_iter().take(4).collect(),
                conclusions: art.conclusions,
                dialogue: compact_dialogue_turns(&raw_turns, 48, 24_000),
                errors_count: art.errors_count,
                errors_sample: art.errors_sample,
            };
            if write_distilled_gz(&digest, &distill_gz).is_ok() {
                has_distill = true;
                signal_score = art.signal_score;
                kind_hint = art.kind_hint.clone();
                ws_canonical = ws_can.clone();
                ctx.db_cache.insert(
                    sig_key,
                    serde_json::json!({
                        "ver": DISTILL_SCHEMA_VERSION,
                        "effTs": eff_ts_round,
                        "signalScore": signal_score,
                        "kindHint": kind_hint,
                        "workspace": ws_canonical,
                    }),
                );
                newly_distilled += 1;
            }
        } else if ws_canonical.is_empty() {
            let (ws_can, _) = infer_workspace_from_texts(&sc.db_m.cmds, &sm.workspaces);
            ws_canonical = ws_can;
        }

        if has_distill {
            distilled_cnt += 1;
        }

        if is_main_agy {
            if let Some(ref bp) = sc.b_path {
                for (tp, _, tp_phys) in &sc.b_stat.scratch_targets {
                    cands.scratch_dirs.push(tp.clone());
                    cands.scratch_bytes += *tp_phys;
                }
                if age_days >= tf_days && !is_hot {
                    if let (Some(tf), Some(tj)) = (&sc.b_stat.tr_full, &sc.b_stat.tr_json) {
                        if tj.1 > 0 {
                            cands.tf_files.push(tf.0.clone());
                            cands.tf_bytes += tf.2;
                            tf_seen.insert(tf.0.clone());
                        }
                    }
                }
                if age_days >= chunks_days
                    && !is_hot
                    && (sc.b_stat.tr_json.as_ref().is_some_and(|t| t.1 > 0)
                        || sc.b_stat.tr_full.as_ref().is_some_and(|t| t.1 > 0)
                        || has_distill)
                {
                    for (cp, _, cp_phys, _) in &sc.b_stat.chunks_dirs {
                        cands.logs_chunks_dirs.push(cp.clone());
                        cands.logs_chunks_bytes += *cp_phys;
                    }
                }
                if !is_hot {
                    for (mp, mp_phys, mmt) in &sc.b_stat.media_files {
                        if (now_ts - *mmt) / 86_400.0 >= media_days {
                            cands.brain_media_files.push(mp.clone());
                            cands.brain_media_bytes += *mp_phys;
                        }
                    }
                }
                if age_days >= shard_days && (has_distill || is_sub || sm.archived) && !is_hot {
                    for (sp, _, sp_phys) in &sc.b_stat.shard_dirs {
                        cands.shard_dirs.push(sp.clone());
                        cands.shard_bytes += *sp_phys;
                    }
                }
                if age_days >= sub_days
                    && (is_sub || sm.archived)
                    && !sm.pinned
                    && !is_hot
                    && (sc.db_l > 0 || sc.b_stat.logical > 0)
                {
                    if let Some(ref dp) = sc.db_path {
                        cands.sub_arch_paths.push(dp.display().to_string());
                        cands.sub_arch_bytes += sc.db_p;
                    }
                    cands.sub_arch_paths.push(bp.display().to_string());
                    cands.sub_arch_bytes += sc.b_stat.physical;
                }
            }
        }

        if age_days >= comp_days && !is_hot {
            if let Some(ref dp) = sc.db_path {
                if sc.db_l >= 524_288 && !sc.db_comp {
                    cands.compact_paths.push(dp.display().to_string());
                    cands.compact_logical += sc.db_l;
                }
            }
            for (jp, jl, _, jc) in [&sc.b_stat.tr_json, &sc.b_stat.tr_full]
                .into_iter()
                .flatten()
            {
                if *jl >= 262_144 && !*jc && !tf_seen.contains(jp) {
                    cands.compact_paths.push(jp.clone());
                    cands.compact_logical += *jl;
                }
            }
        }

        let roots_flag = !is_sub;
        let ws_final = if ws_canonical.is_empty() {
            "(no-workspace)".to_owned()
        } else {
            ws_canonical
        };
        let _ = roots_flag;
        rows.push(SessionIndexRow {
            agent: ctx.agent_name.to_owned(),
            id: sc.uid,
            role: if is_sub { "subagent" } else { "root" }.to_owned(),
            parent_id: sm.parent_id,
            archived: sm.archived,
            pinned: sm.pinned,
            hot: is_hot,
            age_days: round_n(age_days, 1),
            last_modified_ts: eff_ts,
            workspace: ws_final,
            title: redact_secret_text(&sm.title, 140, true),
            steps: if sc.db_m.steps > 0 {
                sc.db_m.steps
            } else {
                sm.step_count
            },
            requests: eff_reqs,
            logical_mb: mb_f(sc.b_stat.logical + sc.db_l),
            physical_mb: mb_f(sc.b_stat.physical + sc.db_p),
            exec_meta_mb: mb_f(sc.db_m.exec_meta_bytes),
            in_tokens: eff_in_tok,
            out_tokens: eff_out_tok,
            cache_tokens: eff_cache_tok,
            signal_score,
            kind_hint,
            magpie_gob: has_gob,
            magpie_distilled: false, // filled below
            distilled_path: if has_distill {
                distill_gz.display().to_string()
            } else {
                String::new()
            },
        });
    }

    for r in &mut rows {
        r.magpie_distilled = ctx.mp_distill_ids.contains(&r.id);
    }

    let roots_cnt = rows.iter().filter(|r| r.role == "root").count();
    let sub_cnt = rows.len() - roots_cnt;
    let stats = AgentStats {
        agent: ctx.agent_name.to_owned(),
        logical_bytes: tot_l,
        physical_bytes: tot_p,
        files: tot_f,
        compressed_files: tot_c,
        sessions: rows.len(),
        roots: roots_cnt,
        subagents: sub_cnt,
        distilled: distilled_cnt,
        newly_distilled,
        magpie_gob_matched: gob_matched,
        exec_meta_bytes: exec_meta_tot,
        candidates: cands,
    };
    (rows, stats)
}

#[allow(dead_code)]
fn _keep_imports_used() {
    let _ = (
        parse_utc_flex(""),
        is_ntfs_or_wof_compressed(Path::new(".")),
    );
}
