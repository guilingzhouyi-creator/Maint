use crate::catalog::{DbCacheEntry, StaticDirCacheEntry};
use maint_core::math::{bytes_to_gb, bytes_to_mb, round_n};
use maint_core::sha256_hex_bytes;
use maint_core::FastHashMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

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
    bytes_to_mb(bytes, 2)
}

#[inline]
#[must_use]
pub fn gb_f(bytes: u64) -> f64 {
    bytes_to_gb(bytes, 2)
}

#[must_use]
pub fn is_uuid_name(s: &str) -> bool {
    maint_core::is_ascii_uuid(s)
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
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
    let port = maint_core::kernel_probe_port();
    let st = port.get_dir_stats(root, !fast_logical_only);
    let latest_mtime = if st.max_write_ft > 0 {
        port.filetime_to_utc(st.max_write_ft).map_or(0.0, |dt| {
            dt.timestamp() as f64 + (dt.timestamp_subsec_nanos() as f64 / 1e9)
        })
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
    let st = maint_core::kernel_probe_port().stat_file_physical(path);
    (st.logical, st.physical, st.is_compressed, st.mtime_secs)
}

#[must_use]
pub fn cached_dir_stats(
    path_obj: &Path,
    cache_map: &mut FastHashMap<String, DbCacheEntry>,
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
    if let Some(DbCacheEntry::StaticDir(entry)) = cache_map.get(cache_key) {
        if u128::from(entry.mtime_ns) == mtime_ns && (now_ts - entry.ts) < 3600.0 {
            return entry.stats.clone();
        }
    }
    let st = dir_stats_full(path_obj, fast_logical_only);
    cache_map.insert(
        cache_key.to_owned(),
        DbCacheEntry::StaticDir(StaticDirCacheEntry {
            mtime_ns: mtime_ns as u64,
            ts: round_n(now_ts, 1),
            stats: st.clone(),
        }),
    );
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
    #[serde(
        rename = "subagentMeta",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub subagent_meta: Option<crate::core::SubagentDescriptorMeta>,
}

#[derive(Debug, Clone, Default)]
pub struct AgentCandidates {
    pub old_bin_files: Vec<String>,
    pub old_bin_bytes: u64,
    pub scratch_dirs: Vec<String>,
    pub scratch_bytes: u64,
    pub brain_scratch_dirs: Vec<String>,
    pub brain_scratch_bytes: u64,
    pub orphan_wal_files: Vec<String>,
    pub orphan_wal_bytes: u64,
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
    pub subagent_artifact_paths: Vec<String>,
    pub subagent_artifact_bytes: u64,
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
    pub new_digests: Vec<crate::core::DistilledDigest>,
    pub source_paths: HashMap<String, String>,
}

pub(super) enum PbWireValue<'a> {
    Varint(u64),
    Fixed64,
    Fixed32,
    Bytes(&'a [u8]),
}

pub(super) struct PbFieldIter<'a> {
    buf: &'a [u8],
    idx: usize,
}

impl<'a> PbFieldIter<'a> {
    #[inline]
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self { buf, idx: 0 }
    }
}

impl<'a> Iterator for PbFieldIter<'a> {
    type Item = (u64, PbWireValue<'a>);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.idx >= self.buf.len() {
            return None;
        }
        let (tag, nxt) = read_varint(self.buf, self.idx);
        self.idx = nxt;
        if tag == 0 {
            self.idx = self.buf.len();
            return None;
        }
        let fnum = tag >> 3;
        match tag & 7 {
            0 => {
                let (val, nxt2) = read_varint(self.buf, self.idx);
                self.idx = nxt2;
                Some((fnum, PbWireValue::Varint(val)))
            }
            1 => {
                let end = self.idx.checked_add(8)?;
                if end > self.buf.len() {
                    self.idx = self.buf.len();
                    return None;
                }
                self.idx = end;
                Some((fnum, PbWireValue::Fixed64))
            }
            5 => {
                let end = self.idx.checked_add(4)?;
                if end > self.buf.len() {
                    self.idx = self.buf.len();
                    return None;
                }
                self.idx = end;
                Some((fnum, PbWireValue::Fixed32))
            }
            2 => {
                let (ln_u64, nxt2) = read_varint(self.buf, self.idx);
                self.idx = nxt2;
                let ln = usize::try_from(ln_u64).ok()?;
                let end = self.idx.checked_add(ln)?;
                if end > self.buf.len() {
                    self.idx = self.buf.len();
                    return None;
                }
                let slice = &self.buf[self.idx..end];
                self.idx = end;
                Some((fnum, PbWireValue::Bytes(slice)))
            }
            _ => {
                self.idx = self.buf.len();
                None
            }
        }
    }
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

pub fn parse_agy_step_pb(meta: &[u8], need_cmd: bool) -> (i64, i64, i64, String, String) {
    parse_agy_step_pb_with_spec(
        meta,
        need_cmd,
        &maint_core::config::session_cfg::ProtobufWireMapSpec::antigravity_default(),
    )
}

/// Parse Antigravity protobuf step metadata using configurable [`maint_core::config::session_cfg::ProtobufWireMapSpec`].
pub fn parse_agy_step_pb_with_spec(
    meta: &[u8],
    need_cmd: bool,
    spec: &maint_core::config::session_cfg::ProtobufWireMapSpec,
) -> (i64, i64, i64, String, String) {
    let (mut in_tok, mut out_tok, mut cache_tok) = (0i64, 0i64, 0i64);
    let (mut tool, mut cmd) = (String::new(), String::new());
    let tool_sf = spec.step_kind_subfields.first().copied().unwrap_or(2);
    let args_sf = spec.step_kind_subfields.get(1).copied().unwrap_or(3);
    for (fnum, val) in PbFieldIter::new(meta) {
        let PbWireValue::Bytes(sub) = val else {
            continue;
        };
        if fnum == u64::from(spec.step_outer_field) {
            for (sf, sval) in PbFieldIter::new(sub) {
                let PbWireValue::Bytes(sb) = sval else {
                    continue;
                };
                if sf == u64::from(tool_sf) {
                    tool = String::from_utf8_lossy(sb).into_owned();
                } else if sf == u64::from(args_sf) && need_cmd && cmd.is_empty() {
                    #[derive(Deserialize, Default)]
                    #[serde(default)]
                    struct ToolArgsPreview<'a> {
                        #[serde(rename = "CommandLine")]
                        command_line: Option<&'a str>,
                        #[serde(rename = "Path")]
                        path: Option<&'a str>,
                        #[serde(rename = "AbsolutePath")]
                        abs_path: Option<&'a str>,
                        #[serde(rename = "Cwd")]
                        cwd: Option<&'a str>,
                        #[serde(rename = "TargetFile")]
                        target_file: Option<&'a str>,
                        #[serde(rename = "SearchPath")]
                        search_path: Option<&'a str>,
                    }
                    if let Ok(prev) = serde_json::from_slice::<ToolArgsPreview<'_>>(sb) {
                        for cand in [
                            prev.command_line,
                            prev.path,
                            prev.abs_path,
                            prev.cwd,
                            prev.target_file,
                            prev.search_path,
                        ]
                        .into_iter()
                        .flatten()
                        {
                            if !cand.is_empty() {
                                cmd = cand.to_owned();
                                break;
                            }
                        }
                    }
                }
            }
        } else if fnum == u64::from(spec.meta_outer_field) {
            for (sf, sval) in PbFieldIter::new(sub) {
                if let PbWireValue::Varint(sv) = sval {
                    if sf == u64::from(spec.meta_type_subfield) {
                        in_tok = sv as i64;
                    } else if sf == u64::from(spec.meta_cmd_subfield) {
                        out_tok = sv as i64;
                    } else if sf == u64::from(spec.meta_path_subfield) {
                        cache_tok = sv as i64;
                    }
                }
            }
        }
    }
    (in_tok, out_tok, cache_tok, tool, cmd)
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgyDbMetrics {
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

pub(super) fn inspect_agy_db_with_spec(
    db_path: &Path,
    mtime_ns: u64,
    logical_sz: u64,
    wire_spec: Option<&maint_core::config::session_cfg::ProtobufWireMapSpec>,
) -> AgyDbMetrics {
    let mut info = AgyDbMetrics {
        mtime_ns,
        size: logical_sz,
        ..Default::default()
    };
    let Ok(con) = crate::core::open_readonly_sqlite(
        db_path,
        maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
    ) else {
        return info;
    };
    let mut tools: maint_core::FastHashMap<String, usize> = Default::default();
    let mut cmds: Vec<String> = Vec::new();
    if let Ok(mut st) = con.prepare("SELECT metadata FROM steps") {
        if let Ok(mut rows) = st.query([]) {
            while let Ok(Some(r)) = rows.next() {
                info.steps += 1;
                if let Ok(meta_ref) = r.get_ref(0) {
                    if let Ok(meta) = meta_ref.as_blob() {
                        let (i_t, o_t, c_t, tool, cmd) = match wire_spec {
                            Some(spec) => parse_agy_step_pb_with_spec(meta, cmds.len() < 24, spec),
                            None => parse_agy_step_pb(meta, cmds.len() < 24),
                        };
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

    #[test]
    fn pb_fuzz_seed_regression_smoke() {
        let seeds: &[&[u8]] = &[
            b"",
            b"\x00",
            b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
            b"\x08\x96\x01\x12\xff\xff\xff\x0f",
            b"\x0e\x0f\x16\x17",
            b"\x12\x0ahello\x00\xff\xfe",
        ];
        for raw in seeds {
            let _ = parse_agy_step_pb(raw, true);
            let _ = crate::antigravity::brain::check_pb_pinned(raw);
        }
    }
}
