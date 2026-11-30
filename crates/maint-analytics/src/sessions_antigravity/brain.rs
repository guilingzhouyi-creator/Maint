use super::protobuf_db::{read_varint, stat_file_ntfs};
use crate::sessions_core::{decode_uri_or_path, parse_ts_flex};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct BrainWalkResult {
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

pub(super) fn is_media_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "mp4" | "mov"
    )
}

pub(super) fn agy_brain_walk(b_path: &Path, collect_subtrees: bool) -> BrainWalkResult {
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
pub(super) struct AgySummaryMeta {
    pub(super) title: String,
    pub(super) step_count: usize,
    pub(super) last_modified_ts: f64,
    pub(super) workspaces: Vec<String>,
    pub(super) running: bool,
    pub(super) parent_id: String,
    pub(super) archived: bool,
    pub(super) pinned: bool,
}

pub(super) fn check_pb_pinned(raw_blob: &[u8]) -> bool {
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

pub(super) fn parse_agy_summaries(summaries_db: &Path) -> HashMap<String, AgySummaryMeta> {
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

