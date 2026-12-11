use super::protobuf_db::stat_file_ntfs;
use crate::core::{decode_uri_or_path, parse_ts_i64, parse_ts_str, SubagentDescriptorMeta};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BrainSubagentDescriptor {
    pub conversation_id: String,
    pub meta: SubagentDescriptorMeta,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BrainWalkResult {
    pub logical: u64,
    pub physical: u64,
    pub files: u64,
    #[serde(rename = "compressedFiles")]
    pub compressed_files: u64,
    #[serde(rename = "latestMtime")]
    pub latest_mtime: f64,
    #[serde(rename = "scratchTargets")]
    pub scratch_targets: Vec<(String, u64, u64)>,
    #[serde(rename = "brainScratchDirs", default)]
    pub brain_scratch_dirs: Vec<(String, u64, u64)>,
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
    #[serde(rename = "subagentDescriptors", default)]
    pub subagent_descriptors: Vec<BrainSubagentDescriptor>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct RawSubagentDescInner {
    type_name: String,
    role: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct RawSubagentDescFile {
    conversation_id: String,
    subagent_descriptor: Option<RawSubagentDescInner>,
    state: String,
    spawn_step_index: usize,
}

fn parse_subagent_descriptor_json(path: &Path) -> Option<BrainSubagentDescriptor> {
    let raw = std::fs::read(path).ok()?;
    let parsed: RawSubagentDescFile = serde_json::from_slice(&raw).ok()?;
    let cid = parsed.conversation_id.trim().to_ascii_lowercase();
    if cid.is_empty() {
        return None;
    }
    let desc = parsed.subagent_descriptor.unwrap_or_default();
    Some(BrainSubagentDescriptor {
        conversation_id: cid,
        meta: SubagentDescriptorMeta {
            type_name: desc.type_name.trim().to_owned(),
            role_label: desc.role.trim().to_owned(),
            state: parsed.state.trim().to_owned(),
            spawn_step_index: parsed.spawn_step_index,
        },
    })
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
    let mut brain_scratch_dirs: HashMap<String, (u64, u64)> = HashMap::new();
    let mut shard_dirs: HashMap<String, (u64, u64)> = HashMap::new();
    let mut chunks_dirs: HashMap<String, (u64, u64, f64)> = HashMap::new();

    #[derive(Clone)]
    enum SubTarget {
        None,
        ScratchTarget(String),
        BrainScratch(String),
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
                    if matches!(child_acc, SubTarget::None) && depth == 0 && name == "scratch" {
                        let key = p.display().to_string();
                        brain_scratch_dirs.entry(key.clone()).or_insert((0, 0));
                        child_acc = SubTarget::BrainScratch(key);
                    } else if matches!(child_acc, SubTarget::None | SubTarget::BrainScratch(_))
                        && depth == 2
                        && name == "target"
                        && rel.starts_with("scratch/")
                    {
                        let key = p.display().to_string();
                        scratch_targets.entry(key.clone()).or_insert((0, 0));
                        if matches!(child_acc, SubTarget::None) {
                            child_acc = SubTarget::ScratchTarget(key);
                        }
                    } else if matches!(child_acc, SubTarget::None)
                        && depth == 1
                        && rel == ".system_generated"
                        && matches!(name.as_str(), "steps" | "tasks" | "messages")
                    {
                        let key = p.display().to_string();
                        shard_dirs.entry(key.clone()).or_insert((0, 0));
                        child_acc = SubTarget::Shard(key);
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
                if depth == 2
                    && rel == ".system_generated/subagents"
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                {
                    if let Some(desc) = parse_subagent_descriptor_json(&p) {
                        out.subagent_descriptors.push(desc);
                    }
                }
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
                    SubTarget::ScratchTarget(k) => {
                        if let Some(e) = scratch_targets.get_mut(k) {
                            e.0 += l;
                            e.1 += phys;
                        }
                    }
                    SubTarget::BrainScratch(k) => {
                        if let Some(e) = brain_scratch_dirs.get_mut(k) {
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
    out.brain_scratch_dirs = brain_scratch_dirs
        .into_iter()
        .filter(|(_, (_, phys))| *phys > 0)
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

pub fn check_pb_pinned(raw_blob: &[u8]) -> bool {
    check_pb_pinned_with_spec(
        raw_blob,
        &maint_core::config::session_cfg::ProtobufWireMapSpec::antigravity_default(),
    )
}

/// Check pinned status in a protobuf summary blob using [`maint_core::config::session_cfg::ProtobufWireMapSpec::pinned_field_tags`].
#[must_use]
pub fn check_pb_pinned_with_spec(
    raw_blob: &[u8],
    spec: &maint_core::config::session_cfg::ProtobufWireMapSpec,
) -> bool {
    super::protobuf_db::PbFieldIter::new(raw_blob).any(|(fnum, val)| {
        matches!(val, super::protobuf_db::PbWireValue::Varint(1))
            && u32::try_from(fnum)
                .ok()
                .is_some_and(|tag| spec.pinned_field_tags.contains(&tag))
    })
}

pub(super) fn parse_agy_summaries_with_spec(
    summaries_db: &Path,
    wire_spec: Option<&maint_core::config::session_cfg::ProtobufWireMapSpec>,
) -> HashMap<String, AgySummaryMeta> {
    let mut res = HashMap::new();
    if !summaries_db.is_file() {
        return res;
    }
    let Ok(con) = crate::core::open_readonly_sqlite(
        summaries_db,
        maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
    ) else {
        return res;
    };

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
                    if let Ok(arr) = serde_json::from_str::<Vec<String>>(&wr) {
                        for xs in &arr {
                            let dec = decode_uri_or_path(xs);
                            if !dec.is_empty() {
                                uris.push(dec);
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
                let is_arch = st_str.to_ascii_lowercase().contains("archiv"); // typos:ignore
                let is_pinned = raw_blob.as_deref().is_some_and(|blob| match wire_spec {
                    Some(spec) => check_pb_pinned_with_spec(blob, spec),
                    None => check_pb_pinned(blob),
                });
                let lmt_f = match lmt_v {
                    rusqlite::types::Value::Integer(i) => parse_ts_i64(i),
                    rusqlite::types::Value::Real(f) => {
                        if f > 1e12 {
                            f / 1000.0
                        } else {
                            f
                        }
                    }
                    rusqlite::types::Value::Text(s) => parse_ts_str(&s),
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
