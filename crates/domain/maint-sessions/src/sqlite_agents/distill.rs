use super::SqliteAgentCtx;
use crate::catalog::{DbCacheEntry, DistillCacheEntry};
use crate::core::{
    DISTILL_SCHEMA_VERSION, DistilledDigest, DistilledTokens, ExtractArtifactsInput, RawTurn,
    compact_dialogue_turns, extract_engineering_artifacts, infer_workspace_from_text_slices_with,
    redact_secret_text, strip_boilerplate, summarize_tool_call, write_distilled_gz,
};
use crate::protobuf_sessions::{AgentCandidates, CachedDirStats};
use maint_core::FastHashMap;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};

#[derive(Deserialize, Default)]
#[serde(default)]
struct SqliteMsgRole<'a> {
    #[serde(borrow)]
    role: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SqliteToolState<'a> {
    input: Option<Value>,
    #[serde(borrow)]
    status: Option<Cow<'a, str>>,
    #[serde(borrow)]
    error: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SqlitePartData<'a> {
    #[serde(borrow, rename = "type")]
    ptype: Option<Cow<'a, str>>,
    #[serde(borrow)]
    text: Option<Cow<'a, str>>,
    #[serde(borrow)]
    tool: Option<Cow<'a, str>>,
    #[serde(borrow)]
    state: Option<SqliteToolState<'a>>,
}

pub(super) fn collect_extra_cache_dirs(
    extra_cache_dirs: &[PathBuf],
    tot_st: &mut CachedDirStats,
    cands: &mut AgentCandidates,
) {
    for cd in extra_cache_dirs {
        if !cd.is_dir() {
            continue;
        }
        let mut cl = 0_u64;
        let mut cp = 0_u64;
        let mut cf = 0_u64;
        let mut cc = 0_u64;
        let mut cache_dirs: FastHashMap<PathBuf, u64> = FastHashMap::default();
        maint_core::kernel_probe_port().walk_tree(cd, true, None, &mut |entry| {
            if entry.is_dir {
                return;
            }
            cl = cl.saturating_add(entry.size_bytes);
            cp = cp.saturating_add(entry.physical_bytes);
            cf = cf.saturating_add(1);
            cc = cc.saturating_add(u64::from(entry.is_compressed));
            if let Ok(rel) = entry.path.parent().unwrap_or(cd).strip_prefix(cd) {
                let matched_depth =
                    rel.components()
                        .enumerate()
                        .find_map(|(idx, comp)| match comp {
                            Component::Normal(seg)
                                if seg.to_str().is_some_and(|nm| {
                                    matches!(
                                        nm,
                                        "Cache" | "Code Cache" | "GPUCache" | "GrShaderCache"
                                    )
                                }) =>
                            {
                                Some(idx)
                            }
                            _ => None,
                        });
                if let Some(depth) = matched_depth {
                    let mut acc = cd.clone();
                    for comp in rel.components().take(depth + 1) {
                        if let Component::Normal(seg) = comp {
                            acc.push(seg);
                        }
                    }
                    *cache_dirs.entry(acc).or_insert(0) += entry.physical_bytes;
                }
            }
        });
        tot_st.logical += cl;
        tot_st.physical += cp;
        tot_st.files += cf;
        tot_st.compressed_files += cc;
        for (p, phys) in cache_dirs {
            if phys > 1_048_576 {
                cands.zcode_cache_dirs.push(p.display().to_string());
                cands.zcode_cache_bytes += phys;
            }
        }
    }
}

pub(super) struct SqliteDistillRowInput<'a> {
    pub sid_s: &'a str,
    pub pid: &'a str,
    pub is_sub: bool,
    pub dir_str: &'a str,
    pub title_str: &'a str,
    pub eff_ts: f64,
    pub eff_r: f64,
    pub eff_in: i64,
    pub eff_out: i64,
    pub eff_cache: i64,
    pub eff_reqs: i64,
    pub ck: &'a str,
    pub distill_gz: &'a Path,
}

pub(super) fn distill_sqlite_session_row(
    con: &Connection,
    ctx: &mut SqliteAgentCtx<'_>,
    inp: &SqliteDistillRowInput<'_>,
    new_digests: &mut Vec<DistilledDigest>,
    newly_distilled: &mut usize,
) -> String {
    let mut u_msgs = Vec::new();
    let mut a_msgs = Vec::new();
    let mut cmds = Vec::new();
    let mut raw_turns: Vec<RawTurn> = Vec::new();
    let mut msg_roles: HashMap<String, String> = HashMap::new();
    if let Ok(mut ms) = con
        .prepare_cached("SELECT id, data FROM message WHERE session_id = ?1 ORDER BY time_created")
        && let Ok(miter) = ms.query_map([inp.sid_s], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })
    {
        for (mid, mdata) in miter.flatten() {
            if let Some(mo) = mdata
                .as_deref()
                .and_then(|s| maint_core::from_json_bytes::<SqliteMsgRole<'_>>(s.as_bytes()).ok())
            {
                msg_roles.insert(mid, mo.role.as_deref().unwrap_or("").to_owned());
            }
        }
    }
    if let Ok(mut ps) = con.prepare_cached(
        "SELECT message_id, data FROM part WHERE session_id = ?1 ORDER BY time_created",
    ) && let Ok(piter) = ps.query_map([inp.sid_s], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
    }) {
        for (mid, pdata) in piter.flatten() {
            let Some(po) = pdata
                .as_deref()
                .and_then(|s| maint_core::from_json_bytes::<SqlitePartData<'_>>(s.as_bytes()).ok())
            else {
                continue;
            };
            let pt = po.ptype.as_deref().unwrap_or("");
            let role = msg_roles.get(&mid).map(String::as_str).unwrap_or("");
            if pt == "text" {
                if let Some(raw_t) = po.text.as_deref() {
                    let txt = strip_boilerplate(raw_t);
                    if txt.is_empty() {
                        continue;
                    }
                    if role == "user" {
                        u_msgs.push(redact_secret_text(&txt, 450, true));
                        raw_turns.push(RawTurn {
                            role: "user".to_owned(),
                            text: txt,
                            ..Default::default()
                        });
                    } else if role == "assistant" {
                        a_msgs.push(txt.clone());
                        raw_turns.push(RawTurn {
                            role: "agent".to_owned(),
                            text: txt,
                            ..Default::default()
                        });
                    }
                }
            } else if pt == "tool" {
                let st_obj = po.state;
                let tname = po.tool.as_deref().unwrap_or("");
                let tin = st_obj.as_ref().and_then(|s| s.input.as_ref());
                let tsum = summarize_tool_call(
                    tname,
                    tin,
                    st_obj
                        .as_ref()
                        .and_then(|s| s.status.as_deref())
                        .unwrap_or(""),
                    st_obj
                        .as_ref()
                        .and_then(|s| s.error.as_deref())
                        .unwrap_or(""),
                );
                if cmds.len() < 20 {
                    let inp_s = tin.map(|v| v.to_string()).unwrap_or_default();
                    let tail: String = inp_s.chars().take(180).collect();
                    cmds.push(format!("{tname} {tail}"));
                }
                if raw_turns.last().is_some_and(|l| l.role == "agent") {
                    if let Some(last) = raw_turns.last_mut() {
                        last.tools.push(tsum);
                    }
                } else {
                    raw_turns.push(RawTurn {
                        role: "agent".to_owned(),
                        tools: vec![tsum],
                        ..Default::default()
                    });
                }
            }
        }
    }

    let a_t = a_msgs.len().saturating_sub(6);
    let exp = if inp.dir_str.is_empty() {
        Vec::new()
    } else {
        vec![inp.dir_str.to_owned()]
    };
    let (ws_inf, rp_extra) = infer_workspace_from_text_slices_with(
        &[u_msgs.as_slice(), &a_msgs[a_t..], cmds.as_slice()],
        &exp,
        ctx.workspace_norm,
    );
    let art = extract_engineering_artifacts(&ExtractArtifactsInput {
        aliases: &ctx.workspace_norm.aliases,
        user_msgs: &u_msgs,
        assistant_msgs: &a_msgs,
        commands: &cmds,
        raw_paths: &rp_extra,
        workspace: &ws_inf,
        title: inp.title_str,
        errors: &[],
        noise_keywords: ctx.noise_keywords,
    });
    let m_len = msg_roles.len();
    let digest = DistilledDigest {
        schema: DISTILL_SCHEMA_VERSION,
        agent: ctx.agent_name.to_owned(),
        id: inp.sid_s.to_owned(),
        title: redact_secret_text(inp.title_str, 160, true),
        role: if inp.is_sub { "subagent" } else { "root" }.to_owned(),
        parent_id: inp.pid.to_owned(),
        workspace: ws_inf.clone(),
        last_modified_ts: inp.eff_ts,
        step_count: m_len,
        transcript_lines: m_len,
        requests: if inp.eff_reqs > 0 {
            inp.eff_reqs
        } else {
            m_len as i64
        },
        models: Vec::new(),
        tokens: DistilledTokens {
            in_tok: inp.eff_in,
            out_tok: inp.eff_out,
            cache: inp.eff_cache,
        },
        top_tools: BTreeMap::new(),
        headings: art.headings,
        file_paths: art.file_paths,
        symbols: art.symbols,
        commands: art.commands,
        kind_hint: art.kind_hint.clone(),
        signal_score: art.signal_score,
        user_head: u_msgs.into_iter().take(4).collect(),
        conclusions: art.conclusions,
        dialogue: compact_dialogue_turns(&raw_turns, 48, 24_000),
        errors_count: 0,
        errors_sample: Vec::new(),
        subagent_meta: None,
        subagent_rollups: Vec::new(),
    };
    if write_distilled_gz(&digest, inp.distill_gz).is_ok() {
        new_digests.push(digest);
        ctx.db_cache.insert(
            inp.ck.to_owned(),
            DbCacheEntry::Distill(Box::new(DistillCacheEntry {
                ver: DISTILL_SCHEMA_VERSION,
                eff_ts: inp.eff_r,
                signal_score: art.signal_score,
                kind_hint: art.kind_hint,
                workspace: ws_inf.clone(),
                is_sub: None,
                parent_id: None,
                subagent_meta: None,
                steps: Some(m_len),
                title: None,
            })),
        );
        *newly_distilled += 1;
    }
    ws_inf
}
