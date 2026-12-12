use super::codex::CodexCollectCtx;
use super::helpers::{for_each_session_line, sql_val_to_f64, ExtractedText};
use crate::antigravity::{
    cached_dir_stats, dir_stats_full, magpie_gob_matches_any, mb_f, stat_file_ntfs,
    AgentCandidates, AgentStats, SessionIndexRow, STATIC_ASSET_DIRS,
};
use crate::catalog::{DbCacheEntry, DistillCacheEntry};
use crate::core::{
    compact_dialogue_turns, extract_engineering_artifacts, infer_workspace_from_texts_with,
    redact_secret_text, strip_boilerplate, summarize_tool_call, write_distilled_gz,
    DistilledDigest, DistilledTokens, ExtractArtifactsInput, RawTurn, SubagentDescriptorMeta,
    DISTILL_SCHEMA_VERSION,
};
use crate::usage_ledger::now_unix_secs;
use chrono::{DateTime, Utc};
use maint_core::math::round_n;
use maint_core::net_url::sanitize_path_component;
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Deserialize, Default)]
#[serde(default)]
struct CopilotReqMsg<'a> {
    #[serde(borrow)]
    text: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CopilotRespPart<'a> {
    #[serde(borrow)]
    value: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CopilotReq<'a> {
    #[serde(borrow)]
    message: Option<CopilotReqMsg<'a>>,
    #[serde(borrow)]
    response: Option<Vec<CopilotRespPart<'a>>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct GeminiMsg<'a> {
    #[serde(borrow, rename = "type")]
    mtype: Option<Cow<'a, str>>,
    #[serde(borrow)]
    role: Option<Cow<'a, str>>,
    content: Option<ExtractedText>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct DesktopWholeDoc<'a> {
    #[serde(borrow)]
    custom_title: Option<Cow<'a, str>>,
    #[serde(borrow)]
    title: Option<Cow<'a, str>>,
    #[serde(borrow)]
    requests: Option<Vec<CopilotReq<'a>>>,
    #[serde(borrow)]
    messages: Option<Vec<GeminiMsg<'a>>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DesktopMsgData<'a> {
    #[serde(borrow)]
    title: Option<Cow<'a, str>>,
    #[serde(borrow)]
    name: Option<Cow<'a, str>>,
    arguments: Option<Value>,
    content: Option<Value>,
    text: Option<ExtractedText>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct DesktopLine<'a> {
    #[serde(borrow)]
    cwd: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "parentUuid")]
    parent_uuid: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "parentSession")]
    parent_session: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "type")]
    rtype: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "aiTitle")]
    ai_title: Option<Cow<'a, str>>,
    #[serde(borrow)]
    role: Option<Cow<'a, str>>,
    #[serde(borrow)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow)]
    arguments: Option<Cow<'a, str>>,
    content: Option<Value>,
    text: Option<ExtractedText>,
    #[serde(borrow)]
    message: Option<DesktopMsgData<'a>>,
    #[serde(borrow)]
    data: Option<DesktopMsgData<'a>>,
}

/// Collector for `workbuddy` (~/.workbuddy) and `dsh` (~/.dsh `.jsonl.zstd`).
pub fn collect_workbuddy_or_dsh(
    ctx: &mut CodexCollectCtx<'_>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let mut rows = Vec::new();
    let mut compact_paths = Vec::new();
    let mut compact_logical = 0u64;
    let mut sub_arch_paths = Vec::new();
    let mut sub_arch_bytes = 0u64;
    let (mut gob_matched, mut distilled_cnt, mut newly_distilled) = (0usize, 0usize, 0usize);
    let mut new_digests = Vec::new();
    let mut source_paths: HashMap<String, String> = HashMap::new();

    let mut wb_dbs: Vec<PathBuf> = Vec::new();
    let mut file_entries: Vec<(PathBuf, u64, u64, bool, f64)> = Vec::new();
    let (mut tot_l, mut tot_p, mut tot_f, mut tot_c) = (0u64, 0u64, 0u64, 0u64);

    if ctx.base_dir.is_dir() {
        let proj_prefix =
            format!("{}\\", ctx.base_dir.join("projects").display()).to_ascii_lowercase();
        let chats_prefix =
            format!("{}\\", ctx.base_dir.join("chats").display()).to_ascii_lowercase();
        let fh_prefix =
            format!("{}\\", ctx.base_dir.join("file-history").display()).to_ascii_lowercase();
        let dsh_prefix =
            format!("{}\\", ctx.base_dir.join("sessions").display()).to_ascii_lowercase();
        let mut stack = vec![ctx.base_dir.to_path_buf()];
        while let Some(cur) = stack.pop() {
            let at_root = cur == ctx.base_dir;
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
                let nm = ent.file_name().to_string_lossy().into_owned();
                if meta.is_dir() {
                    let nl = nm.to_ascii_lowercase();
                    if at_root && STATIC_ASSET_DIRS.contains(&nl.as_str()) {
                        let cst = cached_dir_stats(
                            &p,
                            ctx.db_cache,
                            &format!("static:{}:{nm}", ctx.agent_name),
                            now_ts,
                            true,
                        );
                        tot_l += cst.logical;
                        tot_p += cst.physical;
                        tot_f += cst.files;
                        tot_c += cst.compressed_files;
                        continue;
                    }
                    stack.push(p);
                } else if meta.is_file() {
                    let (l, p_sz, is_c, mt) = stat_file_ntfs(&p);
                    tot_l += l;
                    tot_p += p_sz;
                    tot_f += 1;
                    tot_c += u64::from(is_c);
                    let ep_low = p.display().to_string().to_ascii_lowercase();
                    let en_low = nm.to_ascii_lowercase();
                    if en_low.ends_with(".db") || en_low.ends_with(".sqlite") {
                        if en_low == "workbuddy.db" {
                            wb_dbs.push(p);
                        } else if l >= 1_048_576
                            && !is_c
                            && ((now_ts - mt) / 86_400.0) >= ctx.comp_days as f64
                            && !maint_core::kernel_probe_port().sqlite_has_active_sidecar(&p)
                        {
                            compact_paths.push(p.display().to_string());
                            compact_logical += l;
                        }
                    } else if ep_low.starts_with(&fh_prefix)
                        && l >= 262_144
                        && !is_c
                        && ((now_ts - mt) / 86_400.0) >= ctx.comp_days as f64
                    {
                        compact_paths.push(p.display().to_string());
                        compact_logical += l;
                    } else if (ep_low.starts_with(&proj_prefix) && en_low.ends_with(".jsonl"))
                        || (ep_low.starts_with(&dsh_prefix)
                            && (en_low.ends_with(".jsonl.zstd")
                                || en_low.ends_with(".jsonl.zst")
                                || en_low.ends_with(".jsonl")))
                        || (ep_low.starts_with(&chats_prefix)
                            && (en_low.ends_with(".jsonl") || en_low.ends_with(".json")))
                        || (ep_low.contains("\\chats\\") && en_low.ends_with(".json"))
                        || (ep_low.contains("\\chatsessions\\")
                            && (en_low.ends_with(".jsonl") || en_low.ends_with(".json")))
                    {
                        file_entries.push((p, l, p_sz, is_c, mt));
                    }
                }
            }
        }
    }

    let mut wb_meta: HashMap<String, (String, String, f64)> = HashMap::new();
    if ctx.agent_name == "workbuddy" {
        for wdb in wb_dbs {
            if let Ok(con) = crate::core::open_readonly_sqlite(
                &wdb,
                maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
            ) {
                if let Ok(mut st) = con.prepare(
                    "SELECT id, cwd, COALESCE(custom_title, title, ''), updated_at FROM sessions",
                ) {
                    if let Ok(iter) = st.query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, rusqlite::types::Value>(3)?,
                        ))
                    }) {
                        for (sid, cwd, title, upd) in iter.flatten() {
                            wb_meta.insert(
                                sid.to_ascii_lowercase(),
                                (
                                    cwd.unwrap_or_default(),
                                    title.unwrap_or_default(),
                                    sql_val_to_f64(&upd),
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    for (sf, l, p_sz, is_c, mt) in file_entries {
        let age_days = ((now_ts - mt) / 86_400.0).max(0.0);
        let is_hot = age_days <= ctx.hot_days as f64;
        let path_key = sf.display().to_string();
        let has_gob = magpie_gob_matches_any(ctx.gob_stems, [path_key.as_str()]);
        if has_gob {
            gob_matched += 1;
        }
        let fname = sf.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname.ends_with(".jsonl")
            && !is_c
            && !is_hot
            && l >= 262_144
            && age_days >= ctx.comp_days as f64
        {
            compact_paths.push(sf.display().to_string());
            compact_logical += l;
        }

        let sid = sf
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .replace(".jsonl", "")
            .to_ascii_lowercase();
        let mut is_sub = sf
            .display()
            .to_string()
            .to_ascii_lowercase()
            .contains("subagent")
            || sid.starts_with("agent-");
        let (sm_cwd, sm_title, sm_ts) = wb_meta.get(&sid).cloned().unwrap_or_default();
        let path_parent_hint = sf
            .parent()
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("subagents"))
            })
            .and_then(|p| p.parent())
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let sub_meta_opt = is_sub.then(|| SubagentDescriptorMeta {
            type_name: "subagent".to_owned(),
            role_label: if sid.starts_with("agent-") {
                "agent".to_owned()
            } else {
                "subagent".to_owned()
            },
            state: String::new(),
            spawn_step_index: 0,
        });
        let eff_ts = if sm_ts > 0.0 { sm_ts } else { mt };
        let month_tag = DateTime::<Utc>::from_timestamp(eff_ts as i64, 0)
            .unwrap_or_else(Utc::now)
            .format("%Y-%m")
            .to_string();
        let distill_gz = ctx
            .distilled_root
            .join(ctx.agent_name)
            .join(&month_tag)
            .join(format!("{}.json.gz", sanitize_path_component(&sid)));
        let ck = format!("dist2:{}:{sid}", ctx.agent_name);
        let cd = ctx
            .db_cache
            .get(&ck)
            .and_then(DbCacheEntry::as_distill)
            .cloned();

        let led_tok = ctx.ledger_sess_map.get(&sid);
        let eff_in = led_tok.map_or(0, |t| t.in_tokens);
        let eff_out = led_tok.map_or(0, |t| t.out_tokens);
        let eff_cache = led_tok.map_or(0, |t| t.cache_read_tokens);
        let eff_reqs = led_tok.map_or(0, |t| t.requests);

        let eff_r = round_n(eff_ts, 1);
        let need_extract = ctx.mode == "distill"
            && !is_hot
            && (!distill_gz.is_file()
                || cd
                    .as_ref()
                    .is_none_or(|c| c.ver != DISTILL_SCHEMA_VERSION || c.eff_ts != eff_r));

        let mut extracted_meta: Option<(usize, String, String)> = None;
        let ws_can = if need_extract {
            let is_zst = fname.ends_with(".zstd") || fname.ends_with(".zst");
            let is_whole_json =
                fname.to_ascii_lowercase().ends_with(".json") && l < 32 * 1024 * 1024;
            let (mut u_msgs, mut a_msgs, mut cmds) = (Vec::new(), Vec::new(), Vec::new());
            let mut raw_turns: Vec<RawTurn> = Vec::new();
            let mut exp_cwds = if sm_cwd.is_empty() {
                Vec::new()
            } else {
                vec![sm_cwd]
            };
            let mut title_found = sm_title.clone();
            let mut steps_n = 0usize;
            let mut parent_id = String::new();
            if is_whole_json {
                if let Ok(bytes) = std::fs::read(&sf) {
                    if let Ok(doc) = serde_json::from_slice::<DesktopWholeDoc<'_>>(&bytes) {
                        // INTEROP_EXTERNAL: external session JSON uses `customTitle` or `title`.
                        if let Some(t) = doc.custom_title.as_deref().or(doc.title.as_deref()) {
                            if !t.is_empty() {
                                title_found = t.to_owned();
                            }
                        }
                        // VS Code Copilot Chat schema (`{"requests": [{"message":{"text"}, "response":[...]}]}`)
                        if let Some(reqs) = doc.requests {
                            for req in reqs {
                                steps_n += 1;
                                let u_txt = req
                                    .message
                                    .as_ref()
                                    .and_then(|m| m.text.as_deref())
                                    .map(strip_boilerplate)
                                    .unwrap_or_default();
                                if !u_txt.is_empty() {
                                    u_msgs.push(redact_secret_text(&u_txt, 450, true));
                                    raw_turns.push(RawTurn {
                                        role: "user".to_owned(),
                                        text: u_txt,
                                        ..Default::default()
                                    });
                                }
                                let a_txt = req
                                    .response
                                    .as_ref()
                                    .map(|arr| {
                                        let mut s = String::new();
                                        for p in arr {
                                            if let Some(v) = p.value.as_deref() {
                                                s.push_str(v);
                                            }
                                        }
                                        strip_boilerplate(&s)
                                    })
                                    .unwrap_or_default();
                                if !a_txt.is_empty() {
                                    a_msgs.push(a_txt.clone());
                                    raw_turns.push(RawTurn {
                                        role: "agent".to_owned(),
                                        text: a_txt,
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                        // Gemini CLI schema (`{"messages": [{"type":"user"|"gemini", "content":...}]}`)
                        if let Some(msgs) = doc.messages {
                            for m in msgs {
                                steps_n += 1;
                                // INTEROP_EXTERNAL: external session messages use `type` or `role`.
                                let role_raw =
                                    m.mtype.as_deref().or(m.role.as_deref()).unwrap_or("");
                                let txt = strip_boilerplate(
                                    m.content.as_ref().map_or("", |c| c.0.as_str()),
                                );
                                if !txt.is_empty() {
                                    if role_raw == "user" {
                                        u_msgs.push(redact_secret_text(&txt, 450, true));
                                        raw_turns.push(RawTurn {
                                            role: "user".to_owned(),
                                            text: txt,
                                            ..Default::default()
                                        });
                                    } else {
                                        a_msgs.push(txt.clone());
                                        raw_turns.push(RawTurn {
                                            role: "agent".to_owned(),
                                            text: txt,
                                            ..Default::default()
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !is_whole_json || steps_n == 0 {
                for_each_session_line(&sf, is_zst, |ln| {
                    let t = ln.trim();
                    if t.is_empty() {
                        return;
                    }
                    steps_n += 1;
                    let Ok(rec) = serde_json::from_str::<DesktopLine<'_>>(t) else {
                        return;
                    };
                    if let Some(c) = rec.cwd.as_deref().filter(|s| !s.is_empty()) {
                        exp_cwds.push(c.to_owned());
                    }
                    // INTEROP_EXTERNAL: external session records link via `parentUuid` or `parentSession`.
                    if let Some(p_uuid) = rec
                        .parent_uuid
                        .as_deref()
                        .or(rec.parent_session.as_deref())
                        .filter(|s| !s.is_empty())
                    {
                        if parent_id.is_empty() {
                            parent_id = p_uuid.to_owned();
                            is_sub = true;
                        }
                    }
                    let rt = rec.rtype.as_deref().unwrap_or("");
                    if rt == "ai-title" {
                        if let Some(at) = rec.ai_title.as_deref().filter(|s| !s.is_empty()) {
                            title_found = at.to_owned();
                        }
                    } else if rt == "message" {
                        let role = rec.role.as_deref().unwrap_or("");
                        let txt = strip_boilerplate(&super::helpers::extract_content_text(
                            rec.content.as_ref(),
                        ));
                        if !txt.is_empty() {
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
                    } else if rt == "function_call" {
                        let nm = rec.name.as_deref().unwrap_or("");
                        let arg_s = rec.arguments.as_deref().unwrap_or("").to_owned();
                        if cmds.len() < 20 {
                            let tail: String = arg_s.chars().take(180).collect();
                            cmds.push(format!("{nm} {tail}"));
                        }
                        let tsum = summarize_tool_call(nm, Some(&Value::String(arg_s)), "", "");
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
                    } else if rt == "session" {
                        // cwd & parentSession handled above
                    } else if rt == "session/title" {
                        if let Some(t_val) = rec
                            .data
                            .as_ref()
                            .and_then(|d| d.title.as_deref())
                            .filter(|s| !s.is_empty())
                        {
                            title_found = t_val.to_owned();
                        }
                    } else if matches!(
                        rt,
                        "user" | "assistant" | "user/message" | "assistant/message"
                    ) {
                        // INTEROP_EXTERNAL: external turn envelopes nest payload in `message` or `data`.
                        let msg_opt = rec.message.as_ref().or(rec.data.as_ref());
                        let content_val = msg_opt
                            .and_then(|m| m.content.as_ref())
                            .or(rec.content.as_ref());
                        let raw_txt = if let Some(cv) = content_val {
                            super::helpers::extract_content_text(Some(cv))
                        } else {
                            msg_opt
                                .and_then(|m| m.text.as_ref())
                                .or(rec.text.as_ref())
                                .map_or_else(String::new, |t| t.0.clone())
                        };
                        let txt = strip_boilerplate(&raw_txt);
                        if !txt.is_empty() {
                            if rt.starts_with("user") {
                                u_msgs.push(redact_secret_text(&txt, 450, true));
                                raw_turns.push(RawTurn {
                                    role: "user".to_owned(),
                                    text: txt,
                                    ..Default::default()
                                });
                            } else {
                                a_msgs.push(txt.clone());
                                raw_turns.push(RawTurn {
                                    role: "agent".to_owned(),
                                    text: txt,
                                    ..Default::default()
                                });
                            }
                        }
                        if !rt.starts_with("user") {
                            if let Some(arr) = content_val.and_then(Value::as_array) {
                                for blk in arr {
                                    if blk.get("type").and_then(Value::as_str) == Some("tool_use") {
                                        let tname =
                                            blk.get("name").and_then(Value::as_str).unwrap_or("");
                                        let tin = blk.get("input");
                                        if !tname.is_empty() {
                                            let tsum = summarize_tool_call(tname, tin, "", "");
                                            if let Some(last) =
                                                raw_turns.last_mut().filter(|l| l.role == "agent")
                                            {
                                                last.tools.push(tsum);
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
                            }
                        }
                    } else if rt == "tool/call" {
                        let nm = rec
                            .data
                            .as_ref()
                            .and_then(|d| d.name.as_deref())
                            .unwrap_or("");
                        let arg_v = rec.data.as_ref().and_then(|d| d.arguments.as_ref());
                        if cmds.len() < 20 {
                            let a_s = arg_v.map(|v| v.to_string()).unwrap_or_default();
                            let tail: String = a_s.chars().take(180).collect();
                            cmds.push(format!("{nm} {tail}"));
                        }
                        let tsum = summarize_tool_call(nm, arg_v, "", "");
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
                });
            }
            let mut txts = u_msgs.clone();
            let a_t = a_msgs.len().saturating_sub(6);
            txts.extend(a_msgs[a_t..].iter().cloned());
            txts.extend(cmds.iter().cloned());
            let (ws_inf, rp_extra) =
                infer_workspace_from_texts_with(&txts, &exp_cwds, ctx.workspace_norm);
            let art = extract_engineering_artifacts(&ExtractArtifactsInput {
                aliases: &ctx.workspace_norm.aliases,
                user_msgs: &u_msgs,
                assistant_msgs: &a_msgs,
                commands: &cmds,
                raw_paths: &rp_extra,
                workspace: &ws_inf,
                title: &title_found,
                errors: &[],
                noise_keywords: ctx.noise_keywords,
            });
            let title_eff = {
                let t = redact_secret_text(&title_found, 160, true);
                if !t.is_empty() {
                    t
                } else if let Some(u0) = u_msgs.first() {
                    redact_secret_text(u0, 110, true)
                } else {
                    sid.chars().take(16).collect()
                }
            };
            extracted_meta = Some((
                steps_n,
                if !parent_id.is_empty() {
                    parent_id.clone()
                } else {
                    path_parent_hint.clone()
                },
                title_eff.clone(),
            ));
            let eff_pid_digest = if !parent_id.is_empty() {
                parent_id
            } else {
                path_parent_hint.clone()
            };
            let digest = DistilledDigest {
                schema: DISTILL_SCHEMA_VERSION,
                agent: ctx.agent_name.to_owned(),
                id: sid.clone(),
                title: title_eff.clone(),
                role: if is_sub { "subagent" } else { "root" }.to_owned(),
                parent_id: eff_pid_digest,
                workspace: ws_inf.clone(),
                last_modified_ts: eff_ts,
                step_count: steps_n,
                transcript_lines: steps_n,
                requests: if eff_reqs > 0 {
                    eff_reqs
                } else {
                    steps_n as i64
                },
                models: Vec::new(),
                tokens: DistilledTokens {
                    in_tok: eff_in,
                    out_tok: eff_out,
                    cache: eff_cache,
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
                subagent_meta: sub_meta_opt.clone(),
                subagent_rollups: Vec::new(),
            };
            if write_distilled_gz(&digest, &distill_gz).is_ok() {
                new_digests.push(digest);
                ctx.db_cache.insert(
                    ck.clone(),
                    DbCacheEntry::Distill(DistillCacheEntry {
                        ver: DISTILL_SCHEMA_VERSION,
                        eff_ts: eff_r,
                        signal_score: art.signal_score,
                        kind_hint: art.kind_hint,
                        workspace: ws_inf.clone(),
                        is_sub: None,
                        parent_id: None,
                        subagent_meta: None,
                        steps: Some(steps_n),
                        title: Some(title_eff),
                    }),
                );
                newly_distilled += 1;
            }
            ws_inf
        } else if let Some(ref c) = cd {
            if c.workspace.is_empty() {
                "(no-workspace)".to_owned()
            } else {
                c.workspace.clone()
            }
        } else {
            let exp = if sm_cwd.is_empty() {
                Vec::new()
            } else {
                vec![sm_cwd]
            };
            infer_workspace_from_texts_with(&[], &exp, ctx.workspace_norm).0
        };

        let has_dist = distill_gz.is_file();
        if has_dist {
            distilled_cnt += 1;
        }
        let cd_now = ctx.db_cache.get(&ck).and_then(DbCacheEntry::as_distill);
        let has_mp_dist = ctx.mp_distill_ids.contains(&sid);
        let (steps_out, parent_out_raw, title_out) = extracted_meta.unwrap_or_else(|| {
            (
                cd_now.and_then(|c| c.steps).unwrap_or(0),
                path_parent_hint.clone(),
                cd_now
                    .and_then(|c| c.title.clone())
                    .unwrap_or_else(|| sm_title.clone()),
            )
        });
        let parent_out = if !parent_out_raw.is_empty() {
            parent_out_raw
        } else {
            path_parent_hint
        };
        if is_sub && !is_hot && age_days >= 7.0 {
            sub_arch_paths.push(sf.display().to_string());
            sub_arch_bytes += p_sz;
        }
        source_paths.insert(sid.clone(), sf.display().to_string());
        rows.push(SessionIndexRow {
            agent: ctx.agent_name.to_owned(),
            id: sid,
            role: if is_sub { "subagent" } else { "root" }.to_owned(),
            parent_id: parent_out,
            archived: false,
            pinned: false,
            hot: is_hot,
            age_days: round_n(age_days, 1),
            last_modified_ts: eff_ts,
            workspace: if ws_can.is_empty() {
                "(no-workspace)".to_owned()
            } else {
                ws_can
            },
            title: redact_secret_text(&title_out, 140, true),
            steps: steps_out,
            requests: eff_reqs,
            logical_mb: mb_f(l),
            physical_mb: mb_f(p_sz),
            exec_meta_mb: 0.0,
            in_tokens: eff_in,
            out_tokens: eff_out,
            cache_tokens: eff_cache,
            signal_score: cd_now.map_or(0, |c| c.signal_score),
            kind_hint: cd_now
                .filter(|c| !c.kind_hint.is_empty())
                .map_or_else(|| "note".to_owned(), |c| c.kind_hint.clone()),
            magpie_gob: has_gob,
            magpie_distilled: has_mp_dist,
            distilled_path: if has_dist {
                distill_gz.display().to_string()
            } else {
                String::new()
            },
            subagent_meta: sub_meta_opt,
        });
    }

    let sessions_cnt = rows.len();
    let roots = rows.iter().filter(|r| r.role == "root").count();
    let subagents = sessions_cnt - roots;
    (
        rows,
        AgentStats {
            agent: ctx.agent_name.to_owned(),
            logical_bytes: tot_l,
            physical_bytes: tot_p,
            files: tot_f,
            compressed_files: tot_c,
            sessions: sessions_cnt,
            roots,
            subagents,
            distilled: distilled_cnt,
            newly_distilled,
            magpie_gob_matched: gob_matched,
            exec_meta_bytes: 0,
            candidates: AgentCandidates {
                compact_paths,
                compact_logical,
                sub_arch_paths,
                sub_arch_bytes,
                ..Default::default()
            },
            new_digests,
            source_paths,
        },
    )
}

fn scan_misc_root_and_subtrees(
    base_dir: &Path,
    gob_stems: &HashSet<String>,
    now_ts: f64,
    comp_days: i64,
) -> (usize, Vec<String>, u64) {
    let mut hits = 0usize;
    let mut compact_paths = Vec::new();
    let mut compact_logical = 0u64;
    if !base_dir.is_dir() {
        return (0, compact_paths, compact_logical);
    }
    let is_session_file = |p: &Path| -> bool {
        let low = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        low.ends_with(".jsonl")
            || low.ends_with(".jsonl.zst")
            || low.ends_with(".jsonl.zstd")
            || low.ends_with(".db")
            || low.ends_with(".sqlite")
    };
    let check_gob = !gob_stems.is_empty();
    if let Ok(rd) = std::fs::read_dir(base_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            if check_gob && is_session_file(&p) {
                let k = p.display().to_string();
                if magpie_gob_matches_any(gob_stems, [k.as_str()]) {
                    hits += 1;
                }
            }
            let ext_ok = p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("db") || e.eq_ignore_ascii_case("sqlite"));
            if ext_ok {
                let (l, _, c, mt) = stat_file_ntfs(&p);
                if l >= 1_048_576
                    && !c
                    && ((now_ts - mt) / 86_400.0) >= comp_days as f64
                    && !maint_core::kernel_probe_port().sqlite_has_active_sidecar(&p)
                {
                    compact_paths.push(p.display().to_string());
                    compact_logical += l;
                }
            }
        }
    }
    if check_gob {
        for sub in ["projects", "session-state", "sessions"] {
            let sdir = base_dir.join(sub);
            if !sdir.is_dir() {
                continue;
            }
            let mut stack = vec![sdir];
            while let Some(cur) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&cur) else {
                    continue;
                };
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.is_file() && is_session_file(&p) {
                        let k = p.display().to_string();
                        if magpie_gob_matches_any(gob_stems, [k.as_str()]) {
                            hits += 1;
                        }
                    }
                }
            }
        }
    }
    (hits, compact_paths, compact_logical)
}

/// Lightweight auxiliary store collector (`pi`, `copilot-cli`, `claude`, `cc-switch`).
pub fn collect_misc_light_agent(
    agent_name: &str,
    base_dir: &Path,
    comp_days: i64,
    gob_stems: &HashSet<String>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let tot_st = dir_stats_full(base_dir, false);
    let (gob_matched, compact_paths, compact_logical) =
        scan_misc_root_and_subtrees(base_dir, gob_stems, now_ts, comp_days);
    let mut rows = Vec::new();
    if tot_st.logical > 0 {
        let latest = if tot_st.latest_mtime > 0.0 {
            tot_st.latest_mtime
        } else {
            now_ts
        };
        let age_days = ((now_ts - latest) / 86_400.0).max(0.0);
        rows.push(SessionIndexRow {
            agent: agent_name.to_owned(),
            id: format!("{agent_name}-store"),
            role: "root".to_owned(),
            parent_id: String::new(),
            archived: false,
            pinned: false,
            hot: tot_st.latest_mtime > 0.0 && age_days <= 3.0,
            age_days: round_n(age_days, 1),
            last_modified_ts: latest,
            workspace: "(multi-repo)".to_owned(),
            title: format!("{agent_name} store inventory"),
            steps: tot_st.files as usize,
            requests: 0,
            logical_mb: mb_f(tot_st.logical),
            physical_mb: mb_f(tot_st.physical),
            exec_meta_mb: 0.0,
            in_tokens: 0,
            out_tokens: 0,
            cache_tokens: 0,
            signal_score: 0,
            kind_hint: "note".to_owned(),
            magpie_gob: gob_matched > 0,
            magpie_distilled: false,
            distilled_path: String::new(),
            subagent_meta: None,
        });
    }
    let cnt = rows.len();
    (
        rows,
        AgentStats {
            agent: agent_name.to_owned(),
            logical_bytes: tot_st.logical,
            physical_bytes: tot_st.physical,
            files: tot_st.files,
            compressed_files: tot_st.compressed_files,
            sessions: cnt,
            roots: cnt,
            subagents: 0,
            distilled: 0,
            newly_distilled: 0,
            magpie_gob_matched: gob_matched,
            exec_meta_bytes: 0,
            candidates: AgentCandidates {
                compact_paths,
                compact_logical,
                ..Default::default()
            },
            new_digests: Vec::new(),
            source_paths: HashMap::new(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::antigravity::sha256_hex_str;

    #[test]
    fn misc_light_agent_counts_magpie_gob_in_session_subdirs_ignoring_plugins() {
        let Ok(td) = tempfile::tempdir() else { return };
        let base = td.path().join(".claude");
        let sess_dir = base.join("projects").join("demo");
        let plug_dir = base.join("plugins").join("cache");
        assert!(std::fs::create_dir_all(&sess_dir).is_ok());
        assert!(std::fs::create_dir_all(&plug_dir).is_ok());

        let sess_file = sess_dir.join("s1.jsonl");
        let plug_file = plug_dir.join("manifest.jsonl");
        assert!(std::fs::write(&sess_file, "{}\n").is_ok());
        assert!(std::fs::write(&plug_file, "{}\n").is_ok());

        let mut stems = HashSet::new();
        stems.insert(sha256_hex_str(&sess_file.display().to_string()));
        stems.insert(sha256_hex_str(&plug_file.display().to_string()));

        let (rows, stats) = collect_misc_light_agent("claude", &base, 3, &stems);
        assert_eq!(stats.magpie_gob_matched, 1);
        assert!(rows.first().is_some_and(|r| r.magpie_gob));
    }
}
