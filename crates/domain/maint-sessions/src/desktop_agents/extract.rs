use super::super::codex_sessions::CodexCollectCtx;
use super::schema::{DesktopLine, DesktopWholeDoc};
use crate::catalog::{DbCacheEntry, DistillCacheEntry};
use crate::core::{
    DISTILL_SCHEMA_VERSION, DistilledDigest, DistilledTokens, ExtractArtifactsInput, RawTurn,
    SubagentDescriptorMeta, compact_dialogue_turns, extract_engineering_artifacts,
    infer_workspace_from_texts_with, redact_secret_text, strip_boilerplate, summarize_tool_call,
    write_distilled_gz,
};
use crate::line_reader::for_each_session_line;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub(super) struct DesktopExtractInput<'a> {
    pub sf: &'a Path,
    pub fname: &'a str,
    pub logical_len: u64,
    pub sid: &'a str,
    pub sm_cwd: &'a str,
    pub sm_title: &'a str,
    pub path_parent_hint: &'a str,
    pub eff_ts: f64,
    pub eff_r: f64,
    pub eff_in: i64,
    pub eff_out: i64,
    pub eff_cache: i64,
    pub eff_reqs: i64,
    pub ck: &'a str,
    pub distill_gz: &'a Path,
    pub sub_meta_opt: Option<&'a SubagentDescriptorMeta>,
}

pub(super) struct DesktopExtractResult {
    pub ws_inf: String,
    pub extracted_meta: (usize, String, String),
    pub new_digest: Option<DistilledDigest>,
    pub newly_distilled: bool,
    pub is_sub: bool,
}

pub(super) fn extract_desktop_session_digest(
    ctx: &mut CodexCollectCtx<'_>,
    inp: &DesktopExtractInput<'_>,
    mut is_sub: bool,
) -> DesktopExtractResult {
    let is_whole_json =
        inp.fname.to_ascii_lowercase().ends_with(".json") && inp.logical_len < 32 * 1024 * 1024;
    let (mut u_msgs, mut a_msgs, mut cmds) = (Vec::new(), Vec::new(), Vec::new());
    let mut raw_turns: Vec<RawTurn> = Vec::new();
    let mut exp_cwds = if inp.sm_cwd.is_empty() {
        Vec::new()
    } else {
        vec![inp.sm_cwd.to_owned()]
    };
    let mut title_found = inp.sm_title.to_owned();
    let mut steps_n = 0usize;
    let mut parent_id = String::new();
    if is_whole_json
        && let Ok(bytes) = std::fs::read(inp.sf)
        && let Ok(doc) = maint_core::from_json_bytes::<DesktopWholeDoc<'_>>(&bytes)
    {
        if let Some(t) = doc.custom_title.as_deref().or(doc.title.as_deref())
            && !t.is_empty()
        {
            title_found = t.to_owned();
        }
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
        if let Some(msgs) = doc.messages {
            for m in msgs {
                steps_n += 1;
                let role_raw = m.mtype.as_deref().or(m.role.as_deref()).unwrap_or("");
                let txt = strip_boilerplate(m.content.as_ref().map_or("", |c| c.0.as_str()));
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
    if !is_whole_json || steps_n == 0 {
        for_each_session_line(inp.sf, |ln| {
            let t = ln.trim();
            if t.is_empty() {
                return;
            }
            steps_n += 1;
            let Ok(rec) = maint_core::from_json_bytes::<DesktopLine<'_>>(t.as_bytes()) else {
                return;
            };
            if let Some(c) = rec.cwd.as_deref().filter(|s| !s.is_empty()) {
                exp_cwds.push(c.to_owned());
            }
            if let Some(p_uuid) = rec
                .parent_uuid
                .as_deref()
                .or(rec.parent_session.as_deref())
                .filter(|s| !s.is_empty())
                && parent_id.is_empty()
            {
                parent_id = p_uuid.to_owned();
                is_sub = true;
            }
            let rt = rec.rtype.as_deref().unwrap_or("");
            if rt == "ai-title" {
                if let Some(at) = rec.ai_title.as_deref().filter(|s| !s.is_empty()) {
                    title_found = at.to_owned();
                }
            } else if rt == "message" {
                let role = rec.role.as_deref().unwrap_or("");
                let txt = strip_boilerplate(&crate::line_reader::extract_content_text(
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
                let msg_opt = rec.message.as_ref().or(rec.data.as_ref());
                let content_val = msg_opt
                    .and_then(|m| m.content.as_ref())
                    .or(rec.content.as_ref());
                let raw_txt = if let Some(cv) = content_val {
                    crate::line_reader::extract_content_text(Some(cv))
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
                if !rt.starts_with("user")
                    && let Some(arr) = content_val.and_then(Value::as_array)
                {
                    for blk in arr {
                        if blk.get("type").and_then(Value::as_str) == Some("tool_use") {
                            let tname = blk.get("name").and_then(Value::as_str).unwrap_or("");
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
    let (ws_inf, rp_extra) = infer_workspace_from_texts_with(&txts, &exp_cwds, ctx.workspace_norm);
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
            inp.sid.chars().take(16).collect()
        }
    };
    let eff_pid = if !parent_id.is_empty() {
        parent_id
    } else {
        inp.path_parent_hint.to_owned()
    };
    let extracted_meta = (steps_n, eff_pid.clone(), title_eff.clone());
    let digest = DistilledDigest {
        schema: DISTILL_SCHEMA_VERSION,
        agent: ctx.agent_name.to_owned(),
        id: inp.sid.to_owned(),
        title: title_eff.clone(),
        role: if is_sub { "subagent" } else { "root" }.to_owned(),
        parent_id: eff_pid,
        workspace: ws_inf.clone(),
        last_modified_ts: inp.eff_ts,
        step_count: steps_n,
        transcript_lines: steps_n,
        requests: if inp.eff_reqs > 0 {
            inp.eff_reqs
        } else {
            steps_n as i64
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
        subagent_meta: inp.sub_meta_opt.cloned(),
        subagent_rollups: Vec::new(),
    };
    let mut new_digest = None;
    let mut newly_distilled = false;
    if write_distilled_gz(&digest, inp.distill_gz).is_ok() {
        new_digest = Some(digest);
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
                steps: Some(steps_n),
                title: Some(title_eff),
            })),
        );
        newly_distilled = true;
    }
    DesktopExtractResult {
        ws_inf,
        extracted_meta,
        new_digest,
        newly_distilled,
        is_sub,
    }
}
