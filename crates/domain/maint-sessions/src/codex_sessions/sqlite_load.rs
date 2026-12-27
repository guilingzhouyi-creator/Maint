use super::schema::{CodexLine, CodexStateMeta, CodexThreadItemJson, parse_codex_subagent_source};
use crate::core::{RawTurn, redact_secret_text, strip_boilerplate, summarize_tool_call};
use crate::line_reader::{for_each_session_line, sql_val_to_f64};
use maint_core::UtcTimestamp;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Default)]
pub(super) struct CodexThreadItems {
    pub(super) u: Vec<String>,
    pub(super) a: Vec<String>,
    pub(super) c: Vec<String>,
    pub(super) paths: Vec<String>,
    pub(super) ordered_turns: Vec<(i64, i64, RawTurn)>,
    pub(super) steps: usize,
}

pub(super) fn collect_codex_session_files(base_dir: &Path) -> Vec<(PathBuf, u64, u64, bool, f64)> {
    let mut sess_files = Vec::new();
    let sess_dir = base_dir.join("sessions");
    if !sess_dir.is_dir() {
        return sess_files;
    }
    let mut stack = vec![sess_dir];
    while let Some(cur) = stack.pop() {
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
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                let nm = ent.file_name().to_string_lossy().into_owned();
                if nm.ends_with(".jsonl") || nm.ends_with(".jsonl.zst") {
                    let (l, p_sz, is_c, mt) = crate::protobuf_sessions::stat_file_ntfs(&p);
                    sess_files.push((p, l, p_sz, is_c, mt));
                }
            }
        }
    }
    sess_files
}

pub(super) fn load_codex_sqlite_metadata(
    base_dir: &Path,
) -> (
    HashMap<String, CodexStateMeta>,
    HashMap<String, (f64, usize)>,
) {
    let mut state_meta: HashMap<String, CodexStateMeta> = HashMap::new();
    let s5 = base_dir.join("state_5.sqlite");
    if s5.is_file()
        && let Ok(con) = crate::core::open_readonly_sqlite(
            &s5,
            maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
        )
    {
        let cols = crate::core::sqlite_table_columns(&con, "threads");
        let sel = format!(
            "SELECT id, cwd, title, updated_at, tokens_used, archived, is_pinned, first_user_message, {}, {}, {}, {} FROM threads",
            crate::core::col_or(&cols, "source", "''"),
            crate::core::col_or(&cols, "agent_role", "''"),
            crate::core::col_or(&cols, "agent_nickname", "''"),
            crate::core::col_or(&cols, "attached_thread_parent_id", "''"),
        );
        if let Ok(mut st) = con.prepare(&sel)
            && let Ok(iter) = st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, rusqlite::types::Value>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                ))
            })
        {
            for (tid, cwd, title, upd, tok, arch, pin, fmsg, src, a_role, a_nick, att_p) in
                iter.flatten()
            {
                let (is_sub, parent_id, subagent_meta) = parse_codex_subagent_source(
                    src.as_deref(),
                    a_role.as_deref(),
                    a_nick.as_deref(),
                    att_p.as_deref(),
                );
                state_meta.insert(
                    tid.to_ascii_lowercase(),
                    CodexStateMeta {
                        cwd: cwd.unwrap_or_default(),
                        title: title.unwrap_or_default(),
                        ts: sql_val_to_f64(&upd),
                        tokens: tok.unwrap_or(0),
                        archived: arch.unwrap_or(0) != 0,
                        pinned: pin.unwrap_or(0) != 0,
                        first_msg: fmsg.unwrap_or_default(),
                        is_sub,
                        parent_id,
                        subagent_meta,
                    },
                );
            }
        }
    }

    let mut th_meta: HashMap<String, (f64, usize)> = HashMap::new();
    let th = base_dir.join("thread_history_1.sqlite");
    if th.is_file()
        && let Ok(con) = crate::core::open_readonly_sqlite(
            &th,
            maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
        )
        && let Ok(mut st) = con.prepare(
            "SELECT lower(thread_id), COALESCE(MAX(created_at_ms), 0), COUNT(*) FROM thread_items GROUP BY thread_id",
        )
        && let Ok(iter) = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, rusqlite::types::Value>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
    {
        for (tid, max_cts, cnt) in iter.flatten() {
            th_meta.insert(tid, (sql_val_to_f64(&max_cts), cnt.max(0) as usize));
        }
    }

    (state_meta, th_meta)
}

pub(super) fn load_thread_items_batch(
    th: &Path,
    need_th_ids: &mut Vec<String>,
) -> HashMap<String, CodexThreadItems> {
    let mut th_items: HashMap<String, CodexThreadItems> = HashMap::new();
    if need_th_ids.is_empty() || !th.is_file() {
        return th_items;
    }
    need_th_ids.sort();
    need_th_ids.dedup();
    let Ok(con) = crate::core::open_readonly_sqlite(
        th,
        maint_core::config::catalog::DEFAULT_SQLITE_READONLY_TIMEOUT_MS,
    ) else {
        return th_items;
    };
    for batch in need_th_ids.chunks(400) {
        let ph = vec!["?"; batch.len()].join(",");
        let q = format!(
            "SELECT lower(thread_id), item_type, item_json, COALESCE(created_at_ms, 0), COALESCE(rollout_ordinal, 0) FROM thread_items WHERE lower(thread_id) IN ({ph}) ORDER BY created_at_ms ASC, rollout_ordinal ASC"
        );
        if let Ok(mut st) = con.prepare(&q) {
            let params: Vec<&dyn rusqlite::ToSql> =
                batch.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
            if let Ok(iter) = st.query_map(params.as_slice(), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            }) {
                for (t_s, itype, ijson, cts_ms, ord) in iter.flatten() {
                    let ent = th_items.entry(t_s).or_default();
                    ent.steps += 1;
                    let obj: CodexThreadItemJson<'_> = ijson
                        .as_deref()
                        .and_then(|s| maint_core::from_json_bytes(s.as_bytes()).ok())
                        .unwrap_or_default();
                    let ts_iso = UtcTimestamp::from_timestamp_millis(cts_ms)
                        .map(UtcTimestamp::to_rfc3339)
                        .unwrap_or_default();
                    match itype.as_str() {
                        "userMessage" => {
                            let txt = strip_boilerplate(
                                obj.content.as_ref().map_or("", |c| c.0.as_str()),
                            );
                            if !txt.is_empty() {
                                ent.u.push(redact_secret_text(&txt, 450, true));
                                ent.ordered_turns.push((
                                    cts_ms,
                                    ord,
                                    RawTurn {
                                        role: "user".to_owned(),
                                        ts: ts_iso,
                                        text: txt,
                                        ..Default::default()
                                    },
                                ));
                            }
                        }
                        "agentMessage" => {
                            let raw_a = obj
                                .text
                                .as_deref()
                                .or_else(|| obj.content.as_ref().map(|c| c.0.as_str()))
                                .unwrap_or("");
                            let txt = strip_boilerplate(raw_a);
                            if !txt.is_empty() {
                                ent.a.push(txt.clone());
                                ent.ordered_turns.push((
                                    cts_ms,
                                    ord,
                                    RawTurn {
                                        role: "agent".to_owned(),
                                        ts: ts_iso,
                                        text: txt,
                                        ..Default::default()
                                    },
                                ));
                            }
                        }
                        "commandExecution" => {
                            if let Some(cmd) = obj.command.filter(|c| !c.is_empty()) {
                                let cmd_s = cmd.into_owned();
                                if ent.c.len() < 15 {
                                    ent.c.push(cmd_s.clone());
                                }
                                let tsum = summarize_tool_call(
                                    "commandExecution",
                                    Some(&Value::String(cmd_s)),
                                    "",
                                    "",
                                );
                                ent.ordered_turns.push((
                                    cts_ms,
                                    ord,
                                    RawTurn {
                                        role: "agent".to_owned(),
                                        ts: ts_iso,
                                        tools: vec![tsum],
                                        ..Default::default()
                                    },
                                ));
                            }
                        }
                        "fileChange" => {
                            if let Some(chs) = obj.changes {
                                for ch in chs {
                                    if let Some(cp) = ch.path.filter(|p| !p.is_empty()) {
                                        ent.paths.push(cp.into_owned());
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    th_items
}

pub(super) struct JsonlTurnScanAcc<'a> {
    pub(super) steps_eff: &'a mut usize,
    pub(super) exp_cwds: &'a mut Vec<String>,
    pub(super) u_msgs: &'a mut Vec<String>,
    pub(super) a_msgs: &'a mut Vec<String>,
    pub(super) cmds: &'a mut Vec<String>,
    pub(super) raw_turns: &'a mut Vec<RawTurn>,
}

pub(super) fn scan_codex_jsonl_turns(
    sf: &Path,
    want_turns: bool,
    need_tokens: bool,
    acc: &mut JsonlTurnScanAcc<'_>,
) -> (i64, i64, i64, i64) {
    let JsonlTurnScanAcc {
        steps_eff,
        exp_cwds,
        u_msgs,
        a_msgs,
        cmds,
        raw_turns,
    } = acc;
    let (mut t_in, mut t_out, mut t_cache, mut reqs) = (0i64, 0i64, 0i64, 0i64);
    for_each_session_line(sf, |ln| {
        let t = ln.trim();
        if t.is_empty() {
            return;
        }
        if want_turns {
            **steps_eff += 1;
        }
        if !want_turns
            && need_tokens
            && !t.contains("\"token_count\"")
            && !t.contains("\"assistant\"")
        {
            return;
        }
        let Ok(rec) = maint_core::from_json_bytes::<CodexLine<'_>>(t.as_bytes()) else {
            return;
        };
        let rt = rec.rtype.as_deref().unwrap_or("");
        let Some(pl) = rec.payload else {
            return;
        };
        let ts_r = rec.timestamp.as_deref().unwrap_or("");
        if need_tokens && rt == "event_msg" && pl.ptype.as_deref() == Some("token_count") {
            if let Some(u) = pl.info.and_then(|i| i.total_token_usage) {
                let raw_i = u.input_tokens;
                let c_i = u.cached_input_tokens;
                let o_t = u.output_tokens;
                t_in = t_in.max((raw_i - c_i).max(0));
                t_cache = t_cache.max(c_i);
                t_out = t_out.max(o_t);
            }
        } else if rt == "session_meta" && want_turns {
            if let Some(c) = pl.cwd.filter(|s| !s.is_empty()) {
                exp_cwds.push(c.into_owned());
            }
        } else if rt == "response_item" {
            let pt = pl.ptype.as_deref().unwrap_or("");
            if pt == "message" {
                let role = pl.role.as_deref().unwrap_or("");
                if need_tokens && role == "assistant" {
                    reqs += 1;
                }
                if want_turns {
                    let txt = strip_boilerplate(pl.content.as_ref().map_or("", |c| c.0.as_str()));
                    if !txt.is_empty() {
                        if role == "user" {
                            u_msgs.push(redact_secret_text(&txt, 450, true));
                            raw_turns.push(RawTurn {
                                role: "user".to_owned(),
                                ts: ts_r.to_owned(),
                                text: txt,
                                ..Default::default()
                            });
                        } else if role == "assistant" {
                            a_msgs.push(txt.clone());
                            raw_turns.push(RawTurn {
                                role: "agent".to_owned(),
                                ts: ts_r.to_owned(),
                                text: txt,
                                ..Default::default()
                            });
                        }
                    }
                }
            } else if want_turns && matches!(pt, "function_call" | "custom_tool_call") {
                // INTEROP_EXTERNAL: Codex rollout JSON uses `arguments` or `input`.
                let raw_arg = pl
                    .arguments
                    .as_deref()
                    .or(pl.input.as_deref())
                    .unwrap_or("");
                let ts_cmd: String = raw_arg.chars().take(200).collect();
                if cmds.len() < 20 && !ts_cmd.is_empty() {
                    cmds.push(ts_cmd.clone());
                }
                let tsum = summarize_tool_call(
                    pl.name.as_deref().unwrap_or(pt),
                    Some(&Value::String(ts_cmd)),
                    "",
                    "",
                );
                if raw_turns.last().is_some_and(|l| l.role == "agent") {
                    if let Some(last) = raw_turns.last_mut() {
                        last.tools.push(tsum);
                    }
                } else {
                    raw_turns.push(RawTurn {
                        role: "agent".to_owned(),
                        ts: ts_r.to_owned(),
                        tools: vec![tsum],
                        ..Default::default()
                    });
                }
            }
        }
    });
    (t_in, t_out, t_cache, reqs)
}
