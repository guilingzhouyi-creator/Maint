use super::helpers::{
    extract_content_text, extract_uuid_from_filename, for_each_session_line, sql_val_to_f64,
};
use crate::sessions_antigravity::{
    dir_stats_full, magpie_gob_matches_any, mb_f, stat_file_ntfs, AgentCandidates, AgentStats,
    SessionIndexRow,
};
use crate::sessions_core::{
    compact_dialogue_turns, extract_engineering_artifacts, infer_workspace_from_texts_with,
    redact_secret_text, sha1_hex, strip_boilerplate, summarize_tool_call, write_distilled_gz,
    DistilledDigest, DistilledTokens, ExtractArtifactsInput, RawTurn, SubagentDescriptorMeta,
    WorkspaceNormCfg, DISTILL_SCHEMA_VERSION,
};
use crate::usage_ledger::{now_unix_secs, LedgerSessionTokens};
use chrono::{DateTime, Utc};
use maint_core::math::round_n;
use maint_core::FastHashMap;
use maint_core::{val_f64, val_str};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Default)]
struct CodexStateMeta {
    cwd: String,
    title: String,
    ts: f64,
    tokens: i64,
    archived: bool,
    pinned: bool,
    first_msg: String,
    is_sub: bool,
    parent_id: String,
    subagent_meta: Option<SubagentDescriptorMeta>,
}

fn parse_codex_subagent_source(
    source_raw: Option<&str>,
    agent_role: Option<&str>,
    agent_nick: Option<&str>,
    attached_parent: Option<&str>,
) -> (bool, String, Option<SubagentDescriptorMeta>) {
    let mut parent = attached_parent.unwrap_or("").trim().to_ascii_lowercase();
    let mut is_sub = !parent.is_empty();
    let mut type_name = String::new();
    let mut role_label = agent_role.unwrap_or("").trim().to_owned();
    if role_label.is_empty() {
        if let Some(nick) = agent_nick.map(str::trim).filter(|s| !s.is_empty()) {
            role_label = nick.to_owned();
        }
    }
    if let Some(src) = source_raw.map(str::trim).filter(|s| !s.is_empty()) {
        if src.starts_with('{') {
            if let Ok(v) = serde_json::from_str::<Value>(src) {
                if let Some(sa) = v.get("subagent") {
                    is_sub = true;
                    type_name = "subagent".to_owned();
                    if let Some(ts_obj) = sa.get("thread_spawn") {
                        if parent.is_empty() {
                            parent = ts_obj
                                .get("parent_thread_id")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .trim()
                                .to_ascii_lowercase();
                        }
                        if role_label.is_empty() {
                            role_label = ts_obj
                                .get("agent_role")
                                .and_then(Value::as_str)
                                .unwrap_or("thread_spawn")
                                .trim()
                                .to_owned();
                        }
                    } else if let Some(oth) = sa.get("other").and_then(Value::as_str) {
                        if role_label.is_empty() {
                            role_label = oth.trim().to_owned();
                        }
                    } else if let Some(s) = sa.as_str() {
                        if role_label.is_empty() {
                            role_label = s.trim().to_owned();
                        }
                    }
                }
            }
        } else if src.to_ascii_lowercase().contains("subagent") {
            is_sub = true;
            type_name = "subagent".to_owned();
        }
    }
    let meta = is_sub.then(|| SubagentDescriptorMeta {
        type_name: if type_name.is_empty() {
            "subagent".to_owned()
        } else {
            type_name
        },
        role_label,
        state: String::new(),
        spawn_step_index: 0,
    });
    (is_sub, parent, meta)
}

#[derive(Clone, Default)]
struct CodexThreadItems {
    u: Vec<String>,
    a: Vec<String>,
    c: Vec<String>,
    paths: Vec<String>,
    ordered_turns: Vec<(i64, i64, RawTurn)>,
    steps: usize,
}

pub struct CodexCollectCtx<'a> {
    pub agent_name: &'a str,
    pub base_dir: &'a Path,
    pub mode: &'a str,
    pub hot_days: i64,
    pub comp_days: i64,
    pub noise_keywords: &'a [String],
    pub gob_stems: &'a HashSet<String>,
    pub mp_distill_ids: &'a HashSet<String>,
    pub distilled_root: &'a Path,
    pub db_cache: &'a mut HashMap<String, Value>,
    pub ledger_sess_map: &'a FastHashMap<String, LedgerSessionTokens>,
    pub workspace_norm: &'a WorkspaceNormCfg,
}

/// Collector for `codex` (~/.codex) and `codex-vscode` (~/.codex-vscode) supporting `.jsonl.zst`.
pub fn collect_codex_family(ctx: &mut CodexCollectCtx<'_>) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let mut rows = Vec::new();
    let mut compact_paths = Vec::new();
    let mut compact_logical = 0u64;
    let (mut gob_matched, mut distilled_cnt, mut newly_distilled) = (0usize, 0usize, 0usize);
    let mut new_digests = Vec::new();
    let mut source_paths: HashMap<String, String> = HashMap::new();

    let tot_st = dir_stats_full(ctx.base_dir, false);
    for db_name in ["thread_history_1.sqlite", "logs_2.sqlite"] {
        let p = ctx.base_dir.join(db_name);
        if p.is_file() {
            let (l, _, c, mt) = stat_file_ntfs(&p);
            if l >= 1_048_576
                && !c
                && ((now_ts - mt) / 86_400.0) >= ctx.comp_days as f64
                && !maint_win32::sqlite_has_active_sidecar(&p)
            {
                compact_paths.push(p.display().to_string());
                compact_logical += l;
            }
        }
    }

    let mut sub_arch_paths = Vec::new();
    let mut sub_arch_bytes = 0u64;
    let mut state_meta: HashMap<String, CodexStateMeta> = HashMap::new();
    let s5 = ctx.base_dir.join("state_5.sqlite");
    if s5.is_file() {
        if let Ok(con) = crate::sessions_core::open_readonly_sqlite(&s5, 600) {
            let mut cols: HashSet<String> = HashSet::new();
            if let Ok(mut pst) = con.prepare("PRAGMA table_info('threads')") {
                if let Ok(c_iter) = pst.query_map([], |r| r.get::<_, String>(1)) {
                    for cname in c_iter.flatten() {
                        cols.insert(cname);
                    }
                }
            }
            let sel = format!(
                "SELECT id, cwd, title, updated_at, tokens_used, archived, is_pinned, first_user_message, {}, {}, {}, {} FROM threads",
                if cols.contains("source") { "source" } else { "''" },
                if cols.contains("agent_role") { "agent_role" } else { "''" },
                if cols.contains("agent_nickname") { "agent_nickname" } else { "''" },
                if cols.contains("attached_thread_parent_id") { "attached_thread_parent_id" } else { "''" },
            );
            if let Ok(mut st) = con.prepare(&sel) {
                if let Ok(iter) = st.query_map([], |r| {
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
                }) {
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
        }
    }

    let mut th_meta: HashMap<String, (f64, usize)> = HashMap::new();
    let th = ctx.base_dir.join("thread_history_1.sqlite");
    if th.is_file() {
        if let Ok(con) = crate::sessions_core::open_readonly_sqlite(&th, 800) {
            if let Ok(mut st) = con.prepare(
                "SELECT lower(thread_id), COALESCE(MAX(created_at_ms), 0), COUNT(*) FROM thread_items GROUP BY thread_id",
            ) {
                if let Ok(iter) = st.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, rusqlite::types::Value>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                }) {
                    for (tid, max_cts, cnt) in iter.flatten() {
                        th_meta.insert(tid, (sql_val_to_f64(&max_cts), cnt.max(0) as usize));
                    }
                }
            }
        }
    }

    // Walk sessions dir
    let mut sess_files: Vec<(PathBuf, u64, u64, bool, f64)> = Vec::new();
    let sess_dir = ctx.base_dir.join("sessions");
    if sess_dir.is_dir() {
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
                        let (l, p_sz, is_c, mt) = stat_file_ntfs(&p);
                        sess_files.push((p, l, p_sz, is_c, mt));
                    }
                }
            }
        }
    }

    struct StagedCodex {
        sf: PathBuf,
        l: u64,
        p_sz: u64,
        mt: f64,
        age_days: f64,
        is_hot: bool,
        has_gob: bool,
        sid: String,
        sm: CodexStateMeta,
        th_steps: usize,
        eff_ts: f64,
        distill_gz: PathBuf,
        ck: String,
        cd: Option<Value>,
        need_extract: bool,
    }

    let mut staged = Vec::with_capacity(sess_files.len());
    let mut need_th_ids: Vec<String> = Vec::new();
    for (sf, l, p_sz, is_c, mt) in sess_files {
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

        let sid = extract_uuid_from_filename(fname).unwrap_or_else(|| {
            sha1_hex(&sf.display().to_string())
                .chars()
                .take(16)
                .collect()
        });
        let sm = state_meta.get(&sid).cloned().unwrap_or_default();
        let (th_ts, th_steps) = th_meta.get(&sid).copied().unwrap_or((0.0, 0));
        let eff_ts = sm.ts.max(th_ts).max(mt);
        let month_tag = DateTime::<Utc>::from_timestamp(eff_ts as i64, 0)
            .unwrap_or_else(Utc::now)
            .format("%Y-%m")
            .to_string();
        let distill_gz = ctx
            .distilled_root
            .join(ctx.agent_name)
            .join(&month_tag)
            .join(format!("{sid}.json.gz"));
        let ck = format!("dist2:{}:{sid}", ctx.agent_name);
        let cd = ctx.db_cache.get(&ck).cloned();
        let eff_r = round_n(eff_ts, 1);
        let need_extract = ctx.mode == "distill"
            && !is_hot
            && (!distill_gz.is_file()
                || cd.as_ref().is_none_or(|c| {
                    c.get("ver").and_then(Value::as_u64) != Some(u64::from(DISTILL_SCHEMA_VERSION))
                        || val_f64(c, "effTs") != Some(eff_r)
                }));
        let need_fallback = !need_extract && cd.is_none() && sm.cwd.is_empty() && th_steps > 0;
        if (need_extract || need_fallback) && th_meta.contains_key(&sid) {
            need_th_ids.push(sid.clone());
        }
        staged.push(StagedCodex {
            sf,
            l,
            p_sz,
            mt,
            age_days,
            is_hot,
            has_gob,
            sid,
            sm,
            th_steps,
            eff_ts,
            distill_gz,
            ck,
            cd,
            need_extract,
        });
    }

    // Lazy SQLite thread_items load
    let mut th_items: HashMap<String, CodexThreadItems> = HashMap::new();
    if !need_th_ids.is_empty() && th.is_file() {
        need_th_ids.sort();
        need_th_ids.dedup();
        if let Ok(con) = crate::sessions_core::open_readonly_sqlite(&th, 800) {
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
                            let obj: Value = ijson
                                .as_deref()
                                .and_then(|s| serde_json::from_str(s).ok())
                                .unwrap_or(Value::Null);
                            let ts_iso = DateTime::<Utc>::from_timestamp_millis(cts_ms)
                                .map(|d| d.to_rfc3339())
                                .unwrap_or_default();
                            match itype.as_str() {
                                "userMessage" => {
                                    let txt = strip_boilerplate(&extract_content_text(
                                        obj.get("content"),
                                    ));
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
                                    let raw_a = val_str(&obj, "text").unwrap_or_else(|| {
                                        extract_content_text(obj.get("content"))
                                    });
                                    let txt = strip_boilerplate(&raw_a);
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
                                    if let Some(cmd) = val_str(&obj, "command") {
                                        if !cmd.is_empty() {
                                            if ent.c.len() < 15 {
                                                ent.c.push(cmd.clone());
                                            }
                                            let tsum = summarize_tool_call(
                                                "commandExecution",
                                                Some(&Value::String(cmd)),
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
                                }
                                "fileChange" => {
                                    if let Some(chs) = obj.get("changes").and_then(Value::as_array)
                                    {
                                        for ch in chs {
                                            if let Some(cp) = val_str(ch, "path") {
                                                if !cp.is_empty() {
                                                    ent.paths.push(cp);
                                                }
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
        }
    }

    for it in staged {
        let mut thi = th_items.remove(&it.sid).unwrap_or_default();
        thi.ordered_turns
            .sort_by_key(|(ts_ms, ord, _)| (*ts_ms, *ord));
        let mut steps_eff = if thi.steps > 0 {
            thi.steps
        } else {
            it.th_steps
        };
        let led_tok = ctx.ledger_sess_map.get(&it.sid);

        let tok_ck = format!("ctok:{}:{}", ctx.agent_name, it.sid);
        let mt_round = round_n(it.mt, 2);
        let tok_cache_hit = match ctx.db_cache.get(&tok_ck) {
            Some(c)
                if c.get("size").and_then(Value::as_u64) == Some(it.l)
                    && val_f64(c, "mtimeSec") == Some(mt_round) =>
            {
                Some((
                    c.get("in").and_then(Value::as_i64).unwrap_or(0),
                    c.get("out").and_then(Value::as_i64).unwrap_or(0),
                    c.get("cache").and_then(Value::as_i64).unwrap_or(0),
                    c.get("reqs").and_then(Value::as_i64).unwrap_or(0),
                ))
            }
            _ => None,
        };
        let is_zst = it
            .sf
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.ends_with(".jsonl.zst") || n.ends_with(".jsonl.zstd"));

        let mut u_msgs = thi.u;
        let mut a_msgs = thi.a;
        let mut cmds = thi.c;
        let raw_p = thi.paths;
        let mut exp_cwds = if it.sm.cwd.is_empty() {
            Vec::new()
        } else {
            vec![it.sm.cwd.clone()]
        };
        let mut raw_turns: Vec<RawTurn> =
            thi.ordered_turns.into_iter().map(|(_, _, t)| t).collect();

        let (tok_in, tok_out, tok_cache, reqs_eff) = if let Some(hit) = tok_cache_hit {
            if it.need_extract && raw_turns.is_empty() {
                for_each_session_line(&it.sf, is_zst, |ln| {
                    let t = ln.trim();
                    if t.is_empty() {
                        return;
                    }
                    steps_eff += 1;
                    let Ok(rec) = serde_json::from_str::<Value>(t) else {
                        return;
                    };
                    let rt = val_str(&rec, "type").unwrap_or_default();
                    let pl = rec.get("payload").unwrap_or(&Value::Null);
                    let ts_r = val_str(&rec, "timestamp").unwrap_or_default();
                    if rt == "session_meta" {
                        if let Some(c) = val_str(pl, "cwd") {
                            if !c.is_empty() {
                                exp_cwds.push(c);
                            }
                        }
                    } else if rt == "response_item" {
                        let pt = val_str(pl, "type").unwrap_or_default();
                        if pt == "message" {
                            let role = val_str(pl, "role").unwrap_or_default();
                            let txt = strip_boilerplate(&extract_content_text(pl.get("content")));
                            if txt.is_empty() {
                                return;
                            }
                            if role == "user" {
                                u_msgs.push(redact_secret_text(&txt, 450, true));
                                raw_turns.push(RawTurn {
                                    role: "user".to_owned(),
                                    ts: ts_r,
                                    text: txt,
                                    ..Default::default()
                                });
                            } else if role == "assistant" {
                                a_msgs.push(txt.clone());
                                raw_turns.push(RawTurn {
                                    role: "agent".to_owned(),
                                    ts: ts_r,
                                    text: txt,
                                    ..Default::default()
                                });
                            }
                        } else if matches!(pt.as_str(), "function_call" | "custom_tool_call") {
                            // INTEROP_EXTERNAL: Codex rollout JSON uses `arguments` or `input`.
                            let raw_arg = val_str(pl, "arguments")
                                .or_else(|| val_str(pl, "input"))
                                .unwrap_or_default();
                            let ts_cmd: String = raw_arg.chars().take(200).collect();
                            if cmds.len() < 20 && !ts_cmd.is_empty() {
                                cmds.push(ts_cmd.clone());
                            }
                            let tsum = summarize_tool_call(
                                &val_str(pl, "name").unwrap_or_else(|| pt.clone()),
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
                                    ts: ts_r,
                                    tools: vec![tsum],
                                    ..Default::default()
                                });
                            }
                        }
                    }
                });
            }
            hit
        } else {
            let (mut t_in, mut t_out, mut t_cache, mut reqs) = (0i64, 0i64, 0i64, 0i64);
            let want_turns = it.need_extract && raw_turns.is_empty();
            for_each_session_line(&it.sf, is_zst, |ln| {
                let t = ln.trim();
                if t.is_empty() {
                    return;
                }
                if want_turns {
                    steps_eff += 1;
                }
                if !want_turns && !t.contains("\"token_count\"") && !t.contains("\"assistant\"") {
                    return;
                }
                let Ok(rec) = serde_json::from_str::<Value>(t) else {
                    return;
                };
                let rt = val_str(&rec, "type").unwrap_or_default();
                let Some(pl) = rec.get("payload") else {
                    return;
                };
                if rt == "event_msg" && val_str(pl, "type").as_deref() == Some("token_count") {
                    if let Some(u) = pl.get("info").and_then(|i| i.get("total_token_usage")) {
                        let raw_i = u.get("input_tokens").and_then(Value::as_i64).unwrap_or(0);
                        let c_i = u
                            .get("cached_input_tokens")
                            .and_then(Value::as_i64)
                            .unwrap_or(0);
                        let o_t = u.get("output_tokens").and_then(Value::as_i64).unwrap_or(0);
                        t_in = t_in.max((raw_i - c_i).max(0));
                        t_cache = t_cache.max(c_i);
                        t_out = t_out.max(o_t);
                    }
                } else if rt == "session_meta" && want_turns {
                    if let Some(c) = val_str(pl, "cwd") {
                        if !c.is_empty() {
                            exp_cwds.push(c);
                        }
                    }
                } else if rt == "response_item" {
                    let pt = val_str(pl, "type").unwrap_or_default();
                    let ts_r = val_str(&rec, "timestamp").unwrap_or_default();
                    if pt == "message" {
                        let role = val_str(pl, "role").unwrap_or_default();
                        if role == "assistant" {
                            reqs += 1;
                        }
                        if want_turns {
                            let txt = strip_boilerplate(&extract_content_text(pl.get("content")));
                            if !txt.is_empty() {
                                if role == "user" {
                                    u_msgs.push(redact_secret_text(&txt, 450, true));
                                    raw_turns.push(RawTurn {
                                        role: "user".to_owned(),
                                        ts: ts_r,
                                        text: txt,
                                        ..Default::default()
                                    });
                                } else if role == "assistant" {
                                    a_msgs.push(txt.clone());
                                    raw_turns.push(RawTurn {
                                        role: "agent".to_owned(),
                                        ts: ts_r,
                                        text: txt,
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                    } else if want_turns
                        && matches!(pt.as_str(), "function_call" | "custom_tool_call")
                    {
                        // INTEROP_EXTERNAL: Codex rollout JSON uses `arguments` or `input`.
                        let raw_arg = val_str(pl, "arguments")
                            .or_else(|| val_str(pl, "input"))
                            .unwrap_or_default();
                        let ts_cmd: String = raw_arg.chars().take(200).collect();
                        if cmds.len() < 20 && !ts_cmd.is_empty() {
                            cmds.push(ts_cmd.clone());
                        }
                        let tsum = summarize_tool_call(
                            &val_str(pl, "name").unwrap_or_else(|| pt.clone()),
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
                                ts: ts_r,
                                tools: vec![tsum],
                                ..Default::default()
                            });
                        }
                    }
                }
            });
            ctx.db_cache.insert(
                tok_ck,
                json!({
                    "size": it.l, "mtimeSec": mt_round,
                    "in": t_in, "out": t_out, "cache": t_cache, "reqs": reqs
                }),
            );
            (t_in, t_out, t_cache, reqs)
        };

        let mut eff_in = led_tok
            .map(|t| t.in_tokens)
            .filter(|&v| v > 0)
            .unwrap_or(tok_in);
        let eff_out = led_tok
            .map(|t| t.out_tokens)
            .filter(|&v| v > 0)
            .unwrap_or(tok_out);
        let eff_cache = led_tok
            .map(|t| t.cache_read_tokens)
            .filter(|&v| v > 0)
            .unwrap_or(tok_cache);
        let eff_reqs = led_tok
            .map(|t| t.requests)
            .filter(|&v| v > 0)
            .unwrap_or(reqs_eff);
        if eff_in == 0 && eff_out == 0 && it.sm.tokens > 0 {
            eff_in = it.sm.tokens;
        }

        let mut eff_is_sub = it.sm.is_sub;
        let mut eff_parent_id = it.sm.parent_id.clone();
        let mut eff_sub_meta = it.sm.subagent_meta.clone();
        if !eff_is_sub {
            if let Some(cd_v) = it.cd.as_ref() {
                if cd_v.get("isSub").and_then(Value::as_bool) == Some(true) {
                    eff_is_sub = true;
                    eff_parent_id = val_str(cd_v, "parentId").unwrap_or_default();
                    if eff_sub_meta.is_none() {
                        eff_sub_meta = cd_v
                            .get("subagentMeta")
                            .and_then(|v| serde_json::from_value(v.clone()).ok());
                    }
                }
            }
        }
        let ws_can: String;
        if it.need_extract {
            let steps_n = steps_eff;
            let mut txts = u_msgs.clone();
            let a_t = a_msgs.len().saturating_sub(6);
            txts.extend(a_msgs[a_t..].iter().cloned());
            txts.extend(cmds.iter().cloned());
            let (ws_inferred, rp_extra) =
                infer_workspace_from_texts_with(&txts, &exp_cwds, ctx.workspace_norm);
            let mut merged_paths = raw_p;
            merged_paths.extend(rp_extra);
            let art = extract_engineering_artifacts(&ExtractArtifactsInput {
                aliases: &ctx.workspace_norm.aliases,
                user_msgs: &u_msgs,
                assistant_msgs: &a_msgs,
                commands: &cmds,
                raw_paths: &merged_paths,
                workspace: &ws_inferred,
                title: &it.sm.title,
                errors: &[],
                noise_keywords: ctx.noise_keywords,
            });
            let title_eff = {
                let t = redact_secret_text(&it.sm.title, 160, true);
                if !t.is_empty() {
                    t
                } else if let Some(u0) = u_msgs.first() {
                    redact_secret_text(u0, 110, true)
                } else {
                    it.sid.chars().take(12).collect()
                }
            };
            let digest = DistilledDigest {
                schema: DISTILL_SCHEMA_VERSION,
                agent: ctx.agent_name.to_owned(),
                id: it.sid.clone(),
                title: title_eff,
                role: if eff_is_sub { "subagent" } else { "root" }.to_owned(),
                parent_id: eff_parent_id.clone(),
                workspace: ws_inferred.clone(),
                last_modified_ts: it.eff_ts,
                step_count: steps_n,
                transcript_lines: steps_n,
                requests: eff_reqs,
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
                subagent_meta: eff_sub_meta.clone(),
                subagent_rollups: Vec::new(),
            };
            if write_distilled_gz(&digest, &it.distill_gz).is_ok() {
                new_digests.push(digest);
                ctx.db_cache.insert(
                    it.ck.clone(),
                    json!({
                        "ver": DISTILL_SCHEMA_VERSION,
                        "effTs": round_n(it.eff_ts, 1),
                        "signalScore": art.signal_score,
                        "kindHint": art.kind_hint,
                        "workspace": ws_inferred,
                        "isSub": eff_is_sub,
                        "parentId": eff_parent_id,
                        "subagentMeta": eff_sub_meta,
                    }),
                );
                newly_distilled += 1;
            }
            ws_can = ws_inferred;
        } else if let Some(ref c) = it.cd {
            ws_can = val_str(c, "workspace").unwrap_or_else(|| "(no-workspace)".to_owned());
        } else {
            let exp = if it.sm.cwd.is_empty() {
                Vec::new()
            } else {
                vec![it.sm.cwd.clone()]
            };
            ws_can = infer_workspace_from_texts_with(&cmds, &exp, ctx.workspace_norm).0;
        }

        let has_dist = it.distill_gz.is_file();
        if has_dist {
            distilled_cnt += 1;
        }
        if eff_is_sub && !it.sm.pinned && !it.is_hot && it.age_days >= 7.0 {
            sub_arch_paths.push(it.sf.display().to_string());
            sub_arch_bytes += it.p_sz;
        }
        let cd_now = ctx.db_cache.get(&it.ck);
        let title_row = if !it.sm.title.is_empty() {
            it.sm.title.as_str()
        } else {
            it.sm.first_msg.as_str()
        };
        let has_mp_dist = ctx.mp_distill_ids.contains(&it.sid);
        source_paths.insert(it.sid.clone(), it.sf.display().to_string());
        rows.push(SessionIndexRow {
            agent: ctx.agent_name.to_owned(),
            id: it.sid,
            role: if eff_is_sub { "subagent" } else { "root" }.to_owned(),
            parent_id: eff_parent_id,
            archived: it.sm.archived,
            pinned: it.sm.pinned,
            hot: it.is_hot,
            age_days: round_n(it.age_days, 1),
            last_modified_ts: it.eff_ts,
            workspace: if ws_can.is_empty() {
                "(no-workspace)".to_owned()
            } else {
                ws_can
            },
            title: redact_secret_text(title_row, 140, true),
            steps: steps_eff,
            requests: eff_reqs,
            logical_mb: mb_f(it.l),
            physical_mb: mb_f(it.p_sz),
            exec_meta_mb: 0.0,
            in_tokens: eff_in,
            out_tokens: eff_out,
            cache_tokens: eff_cache,
            signal_score: cd_now
                .and_then(|c| c.get("signalScore").and_then(Value::as_u64))
                .unwrap_or(0) as u32,
            kind_hint: cd_now
                .and_then(|c| val_str(c, "kindHint"))
                .unwrap_or_else(|| "note".to_owned()),
            magpie_gob: it.has_gob,
            magpie_distilled: has_mp_dist,
            distilled_path: if has_dist {
                it.distill_gz.display().to_string()
            } else {
                String::new()
            },
            subagent_meta: eff_sub_meta,
        });
    }

    let roots_cnt = rows.iter().filter(|r| r.role == "root").count();
    let sub_cnt = rows.len() - roots_cnt;
    let stats = AgentStats {
        agent: ctx.agent_name.to_owned(),
        logical_bytes: tot_st.logical,
        physical_bytes: tot_st.physical,
        files: tot_st.files,
        compressed_files: tot_st.compressed_files,
        sessions: rows.len(),
        roots: roots_cnt,
        subagents: sub_cnt,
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
    };
    (rows, stats)
}
