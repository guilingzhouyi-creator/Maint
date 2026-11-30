use crate::charts::{round_n, val_f64, val_str};
use crate::sessions_antigravity::{
    cached_dir_stats, dir_stats_full, mb_f, sha256_hex_str, stat_file_ntfs, AgentCandidates,
    AgentStats, SessionIndexRow, STATIC_ASSET_DIRS,
};
use crate::sessions_core::{
    compact_dialogue_turns, extract_engineering_artifacts, infer_workspace_from_texts,
    parse_ts_flex, redact_secret_text, sha1_hex, strip_boilerplate, summarize_tool_call,
    write_distilled_gz, DistilledDigest, DistilledTokens, RawTurn, DISTILL_SCHEMA_VERSION,
};
use crate::usage_ledger::{now_unix_secs, LedgerSessionTokens};
use chrono::{DateTime, Utc};
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use ruzstd::decoding::StreamingDecoder;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

fn decompress_zst_utf8_lines(path: &Path) -> Vec<String> {
    let Ok(f) = File::open(path) else {
        return Vec::new();
    };
    let Ok(mut dec) = StreamingDecoder::new(f) else {
        return Vec::new();
    };
    let mut raw = Vec::new();
    if dec.read_to_end(&mut raw).is_err() {
        return Vec::new();
    }
    String::from_utf8_lossy(&raw)
        .lines()
        .map(ToOwned::to_owned)
        .collect()
}

fn read_utf8_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(ToOwned::to_owned)
        .collect()
}

fn extract_content_text(v: Option<&Value>) -> String {
    let Some(val) = v else {
        return String::new();
    };
    match val {
        Value::String(s) => s.clone(),
        Value::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr {
                if let Some(s) = item.as_str() {
                    parts.push(s.to_owned());
                } else if item.is_object() {
                    let t = val_str(item, "text")
                        .or_else(|| val_str(item, "content"))
                        .or_else(|| val_str(item, "output"))
                        .unwrap_or_default();
                    if !t.is_empty() {
                        parts.push(t);
                    }
                }
            }
            parts.join("\n")
        }
        Value::Object(_) => val_str(val, "text")
            .or_else(|| val_str(val, "content"))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn sql_val_to_f64(v: &rusqlite::types::Value) -> f64 {
    match v {
        rusqlite::types::Value::Integer(i) => parse_ts_flex(Some(&Value::Number((*i).into()))),
        rusqlite::types::Value::Real(f) => {
            if *f > 1e12 {
                f / 1000.0
            } else {
                *f
            }
        }
        rusqlite::types::Value::Text(s) => parse_ts_flex(Some(&Value::String(s.clone()))),
        _ => 0.0,
    }
}

fn safe_session_filename(sid: &str) -> String {
    sid.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn extract_uuid_from_filename(name: &str) -> Option<String> {
    static RX: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    let rx = RX.get_or_init(|| {
        Regex::new(r"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:\.jsonl(?:\.zst)?)?$")
            .expect("static regex")
    });
    rx.captures(name)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_ascii_lowercase())
}

#[derive(Clone, Default)]
struct CodexStateMeta {
    cwd: String,
    title: String,
    ts: f64,
    tokens: i64,
    archived: bool,
    pinned: bool,
    first_msg: String,
}

#[derive(Clone, Default)]
struct CodexThreadItems {
    u: Vec<String>,
    a: Vec<String>,
    c: Vec<String>,
    paths: Vec<String>,
    steps: usize,
}

pub struct CodexCollectCtx<'a> {
    pub agent_name: &'a str,
    pub base_dir: &'a Path,
    pub mode: &'a str,
    pub hot_days: i64,
    pub comp_days: i64,
    pub gob_stems: &'a HashSet<String>,
    pub distilled_root: &'a Path,
    pub db_cache: &'a mut HashMap<String, Value>,
    pub ledger_sess_map: &'a HashMap<String, LedgerSessionTokens>,
}

/// Collector for `codex` (~/.codex) and `codex-vscode` (~/.codex-vscode) supporting `.jsonl.zst`.
pub fn collect_codex_family(ctx: &mut CodexCollectCtx<'_>) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let mut rows = Vec::new();
    let mut compact_paths = Vec::new();
    let mut compact_logical = 0u64;
    let (mut gob_matched, mut distilled_cnt, mut newly_distilled) = (0usize, 0usize, 0usize);

    let tot_st = dir_stats_full(ctx.base_dir, false);
    for db_name in ["thread_history_1.sqlite", "logs_2.sqlite"] {
        let p = ctx.base_dir.join(db_name);
        if p.is_file() {
            let (l, _, c, mt) = stat_file_ntfs(&p);
            if l >= 1_048_576 && !c && ((now_ts - mt) / 86_400.0) >= ctx.comp_days as f64 {
                compact_paths.push(p.display().to_string());
                compact_logical += l;
            }
        }
    }

    let mut state_meta: HashMap<String, CodexStateMeta> = HashMap::new();
    let s5 = ctx.base_dir.join("state_5.sqlite");
    if s5.is_file() {
        if let Ok(con) = Connection::open_with_flags(
            &s5,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            let _ = con.busy_timeout(std::time::Duration::from_millis(600));
            if let Ok(mut st) = con.prepare(
                "SELECT id, cwd, title, updated_at, tokens_used, archived, is_pinned, first_user_message FROM threads",
            ) {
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
                    ))
                }) {
                    for (tid, cwd, title, upd, tok, arch, pin, fmsg) in iter.flatten() {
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
        if let Ok(con) = Connection::open_with_flags(
            &th,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            let _ = con.busy_timeout(std::time::Duration::from_millis(800));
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
        let has_gob = ctx
            .gob_stems
            .contains(&sha256_hex_str(&sf.display().to_string()));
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
        if let Ok(con) = Connection::open_with_flags(
            &th,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            let _ = con.busy_timeout(std::time::Duration::from_millis(800));
            for batch in need_th_ids.chunks(400) {
                let ph = vec!["?"; batch.len()].join(",");
                let q = format!(
                    "SELECT lower(thread_id), item_type, item_json FROM thread_items WHERE lower(thread_id) IN ({ph}) ORDER BY rollout_ordinal"
                );
                if let Ok(mut st) = con.prepare(&q) {
                    let params: Vec<&dyn rusqlite::ToSql> =
                        batch.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
                    if let Ok(iter) = st.query_map(params.as_slice(), |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                        ))
                    }) {
                        for (t_s, itype, ijson) in iter.flatten() {
                            let ent = th_items.entry(t_s).or_default();
                            ent.steps += 1;
                            let obj: Value = ijson
                                .as_deref()
                                .and_then(|s| serde_json::from_str(s).ok())
                                .unwrap_or(Value::Null);
                            match itype.as_str() {
                                "userMessage" => {
                                    let txt = strip_boilerplate(&extract_content_text(
                                        obj.get("content"),
                                    ));
                                    if !txt.is_empty() {
                                        ent.u.push(redact_secret_text(&txt, 450, true));
                                    }
                                }
                                "agentMessage" => {
                                    let raw_a = val_str(&obj, "text").unwrap_or_else(|| {
                                        extract_content_text(obj.get("content"))
                                    });
                                    let txt = strip_boilerplate(&raw_a);
                                    if !txt.is_empty() {
                                        ent.a.push(txt);
                                    }
                                }
                                "commandExecution" => {
                                    if let Some(cmd) = val_str(&obj, "command") {
                                        if !cmd.is_empty() && ent.c.len() < 15 {
                                            ent.c.push(cmd);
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
        let thi = th_items.remove(&it.sid).unwrap_or_default();
        let steps_eff = if thi.steps > 0 {
            thi.steps
        } else {
            it.th_steps
        };
        let led_tok = ctx.ledger_sess_map.get(&it.sid);

        let tok_ck = format!("ctok:{}:{}", ctx.agent_name, it.sid);
        let mt_round = round_n(it.mt, 2);
        let mut raw_jsonl_lines: Option<Vec<String>> = None;
        let (tok_in, tok_out, tok_cache, reqs_eff) = match ctx.db_cache.get(&tok_ck) {
            Some(c)
                if c.get("size").and_then(Value::as_u64) == Some(it.l)
                    && val_f64(c, "mtimeSec") == Some(mt_round) =>
            {
                (
                    c.get("in").and_then(Value::as_i64).unwrap_or(0),
                    c.get("out").and_then(Value::as_i64).unwrap_or(0),
                    c.get("cache").and_then(Value::as_i64).unwrap_or(0),
                    c.get("reqs").and_then(Value::as_i64).unwrap_or(0),
                )
            }
            _ => {
                let is_zst = it
                    .sf
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.ends_with(".jsonl.zst"));
                let lines = if is_zst {
                    decompress_zst_utf8_lines(&it.sf)
                } else {
                    read_utf8_lines(&it.sf)
                };
                let (mut t_in, mut t_out, mut t_cache, mut reqs) = (0i64, 0i64, 0i64, 0i64);
                for ln in &lines {
                    if !ln.contains("\"token_count\"") && !ln.contains("\"assistant\"") {
                        continue;
                    }
                    let Ok(rec) = serde_json::from_str::<Value>(ln) else {
                        continue;
                    };
                    let rt = val_str(&rec, "type").unwrap_or_default();
                    let Some(pl) = rec.get("payload") else {
                        continue;
                    };
                    if rt == "response_item"
                        && val_str(pl, "type").as_deref() == Some("message")
                        && val_str(pl, "role").as_deref() == Some("assistant")
                    {
                        reqs += 1;
                    } else if rt == "event_msg"
                        && val_str(pl, "type").as_deref() == Some("token_count")
                    {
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
                    }
                }
                raw_jsonl_lines = Some(lines);
                ctx.db_cache.insert(
                    tok_ck,
                    json!({
                        "size": it.l, "mtimeSec": mt_round,
                        "in": t_in, "out": t_out, "cache": t_cache, "reqs": reqs
                    }),
                );
                (t_in, t_out, t_cache, reqs)
            }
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

        let ws_can: String;
        if it.need_extract {
            let mut u_msgs = thi.u.clone();
            let mut a_msgs = thi.a.clone();
            let mut cmds = thi.c.clone();
            let raw_p = thi.paths.clone();
            let mut exp_cwds = if it.sm.cwd.is_empty() {
                Vec::new()
            } else {
                vec![it.sm.cwd.clone()]
            };
            let mut steps_n = steps_eff;
            let mut raw_turns: Vec<RawTurn> = u_msgs
                .iter()
                .map(|um| RawTurn {
                    role: "user".to_owned(),
                    text: um.clone(),
                    ..Default::default()
                })
                .collect();
            for am in &a_msgs {
                raw_turns.push(RawTurn {
                    role: "agent".to_owned(),
                    text: am.clone(),
                    ..Default::default()
                });
            }
            if raw_turns.is_empty() {
                let raw_lines = match raw_jsonl_lines {
                    Some(l) => l,
                    None => {
                        let is_zst = it
                            .sf
                            .file_name()
                            .and_then(|s| s.to_str())
                            .is_some_and(|n| n.ends_with(".jsonl.zst"));
                        if is_zst {
                            decompress_zst_utf8_lines(&it.sf)
                        } else {
                            read_utf8_lines(&it.sf)
                        }
                    }
                };
                for ln in raw_lines {
                    if ln.trim().is_empty() {
                        continue;
                    }
                    steps_n += 1;
                    let Ok(rec) = serde_json::from_str::<Value>(&ln) else {
                        continue;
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
                                continue;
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
                }
            }
            let mut txts = u_msgs.clone();
            let a_t = a_msgs.len().saturating_sub(6);
            txts.extend(a_msgs[a_t..].iter().cloned());
            txts.extend(cmds.iter().cloned());
            let (ws_inferred, rp_extra) = infer_workspace_from_texts(&txts, &exp_cwds);
            let mut merged_paths = raw_p;
            merged_paths.extend(rp_extra);
            let art = extract_engineering_artifacts(
                &u_msgs,
                &a_msgs,
                &cmds,
                &merged_paths,
                &ws_inferred,
                &it.sm.title,
                &[],
            );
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
                role: "root".to_owned(),
                parent_id: String::new(),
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
            };
            if write_distilled_gz(&digest, &it.distill_gz).is_ok() {
                ctx.db_cache.insert(
                    it.ck.clone(),
                    json!({
                        "ver": DISTILL_SCHEMA_VERSION,
                        "effTs": round_n(it.eff_ts, 1),
                        "signalScore": art.signal_score,
                        "kindHint": art.kind_hint,
                        "workspace": ws_inferred,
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
            ws_can = infer_workspace_from_texts(&thi.c, &exp).0;
        }

        let has_dist = it.distill_gz.is_file();
        if has_dist {
            distilled_cnt += 1;
        }
        let cd_now = ctx.db_cache.get(&it.ck);
        let title_row = if !it.sm.title.is_empty() {
            it.sm.title.as_str()
        } else {
            it.sm.first_msg.as_str()
        };
        rows.push(SessionIndexRow {
            agent: ctx.agent_name.to_owned(),
            id: it.sid,
            role: "root".to_owned(),
            parent_id: String::new(),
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
            magpie_distilled: false,
            distilled_path: if has_dist {
                it.distill_gz.display().to_string()
            } else {
                String::new()
            },
        });
    }

    let stats = AgentStats {
        agent: ctx.agent_name.to_owned(),
        logical_bytes: tot_st.logical,
        physical_bytes: tot_st.physical,
        files: tot_st.files,
        compressed_files: tot_st.compressed_files,
        sessions: rows.len(),
        roots: rows.len(),
        subagents: 0,
        distilled: distilled_cnt,
        newly_distilled,
        magpie_gob_matched: gob_matched,
        exec_meta_bytes: 0,
        candidates: AgentCandidates {
            compact_paths,
            compact_logical,
            ..Default::default()
        },
    };
    (rows, stats)
}

pub struct SqliteAgentCtx<'a> {
    pub agent_name: &'a str,
    pub base_dir: &'a Path,
    pub db_rel: &'a str,
    pub extra_cache_dirs: &'a [PathBuf],
    pub rollout_dir: Option<&'a Path>,
    pub mode: &'a str,
    pub hot_days: i64,
    pub comp_days: i64,
    pub distilled_root: &'a Path,
    pub db_cache: &'a mut HashMap<String, Value>,
    pub ledger_sess_map: &'a HashMap<String, LedgerSessionTokens>,
}

/// Collector for `opencode` and `zcode` SQLite + Electron caches.
pub fn collect_sqlite_opencode_or_zcode(
    ctx: &mut SqliteAgentCtx<'_>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let mut rows = Vec::new();
    let mut cands = AgentCandidates::default();
    let (mut distilled_cnt, mut newly_distilled) = (0usize, 0usize);

    let mut tot_st = dir_stats_full(ctx.base_dir, false);
    for cd in ctx.extra_cache_dirs {
        if cd.is_dir() {
            let cst = dir_stats_full(cd, false);
            tot_st.logical += cst.logical;
            tot_st.physical += cst.physical;
            tot_st.files += cst.files;
            tot_st.compressed_files += cst.compressed_files;
            if ctx.agent_name == "zcode" {
                let mut stack = vec![cd.clone()];
                while let Some(cur) = stack.pop() {
                    let Ok(rd) = std::fs::read_dir(&cur) else {
                        continue;
                    };
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if !p.is_dir() {
                            continue;
                        }
                        let nm = ent.file_name().to_string_lossy().into_owned();
                        if matches!(
                            nm.as_str(),
                            "Cache" | "Code Cache" | "GPUCache" | "GrShaderCache"
                        ) {
                            let hs = dir_stats_full(&p, false);
                            if hs.physical > 1_048_576 {
                                cands.zcode_cache_dirs.push(p.display().to_string());
                                cands.zcode_cache_bytes += hs.physical;
                            }
                        } else {
                            stack.push(p);
                        }
                    }
                }
            }
        }
    }

    let db_path = ctx.base_dir.join(ctx.db_rel);
    if db_path.is_file() {
        let (dl, dphy, dc, dmt) = stat_file_ntfs(&db_path);
        if !dc && dl >= 524_288 && ((now_ts - dmt) / 86_400.0) >= ctx.comp_days as f64 {
            cands.compact_paths.push(db_path.display().to_string());
            cands.compact_logical += dl;
        }
        if let Ok(con) = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            let _ = con.busy_timeout(std::time::Duration::from_millis(800));
            let mut cols: HashSet<String> = HashSet::new();
            if let Ok(mut st) = con.prepare("PRAGMA table_info('session')") {
                if let Ok(iter) = st.query_map([], |r| r.get::<_, String>(1)) {
                    for c in iter.flatten() {
                        cols.insert(c);
                    }
                }
            }
            let sel = format!(
                "SELECT id, {}, {}, {}, {}, {}, {}, {} FROM session",
                if cols.contains("directory") {
                    "directory"
                } else {
                    "''"
                },
                if cols.contains("title") {
                    "title"
                } else {
                    "''"
                },
                if cols.contains("parent_id") {
                    "parent_id"
                } else {
                    "''"
                },
                if cols.contains("time_updated") {
                    "time_updated"
                } else {
                    "0"
                },
                if cols.contains("tokens_input") {
                    "tokens_input"
                } else {
                    "0"
                },
                if cols.contains("tokens_output") {
                    "tokens_output"
                } else {
                    "0"
                },
                if cols.contains("time_archived") {
                    "time_archived"
                } else {
                    "NULL"
                },
            );
            type SRow = (
                String,
                Option<String>,
                Option<String>,
                Option<String>,
                rusqlite::types::Value,
                Option<i64>,
                Option<i64>,
                rusqlite::types::Value,
            );
            let mut sess_rows: Vec<SRow> = Vec::new();
            if let Ok(mut st) = con.prepare(&sel) {
                if let Ok(iter) = st.query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                }) {
                    sess_rows.extend(iter.flatten());
                }
            }
            let div = sess_rows.len().max(1) as u64;
            let avg_db_per_sess = dl / div;
            let avg_phy_per_sess = dphy / div;

            for (sid_s, dir_opt, title_opt, pid_opt, t_upd, t_in, t_out, t_arch) in sess_rows {
                let ts_up = sql_val_to_f64(&t_upd);
                let eff_ts = if ts_up > 0.0 { ts_up } else { dmt };
                let age_days = ((now_ts - eff_ts) / 86_400.0).max(0.0);
                let pid = pid_opt.unwrap_or_default();
                let is_sub = !pid.is_empty() || sid_s.to_ascii_lowercase().contains("subagent");
                let is_hot = age_days <= ctx.hot_days as f64;
                let month_tag = DateTime::<Utc>::from_timestamp(eff_ts as i64, 0)
                    .unwrap_or_else(Utc::now)
                    .format("%Y-%m")
                    .to_string();
                let distill_gz = ctx
                    .distilled_root
                    .join(ctx.agent_name)
                    .join(&month_tag)
                    .join(format!("{}.json.gz", safe_session_filename(&sid_s)));
                let ck = format!("dist2:{}:{sid_s}", ctx.agent_name);
                let cd_entry = ctx.db_cache.get(&ck).cloned();
                let led_tok = ctx.ledger_sess_map.get(&sid_s.to_ascii_lowercase());
                let eff_in = t_in
                    .filter(|&v| v > 0)
                    .unwrap_or_else(|| led_tok.map_or(0, |t| t.in_tokens));
                let eff_out = t_out
                    .filter(|&v| v > 0)
                    .unwrap_or_else(|| led_tok.map_or(0, |t| t.out_tokens));
                let eff_cache = led_tok.map_or(0, |t| t.cache_read_tokens);
                let eff_reqs = led_tok.map_or(0, |t| t.requests);

                let eff_r = round_n(eff_ts, 1);
                let need_extract = ctx.mode == "distill"
                    && !is_hot
                    && (!distill_gz.is_file()
                        || cd_entry.as_ref().is_none_or(|c| {
                            c.get("ver").and_then(Value::as_u64)
                                != Some(u64::from(DISTILL_SCHEMA_VERSION))
                                || val_f64(c, "effTs") != Some(eff_r)
                        }));
                let title_str = title_opt.unwrap_or_default();
                let dir_str = dir_opt.unwrap_or_default();

                let ws_can = if need_extract {
                    let mut u_msgs = Vec::new();
                    let mut a_msgs = Vec::new();
                    let mut cmds = Vec::new();
                    let mut raw_turns: Vec<RawTurn> = Vec::new();
                    let mut msg_roles: HashMap<String, String> = HashMap::new();
                    if let Ok(mut ms) = con.prepare(
                        "SELECT id, data FROM message WHERE session_id = ?1 ORDER BY time_created",
                    ) {
                        if let Ok(miter) = ms.query_map([&sid_s], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                        }) {
                            for (mid, mdata) in miter.flatten() {
                                if let Some(mo) = mdata
                                    .as_deref()
                                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                                {
                                    msg_roles.insert(mid, val_str(&mo, "role").unwrap_or_default());
                                }
                            }
                        }
                    }
                    if let Ok(mut ps) = con.prepare(
                        "SELECT message_id, data FROM part WHERE session_id = ?1 ORDER BY time_created",
                    ) {
                        if let Ok(piter) = ps.query_map([&sid_s], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                        }) {
                            for (mid, pdata) in piter.flatten() {
                                let Some(po) = pdata
                                    .as_deref()
                                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                                else {
                                    continue;
                                };
                                let pt = val_str(&po, "type").unwrap_or_default();
                                let role = msg_roles.get(&mid).map(String::as_str).unwrap_or("");
                                if pt == "text" {
                                    if let Some(raw_t) = val_str(&po, "text") {
                                        let txt = strip_boilerplate(&raw_t);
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
                                    let st_obj = po.get("state").unwrap_or(&Value::Null);
                                    let tname = val_str(&po, "tool").unwrap_or_default();
                                    let tsum = summarize_tool_call(
                                        &tname,
                                        st_obj.get("input"),
                                        &val_str(st_obj, "status").unwrap_or_default(),
                                        &val_str(st_obj, "error").unwrap_or_default(),
                                    );
                                    if cmds.len() < 20 {
                                        let inp_s = st_obj
                                            .get("input")
                                            .map(|v| v.to_string())
                                            .unwrap_or_default();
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
                    }

                    let mut txts = u_msgs.clone();
                    let a_t = a_msgs.len().saturating_sub(6);
                    txts.extend(a_msgs[a_t..].iter().cloned());
                    txts.extend(cmds.iter().cloned());
                    let exp = if dir_str.is_empty() {
                        Vec::new()
                    } else {
                        vec![dir_str.clone()]
                    };
                    let (ws_inf, rp_extra) = infer_workspace_from_texts(&txts, &exp);
                    let art = extract_engineering_artifacts(
                        &u_msgs,
                        &a_msgs,
                        &cmds,
                        &rp_extra,
                        &ws_inf,
                        &title_str,
                        &[],
                    );
                    let m_len = msg_roles.len();
                    let digest = DistilledDigest {
                        schema: DISTILL_SCHEMA_VERSION,
                        agent: ctx.agent_name.to_owned(),
                        id: sid_s.clone(),
                        title: redact_secret_text(&title_str, 160, true),
                        role: if is_sub { "subagent" } else { "root" }.to_owned(),
                        parent_id: pid.clone(),
                        workspace: ws_inf.clone(),
                        last_modified_ts: eff_ts,
                        step_count: m_len,
                        transcript_lines: m_len,
                        requests: if eff_reqs > 0 { eff_reqs } else { m_len as i64 },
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
                    };
                    if write_distilled_gz(&digest, &distill_gz).is_ok() {
                        ctx.db_cache.insert(
                            ck.clone(),
                            json!({
                                "ver": DISTILL_SCHEMA_VERSION,
                                "effTs": eff_r,
                                "signalScore": art.signal_score,
                                "kindHint": art.kind_hint,
                                "workspace": ws_inf,
                            }),
                        );
                        newly_distilled += 1;
                    }
                    ws_inf
                } else if let Some(ref c) = cd_entry {
                    val_str(c, "workspace").unwrap_or_else(|| "(no-workspace)".to_owned())
                } else {
                    let exp = if dir_str.is_empty() {
                        Vec::new()
                    } else {
                        vec![dir_str.clone()]
                    };
                    infer_workspace_from_texts(&[], &exp).0
                };

                let has_dist = distill_gz.is_file();
                if has_dist {
                    distilled_cnt += 1;
                }
                let cd_now = ctx.db_cache.get(&ck);
                let is_archived = !matches!(t_arch, rusqlite::types::Value::Null);
                rows.push(SessionIndexRow {
                    agent: ctx.agent_name.to_owned(),
                    id: sid_s,
                    role: if is_sub { "subagent" } else { "root" }.to_owned(),
                    parent_id: pid,
                    archived: is_archived,
                    pinned: false,
                    hot: is_hot,
                    age_days: round_n(age_days, 1),
                    last_modified_ts: eff_ts,
                    workspace: if ws_can.is_empty() {
                        "(no-workspace)".to_owned()
                    } else {
                        ws_can
                    },
                    title: redact_secret_text(&title_str, 140, true),
                    steps: 0,
                    requests: eff_reqs,
                    logical_mb: mb_f(avg_db_per_sess),
                    physical_mb: mb_f(avg_phy_per_sess),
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
                    magpie_gob: false,
                    magpie_distilled: false,
                    distilled_path: if has_dist {
                        distill_gz.display().to_string()
                    } else {
                        String::new()
                    },
                });
            }
        }
    }

    if let Some(rd_dir) = ctx.rollout_dir {
        if let Ok(rd) = std::fs::read_dir(rd_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                let nm = ent.file_name().to_string_lossy().into_owned();
                if p.is_file() && nm.starts_with("model-io-") && nm.ends_with(".jsonl") {
                    let (rl, rp, rc, rmt) = stat_file_ntfs(&p);
                    let age_r = (now_ts - rmt) / 86_400.0;
                    if age_r >= 14.0 {
                        cands.zcode_rollout_files.push(p.display().to_string());
                        cands.zcode_rollout_bytes += rp;
                    } else if age_r >= ctx.comp_days as f64 && !rc && rl >= 262_144 {
                        cands.compact_paths.push(p.display().to_string());
                        cands.compact_logical += rl;
                    }
                }
            }
        }
    }

    let roots = rows.iter().filter(|r| r.role == "root").count();
    let subagents = rows.len() - roots;
    let stats = AgentStats {
        agent: ctx.agent_name.to_owned(),
        logical_bytes: tot_st.logical,
        physical_bytes: tot_st.physical,
        files: tot_st.files,
        compressed_files: tot_st.compressed_files,
        sessions: rows.len(),
        roots,
        subagents,
        distilled: distilled_cnt,
        newly_distilled,
        magpie_gob_matched: 0,
        exec_meta_bytes: 0,
        candidates: cands,
    };
    (rows, stats)
}

/// Collector for `workbuddy` (~/.workbuddy) and `dsh` (~/.dsh `.jsonl.zstd`).
pub fn collect_workbuddy_or_dsh(
    ctx: &mut CodexCollectCtx<'_>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let mut rows = Vec::new();
    let mut compact_paths = Vec::new();
    let mut compact_logical = 0u64;
    let (mut gob_matched, mut distilled_cnt, mut newly_distilled) = (0usize, 0usize, 0usize);

    let mut wb_dbs: Vec<PathBuf> = Vec::new();
    let mut file_entries: Vec<(PathBuf, u64, u64, bool, f64)> = Vec::new();
    let (mut tot_l, mut tot_p, mut tot_f, mut tot_c) = (0u64, 0u64, 0u64, 0u64);

    if ctx.base_dir.is_dir() {
        let proj_prefix =
            format!("{}\\", ctx.base_dir.join("projects").display()).to_ascii_lowercase();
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
                    if ctx.agent_name == "workbuddy" {
                        if en_low == "workbuddy.db" {
                            wb_dbs.push(p);
                        } else if ep_low.starts_with(&proj_prefix) && en_low.ends_with(".jsonl") {
                            file_entries.push((p, l, p_sz, is_c, mt));
                        } else if ep_low.starts_with(&fh_prefix)
                            && l >= 262_144
                            && !is_c
                            && ((now_ts - mt) / 86_400.0) >= ctx.comp_days as f64
                        {
                            compact_paths.push(p.display().to_string());
                            compact_logical += l;
                        }
                    } else if ep_low.starts_with(&dsh_prefix) && en_low.ends_with(".jsonl.zstd") {
                        file_entries.push((p, l, p_sz, is_c, mt));
                    }
                }
            }
        }
    }

    let mut wb_meta: HashMap<String, (String, String, f64)> = HashMap::new();
    if ctx.agent_name == "workbuddy" {
        for wdb in wb_dbs {
            if let Ok(con) = Connection::open_with_flags(
                &wdb,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) {
                let _ = con.busy_timeout(std::time::Duration::from_millis(500));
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
        let has_gob = ctx
            .gob_stems
            .contains(&sha256_hex_str(&sf.display().to_string()));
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
        let eff_ts = if sm_ts > 0.0 { sm_ts } else { mt };
        let month_tag = DateTime::<Utc>::from_timestamp(eff_ts as i64, 0)
            .unwrap_or_else(Utc::now)
            .format("%Y-%m")
            .to_string();
        let distill_gz = ctx
            .distilled_root
            .join(ctx.agent_name)
            .join(&month_tag)
            .join(format!("{}.json.gz", safe_session_filename(&sid)));
        let ck = format!("dist2:{}:{sid}", ctx.agent_name);
        let cd = ctx.db_cache.get(&ck).cloned();

        let led_tok = ctx.ledger_sess_map.get(&sid);
        let eff_in = led_tok.map_or(0, |t| t.in_tokens);
        let eff_out = led_tok.map_or(0, |t| t.out_tokens);
        let eff_cache = led_tok.map_or(0, |t| t.cache_read_tokens);
        let eff_reqs = led_tok.map_or(0, |t| t.requests);

        let eff_r = round_n(eff_ts, 1);
        let need_extract = ctx.mode == "distill"
            && !is_hot
            && (!distill_gz.is_file()
                || cd.as_ref().is_none_or(|c| {
                    c.get("ver").and_then(Value::as_u64) != Some(u64::from(DISTILL_SCHEMA_VERSION))
                        || val_f64(c, "effTs") != Some(eff_r)
                }));

        let ws_can = if need_extract {
            let raw_lines = if fname.ends_with(".zstd") {
                decompress_zst_utf8_lines(&sf)
            } else {
                read_utf8_lines(&sf)
            };
            let (mut u_msgs, mut a_msgs, mut cmds) = (Vec::new(), Vec::new(), Vec::new());
            let mut raw_turns: Vec<RawTurn> = Vec::new();
            let mut exp_cwds = if sm_cwd.is_empty() {
                Vec::new()
            } else {
                vec![sm_cwd.clone()]
            };
            let mut title_found = sm_title.clone();
            let mut steps_n = 0usize;
            let mut parent_id = String::new();
            for ln in raw_lines {
                if ln.trim().is_empty() {
                    continue;
                }
                steps_n += 1;
                let Ok(rec) = serde_json::from_str::<Value>(&ln) else {
                    continue;
                };
                let rt = val_str(&rec, "type").unwrap_or_default();
                if ctx.agent_name == "workbuddy" {
                    if rt == "ai-title" {
                        if let Some(at) = val_str(&rec, "aiTitle") {
                            if !at.is_empty() {
                                title_found = at;
                            }
                        }
                        if let Some(c) = val_str(&rec, "cwd") {
                            if !c.is_empty() {
                                exp_cwds.push(c);
                            }
                        }
                    } else if rt == "message" {
                        let role = val_str(&rec, "role").unwrap_or_default();
                        let txt = strip_boilerplate(&extract_content_text(rec.get("content")));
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
                    } else if rt == "function_call" {
                        let nm = val_str(&rec, "name").unwrap_or_default();
                        let arg_s = val_str(&rec, "arguments").unwrap_or_default();
                        if cmds.len() < 20 {
                            let tail: String = arg_s.chars().take(180).collect();
                            cmds.push(format!("{nm} {tail}"));
                        }
                        let tsum = summarize_tool_call(&nm, Some(&Value::String(arg_s)), "", "");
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
                } else if rt == "session" {
                    if let Some(c) = val_str(&rec, "cwd") {
                        if !c.is_empty() {
                            exp_cwds.push(c);
                        }
                    }
                    if let Some(ps) = val_str(&rec, "parentSession") {
                        if !ps.is_empty() {
                            parent_id = ps;
                            is_sub = true;
                        }
                    }
                } else if rt == "session/title" {
                    if let Some(t) = rec.get("data").and_then(|d| val_str(d, "title")) {
                        if !t.is_empty() {
                            title_found = t;
                        }
                    }
                } else if matches!(rt.as_str(), "user/message" | "assistant/message") {
                    let msg = rec
                        .get("message")
                        .or_else(|| rec.get("data"))
                        .unwrap_or(&Value::Null);
                    let txt = strip_boilerplate(&extract_content_text(
                        msg.get("content").or_else(|| msg.get("text")),
                    ));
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
                } else if rt == "tool/call" {
                    let d = rec.get("data").unwrap_or(&Value::Null);
                    let nm = val_str(d, "name").unwrap_or_default();
                    let arg_v = d.get("arguments");
                    if cmds.len() < 20 {
                        let a_s = arg_v.map(|v| v.to_string()).unwrap_or_default();
                        let tail: String = a_s.chars().take(180).collect();
                        cmds.push(format!("{nm} {tail}"));
                    }
                    let tsum = summarize_tool_call(&nm, arg_v, "", "");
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
            let mut txts = u_msgs.clone();
            let a_t = a_msgs.len().saturating_sub(6);
            txts.extend(a_msgs[a_t..].iter().cloned());
            txts.extend(cmds.iter().cloned());
            let (ws_inf, rp_extra) = infer_workspace_from_texts(&txts, &exp_cwds);
            let art = extract_engineering_artifacts(
                &u_msgs,
                &a_msgs,
                &cmds,
                &rp_extra,
                &ws_inf,
                &title_found,
                &[],
            );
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
            let digest = DistilledDigest {
                schema: DISTILL_SCHEMA_VERSION,
                agent: ctx.agent_name.to_owned(),
                id: sid.clone(),
                title: title_eff,
                role: if is_sub { "subagent" } else { "root" }.to_owned(),
                parent_id,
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
            };
            if write_distilled_gz(&digest, &distill_gz).is_ok() {
                ctx.db_cache.insert(
                    ck.clone(),
                    json!({
                        "ver": DISTILL_SCHEMA_VERSION,
                        "effTs": eff_r,
                        "signalScore": art.signal_score,
                        "kindHint": art.kind_hint,
                        "workspace": ws_inf,
                    }),
                );
                newly_distilled += 1;
            }
            ws_inf
        } else if let Some(ref c) = cd {
            val_str(c, "workspace").unwrap_or_else(|| "(no-workspace)".to_owned())
        } else {
            let exp = if sm_cwd.is_empty() {
                Vec::new()
            } else {
                vec![sm_cwd.clone()]
            };
            infer_workspace_from_texts(&[], &exp).0
        };

        let has_dist = distill_gz.is_file();
        if has_dist {
            distilled_cnt += 1;
        }
        let cd_now = ctx.db_cache.get(&ck);
        rows.push(SessionIndexRow {
            agent: ctx.agent_name.to_owned(),
            id: sid,
            role: if is_sub { "subagent" } else { "root" }.to_owned(),
            parent_id: String::new(),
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
            title: redact_secret_text(&sm_title, 140, true),
            steps: 0,
            requests: eff_reqs,
            logical_mb: mb_f(l),
            physical_mb: mb_f(p_sz),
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
            magpie_gob: has_gob,
            magpie_distilled: false,
            distilled_path: if has_dist {
                distill_gz.display().to_string()
            } else {
                String::new()
            },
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
                ..Default::default()
            },
        },
    )
}

/// Lightweight auxiliary store collector (`pi`, `copilot-cli`, `claude`, `cc-switch`).
pub fn collect_misc_light_agent(
    agent_name: &str,
    base_dir: &Path,
    comp_days: i64,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let tot_st = dir_stats_full(base_dir, false);
    let mut compact_paths = Vec::new();
    let mut compact_logical = 0u64;
    if agent_name == "cc-switch" {
        let ccdb = base_dir.join("cc-switch.db");
        if ccdb.is_file() {
            let (l, _, c, mt) = stat_file_ntfs(&ccdb);
            if l >= 1_048_576 && !c && ((now_ts - mt) / 86_400.0) >= comp_days as f64 {
                compact_paths.push(ccdb.display().to_string());
                compact_logical += l;
            }
        }
    }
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
            magpie_gob: false,
            magpie_distilled: false,
            distilled_path: String::new(),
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
            magpie_gob_matched: 0,
            exec_meta_bytes: 0,
            candidates: AgentCandidates {
                compact_paths,
                compact_logical,
                ..Default::default()
            },
        },
    )
}
