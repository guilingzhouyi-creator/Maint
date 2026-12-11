use super::helpers::{safe_session_filename, sql_val_to_f64};
use crate::sessions_antigravity::{
    dir_stats_full, join_native_rel, magpie_gob_matches_sqlite_session, mb_f, stat_file_ntfs,
    AgentCandidates, AgentStats, SessionIndexRow,
};
use crate::sessions_catalog::{DbCacheEntry, DistillCacheEntry};
use crate::sessions_core::{
    compact_dialogue_turns, extract_engineering_artifacts, infer_workspace_from_texts_with,
    redact_secret_text, strip_boilerplate, summarize_tool_call, write_distilled_gz,
    DistilledDigest, DistilledTokens, ExtractArtifactsInput, RawTurn, WorkspaceNormCfg,
    DISTILL_SCHEMA_VERSION,
};
use crate::usage_ledger::{now_unix_secs, LedgerSessionTokens};
use chrono::{DateTime, Utc};
use maint_core::math::round_n;
use maint_core::FastHashMap;
use maint_win32::filesystem_ntfs::{
    walk_kernel_tree_with, DirVisitSink, KernelDirScanOpts, KernelEntryRef,
};
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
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

pub struct SqliteAgentCtx<'a> {
    pub agent_name: &'a str,
    pub base_dir: &'a Path,
    pub db_rel: &'a str,
    pub extra_cache_dirs: &'a [PathBuf],
    pub rollout_dir: Option<&'a Path>,
    pub mode: &'a str,
    pub hot_days: i64,
    pub comp_days: i64,
    pub noise_keywords: &'a [String],
    pub gob_stems: &'a HashSet<String>,
    pub mp_distill_ids: &'a HashSet<String>,
    pub distilled_root: &'a Path,
    pub db_cache: &'a mut FastHashMap<String, DbCacheEntry>,
    pub ledger_sess_map: &'a FastHashMap<String, LedgerSessionTokens>,
    pub workspace_norm: &'a WorkspaceNormCfg,
}

/// Collector for `opencode` and `zcode` SQLite + Electron caches.
pub fn collect_sqlite_opencode_or_zcode(
    ctx: &mut SqliteAgentCtx<'_>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let mut rows = Vec::new();
    let mut cands = AgentCandidates::default();
    let mut new_digests = Vec::new();
    let source_paths: HashMap<String, String> = HashMap::new();
    let (mut gob_matched, mut distilled_cnt, mut newly_distilled) = (0usize, 0usize, 0usize);

    let mut tot_st = dir_stats_full(ctx.base_dir, false);
    #[derive(Default)]
    struct CacheWalkLocal {
        logical: u64,
        physical: u64,
        files: u64,
        compressed: u64,
        cache_phys: FastHashMap<PathBuf, u64>,
    }
    type CacheWalkTotals = (u64, u64, u64, u64, FastHashMap<PathBuf, u64>);
    struct CacheWalkSink<'a> {
        root: &'a Path,
        totals: std::sync::Mutex<CacheWalkTotals>,
    }
    impl DirVisitSink for CacheWalkSink<'_> {
        type Local = CacheWalkLocal;
        fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
            local.logical += entry.logical_eof;
            local.physical += entry.physical_bytes;
            local.files += 1;
            local.compressed += u64::from((entry.attributes & 0x800) != 0);
            if let Ok(rel) = entry.parent_dir.strip_prefix(self.root) {
                let mut acc = self.root.to_path_buf();
                for comp in rel.components() {
                    if let Component::Normal(seg) = comp {
                        acc.push(seg);
                        if seg.to_str().is_some_and(|nm| {
                            matches!(nm, "Cache" | "Code Cache" | "GPUCache" | "GrShaderCache")
                        }) {
                            *local.cache_phys.entry(acc).or_insert(0) += entry.physical_bytes;
                            break;
                        }
                    }
                }
            }
        }
        fn merge(&self, locals: Vec<Self::Local>) {
            if let Ok(mut g) = self.totals.lock() {
                for l in locals {
                    g.0 += l.logical;
                    g.1 += l.physical;
                    g.2 += l.files;
                    g.3 += l.compressed;
                    for (k, v) in l.cache_phys {
                        *g.4.entry(k).or_insert(0) += v;
                    }
                }
            }
        }
    }
    for cd in ctx.extra_cache_dirs {
        if cd.is_dir() {
            let sink = CacheWalkSink {
                root: cd,
                totals: std::sync::Mutex::new((0, 0, 0, 0, FastHashMap::default())),
            };
            walk_kernel_tree_with(cd, KernelDirScanOpts::default(), 1, true, &sink);
            if let Ok((cl, cp, cf, cc, cache_dirs)) = sink.totals.into_inner() {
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
    }

    let db_path = join_native_rel(ctx.base_dir, ctx.db_rel);
    if db_path.is_file() {
        let (dl, dphy, dc, dmt) = stat_file_ntfs(&db_path);
        if !dc
            && dl >= 524_288
            && ((now_ts - dmt) / 86_400.0) >= ctx.comp_days as f64
            && !maint_win32::sqlite_has_active_sidecar(&db_path)
        {
            cands.compact_paths.push(db_path.display().to_string());
            cands.compact_logical += dl;
        }
        if let Ok(con) = crate::sessions_core::open_readonly_sqlite(&db_path, 800) {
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
                let cd_entry = ctx
                    .db_cache
                    .get(&ck)
                    .and_then(DbCacheEntry::as_distill)
                    .cloned();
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
                        || cd_entry
                            .as_ref()
                            .is_none_or(|c| c.ver != DISTILL_SCHEMA_VERSION || c.eff_ts != eff_r));
                let title_str = title_opt.unwrap_or_default();
                let dir_str = dir_opt.unwrap_or_default();

                let ws_can = if need_extract {
                    let mut u_msgs = Vec::new();
                    let mut a_msgs = Vec::new();
                    let mut cmds = Vec::new();
                    let mut raw_turns: Vec<RawTurn> = Vec::new();
                    let mut msg_roles: HashMap<String, String> = HashMap::new();
                    if let Ok(mut ms) = con.prepare_cached(
                        "SELECT id, data FROM message WHERE session_id = ?1 ORDER BY time_created",
                    ) {
                        if let Ok(miter) = ms.query_map([&sid_s], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                        }) {
                            for (mid, mdata) in miter.flatten() {
                                if let Some(mo) = mdata
                                    .as_deref()
                                    .and_then(|s| serde_json::from_str::<SqliteMsgRole<'_>>(s).ok())
                                {
                                    msg_roles
                                        .insert(mid, mo.role.as_deref().unwrap_or("").to_owned());
                                }
                            }
                        }
                    }
                    if let Ok(mut ps) = con.prepare_cached(
                        "SELECT message_id, data FROM part WHERE session_id = ?1 ORDER BY time_created",
                    ) {
                        if let Ok(piter) = ps.query_map([&sid_s], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                        }) {
                            for (mid, pdata) in piter.flatten() {
                                let Some(po) = pdata
                                    .as_deref()
                                    .and_then(|s| serde_json::from_str::<SqlitePartData<'_>>(s).ok())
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
                    let (ws_inf, rp_extra) =
                        infer_workspace_from_texts_with(&txts, &exp, ctx.workspace_norm);
                    let art = extract_engineering_artifacts(&ExtractArtifactsInput {
                        aliases: &ctx.workspace_norm.aliases,
                        user_msgs: &u_msgs,
                        assistant_msgs: &a_msgs,
                        commands: &cmds,
                        raw_paths: &rp_extra,
                        workspace: &ws_inf,
                        title: &title_str,
                        errors: &[],
                        noise_keywords: ctx.noise_keywords,
                    });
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
                        subagent_meta: None,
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
                                steps: Some(m_len),
                                title: None,
                            }),
                        );
                        newly_distilled += 1;
                    }
                    ws_inf
                } else if let Some(ref c) = cd_entry {
                    if c.workspace.is_empty() {
                        "(no-workspace)".to_owned()
                    } else {
                        c.workspace.clone()
                    }
                } else {
                    let exp = if dir_str.is_empty() {
                        Vec::new()
                    } else {
                        vec![dir_str.clone()]
                    };
                    infer_workspace_from_texts_with(&[], &exp, ctx.workspace_norm).0
                };

                let has_dist = distill_gz.is_file();
                if has_dist {
                    distilled_cnt += 1;
                }
                let cd_now = ctx.db_cache.get(&ck).and_then(DbCacheEntry::as_distill);
                let has_gob = magpie_gob_matches_sqlite_session(ctx.gob_stems, &db_path, &sid_s);
                if has_gob {
                    gob_matched += 1;
                }
                let has_mp_dist = ctx.mp_distill_ids.contains(&sid_s);
                let is_archived = !matches!(t_arch, rusqlite::types::Value::Null);
                let steps_val = cd_now.and_then(|c| c.steps).unwrap_or(0);
                // Shared multi-session SQLite DBs must never be registered as individually removable per-session paths.
                let _shared_db_ref = &db_path;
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
                    steps: steps_val,
                    requests: eff_reqs,
                    logical_mb: mb_f(avg_db_per_sess),
                    physical_mb: mb_f(avg_phy_per_sess),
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
                    subagent_meta: None,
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
        magpie_gob_matched: gob_matched,
        exec_meta_bytes: 0,
        candidates: cands,
        new_digests,
        source_paths,
    };
    (rows, stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sessions_antigravity::sha256_hex_str;

    #[test]
    fn sqlite_collector_matches_magpie_calls_v15_composite_key() {
        let Ok(td) = tempfile::tempdir() else { return };
        let base = td.path().join("zcode");
        let db_dir = base.join("cli").join("db");
        assert!(std::fs::create_dir_all(&db_dir).is_ok());
        let dbp = db_dir.join("db.sqlite");
        let Ok(con) = rusqlite::Connection::open(&dbp) else {
            return;
        };
        assert!(con
            .execute_batch(
                "CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT, title TEXT, parent_id TEXT, time_updated INTEGER, time_archived INTEGER);
                 INSERT INTO session VALUES ('ses_hit', 'R:/CODE/app', 'matched session', '', 1796000000000, NULL);
                 INSERT INTO session VALUES ('ses_miss', 'R:/CODE/app', 'unmatched session', '', 1796000000000, NULL);",
            )
            .is_ok());
        drop(con);

        let mut gob_stems = HashSet::new();
        gob_stems.insert(sha256_hex_str(&format!("{}#ses_hit", dbp.display())));
        let mut mp_ids = HashSet::new();
        mp_ids.insert("ses_hit".to_owned());

        let mut db_cache = FastHashMap::default();
        let ledger = FastHashMap::default();
        let ws_norm = WorkspaceNormCfg::default();
        let dist = td.path().join("distilled");
        let mut ctx = SqliteAgentCtx {
            agent_name: "zcode",
            base_dir: &base,
            db_rel: "cli/db/db.sqlite",
            extra_cache_dirs: &[],
            rollout_dir: None,
            mode: "audit",
            hot_days: 3,
            comp_days: 3,
            noise_keywords: &[],
            gob_stems: &gob_stems,
            mp_distill_ids: &mp_ids,
            distilled_root: &dist,
            db_cache: &mut db_cache,
            ledger_sess_map: &ledger,
            workspace_norm: &ws_norm,
        };

        let (rows, stats) = collect_sqlite_opencode_or_zcode(&mut ctx);
        assert_eq!(stats.sessions, 2);
        assert_eq!(stats.magpie_gob_matched, 1);
        let hit_row = rows.iter().find(|r| r.id == "ses_hit");
        let miss_row = rows.iter().find(|r| r.id == "ses_miss");
        assert!(hit_row.is_some_and(|r| r.magpie_gob && r.magpie_distilled));
        assert!(miss_row.is_some_and(|r| !r.magpie_gob && !r.magpie_distilled));
    }
}
