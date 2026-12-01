use super::brain::{agy_brain_walk, parse_agy_summaries, BrainWalkResult};
use super::protobuf_db::{
    cached_dir_stats, dir_stats_full, inspect_agy_db, is_uuid_name, mb_f, sha256_hex_str,
    stat_file_ntfs, AgentCandidates, AgentStats, AgyDbMetrics, SessionIndexRow, STATIC_ASSET_DIRS,
};
use crate::charts::{round_n, val_f64, val_str};
use crate::sessions_core::{
    compact_dialogue_turns, extract_engineering_artifacts, infer_workspace_from_texts_with,
    redact_secret_text, strip_boilerplate, strip_media_bloat, summarize_tool_call,
    write_distilled_gz, DistilledDigest, DistilledTokens, ExtractArtifactsInput, RawTurn,
    WorkspaceNormCfg, DISTILL_SCHEMA_VERSION,
};
use crate::usage_ledger::{now_unix_secs, LedgerSessionTokens};
use chrono::{DateTime, Utc};
use maint_core::config::GeminiGovCfg;
use rayon::prelude::*;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

pub struct AntigravityCollectCtx<'a> {
    pub agent_name: &'a str,
    pub base_dir: &'a Path,
    pub bin_dir: Option<&'a Path>,
    pub mode: &'a str,
    pub hot_days: i64,
    pub policy_cfg: &'a GeminiGovCfg,
    pub noise_keywords: &'a [String],
    pub gob_stems: &'a HashSet<String>,
    pub mp_distill_ids: &'a HashSet<String>,
    pub distilled_root: &'a Path,
    pub db_cache: &'a mut HashMap<String, Value>,
    pub active_conv: &'a str,
    pub ledger_sess_map: &'a HashMap<String, LedgerSessionTokens>,
    pub workspace_norm: &'a WorkspaceNormCfg,
}

/// Parallel NTFS + SQLite collector & Dialogue-V3 distiller for Antigravity / IDE / CLI stores.
pub fn collect_antigravity_family(
    ctx: &mut AntigravityCollectCtx<'_>,
) -> (Vec<SessionIndexRow>, AgentStats) {
    let now_ts = now_unix_secs();
    let cfg = ctx.policy_cfg;
    let tf_days = if cfg.transcript_full_prune_days > 0 {
        cfg.transcript_full_prune_days as f64
    } else {
        7.0
    };
    let chunks_days = if cfg.logs_chunks_prune_days > 0 {
        cfg.logs_chunks_prune_days as f64
    } else {
        ctx.hot_days as f64
    };
    let media_days = if cfg.brain_media_prune_days > 0 {
        cfg.brain_media_prune_days as f64
    } else {
        7.0
    };
    let shard_days = if cfg.sysgen_shard_prune_days > 0 {
        cfg.sysgen_shard_prune_days as f64
    } else {
        14.0
    };
    let sub_days = if cfg.subagent_archived_days > 0 {
        cfg.subagent_archived_days as f64
    } else {
        7.0
    };
    let comp_days = if cfg.ntfs_compress_after_days > 0 {
        cfg.ntfs_compress_after_days as f64
    } else {
        3.0
    };

    let brain_dir = ctx.base_dir.join("brain");
    let conv_dir = ctx.base_dir.join("conversations");
    let summaries = parse_agy_summaries(&ctx.base_dir.join("conversation_summaries.db"));

    let (mut other_l, mut other_p, mut other_f, mut other_c) = (0u64, 0u64, 0u64, 0u64);
    if let Ok(rd) = std::fs::read_dir(ctx.base_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if nm == "brain" || nm == "conversations" {
                continue;
            }
            if meta.is_dir() {
                let st = if STATIC_ASSET_DIRS.contains(&nm.as_str()) {
                    cached_dir_stats(
                        &p,
                        ctx.db_cache,
                        &format!("static:{}:{nm}", ctx.agent_name),
                        now_ts,
                        true,
                    )
                } else {
                    dir_stats_full(&p, false)
                };
                other_l += st.logical;
                other_p += st.physical;
                other_f += st.files;
                other_c += st.compressed_files;
            } else if meta.is_file() {
                let (l, p_s, c, _) = stat_file_ntfs(&p);
                other_l += l;
                other_p += p_s;
                other_f += 1;
                other_c += u64::from(c);
            }
        }
    }

    let mut brain_dirs: HashMap<String, PathBuf> = HashMap::new();
    if let Ok(rd) = std::fs::read_dir(&brain_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if is_uuid_name(&nm) {
                brain_dirs.insert(nm.to_ascii_lowercase(), p);
            } else {
                let st = dir_stats_full(&p, false);
                other_l += st.logical;
                other_p += st.physical;
                other_f += st.files;
                other_c += st.compressed_files;
            }
        }
    }

    let mut conv_dbs: HashMap<String, (PathBuf, u64, u64)> = HashMap::new();
    if let Ok(rd) = std::fs::read_dir(&conv_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.is_file() || meta.file_type().is_symlink() {
                continue;
            }
            let nm = ent.file_name().to_string_lossy().into_owned();
            if let Some(stem) = nm.strip_suffix(".db") {
                if is_uuid_name(stem) {
                    let mtime_ns = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(0);
                    conv_dbs.insert(stem.to_ascii_lowercase(), (p, meta.len(), mtime_ns));
                    continue;
                }
            }
            let (l, p_s, c, _) = stat_file_ntfs(&p);
            other_l += l;
            other_p += p_s;
            other_f += 1;
            other_c += u64::from(c);
        }
    }

    let mut all_uuids: Vec<String> = brain_dirs
        .keys()
        .chain(conv_dbs.keys())
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    all_uuids.sort();

    let is_main_agy = ctx.agent_name == "antigravity";

    struct ScannedUuid {
        uid: String,
        b_path: Option<PathBuf>,
        db_path: Option<PathBuf>,
        b_stat: BrainWalkResult,
        db_l: u64,
        db_p: u64,
        db_comp: bool,
        db_mt: f64,
        wal_l: u64,
        db_m: AgyDbMetrics,
        new_bw_cache: Option<(String, Value)>,
        new_db_cache: Option<(String, Value)>,
    }

    let cache_snapshot = &*ctx.db_cache;
    let agent_name_s = ctx.agent_name;
    let conv_dir_ref = &conv_dir;

    let scan_one = |uid: &String| -> ScannedUuid {
        let b_path = brain_dirs.get(uid).cloned();
        let db_entry = conv_dbs.get(uid);
        let db_path = db_entry.map(|x| x.0.clone());
        let wal_l = db_path
            .as_ref()
            .and_then(|_| std::fs::metadata(conv_dir_ref.join(format!("{uid}.db-wal"))).ok())
            .map(|m| m.len())
            .unwrap_or(0);

        let mut b_sig = String::new();
        if let Some(ref bp) = b_path {
            let mns = |p: &Path| -> u64 {
                std::fs::metadata(p)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0)
            };
            b_sig = format!(
                "{}:{}:{}",
                mns(bp),
                mns(&bp.join(".system_generated").join("logs")),
                mns(&bp.join("scratch"))
            );
        }
        let bw_ck = format!("bw:{agent_name_s}:{uid}");
        let mut new_bw_cache = None;
        let b_stat = if let Some(ref bp) = b_path {
            let hit = cache_snapshot.get(&bw_ck).and_then(|cb| {
                if !b_sig.is_empty()
                    && val_str(cb, "sig").as_deref() == Some(b_sig.as_str())
                    && (now_ts - val_f64(cb, "ts").unwrap_or(0.0)) < 21_600.0
                {
                    cb.get("st")
                        .and_then(|s| serde_json::from_value::<BrainWalkResult>(s.clone()).ok())
                } else {
                    None
                }
            });
            match hit {
                Some(h) => h,
                None => {
                    let bw = agy_brain_walk(bp, is_main_agy);
                    if !b_sig.is_empty() {
                        if let Ok(v) = serde_json::to_value(&bw) {
                            new_bw_cache = Some((
                                bw_ck,
                                serde_json::json!({ "sig": b_sig, "ts": round_n(now_ts, 1), "st": v }),
                            ));
                        }
                    }
                    bw
                }
            }
        } else {
            BrainWalkResult::default()
        };

        let (db_l, db_p, db_comp, db_mt) = if let Some(ref dp) = db_path {
            stat_file_ntfs(dp)
        } else {
            (0, 0, false, 0.0)
        };
        let mut new_db_cache = None;
        let db_m = if let (Some(dp), Some((_, _, mns))) = (&db_path, db_entry) {
            let stem_low = dp
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let ck = format!("{agent_name_s}:{stem_low}");
            let cached = cache_snapshot
                .get(&ck)
                .and_then(|v| serde_json::from_value::<AgyDbMetrics>(v.clone()).ok())
                .filter(|m| m.mtime_ns == *mns && m.size == db_l);
            match cached {
                Some(m) => m,
                None => {
                    let m = inspect_agy_db(dp, *mns, db_l);
                    if let Ok(v) = serde_json::to_value(&m) {
                        new_db_cache = Some((ck, v));
                    }
                    m
                }
            }
        } else {
            AgyDbMetrics::default()
        };

        ScannedUuid {
            uid: uid.clone(),
            b_path,
            db_path,
            b_stat,
            db_l,
            db_p,
            db_comp,
            db_mt,
            wal_l,
            db_m,
            new_bw_cache,
            new_db_cache,
        }
    };

    let scanned: Vec<ScannedUuid> = if all_uuids.len() >= 24 {
        all_uuids.par_iter().map(scan_one).collect()
    } else {
        all_uuids.iter().map(scan_one).collect()
    };

    let mut cands = AgentCandidates::default();
    if let Some(bd) = ctx.bin_dir {
        if let Ok(rd) = std::fs::read_dir(bd) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("old") && p.is_file() {
                    let (l, _, _, mt) = stat_file_ntfs(&p);
                    if now_ts - mt > 86_400.0 {
                        cands.old_bin_files.push(p.display().to_string());
                        cands.old_bin_bytes += l;
                    }
                }
            }
        }
    }

    let (mut tot_l, mut tot_p, mut tot_f, mut tot_c) = (other_l, other_p, other_f, other_c);
    let (mut distilled_cnt, mut newly_distilled, mut gob_matched, mut exec_meta_tot) =
        (0usize, 0usize, 0usize, 0u64);
    let mut tf_seen: HashSet<String> = HashSet::new();
    let mut rows: Vec<SessionIndexRow> = Vec::with_capacity(scanned.len());

    for sc in scanned {
        if let Some((k, v)) = sc.new_db_cache {
            ctx.db_cache.insert(k, v);
        }
        if let Some((k, v)) = sc.new_bw_cache {
            ctx.db_cache.insert(k, v);
        }
        tot_l += sc.b_stat.logical + sc.db_l;
        tot_p += sc.b_stat.physical + sc.db_p;
        tot_f += sc.b_stat.files + u64::from(sc.db_path.is_some());
        tot_c += sc.b_stat.compressed_files + u64::from(sc.db_comp);

        let sm = summaries.get(&sc.uid).cloned().unwrap_or_default();
        let eff_ts = [sm.last_modified_ts, sc.b_stat.latest_mtime, sc.db_mt]
            .into_iter()
            .fold(0.0_f64, f64::max);
        let eff_ts = if eff_ts > 0.0 { eff_ts } else { now_ts };
        let age_days = ((now_ts - eff_ts) / 86_400.0).max(0.0);
        let is_sub = !sm.parent_id.is_empty();
        let is_hot = age_days <= ctx.hot_days as f64
            || sc.uid == ctx.active_conv
            || sc.wal_l > 0
            || sm.running;

        let has_gob = sc.db_path.as_ref().is_some_and(|dp| {
            ctx.gob_stems
                .contains(&sha256_hex_str(&dp.display().to_string()))
        });
        if has_gob {
            gob_matched += 1;
        }
        exec_meta_tot += sc.db_m.exec_meta_bytes;

        let month_tag = DateTime::<Utc>::from_timestamp(eff_ts as i64, 0)
            .unwrap_or_else(Utc::now)
            .format("%Y-%m")
            .to_string();
        let distill_gz = ctx
            .distilled_root
            .join(ctx.agent_name)
            .join(&month_tag)
            .join(format!("{}.json.gz", sc.uid));
        let mut has_distill = distill_gz.is_file();
        let sig_key = format!("dist2:{}:{}", ctx.agent_name, sc.uid);
        let cached_d = ctx.db_cache.get(&sig_key).cloned();
        let eff_ts_round = round_n(eff_ts, 1);

        let need_extract = ctx.mode == "distill"
            && !is_hot
            && (!has_distill
                || cached_d.as_ref().is_none_or(|cd| {
                    cd.get("ver").and_then(Value::as_u64) != Some(u64::from(DISTILL_SCHEMA_VERSION))
                        || val_f64(cd, "effTs") != Some(eff_ts_round)
                }));

        let mut signal_score = cached_d
            .as_ref()
            .and_then(|c| c.get("signalScore").and_then(Value::as_u64))
            .unwrap_or(0) as u32;
        let mut kind_hint = cached_d
            .as_ref()
            .and_then(|c| val_str(c, "kindHint"))
            .unwrap_or_else(|| "note".to_owned());
        let mut ws_canonical = cached_d
            .as_ref()
            .and_then(|c| val_str(c, "workspace"))
            .unwrap_or_default();

        let led_tok = ctx.ledger_sess_map.get(&sc.uid);
        let eff_in_tok = if sc.db_m.in_tokens > 0 {
            sc.db_m.in_tokens
        } else {
            led_tok.map_or(0, |t| t.in_tokens)
        };
        let eff_out_tok = if sc.db_m.out_tokens > 0 {
            sc.db_m.out_tokens
        } else {
            led_tok.map_or(0, |t| t.out_tokens)
        };
        let eff_cache_tok = if sc.db_m.cache_tokens > 0 {
            sc.db_m.cache_tokens
        } else {
            led_tok.map_or(0, |t| t.cache_read_tokens)
        };
        let eff_reqs = led_tok.map_or(0, |t| t.requests);

        let src_tr = sc
            .b_stat
            .tr_json
            .as_ref()
            .map(|t| PathBuf::from(&t.0))
            .or_else(|| sc.b_stat.tr_full.as_ref().map(|t| PathBuf::from(&t.0)));
        if let (true, Some(tr_path)) = (need_extract, src_tr) {
            if let Some(d_out) = distill_antigravity_transcript(TranscriptDistillInput {
                agent_name: ctx.agent_name,
                uid: &sc.uid,
                is_sub,
                eff_ts,
                tr_path: &tr_path,
                distill_gz: &distill_gz,
                db_m: &sc.db_m,
                sm_title: &sm.title,
                sm_parent_id: &sm.parent_id,
                sm_workspaces: &sm.workspaces,
                sm_step_count: sm.step_count,
                eff_in_tok,
                eff_out_tok,
                eff_cache_tok,
                eff_reqs,
                noise_keywords: ctx.noise_keywords,
                workspace_norm: ctx.workspace_norm,
            }) {
                has_distill = true;
                signal_score = d_out.signal_score;
                kind_hint = d_out.kind_hint;
                ws_canonical = d_out.ws_canonical;
                ctx.db_cache.insert(
                    sig_key,
                    serde_json::json!({
                        "ver": DISTILL_SCHEMA_VERSION,
                        "effTs": eff_ts_round,
                        "signalScore": signal_score,
                        "kindHint": kind_hint,
                        "workspace": ws_canonical,
                    }),
                );
                newly_distilled += 1;
            }
        } else if ws_canonical.is_empty() {
            let (ws_can, _) =
                infer_workspace_from_texts_with(&sc.db_m.cmds, &sm.workspaces, ctx.workspace_norm);
            ws_canonical = ws_can;
        }

        if has_distill {
            distilled_cnt += 1;
        }

        if is_main_agy {
            if let Some(ref bp) = sc.b_path {
                for (tp, _, tp_phys) in &sc.b_stat.scratch_targets {
                    cands.scratch_dirs.push(tp.clone());
                    cands.scratch_bytes += *tp_phys;
                }
                if age_days >= tf_days && !is_hot {
                    if let (Some(tf), Some(tj)) = (&sc.b_stat.tr_full, &sc.b_stat.tr_json) {
                        if tj.1 > 0 {
                            cands.tf_files.push(tf.0.clone());
                            cands.tf_bytes += tf.2;
                            tf_seen.insert(tf.0.clone());
                        }
                    }
                }
                if age_days >= chunks_days
                    && !is_hot
                    && (sc.b_stat.tr_json.as_ref().is_some_and(|t| t.1 > 0)
                        || sc.b_stat.tr_full.as_ref().is_some_and(|t| t.1 > 0)
                        || has_distill)
                {
                    for (cp, _, cp_phys, _) in &sc.b_stat.chunks_dirs {
                        cands.logs_chunks_dirs.push(cp.clone());
                        cands.logs_chunks_bytes += *cp_phys;
                    }
                }
                if !is_hot {
                    for (mp, mp_phys, mmt) in &sc.b_stat.media_files {
                        if (now_ts - *mmt) / 86_400.0 >= media_days {
                            cands.brain_media_files.push(mp.clone());
                            cands.brain_media_bytes += *mp_phys;
                        }
                    }
                }
                if age_days >= shard_days && (has_distill || is_sub || sm.archived) && !is_hot {
                    for (sp, _, sp_phys) in &sc.b_stat.shard_dirs {
                        cands.shard_dirs.push(sp.clone());
                        cands.shard_bytes += *sp_phys;
                    }
                }
                if age_days >= sub_days
                    && (is_sub || sm.archived)
                    && !sm.pinned
                    && !is_hot
                    && (sc.db_l > 0 || sc.b_stat.logical > 0)
                {
                    if let Some(ref dp) = sc.db_path {
                        cands.sub_arch_paths.push(dp.display().to_string());
                        cands.sub_arch_bytes += sc.db_p;
                    }
                    cands.sub_arch_paths.push(bp.display().to_string());
                    cands.sub_arch_bytes += sc.b_stat.physical;
                }
            }
        }

        if age_days >= comp_days && !is_hot {
            if let Some(ref dp) = sc.db_path {
                if sc.db_l >= 524_288 && !sc.db_comp {
                    cands.compact_paths.push(dp.display().to_string());
                    cands.compact_logical += sc.db_l;
                }
            }
            for (jp, jl, _, jc) in [&sc.b_stat.tr_json, &sc.b_stat.tr_full]
                .into_iter()
                .flatten()
            {
                if *jl >= 262_144 && !*jc && !tf_seen.contains(jp) {
                    cands.compact_paths.push(jp.clone());
                    cands.compact_logical += *jl;
                }
            }
        }

        let roots_flag = !is_sub;
        let ws_final = if ws_canonical.is_empty() {
            "(no-workspace)".to_owned()
        } else {
            ws_canonical
        };
        let _ = roots_flag;
        rows.push(SessionIndexRow {
            agent: ctx.agent_name.to_owned(),
            id: sc.uid,
            role: if is_sub { "subagent" } else { "root" }.to_owned(),
            parent_id: sm.parent_id,
            archived: sm.archived,
            pinned: sm.pinned,
            hot: is_hot,
            age_days: round_n(age_days, 1),
            last_modified_ts: eff_ts,
            workspace: ws_final,
            title: redact_secret_text(&sm.title, 140, true),
            steps: if sc.db_m.steps > 0 {
                sc.db_m.steps
            } else {
                sm.step_count
            },
            requests: eff_reqs,
            logical_mb: mb_f(sc.b_stat.logical + sc.db_l),
            physical_mb: mb_f(sc.b_stat.physical + sc.db_p),
            exec_meta_mb: mb_f(sc.db_m.exec_meta_bytes),
            in_tokens: eff_in_tok,
            out_tokens: eff_out_tok,
            cache_tokens: eff_cache_tok,
            signal_score,
            kind_hint,
            magpie_gob: has_gob,
            magpie_distilled: false, // filled below
            distilled_path: if has_distill {
                distill_gz.display().to_string()
            } else {
                String::new()
            },
        });
    }

    for r in &mut rows {
        r.magpie_distilled = ctx.mp_distill_ids.contains(&r.id);
    }

    let roots_cnt = rows.iter().filter(|r| r.role == "root").count();
    let sub_cnt = rows.len() - roots_cnt;
    let stats = AgentStats {
        agent: ctx.agent_name.to_owned(),
        logical_bytes: tot_l,
        physical_bytes: tot_p,
        files: tot_f,
        compressed_files: tot_c,
        sessions: rows.len(),
        roots: roots_cnt,
        subagents: sub_cnt,
        distilled: distilled_cnt,
        newly_distilled,
        magpie_gob_matched: gob_matched,
        exec_meta_bytes: exec_meta_tot,
        candidates: cands,
    };
    (rows, stats)
}

struct TranscriptDistillInput<'a> {
    agent_name: &'a str,
    uid: &'a str,
    is_sub: bool,
    eff_ts: f64,
    tr_path: &'a Path,
    distill_gz: &'a Path,
    db_m: &'a AgyDbMetrics,
    sm_title: &'a str,
    sm_parent_id: &'a str,
    sm_workspaces: &'a [String],
    sm_step_count: usize,
    eff_in_tok: i64,
    eff_out_tok: i64,
    eff_cache_tok: i64,
    eff_reqs: i64,
    noise_keywords: &'a [String],
    workspace_norm: &'a WorkspaceNormCfg,
}

struct TranscriptDistillResult {
    signal_score: u32,
    kind_hint: String,
    ws_canonical: String,
}

fn distill_antigravity_transcript(
    inp: TranscriptDistillInput<'_>,
) -> Option<TranscriptDistillResult> {
    let mut user_msgs = Vec::new();
    let mut assistant_msgs = Vec::new();
    let mut errors = Vec::new();
    let mut tool_paths: Vec<String> = Vec::new();
    let mut tool_cmds: Vec<String> = Vec::new();
    let mut raw_turns: Vec<RawTurn> = Vec::new();
    let mut models_cnt: HashMap<String, usize> = HashMap::new();
    let mut req_cnt = 0i64;
    let (mut tr_in, mut tr_out, mut tr_cache) = (0i64, 0i64, 0i64);
    let mut lines_cnt = 0usize;

    if let Ok(f) = File::open(inp.tr_path) {
        for line_res in BufReader::new(f).lines() {
            let Ok(ln) = line_res else { continue };
            let t_ln = ln.trim();
            if t_ln.is_empty() {
                continue;
            }
            lines_cnt += 1;
            let Ok(rec) = serde_json::from_str::<Value>(t_ln) else {
                continue;
            };
            let rt = val_str(&rec, "type").unwrap_or_default();
            let c = val_str(&rec, "content").unwrap_or_default();
            let ts_r = val_str(&rec, "created_at").unwrap_or_default();
            let is_err = val_str(&rec, "status").is_some_and(|s| s.eq_ignore_ascii_case("ERROR"))
                || rec.get("error_details").is_some_and(|v| match v {
                    Value::Null => false,
                    Value::String(s) => !s.is_empty(),
                    Value::Array(a) => !a.is_empty(),
                    Value::Object(o) => !o.is_empty(),
                    _ => true,
                });
            if rt == "USER_INPUT" {
                let cl = strip_boilerplate(&c);
                if !cl.is_empty() {
                    user_msgs.push(redact_secret_text(&cl, 450, true));
                    raw_turns.push(RawTurn {
                        role: "user".to_owned(),
                        ts: ts_r,
                        text: cl,
                        ..Default::default()
                    });
                }
            } else if rt == "PLANNER_RESPONSE" {
                req_cnt += 1;
                let mod_r = val_str(&rec, "model").unwrap_or_default();
                if !mod_r.is_empty() {
                    *models_cnt.entry(mod_r.clone()).or_insert(0) += 1;
                }
                tr_in += rec.get("input_tokens").and_then(Value::as_i64).unwrap_or(0);
                tr_out += rec
                    .get("output_tokens")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                tr_cache += rec
                    .get("cache_read_tokens")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let cl = strip_boilerplate(&c);
                let mut t_sums = Vec::new();
                if let Some(tcs) = rec.get("tool_calls").and_then(Value::as_array) {
                    for tc in tcs {
                        if tc.is_object() {
                            let tc_name = val_str(tc, "name").unwrap_or_default();
                            let tc_args = tc.get("args");
                            extract_tool_call_artifacts(
                                &tc_name,
                                tc_args,
                                &mut tool_paths,
                                &mut tool_cmds,
                            );
                            t_sums.push(summarize_tool_call(&tc_name, tc_args, "", ""));
                        }
                    }
                }
                if !cl.is_empty() {
                    assistant_msgs.push(cl.clone());
                }
                if !cl.is_empty() || !t_sums.is_empty() {
                    raw_turns.push(RawTurn {
                        role: "agent".to_owned(),
                        ts: ts_r,
                        model: mod_r,
                        text: cl,
                        tools: t_sums,
                        has_error: is_err,
                    });
                }
            } else if is_err {
                errors.push(strip_media_bloat(&c));
                if let Some(last) = raw_turns.last_mut() {
                    last.has_error = true;
                }
            }
        }
    }

    let mut texts_for_ws = user_msgs.clone();
    let a_tail = assistant_msgs.len().saturating_sub(6);
    texts_for_ws.extend(assistant_msgs[a_tail..].iter().cloned());
    texts_for_ws.extend(inp.db_m.cmds.iter().cloned());
    texts_for_ws.extend(tool_cmds.iter().cloned());
    let mut explicit_ws = inp.sm_workspaces.to_vec();
    explicit_ws.extend(tool_paths.iter().take(24).cloned());
    let (ws_can, mut raw_p) =
        infer_workspace_from_texts_with(&texts_for_ws, &explicit_ws, inp.workspace_norm);
    raw_p.extend(tool_paths);
    let mut merged_cmds = inp.db_m.cmds.clone();
    for tc in tool_cmds {
        if !merged_cmds.contains(&tc) {
            merged_cmds.push(tc);
        }
    }
    let art = extract_engineering_artifacts(&ExtractArtifactsInput {
        aliases: &inp.workspace_norm.aliases,
        user_msgs: &user_msgs,
        assistant_msgs: &assistant_msgs,
        commands: &merged_cmds,
        raw_paths: &raw_p,
        workspace: &ws_can,
        title: inp.sm_title,
        errors: &errors,
        noise_keywords: inp.noise_keywords,
    });
    let title_eff = {
        let t = redact_secret_text(inp.sm_title, 160, true);
        if !t.is_empty() {
            t
        } else if let Some(u0) = user_msgs.first() {
            redact_secret_text(u0, 110, true)
        } else {
            inp.uid.chars().take(12).collect()
        }
    };
    let mut m_list: Vec<(String, usize)> = models_cnt.into_iter().collect();
    m_list.sort_by_key(|a| std::cmp::Reverse(a.1));
    let models: Vec<String> = m_list.into_iter().take(4).map(|(k, _)| k).collect();

    let digest = DistilledDigest {
        schema: DISTILL_SCHEMA_VERSION,
        agent: inp.agent_name.to_owned(),
        id: inp.uid.to_owned(),
        title: title_eff,
        role: if inp.is_sub { "subagent" } else { "root" }.to_owned(),
        parent_id: inp.sm_parent_id.to_owned(),
        workspace: ws_can.clone(),
        last_modified_ts: inp.eff_ts,
        step_count: if inp.db_m.steps > 0 {
            inp.db_m.steps
        } else {
            inp.sm_step_count
        },
        transcript_lines: lines_cnt,
        requests: if inp.eff_reqs > 0 {
            inp.eff_reqs
        } else {
            req_cnt
        },
        models,
        tokens: DistilledTokens {
            in_tok: if inp.eff_in_tok > 0 {
                inp.eff_in_tok
            } else {
                tr_in
            },
            out_tok: if inp.eff_out_tok > 0 {
                inp.eff_out_tok
            } else {
                tr_out
            },
            cache: if inp.eff_cache_tok > 0 {
                inp.eff_cache_tok
            } else {
                tr_cache
            },
        },
        top_tools: inp.db_m.top_tools.clone(),
        headings: art.headings,
        file_paths: art.file_paths,
        symbols: art.symbols,
        commands: art.commands,
        kind_hint: art.kind_hint.clone(),
        signal_score: art.signal_score,
        user_head: user_msgs.into_iter().take(4).collect(),
        conclusions: art.conclusions,
        dialogue: compact_dialogue_turns(&raw_turns, 48, 24_000),
        errors_count: art.errors_count,
        errors_sample: art.errors_sample,
    };
    write_distilled_gz(&digest, inp.distill_gz).ok()?;
    Some(TranscriptDistillResult {
        signal_score: art.signal_score,
        kind_hint: art.kind_hint,
        ws_canonical: ws_can,
    })
}

pub(super) fn strip_rtk_wrapper(cmd: &str) -> String {
    let t = cmd.trim();
    for pfx in ["rtk err ", "rtk test ", "rtk bypass ", "rtk "] {
        if let Some(rest) = t.strip_prefix(pfx) {
            return rest.trim().to_owned();
        }
    }
    t.to_owned()
}

pub(super) fn extract_tool_call_artifacts(
    name: &str,
    args_opt: Option<&Value>,
    paths_out: &mut Vec<String>,
    cmds_out: &mut Vec<String>,
) {
    let Some(obj) = args_opt.and_then(Value::as_object) else {
        return;
    };
    let push_path = |raw: &str, out: &mut Vec<String>| {
        let tr = raw.trim();
        if !tr.is_empty() && tr != "." && out.len() < 120 {
            out.push(tr.to_owned());
        }
    };
    let push_cmd = |raw: &str, out: &mut Vec<String>| {
        let clean = strip_rtk_wrapper(raw);
        if !clean.is_empty() && out.len() < 60 {
            out.push(clean);
        }
    };
    if let Some(cwd) = obj.get("cwd").and_then(Value::as_str) {
        push_path(cwd, paths_out);
    }
    for k in [
        "Path",
        "AbsolutePath",
        "TargetFile",
        "SearchPath",
        "path",
        "file",
    ] {
        if let Some(s) = obj.get(k).and_then(Value::as_str) {
            push_path(s, paths_out);
        }
    }
    for k in ["CommandLine", "command", "verify"] {
        if let Some(s) = obj.get(k).and_then(Value::as_str) {
            push_cmd(s, cmds_out);
        }
    }
    if name.contains("apply_edits") {
        if let Some(edits) = obj.get("edits").and_then(Value::as_array) {
            for ed in edits {
                if let Some(p) = ed
                    .get("path")
                    .or_else(|| ed.get("Path"))
                    .and_then(Value::as_str)
                {
                    push_path(p, paths_out);
                }
            }
        }
    } else if name.contains("batch_search") {
        if let Some(qs) = obj.get("queries").and_then(Value::as_array) {
            for q in qs {
                if let Some(p) = q.get("path").and_then(Value::as_str) {
                    push_path(p, paths_out);
                }
            }
        }
    } else if name.contains("run_checks") {
        if let Some(cmds) = obj.get("commands").and_then(Value::as_array) {
            for c in cmds {
                if let Some(s) = c
                    .get("command")
                    .or_else(|| c.as_str().map(|_| c))
                    .and_then(Value::as_str)
                {
                    push_cmd(s, cmds_out);
                }
            }
        }
    } else if name.contains("quick_outline") || name.contains("read_slices") {
        for key in ["paths", "outlines", "lineRanges"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let p = if key == "lineRanges" {
                            // strip trailing :start-end while keeping Windows C:\ drive prefix
                            if let Some(idx) = s.rfind(':') {
                                if idx > 2 {
                                    &s[..idx]
                                } else {
                                    s
                                }
                            } else {
                                s
                            }
                        } else {
                            s
                        };
                        push_path(p, paths_out);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_tool_call_artifacts_unpacks_agy_fast_and_strips_rtk_prefix() {
        let mut paths = Vec::new();
        let mut cmds = Vec::new();

        let apply_args = serde_json::json!({
            "cwd": "R:/CODE/pc-maintenance-rs",
            "edits": [
                { "path": "crates/maint-core/src/lib.rs" },
                { "path": "crates/maint-cli/src/main.rs" }
            ],
            "verify": "rtk err cargo test --workspace"
        });
        extract_tool_call_artifacts(
            "mcp_agy-fast_fast_apply_edits",
            Some(&apply_args),
            &mut paths,
            &mut cmds,
        );

        let check_args = serde_json::json!({
            "commands": [
                { "name": "clippy", "command": "rtk cargo clippy" },
                { "name": "gate", "command": "npm run review:gate" }
            ]
        });
        extract_tool_call_artifacts(
            "mcp_agy-fast_fast_run_checks",
            Some(&check_args),
            &mut paths,
            &mut cmds,
        );

        assert!(paths.iter().any(|p| p.contains("maint-core/src/lib.rs")));
        assert!(paths.iter().any(|p| p.contains("maint-cli/src/main.rs")));
        assert!(cmds.iter().any(|c| c == "cargo test --workspace"));
        assert!(cmds.iter().any(|c| c == "cargo clippy"));
        assert!(cmds.iter().any(|c| c == "npm run review:gate"));
    }
}
