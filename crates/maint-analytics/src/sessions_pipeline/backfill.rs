use super::adapters::MagpieRequestArchiveCands;
use maint_core::config::OutPaths;
use maint_core::{FastHashMap, FastHashSet};
use maint_sessions::sessions_antigravity::{AgentStats, SessionIndexRow};
use maint_sessions::sessions_catalog::{
    backfill_missing_fts_from_distilled, export_normalized_ir_jsonl, fts_coverage_stats,
    list_cold_archives, upsert_digests_fts_batch, upsert_session_catalog_rows,
};
use maint_sessions::sessions_core::{
    read_distilled_gz, write_distilled_gz, ChildSubagentRollupItem,
};
use maint_sessions::usage_ledger::SessionRollupInput;
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::path::Path;

pub(super) struct CatalogSyncResult {
    pub wof_probe_map: FastHashMap<String, (maint_win32::WofBackingState, bool)>,
    pub fts_indexed_count: usize,
    pub fts_backfilled_count: usize,
    pub fts_total_count: usize,
    pub ir_exported_count: usize,
    pub cold_archive_count: usize,
}

fn apply_parent_subagent_rollups(
    cat_con: &mut rusqlite::Connection,
    rows: &[SessionIndexRow],
) -> usize {
    let mut row_by_key: BTreeMap<(&str, &str), &SessionIndexRow> = BTreeMap::new();
    let mut by_parent: BTreeMap<(String, String), Vec<&SessionIndexRow>> = BTreeMap::new();
    for r in rows {
        row_by_key.insert((r.agent.as_str(), r.id.as_str()), r);
        if r.role == "subagent" && !r.parent_id.trim().is_empty() {
            by_parent
                .entry((r.agent.clone(), r.parent_id.clone()))
                .or_default()
                .push(r);
        }
    }
    let mut updated = Vec::new();
    for ((agent, parent_id), mut children) in by_parent {
        let Some(parent_row) = row_by_key.get(&(agent.as_str(), parent_id.as_str())) else {
            continue;
        };
        if parent_row.distilled_path.trim().is_empty() {
            continue;
        }
        let parent_gz = Path::new(&parent_row.distilled_path);
        if !parent_gz.is_file() {
            continue;
        }
        let Ok(mut parent_digest) = read_distilled_gz(parent_gz) else {
            continue;
        };
        children.sort_by(|a, b| {
            b.signal_score
                .cmp(&a.signal_score)
                .then_with(|| a.id.cmp(&b.id))
        });
        let mut rollups = Vec::new();
        for ch in children.into_iter().take(12) {
            let child_gz = (!ch.distilled_path.trim().is_empty())
                .then(|| Path::new(&ch.distilled_path))
                .filter(|p| p.is_file());
            let (role_label, conclusions, file_paths) = if let Some(gzp) = child_gz {
                if let Ok(cd) = read_distilled_gz(gzp) {
                    let rl = cd
                        .subagent_meta
                        .as_ref()
                        .map(|m| {
                            if !m.role_label.is_empty() {
                                m.role_label.clone()
                            } else {
                                m.type_name.clone()
                            }
                        })
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| ch.role.clone());
                    (
                        rl,
                        cd.conclusions.into_iter().take(3).collect(),
                        cd.file_paths.into_iter().take(4).collect(),
                    )
                } else {
                    (ch.role.clone(), Vec::new(), Vec::new())
                }
            } else {
                let fallback = ch
                    .subagent_meta
                    .as_ref()
                    .map(|m| {
                        if !m.role_label.is_empty() {
                            m.role_label.clone()
                        } else {
                            m.type_name.clone()
                        }
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| ch.role.clone());
                let conc = if !ch.title.trim().is_empty() {
                    vec![ch.title.chars().take(120).collect()]
                } else {
                    Vec::new()
                };
                (fallback, conc, Vec::new())
            };
            rollups.push(ChildSubagentRollupItem {
                session_id: ch.id.clone(),
                role_label,
                signal_score: ch.signal_score,
                conclusions,
                file_paths,
            });
        }
        if parent_digest.subagent_rollups != rollups {
            parent_digest.subagent_rollups = rollups;
            if write_distilled_gz(&parent_digest, parent_gz).is_ok() {
                updated.push(parent_digest);
            }
        }
    }
    if updated.is_empty() {
        0
    } else {
        let count = updated.len();
        let _ = upsert_digests_fts_batch(cat_con, &updated);
        count
    }
}

pub(super) fn probe_wof_and_sync_catalog(
    cat_con: &mut rusqlite::Connection,
    opts: &super::UnifiedPipelineOpts<'_>,
    all_rows: &[SessionIndexRow],
    agent_stats: &[AgentStats],
    ra_cands: &MagpieRequestArchiveCands,
    backfill_limit_override: Option<usize>,
    export_ir_enabled: bool,
) -> CatalogSyncResult {
    let mode = opts.mode;
    let out_dir = opts.out_dir;
    // Deduplicated single-pass parallel Win32 WOF + SQLite sidecar probe across both catalog metadata & L1 pending paths.
    let check_wof_meta = mode != "audit";
    let mut probe_seen = FastHashSet::default();
    let mut probe_paths: Vec<String> = Vec::new();
    for st in agent_stats {
        if check_wof_meta {
            for spath in st.source_paths.values() {
                if probe_seen.insert(spath.clone()) {
                    probe_paths.push(spath.clone());
                }
            }
        }
        for cp in &st.candidates.compact_paths {
            if probe_seen.insert(cp.clone()) {
                probe_paths.push(cp.clone());
            }
        }
    }
    for cp in &ra_cands.compact_paths {
        if probe_seen.insert(cp.clone()) {
            probe_paths.push(cp.clone());
        }
    }
    let wof_probe_map: FastHashMap<String, (maint_win32::WofBackingState, bool)> =
        maint_sessions::pool::run_in_default_bounded_pool(|| {
            probe_paths
                .into_par_iter()
                .map(|p| {
                    let pp = Path::new(&p);
                    let wof = maint_win32::query_wof_backing_state(pp);
                    let active_sc = maint_win32::sqlite_has_active_sidecar(pp);
                    (p, (wof, active_sc))
                })
                .collect()
        });

    let mut extra_cat_meta: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
    let mut all_new_digests = Vec::new();
    for st in agent_stats {
        for (sid, spath) in &st.source_paths {
            let algo_label = if check_wof_meta {
                match wof_probe_map.get(spath).map(|(w, _)| *w) {
                    Some(maint_win32::WofBackingState::WofBacked(alg)) => alg.as_str().to_owned(),
                    _ => String::new(),
                }
            } else {
                String::new()
            };
            extra_cat_meta.insert((st.agent.clone(), sid.clone()), (spath.clone(), algo_label));
        }
        all_new_digests.extend(st.new_digests.iter().cloned());
    }
    let fts_indexed_count = upsert_digests_fts_batch(cat_con, &all_new_digests).unwrap_or(0);
    let _ = upsert_session_catalog_rows(cat_con, all_rows, &extra_cat_meta);
    let _rollup_updated = apply_parent_subagent_rollups(cat_con, all_rows);
    let bf_limit = backfill_limit_override.unwrap_or(if mode == "audit" { 0 } else { 256 });
    let fts_backfilled_count = if bf_limit > 0 {
        backfill_missing_fts_from_distilled(cat_con, bf_limit).unwrap_or(0)
    } else {
        0
    };
    let (fts_total_count, _) = fts_coverage_stats(cat_con).unwrap_or((fts_indexed_count, 0));

    let ir_exported_count = if export_ir_enabled {
        export_normalized_ir_jsonl(cat_con, &OutPaths::new(out_dir).sessions_ir_jsonl())
            .unwrap_or(0)
    } else {
        0
    };
    let cold_archive_count = list_cold_archives(cat_con, 200)
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.state == "sealed")
        .count();

    CatalogSyncResult {
        wof_probe_map,
        fts_indexed_count,
        fts_backfilled_count,
        fts_total_count,
        ir_exported_count,
        cold_archive_count,
    }
}

pub(super) fn build_session_rollup_inputs(rows: &[SessionIndexRow]) -> Vec<SessionRollupInput> {
    rows.iter()
        .map(|r| SessionRollupInput {
            agent: r.agent.clone(),
            session: r.id.clone(),
            workspace: r.workspace.clone(),
            title: r.title.clone(),
            role: r.role.clone(),
            last_ts: r.last_modified_ts,
            in_tokens: r.in_tokens,
            out_tokens: r.out_tokens,
            cache_tokens: r.cache_tokens,
            requests: if r.requests > 0 {
                r.requests
            } else {
                r.steps as i64
            },
        })
        .collect()
}
