use maint_core::config::Policy;
use maint_core::math::round_n;
use maint_sessions::protobuf_sessions::SessionIndexRow;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

#[derive(Default)]
struct WsAcc {
    sessions: usize,
    roots: usize,
    high_signal: usize,
    physical_mb: f64,
    in_tokens: i64,
    out_tokens: i64,
    agents: BTreeSet<String>,
}

pub(super) struct MemoryBridgeSummary {
    pub active_total: i64,
    pub vec_total: i64,
    pub unindexed_total: i64,
    pub unindexed_warning: bool,
    pub dbs: Vec<Value>,
}

pub(super) fn collect_memory_bridge_summary(policy: Option<&Policy>) -> MemoryBridgeSummary {
    let bridge_dir_opt: Option<PathBuf> =
        std::env::var(maint_core::config::catalog::ENV_MEMORY_BRIDGE_PROJECTS_DIR)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                policy.and_then(|p| {
                    if !p.memory_bridge_active() {
                        return None;
                    }
                    let cfg_dir = p.memory_bridge.projects_dir.trim();
                    if cfg_dir.is_empty() {
                        return None;
                    }
                    let expanded = maint_core::config::expand_env_vars(cfg_dir);
                    (!expanded.trim().is_empty()).then(|| PathBuf::from(expanded))
                })
            });
    let mut bridge_dbs = Vec::new();
    let mut bridge_total_active = 0i64;
    let mut bridge_total_vec = 0i64;
    if let Some(bridge_dir) = bridge_dir_opt.filter(|d| d.is_dir()) {
        let reg_map: HashMap<String, Value> = std::fs::read_to_string(
            bridge_dir.join(maint_core::config::catalog::FILE_MEMORY_BRIDGE_REGISTRY_JSON),
        )
        .ok()
        .and_then(|s| maint_core::from_json_bytes(maint_core::strip_utf8_bom(&s).as_bytes()).ok())
        .unwrap_or_default();
        if let Ok(rd) = std::fs::read_dir(bridge_dir) {
            let mut db_files: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("db") && p.is_file())
                .collect();
            db_files.sort();
            for db_f in db_files {
                let db_name = db_f.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if let Ok(con) = maint_sessions::core::open_readonly_sqlite(&db_f, 300)
                    && let Ok(act_cnt) = con.query_row(
                        "SELECT COUNT(*) FROM memories WHERE status='active'",
                        [],
                        |r| r.get::<_, i64>(0),
                    )
                {
                    let vec_raw_cnt: i64 = con
                        .query_row("SELECT COUNT(*) FROM memories_vec_rowids", [], |r| r.get(0))
                        .unwrap_or(0);
                    // Count only vectors linked to currently active memories so superseded/archived
                    // vector rows never yield negative `unindexed` counts.
                    let active_vec_cnt: i64 = con
                        .query_row(
                            "SELECT COUNT(*) FROM memories m JOIN memories_vec_rowids v ON v.rowid = m.id WHERE m.status='active'",
                            [],
                            |r| r.get(0),
                        )
                        .unwrap_or_else(|_| vec_raw_cnt.min(act_cnt));
                    let active_vec_clamped = active_vec_cnt.clamp(0, act_cnt);
                    let unindexed = act_cnt.saturating_sub(active_vec_clamped);
                    let non_active_vectors = vec_raw_cnt.saturating_sub(active_vec_clamped);
                    let unindexed_ratio = if act_cnt > 0 {
                        round_n(unindexed as f64 / act_cnt as f64, 3)
                    } else {
                        0.0
                    };
                    bridge_total_active += act_cnt;
                    bridge_total_vec += active_vec_clamped;
                    let proj_root = reg_map
                        .get(db_name)
                        .and_then(|v| v.get("project_root"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    bridge_dbs.push(json!({
                        "db": db_name,
                        "projectRoot": proj_root,
                        "active": act_cnt,
                        "vectorIndexed": active_vec_clamped,
                        "vectorTotalRows": vec_raw_cnt,
                        "nonActiveVectors": non_active_vectors,
                        "unindexed": unindexed,
                        "unindexedRatio": unindexed_ratio,
                    }));
                }
            }
        }
    }
    let bridge_total_unindexed = bridge_total_active.saturating_sub(bridge_total_vec);
    let bridge_unindexed_warning = bridge_total_unindexed >= 50 && bridge_total_vec == 0;
    MemoryBridgeSummary {
        active_total: bridge_total_active,
        vec_total: bridge_total_vec,
        unindexed_total: bridge_total_unindexed,
        unindexed_warning: bridge_unindexed_warning,
        dbs: bridge_dbs,
    }
}

pub(super) fn aggregate_top_workspaces(all_rows: &[SessionIndexRow]) -> Vec<Value> {
    let mut ws_agg: HashMap<String, WsAcc> = HashMap::new();
    for r in all_rows {
        let w = if r.workspace.is_empty() {
            "(no-workspace)".to_owned()
        } else {
            r.workspace.clone()
        };
        let acc = ws_agg.entry(w).or_default();
        acc.sessions += 1;
        if r.role == "root" {
            acc.roots += 1;
            if r.signal_score >= 70 {
                acc.high_signal += 1;
            }
        }
        acc.physical_mb += r.physical_mb;
        acc.in_tokens += r.in_tokens;
        acc.out_tokens += r.out_tokens;
        acc.agents.insert(r.agent.clone());
    }
    let mut top_ws_raw: Vec<(String, WsAcc)> = ws_agg.into_iter().collect();
    top_ws_raw.sort_by(|a, b| {
        b.1.high_signal
            .cmp(&a.1.high_signal)
            .then_with(|| b.1.physical_mb.total_cmp(&a.1.physical_mb))
    });
    top_ws_raw
        .into_iter()
        .take(20)
        .map(|(w, v)| {
            json!({
                "workspace": w,
                "sessions": v.sessions,
                "roots": v.roots,
                "highSignalRoots": v.high_signal,
                "physicalMb": round_n(v.physical_mb, 1),
                "inTokens": v.in_tokens,
                "outTokens": v.out_tokens,
                "agents": v.agents.into_iter().collect::<Vec<_>>(),
            })
        })
        .collect()
}

#[doc(hidden)]
pub fn collect_gateway_memory_counts(
    home: &Path,
    policy: Option<&Policy>,
) -> (usize, usize, usize) {
    let Some(mem_rel) = policy
        .and_then(|p| p.session_governance.active_gateway())
        .map(|g| g.memory_index_json.as_str())
        .filter(|s| !s.trim().is_empty())
    else {
        return (0, 0, 0);
    };
    let idx_p = maint_core::expand_home_and_env(mem_rel, home);
    collect_memory_index_file_counts(&idx_p)
}

fn collect_memory_index_file_counts(idx_p: &Path) -> (usize, usize, usize) {
    let Ok(raw) = std::fs::read_to_string(idx_p) else {
        return (0, 0, 0);
    };
    let Ok(val) = maint_core::from_json_bytes::<Value>(maint_core::strip_utf8_bom(&raw).as_bytes())
    else {
        return (0, 0, 0);
    };
    let Some(files) = val.get("files").and_then(Value::as_object) else {
        return (0, 0, 0);
    };
    let mut tot = 0usize;
    let mut glob = 0usize;
    let mut proj = 0usize;
    for entry in files.values() {
        let scope = entry
            .get("memory")
            .and_then(|m| m.get("scope"))
            .and_then(Value::as_str)
            .unwrap_or("");
        tot += 1;
        if scope.starts_with("project:") {
            proj += 1;
        } else {
            glob += 1;
        }
    }
    (tot, glob, proj)
}
