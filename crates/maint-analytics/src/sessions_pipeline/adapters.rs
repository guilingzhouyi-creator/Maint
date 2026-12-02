use crate::charts::round_n;
use crate::sessions_antigravity::{
    collect_antigravity_family, join_native_rel, mb_f, stat_file_ntfs, AgentStats,
    AntigravityCollectCtx, SessionIndexRow,
};
use crate::sessions_core::WorkspaceNormCfg;
use crate::sessions_other::{
    collect_codex_family, collect_misc_light_agent, collect_sqlite_opencode_or_zcode,
    collect_workbuddy_or_dsh, CodexCollectCtx, SqliteAgentCtx,
};
use crate::usage_ledger::LedgerSessionTokens;
use maint_core::config::{expand_env_vars, AgentAdapterSpec, GeminiGovCfg, Policy};
use rayon::prelude::*;
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct MagpieRequestArchiveCands {
    #[serde(rename = "totalFiles")]
    pub total_files: usize,
    #[serde(rename = "totalPhysicalMb")]
    pub total_physical_mb: f64,
    #[serde(rename = "compactCount")]
    pub compact_count: usize,
    #[serde(rename = "compactTargetLogicalMb")]
    pub compact_target_logical_mb: f64,
    #[serde(rename = "compactEstSavedMb")]
    pub compact_est_saved_mb: f64,
    #[serde(rename = "compactPaths")]
    pub compact_paths: Vec<String>,
    #[serde(rename = "pruneFilesCount")]
    pub prune_files_count: usize,
    #[serde(rename = "prunePhysicalMb")]
    pub prune_physical_mb: f64,
    #[serde(rename = "pruneFiles")]
    pub prune_files: Vec<String>,
}

pub(super) fn scan_magpie_request_archive(
    home: &Path,
    comp_days: f64,
    prune_days: f64,
    now_ts: f64,
) -> MagpieRequestArchiveCands {
    let ra_dir = home.join(".config").join("magpie").join("request-archive");
    let mut candidate_files: Vec<PathBuf> = Vec::new();
    if ra_dir.is_dir() {
        let mut stack = vec![ra_dir];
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
                    candidate_files.push(p);
                }
            }
        }
    }
    enum RaFileClass {
        Compact(String, u64),
        Prune(String, u64),
        Keep,
    }
    let total_files = candidate_files.len();
    let per_file: Vec<(u64, RaFileClass)> = candidate_files
        .into_par_iter()
        .map(|p| {
            let (l, p_sz, is_c, mt) = stat_file_ntfs(&p);
            let age_d = ((now_ts - mt) / 86_400.0).max(0.0);
            if age_d >= prune_days {
                (p_sz, RaFileClass::Prune(p.display().to_string(), p_sz))
            } else if age_d >= comp_days && !is_c && l >= 8192 {
                (p_sz, RaFileClass::Compact(p.display().to_string(), l))
            } else {
                (p_sz, RaFileClass::Keep)
            }
        })
        .collect();

    let mut comp_paths = Vec::new();
    let mut comp_logical = 0u64;
    let mut prune_files = Vec::new();
    let mut prune_physical = 0u64;
    let mut total_physical = 0u64;
    for (p_sz, cls) in per_file {
        total_physical += p_sz;
        match cls {
            RaFileClass::Compact(cp, l) => {
                comp_paths.push(cp);
                comp_logical += l;
            }
            RaFileClass::Prune(pp, ps) => {
                prune_files.push(pp);
                prune_physical += ps;
            }
            RaFileClass::Keep => {}
        }
    }
    let cl_mb = mb_f(comp_logical);
    MagpieRequestArchiveCands {
        total_files,
        total_physical_mb: mb_f(total_physical),
        compact_count: comp_paths.len(),
        compact_target_logical_mb: cl_mb,
        compact_est_saved_mb: round_n(cl_mb * 0.75, 1),
        compact_paths: comp_paths,
        prune_files_count: prune_files.len(),
        prune_physical_mb: mb_f(prune_physical),
        prune_files,
    }
}

pub(super) fn load_magpie_tracking(home: &Path) -> (HashSet<String>, HashSet<String>) {
    let mut distill_ids = HashSet::new();
    let dp = home.join(".config").join("magpie").join("distill.json");
    if let Ok(obj) = maint_core::sync::read_json_no_bom::<Value>(&dp) {
        if let Some(done) = obj.get("done").and_then(Value::as_object) {
            for k in done.keys() {
                if let Some((_, tail)) = k.split_once('/') {
                    distill_ids.insert(tail.to_owned());
                }
            }
        }
    }
    let mut gob_stems = HashSet::new();
    let c15 = home.join(".cache").join("magpie").join("calls-v15");
    if let Ok(rd) = std::fs::read_dir(&c15) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("gob") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    gob_stems.insert(stem.to_owned());
                }
            }
        }
    }
    (distill_ids, gob_stems)
}

fn spec(
    id: &str,
    kind: &str,
    stores: &[&str],
    bins: &[&str],
    db_rel: &str,
    extra: &[&str],
    rollout: &str,
) -> AgentAdapterSpec {
    AgentAdapterSpec {
        id: id.to_owned(),
        kind: kind.to_owned(),
        store_paths: stores.iter().map(|s| (*s).to_owned()).collect(),
        bin_paths: bins.iter().map(|s| (*s).to_owned()).collect(),
        db_rel: db_rel.to_owned(),
        extra_cache_dirs: extra.iter().map(|s| (*s).to_owned()).collect(),
        rollout_rel: rollout.to_owned(),
        enabled: true,
    }
}

/// Built-in declarative adapter table used when `policy.agent_adapters` is empty.
#[must_use]
pub fn default_agent_adapters() -> Vec<AgentAdapterSpec> {
    vec![
        spec(
            "antigravity",
            "antigravity",
            &["~/.gemini/antigravity"],
            &["~/.gemini/bin"],
            "",
            &[],
            "",
        ),
        spec(
            "antigravity-ide",
            "antigravity",
            &["~/.gemini/antigravity-ide"],
            &[],
            "",
            &[],
            "",
        ),
        spec(
            "antigravity-cli",
            "antigravity",
            &["~/.gemini/antigravity-cli"],
            &[],
            "",
            &[],
            "",
        ),
        spec("codex", "codex", &["~/.codex"], &[], "", &[], ""),
        spec(
            "codex-vscode",
            "codex",
            &["~/.codex-vscode"],
            &[],
            "",
            &[],
            "",
        ),
        spec(
            "opencode",
            "sqlite",
            &["~/.local/share/opencode"],
            &[],
            "opencode.db",
            &[],
            "",
        ),
        spec(
            "zcode",
            "sqlite",
            &["~/.zcode"],
            &[],
            "cli/db/db.sqlite|v2/db/db.sqlite",
            &["%APPDATA%\\ZCode"],
            "cli/rollout",
        ),
        spec(
            "workbuddy",
            "workbuddy",
            &["~/.workbuddy"],
            &[],
            "",
            &[],
            "",
        ),
        spec("dsh", "workbuddy", &["~/.dsh"], &[], "", &[], ""),
        spec("pi", "light", &["~/.pi"], &[], "", &[], ""),
        spec("copilot-cli", "light", &["~/.copilot"], &[], "", &[], ""),
        spec("claude", "light", &["~/.claude"], &[], "", &[], ""),
        spec("cc-switch", "light", &["~/.cc-switch"], &[], "", &[], ""),
    ]
}

/// Resolve active agent adapters from policy (falling back to built-in defaults when unconfigured).
#[must_use]
pub fn resolve_effective_adapters(policy: Option<&Policy>) -> Vec<AgentAdapterSpec> {
    let configured = policy.map(|p| p.agent_adapters.as_slice()).unwrap_or(&[]);
    let list = if configured.is_empty() {
        default_agent_adapters()
    } else {
        configured.to_vec()
    };
    list.into_iter().filter(|a| a.enabled).collect()
}

pub(super) fn expand_adapter_path(raw: &str, home: &Path, roam_app: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
        .or_else(|| trimmed.strip_prefix("$HOME/"))
        .or_else(|| trimmed.strip_prefix("$HOME\\"))
    {
        return rest
            .split(['/', '\\'])
            .filter(|p| !p.is_empty())
            .fold(home.to_path_buf(), |acc, seg| acc.join(seg));
    }
    if trimmed.contains("%APPDATA%") || trimmed.contains("%appdata%") {
        let rep = trimmed
            .replace("%APPDATA%", &roam_app.to_string_lossy())
            .replace("%appdata%", &roam_app.to_string_lossy());
        return PathBuf::from(expand_env_vars(&rep));
    }
    PathBuf::from(expand_env_vars(trimmed))
}

pub(super) struct AdapterCollectArgs<'a> {
    pub home: &'a Path,
    pub roam_app: &'a Path,
    pub mode: &'a str,
    pub hot_days: i64,
    pub comp_days: i64,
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

pub(super) fn collect_by_adapter_specs(
    adapters: &[AgentAdapterSpec],
    args: &mut AdapterCollectArgs<'_>,
) -> (Vec<SessionIndexRow>, Vec<AgentStats>) {
    let mut all_rows: Vec<SessionIndexRow> = Vec::new();
    let mut agent_stats: Vec<AgentStats> = Vec::new();

    for spec in adapters {
        let store_dir = spec
            .store_paths
            .iter()
            .map(|p| expand_adapter_path(p, args.home, args.roam_app))
            .find(|p| p.exists());
        let Some(base_dir) = store_dir else {
            continue;
        };
        let bin_dir = spec
            .bin_paths
            .iter()
            .map(|p| expand_adapter_path(p, args.home, args.roam_app))
            .find(|p| p.exists());

        match spec.kind.to_ascii_lowercase().as_str() {
            "antigravity" => {
                let mut ctx = AntigravityCollectCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    bin_dir: bin_dir.as_deref(),
                    mode: args.mode,
                    hot_days: args.hot_days,
                    policy_cfg: args.policy_cfg,
                    noise_keywords: args.noise_keywords,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    active_conv: args.active_conv,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_antigravity_family(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            "codex" => {
                let mut ctx = CodexCollectCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    mode: args.mode,
                    hot_days: args.hot_days,
                    comp_days: args.comp_days,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_codex_family(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            "workbuddy" | "dsh" | "codex_compact" => {
                let mut ctx = CodexCollectCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    mode: args.mode,
                    hot_days: args.hot_days,
                    comp_days: args.comp_days,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_workbuddy_or_dsh(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            "sqlite" => {
                let db_cands: Vec<&str> = spec
                    .db_rel
                    .split(['|', ','])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                let picked_db = db_cands
                    .iter()
                    .copied()
                    .find(|rel| join_native_rel(&base_dir, rel).is_file())
                    .or_else(|| db_cands.first().copied())
                    .unwrap_or("db.sqlite");
                let extra: Vec<PathBuf> = spec
                    .extra_cache_dirs
                    .iter()
                    .map(|p| expand_adapter_path(p, args.home, args.roam_app))
                    .collect();
                let rollout = (!spec.rollout_rel.trim().is_empty())
                    .then(|| join_native_rel(&base_dir, &spec.rollout_rel));
                let mut ctx = SqliteAgentCtx {
                    agent_name: &spec.id,
                    base_dir: &base_dir,
                    db_rel: picked_db,
                    extra_cache_dirs: &extra,
                    rollout_dir: rollout.as_deref(),
                    mode: args.mode,
                    hot_days: args.hot_days,
                    comp_days: args.comp_days,
                    gob_stems: args.gob_stems,
                    mp_distill_ids: args.mp_distill_ids,
                    distilled_root: args.distilled_root,
                    db_cache: args.db_cache,
                    ledger_sess_map: args.ledger_sess_map,
                    workspace_norm: args.workspace_norm,
                };
                let (r, s) = collect_sqlite_opencode_or_zcode(&mut ctx);
                all_rows.extend(r);
                agent_stats.push(s);
            }
            _ => {
                let (r, s) =
                    collect_misc_light_agent(&spec.id, &base_dir, args.comp_days, args.gob_stems);
                all_rows.extend(r);
                agent_stats.push(s);
            }
        }
    }

    (all_rows, agent_stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_agent_adapter_spec_overrides_defaults_and_discovers_light_store() {
        let dir = tempfile::tempdir().ok();
        assert!(dir.is_some());
        let Some(td) = dir else { return };
        let home = td.path();
        let custom_store = home.join(".my-agent");
        assert!(std::fs::create_dir_all(&custom_store).is_ok());
        assert!(std::fs::write(custom_store.join("trace.jsonl"), "{}\n").is_ok());

        let pol = Policy {
            agent_adapters: vec![
                spec("my-agent", "light", &["~/.my-agent"], &[], "", &[], ""),
                AgentAdapterSpec {
                    enabled: false,
                    ..spec(
                        "disabled-agent",
                        "light",
                        &["~/.disabled"],
                        &[],
                        "",
                        &[],
                        "",
                    )
                },
            ],
            ..Default::default()
        };
        let effective = resolve_effective_adapters(Some(&pol));
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].id, "my-agent");

        let mut db_cache = HashMap::new();
        let gob_stems = HashSet::new();
        let mp_ids = HashSet::new();
        let ledger_map = HashMap::new();
        let ws_norm = WorkspaceNormCfg::default();
        let roam = home.join("Roaming");
        let dist = td.path().join("dist");
        let mut args = AdapterCollectArgs {
            home,
            roam_app: &roam,
            mode: "audit",
            hot_days: 3,
            comp_days: 3,
            policy_cfg: &pol.gemini_governance,
            noise_keywords: &pol.dev_memory_sync.noise_keywords,
            gob_stems: &gob_stems,
            mp_distill_ids: &mp_ids,
            distilled_root: &dist,
            db_cache: &mut db_cache,
            active_conv: "",
            ledger_sess_map: &ledger_map,
            workspace_norm: &ws_norm,
        };
        let (_rows, stats) = collect_by_adapter_specs(&effective, &mut args);
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].agent, "my-agent");
    }
}
