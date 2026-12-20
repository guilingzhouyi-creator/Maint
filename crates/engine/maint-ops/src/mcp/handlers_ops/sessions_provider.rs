use crate::mcp::cached_policy_or_default;
use maint_core::config::OutPaths;
use maint_core::sync::read_json_no_bom;
use maint_observe::session_lifecycle::evaluate_session_lifecycle_due;
use maint_sessions::catalog::{
    list_cold_archives, open_sessions_catalog_readonly, query_recent_subagent_sessions,
    search_sessions_fts,
};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

pub(super) struct SqlSessionLedgerProvider;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionSearchReply<'a, H: Serialize> {
    ok: bool,
    query: &'a str,
    agent: Option<&'a str>,
    count: usize,
    hits: Vec<H>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionArchivesReply<A: Serialize> {
    ok: bool,
    count: usize,
    archives: Vec<A>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionGatewayReply<'a, G: Serialize, L: Serialize> {
    ok: bool,
    active_gateway: Option<&'a G>,
    gateways: &'a L,
    sessions_catalog_path: String,
    sessions_ir_path: String,
    sessions_ir_exists: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionTiersReply<'a, L: Serialize> {
    ok: bool,
    generated_at: Option<&'a Value>,
    tiers: Option<&'a Value>,
    lifecycle_status: L,
    reclaim_summary: Option<&'a Value>,
    reclaim_candidates: Vec<&'a Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionSubagentsReply<'a, C: Serialize, R: Serialize> {
    ok: bool,
    generated_at: Option<&'a Value>,
    subagent_gc_config: &'a C,
    subagent_summary: Option<&'a Value>,
    tiers: Option<&'a Value>,
    subagent_candidates: Vec<&'a Value>,
    recent_subagents: Vec<R>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionSummaryReply<'a, L: Serialize> {
    ok: bool,
    generated_at: Option<&'a Value>,
    totals: Option<&'a Value>,
    tiers: Option<&'a Value>,
    lifecycle_status: L,
    reclaim_summary: Option<&'a Value>,
    agents: Value,
}

fn ensure_ok_true(mut val: Value) -> Value {
    if let Some(obj) = val.as_object_mut() {
        obj.entry("ok".to_owned()).or_insert(Value::Bool(true));
    }
    val
}

impl maint_observe::facade::SessionLedgerProvider for SqlSessionLedgerProvider {
    fn query_sessions(
        &self,
        main_dir: &Path,
        out_dir: &Path,
        q: &maint_observe::facade::SessionSectionQuery<'_>,
    ) -> maint_core::Result<Value> {
        let limit = q.limit.clamp(1, 500);
        let query = q.query.unwrap_or("");
        let agent_filter = q.agent.map(str::trim).filter(|s| !s.is_empty());
        match q.section {
            "search" => {
                let con = open_sessions_catalog_readonly(out_dir)?;
                let hits = search_sessions_fts(&con, query, agent_filter, limit.max(1))?;
                Ok(maint_core::to_json_value(SessionSearchReply {
                    ok: true,
                    query,
                    agent: agent_filter,
                    count: hits.len(),
                    hits,
                })?)
            }
            "archives" => {
                let con = open_sessions_catalog_readonly(out_dir)?;
                let archives = list_cold_archives(&con, limit.max(1))?;
                Ok(maint_core::to_json_value(SessionArchivesReply {
                    ok: true,
                    count: archives.len(),
                    archives,
                })?)
            }
            "gateway" => {
                let pol = cached_policy_or_default(main_dir);
                let paths = OutPaths::new(out_dir);
                let ir_path = paths.sessions_ir_jsonl();
                Ok(maint_core::to_json_value(SessionGatewayReply {
                    ok: true,
                    active_gateway: pol.session_governance.active_gateway(),
                    gateways: &pol.session_governance.gateway_interop,
                    sessions_catalog_path: paths.sessions_catalog_sqlite().display().to_string(),
                    sessions_ir_path: ir_path.display().to_string(),
                    sessions_ir_exists: ir_path.is_file(),
                })?)
            }
            "tiers" | "reclaim" => {
                let pol = cached_policy_or_default(main_dir);
                let lifecycle_status = evaluate_session_lifecycle_due(out_dir, &pol);
                let p = OutPaths::new(out_dir).sessions_analytics_latest();
                let v: Value = read_json_no_bom(&p)?;
                let cands: Vec<&Value> = v
                    .get("reclaimCandidates")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter(|item| {
                                agent_filter.is_none_or(|af| {
                                    item.get("agent")
                                        .and_then(Value::as_str)
                                        .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                })
                            })
                            .take(limit)
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(maint_core::to_json_value(SessionTiersReply {
                    ok: true,
                    generated_at: v.get("generatedAt"),
                    tiers: v.get("tiers"),
                    lifecycle_status,
                    reclaim_summary: v.get("reclaimSummary"),
                    reclaim_candidates: cands,
                })?)
            }
            "subagents" => {
                let pol = cached_policy_or_default(main_dir);
                let p = OutPaths::new(out_dir).sessions_analytics_latest();
                let v: Value = read_json_no_bom(&p)?;
                let cands: Vec<&Value> = v
                    .get("reclaimCandidates")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter(|item| {
                                let is_sub = item
                                    .get("isSubagent")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false)
                                    || item
                                        .get("ruleId")
                                        .and_then(Value::as_str)
                                        .is_some_and(|r| r.contains("subagent"));
                                is_sub
                                    && agent_filter.is_none_or(|af| {
                                        item.get("agent")
                                            .and_then(Value::as_str)
                                            .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                    })
                            })
                            .take(limit)
                            .collect()
                    })
                    .unwrap_or_default();
                let recent_sub_rows = open_sessions_catalog_readonly(out_dir)
                    .ok()
                    .and_then(|con| query_recent_subagent_sessions(&con, agent_filter, limit).ok())
                    .unwrap_or_default();
                Ok(maint_core::to_json_value(SessionSubagentsReply {
                    ok: true,
                    generated_at: v.get("generatedAt"),
                    subagent_gc_config: &pol.session_governance.subagent_gc,
                    subagent_summary: v.get("subagentSummary"),
                    tiers: v.get("tiers"),
                    subagent_candidates: cands,
                    recent_subagents: recent_sub_rows,
                })?)
            }
            _ => {
                let pol = cached_policy_or_default(main_dir);
                let lifecycle_status = evaluate_session_lifecycle_due(out_dir, &pol);
                let p = OutPaths::new(out_dir).sessions_analytics_latest();
                let v: Value = read_json_no_bom(&p)?;
                if q.section == "all" {
                    let mut doc = ensure_ok_true(v);
                    if let Some(obj) = doc.as_object_mut() {
                        obj.insert(
                            "lifecycleStatus".to_owned(),
                            maint_core::to_json_value(&lifecycle_status).unwrap_or(Value::Null),
                        );
                    }
                    return Ok(doc);
                }
                let agents = v.get("agents").and_then(Value::as_array).map(|arr| {
                    Value::Array(
                        arr.iter()
                            .filter(|item| {
                                agent_filter.is_none_or(|af| {
                                    item.get("agent")
                                        .and_then(Value::as_str)
                                        .is_some_and(|a| a.eq_ignore_ascii_case(af))
                                })
                            })
                            .take(limit)
                            .cloned()
                            .collect(),
                    )
                });
                Ok(maint_core::to_json_value(SessionSummaryReply {
                    ok: true,
                    generated_at: v.get("generatedAt"),
                    totals: v.get("totals"),
                    tiers: v.get("tiers"),
                    lifecycle_status,
                    reclaim_summary: v.get("reclaimSummary"),
                    agents: agents
                        .unwrap_or_else(|| v.get("agents").cloned().unwrap_or(Value::Null)),
                })?)
            }
        }
    }
}
