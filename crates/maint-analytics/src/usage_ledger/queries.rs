use super::ingest::IngestStats;
use maint_core::error::Result;
use maint_core::math::round_n;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct LedgerSessionTokens {
    pub in_tokens: i64,
    pub out_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
    pub cost_usd: f64,
    pub requests: i64,
}

pub fn get_session_token_map(con: &Connection) -> Result<HashMap<String, LedgerSessionTokens>> {
    let mut smap = HashMap::new();
    let mut stmt = con.prepare(
        "SELECT lower(session), SUM(input_tokens), SUM(output_tokens), SUM(cache_read_tokens), \
         SUM(cache_write_tokens), SUM(reasoning_tokens), SUM(cost_usd), COUNT(*) \
         FROM api_calls WHERE session != '' GROUP BY session",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            LedgerSessionTokens {
                in_tokens: r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                out_tokens: r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                cache_read_tokens: r.get::<_, Option<i64>>(3)?.unwrap_or(0),
                cache_write_tokens: r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                reasoning_tokens: r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                cost_usd: round_n(r.get::<_, Option<f64>>(6)?.unwrap_or(0.0), 4),
                requests: r.get::<_, Option<i64>>(7)?.unwrap_or(0),
            },
        ))
    })?;
    for item in rows.flatten() {
        smap.insert(item.0, item.1);
    }
    Ok(smap)
}

#[derive(Debug, Clone)]
pub struct SessionRollupInput {
    pub agent: String,
    pub session: String,
    pub workspace: String,
    pub title: String,
    pub role: String,
    pub last_ts: f64,
    pub in_tokens: i64,
    pub out_tokens: i64,
    pub cache_tokens: i64,
    pub requests: i64,
}

pub fn upsert_session_rollups(con: &Connection, rows: &[SessionRollupInput]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let tx = con.unchecked_transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO session_rollups (agent, session, workspace, title, role, last_ts, in_tokens, out_tokens, cache_tokens, requests) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) \
             ON CONFLICT(agent, session) DO UPDATE SET \
             workspace=CASE WHEN excluded.workspace != '(no-workspace)' THEN excluded.workspace ELSE session_rollups.workspace END, \
             title=CASE WHEN excluded.title != '' THEN excluded.title ELSE session_rollups.title END, \
             last_ts=MAX(session_rollups.last_ts, excluded.last_ts), \
             in_tokens=MAX(session_rollups.in_tokens, excluded.in_tokens), \
             out_tokens=MAX(session_rollups.out_tokens, excluded.out_tokens), \
             cache_tokens=MAX(session_rollups.cache_tokens, excluded.cache_tokens), \
             requests=MAX(session_rollups.requests, excluded.requests)",
        )?;
        for r in rows {
            let sid = r.session.trim().to_ascii_lowercase();
            if sid.is_empty() {
                continue;
            }
            let ag = if r.agent.trim().is_empty() {
                "unknown".to_owned()
            } else {
                r.agent.trim().to_ascii_lowercase()
            };
            let title: String = r.title.chars().take(160).collect();
            let ws = if r.workspace.is_empty() {
                "(no-workspace)"
            } else {
                r.workspace.as_str()
            };
            let role = if r.role.is_empty() {
                "root"
            } else {
                r.role.as_str()
            };
            stmt.execute(params![
                ag,
                sid,
                ws,
                title,
                role,
                r.last_ts,
                r.in_tokens,
                r.out_tokens,
                r.cache_tokens,
                r.requests
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

#[inline]
pub(super) fn cache_hit_pct(in_tok: i64, cache_read_tok: i64) -> f64 {
    let denom = in_tok + cache_read_tok;
    if denom <= 0 {
        0.0
    } else {
        round_n(cache_read_tok as f64 * 100.0 / denom as f64, 1)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowTokenStats {
    pub requests: i64,
    #[serde(rename = "okRequests")]
    pub ok_requests: i64,
    #[serde(rename = "errorRequests")]
    pub error_requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheWriteTokens")]
    pub cache_write_tokens: i64,
    #[serde(rename = "reasoningTokens")]
    pub reasoning_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
    pub credits: f64,
}

pub(super) fn query_window_stats(con: &Connection, min_epoch: f64) -> Result<WindowTokenStats> {
    con.query_row(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END),0), \
         COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
         COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0), \
         COALESCE(SUM(reasoning_tokens),0), COALESCE(SUM(cost_usd),0.0), COALESCE(SUM(credits),0.0) \
         FROM api_calls WHERE epoch >= ?1",
        params![min_epoch],
        |r| {
            let reqs: i64 = r.get(0)?;
            let errs: i64 = r.get(1)?;
            let i_t: i64 = r.get(2)?;
            let o_t: i64 = r.get(3)?;
            let cr_t: i64 = r.get(4)?;
            let cw_t: i64 = r.get(5)?;
            let r_t: i64 = r.get(6)?;
            let cost: f64 = r.get(7)?;
            let cred: f64 = r.get(8)?;
            Ok(WindowTokenStats {
                requests: reqs,
                ok_requests: (reqs - errs).max(0),
                error_requests: errs,
                in_tokens: i_t,
                out_tokens: o_t,
                cache_read_tokens: cr_t,
                cache_write_tokens: cw_t,
                reasoning_tokens: r_t,
                cache_hit_pct: cache_hit_pct(i_t, cr_t),
                cost_usd: round_n(cost, 4),
                credits: round_n(cred, 4),
            })
        },
    )
    .map_err(Into::into)
}

#[derive(Debug, Clone, Serialize)]
pub struct FallbackUnindexed {
    pub count: usize,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheTokens")]
    pub cache_tokens: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentTokenRow {
    pub agent: String,
    pub requests: i64,
    #[serde(rename = "errorRequests")]
    pub error_requests: i64,
    pub sessions: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "reasoningTokens")]
    pub reasoning_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelTokenRow {
    pub model: String,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceTokenRow {
    pub workspace: String,
    pub sessions: usize,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyTokenRow {
    pub day: String,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MonthlyTokenRow {
    pub month: String,
    pub requests: i64,
    #[serde(rename = "inTokens")]
    pub in_tokens: i64,
    #[serde(rename = "outTokens")]
    pub out_tokens: i64,
    #[serde(rename = "cacheReadTokens")]
    pub cache_read_tokens: i64,
    #[serde(rename = "cacheHitPct")]
    pub cache_hit_pct: f64,
    #[serde(rename = "costUsd")]
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenAnalyticsReport {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub ingest: IngestStats,
    #[serde(rename = "allTime")]
    pub all_time: WindowTokenStats,
    pub last24h: WindowTokenStats,
    pub last7d: WindowTokenStats,
    pub last30d: WindowTokenStats,
    #[serde(rename = "fallbackUnindexedSessions")]
    pub fallback_unindexed_sessions: FallbackUnindexed,
    #[serde(rename = "byAgent")]
    pub by_agent: Vec<AgentTokenRow>,
    #[serde(rename = "byModel")]
    pub by_model: Vec<ModelTokenRow>,
    #[serde(rename = "byWorkspace")]
    pub by_workspace: Vec<WorkspaceTokenRow>,
    pub daily14d: Vec<DailyTokenRow>,
    pub monthly: Vec<MonthlyTokenRow>,
}

pub struct BuiltTokenAnalytics {
    pub report: TokenAnalyticsReport,
    pub json_path: PathBuf,
    pub md_path: PathBuf,
}
