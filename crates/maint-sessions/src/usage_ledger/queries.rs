use super::ingest::IngestStats;
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::FastHashMap;
use rusqlite::{params, Connection};
use serde::Serialize;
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

pub fn get_session_token_map(con: &Connection) -> Result<FastHashMap<String, LedgerSessionTokens>> {
    let mut smap = FastHashMap::default();
    let mut stmt = con.prepare(
        "SELECT lower(session), SUM(input_tokens), SUM(output_tokens), SUM(cache_read_tokens), \
         SUM(cache_write_tokens), SUM(reasoning_tokens), SUM(cost_usd), COUNT(*) \
         FROM api_calls WHERE session != '' GROUP BY lower(session)",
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
        let mut sid_buf = String::with_capacity(64);
        let mut ag_buf = String::with_capacity(32);
        for r in rows {
            let sid_trimmed = r.session.trim();
            if sid_trimmed.is_empty() {
                continue;
            }
            sid_buf.clear();
            sid_buf.push_str(sid_trimmed);
            sid_buf.make_ascii_lowercase();
            let ag_trimmed = r.agent.trim();
            let ag: &str = if ag_trimmed.is_empty() {
                "unknown"
            } else {
                ag_buf.clear();
                ag_buf.push_str(ag_trimmed);
                ag_buf.make_ascii_lowercase();
                ag_buf.as_str()
            };
            let title: &str = match r.title.char_indices().nth(160) {
                Some((cut, _)) => &r.title[..cut],
                None => &r.title,
            };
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
                sid_buf.as_str(),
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

#[derive(Debug, Clone)]
pub(super) struct AllWindowTokenStats {
    pub(super) all_time: WindowTokenStats,
    pub(super) last30d: WindowTokenStats,
    pub(super) last7d: WindowTokenStats,
    pub(super) last24h: WindowTokenStats,
}

fn build_win_stats_from_row(
    r: &rusqlite::Row<'_>,
    base: usize,
) -> rusqlite::Result<WindowTokenStats> {
    let reqs: i64 = r.get(base)?;
    let errs: i64 = r.get(base + 1)?;
    let i_t: i64 = r.get(base + 2)?;
    let o_t: i64 = r.get(base + 3)?;
    let cr_t: i64 = r.get(base + 4)?;
    let cw_t: i64 = r.get(base + 5)?;
    let r_t: i64 = r.get(base + 6)?;
    let cost: f64 = r.get(base + 7)?;
    let cred: f64 = r.get(base + 8)?;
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
}

/// Compute all 4 time-window aggregations (`all`, `30d`, `7d`, `24h`) across live `api_calls` + archived `api_calls_rollups`.
pub(super) fn query_all_window_stats(
    con: &Connection,
    min_30d: f64,
    min_7d: f64,
    min_24h: f64,
) -> Result<AllWindowTokenStats> {
    con.query_row(
        "SELECT \
         COALESCE(SUM(req_all),0), COALESCE(SUM(err_all),0), COALESCE(SUM(in_all),0), COALESCE(SUM(out_all),0), COALESCE(SUM(cr_all),0), COALESCE(SUM(cw_all),0), COALESCE(SUM(r_all),0), COALESCE(SUM(cost_all),0.0), COALESCE(SUM(cred_all),0.0), \
         COALESCE(SUM(req_30d),0), COALESCE(SUM(err_30d),0), COALESCE(SUM(in_30d),0), COALESCE(SUM(out_30d),0), COALESCE(SUM(cr_30d),0), COALESCE(SUM(cw_30d),0), COALESCE(SUM(r_30d),0), COALESCE(SUM(cost_30d),0.0), COALESCE(SUM(cred_30d),0.0), \
         COALESCE(SUM(req_7d),0), COALESCE(SUM(err_7d),0), COALESCE(SUM(in_7d),0), COALESCE(SUM(out_7d),0), COALESCE(SUM(cr_7d),0), COALESCE(SUM(cw_7d),0), COALESCE(SUM(r_7d),0), COALESCE(SUM(cost_7d),0.0), COALESCE(SUM(cred_7d),0.0), \
         COALESCE(SUM(req_24h),0), COALESCE(SUM(err_24h),0), COALESCE(SUM(in_24h),0), COALESCE(SUM(out_24h),0), COALESCE(SUM(cr_24h),0), COALESCE(SUM(cw_24h),0), COALESCE(SUM(r_24h),0), COALESCE(SUM(cost_24h),0.0), COALESCE(SUM(cred_24h),0.0) \
         FROM ( \
           SELECT \
             COUNT(*) AS req_all, COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END),0) AS err_all, COALESCE(SUM(input_tokens),0) AS in_all, COALESCE(SUM(output_tokens),0) AS out_all, COALESCE(SUM(cache_read_tokens),0) AS cr_all, COALESCE(SUM(cache_write_tokens),0) AS cw_all, COALESCE(SUM(reasoning_tokens),0) AS r_all, COALESCE(SUM(cost_usd),0.0) AS cost_all, COALESCE(SUM(credits),0.0) AS cred_all, \
             COALESCE(SUM(CASE WHEN epoch >= ?1 THEN 1 ELSE 0 END),0) AS req_30d, COALESCE(SUM(CASE WHEN epoch >= ?1 AND is_error=1 THEN 1 ELSE 0 END),0) AS err_30d, COALESCE(SUM(CASE WHEN epoch >= ?1 THEN input_tokens ELSE 0 END),0) AS in_30d, COALESCE(SUM(CASE WHEN epoch >= ?1 THEN output_tokens ELSE 0 END),0) AS out_30d, COALESCE(SUM(CASE WHEN epoch >= ?1 THEN cache_read_tokens ELSE 0 END),0) AS cr_30d, COALESCE(SUM(CASE WHEN epoch >= ?1 THEN cache_write_tokens ELSE 0 END),0) AS cw_30d, COALESCE(SUM(CASE WHEN epoch >= ?1 THEN reasoning_tokens ELSE 0 END),0) AS r_30d, COALESCE(SUM(CASE WHEN epoch >= ?1 THEN cost_usd ELSE 0.0 END),0.0) AS cost_30d, COALESCE(SUM(CASE WHEN epoch >= ?1 THEN credits ELSE 0.0 END),0.0) AS cred_30d, \
             COALESCE(SUM(CASE WHEN epoch >= ?2 THEN 1 ELSE 0 END),0) AS req_7d, COALESCE(SUM(CASE WHEN epoch >= ?2 AND is_error=1 THEN 1 ELSE 0 END),0) AS err_7d, COALESCE(SUM(CASE WHEN epoch >= ?2 THEN input_tokens ELSE 0 END),0) AS in_7d, COALESCE(SUM(CASE WHEN epoch >= ?2 THEN output_tokens ELSE 0 END),0) AS out_7d, COALESCE(SUM(CASE WHEN epoch >= ?2 THEN cache_read_tokens ELSE 0 END),0) AS cr_7d, COALESCE(SUM(CASE WHEN epoch >= ?2 THEN cache_write_tokens ELSE 0 END),0) AS cw_7d, COALESCE(SUM(CASE WHEN epoch >= ?2 THEN reasoning_tokens ELSE 0 END),0) AS r_7d, COALESCE(SUM(CASE WHEN epoch >= ?2 THEN cost_usd ELSE 0.0 END),0.0) AS cost_7d, COALESCE(SUM(CASE WHEN epoch >= ?2 THEN credits ELSE 0.0 END),0.0) AS cred_7d, \
             COALESCE(SUM(CASE WHEN epoch >= ?3 THEN 1 ELSE 0 END),0) AS req_24h, COALESCE(SUM(CASE WHEN epoch >= ?3 AND is_error=1 THEN 1 ELSE 0 END),0) AS err_24h, COALESCE(SUM(CASE WHEN epoch >= ?3 THEN input_tokens ELSE 0 END),0) AS in_24h, COALESCE(SUM(CASE WHEN epoch >= ?3 THEN output_tokens ELSE 0 END),0) AS out_24h, COALESCE(SUM(CASE WHEN epoch >= ?3 THEN cache_read_tokens ELSE 0 END),0) AS cr_24h, COALESCE(SUM(CASE WHEN epoch >= ?3 THEN cache_write_tokens ELSE 0 END),0) AS cw_24h, COALESCE(SUM(CASE WHEN epoch >= ?3 THEN reasoning_tokens ELSE 0 END),0) AS r_24h, COALESCE(SUM(CASE WHEN epoch >= ?3 THEN cost_usd ELSE 0.0 END),0.0) AS cost_24h, COALESCE(SUM(CASE WHEN epoch >= ?3 THEN credits ELSE 0.0 END),0.0) AS cred_24h \
           FROM api_calls \
           UNION ALL \
           SELECT \
             COALESCE(SUM(requests),0), COALESCE(SUM(error_requests),0), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0), COALESCE(SUM(reasoning_tokens),0), COALESCE(SUM(cost_usd),0.0), COALESCE(SUM(credits),0.0), \
             COALESCE(SUM(CASE WHEN max_epoch >= ?1 THEN requests ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?1 THEN error_requests ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?1 THEN input_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?1 THEN output_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?1 THEN cache_read_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?1 THEN cache_write_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?1 THEN reasoning_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?1 THEN cost_usd ELSE 0.0 END),0.0), COALESCE(SUM(CASE WHEN max_epoch >= ?1 THEN credits ELSE 0.0 END),0.0), \
             COALESCE(SUM(CASE WHEN max_epoch >= ?2 THEN requests ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?2 THEN error_requests ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?2 THEN input_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?2 THEN output_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?2 THEN cache_read_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?2 THEN cache_write_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?2 THEN reasoning_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?2 THEN cost_usd ELSE 0.0 END),0.0), COALESCE(SUM(CASE WHEN max_epoch >= ?2 THEN credits ELSE 0.0 END),0.0), \
             COALESCE(SUM(CASE WHEN max_epoch >= ?3 THEN requests ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?3 THEN error_requests ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?3 THEN input_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?3 THEN output_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?3 THEN cache_read_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?3 THEN cache_write_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?3 THEN reasoning_tokens ELSE 0 END),0), COALESCE(SUM(CASE WHEN max_epoch >= ?3 THEN cost_usd ELSE 0.0 END),0.0), COALESCE(SUM(CASE WHEN max_epoch >= ?3 THEN credits ELSE 0.0 END),0.0) \
           FROM api_calls_rollups \
         )",
        params![min_30d, min_7d, min_24h],
        |r| {
            Ok(AllWindowTokenStats {
                all_time: build_win_stats_from_row(r, 0)?,
                last30d: build_win_stats_from_row(r, 9)?,
                last7d: build_win_stats_from_row(r, 18)?,
                last24h: build_win_stats_from_row(r, 27)?,
            })
        },
    )
    .map_err(Into::into)
}

pub fn query_window_stats_range(
    con: &Connection,
    start_epoch: f64,
    end_epoch: f64,
) -> Result<WindowTokenStats> {
    con.query_row(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END),0), \
         COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
         COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0), \
         COALESCE(SUM(reasoning_tokens),0), COALESCE(SUM(cost_usd),0.0), COALESCE(SUM(credits),0.0) \
         FROM api_calls WHERE epoch >= ?1 AND epoch <= ?2",
        params![start_epoch, end_epoch],
        |r| build_win_stats_from_row(r, 0),
    )
    .map_err(Into::into)
}

/// Time-bucket row `(bucket_key, requests, in_tokens, cache_read_tokens, cost_usd)`.
pub type TokenBucketRow = (String, i64, i64, i64, f64);

/// Bucket `(bucketKey, requests, inTokens, cacheReadTokens, costUsd)` within `[start_epoch, end_epoch]` using `tz_offset_minutes`.
pub fn query_token_buckets_range(
    con: &Connection,
    start_epoch: f64,
    end_epoch: f64,
    tz_offset_minutes: i32,
    hourly: bool,
) -> Result<Vec<TokenBucketRow>> {
    let fmt = if hourly { "%Y-%m-%dT%H:00" } else { "%Y-%m-%d" };
    let shift_sec = i64::from(tz_offset_minutes) * 60;
    let mut st = con.prepare(
        "SELECT strftime(?1, datetime(CAST(epoch + ?2 AS INTEGER), 'unixepoch')), \
         COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cost_usd),0.0) \
         FROM api_calls WHERE epoch >= ?3 AND epoch <= ?4 GROUP BY 1 ORDER BY 1 ASC",
    )?;
    let rows = st.query_map(params![fmt, shift_sec, start_epoch, end_epoch], |r| {
        Ok((
            r.get::<_, Option<String>>(0)?.unwrap_or_default(),
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            round_n(r.get::<_, f64>(4)?, 4),
        ))
    })?;
    Ok(rows.flatten().filter(|x| !x.0.is_empty()).collect())
}

/// Query top agents within `[start_epoch, end_epoch]` ordered by request count & USD cost.
pub fn query_top_agents_range(
    con: &Connection,
    start_epoch: f64,
    end_epoch: f64,
    limit: usize,
) -> Result<Vec<AgentTokenRow>> {
    let mut st = con.prepare(
        "SELECT agent, COUNT(*), COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END),0), \
         COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
         COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(reasoning_tokens),0), \
         COALESCE(SUM(cost_usd),0.0), COUNT(DISTINCT CASE WHEN session != '' THEN session END) \
         FROM api_calls WHERE epoch >= ?1 AND epoch <= ?2 GROUP BY agent ORDER BY cost_usd DESC, COUNT(*) DESC LIMIT ?3",
    )?;
    let rows = st.query_map(params![start_epoch, end_epoch, limit.max(1) as i64], |r| {
        let i_v: i64 = r.get(3)?;
        let cr_v: i64 = r.get(5)?;
        Ok(AgentTokenRow {
            agent: r.get(0)?,
            requests: r.get(1)?,
            error_requests: r.get(2)?,
            sessions: r.get(8)?,
            in_tokens: i_v,
            out_tokens: r.get(4)?,
            cache_read_tokens: cr_v,
            reasoning_tokens: r.get(6)?,
            cache_hit_pct: cache_hit_pct(i_v, cr_v),
            cost_usd: round_n(r.get::<_, f64>(7)?, 4),
        })
    })?;
    Ok(rows.flatten().collect())
}

#[cfg(test)]
fn query_window_stats(con: &Connection, min_epoch: f64) -> Result<WindowTokenStats> {
    con.query_row(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END),0), \
         COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
         COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0), \
         COALESCE(SUM(reasoning_tokens),0), COALESCE(SUM(cost_usd),0.0), COALESCE(SUM(credits),0.0) \
         FROM api_calls WHERE epoch >= ?1",
        params![min_epoch],
        |r| build_win_stats_from_row(r, 0),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage_ledger::ingest::open_ledger;

    #[test]
    fn single_pass_window_query_matches_individual_window_queries() {
        let Ok(td) = tempfile::tempdir() else { return };
        let Ok(con) = open_ledger(&td.path().join("ledger.sqlite")) else {
            return;
        };
        let now = 1_800_000_000.0_f64;
        let samples = [
            (
                "k1",
                now - 3600.0,
                "2026-11-30",
                "2026-11",
                100i64,
                20i64,
                300i64,
                0.01,
                0i64,
            ),
            (
                "k2",
                now - 3.0 * 86_400.0,
                "2026-11-27",
                "2026-11",
                200,
                40,
                500,
                0.02,
                1,
            ),
            (
                "k3",
                now - 15.0 * 86_400.0,
                "2026-11-15",
                "2026-11",
                400,
                80,
                900,
                0.04,
                0,
            ),
            (
                "k4",
                now - 45.0 * 86_400.0,
                "2026-10-16",
                "2026-10",
                800,
                160,
                1000,
                0.08,
                0,
            ),
        ];
        for (k, ep, day, mo, it, ot, cr, cost, err) in samples {
            assert!(con
                .execute(
                    "INSERT INTO api_calls (call_key, ts, epoch, day, month, source, agent, model, provider, session, input_tokens, output_tokens, cache_read_tokens, cost_usd, is_error) \
                     VALUES (?1, 't', ?2, ?3, ?4, 'gw', 'agy', 'm', 'p', 's1', ?5, ?6, ?7, ?8, ?9)",
                    params![k, ep, day, mo, it, ot, cr, cost, err],
                )
                .is_ok());
        }
        let Ok(all_res) = query_all_window_stats(
            &con,
            now - 30.0 * 86_400.0,
            now - 7.0 * 86_400.0,
            now - 86_400.0,
        ) else {
            return;
        };
        let ref_all = query_window_stats(&con, 0.0).ok();
        let ref_30d = query_window_stats(&con, now - 30.0 * 86_400.0).ok();
        let ref_7d = query_window_stats(&con, now - 7.0 * 86_400.0).ok();
        let ref_24h = query_window_stats(&con, now - 86_400.0).ok();
        assert_eq!(
            all_res.all_time.requests,
            ref_all.as_ref().map_or(-1, |x| x.requests)
        );
        assert_eq!(
            all_res.all_time.in_tokens,
            ref_all.as_ref().map_or(-1, |x| x.in_tokens)
        );
        assert_eq!(
            all_res.last30d.requests,
            ref_30d.as_ref().map_or(-1, |x| x.requests)
        );
        assert_eq!(
            all_res.last7d.error_requests,
            ref_7d.as_ref().map_or(-1, |x| x.error_requests)
        );
        assert_eq!(
            all_res.last24h.in_tokens,
            ref_24h.as_ref().map_or(-1, |x| x.in_tokens)
        );
        assert!(
            (all_res.last30d.cost_usd - ref_30d.as_ref().map_or(0.0, |x| x.cost_usd)).abs() < 1e-6
        );
    }
}
