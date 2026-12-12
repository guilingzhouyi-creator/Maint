use super::ingest::{now_unix_secs, IngestStats};
use super::queries::{
    cache_hit_pct, query_all_window_stats, AgentTokenRow, BuiltTokenAnalytics, DailyTokenRow,
    FallbackUnindexed, ModelTokenRow, MonthlyTokenRow, TokenAnalyticsReport, WorkspaceTokenRow,
};
use maint_core::error::Result;
use maint_core::math::{fmt_commas_u64, fmt_commas_usd, round_n};
use maint_core::sync::write_atomic_utf8;
use maint_core::UtcTimestamp;
use maint_core::{FastHashMap, FastHashSet};
use rusqlite::Connection;
use std::path::Path;

pub fn build_token_analytics(
    con: &Connection,
    out_dir: &Path,
    ingest_stats: IngestStats,
    now_ts: Option<f64>,
) -> Result<BuiltTokenAnalytics> {
    let now_epoch = now_ts.unwrap_or_else(now_unix_secs);
    let win_all = query_all_window_stats(
        con,
        now_epoch - 30.0 * 86_400.0,
        now_epoch - 7.0 * 86_400.0,
        now_epoch - 86_400.0,
    )?;
    let all_time = win_all.all_time;
    let win_30d = win_all.last30d;
    let win_7d = win_all.last7d;
    let win_24h = win_all.last24h;

    let mut by_agent = Vec::new();
    {
        let mut st = con.prepare_cached(
            "SELECT agg.agent, SUM(agg.reqs), SUM(agg.errs), SUM(agg.in_t), SUM(agg.out_t), \
             SUM(agg.cr_t), SUM(agg.r_t), SUM(agg.cost), \
             MAX(COUNT(DISTINCT CASE WHEN agg.sess != '' THEN agg.sess END), COALESCE(sr_cnt.cnt, 0)) \
             FROM ( \
               SELECT agent, session AS sess, 1 AS reqs, CASE WHEN is_error=1 THEN 1 ELSE 0 END AS errs, \
                      input_tokens AS in_t, output_tokens AS out_t, cache_read_tokens AS cr_t, \
                      reasoning_tokens AS r_t, cost_usd AS cost FROM api_calls \
               UNION ALL \
               SELECT agent, '' AS sess, requests, error_requests, input_tokens, output_tokens, \
                      cache_read_tokens, reasoning_tokens, cost_usd FROM api_calls_rollups \
             ) agg \
             LEFT JOIN ( \
               SELECT agent, COUNT(DISTINCT session) AS cnt FROM session_rollups GROUP BY agent \
             ) sr_cnt ON sr_cnt.agent = agg.agent \
             GROUP BY agg.agent ORDER BY SUM(agg.reqs) DESC, SUM(agg.cost) DESC",
        )?;
        let iter = st.query_map([], |r| {
            let i_v: i64 = r.get(3)?;
            let o_v: i64 = r.get(4)?;
            let cr_v: i64 = r.get(5)?;
            Ok(AgentTokenRow {
                agent: r.get(0)?,
                requests: r.get(1)?,
                error_requests: r.get(2)?,
                sessions: r.get(8)?,
                in_tokens: i_v,
                out_tokens: o_v,
                cache_read_tokens: cr_v,
                reasoning_tokens: r.get(6)?,
                cache_hit_pct: cache_hit_pct(i_v, cr_v),
                cost_usd: round_n(r.get::<_, f64>(7)?, 4),
            })
        })?;
        for row in iter.flatten() {
            by_agent.push(row);
        }
    }

    let mut by_model = Vec::new();
    {
        let mut st = con.prepare_cached(
            "SELECT model, SUM(reqs), SUM(in_t), SUM(out_t), SUM(cr_t), SUM(cost) FROM ( \
               SELECT model, 1 AS reqs, input_tokens AS in_t, output_tokens AS out_t, \
                      cache_read_tokens AS cr_t, cost_usd AS cost FROM api_calls \
               UNION ALL \
               SELECT model, requests, input_tokens, output_tokens, cache_read_tokens, cost_usd \
               FROM api_calls_rollups \
             ) GROUP BY model ORDER BY SUM(cost) DESC, SUM(reqs) DESC LIMIT 18",
        )?;
        let iter = st.query_map([], |r| {
            let i_v: i64 = r.get(2)?;
            let cr_v: i64 = r.get(4)?;
            Ok(ModelTokenRow {
                model: r.get(0)?,
                requests: r.get(1)?,
                in_tokens: i_v,
                out_tokens: r.get(3)?,
                cache_read_tokens: cr_v,
                cache_hit_pct: cache_hit_pct(i_v, cr_v),
                cost_usd: round_n(r.get::<_, f64>(5)?, 4),
            })
        })?;
        for row in iter.flatten() {
            by_model.push(row);
        }
    }

    let mut daily_14d = Vec::new();
    {
        let mut st = con.prepare_cached(
            "SELECT day, COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
             COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cost_usd),0.0) \
             FROM api_calls WHERE day != '1970-01-01' GROUP BY day ORDER BY day DESC LIMIT 14",
        )?;
        let iter = st.query_map([], |r| {
            let i_v: i64 = r.get(2)?;
            let cr_v: i64 = r.get(4)?;
            Ok(DailyTokenRow {
                day: r.get(0)?,
                requests: r.get(1)?,
                in_tokens: i_v,
                out_tokens: r.get(3)?,
                cache_read_tokens: cr_v,
                cache_hit_pct: cache_hit_pct(i_v, cr_v),
                cost_usd: round_n(r.get::<_, f64>(5)?, 4),
            })
        })?;
        for row in iter.flatten() {
            daily_14d.push(row);
        }
        daily_14d.reverse();
    }

    let mut monthly = Vec::new();
    {
        let mut st = con.prepare_cached(
            "SELECT month, SUM(reqs), SUM(in_t), SUM(out_t), SUM(cr_t), SUM(cost) FROM ( \
               SELECT month, 1 AS reqs, input_tokens AS in_t, output_tokens AS out_t, \
                      cache_read_tokens AS cr_t, cost_usd AS cost FROM api_calls WHERE month != '1970-01' \
               UNION ALL \
               SELECT month, requests, input_tokens, output_tokens, cache_read_tokens, cost_usd \
               FROM api_calls_rollups WHERE month != '1970-01' \
             ) GROUP BY month ORDER BY month DESC LIMIT 12",
        )?;
        let iter = st.query_map([], |r| {
            let i_v: i64 = r.get(2)?;
            let cr_v: i64 = r.get(4)?;
            Ok(MonthlyTokenRow {
                month: r.get(0)?,
                requests: r.get(1)?,
                in_tokens: i_v,
                out_tokens: r.get(3)?,
                cache_read_tokens: cr_v,
                cache_hit_pct: cache_hit_pct(i_v, cr_v),
                cost_usd: round_n(r.get::<_, f64>(5)?, 4),
            })
        })?;
        for row in iter.flatten() {
            monthly.push(row);
        }
        monthly.reverse();
    }

    // Fast hash-join workspace attribution
    let mut ws_map: FastHashMap<String, String> = FastHashMap::default();
    {
        let mut st = con.prepare_cached(
            "SELECT session, MAX(workspace) FROM session_rollups GROUP BY session",
        )?;
        let iter = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for item in iter.flatten() {
            ws_map.insert(item.0, item.1);
        }
    }
    #[derive(Default)]
    struct WsAcc {
        sessions: usize,
        requests: i64,
        in_tok: i64,
        out_tok: i64,
        cr_tok: i64,
        cost: f64,
    }
    let mut indexed_sessions: FastHashSet<String> = FastHashSet::default();
    let mut ws_agg: FastHashMap<String, WsAcc> = FastHashMap::default();
    {
        let mut st = con.prepare_cached(
            "SELECT session, COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
             COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cost_usd),0.0) \
             FROM api_calls WHERE session != '' GROUP BY session",
        )?;
        let iter = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, f64>(5)?,
            ))
        })?;
        for (sid, reqs, i_t, o_t, cr_t, cost) in iter.flatten() {
            let sid_low = if sid.bytes().all(|b| !b.is_ascii_uppercase()) {
                sid
            } else {
                sid.to_ascii_lowercase()
            };
            let ws_n = ws_map
                .get(&sid_low)
                .cloned()
                .unwrap_or_else(|| "(no-workspace)".to_owned());
            let acc = ws_agg.entry(ws_n).or_default();
            acc.sessions += 1;
            acc.requests += reqs;
            acc.in_tok += i_t;
            acc.out_tok += o_t;
            acc.cr_tok += cr_t;
            acc.cost += cost;
            indexed_sessions.insert(sid_low);
        }
    }
    let mut fb_cnt = 0usize;
    let (mut fb_req, mut fb_in, mut fb_out, mut fb_cache) = (0i64, 0i64, 0i64, 0i64);
    {
        let mut st = con.prepare_cached(
            "SELECT session, in_tokens, out_tokens, cache_tokens, requests \
             FROM session_rollups WHERE (in_tokens > 0 OR out_tokens > 0 OR cache_tokens > 0)",
        )?;
        let iter = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        for (sid, it, ot, ct, req) in iter.flatten() {
            if !indexed_sessions.contains(&sid.to_ascii_lowercase()) {
                fb_cnt += 1;
                fb_req += req;
                fb_in += it;
                fb_out += ot;
                fb_cache += ct;
            }
        }
    }
    let mut by_workspace: Vec<WorkspaceTokenRow> = ws_agg
        .into_iter()
        .map(|(ws, acc)| WorkspaceTokenRow {
            workspace: ws,
            sessions: acc.sessions,
            requests: acc.requests,
            in_tokens: acc.in_tok,
            out_tokens: acc.out_tok,
            cache_read_tokens: acc.cr_tok,
            cache_hit_pct: cache_hit_pct(acc.in_tok, acc.cr_tok),
            cost_usd: round_n(acc.cost, 4),
        })
        .collect();
    by_workspace.sort_unstable_by(|a, b| {
        b.cost_usd
            .total_cmp(&a.cost_usd)
            .then_with(|| b.requests.cmp(&a.requests))
    });
    by_workspace.truncate(15);

    let gen_at = UtcTimestamp::from_timestamp(now_epoch as i64, 0)
        .unwrap_or_else(UtcTimestamp::now)
        .to_rfc3339();
    let report = TokenAnalyticsReport {
        schema_version: 1,
        generated_at: gen_at.clone(),
        ingest: ingest_stats,
        all_time,
        last24h: win_24h,
        last7d: win_7d,
        last30d: win_30d,
        fallback_unindexed_sessions: FallbackUnindexed {
            count: fb_cnt,
            requests: fb_req,
            in_tokens: fb_in,
            out_tokens: fb_out,
            cache_tokens: fb_cache,
        },
        by_agent,
        by_model,
        by_workspace,
        daily14d: daily_14d,
        monthly,
    };

    let outp = maint_core::OutPaths::new(out_dir);
    let sess_dir = outp.analytics_sessions_dir();
    if !sess_dir.exists() {
        std::fs::create_dir_all(&sess_dir)?;
    }
    let json_path = outp.token_analytics_latest();
    let md_path = outp.token_analytics_latest_md();
    write_atomic_utf8(
        &json_path,
        &format!("{}\n", maint_core::to_pretty_json(&report)?),
    )?;

    let mut md = vec![
        "# 全机 AI 编程助手 Token 与请求累计台账 (Magpie + Session Ledger)".to_owned(),
        format!(
            "- 生成时间：{gen_at} ｜ 本次新增入账调用：**{}** 条（CSV 扫描 {} 条）",
            report.ingest.inserted_rows, report.ingest.total_csv_rows
        ),
        format!(
            "- **全量累计 (All-Time)**：请求 **{}** 次（失败 {}）｜ `In`={} ｜ `Out`={} ｜ `CacheRead`={}（命中 **{}%**）｜ `Reasoning`={} ｜ Cost=**\\${}**",
            fmt_commas_u64(report.all_time.requests.max(0) as u64),
            report.all_time.error_requests,
            fmt_commas_u64(report.all_time.in_tokens.max(0) as u64),
            fmt_commas_u64(report.all_time.out_tokens.max(0) as u64),
            fmt_commas_u64(report.all_time.cache_read_tokens.max(0) as u64),
            report.all_time.cache_hit_pct,
            fmt_commas_u64(report.all_time.reasoning_tokens.max(0) as u64),
            fmt_commas_usd(report.all_time.cost_usd),
        ),
        format!(
            "- **近 30 天 / 7 天 / 24h**：30d=**{}** req (**\\${}**, hit {}%) ｜ 7d=**{}** req (**\\${}**) ｜ 24h=**{}** req (**\\${}**)",
            fmt_commas_u64(report.last30d.requests.max(0) as u64),
            fmt_commas_usd(report.last30d.cost_usd),
            report.last30d.cache_hit_pct,
            fmt_commas_u64(report.last7d.requests.max(0) as u64),
            fmt_commas_usd(report.last7d.cost_usd),
            fmt_commas_u64(report.last24h.requests.max(0) as u64),
            fmt_commas_usd(report.last24h.cost_usd),
        ),
        String::new(),
        "## 按助手累计统计".to_owned(),
        "| 助手 | 请求数 | 会话 | Input | Output | CacheRead | 命中率 | Cost (USD) |".to_owned(),
        "|---|---:|---:|---:|---:|---:|---:|---:|".to_owned(),
    ];
    for a in &report.by_agent {
        md.push(format!(
            "| `{}` | {} | {} | {} | {} | {} | {}% | ${} |",
            a.agent,
            fmt_commas_u64(a.requests.max(0) as u64),
            fmt_commas_u64(a.sessions.max(0) as u64),
            fmt_commas_u64(a.in_tokens.max(0) as u64),
            fmt_commas_u64(a.out_tokens.max(0) as u64),
            fmt_commas_u64(a.cache_read_tokens.max(0) as u64),
            a.cache_hit_pct,
            fmt_commas_usd(a.cost_usd),
        ));
    }
    md.extend([
        String::new(),
        "## Top 12 模型消耗".to_owned(),
        "| 模型 | 请求数 | Input | Output | CacheRead | Cost (USD) |".to_owned(),
        "|---|---:|---:|---:|---:|---:|".to_owned(),
    ]);
    for m in report.by_model.iter().take(12) {
        md.push(format!(
            "| `{}` | {} | {} | {} | {} | ${} |",
            m.model,
            fmt_commas_u64(m.requests.max(0) as u64),
            fmt_commas_u64(m.in_tokens.max(0) as u64),
            fmt_commas_u64(m.out_tokens.max(0) as u64),
            fmt_commas_u64(m.cache_read_tokens.max(0) as u64),
            fmt_commas_usd(m.cost_usd),
        ));
    }
    md.extend([
        String::new(),
        "## 近 14 天日级曲线".to_owned(),
        "| 日期 | 请求数 | Input | Output | CacheRead | 命中率 | Cost (USD) |".to_owned(),
        "|---|---:|---:|---:|---:|---:|---:|".to_owned(),
    ]);
    for d in &report.daily14d {
        md.push(format!(
            "| `{}` | {} | {} | {} | {} | {}% | ${} |",
            d.day,
            fmt_commas_u64(d.requests.max(0) as u64),
            fmt_commas_u64(d.in_tokens.max(0) as u64),
            fmt_commas_u64(d.out_tokens.max(0) as u64),
            fmt_commas_u64(d.cache_read_tokens.max(0) as u64),
            d.cache_hit_pct,
            fmt_commas_usd(d.cost_usd),
        ));
    }
    write_atomic_utf8(&md_path, &format!("{}\n", md.join("\n")))?;

    Ok(BuiltTokenAnalytics {
        report,
        json_path,
        md_path,
    })
}
