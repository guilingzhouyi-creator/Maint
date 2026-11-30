use super::ingest::{now_unix_secs, IngestStats};
use super::queries::{
    cache_hit_pct, query_window_stats, AgentTokenRow, BuiltTokenAnalytics, DailyTokenRow,
    FallbackUnindexed, ModelTokenRow, MonthlyTokenRow, TokenAnalyticsReport, WorkspaceTokenRow,
};
use crate::charts::fmt_commas_u64;
use crate::charts::fmt_commas_usd;
use chrono::{DateTime, Utc};
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use rusqlite::Connection;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

pub fn build_token_analytics(
    con: &Connection,
    out_dir: &Path,
    ingest_stats: IngestStats,
    now_ts: Option<f64>,
) -> Result<BuiltTokenAnalytics> {
    let now_epoch = now_ts.unwrap_or_else(now_unix_secs);
    let all_time = query_window_stats(con, 0.0)?;
    let win_24h = query_window_stats(con, now_epoch - 86_400.0)?;
    let win_7d = query_window_stats(con, now_epoch - 7.0 * 86_400.0)?;
    let win_30d = query_window_stats(con, now_epoch - 30.0 * 86_400.0)?;

    let mut indexed_sessions: std::collections::HashSet<String> = std::collections::HashSet::new();
    {
        let mut st = con.prepare("SELECT DISTINCT session FROM api_calls WHERE session != ''")?;
        let iter = st.query_map([], |r| r.get::<_, String>(0))?;
        for s in iter.flatten() {
            indexed_sessions.insert(s);
        }
    }
    let mut fb_cnt = 0usize;
    let (mut fb_req, mut fb_in, mut fb_out, mut fb_cache) = (0i64, 0i64, 0i64, 0i64);
    {
        let mut st = con.prepare(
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

    let mut by_agent = Vec::new();
    {
        let mut st = con.prepare(
            "SELECT agent, COUNT(*), COALESCE(SUM(CASE WHEN is_error=1 THEN 1 ELSE 0 END),0), \
             COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
             COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(reasoning_tokens),0), \
             COALESCE(SUM(cost_usd),0.0), COUNT(DISTINCT CASE WHEN session != '' THEN session END) \
             FROM api_calls GROUP BY agent ORDER BY COUNT(*) DESC, SUM(cost_usd) DESC",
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
        let mut st = con.prepare(
            "SELECT model, COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
             COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cost_usd),0.0) \
             FROM api_calls GROUP BY model ORDER BY SUM(cost_usd) DESC, COUNT(*) DESC LIMIT 18",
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
        let mut st = con.prepare(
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
        let mut st = con.prepare(
            "SELECT month, COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), \
             COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cost_usd),0.0) \
             FROM api_calls WHERE month != '1970-01' GROUP BY month ORDER BY month DESC LIMIT 12",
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
    let mut ws_map: HashMap<String, String> = HashMap::new();
    {
        let mut st =
            con.prepare("SELECT session, MAX(workspace) FROM session_rollups GROUP BY session")?;
        let iter = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for item in iter.flatten() {
            ws_map.insert(item.0, item.1);
        }
    }
    struct WsAcc {
        sessions: BTreeSet<String>,
        requests: i64,
        in_tok: i64,
        out_tok: i64,
        cr_tok: i64,
        cost: f64,
    }
    let mut ws_agg: HashMap<String, WsAcc> = HashMap::new();
    {
        let mut st = con.prepare(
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
            let ws_n = ws_map
                .get(&sid)
                .cloned()
                .unwrap_or_else(|| "(no-workspace)".to_owned());
            let acc = ws_agg.entry(ws_n).or_insert_with(|| WsAcc {
                sessions: BTreeSet::new(),
                requests: 0,
                in_tok: 0,
                out_tok: 0,
                cr_tok: 0,
                cost: 0.0,
            });
            acc.sessions.insert(sid);
            acc.requests += reqs;
            acc.in_tok += i_t;
            acc.out_tok += o_t;
            acc.cr_tok += cr_t;
            acc.cost += cost;
        }
    }
    let mut by_workspace: Vec<WorkspaceTokenRow> = ws_agg
        .into_iter()
        .map(|(ws, acc)| WorkspaceTokenRow {
            workspace: ws,
            sessions: acc.sessions.len(),
            requests: acc.requests,
            in_tokens: acc.in_tok,
            out_tokens: acc.out_tok,
            cache_read_tokens: acc.cr_tok,
            cache_hit_pct: cache_hit_pct(acc.in_tok, acc.cr_tok),
            cost_usd: round_n(acc.cost, 4),
        })
        .collect();
    by_workspace.sort_by(|a, b| {
        b.cost_usd
            .total_cmp(&a.cost_usd)
            .then_with(|| b.requests.cmp(&a.requests))
    });
    by_workspace.truncate(15);

    let gen_at = DateTime::<Utc>::from_timestamp(now_epoch as i64, 0)
        .unwrap_or_else(Utc::now)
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

    let sess_dir = out_dir.join("analytics").join("sessions");
    if !sess_dir.exists() {
        std::fs::create_dir_all(&sess_dir)?;
    }
    let json_path = sess_dir.join("token-analytics-latest.json");
    let md_path = sess_dir.join("token-analytics-latest.md");
    write_atomic_utf8(
        &json_path,
        &format!("{}\n", serde_json::to_string_pretty(&report)?),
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
